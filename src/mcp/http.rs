use crate::core::audit::AuditLogger;
use crate::core::auth::{AuthService, HttpResponseSpec};
use crate::core::config::RuntimeConfig;
use crate::core::port_proxy::PortProxy;
use crate::core::types::{AuthContext, ConnectionMode};
use crate::mcp::protocol::{
    decode_mcp_name_header, is_modern_rpc, jsonrpc_error, jsonrpc_ok, server_info_json,
    supported_versions, CLASSIC_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSION,
};
use crate::tools::ToolRegistry;
use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequestParts, Path as AxumPath, Query, State, WebSocketUpgrade};
use axum::http::{header, HeaderMap, HeaderValue, Method, Response, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{any, get, post};
use axum::Router;
use futures_util::{stream, StreamExt};
use http_body_util::BodyExt;
use hyper::body::Bytes;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tower_http::compression::CompressionLayer;

const MAX_RPC_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_ADMIN_BODY_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub config: RuntimeConfig,
    pub auth: AuthService,
    pub audit: AuditLogger,
    pub port_proxy: PortProxy,
    pub registry: ToolRegistry,
    pub tools_changed_tx: Arc<broadcast::Sender<()>>,
    pub shutdown_tx: Option<Arc<tokio::sync::Notify>>,
}

pub fn build_router(state: AppState) -> Router {
    let mcp_path = state.config.snapshot().mcp_path.clone();
    let well_known_mcp = format!("/.well-known/oauth-protected-resource{mcp_path}");

    let mut router = Router::new()
        .route("/health", get(handle_health).options(handle_health_options))
        .route("/", get(handle_root))
        .route(
            "/.well-known/oauth-protected-resource",
            get(handle_protected_resource),
        )
        .route(&well_known_mcp, get(handle_protected_resource))
        .route(
            "/.well-known/oauth-authorization-server",
            get(handle_oauth_metadata),
        )
        .route("/.well-known/openid-configuration", get(handle_oauth_metadata))
        .route("/oauth/register", post(handle_oauth_register).options(handle_cors_options))
        .route(
            "/oauth/authorize",
            get(handle_oauth_authorize_get)
                .post(handle_oauth_authorize_post)
                .options(handle_cors_options),
        )
        .route("/oauth/token", post(handle_oauth_token).options(handle_cors_options))
        .route("/__local_admin/state", get(handle_admin_state))
        .route("/__local_admin/reload", post(handle_admin_reload))
        .route(
            "/__local_admin/notify-tools-changed",
            post(handle_admin_notify_tools),
        )
        .route("/__local_admin/events", get(handle_admin_events))
        .route("/__local_admin/shutdown", post(handle_admin_shutdown))
        .route("/p/{token}", any(handle_preview_root))
        .route("/p/{token}/{*rest}", any(handle_preview_subpath))
        .route("/r/{token}", any(handle_relay))
        .route(&mcp_path, any(handle_mcp));

    if mcp_path != "/mcp" {
        router = router.route("/mcp", any(handle_mcp_not_found));
    }

    router
        .layer(CompressionLayer::new())
        .with_state(state)
}

async fn handle_mcp_not_found() -> Response<Body> {
    json_response(StatusCode::NOT_FOUND, json!({ "ok": false, "error": "Not Found" }), &[])
}

const CORS_HEADERS: &[(&str, &str)] = &[
    ("access-control-allow-origin", "*"),
    ("access-control-allow-methods", "GET, POST, DELETE, OPTIONS"),
    (
        "access-control-allow-headers",
        "Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, x-secret-key, X-HostMCP-Caller",
    ),
    ("access-control-expose-headers", "Mcp-Session-Id"),
];

fn cors_headers() -> &'static [(&'static str, &'static str)] {
    CORS_HEADERS
}

fn raw_json_response(status: StatusCode, body: Vec<u8>, extra: &[(&str, String)]) -> Response<Body> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8");
    for &(k, v) in CORS_HEADERS {
        builder = builder.header(k, v);
    }
    for (k, v) in extra {
        builder = builder.header(*k, v.as_str());
    }
    builder.body(Body::from(body)).unwrap()
}

fn json_response(status: StatusCode, payload: Value, extra: &[(&str, String)]) -> Response<Body> {
    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    raw_json_response(status, body, extra)
}

fn from_auth_spec(spec: HttpResponseSpec) -> Response<Body> {
    let status = StatusCode::from_u16(spec.status).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, spec.content_type);
    for &(k, v) in CORS_HEADERS {
        builder = builder.header(k, v);
    }
    for (k, v) in spec.headers {
        builder = builder.header(k, v);
    }
    builder.body(Body::from(spec.body)).unwrap()
}

fn check_mode_guards(state: &AppState, headers: &HeaderMap, peer: SocketAddr) -> Option<Response<Body>> {
    let st = state.config.snapshot();
    if st.connection_mode == ConnectionMode::Local {
        if !state.auth.is_direct_loopback(headers, peer)
            || !state.auth.is_loopback_host_header(headers)
            || state.auth.has_cross_site_origin(headers)
        {
            return Some(
                Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(Body::empty())
                    .unwrap(),
            );
        }
    } else if state.auth.is_direct_loopback(headers, peer)
        && headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("cross-site"))
    {
        return Some(json_response(
            StatusCode::FORBIDDEN,
            json!({ "error": "Invalid origin" }),
            &[],
        ));
    }
    None
}

fn extract_mcp_session_id(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("mcp-session-id")?.to_str().ok()?.trim();
    if raw.is_empty() || raw.contains(['\r', '\n', '\0']) {
        return None;
    }
    Some(raw.to_string())
}

async fn handle_cors_options() -> Response<Body> {
    let mut builder = Response::builder().status(StatusCode::NO_CONTENT);
    for &(k, v) in cors_headers() {
        builder = builder.header(k, v);
    }
    builder.body(Body::empty()).unwrap()
}

async fn handle_health_options() -> Response<Body> {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header("access-control-allow-origin", "*")
        .header("access-control-allow-methods", "GET, OPTIONS")
        .header("access-control-allow-headers", "Cache-Control, Pragma, Accept, Content-Type")
        .header("access-control-max-age", "86400")
        .body(Body::empty())
        .unwrap()
}

async fn handle_health(State(state): State<AppState>) -> Response<Body> {
    let st = state.config.snapshot();
    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "service": "hostmcp",
            "name": st.server_name,
            "deviceId": st.device_id,
            "version": st.version,
            "mcpPath": st.mcp_path,
            "quickTunnelProtected": st.quick_tunnel,
            "oauth": st.connection_mode != ConnectionMode::Local && !st.quick_tunnel,
        }),
        &[],
    )
}

async fn handle_root(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response<Body> {
    state.config.reload(false);
    if let Some(resp) = check_mode_guards(&state, &headers, peer) {
        return resp;
    }
    let st = state.config.snapshot();
    if st.quick_tunnel
        && !state.auth.has_valid_secret_key(&headers, &query)
        && !state.auth.is_trusted_direct_loopback(&headers, peer)
    {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "A valid secret key is required in quick tunnel mode." }),
            &[],
        );
    }
    let ctx = state.auth.authenticate_request(&headers, &query, peer);
    if matches!(ctx, AuthContext::Anonymous) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "Authorization required" }),
            &[],
        );
    }
    json_response(
        StatusCode::OK,
        json!({
            "name": st.server_name,
            "deviceId": st.device_id,
            "version": st.version,
            "ok": true,
            "mcp": st.mcp_path,
            "allowedRoots": st.allowed_roots,
            "capabilities": st.capabilities(),
        }),
        &[],
    )
}

async fn handle_protected_resource(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response<Body> {
    let st = state.config.snapshot();
    if st.connection_mode == ConnectionMode::Local {
        return handle_mcp_not_found().await;
    }
    if let Some(resp) = check_mode_guards(&state, &headers, peer) {
        return resp;
    }
    json_response(StatusCode::OK, state.auth.protected_resource_metadata(&headers), &[])
}

async fn handle_oauth_metadata(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response<Body> {
    let st = state.config.snapshot();
    if st.connection_mode == ConnectionMode::Local {
        return handle_mcp_not_found().await;
    }
    if let Some(resp) = check_mode_guards(&state, &headers, peer) {
        return resp;
    }
    json_response(StatusCode::OK, state.auth.oauth_metadata(&headers), &[])
}

async fn handle_oauth_register(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let st = state.config.snapshot();
    if st.connection_mode == ConnectionMode::Local {
        return handle_mcp_not_found().await;
    }
    if let Some(resp) = check_mode_guards(&state, &headers, peer) {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(body, 65_536).await else {
        return json_response(StatusCode::PAYLOAD_TOO_LARGE, json!({ "error": "invalid_request" }), &[]);
    };
    let raw = String::from_utf8_lossy(&bytes);
    from_auth_spec(state.auth.handle_register(&raw))
}

async fn handle_oauth_authorize_get(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response<Body> {
    let st = state.config.snapshot();
    if st.connection_mode == ConnectionMode::Local {
        return handle_mcp_not_found().await;
    }
    if let Some(resp) = check_mode_guards(&state, &headers, peer) {
        return resp;
    }
    from_auth_spec(state.auth.handle_authorize("GET", &headers, &query))
}

async fn handle_oauth_authorize_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let st = state.config.snapshot();
    if st.connection_mode == ConnectionMode::Local {
        return handle_mcp_not_found().await;
    }
    if let Some(resp) = check_mode_guards(&state, &headers, peer) {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(body, 65_536).await else {
        return json_response(StatusCode::PAYLOAD_TOO_LARGE, json!({ "error": "invalid_request" }), &[]);
    };
    let params: HashMap<String, String> = url::form_urlencoded::parse(&bytes)
        .into_owned()
        .collect();
    from_auth_spec(state.auth.handle_authorize("POST", &headers, &params))
}

async fn handle_oauth_token(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let st = state.config.snapshot();
    if st.connection_mode == ConnectionMode::Local {
        return handle_mcp_not_found().await;
    }
    if let Some(resp) = check_mode_guards(&state, &headers, peer) {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(body, 65_536).await else {
        return json_response(StatusCode::PAYLOAD_TOO_LARGE, json!({ "error": "invalid_request" }), &[]);
    };
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let raw = String::from_utf8_lossy(&bytes);
    from_auth_spec(state.auth.handle_token(ct, &raw))
}

fn verify_local_admin(
    state: &AppState,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
    peer: SocketAddr,
) -> Result<(), Response<Body>> {
    if !state.auth.is_direct_loopback(headers, peer) {
        return Err(json_response(StatusCode::NOT_FOUND, json!({ "ok": false, "error": "Not Found" }), &[]));
    }
    if !state.auth.has_valid_secret_key(headers, query) {
        state.config.reload(true);
    }
    if !state.auth.has_valid_secret_key(headers, query) {
        return Err(json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "Local admin requires a valid secret key." }),
            &[],
        ));
    }
    Ok(())
}

async fn handle_admin_state(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response<Body> {
    if let Err(resp) = verify_local_admin(&state, &headers, &query, peer) {
        return resp;
    }
    let st = state.config.snapshot();
    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "pid": std::process::id(),
            "name": st.server_name,
            "deviceId": st.device_id,
            "version": st.version,
            "port": st.port,
            "host": st.host,
            "mcpPath": st.mcp_path,
            "startedAt": st.started_at.to_rfc3339(),
            "uptimeSeconds": st.started_instant.elapsed().as_secs(),
            "allowedRoots": st.allowed_roots,
            "publicMcpUrl": st.public_mcp_url,
            "quickTunnel": st.quick_tunnel,
            "capabilities": st.capabilities(),
            "recentEvents": state.audit.recent(100),
        }),
        &[],
    )
}

async fn handle_admin_reload(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response<Body> {
    if let Err(resp) = verify_local_admin(&state, &headers, &query, peer) {
        return resp;
    }
    let bytes = axum::body::to_bytes(body, MAX_ADMIN_BODY_BYTES).await.unwrap_or_default();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    let prev_hash = state.registry.tools_hash(&AuthContext::SecretKey {
        caller: crate::core::types::CallerInfo {
            id: "admin".into(),
            client_name: None,
            transport: None,
        },
    });
    let reloaded = state.config.reload(true);
    let relax_changed = parsed
        .get("relaxToolAnnotations")
        .and_then(|v| v.as_bool())
        .is_some_and(|b| state.config.set_relax_tool_annotations(b));
    let next_hash = state.registry.tools_hash(&AuthContext::SecretKey {
        caller: crate::core::types::CallerInfo {
            id: "admin".into(),
            client_name: None,
            transport: None,
        },
    });
    let notify = query.get("notify").map(String::as_str) == Some("1")
        || relax_changed
        || next_hash != prev_hash;
    let notified = if notify {
        state.tools_changed_tx.send(()).unwrap_or(0)
    } else {
        0
    };
    let st = state.config.snapshot();
    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "reloaded": reloaded || relax_changed,
            "relaxToolAnnotations": st.relax_tool_annotations,
            "notifiedToolsChanged": notified,
            "name": st.server_name,
            "port": st.port,
            "allowedRoots": st.allowed_roots,
            "publicMcpUrl": st.public_mcp_url,
            "quickTunnel": st.quick_tunnel,
            "capabilities": st.capabilities(),
        }),
        &[],
    )
}

async fn handle_admin_notify_tools(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response<Body> {
    if let Err(resp) = verify_local_admin(&state, &headers, &query, peer) {
        return resp;
    }
    let notified = state.tools_changed_tx.send(()).unwrap_or(0);
    json_response(StatusCode::OK, json!({ "ok": true, "notifiedToolsChanged": notified }), &[])
}

async fn handle_admin_shutdown(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response<Body> {
    if let Err(resp) = verify_local_admin(&state, &headers, &query, peer) {
        return resp;
    }
    if let Some(notify) = state.shutdown_tx.clone() {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            notify.notify_one();
        });
    }
    json_response(StatusCode::OK, json!({ "ok": true, "stopping": true }), &[])
}

async fn handle_admin_events(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response<Body> {
    if let Err(resp) = verify_local_admin(&state, &headers, &query, peer) {
        return resp;
    }
    let rx = state.audit.subscribe();
    let initial = Event::default().data(
        json!({
            "type": "connected",
            "time": chrono::Utc::now().to_rfc3339(),
        })
        .to_string(),
    );
    let event_stream = stream::once(async move { Ok::<_, Infallible>(initial) }).chain(
        stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
                        return Some((Ok(Event::default().data(data)), rx));
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        }),
    );
    let sse = Sse::new(event_stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(20)));
    axum::response::IntoResponse::into_response(sse)
}

async fn handle_mcp(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response<Body> {
    if method == Method::OPTIONS {
        return handle_cors_options().await;
    }
    state.config.reload(false);
    if let Some(resp) = check_mode_guards(&state, &headers, peer) {
        return resp;
    }
    let st = state.config.snapshot();
    if st.quick_tunnel
        && !state.auth.has_valid_secret_key(&headers, &query)
        && !state.auth.is_trusted_direct_loopback(&headers, peer)
    {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "A valid secret key is required in quick tunnel mode." }),
            &[],
        );
    }

    let auth_ctx = state.auth.authenticate_request(&headers, &query, peer);
    if matches!(auth_ctx, AuthContext::Anonymous) {
        let mut extra = Vec::new();
        if st.connection_mode != ConnectionMode::Local && !st.quick_tunnel {
            let origin = state.auth.public_origin(&headers);
            extra.push((
                "www-authenticate",
                format!(
                    "Bearer resource_metadata=\"{origin}/.well-known/oauth-protected-resource{}\"",
                    st.mcp_path
                ),
            ));
        }
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "Authorization required (valid secret-key or OAuth Bearer token)." }),
            &extra,
        );
    }

    let req_sid = extract_mcp_session_id(&headers);

    if method == Method::GET {
        let accept = headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(sid) = req_sid
            && accept.contains("text/event-stream")
            && state.auth.lookup_mcp_session(&sid).is_some()
        {
            let rx = state.tools_changed_tx.subscribe();
            let sse_stream = stream::unfold(rx, |mut rx| async move {
                loop {
                    match rx.recv().await {
                        Ok(()) => {
                            let payload = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/tools/list_changed",
                            })
                            .to_string();
                            return Some((Ok::<_, Infallible>(Event::default().data(payload)), rx));
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            });
            let sse = Sse::new(sse_stream).keep_alive(
                KeepAlive::new()
                    .interval(Duration::from_secs(25))
                    .text("keepalive"),
            );
            let mut resp = axum::response::IntoResponse::into_response(sse);
            if let Ok(hv) = HeaderValue::from_str(&sid) {
                resp.headers_mut().insert("mcp-session-id", hv);
            }
            resp.headers_mut()
                .insert("access-control-allow-origin", HeaderValue::from_static("*"));
            resp.headers_mut()
                .insert("access-control-expose-headers", HeaderValue::from_static("Mcp-Session-Id"));
            return resp;
        }
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            jsonrpc_error(
                Value::Null,
                -32000,
                "Method Not Allowed: provide a valid Mcp-Session-Id with Accept: text/event-stream for SSE notifications, or use stateless POST.",
                None,
            ),
            &[("allow", "POST, DELETE, OPTIONS".into())],
        );
    }

    if method == Method::DELETE {
        if let Some(sid) = req_sid {
            state.auth.remove_mcp_session(&sid);
        }
        return json_response(StatusCode::OK, json!({ "ok": true }), &[]);
    }

    if method != Method::POST {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({ "error": "Method not allowed" }),
            &[],
        );
    }

    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if ct != "application/json" {
        return json_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({ "error": "Expected JSON" }),
            &[],
        );
    }
    let Ok(bytes) = axum::body::to_bytes(body, MAX_RPC_BODY_BYTES).await else {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            jsonrpc_error(Value::Null, -32700, "Invalid request body", None),
            &[],
        );
    };
    let Ok(rpc_body) = serde_json::from_slice::<Value>(&bytes) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(Value::Null, -32700, "Invalid request body", None),
            &[],
        );
    };

    let proto_hdr = headers.get("mcp-protocol-version").and_then(|v| v.to_str().ok());
    let method_hdr = headers.get("mcp-method").and_then(|v| v.to_str().ok());
    let session_extra: Vec<(&str, String)> = req_sid
        .as_deref()
        .map(|s| vec![("mcp-session-id", s.to_string())])
        .unwrap_or_default();

    if is_modern_rpc(&rpc_body, proto_hdr, method_hdr) {
        return handle_modern_rpc(&state, &headers, &rpc_body, &auth_ctx, &session_extra).await;
    }

    handle_classic_rpc(&state, &rpc_body, &auth_ctx, &session_extra).await
}

async fn handle_modern_rpc(
    state: &AppState,
    headers: &HeaderMap,
    body: &Value,
    auth_ctx: &AuthContext,
    session_extra: &[(&str, String)],
) -> Response<Body> {
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let valid_id = id.is_string() || id.is_number();
    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
    if body.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") || !valid_id || method.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(id, -32600, "Invalid request", None),
            session_extra,
        );
    }
    let meta = body.get("params").and_then(|p| p.get("_meta"));
    let version = meta
        .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let hdr_ver = headers.get("mcp-protocol-version").and_then(|v| v.to_str().ok()).unwrap_or("");
    let hdr_method = headers.get("mcp-method").and_then(|v| v.to_str().ok()).unwrap_or("");
    let hdr_name = headers
        .get("mcp-name")
        .and_then(|v| v.to_str().ok())
        .map(decode_mcp_name_header)
        .unwrap_or_default();
    let tool_name = body
        .get("params")
        .and_then(|p| p.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if version.is_empty()
        || hdr_ver != version
        || hdr_method != method
        || (method == "tools/call" && (tool_name.is_empty() || hdr_name != tool_name))
    {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(id, -32020, "Invalid request headers", None),
            session_extra,
        );
    }
    if version != MODERN_PROTOCOL_VERSION {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(
                id,
                -32022,
                "Unsupported protocol version",
                Some(json!({ "supported": supported_versions(), "requested": version })),
            ),
            session_extra,
        );
    }
    let has_caps = meta
        .and_then(|m| m.get("io.modelcontextprotocol/clientCapabilities"))
        .is_some_and(|v| v.is_object());
    if !has_caps {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(id, -32602, "Missing client capabilities", None),
            session_extra,
        );
    }

    if method == "tools/list" {
        let st = state.config.snapshot();
        let tools_json = state.registry.descriptors_json_for(auth_ctx);
        let id_json = serde_json::to_string(&id).unwrap_or_else(|_| "null".into());
        let srv_info = serde_json::to_string(&server_info_json(&st.server_name, &st.version))
            .unwrap_or_else(|_| "{}".into());
        let mut buf = Vec::with_capacity(tools_json.len() + srv_info.len() + id_json.len() + 160);
        buf.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
        buf.extend_from_slice(id_json.as_bytes());
        buf.extend_from_slice(b",\"result\":{\"ttlMs\":0,\"cacheScope\":\"private\",\"tools\":");
        buf.extend_from_slice(tools_json.as_bytes());
        buf.extend_from_slice(b",\"_meta\":{\"io.modelcontextprotocol/serverInfo\":");
        buf.extend_from_slice(srv_info.as_bytes());
        buf.extend_from_slice(b"},\"resultType\":\"complete\"}}");
        return raw_json_response(StatusCode::OK, buf, session_extra);
    }

    let mut result = match method {
        "server/discover" => json!({
            "supportedVersions": supported_versions(),
            "capabilities": { "tools": { "listChanged": true } },
            "instructions": state.registry.instructions(),
        }),
        "tools/call" => {
            let args = body
                .get("params")
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            state.registry.call_tool(tool_name, args, auth_ctx).await
        }
        _ => {
            return json_response(
                StatusCode::OK,
                jsonrpc_error(id, -32601, "Method not found", None),
                session_extra,
            );
        }
    };

    let st = state.config.snapshot();
    if let Some(obj) = result.as_object_mut() {
        let meta_obj = obj.entry("_meta").or_insert_with(|| json!({}));
        if let Some(m) = meta_obj.as_object_mut() {
            m.insert(
                "io.modelcontextprotocol/serverInfo".into(),
                server_info_json(&st.server_name, &st.version),
            );
        }
        obj.insert("resultType".into(), json!("complete"));
    }
    json_response(StatusCode::OK, jsonrpc_ok(id, result), session_extra)
}

async fn handle_classic_rpc(
    state: &AppState,
    body: &Value,
    auth_ctx: &AuthContext,
    session_extra: &[(&str, String)],
) -> Response<Body> {
    let Some(obj) = body.as_object() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(Value::Null, -32600, "Invalid Request", None),
            session_extra,
        );
    };
    let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") || method.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(Value::Null, -32600, "Invalid Request", None),
            session_extra,
        );
    }
    let Some(id) = obj.get("id").cloned() else {
        if method.starts_with("notifications/") {
            let mut builder = Response::builder().status(StatusCode::ACCEPTED);
            for &(k, v) in cors_headers() {
                builder = builder.header(k, v);
            }
            for (k, v) in session_extra {
                builder = builder.header(*k, v.as_str());
            }
            return builder.body(Body::empty()).unwrap();
        }
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(Value::Null, -32600, "Missing id", None),
            session_extra,
        );
    };

    match method {
        "initialize" => {
            let requested = body
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let proto = if CLASSIC_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                CLASSIC_PROTOCOL_VERSIONS[0]
            };
            let client_name = body
                .get("params")
                .and_then(|p| p.get("clientInfo"))
                .and_then(|c| c.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("mcp-client");
            let sid = state.auth.register_mcp_session(client_name, auth_ctx.kind_str());
            let st = state.config.snapshot();
            json_response(
                StatusCode::OK,
                jsonrpc_ok(
                    id,
                    json!({
                        "protocolVersion": proto,
                        "capabilities": { "tools": { "listChanged": true } },
                        "serverInfo": server_info_json(&st.server_name, &st.version),
                        "instructions": state.registry.instructions(),
                    }),
                ),
                &[("mcp-session-id", sid)],
            )
        }
        "ping" => json_response(StatusCode::OK, jsonrpc_ok(id, json!({})), session_extra),
        "tools/list" => {
            let tools_json = state.registry.descriptors_json_for(auth_ctx);
            let id_json = serde_json::to_string(&id).unwrap_or_else(|_| "null".into());
            let mut buf = Vec::with_capacity(tools_json.len() + id_json.len() + 64);
            buf.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
            buf.extend_from_slice(id_json.as_bytes());
            buf.extend_from_slice(b",\"result\":{\"tools\":");
            buf.extend_from_slice(tools_json.as_bytes());
            buf.extend_from_slice(b"}}");
            raw_json_response(StatusCode::OK, buf, session_extra)
        }
        "tools/call" => {
            let name = body
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = body
                .get("params")
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = state.registry.call_tool(name, args, auth_ctx).await;
            json_response(StatusCode::OK, jsonrpc_ok(id, result), session_extra)
        }
        _ => json_response(
            StatusCode::OK,
            jsonrpc_error(id, -32601, "Method not found", None),
            session_extra,
        ),
    }
}

async fn handle_preview_root(
    AxumPath(token): AxumPath<String>,
    uri: Uri,
) -> Response<Body> {
    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    Response::builder()
        .status(StatusCode::FOUND)
        .header("location", format!("/p/{token}/{query}"))
        .header("cache-control", "no-store")
        .header("x-robots-tag", "noindex, nofollow")
        .body(Body::empty())
        .unwrap()
}

async fn handle_preview_subpath(
    State(state): State<AppState>,
    AxumPath((token, rest)): AxumPath<(String, String)>,
    req: axum::http::Request<Body>,
) -> Response<Body> {
    let (mut parts, body) = req.into_parts();
    let is_ws = parts
        .headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if is_ws
        && let Some(port) = state.port_proxy.lookup_local_port(&token)
        && let Ok(ws_upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await
    {
        return axum::response::IntoResponse::into_response(
            ws_upgrade.on_upgrade(move |socket| PortProxy::tunnel_local_tcp(port, socket)),
        );
    }
    let subpath = format!("/{rest}");
    let bytes = body
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_else(|_| Bytes::new());
    state
        .port_proxy
        .handle_preview_http(&token, &subpath, parts.method, &parts.uri, &parts.headers, bytes)
        .await
}

async fn handle_relay(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
    req: axum::http::Request<Body>,
) -> Response<Body> {
    let (mut parts, body) = req.into_parts();
    let key = query
        .get("key")
        .map(String::as_str)
        .or_else(|| parts.headers.get("x-relay-key").and_then(|v| v.to_str().ok()))
        .unwrap_or("")
        .to_string();
    let is_ws = parts
        .headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if is_ws {
        if let Err((status, msg)) = state.port_proxy.verify_reverse_key(&token, &key) {
            return json_response(status, json!({ "ok": false, "error": msg }), &[]);
        }
        if let Ok(ws_upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            let proxy = state.port_proxy.clone();
            return axum::response::IntoResponse::into_response(
                ws_upgrade.on_upgrade(move |socket| async move {
                    proxy.handle_reverse_ws(token, socket).await;
                }),
            );
        }
        return json_response(StatusCode::BAD_REQUEST, json!({ "ok": false, "error": "Invalid WebSocket upgrade." }), &[]);
    }
    if parts.method == Method::GET {
        return state.port_proxy.handle_relay_poll(&token, &key).await;
    }
    if parts.method == Method::POST {
        let Ok(bytes) = axum::body::to_bytes(body, 16 * 1024 * 1024).await else {
            return json_response(StatusCode::PAYLOAD_TOO_LARGE, json!({ "ok": false, "error": "Payload too large" }), &[]);
        };
        let raw = String::from_utf8_lossy(&bytes);
        return state.port_proxy.handle_relay_response(&token, &key, &raw);
    }
    json_response(StatusCode::METHOD_NOT_ALLOWED, json!({ "ok": false, "error": "Method not allowed" }), &[])
}
