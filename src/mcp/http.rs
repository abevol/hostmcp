use crate::core::audit::AuditLogger;
use crate::core::auth::{AuthService, HttpResponseSpec};
use crate::core::config::{ConfigState, RuntimeConfig};
use crate::core::port_proxy::PortProxy;
use crate::core::types::{AuthContext, ConnectionMode};
use crate::mcp::protocol::{
    decode_mcp_name_header, gzip_bytes, jsonrpc_error, jsonrpc_ok, server_info_json,
    supported_versions, CLASSIC_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSION,
};
use crate::tools::{EncodedFrame, ToolRegistry};
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, FromRequestParts, Path as AxumPath, Query, State, WebSocketUpgrade};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{any, get, post};
use axum::Router;
use bytes::Bytes;
use futures_util::{stream, StreamExt};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::broadcast;

const MAX_RPC_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_ADMIN_BODY_BYTES: usize = 16 * 1024;
const DYNAMIC_GZIP_MIN_BYTES: usize = 1024;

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

#[derive(Default)]
struct HealthCache(RwLock<Option<(u64, EncodedFrame)>>);

static HDR_ALLOW_ORIGIN: HeaderName = HeaderName::from_static("access-control-allow-origin");
static HDR_ALLOW_METHODS: HeaderName = HeaderName::from_static("access-control-allow-methods");
static HDR_ALLOW_HEADERS: HeaderName = HeaderName::from_static("access-control-allow-headers");
static HDR_EXPOSE_HEADERS: HeaderName = HeaderName::from_static("access-control-expose-headers");
static HDR_MAX_AGE: HeaderName = HeaderName::from_static("access-control-max-age");
static HDR_MCP_SESSION: HeaderName = HeaderName::from_static("mcp-session-id");

static VAL_STAR: HeaderValue = HeaderValue::from_static("*");
static VAL_CORS_METHODS: HeaderValue = HeaderValue::from_static("GET, POST, DELETE, OPTIONS");
static VAL_CORS_HEADERS: HeaderValue = HeaderValue::from_static(
    "Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, x-secret-key, X-HostMCP-Caller",
);
static VAL_EXPOSE_SESSION: HeaderValue = HeaderValue::from_static("Mcp-Session-Id");
static VAL_JSON_CT: HeaderValue = HeaderValue::from_static("application/json; charset=utf-8");
static VAL_GZIP: HeaderValue = HeaderValue::from_static("gzip");
static VAL_VARY_AE: HeaderValue = HeaderValue::from_static("accept-encoding");

fn insert_cors(headers: &mut HeaderMap) {
    headers.insert(HDR_ALLOW_ORIGIN.clone(), VAL_STAR.clone());
    headers.insert(HDR_ALLOW_METHODS.clone(), VAL_CORS_METHODS.clone());
    headers.insert(HDR_ALLOW_HEADERS.clone(), VAL_CORS_HEADERS.clone());
    headers.insert(HDR_EXPOSE_HEADERS.clone(), VAL_EXPOSE_SESSION.clone());
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains("gzip"))
}

pub fn build_router(state: AppState) -> Router {
    let mcp_path = state.config.snapshot().mcp_path.clone();
    let well_known_mcp = format!("/.well-known/oauth-protected-resource{mcp_path}");
    let health_cache = Arc::new(HealthCache::default());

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
        .route("/__local_admin/ping", get(handle_admin_ping))
        .route("/__local_admin/ui", get(handle_admin_ui))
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

    router.layer(Extension(health_cache)).with_state(state)
}

async fn handle_mcp_not_found() -> Response<Body> {
    json_response(StatusCode::NOT_FOUND, json!({ "ok": false, "error": "Not Found" }), &[])
}

fn bytes_json_response(
    status: StatusCode,
    body: Bytes,
    is_gzipped: bool,
    extra: &[(&str, String)],
    session_id: Option<&str>,
) -> Response<Body> {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    let hdrs = resp.headers_mut();
    hdrs.insert(header::CONTENT_TYPE, VAL_JSON_CT.clone());
    insert_cors(hdrs);
    if is_gzipped {
        hdrs.insert(header::CONTENT_ENCODING, VAL_GZIP.clone());
        hdrs.insert(header::VARY, VAL_VARY_AE.clone());
    }
    if let Some(sid) = session_id
        && let Ok(hv) = HeaderValue::from_str(sid)
    {
        hdrs.insert(HDR_MCP_SESSION.clone(), hv);
    }
    for (k, v) in extra {
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            hdrs.insert(hn, hv);
        }
    }
    resp
}

fn raw_json_response(status: StatusCode, body: Vec<u8>, extra: &[(&str, String)]) -> Response<Body> {
    bytes_json_response(status, Bytes::from(body), false, extra, None)
}

fn maybe_gzip_raw_response(
    req_headers: &HeaderMap,
    status: StatusCode,
    body: Vec<u8>,
    session_id: Option<&str>,
) -> Response<Body> {
    if body.len() >= DYNAMIC_GZIP_MIN_BYTES
        && accepts_gzip(req_headers)
        && let Some(gz) = gzip_bytes(&body)
    {
        return bytes_json_response(status, Bytes::from(gz), true, &[], session_id);
    }
    bytes_json_response(status, Bytes::from(body), false, &[], session_id)
}

fn json_response(status: StatusCode, payload: Value, extra: &[(&str, String)]) -> Response<Body> {
    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    raw_json_response(status, body, extra)
}

fn from_auth_spec(spec: HttpResponseSpec) -> Response<Body> {
    let status = StatusCode::from_u16(spec.status).unwrap_or(StatusCode::OK);
    let mut resp = Response::new(Body::from(spec.body));
    *resp.status_mut() = status;
    let hdrs = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(spec.content_type) {
        hdrs.insert(header::CONTENT_TYPE, ct);
    }
    insert_cors(hdrs);
    for (k, v) in spec.headers {
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
            hdrs.insert(hn, hv);
        }
    }
    resp
}

fn check_mode_guards_with(
    state: &AppState,
    st: &ConfigState,
    headers: &HeaderMap,
    peer: SocketAddr,
) -> Result<bool, Response<Body>> {
    let direct_loopback = state.auth.is_direct_loopback(headers, peer);
    if st.connection_mode == ConnectionMode::Local {
        let host_ok = state.auth.is_loopback_host_header_with(st, headers);
        let cross_site = state.auth.has_cross_site_origin_with(st, headers);
        if !direct_loopback || !host_ok || cross_site {
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::FORBIDDEN;
            return Err(resp);
        }
        let raw_tcp = false;
        Ok(!raw_tcp)
    } else {
        if direct_loopback
            && headers
                .get("sec-fetch-site")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("cross-site"))
        {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "Invalid origin" }),
                &[],
            ));
        }
        let raw_tcp = st.tunnel_mode == "frp_custom" && st.frp_proxy_type == "tcp";
        let trusted = !raw_tcp
            && direct_loopback
            && state.auth.is_loopback_host_header_with(st, headers)
            && !state.auth.has_cross_site_origin_with(st, headers);
        Ok(trusted)
    }
}

fn check_mode_guards(state: &AppState, headers: &HeaderMap, peer: SocketAddr) -> Option<Response<Body>> {
    let st = state.config.snapshot();
    check_mode_guards_with(state, &st, headers, peer).err()
}

fn parse_query_opt(uri: &Uri) -> Option<HashMap<String, String>> {
    let q = uri.query()?;
    if q.is_empty() {
        return None;
    }
    Some(url::form_urlencoded::parse(q.as_bytes()).into_owned().collect())
}

fn extract_mcp_session_id(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(&HDR_MCP_SESSION)?.to_str().ok()?.trim();
    if raw.is_empty() || raw.contains(['\r', '\n', '\0']) {
        return None;
    }
    Some(raw)
}

async fn handle_cors_options() -> Response<Body> {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::NO_CONTENT;
    insert_cors(resp.headers_mut());
    resp
}

async fn handle_health_options() -> Response<Body> {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::NO_CONTENT;
    let hdrs = resp.headers_mut();
    hdrs.insert(HDR_ALLOW_ORIGIN.clone(), VAL_STAR.clone());
    hdrs.insert(HDR_ALLOW_METHODS.clone(), HeaderValue::from_static("GET, OPTIONS"));
    hdrs.insert(
        HDR_ALLOW_HEADERS.clone(),
        HeaderValue::from_static("Cache-Control, Pragma, Accept, Content-Type"),
    );
    hdrs.insert(HDR_MAX_AGE.clone(), HeaderValue::from_static("86400"));
    resp
}

async fn handle_health(
    State(state): State<AppState>,
    Extension(cache): Extension<Arc<HealthCache>>,
    headers: HeaderMap,
) -> Response<Body> {
    let st = state.config.snapshot();
    let cfg_gen = st.config_generation;
    let frame = {
        let hit = cache.0.read().ok().and_then(|g| {
            g.as_ref().filter(|(cg, _)| *cg == cfg_gen).map(|(_, f)| f.clone())
        });
        if let Some(f) = hit {
            f
        } else {
            let payload = json!({
                "ok": true,
                "service": "hostmcp",
                "name": st.server_name,
                "deviceId": st.device_id,
                "version": st.version,
                "mcpPath": st.mcp_path,
                "quickTunnelProtected": st.quick_tunnel,
                "oauth": st.connection_mode != ConnectionMode::Local && !st.quick_tunnel,
            });
            let plain = Bytes::from(serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec()));
            let gzip = gzip_bytes(&plain).map(Bytes::from);
            let f = EncodedFrame { plain, gzip };
            if let Ok(mut g) = cache.0.write() {
                *g = Some((cfg_gen, f.clone()));
            }
            f
        }
    };
    if accepts_gzip(&headers)
        && let Some(gz) = frame.gzip
    {
        return bytes_json_response(StatusCode::OK, gz, true, &[], None);
    }
    bytes_json_response(StatusCode::OK, frame.plain, false, &[], None)
}

async fn handle_root(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
) -> Response<Body> {
    state.config.reload(false);
    let st = state.config.snapshot();
    let trusted_loopback = match check_mode_guards_with(&state, &st, &headers, peer) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let query_opt = parse_query_opt(&uri);
    if st.quick_tunnel
        && !state.auth.has_valid_secret_key_with(&st, &headers, query_opt.as_ref())
        && !trusted_loopback
    {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "A valid secret key is required in quick tunnel mode." }),
            &[],
        );
    }
    let ctx = state
        .auth
        .authenticate_request_with(&st, &headers, query_opt.as_ref(), trusted_loopback);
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
    if let Err(resp) = check_mode_guards_with(&state, &st, &headers, peer) {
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
    if let Err(resp) = check_mode_guards_with(&state, &st, &headers, peer) {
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
    if let Err(resp) = check_mode_guards_with(&state, &st, &headers, peer) {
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
    if let Err(resp) = check_mode_guards_with(&state, &st, &headers, peer) {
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
    if let Err(resp) = check_mode_guards_with(&state, &st, &headers, peer) {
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

async fn handle_admin_ui(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response<Body> {
    let st = state.config.snapshot();
    if !state.auth.is_direct_loopback(&headers, peer)
        || !state.auth.is_loopback_host_header_with(&st, &headers)
        || state.auth.has_cross_site_origin_with(&st, &headers)
    {
        return json_response(StatusCode::NOT_FOUND, json!({ "ok": false, "error": "Not Found" }), &[]);
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(
            header::HeaderName::from_static("content-security-policy"),
            header::HeaderValue::from_static("default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'"),
        )
        .header(
            header::HeaderName::from_static("x-frame-options"),
            header::HeaderValue::from_static("DENY"),
        )
        .header(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        )
        .body(Body::from(crate::core::dashboard_page::DASHBOARD_HTML))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

async fn handle_admin_ping(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response<Body> {
    if let Err(resp) = verify_local_admin(&state, &headers, &query, peer) {
        return resp;
    }
    json_response(
        StatusCode::OK,
        json!({ "ok": true, "pid": std::process::id() }),
        &[],
    )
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
    let admin_ctx = AuthContext::SecretKey {
        caller: crate::core::types::CallerInfo {
            id: "admin".into(),
            client_name: None,
            transport: None,
        },
    };
    let prev_hash = state.registry.tools_hash(&admin_ctx);
    let reloaded = state.config.reload(true);
    let relax_changed = parsed
        .get("relaxToolAnnotations")
        .and_then(|v| v.as_bool())
        .is_some_and(|b| state.config.set_relax_tool_annotations(b));
    let next_hash = state.registry.tools_hash(&admin_ctx);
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
            tokio::task::yield_now().await;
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

#[derive(Deserialize)]
struct RpcClientInfo<'a> {
    #[serde(default)]
    name: Option<&'a str>,
}

#[derive(Deserialize)]
struct RpcMeta<'a> {
    #[serde(rename = "io.modelcontextprotocol/protocolVersion", default)]
    protocol_version: Option<&'a str>,
    #[serde(rename = "io.modelcontextprotocol/clientCapabilities", default)]
    client_capabilities: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct RpcParams<'a> {
    #[serde(default)]
    name: Option<&'a str>,
    #[serde(default)]
    arguments: Option<&'a RawValue>,
    #[serde(rename = "protocolVersion", default)]
    protocol_version: Option<&'a str>,
    #[serde(rename = "clientInfo", default, borrow)]
    client_info: Option<RpcClientInfo<'a>>,
    #[serde(rename = "_meta", default, borrow)]
    meta: Option<RpcMeta<'a>>,
}

#[derive(Deserialize)]
struct RpcEnvelope<'a> {
    #[serde(default)]
    jsonrpc: Option<&'a str>,
    #[serde(default)]
    id: Option<&'a RawValue>,
    #[serde(default)]
    method: Option<&'a str>,
    #[serde(default, borrow)]
    params: Option<RpcParams<'a>>,
}

fn raw_id_is_string_or_number(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let b = trimmed.as_bytes()[0];
    b == b'"' || b == b'-' || b.is_ascii_digit()
}

fn splice_raw_ok_response(raw_id: &str, raw_result: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw_id.len() + raw_result.len() + 36);
    out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
    out.extend_from_slice(raw_id.as_bytes());
    out.extend_from_slice(b",\"result\":");
    out.extend_from_slice(raw_result);
    out.push(b'}');
    out
}

fn splice_modern_result(raw_result: &[u8], server_info_json: &str) -> Vec<u8> {
    let trimmed = raw_result
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|i| &raw_result[..=i])
        .unwrap_or(raw_result);
    if trimmed.len() >= 2 && trimmed[0] == b'{' && trimmed[trimmed.len() - 1] == b'}' {
        let mut out = Vec::with_capacity(trimmed.len() + server_info_json.len() + 96);
        out.extend_from_slice(&trimmed[..trimmed.len() - 1]);
        if trimmed.len() > 2 {
            out.push(b',');
        }
        out.extend_from_slice(b"\"_meta\":{\"io.modelcontextprotocol/serverInfo\":");
        out.extend_from_slice(server_info_json.as_bytes());
        out.extend_from_slice(b"},\"resultType\":\"complete\"}");
        return out;
    }
    raw_result.to_vec()
}

async fn handle_mcp(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
    body: Body,
) -> Response<Body> {
    if method == Method::OPTIONS {
        return handle_cors_options().await;
    }
    state.config.reload(false);
    let st = state.config.snapshot();
    let trusted_loopback = match check_mode_guards_with(&state, &st, &headers, peer) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let query_opt = parse_query_opt(&uri);
    if st.quick_tunnel
        && !state.auth.has_valid_secret_key_with(&st, &headers, query_opt.as_ref())
        && !trusted_loopback
    {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "A valid secret key is required in quick tunnel mode." }),
            &[],
        );
    }

    let auth_ctx = state
        .auth
        .authenticate_request_with(&st, &headers, query_opt.as_ref(), trusted_loopback);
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
            && state.auth.lookup_mcp_session(sid).is_some()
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
            if let Ok(hv) = HeaderValue::from_str(sid) {
                resp.headers_mut().insert(HDR_MCP_SESSION.clone(), hv);
            }
            resp.headers_mut().insert(HDR_ALLOW_ORIGIN.clone(), VAL_STAR.clone());
            resp.headers_mut().insert(HDR_EXPOSE_HEADERS.clone(), VAL_EXPOSE_SESSION.clone());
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
            state.auth.remove_mcp_session(sid);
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
    let Ok(env) = serde_json::from_slice::<RpcEnvelope<'_>>(&bytes) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(Value::Null, -32700, "Invalid request body", None),
            &[],
        );
    };

    let proto_hdr = headers.get("mcp-protocol-version").and_then(|v| v.to_str().ok());
    let method_hdr = headers.get("mcp-method").and_then(|v| v.to_str().ok());
    let meta_ver = env
        .params
        .as_ref()
        .and_then(|p| p.meta.as_ref())
        .and_then(|m| m.protocol_version);
    let rpc_method = env.method.unwrap_or("");
    let is_modern = meta_ver.is_some()
        || method_hdr.is_some()
        || proto_hdr == Some(MODERN_PROTOCOL_VERSION)
        || rpc_method == "server/discover";

    if is_modern {
        return handle_modern_rpc(&state, &st, &headers, &env, &auth_ctx, req_sid).await;
    }

    handle_classic_rpc(&state, &st, &headers, &env, &auth_ctx, req_sid).await
}

async fn handle_modern_rpc(
    state: &AppState,
    st: &ConfigState,
    headers: &HeaderMap,
    env: &RpcEnvelope<'_>,
    auth_ctx: &AuthContext,
    req_sid: Option<&str>,
) -> Response<Body> {
    let raw_id = env.id.map(|r| r.get()).unwrap_or("null");
    let id_val = || serde_json::from_str::<Value>(raw_id).unwrap_or(Value::Null);
    let method = env.method.unwrap_or("");
    let session_extra: Vec<(&str, String)> = req_sid
        .map(|s| vec![("mcp-session-id", s.to_string())])
        .unwrap_or_default();

    if env.jsonrpc != Some("2.0") || !raw_id_is_string_or_number(raw_id) || method.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(id_val(), -32600, "Invalid request", None),
            &session_extra,
        );
    }
    let meta = env.params.as_ref().and_then(|p| p.meta.as_ref());
    let version = meta.and_then(|m| m.protocol_version).unwrap_or("");
    let hdr_ver = headers.get("mcp-protocol-version").and_then(|v| v.to_str().ok()).unwrap_or("");
    let hdr_method = headers.get("mcp-method").and_then(|v| v.to_str().ok()).unwrap_or("");
    let hdr_name = headers
        .get("mcp-name")
        .and_then(|v| v.to_str().ok())
        .map(decode_mcp_name_header)
        .unwrap_or_default();
    let tool_name = env.params.as_ref().and_then(|p| p.name).unwrap_or("");

    if version.is_empty()
        || hdr_ver != version
        || hdr_method != method
        || (method == "tools/call" && (tool_name.is_empty() || hdr_name != tool_name))
    {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(id_val(), -32020, "Invalid request headers", None),
            &session_extra,
        );
    }
    if version != MODERN_PROTOCOL_VERSION {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(
                id_val(),
                -32022,
                "Unsupported protocol version",
                Some(json!({ "supported": supported_versions(), "requested": version })),
            ),
            &session_extra,
        );
    }
    let has_caps = meta
        .and_then(|m| m.client_capabilities)
        .is_some_and(|raw| raw.get().trim_start().starts_with('{'));
    if !has_caps {
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(id_val(), -32602, "Missing client capabilities", None),
            &session_extra,
        );
    }

    if method == "tools/list" {
        let want_gzip = accepts_gzip(headers);
        let frame = state.registry.tools_list_frame(auth_ctx, raw_id, true, want_gzip);
        if want_gzip && let Some(gz) = frame.gzip {
            return bytes_json_response(StatusCode::OK, gz, true, &[], req_sid);
        }
        return bytes_json_response(StatusCode::OK, frame.plain, false, &[], req_sid);
    }

    let srv_info = serde_json::to_string(&server_info_json(&st.server_name, &st.version))
        .unwrap_or_else(|_| "{}".into());

    match method {
        "server/discover" => {
            let mut result = json!({
                "supportedVersions": supported_versions(),
                "capabilities": { "tools": { "listChanged": true } },
                "instructions": state.registry.instructions(),
            });
            if let Some(obj) = result.as_object_mut() {
                obj.insert(
                    "_meta".into(),
                    json!({ "io.modelcontextprotocol/serverInfo": server_info_json(&st.server_name, &st.version) }),
                );
                obj.insert("resultType".into(), json!("complete"));
            }
            json_response(StatusCode::OK, jsonrpc_ok(id_val(), result), &session_extra)
        }
        "tools/call" => {
            let raw_args = env
                .params
                .as_ref()
                .and_then(|p| p.arguments)
                .map(|r| r.get())
                .unwrap_or("{}");
            let out = state.registry.call_tool_raw(tool_name, raw_args, auth_ctx).await;
            let modern_result = splice_modern_result(&out.result_json, &srv_info);
            let body = splice_raw_ok_response(raw_id, &modern_result);
            maybe_gzip_raw_response(headers, StatusCode::OK, body, req_sid)
        }
        _ => json_response(
            StatusCode::OK,
            jsonrpc_error(id_val(), -32601, "Method not found", None),
            &session_extra,
        ),
    }
}

async fn handle_classic_rpc(
    state: &AppState,
    st: &ConfigState,
    headers: &HeaderMap,
    env: &RpcEnvelope<'_>,
    auth_ctx: &AuthContext,
    req_sid: Option<&str>,
) -> Response<Body> {
    let method = env.method.unwrap_or("");
    if env.jsonrpc != Some("2.0") || method.is_empty() {
        let extra: Vec<(&str, String)> = req_sid
            .map(|s| vec![("mcp-session-id", s.to_string())])
            .unwrap_or_default();
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(Value::Null, -32600, "Invalid Request", None),
            &extra,
        );
    }
    let Some(id_raw) = env.id else {
        if method.starts_with("notifications/") {
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::ACCEPTED;
            let hdrs = resp.headers_mut();
            insert_cors(hdrs);
            if let Some(sid) = req_sid
                && let Ok(hv) = HeaderValue::from_str(sid)
            {
                hdrs.insert(HDR_MCP_SESSION.clone(), hv);
            }
            return resp;
        }
        let extra: Vec<(&str, String)> = req_sid
            .map(|s| vec![("mcp-session-id", s.to_string())])
            .unwrap_or_default();
        return json_response(
            StatusCode::BAD_REQUEST,
            jsonrpc_error(Value::Null, -32600, "Missing id", None),
            &extra,
        );
    };
    let raw_id = id_raw.get();

    match method {
        "initialize" => {
            let requested = env
                .params
                .as_ref()
                .and_then(|p| p.protocol_version)
                .unwrap_or("");
            let proto = if CLASSIC_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                CLASSIC_PROTOCOL_VERSIONS[0]
            };
            let client_name = env
                .params
                .as_ref()
                .and_then(|p| p.client_info.as_ref())
                .and_then(|c| c.name)
                .unwrap_or("mcp-client");
            let sid = state.auth.register_mcp_session(client_name, auth_ctx.kind_str());
            let result = json!({
                "protocolVersion": proto,
                "capabilities": { "tools": { "listChanged": true } },
                "serverInfo": server_info_json(&st.server_name, &st.version),
                "instructions": state.registry.instructions(),
            });
            let result_bytes = serde_json::to_vec(&result).unwrap_or_else(|_| b"{}".to_vec());
            let body = splice_raw_ok_response(raw_id, &result_bytes);
            bytes_json_response(StatusCode::OK, Bytes::from(body), false, &[], Some(&sid))
        }
        "ping" => {
            let body = splice_raw_ok_response(raw_id, b"{}");
            bytes_json_response(StatusCode::OK, Bytes::from(body), false, &[], req_sid)
        }
        "tools/list" => {
            let want_gzip = accepts_gzip(headers);
            let frame = state.registry.tools_list_frame(auth_ctx, raw_id, false, want_gzip);
            if want_gzip && let Some(gz) = frame.gzip {
                return bytes_json_response(StatusCode::OK, gz, true, &[], req_sid);
            }
            bytes_json_response(StatusCode::OK, frame.plain, false, &[], req_sid)
        }
        "tools/call" => {
            let tool_name = env.params.as_ref().and_then(|p| p.name).unwrap_or("");
            let raw_args = env
                .params
                .as_ref()
                .and_then(|p| p.arguments)
                .map(|r| r.get())
                .unwrap_or("{}");
            let out = state.registry.call_tool_raw(tool_name, raw_args, auth_ctx).await;
            let body = splice_raw_ok_response(raw_id, &out.result_json);
            maybe_gzip_raw_response(headers, StatusCode::OK, body, req_sid)
        }
        _ => {
            let id_val = serde_json::from_str::<Value>(raw_id).unwrap_or(Value::Null);
            let extra: Vec<(&str, String)> = req_sid
                .map(|s| vec![("mcp-session-id", s.to_string())])
                .unwrap_or_default();
            json_response(
                StatusCode::OK,
                jsonrpc_error(id_val, -32601, "Method not found", None),
                &extra,
            )
        }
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
