use crate::core::auth::safe_equal;
use crate::core::config::RuntimeConfig;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, Uri};
use base64::engine::general_purpose::STANDARD as B64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Notify};
use url::Url;

const MAX_TUNNELS: usize = 8;
const DEFAULT_TTL_MINUTES: u64 = 30;
const MAX_TTL_MINUTES: u64 = 120;
const MAX_RELAY_BODY_BYTES: usize = 10 * 1024 * 1024;
const RELAY_REQUEST_TIMEOUT_MS: u64 = 30_000;
const RELAY_POLL_TIMEOUT_MS: u64 = 25_000;
const RELAY_POLL_GRACE_MS: u64 = 10_000;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelEntryInfo {
    pub token: String,
    pub mode: String,
    pub label: String,
    pub path_prefix: String,
    pub url: String,
    pub created_at: String,
    pub expires_at: String,
    pub ttl_minutes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_http_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayHttpResponse {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub id: String,
    #[serde(default = "default_status_200")]
    pub status: u16,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body_base64: String,
}

fn default_status_200() -> u16 {
    200
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RelayHttpRequest {
    #[serde(rename = "type")]
    msg_type: &'static str,
    id: String,
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body_base64: String,
}

struct TunnelEntry {
    token: String,
    mode: String,
    port: Option<u16>,
    relay_key: String,
    label: String,
    ttl_minutes: u64,
    created_at_ms: u64,
    expires_at_ms: u64,
    secret_key: String,
    ws_tx: Option<mpsc::UnboundedSender<String>>,
    request_queue: VecDeque<RelayHttpRequest>,
    poll_notify: Arc<Notify>,
    active_pollers: usize,
    last_poll_at_ms: u64,
    pending: HashMap<String, oneshot::Sender<RelayHttpResponse>>,
    req_seq: u64,
}

impl TunnelEntry {
    fn is_reverse_connected(&self, now_ms: u64) -> bool {
        self.ws_tx.as_ref().is_some_and(|tx| !tx.is_closed())
            || self.active_pollers > 0
            || (self.last_poll_at_ms > 0 && now_ms.saturating_sub(self.last_poll_at_ms) <= RELAY_POLL_GRACE_MS)
    }

    fn teardown(&mut self) {
        self.ws_tx = None;
        self.request_queue.clear();
        self.pending.clear();
        self.poll_notify.notify_waiters();
    }
}

#[derive(Clone)]
pub struct PortProxy {
    config: RuntimeConfig,
    tunnels: Arc<Mutex<HashMap<String, TunnelEntry>>>,
    http_client: Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn iso_from_ms(ms: u64) -> String {
    DateTime::<Utc>::from(UNIX_EPOCH + Duration::from_millis(ms)).to_rfc3339()
}

fn random_b64(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn rewrite_location(loc: &str, token: &str, port: Option<u16>) -> String {
    let prefix = format!("/p/{token}");
    if loc.starts_with(&format!("{prefix}/")) || loc == prefix {
        return loc.to_string();
    }
    if loc.starts_with('/') && !loc.starts_with("//") {
        return format!("{prefix}{loc}");
    }
    if let Some(p) = port
        && let Ok(u) = Url::parse(loc)
        && matches!(u.host_str(), Some("127.0.0.1" | "localhost"))
        && u.port_or_known_default() == Some(p)
    {
        let mut out = format!("{prefix}{}", u.path());
        if let Some(q) = u.query() {
            out.push('?');
            out.push_str(q);
        }
        if let Some(f) = u.fragment() {
            out.push('#');
            out.push_str(f);
        }
        return out;
    }
    loc.to_string()
}

impl PortProxy {
    pub fn new(config: RuntimeConfig) -> Self {
        let http_client = Client::builder(TokioExecutor::new()).build_http();
        let proxy = Self {
            config: config.clone(),
            tunnels: Arc::new(Mutex::new(HashMap::new())),
            http_client,
        };
        let p_clone = proxy.clone();
        let mut rx = config.subscribe_secret_rotation();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                while rx.recv().await.is_ok() {
                    p_clone.revoke_stale_secret_tunnels();
                }
            });
        }
        proxy
    }

    fn resolve_origin(&self) -> String {
        let st = self.config.snapshot();
        if st.connection_mode != crate::core::types::ConnectionMode::Local
            && !st.public_mcp_url.is_empty()
            && let Ok(u) = Url::parse(&st.public_mcp_url)
        {
            return u.origin().ascii_serialization();
        }
        format!("http://127.0.0.1:{}", st.port)
    }

    fn format_entry(&self, entry: &TunnelEntry, include_secret: bool, now: u64) -> TunnelEntryInfo {
        let origin = self.resolve_origin();
        let ws_origin = if let Some(rest) = origin.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = origin.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            origin.clone()
        };
        let is_rev = entry.mode == "reverse";
        TunnelEntryInfo {
            token: entry.token.clone(),
            mode: entry.mode.clone(),
            label: entry.label.clone(),
            path_prefix: format!("/p/{}/", entry.token),
            url: format!("{origin}/p/{}/", entry.token),
            created_at: iso_from_ms(entry.created_at_ms),
            expires_at: iso_from_ms(entry.expires_at_ms),
            ttl_minutes: entry.ttl_minutes,
            port: if is_rev { None } else { entry.port },
            local_target: if is_rev {
                None
            } else {
                entry.port.map(|p| format!("http://127.0.0.1:{p}"))
            },
            connected: if is_rev {
                Some(entry.is_reverse_connected(now))
            } else {
                None
            },
            relay_url: if is_rev && include_secret {
                Some(format!(
                    "{ws_origin}/r/{}?key={}",
                    entry.token,
                    percent_encoding::utf8_percent_encode(&entry.relay_key, percent_encoding::NON_ALPHANUMERIC)
                ))
            } else {
                None
            },
            relay_http_url: if is_rev && include_secret {
                Some(format!(
                    "{origin}/r/{}?key={}",
                    entry.token,
                    percent_encoding::utf8_percent_encode(&entry.relay_key, percent_encoding::NON_ALPHANUMERIC)
                ))
            } else {
                None
            },
            relay_key: if is_rev && include_secret {
                Some(entry.relay_key.clone())
            } else {
                None
            },
        }
    }

    fn revoke_stale_secret_tunnels(&self) {
        let st = self.config.snapshot();
        if st.connection_mode == crate::core::types::ConnectionMode::Local {
            return;
        }
        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        guard.retain(|_, entry| {
            if entry.secret_key != st.secret_key {
                entry.teardown();
                false
            } else {
                true
            }
        });
    }

    fn prune_locked(&self, guard: &mut HashMap<String, TunnelEntry>, now: u64) {
        let st = self.config.snapshot();
        let enforce_secret = st.connection_mode != crate::core::types::ConnectionMode::Local;
        guard.retain(|_, entry| {
            if entry.expires_at_ms <= now || (enforce_secret && entry.secret_key != st.secret_key) {
                entry.teardown();
                false
            } else {
                true
            }
        });
    }

    pub fn open(
        &self,
        mode: &str,
        port: Option<u16>,
        ttl_minutes: Option<u64>,
        label: Option<&str>,
    ) -> Result<(TunnelEntryInfo, bool, usize), String> {
        let clean_mode = mode.trim().to_ascii_lowercase();
        if clean_mode != "local" && clean_mode != "reverse" {
            return Err("mode must be 'local' or 'reverse'.".into());
        }
        let ttl = ttl_minutes.unwrap_or(DEFAULT_TTL_MINUTES).clamp(1, MAX_TTL_MINUTES);
        let clean_label: String = label.unwrap_or("").trim().chars().take(60).collect();
        let now = now_ms();
        let st = self.config.snapshot();
        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        self.prune_locked(&mut guard, now);

        if clean_mode == "reverse" {
            if guard.len() >= MAX_TUNNELS {
                return Err(format!("Maximum {MAX_TUNNELS} concurrent port tunnels reached."));
            }
            let token = random_b64(12);
            let relay_key = random_b64(18);
            let entry = TunnelEntry {
                token: token.clone(),
                mode: "reverse".into(),
                port: None,
                relay_key,
                label: clean_label,
                ttl_minutes: ttl,
                created_at_ms: now,
                expires_at_ms: now + ttl * 60_000,
                secret_key: st.secret_key,
                ws_tx: None,
                request_queue: VecDeque::new(),
                poll_notify: Arc::new(Notify::new()),
                active_pollers: 0,
                last_poll_at_ms: 0,
                pending: HashMap::new(),
                req_seq: 0,
            };
            let info = self.format_entry(&entry, true, now);
            guard.insert(token, entry);
            return Ok((info, false, guard.len()));
        }

        let Some(p) = port else {
            return Err("port is required when mode='local'.".into());
        };
        if p == 0 {
            return Err("Port must be between 1 and 65535.".into());
        }
        if p == st.port {
            return Err("Refusing to proxy HostMCP's own control port.".into());
        }
        for entry in guard.values_mut() {
            if entry.mode == "local" && entry.port == Some(p) {
                entry.ttl_minutes = ttl;
                entry.expires_at_ms = now + ttl * 60_000;
                entry.secret_key = st.secret_key.clone();
                if !clean_label.is_empty() {
                    entry.label = clean_label;
                }
                let info = self.format_entry(entry, false, now);
                return Ok((info, true, guard.len()));
            }
        }
        if guard.len() >= MAX_TUNNELS {
            return Err(format!("Maximum {MAX_TUNNELS} concurrent port tunnels reached."));
        }
        let token = random_b64(12);
        let entry = TunnelEntry {
            token: token.clone(),
            mode: "local".into(),
            port: Some(p),
            relay_key: String::new(),
            label: clean_label,
            ttl_minutes: ttl,
            created_at_ms: now,
            expires_at_ms: now + ttl * 60_000,
            secret_key: st.secret_key,
            ws_tx: None,
            request_queue: VecDeque::new(),
            poll_notify: Arc::new(Notify::new()),
            active_pollers: 0,
            last_poll_at_ms: 0,
            pending: HashMap::new(),
            req_seq: 0,
        };
        let info = self.format_entry(&entry, false, now);
        guard.insert(token, entry);
        Ok((info, false, guard.len()))
    }

    pub fn list(&self) -> Vec<TunnelEntryInfo> {
        let now = now_ms();
        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        self.prune_locked(&mut guard, now);
        guard.values().map(|e| self.format_entry(e, false, now)).collect()
    }

    pub fn close(&self, token: Option<&str>, port: Option<u16>) -> (Vec<TunnelEntryInfo>, usize) {
        let now = now_ms();
        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        self.prune_locked(&mut guard, now);
        let mut removed = Vec::new();
        if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(mut entry) = guard.remove(tok) {
                entry.teardown();
                removed.push(self.format_entry(&entry, false, now));
            }
        } else if let Some(p) = port {
            let keys: Vec<String> = guard
                .iter()
                .filter(|(_, e)| e.mode == "local" && e.port == Some(p))
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                if let Some(mut entry) = guard.remove(&k) {
                    entry.teardown();
                    removed.push(self.format_entry(&entry, false, now));
                }
            }
        } else {
            let keys: Vec<String> = guard.keys().cloned().collect();
            for k in keys {
                if let Some(mut entry) = guard.remove(&k) {
                    entry.teardown();
                    removed.push(self.format_entry(&entry, false, now));
                }
            }
        }
        (removed, guard.len())
    }

    pub fn dispose(&self) {
        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        for entry in guard.values_mut() {
            entry.teardown();
        }
        guard.clear();
    }

    pub fn lookup_local_port(&self, token: &str) -> Option<u16> {
        let now = now_ms();
        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        self.prune_locked(&mut guard, now);
        let entry = guard.get(token)?;
        if entry.mode == "local" {
            entry.port
        } else {
            None
        }
    }

    pub async fn handle_preview_http(
        &self,
        token: &str,
        subpath: &str,
        method: Method,
        uri: &Uri,
        headers: &HeaderMap,
        body_bytes: Bytes,
    ) -> Response<Body> {
        let (mode, local_port) = {
            let now = now_ms();
            let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
            self.prune_locked(&mut guard, now);
            let Some(entry) = guard.get(token) else {
                return plain_resp(StatusCode::NOT_FOUND, "Preview tunnel not found or expired.");
            };
            (entry.mode.clone(), entry.port)
        };

        let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
        let target_path = format!("{}{query}", if subpath.is_empty() { "/" } else { subpath });

        if mode == "reverse" {
            return self
                .handle_reverse_http(token, method, &target_path, headers, body_bytes)
                .await;
        }

        let Some(port) = local_port else {
            return plain_resp(StatusCode::BAD_GATEWAY, "Invalid local tunnel.");
        };
        let Ok(target_uri) = format!("http://127.0.0.1:{port}{target_path}").parse::<Uri>() else {
            return plain_resp(StatusCode::BAD_REQUEST, "Invalid preview URI.");
        };

        let mut req_builder = hyper::Request::builder().method(method).uri(target_uri);
        for (k, v) in headers {
            let lower = k.as_str().to_ascii_lowercase();
            if HOP_BY_HOP.contains(&lower.as_str()) || lower == "host" || lower == "x-secret-key" {
                continue;
            }
            req_builder = req_builder.header(k, v);
        }
        req_builder = req_builder
            .header("host", format!("127.0.0.1:{port}"))
            .header("x-forwarded-prefix", format!("/p/{token}"));
        let Ok(upstream_req) = req_builder.body(Full::new(body_bytes)) else {
            return plain_resp(StatusCode::INTERNAL_SERVER_ERROR, "Failed to build proxy request.");
        };

        match self.http_client.request(upstream_req).await {
            Ok(upstream_res) => {
                let status = upstream_res.status();
                let res_headers = upstream_res.headers().clone();
                let body = match upstream_res.into_body().collect().await {
                    Ok(c) => c.to_bytes(),
                    Err(err) => {
                        return plain_resp(StatusCode::BAD_GATEWAY, &format!("Upstream read error: {err}"));
                    }
                };
                let mut builder = Response::builder().status(status);
                for (k, v) in &res_headers {
                    let lower = k.as_str().to_ascii_lowercase();
                    if HOP_BY_HOP.contains(&lower.as_str()) || lower == "content-length" {
                        continue;
                    }
                    if lower == "location"
                        && let Ok(loc) = v.to_str()
                    {
                        let rewritten = rewrite_location(loc, token, Some(port));
                        if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                            builder = builder.header(k, hv);
                            continue;
                        }
                    }
                    builder = builder.header(k, v);
                }
                builder = builder.header("x-robots-tag", "noindex, nofollow");
                builder.body(Body::from(body)).unwrap_or_else(|_| {
                    plain_resp(StatusCode::INTERNAL_SERVER_ERROR, "Failed to build response.")
                })
            }
            Err(err) => plain_resp(
                StatusCode::BAD_GATEWAY,
                &format!("Upstream 127.0.0.1:{port} unreachable: {err}"),
            ),
        }
    }

    async fn handle_reverse_http(
        &self,
        token: &str,
        method: Method,
        target_path: &str,
        headers: &HeaderMap,
        body_bytes: Bytes,
    ) -> Response<Body> {
        if body_bytes.len() > MAX_RELAY_BODY_BYTES {
            return plain_resp(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large.");
        }
        let mut fwd_headers = HashMap::new();
        for (k, v) in headers {
            let lower = k.as_str().to_ascii_lowercase();
            if HOP_BY_HOP.contains(&lower.as_str()) || lower == "host" || lower == "x-secret-key" {
                continue;
            }
            if let Ok(val) = v.to_str() {
                fwd_headers.insert(lower, val.to_string());
            }
        }
        fwd_headers.insert("x-forwarded-prefix".into(), format!("/p/{token}"));

        let rx = {
            let now = now_ms();
            let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
            let Some(entry) = guard.get_mut(token) else {
                return plain_resp(StatusCode::NOT_FOUND, "Reverse tunnel not found or expired.");
            };
            if !entry.is_reverse_connected(now) {
                return plain_resp(StatusCode::BAD_GATEWAY, "Reverse tunnel client is not connected.");
            }
            entry.req_seq += 1;
            let id = entry.req_seq.to_string();
            let req_msg = RelayHttpRequest {
                msg_type: "http_req",
                id: id.clone(),
                method: method.to_string(),
                path: target_path.to_string(),
                headers: fwd_headers,
                body_base64: if body_bytes.is_empty() {
                    String::new()
                } else {
                    B64.encode(&body_bytes)
                },
            };
            let (tx, rx) = oneshot::channel();
            entry.pending.insert(id, tx);
            if let Some(ws_tx) = &entry.ws_tx
                && let Ok(text) = serde_json::to_string(&req_msg)
                && ws_tx.send(text).is_ok()
            {
                // sent over WebSocket
            } else {
                entry.request_queue.push_back(req_msg);
                entry.poll_notify.notify_one();
            }
            rx
        };

        let msg = match tokio::time::timeout(Duration::from_millis(RELAY_REQUEST_TIMEOUT_MS), rx).await {
            Ok(Ok(m)) => m,
            _ => {
                let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
                if let Some(entry) = guard.get_mut(token) {
                    entry.pending.retain(|_, ch| !ch.is_closed());
                }
                return plain_resp(StatusCode::BAD_GATEWAY, "Reverse tunnel upstream timeout.");
            }
        };

        let body = if msg.body_base64.is_empty() {
            Vec::new()
        } else {
            B64.decode(&msg.body_base64).unwrap_or_default()
        };
        let status = StatusCode::from_u16(msg.status).unwrap_or(StatusCode::OK);
        let mut builder = Response::builder().status(status);
        for (k, v) in &msg.headers {
            let lower = k.to_ascii_lowercase();
            if HOP_BY_HOP.contains(&lower.as_str()) || lower == "content-length" {
                continue;
            }
            let final_val = if lower == "location" {
                rewrite_location(v, token, None)
            } else {
                v.clone()
            };
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(lower.as_bytes()), HeaderValue::from_str(&final_val)) {
                builder = builder.header(hn, hv);
            }
        }
        builder = builder.header("x-robots-tag", "noindex, nofollow");
        builder.body(Body::from(body)).unwrap_or_else(|_| {
            plain_resp(StatusCode::INTERNAL_SERVER_ERROR, "Failed to build relay response.")
        })
    }

    pub async fn handle_relay_poll(&self, token: &str, provided_key: &str) -> Response<Body> {
        let notify = {
            let now = now_ms();
            let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
            self.prune_locked(&mut guard, now);
            let Some(entry) = guard.get_mut(token) else {
                return json_resp(StatusCode::NOT_FOUND, serde_json::json!({ "ok": false, "error": "Reverse tunnel not found or expired." }));
            };
            if entry.mode != "reverse" || !safe_equal(provided_key, &entry.relay_key) {
                return json_resp(StatusCode::FORBIDDEN, serde_json::json!({ "ok": false, "error": "Invalid relay key." }));
            }
            entry.last_poll_at_ms = now;
            if let Some(next_req) = entry.request_queue.pop_front() {
                return json_resp(StatusCode::OK, serde_json::to_value(next_req).unwrap_or_default());
            }
            entry.active_pollers += 1;
            entry.poll_notify.clone()
        };

        let waited = tokio::time::timeout(
            Duration::from_millis(RELAY_POLL_TIMEOUT_MS),
            notify.notified(),
        )
        .await;

        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        let Some(entry) = guard.get_mut(token) else {
            return json_resp(StatusCode::GONE, serde_json::json!({ "ok": false, "error": "Reverse tunnel closed." }));
        };
        entry.active_pollers = entry.active_pollers.saturating_sub(1);
        entry.last_poll_at_ms = now_ms();
        if waited.is_ok()
            && let Some(next_req) = entry.request_queue.pop_front()
        {
            return json_resp(StatusCode::OK, serde_json::to_value(next_req).unwrap_or_default());
        }
        Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header("cache-control", "no-store")
            .body(Body::empty())
            .unwrap()
    }

    pub fn handle_relay_response(&self, token: &str, provided_key: &str, raw_body: &str) -> Response<Body> {
        let now = now_ms();
        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        self.prune_locked(&mut guard, now);
        let Some(entry) = guard.get_mut(token) else {
            return json_resp(StatusCode::NOT_FOUND, serde_json::json!({ "ok": false, "error": "Reverse tunnel not found or expired." }));
        };
        if entry.mode != "reverse" || !safe_equal(provided_key, &entry.relay_key) {
            return json_resp(StatusCode::FORBIDDEN, serde_json::json!({ "ok": false, "error": "Invalid relay key." }));
        }
        entry.last_poll_at_ms = now;
        let Ok(msg) = serde_json::from_str::<RelayHttpResponse>(raw_body) else {
            return json_resp(StatusCode::BAD_REQUEST, serde_json::json!({ "ok": false, "error": "Invalid relay payload." }));
        };
        if msg.msg_type == "http_res"
            && let Some(tx) = entry.pending.remove(&msg.id)
        {
            let _ = tx.send(msg);
        }
        json_resp(StatusCode::OK, serde_json::json!({ "ok": true }))
    }

    pub fn verify_reverse_key(&self, token: &str, provided_key: &str) -> Result<(), (StatusCode, &'static str)> {
        let now = now_ms();
        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        self.prune_locked(&mut guard, now);
        let Some(entry) = guard.get(token) else {
            return Err((StatusCode::NOT_FOUND, "Reverse tunnel not found or expired."));
        };
        if entry.mode != "reverse" {
            return Err((StatusCode::NOT_FOUND, "Reverse tunnel not found."));
        }
        if !safe_equal(provided_key, &entry.relay_key) {
            return Err((StatusCode::FORBIDDEN, "Invalid relay key."));
        }
        Ok(())
    }

    pub async fn handle_reverse_ws(&self, token: String, socket: WebSocket) {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let ready = serde_json::json!({
            "type": "ready",
            "token": token,
            "pathPrefix": format!("/p/{token}/"),
        })
        .to_string();
        let _ = tx.send(ready);
        {
            let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
            if let Some(entry) = guard.get_mut(&token) {
                entry.ws_tx = Some(tx);
            } else {
                return;
            }
        }

        let (mut ws_sender, mut ws_receiver) = socket.split();
        let send_task = tokio::spawn(async move {
            while let Some(text) = rx.recv().await {
                if ws_sender.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
        });

        while let Some(Ok(msg)) = ws_receiver.next().await {
            if let Message::Text(text) = msg
                && let Ok(parsed) = serde_json::from_str::<RelayHttpResponse>(&text)
                && parsed.msg_type == "http_res"
            {
                let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
                if let Some(entry) = guard.get_mut(&token)
                    && let Some(waiter) = entry.pending.remove(&parsed.id)
                {
                    let _ = waiter.send(parsed);
                }
            }
        }

        send_task.abort();
        let mut guard = self.tunnels.lock().expect("port proxy lock poisoned");
        if let Some(entry) = guard.get_mut(&token) {
            entry.ws_tx = None;
            entry.pending.clear();
        }
    }

    pub async fn tunnel_local_tcp(port: u16, ws: WebSocket) {
        let Ok(mut tcp) = TcpStream::connect(("127.0.0.1", port)).await else {
            return;
        };
        let (mut tcp_r, mut tcp_w) = tcp.split();
        let (mut ws_tx, mut ws_rx) = ws.split();
        tokio::select! {
            _ = async {
                while let Some(Ok(msg)) = ws_rx.next().await {
                    match msg {
                        Message::Binary(b) => {
                            if tokio::io::AsyncWriteExt::write_all(&mut tcp_w, &b).await.is_err() { break; }
                        }
                        Message::Text(t) => {
                            if tokio::io::AsyncWriteExt::write_all(&mut tcp_w, t.as_bytes()).await.is_err() { break; }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            } => {},
            _ = async {
                let mut buf = vec![0u8; 8192];
                loop {
                    match tokio::io::AsyncReadExt::read(&mut tcp_r, &mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if ws_tx.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() { break; }
                        }
                    }
                }
            } => {},
        };
    }
}

fn plain_resp(status: StatusCode, text: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("x-robots-tag", "noindex, nofollow")
        .body(Body::from(text.to_string()))
        .unwrap()
}

fn json_resp(status: StatusCode, val: serde_json::Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .body(Body::from(val.to_string()))
        .unwrap()
}
