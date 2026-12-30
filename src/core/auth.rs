use crate::core::auth_page::{render_auth_page_html, AuthPageParams};
use crate::core::config::RuntimeConfig;
use crate::core::logging::{read_json_file, write_json_atomic};
use crate::core::types::{AuthContext, CallerInfo, CliLang, ConnectionMode, OAuthScope};
use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

const MAX_OAUTH_CLIENTS: usize = 128;
const MAX_OAUTH_GRANTS: usize = 256;
const MAX_USED_CODES: usize = 512;
const MAX_MCP_SESSIONS: usize = 512;
const REGISTER_WINDOW_MS: u64 = 60_000;
const MAX_REGISTRATIONS_PER_WINDOW: usize = 20;
const PENDING_CLIENT_TTL_MS: u64 = 30 * 60 * 1000;
const AUTH_CODE_TTL_MS: u64 = 5 * 60 * 1000;
const MCP_SESSION_TTL_MS: u64 = 24 * 60 * 60 * 1000;
const CSRF_BUCKET_MS: u64 = 10 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_expires_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientsFile {
    clients: Vec<OAuthClientRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthGrantRecord {
    pub grant_id: String,
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub scope: String,
    pub auth_method: String,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub revoked_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantsFile {
    #[serde(default)]
    revoked_before_ms: u64,
    grants: Vec<OAuthGrantRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UsedCodesFile {
    codes: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSessionRecord {
    pub session_id: String,
    pub client_name: String,
    pub auth_kind: String,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionsFile {
    sessions: Vec<McpSessionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StatelessCodePayload {
    k: String,
    c: String,
    r: String,
    h: String,
    m: String,
    s: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    g: String,
    i: u64,
    e: u64,
    af: String,
    n: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StatelessTokenPayload {
    k: String,
    c: String,
    s: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    g: String,
    i: u64,
    e: u64,
    n: String,
}

#[derive(Debug, Default)]
struct AuthInner {
    clients: BTreeMap<String, OAuthClientRecord>,
    grants: BTreeMap<String, OAuthGrantRecord>,
    used_codes: BTreeMap<String, u64>,
    sessions: BTreeMap<String, McpSessionRecord>,
    revoked_before_ms: u64,
    reg_window_start: u64,
    reg_count: usize,
    csrf_secret_seed: String,
}

enum SessionsPersistMsg {
    Dirty,
}

struct SessionsWriterHandle {
    tx: Option<std::sync::mpsc::Sender<SessionsPersistMsg>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for SessionsWriterHandle {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn persist_sessions_snapshot(config: &RuntimeConfig, inner: &Arc<Mutex<AuthInner>>) {
    let path = config.snapshot().artifact_dir.join("mcp-sessions.json");
    let snapshot = {
        let Ok(guard) = inner.lock() else { return };
        guard.sessions.values().cloned().collect::<Vec<_>>()
    };
    if snapshot.is_empty() && !path.exists() {
        return;
    }
    let _ = write_json_atomic(&path, &SessionsFile { sessions: snapshot });
}

fn sessions_writer_loop(
    config: RuntimeConfig,
    inner: Arc<Mutex<AuthInner>>,
    rx: std::sync::mpsc::Receiver<SessionsPersistMsg>,
) {
    while let Ok(SessionsPersistMsg::Dirty) = rx.recv() {
        // Coalesce rapid initialize/remove bursts before flushing to disk.
        let mut flush_now = false;
        loop {
            match rx.recv_timeout(std::time::Duration::from_millis(100)) {
                Ok(SessionsPersistMsg::Dirty) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    flush_now = true;
                    break;
                }
            }
        }
        persist_sessions_snapshot(&config, &inner);
        if flush_now {
            break;
        }
    }
}

#[derive(Clone)]
pub struct AuthService {
    config: RuntimeConfig,
    inner: Arc<Mutex<AuthInner>>,
    sessions_writer: Arc<OnceLock<SessionsWriterHandle>>,
}

#[derive(Debug)]
pub struct AuthError {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AuthError {}

#[derive(Debug)]
pub struct HttpResponseSpec {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponseSpec {
    fn json(status: u16, value: serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            headers: Vec::new(),
            body: serde_json::to_string(&value).unwrap_or_else(|_| "{}".into()),
        }
    }

    fn json_with_headers(status: u16, value: serde_json::Value, headers: Vec<(String, String)>) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            headers,
            body: serde_json::to_string(&value).unwrap_or_else(|_| "{}".into()),
        }
    }

    fn html(status: u16, html: String) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            headers: vec![
                ("cache-control".into(), "no-store".into()),
                ("pragma".into(), "no-cache".into()),
                ("x-frame-options".into(), "DENY".into()),
                ("referrer-policy".into(), "same-origin".into()),
            ],
            body: html,
        }
    }

    fn redirect(location: String) -> Self {
        Self {
            status: 302,
            content_type: "text/plain; charset=utf-8",
            headers: vec![
                ("location".into(), location),
                ("cache-control".into(), "no-store".into()),
                ("referrer-policy".into(), "no-referrer".into()),
            ],
            body: String::new(),
        }
    }
}

pub fn safe_equal(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn extract_secret_key_from_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    parsed
        .query_pairs()
        .find(|(k, _)| k == "secret-key")
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn pkce_challenge(verifier: &str) -> String {
    let mut h = Sha256::new();
    h.update(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(h.finalize())
}

fn random_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn signing_key(kind: &str, secret_key: &str, control_pin: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(format!("hostmcp-oauth-{kind}:").as_bytes());
    h.update(secret_key.as_bytes());
    h.update([0u8]);
    h.update(control_pin.as_bytes());
    h.finalize().to_vec()
}

fn hmac_sign(key: &[u8], data: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key accepts any length");
    mac.update(data.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

fn is_valid_redirect_uri(uri: &str) -> bool {
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    if parsed.fragment().is_some() || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.scheme() {
        "https" => parsed.host_str().is_some(),
        "http" => matches!(
            parsed.host_str(),
            Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
        ),
        _ => false,
    }
}

fn is_valid_pkce_challenge(ch: &str) -> bool {
    ch.len() == 43
        && ch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl AuthService {
    pub fn new(config: RuntimeConfig) -> Self {
        let mut inner = AuthInner {
            csrf_secret_seed: random_token(24),
            ..AuthInner::default()
        };
        let st = config.snapshot();
        let is_stdio = st.tunnel_mode == "stdio";
        let load_oauth = !is_stdio && st.connection_mode != ConnectionMode::Local;
        let artifact_dir = st.artifact_dir.clone();
        if load_oauth {
            if let Ok(Some(cf)) = read_json_file::<ClientsFile>(&artifact_dir.join("oauth-clients.json")) {
                let now = now_ms();
                for c in cf.clients {
                    if c.pending_expires_at.is_none_or(|exp| exp > now) {
                        inner.clients.insert(c.client_id.clone(), c);
                    }
                }
            }
            if let Ok(Some(gf)) = read_json_file::<GrantsFile>(&artifact_dir.join("oauth-grants.json")) {
                inner.revoked_before_ms = gf.revoked_before_ms;
                for g in gf.grants {
                    inner.grants.insert(g.grant_id.clone(), g);
                }
            }
            if let Ok(Some(uc)) = read_json_file::<UsedCodesFile>(&artifact_dir.join("oauth-used-codes.json")) {
                let now = now_ms();
                for (k, exp) in uc.codes {
                    if exp > now {
                        inner.used_codes.insert(k, exp);
                    }
                }
            }
        }
        if !is_stdio
            && let Ok(Some(sf)) = read_json_file::<SessionsFile>(&artifact_dir.join("mcp-sessions.json"))
        {
            let now = now_ms();
            for s in sf.sessions {
                if s.expires_at > now {
                    inner.sessions.insert(s.session_id.clone(), s);
                }
            }
        }

        let inner = Arc::new(Mutex::new(inner));
        let service = Self {
            config: config.clone(),
            inner,
            sessions_writer: Arc::new(OnceLock::new()),
        };

        if !is_stdio {
            let svc_clone = service.clone();
            let mut rx = config.subscribe_secret_rotation();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    while rx.recv().await.is_ok() {
                        svc_clone.purge_on_secret_rotation();
                    }
                });
            }
        }
        service
    }

    pub fn purge_on_secret_rotation(&self) {
        let artifact_dir = self.config.snapshot().artifact_dir.clone();
        if let Ok(mut guard) = self.inner.lock() {
            guard.grants.clear();
            guard.used_codes.clear();
            guard.sessions.clear();
            guard.revoked_before_ms = 0;
            guard.csrf_secret_seed = random_token(24);
        }
        for name in ["oauth-grants.json", "oauth-used-codes.json", "mcp-sessions.json"] {
            let _ = fs::remove_file(artifact_dir.join(name));
        }
    }

    fn clients_path(&self) -> PathBuf {
        self.config.snapshot().artifact_dir.join("oauth-clients.json")
    }

    fn grants_path(&self) -> PathBuf {
        self.config.snapshot().artifact_dir.join("oauth-grants.json")
    }

    fn used_codes_path(&self) -> PathBuf {
        self.config.snapshot().artifact_dir.join("oauth-used-codes.json")
    }

    pub fn is_direct_loopback(&self, headers: &HeaderMap, peer: SocketAddr) -> bool {
        for proxy_hdr in [
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "cf-connecting-ip",
            "x-real-ip",
            "forwarded",
        ] {
            if headers.contains_key(proxy_hdr) {
                return false;
            }
        }
        peer.ip().is_loopback()
    }

    pub fn is_loopback_host_header_with(&self, st: &crate::core::config::ConfigState, headers: &HeaderMap) -> bool {
        let Some(raw) = header_str(headers, "host") else {
            return false;
        };
        let host = raw.trim();
        st.loopback_hosts.iter().any(|h| host.eq_ignore_ascii_case(h))
    }

    pub fn is_loopback_host_header(&self, headers: &HeaderMap) -> bool {
        let st = self.config.snapshot();
        self.is_loopback_host_header_with(&st, headers)
    }

    pub fn has_cross_site_origin_with(&self, st: &crate::core::config::ConfigState, headers: &HeaderMap) -> bool {
        if let Some(site) = header_str(headers, "sec-fetch-site")
            && site.trim().eq_ignore_ascii_case("cross-site")
        {
            return true;
        }
        if let Some(origin) = header_str(headers, "origin") {
            let trimmed = origin.trim();
            if trimmed.len() >= 7
                && (trimmed[..7].eq_ignore_ascii_case("http://")
                    || (trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://")))
            {
                let ok = st.loopback_origins.iter().any(|o| trimmed.eq_ignore_ascii_case(o));
                if !ok {
                    return true;
                }
            }
        }
        false
    }

    pub fn has_cross_site_origin(&self, headers: &HeaderMap) -> bool {
        let st = self.config.snapshot();
        self.has_cross_site_origin_with(&st, headers)
    }

    pub fn is_trusted_direct_loopback_with(&self, st: &crate::core::config::ConfigState, headers: &HeaderMap, peer: SocketAddr) -> bool {
        let raw_tcp = st.connection_mode != ConnectionMode::Local
            && st.tunnel_mode == "frp_custom"
            && st.frp_proxy_type == "tcp";
        !raw_tcp
            && self.is_direct_loopback(headers, peer)
            && self.is_loopback_host_header_with(st, headers)
            && !self.has_cross_site_origin_with(st, headers)
    }

    pub fn is_trusted_direct_loopback(&self, headers: &HeaderMap, peer: SocketAddr) -> bool {
        let st = self.config.snapshot();
        self.is_trusted_direct_loopback_with(&st, headers, peer)
    }

    pub fn extract_secret_key_opt(&self, headers: &HeaderMap, query: Option<&HashMap<String, String>>) -> Option<String> {
        if let Some(v) = header_str(headers, "x-secret-key") {
            let clean = v.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
        query?
            .get("secret-key")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn extract_secret_key(&self, headers: &HeaderMap, query: &HashMap<String, String>) -> Option<String> {
        self.extract_secret_key_opt(headers, Some(query))
    }

    pub fn has_valid_secret_key_with(
        &self,
        st: &crate::core::config::ConfigState,
        headers: &HeaderMap,
        query: Option<&HashMap<String, String>>,
    ) -> bool {
        if st.secret_key.is_empty() {
            return false;
        }
        if let Some(v) = header_str(headers, "x-secret-key") {
            let clean = v.trim();
            if !clean.is_empty() {
                return safe_equal(clean, &st.secret_key);
            }
        }
        if let Some(q) = query
            && let Some(v) = q.get("secret-key")
        {
            let clean = v.trim();
            if !clean.is_empty() {
                return safe_equal(clean, &st.secret_key);
            }
        }
        false
    }

    pub fn has_valid_secret_key(&self, headers: &HeaderMap, query: &HashMap<String, String>) -> bool {
        let st = self.config.snapshot();
        self.has_valid_secret_key_with(&st, headers, Some(query))
    }

    pub fn authenticate_request_with(
        &self,
        st: &crate::core::config::ConfigState,
        headers: &HeaderMap,
        query: Option<&HashMap<String, String>>,
        trusted_loopback: bool,
    ) -> AuthContext {
        if self.has_valid_secret_key_with(st, headers, query) {
            return AuthContext::SecretKey {
                caller: self.resolve_caller(headers, "secret-key"),
            };
        }
        if let Some(bearer) = self.extract_bearer_token(headers) {
            if !st.secret_key.is_empty() && safe_equal(&bearer, &st.secret_key) {
                return AuthContext::SecretKey {
                    caller: self.resolve_caller(headers, "bearer-secret"),
                };
            }
            if let Some(tok) = self.verify_stateless_token(&bearer, "access") {
                return AuthContext::OAuthBearer {
                    client_id: tok.c.clone(),
                    scope: tok.s,
                    grant_id: tok.g,
                    caller: self.resolve_caller(headers, &format!("oauth:{}", tok.c)),
                };
            }
        }
        if trusted_loopback {
            return AuthContext::LocalLoopback {
                caller: self.resolve_caller(headers, "loopback"),
            };
        }
        AuthContext::Anonymous
    }

    pub fn extract_bearer_token(&self, headers: &HeaderMap) -> Option<String> {
        let auth = header_str(headers, "authorization")?.trim();
        let (scheme, token) = auth.split_once(' ')?;
        if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
            Some(token.trim().to_string())
        } else {
            None
        }
    }

    pub fn resolve_caller(&self, headers: &HeaderMap, fallback_id: &str) -> CallerInfo {
        let explicit = header_str(headers, "x-hostmcp-caller")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(128).collect::<String>());
        let client_name = header_str(headers, "user-agent")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(96).collect::<String>());
        CallerInfo {
            id: explicit.unwrap_or_else(|| fallback_id.to_string()),
            client_name,
            transport: Some("http".to_string()),
        }
    }

    pub fn authenticate_request(
        &self,
        headers: &HeaderMap,
        query: &HashMap<String, String>,
        peer: SocketAddr,
    ) -> AuthContext {
        if self.has_valid_secret_key(headers, query) {
            return AuthContext::SecretKey {
                caller: self.resolve_caller(headers, "secret-key"),
            };
        }
        if let Some(bearer) = self.extract_bearer_token(headers) {
            let expected = self.config.snapshot().secret_key.clone();
            if !expected.is_empty() && safe_equal(&bearer, &expected) {
                return AuthContext::SecretKey {
                    caller: self.resolve_caller(headers, "bearer-secret"),
                };
            }
            if let Some(tok) = self.verify_stateless_token(&bearer, "access") {
                return AuthContext::OAuthBearer {
                    client_id: tok.c.clone(),
                    scope: tok.s,
                    grant_id: tok.g,
                    caller: self.resolve_caller(headers, &format!("oauth:{}", tok.c)),
                };
            }
        }
        if self.is_trusted_direct_loopback(headers, peer) {
            return AuthContext::LocalLoopback {
                caller: self.resolve_caller(headers, "loopback"),
            };
        }
        AuthContext::Anonymous
    }

    pub fn require_read_auth(&self, ctx: &AuthContext) -> Result<(), AuthError> {
        let st = self.config.snapshot();
        if st.connection_mode == ConnectionMode::Local {
            return Ok(());
        }
        if ctx.has_read() {
            return Ok(());
        }
        Err(AuthError {
            code: "UNAUTHORIZED",
            message: "Authorization required (valid secret-key or OAuth Bearer token).".into(),
        })
    }

    pub fn require_control_auth(&self, pin: Option<&str>, ctx: &AuthContext) -> Result<(), AuthError> {
        if ctx.is_secret_or_local() {
            return Ok(());
        }
        let st = self.config.snapshot();
        if let AuthContext::OAuthBearer { .. } = ctx
            && ctx.has_control_scope()
        {
            if st.require_oauth_approval_pin && st.has_configured_control_pin() {
                if let Some(p) = pin
                    && safe_equal(p, &st.control_pin)
                {
                    return Ok(());
                }
                return Err(AuthError {
                    code: "UNAUTHORIZED",
                    message: "Valid control_pin is required for this OAuth control call.".into(),
                });
            }
            return Ok(());
        }
        if st.has_configured_control_pin()
            && let Some(p) = pin
            && safe_equal(p, &st.control_pin)
        {
            return Ok(());
        }
        Err(AuthError {
            code: "UNAUTHORIZED",
            message: "Control authorization required.".into(),
        })
    }

    pub fn require_capability(
        &self,
        cap_name: &str,
        enabled: bool,
        pin: Option<&str>,
        ctx: &AuthContext,
    ) -> Result<(), AuthError> {
        self.require_control_auth(pin, ctx)?;
        if !enabled {
            return Err(AuthError {
                code: "CAPABILITY_DISABLED",
                message: format!("{cap_name} is disabled in HostMCP settings."),
            });
        }
        Ok(())
    }

    pub fn public_origin(&self, headers: &HeaderMap) -> String {
        let st = self.config.snapshot();
        if !st.public_mcp_url.is_empty()
            && let Ok(u) = Url::parse(&st.public_mcp_url)
        {
            return u.origin().ascii_serialization();
        }
        let proto = header_str(headers, "x-forwarded-proto")
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| *s == "http" || *s == "https")
            .unwrap_or("http");
        let host = header_str(headers, "x-forwarded-host")
            .and_then(|s| s.split(',').next())
            .or_else(|| header_str(headers, "host"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("127.0.0.1:{}", st.port));
        format!("{proto}://{host}")
    }

    pub fn protected_resource_metadata(&self, headers: &HeaderMap) -> serde_json::Value {
        let origin = self.public_origin(headers);
        let mcp_path = self.config.snapshot().mcp_path.clone();
        serde_json::json!({
            "resource": format!("{origin}{mcp_path}"),
            "authorization_servers": [origin],
            "scopes_supported": ["local.read", "local.control"],
            "bearer_methods_supported": ["header"],
        })
    }

    pub fn oauth_metadata(&self, headers: &HeaderMap) -> serde_json::Value {
        let origin = self.public_origin(headers);
        serde_json::json!({
            "issuer": origin,
            "authorization_response_iss_parameter_supported": true,
            "authorization_endpoint": format!("{origin}/oauth/authorize"),
            "token_endpoint": format!("{origin}/oauth/token"),
            "registration_endpoint": format!("{origin}/oauth/register"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": ["local.read", "local.control"],
        })
    }

    pub fn handle_register(&self, raw_body: &str) -> HttpResponseSpec {
        let now = now_ms();
        {
            let mut guard = self.inner.lock().expect("auth lock poisoned");
            if now < guard.reg_window_start || now - guard.reg_window_start >= REGISTER_WINDOW_MS {
                guard.reg_window_start = now;
                guard.reg_count = 0;
            }
            if guard.reg_count >= MAX_REGISTRATIONS_PER_WINDOW {
                let retry = (REGISTER_WINDOW_MS - (now - guard.reg_window_start)).div_ceil(1000);
                return HttpResponseSpec::json_with_headers(
                    429,
                    serde_json::json!({ "error": "temporarily_unavailable" }),
                    vec![("retry-after".into(), retry.max(1).to_string())],
                );
            }
            guard.reg_count += 1;
        }

        let Ok(body) = serde_json::from_str::<serde_json::Value>(if raw_body.trim().is_empty() { "{}" } else { raw_body }) else {
            return HttpResponseSpec::json(400, serde_json::json!({ "error": "invalid_request" }));
        };
        let Some(raw_uris) = body.get("redirect_uris").and_then(|v| v.as_array()) else {
            return HttpResponseSpec::json(
                400,
                serde_json::json!({ "error": "invalid_client_metadata", "error_description": "redirect_uris is required." }),
            );
        };
        if raw_uris.is_empty() {
            return HttpResponseSpec::json(
                400,
                serde_json::json!({ "error": "invalid_client_metadata", "error_description": "redirect_uris is required." }),
            );
        }
        let mut uris = Vec::new();
        for item in raw_uris {
            let Some(u) = item.as_str() else {
                return HttpResponseSpec::json(400, serde_json::json!({ "error": "invalid_redirect_uri" }));
            };
            if u.is_empty() || u.trim() != u || !is_valid_redirect_uri(u) {
                return HttpResponseSpec::json(400, serde_json::json!({ "error": "invalid_redirect_uri" }));
            }
            if !uris.contains(&u.to_string()) {
                uris.push(u.to_string());
            }
        }
        let client_name = body
            .get("client_name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("MCP Client")
            .to_string();
        let client_id = format!("hmcp_{}", random_token(12));
        let rec = OAuthClientRecord {
            client_id: client_id.clone(),
            client_name: client_name.clone(),
            redirect_uris: uris.clone(),
            pending_expires_at: Some(now + PENDING_CLIENT_TTL_MS),
        };
        let clients_snapshot = {
            let mut guard = self.inner.lock().expect("auth lock poisoned");
            guard.clients.retain(|_, c| c.pending_expires_at.is_none_or(|exp| exp > now));
            if guard.clients.len() >= MAX_OAUTH_CLIENTS {
                return HttpResponseSpec::json(
                    503,
                    serde_json::json!({ "error": "temporarily_unavailable", "error_description": "OAuth client capacity reached." }),
                );
            }
            guard.clients.insert(client_id.clone(), rec);
            guard.clients.values().cloned().collect::<Vec<_>>()
        };
        if write_json_atomic(&self.clients_path(), &ClientsFile { clients: clients_snapshot }).is_err() {
            let mut guard = self.inner.lock().expect("auth lock poisoned");
            guard.clients.remove(&client_id);
            return HttpResponseSpec::json(503, serde_json::json!({ "error": "temporarily_unavailable" }));
        }
        HttpResponseSpec::json(
            201,
            serde_json::json!({
                "client_id": client_id,
                "client_name": client_name,
                "redirect_uris": uris,
                "token_endpoint_auth_method": "none",
            }),
        )
    }

    pub fn handle_authorize(
        &self,
        method: &str,
        headers: &HeaderMap,
        params: &HashMap<String, String>,
    ) -> HttpResponseSpec {
        let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
        let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
        let state = params.get("state").map(String::as_str).unwrap_or("");
        let code_challenge = params.get("code_challenge").map(String::as_str).unwrap_or("");
        let code_challenge_method = params
            .get("code_challenge_method")
            .map(String::as_str)
            .unwrap_or("S256");
        let scope = OAuthScope::normalize(params.get("scope").map(String::as_str));
        let scopes = OAuthScope::parse_list(Some(&scope));
        let approve_param = if method == "POST" {
            params.get("approve").map(String::as_str).unwrap_or("")
        } else {
            ""
        };
        let lang = params
            .get("lang")
            .and_then(|s| CliLang::parse_opt(s))
            .or_else(|| {
                let st = self.config.snapshot();
                CliLang::parse_opt(&st.ui_language)
            })
            .or_else(|| {
                header_str(headers, "accept-language")
                    .and_then(|s| s.split(',').next())
                    .and_then(|s| s.split(';').next())
                    .and_then(CliLang::parse_opt)
            })
            .unwrap_or(CliLang::En);

        let now = now_ms();
        let client = {
            let mut guard = self.inner.lock().expect("auth lock poisoned");
            guard.clients.retain(|_, c| c.pending_expires_at.is_none_or(|exp| exp > now));
            guard.clients.get(client_id).cloned()
        };
        let Some(mut client) = client else {
            return HttpResponseSpec::json(
                400,
                serde_json::json!({ "error": "invalid_client", "error_description": "Unknown client_id or redirect_uri." }),
            );
        };
        if redirect_uri.is_empty() || !client.redirect_uris.iter().any(|u| u == redirect_uri) {
            return HttpResponseSpec::json(
                400,
                serde_json::json!({ "error": "invalid_client", "error_description": "Unknown client_id or redirect_uri." }),
            );
        }
        if code_challenge_method != "S256" || !is_valid_pkce_challenge(code_challenge) {
            return HttpResponseSpec::json(400, serde_json::json!({ "error": "invalid_request" }));
        }

        let st = self.config.snapshot();
        let use_pin = st.has_configured_control_pin();
        let pub_origin = self.public_origin(headers);
        let host_display = Url::parse(&pub_origin)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .unwrap_or_default();
        let redirect_host = Url::parse(redirect_uri)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| redirect_uri.to_string());
        let csrf_token = self.sign_csrf(client_id, redirect_uri, state, code_challenge, &scope);

        let render_page = |status: u16, has_error: bool, error_kind: &str| {
            let html = render_auth_page_html(&AuthPageParams {
                lang,
                use_pin,
                scopes: &scopes,
                redirect_host: &redirect_host,
                has_error,
                error_kind,
                client_name: &client.client_name,
                server_name: &st.server_name,
                host_display: &host_display,
                device_id: &st.device_id,
                client_id,
                redirect_uri,
                state,
                code_challenge,
                code_challenge_method,
                scope: &scope,
                csrf_token: &csrf_token,
            });
            HttpResponseSpec::html(status, html)
        };

        if method == "POST" {
            if let Some(site) = header_str(headers, "sec-fetch-site")
                && !site.trim().eq_ignore_ascii_case("same-origin")
                && !site.trim().is_empty()
            {
                return render_page(403, true, "csrf");
            }
            let provided_csrf = params.get("csrf_token").map(String::as_str).unwrap_or("");
            if !self.verify_csrf(provided_csrf, client_id, redirect_uri, state, code_challenge, &scope) {
                return render_page(403, true, "csrf");
            }
        }

        if method == "POST" && approve_param == "0" {
            if let Ok(mut dest) = Url::parse(redirect_uri) {
                dest.query_pairs_mut()
                    .append_pair("error", "access_denied")
                    .append_pair("iss", &pub_origin);
                if !state.is_empty() {
                    dest.query_pairs_mut().append_pair("state", state);
                }
                return HttpResponseSpec::redirect(dest.to_string());
            }
            return HttpResponseSpec::json(400, serde_json::json!({ "error": "invalid_redirect_uri" }));
        }

        if method == "POST" && approve_param == "1" {
            let provided = params.get("pin").map(|s| s.trim()).unwrap_or("");
            let expected = if use_pin {
                st.control_pin.as_str()
            } else {
                st.secret_key.as_str()
            };
            let matched = !provided.is_empty()
                && !expected.is_empty()
                && (safe_equal(provided, expected)
                    || (!use_pin
                        && extract_secret_key_from_url(provided)
                            .is_some_and(|extracted| safe_equal(&extracted, expected))));
            if !matched {
                return render_page(403, true, "key");
            }

            if client.pending_expires_at.is_some() {
                client.pending_expires_at = None;
                let snapshot = {
                    let mut guard = self.inner.lock().expect("auth lock poisoned");
                    guard.clients.insert(client_id.to_string(), client.clone());
                    guard.clients.values().cloned().collect::<Vec<_>>()
                };
                if write_json_atomic(&self.clients_path(), &ClientsFile { clients: snapshot }).is_err() {
                    return HttpResponseSpec::json(503, serde_json::json!({ "error": "temporarily_unavailable" }));
                }
            }

            let ttl = st.oauth_token_ttl_seconds.max(60);
            let refresh_ttl = ttl.max(90 * 86_400);
            let grant = self.create_grant(
                client_id,
                &client.client_name,
                redirect_uri,
                &scope,
                if use_pin { "pin" } else { "key" },
                now + refresh_ttl * 1000,
            );
            let code = self.sign_stateless_code(
                client_id,
                redirect_uri,
                code_challenge,
                code_challenge_method,
                &scope,
                &grant.grant_id,
                now + AUTH_CODE_TTL_MS,
            );
            let Ok(mut dest) = Url::parse(redirect_uri) else {
                return HttpResponseSpec::json(400, serde_json::json!({ "error": "invalid_redirect_uri" }));
            };
            dest.query_pairs_mut()
                .append_pair("code", &code)
                .append_pair("iss", &pub_origin);
            if !state.is_empty() {
                dest.query_pairs_mut().append_pair("state", state);
            }
            return HttpResponseSpec::redirect(dest.to_string());
        }

        render_page(200, false, "")
    }

    pub fn handle_token(&self, content_type: &str, raw_body: &str) -> HttpResponseSpec {
        let params: HashMap<String, String> = if content_type.contains("application/json") {
            let Ok(val) = serde_json::from_str::<serde_json::Value>(if raw_body.trim().is_empty() { "{}" } else { raw_body }) else {
                return HttpResponseSpec::json(400, serde_json::json!({ "error": "invalid_request" }));
            };
            val.as_object()
                .map(|map| {
                    map.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            url::form_urlencoded::parse(raw_body.as_bytes())
                .into_owned()
                .collect()
        };

        let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");
        let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
        let st = self.config.snapshot();
        let ttl = st.oauth_token_ttl_seconds.max(60);
        let refresh_ttl = ttl.max(90 * 86_400);
        let now = now_ms();

        if grant_type == "refresh_token" {
            let rt = params.get("refresh_token").map(String::as_str).unwrap_or("");
            let Some(verified) = self.verify_stateless_token(rt, "refresh") else {
                return HttpResponseSpec::json(
                    400,
                    serde_json::json!({ "error": "invalid_grant", "error_description": "Invalid or expired refresh_token." }),
                );
            };
            if !client_id.is_empty() && !verified.c.is_empty() && verified.c != client_id {
                return HttpResponseSpec::json(
                    400,
                    serde_json::json!({ "error": "invalid_grant", "error_description": "Client mismatch." }),
                );
            }
            let next_access = self.sign_stateless_token("access", &verified.c, &verified.s, &verified.g, now + ttl * 1000);
            let next_refresh = self.sign_stateless_token("refresh", &verified.c, &verified.s, &verified.g, now + refresh_ttl * 1000);
            if !verified.g.is_empty() {
                self.touch_grant(&verified.g, now + refresh_ttl * 1000);
            }
            return HttpResponseSpec::json(
                200,
                serde_json::json!({
                    "access_token": next_access,
                    "refresh_token": next_refresh,
                    "token_type": "Bearer",
                    "expires_in": ttl,
                    "scope": verified.s,
                }),
            );
        }

        if grant_type != "authorization_code" {
            return HttpResponseSpec::json(400, serde_json::json!({ "error": "unsupported_grant_type" }));
        }

        let code = params.get("code").map(String::as_str).unwrap_or("");
        let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
        let verifier = params.get("code_verifier").map(String::as_str).unwrap_or("");

        let Some(record) = self.verify_stateless_code(code) else {
            return HttpResponseSpec::json(
                400,
                serde_json::json!({ "error": "invalid_grant", "error_description": "Code expired or invalid." }),
            );
        };
        let mut h = Sha256::new();
        h.update(code.as_bytes());
        let code_hash = hex::encode(h.finalize())[..24].to_string();
        if !self.consume_code_once(&code_hash, record.e) {
            return HttpResponseSpec::json(
                400,
                serde_json::json!({ "error": "invalid_grant", "error_description": "Code already used." }),
            );
        }
        if record.c != client_id || record.r != redirect_uri {
            return HttpResponseSpec::json(
                400,
                serde_json::json!({ "error": "invalid_grant", "error_description": "Client or redirect_uri mismatch." }),
            );
        }
        if !record.h.is_empty() && !safe_equal(&pkce_challenge(verifier), &record.h) {
            return HttpResponseSpec::json(
                400,
                serde_json::json!({ "error": "invalid_grant", "error_description": "PKCE verification failed." }),
            );
        }

        let access_token = self.sign_stateless_token("access", &record.c, &record.s, &record.g, now + ttl * 1000);
        let refresh_token = self.sign_stateless_token("refresh", &record.c, &record.s, &record.g, now + refresh_ttl * 1000);
        if !record.g.is_empty() {
            self.touch_grant(&record.g, now + refresh_ttl * 1000);
        }
        HttpResponseSpec::json(
            200,
            serde_json::json!({
                "access_token": access_token,
                "refresh_token": refresh_token,
                "token_type": "Bearer",
                "expires_in": ttl,
                "scope": record.s,
            }),
        )
    }

    fn notify_sessions_dirty(&self) {
        let handle = self.sessions_writer.get_or_init(|| {
            let (sess_tx, sess_rx) = std::sync::mpsc::channel();
            let bg_cfg = self.config.clone();
            let bg_inner = self.inner.clone();
            let sess_join = std::thread::Builder::new()
                .name("hostmcp-session-writer".into())
                .spawn(move || sessions_writer_loop(bg_cfg, bg_inner, sess_rx))
                .ok();
            SessionsWriterHandle {
                tx: Some(sess_tx),
                join: sess_join,
            }
        });
        if let Some(ref tx) = handle.tx {
            let _ = tx.send(SessionsPersistMsg::Dirty);
        }
    }

    pub fn register_mcp_session(&self, client_name: &str, auth_kind: &str) -> String {
        let now = now_ms();
        let sid = format!("hmcp_s_{}", random_token(18));
        let rec = McpSessionRecord {
            session_id: sid.clone(),
            client_name: client_name.chars().take(80).collect(),
            auth_kind: auth_kind.to_string(),
            created_at: now,
            expires_at: now + MCP_SESSION_TTL_MS,
        };
        {
            let mut guard = self.inner.lock().expect("auth lock poisoned");
            guard.sessions.retain(|_, s| s.expires_at > now);
            while guard.sessions.len() >= MAX_MCP_SESSIONS {
                let Some(first) = guard.sessions.keys().next().cloned() else { break };
                guard.sessions.remove(&first);
            }
            guard.sessions.insert(sid.clone(), rec);
        }
        self.notify_sessions_dirty();
        sid
    }

    pub fn lookup_mcp_session(&self, session_id: &str) -> Option<McpSessionRecord> {
        let now = now_ms();
        let guard = self.inner.lock().expect("auth lock poisoned");
        guard
            .sessions
            .get(session_id)
            .filter(|s| s.expires_at > now)
            .cloned()
    }

    pub fn remove_mcp_session(&self, session_id: &str) {
        {
            let mut guard = self.inner.lock().expect("auth lock poisoned");
            if guard.sessions.remove(session_id).is_none() {
                return;
            }
        }
        self.notify_sessions_dirty();
    }

    fn sign_csrf(&self, client_id: &str, redirect_uri: &str, state: &str, challenge: &str, scope: &str) -> String {
        let st = self.config.snapshot();
        let bucket = now_ms() / CSRF_BUCKET_MS;
        let seed = self.inner.lock().expect("auth lock poisoned").csrf_secret_seed.clone();
        let key = signing_key("csrf", &st.secret_key, &format!("{}:{}", st.control_pin, seed));
        let msg = serde_json::json!([bucket, client_id, redirect_uri, state, challenge, scope]).to_string();
        format!("{bucket}.{}", hmac_sign(&key, &msg))
    }

    fn verify_csrf(&self, token: &str, client_id: &str, redirect_uri: &str, state: &str, challenge: &str, scope: &str) -> bool {
        let Some((bucket_str, sig)) = token.split_once('.') else {
            return false;
        };
        if sig.contains('.') {
            return false;
        }
        let Ok(bucket) = bucket_str.parse::<u64>() else {
            return false;
        };
        let cur = now_ms() / CSRF_BUCKET_MS;
        if bucket != cur && bucket + 1 != cur {
            return false;
        }
        let st = self.config.snapshot();
        let seed = self.inner.lock().expect("auth lock poisoned").csrf_secret_seed.clone();
        let key = signing_key("csrf", &st.secret_key, &format!("{}:{}", st.control_pin, seed));
        let msg = serde_json::json!([bucket, client_id, redirect_uri, state, challenge, scope]).to_string();
        safe_equal(sig, &hmac_sign(&key, &msg))
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_stateless_code(
        &self,
        client_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
        code_challenge_method: &str,
        scope: &str,
        grant_id: &str,
        expires_at: u64,
    ) -> String {
        let st = self.config.snapshot();
        let payload = StatelessCodePayload {
            k: "ac".into(),
            c: client_id.into(),
            r: redirect_uri.into(),
            h: code_challenge.into(),
            m: code_challenge_method.into(),
            s: OAuthScope::normalize(Some(scope)),
            g: grant_id.into(),
            i: now_ms(),
            e: expires_at,
            af: st.auth_fingerprint()[..16].to_string(),
            n: random_token(8),
        };
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let key = signing_key("code", &st.secret_key, &st.control_pin);
        let sig = hmac_sign(&key, &encoded);
        format!("hmcp_ac_{encoded}.{sig}")
    }

    fn verify_stateless_code(&self, code: &str) -> Option<StatelessCodePayload> {
        let body = code.strip_prefix("hmcp_ac_")?;
        let (payload_b64, sig) = body.split_once('.')?;
        let st = self.config.snapshot();
        let key = signing_key("code", &st.secret_key, &st.control_pin);
        if !safe_equal(sig, &hmac_sign(&key, payload_b64)) {
            return None;
        }
        let decoded: StatelessCodePayload = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).ok()?).ok()?;
        if decoded.k != "ac" || decoded.af != st.auth_fingerprint()[..16] || decoded.e <= now_ms() {
            return None;
        }
        if !decoded.g.is_empty() && self.is_grant_revoked(&decoded.g, decoded.i) {
            return None;
        }
        Some(decoded)
    }

    fn sign_stateless_token(&self, kind: &str, client_id: &str, scope: &str, grant_id: &str, expires_at: u64) -> String {
        let st = self.config.snapshot();
        let (tag, prefix) = if kind == "refresh" {
            ("rt", "hmcp_rt_")
        } else {
            ("at", "hmcp_at_")
        };
        let payload = StatelessTokenPayload {
            k: tag.into(),
            c: client_id.into(),
            s: OAuthScope::normalize(Some(scope)),
            g: grant_id.into(),
            i: now_ms(),
            e: expires_at,
            n: random_token(8),
        };
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let key = signing_key(kind, &st.secret_key, &st.control_pin);
        let sig = hmac_sign(&key, &encoded);
        format!("{prefix}{encoded}.{sig}")
    }

    fn verify_stateless_token(&self, token: &str, expected_kind: &str) -> Option<StatelessTokenPayload> {
        let (tag, prefix) = if expected_kind == "refresh" {
            ("rt", "hmcp_rt_")
        } else {
            ("at", "hmcp_at_")
        };
        let body = token.strip_prefix(prefix)?;
        let (payload_b64, sig) = body.split_once('.')?;
        let st = self.config.snapshot();
        let key = signing_key(expected_kind, &st.secret_key, &st.control_pin);
        if !safe_equal(sig, &hmac_sign(&key, payload_b64)) {
            return None;
        }
        let decoded: StatelessTokenPayload = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).ok()?).ok()?;
        if decoded.k != tag || decoded.e <= now_ms() {
            return None;
        }
        if !decoded.g.is_empty() && self.is_grant_revoked(&decoded.g, decoded.i) {
            return None;
        }
        Some(decoded)
    }

    fn create_grant(
        &self,
        client_id: &str,
        client_name: &str,
        redirect_uri: &str,
        scope: &str,
        auth_method: &str,
        expires_at: u64,
    ) -> OAuthGrantRecord {
        let now = now_ms();
        let rec = OAuthGrantRecord {
            grant_id: format!("g_{}", random_token(12)),
            client_id: client_id.to_string(),
            client_name: client_name.to_string(),
            redirect_uri: redirect_uri.to_string(),
            scope: scope.to_string(),
            auth_method: auth_method.to_string(),
            created_at: now,
            expires_at,
            revoked_at: None,
        };
        let (revoked_before_ms, grants) = {
            let mut guard = self.inner.lock().expect("auth lock poisoned");
            guard.grants.retain(|_, g| g.expires_at > now || g.revoked_at.is_some());
            while guard.grants.len() >= MAX_OAUTH_GRANTS {
                let Some(first) = guard.grants.keys().next().cloned() else { break };
                guard.grants.remove(&first);
            }
            guard.grants.insert(rec.grant_id.clone(), rec.clone());
            (guard.revoked_before_ms, guard.grants.values().cloned().collect())
        };
        let _ = write_json_atomic(&self.grants_path(), &GrantsFile { revoked_before_ms, grants });
        rec
    }

    fn is_grant_revoked(&self, grant_id: &str, issued_at: u64) -> bool {
        let guard = self.inner.lock().expect("auth lock poisoned");
        if guard.revoked_before_ms > 0 && issued_at <= guard.revoked_before_ms {
            return true;
        }
        guard
            .grants
            .get(grant_id)
            .is_some_and(|g| g.revoked_at.is_some())
    }

    fn touch_grant(&self, grant_id: &str, next_expires_at: u64) {
        let (revoked_before_ms, grants) = {
            let mut guard = self.inner.lock().expect("auth lock poisoned");
            if let Some(g) = guard.grants.get_mut(grant_id) {
                g.expires_at = g.expires_at.max(next_expires_at);
            } else {
                return;
            }
            (guard.revoked_before_ms, guard.grants.values().cloned().collect())
        };
        let _ = write_json_atomic(&self.grants_path(), &GrantsFile { revoked_before_ms, grants });
    }

    fn consume_code_once(&self, code_hash: &str, expires_at: u64) -> bool {
        let now = now_ms();
        let snapshot = {
            let mut guard = self.inner.lock().expect("auth lock poisoned");
            guard.used_codes.retain(|_, exp| *exp > now);
            if guard.used_codes.contains_key(code_hash) {
                return false;
            }
            while guard.used_codes.len() >= MAX_USED_CODES {
                let Some(first) = guard.used_codes.keys().next().cloned() else { break };
                guard.used_codes.remove(&first);
            }
            guard.used_codes.insert(code_hash.to_string(), expires_at);
            guard.used_codes.clone()
        };
        let _ = write_json_atomic(&self.used_codes_path(), &UsedCodesFile { codes: snapshot });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::extract_secret_key_from_url;

    #[test]
    fn extracts_secret_key_from_valid_http_urls() {
        assert_eq!(
            extract_secret_key_from_url(
                "https://hostmcp-yuz.xuexiai.app/mcp?secret-key=7a088bd0-2c79-46a6-bd64-9d3f72233a0c"
            ),
            Some("7a088bd0-2c79-46a6-bd64-9d3f72233a0c".to_string())
        );
        assert_eq!(
            extract_secret_key_from_url(
                "  http://127.0.0.1:8788/mcp?foo=1&secret-key=a%2Bb%26c%3Dd#frag "
            ),
            Some("a+b&c=d".to_string())
        );
        assert_eq!(
            extract_secret_key_from_url(
                "https://hostmcp-yuz.xuexiai.app/mcp?secret-key=7cbf515b%2D076b%2D4aed%2D900f%2Dbeddbd5a06bc"
            ),
            Some("7cbf515b-076b-4aed-900f-beddbd5a06bc".to_string())
        );
    }

    #[test]
    fn rejects_non_url_missing_empty_or_non_http_schemes() {
        assert_eq!(extract_secret_key_from_url("7a088bd0-2c79-46a6-bd64-9d3f72233a0c"), None);
        assert_eq!(extract_secret_key_from_url("https://hostmcp-yuz.xuexiai.app/mcp"), None);
        assert_eq!(extract_secret_key_from_url("https://hostmcp-yuz.xuexiai.app/mcp?secret-key="), None);
        assert_eq!(extract_secret_key_from_url("https://hostmcp-yuz.xuexiai.app/mcp?secret-key=%20"), None);
        assert_eq!(
            extract_secret_key_from_url("javascript:alert(1)?secret-key=7a088bd0-2c79-46a6-bd64-9d3f72233a0c"),
            None
        );
    }
}
