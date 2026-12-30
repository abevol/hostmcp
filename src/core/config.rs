use crate::core::logging::{ensure_private_dir, read_json_file, write_bytes_atomic, write_json_atomic};
use crate::core::types::{Capabilities, ConnectionMode, ProfileSlug, TunnelProvider};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Instant, SystemTime};
use thiserror::Error;
use tokio::sync::broadcast;

pub const HOSTMCP_VERSION: &str = env!("CARGO_PKG_VERSION");

const DEFAULT_SAFE_EXECUTABLES: &[&str] = &[
    "pwd", "ls", "find", "cat", "head", "tail", "wc", "du", "df", "ps", "whoami", "hostname",
    "git", "git.exe", "node", "node.exe", "npm", "npm.cmd", "npx", "npx.cmd",
    "python", "python.exe", "python3", "python3.exe", "rg", "rg.exe", "sed",
    "where", "where.exe", "ipconfig", "tasklist",
];

const SENSITIVE_DIR_SEGMENTS: &[&str] = &[
    ".ssh", ".gnupg", ".aws", ".kube", ".azure", ".gcloud", ".1password", ".bitwarden",
    "keyrings", "keychains", ".password-store", ".mozilla",
];

const SENSITIVE_FILENAMES: &[&str] = &[
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys", "known_hosts",
    "credentials", "credentials.json", ".npmrc", ".pypirc", ".netrc", ".git-credentials",
    "shadow", "master.key", "secret-key.txt", "oauth-clients.json", "oauth-grants.json",
    "oauth-used-codes.json", "mcp-sessions.json",
];

const SENSITIVE_EXTENSIONS: &[&str] = &[
    ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx",
];

const BROWSER_CREDENTIAL_FILES: &[&str] = &[
    "login data", "login data for account", "cookies", "web data",
    "local state", "logins.json", "key4.db", "cert9.db",
];

const BROWSER_DIR_MARKERS: &[&str] = &[
    "user data", "chrome", "google chrome", "google-chrome", "chromium", "edge",
    "microsoft edge", "brave-browser", "brave", "firefox", "profiles", "safari",
];

const SENSITIVE_HOME_PREFIXES: &[&str] = &[
    ".ssh", ".gnupg", ".aws", ".kube", ".docker/config.json", ".config/gh",
    ".hostmcp", ".hostmcp-locks",
];

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Private runtime path.")]
    PrivateRuntimePath,
    #[error("Sensitive path blocked by sensitive path guard.")]
    SensitivePath,
    #[error("Path \"{0}\" is outside HOSTMCP_ROOTS.")]
    OutsideRoots(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct ConfigOptions {
    pub cwd: PathBuf,
    pub env_overrides: BTreeMap<String, String>,
    pub env_file_override: Option<PathBuf>,
}

impl Default for ConfigOptions {
    fn default() -> Self {
        Self {
            cwd: env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            env_overrides: BTreeMap::new(),
            env_file_override: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuideState {
    pub path: String,
    pub exists: bool,
    pub rules: Vec<String>,
    pub total_rules: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct ConfigState {
    pub cwd: PathBuf,
    pub platform: &'static str,
    pub arch: &'static str,
    pub version: String,
    pub started_at: DateTime<Utc>,
    pub started_instant: Instant,
    pub instance_id: String,
    pub device_id: String,
    pub env_file_path: PathBuf,
    pub env_file_norm: String,
    pub env_file_real_norm: String,
    pub runtime_dir: PathBuf,
    pub artifact_dir: PathBuf,
    pub audit_dir: PathBuf,
    pub guide_file_path: PathBuf,
    pub guide_file_real_norm: Option<String>,
    pub home_dir_norm: Option<String>,
    pub port: u16,
    pub host: String,
    pub connection_mode: ConnectionMode,
    pub mcp_path: String,
    pub secret_key: String,
    pub public_mcp_url: String,
    pub tunnel_mode: String,
    pub frp_proxy_type: String,
    pub quick_tunnel: bool,
    pub server_name: String,
    pub ui_language: String,
    pub default_shell: String,
    pub allowed_roots: Vec<PathBuf>,
    pub allowed_roots_real_norm: Vec<String>,
    pub loopback_hosts: [String; 3],
    pub loopback_origins: [String; 3],
    pub allow_writes: bool,
    pub allow_shell: bool,
    pub allow_unsafe_shell: bool,
    pub allow_screenshot: bool,
    pub allow_open: bool,
    pub allow_apple_script: bool,
    pub allow_gui: bool,
    pub linux_desktop: String,
    pub relax_tool_annotations: bool,
    pub sensitive_path_guard: bool,
    pub control_pin: String,
    pub require_oauth_approval_pin: bool,
    pub oauth_token_ttl_seconds: u64,
    pub max_command_output_chars: usize,
    pub max_read_bytes: usize,
    pub max_directory_entries: usize,
    pub command_timeout_ms: u64,
    pub safe_executables: BTreeSet<String>,
    pub config_generation: u64,
    pub last_reload_error: Option<String>,
}

impl ConfigState {
    pub fn has_configured_control_pin(&self) -> bool {
        !self.control_pin.is_empty() && self.control_pin != "change-me-to-a-long-random-secret"
    }

    pub fn is_read_only_mode(&self) -> bool {
        !self.allow_writes && !self.allow_shell && !self.allow_unsafe_shell
    }

    pub fn capabilities(&self) -> Capabilities {
        let ro = self.is_read_only_mode();
        Capabilities {
            read_only_mode: ro,
            sensitive_path_guard: ro || self.sensitive_path_guard,
            writes: self.allow_writes,
            shell: self.allow_shell,
            unsafe_shell: self.allow_unsafe_shell,
            screenshot: self.allow_screenshot,
            open: self.allow_open,
            apple_script: self.allow_apple_script,
            gui: self.allow_gui,
            power_shell: self.platform == "windows",
            read_tools_require_auth: self.connection_mode != ConnectionMode::Local,
            oauth: self.connection_mode != ConnectionMode::Local && !self.quick_tunnel,
            pin_fallback_for_control: self.has_configured_control_pin(),
        }
    }

    pub fn auth_fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"hostmcp-auth-fp:");
        h.update(self.secret_key.as_bytes());
        h.update([0u8]);
        h.update(self.control_pin.as_bytes());
        hex::encode(h.finalize())
    }
}

#[derive(Clone)]
pub struct SecretRotationEvent {
    pub prev_secret: String,
    pub next_secret: String,
}

type EnvSignature = Option<(Option<SystemTime>, u64)>;

#[derive(Debug, Clone)]
struct GuideCache {
    last_check_ms: u64,
    path: PathBuf,
    sig: EnvSignature,
    state: GuideState,
}

#[derive(Clone)]
pub struct RuntimeConfig {
    state: Arc<RwLock<Arc<ConfigState>>>,
    base_env: Arc<BTreeMap<String, String>>,
    env_sig: Arc<RwLock<EnvSignature>>,
    last_check_ms: Arc<AtomicU64>,
    runtime_relax_override: Arc<RwLock<Option<bool>>>,
    guide_cache: Arc<RwLock<Option<GuideCache>>>,
    workspace_index: Arc<crate::core::workspace_index::WorkspaceIndex>,
    shell_pool: Arc<crate::core::shell_pool::ShellPool>,
    job_manager: Arc<crate::core::shell_pool::BackgroundJobManager>,
    rotation_tx: broadcast::Sender<SecretRotationEvent>,
}

impl RuntimeConfig {
    pub fn load(opts: ConfigOptions) -> Self {
        let mut base_env: BTreeMap<String, String> = env::vars().collect();
        for (k, v) in opts.env_overrides {
            base_env.insert(k, v);
        }

        let env_file_path = opts
            .env_file_override
            .or_else(|| {
                base_env
                    .get("HOSTMCP_ENV_FILE")
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| resolve_against(&opts.cwd, &expand_home(s)))
            })
            .unwrap_or_else(|| opts.cwd.join(".env"));

        let mut merged = base_env.clone();
        let initial_sig = if env_file_path.exists() {
            if let Ok(raw) = fs::read_to_string(&env_file_path) {
                for (k, v) in parse_dotenv(&raw) {
                    merged.entry(k).or_insert(v);
                }
            }
            file_sig(&env_file_path)
        } else {
            None
        };

        let runtime_dir = merged
            .get("HOSTMCP_RUNTIME_DIR")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| opts.cwd.clone());
        let artifact_dir = runtime_dir.join(".hostmcp-artifacts");
        let audit_dir = runtime_dir.join(".hostmcp-audit");
        let guide_file_path = merged
            .get("HOSTMCP_GUIDE_FILE")
            .filter(|s| !s.trim().is_empty())
            .map(|s| PathBuf::from(s.trim()))
            .unwrap_or_else(|| opts.cwd.join("GUIDE.md"));

        let platform = current_platform();
        let raw_instance = merged
            .get("HOSTMCP_INSTANCE_ID")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let instance_id = if raw_instance.is_empty() || raw_instance == "default" {
            String::new()
        } else {
            raw_instance
        };

        let secret_key = resolve_or_create_secret_key(merged.get("SECRET_KEY"), &artifact_dir);
        let device_id = resolve_or_create_device_id(&artifact_dir, platform, &instance_id);

        let conn_mode = if merged.get("CONNECTION_MODE").map(|s| s.as_str()) == Some("local") {
            ConnectionMode::Local
        } else if merged.contains_key("CONNECTION_MODE") {
            ConnectionMode::Tunnel
        } else {
            ConnectionMode::Local
        };

        let tunnel_mode = merged
            .get("TUNNEL_MODE")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let frp_proxy_type = merged
            .get("FRP_PROXY_TYPE")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http".to_string());
        let host = if conn_mode == ConnectionMode::Local {
            "127.0.0.1".to_string()
        } else {
            merged
                .get("HOST")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "127.0.0.1".to_string())
        };
        let port = merged
            .get("PORT")
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(8787);
        let mcp_path = merged
            .get("MCP_PATH")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/mcp".to_string());

        let allowed_roots = parse_roots(
            merged.get("HOSTMCP_ROOTS").map(String::as_str),
            &opts.cwd,
        );
        let safe_executables = parse_safe_executables(
            merged.get("SAFE_EXECUTABLES").map(String::as_str),
        );

        let mut state = ConfigState {
            cwd: opts.cwd,
            platform,
            arch: env::consts::ARCH,
            version: HOSTMCP_VERSION.to_string(),
            started_at: Utc::now(),
            started_instant: Instant::now(),
            instance_id,
            device_id,
            env_file_path,
            env_file_norm: String::new(),
            env_file_real_norm: String::new(),
            runtime_dir,
            artifact_dir,
            audit_dir,
            guide_file_path,
            guide_file_real_norm: None,
            home_dir_norm: None,
            port,
            host,
            connection_mode: conn_mode,
            mcp_path,
            secret_key,
            public_mcp_url: merged
                .get("PUBLIC_MCP_URL")
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            quick_tunnel: conn_mode != ConnectionMode::Local
                && TunnelProvider::is_quick_tunnel_name(&tunnel_mode),
            tunnel_mode,
            frp_proxy_type,
            server_name: resolve_server_name(
                merged.get("HOSTMCP_SERVER_NAME").map(String::as_str),
                platform,
            ),
            ui_language: merged
                .get("HOSTMCP_LANG")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "auto".to_string()),
            default_shell: normalize_default_shell(
                merged.get("HOSTMCP_DEFAULT_SHELL").map(String::as_str),
            ),
            allowed_roots,
            allowed_roots_real_norm: Vec::new(),
            loopback_hosts: [String::new(), String::new(), String::new()],
            loopback_origins: [String::new(), String::new(), String::new()],
            allow_writes: parse_flag(merged.get("ALLOW_WRITES")),
            allow_shell: parse_flag(merged.get("ALLOW_SHELL")),
            allow_unsafe_shell: parse_flag(merged.get("ALLOW_UNSAFE_SHELL")),
            allow_screenshot: parse_flag(merged.get("ALLOW_SCREENSHOT")),
            allow_open: parse_flag(merged.get("ALLOW_OPEN")),
            allow_apple_script: merged
                .get("ALLOW_APPLESCRIPT")
                .map(|s| s.trim() == "1")
                .unwrap_or(platform == "macos"),
            allow_gui: parse_flag(merged.get("ALLOW_GUI")),
            linux_desktop: merged
                .get("HOSTMCP_LINUX_DESKTOP")
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            relax_tool_annotations: parse_flag(merged.get("HOSTMCP_RELAX_TOOL_ANNOTATIONS")),
            sensitive_path_guard: merged
                .get("HOSTMCP_SENSITIVE_PATH_GUARD")
                .map(|s| s.trim() != "0")
                .unwrap_or(true),
            control_pin: merged.get("HOSTMCP_CONTROL_PIN").cloned().unwrap_or_default(),
            require_oauth_approval_pin: parse_flag(merged.get("OAUTH_REQUIRE_APPROVAL_PIN")),
            oauth_token_ttl_seconds: merged
                .get("OAUTH_TOKEN_TTL_SECONDS")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(2_592_000)
                .max(60),
            max_command_output_chars: merged
                .get("MAX_COMMAND_OUTPUT_CHARS")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(20_000)
                .max(512),
            max_read_bytes: merged
                .get("MAX_READ_BYTES")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(262_144)
                .max(1024),
            max_directory_entries: merged
                .get("MAX_DIRECTORY_ENTRIES")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(500)
                .max(1),
            command_timeout_ms: merged
                .get("COMMAND_TIMEOUT_MS")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(15_000)
                .clamp(1000, 120_000),
            safe_executables,
            config_generation: 1,
            last_reload_error: None,
        };

        recompute_cached_paths(&mut state);
        let (rotation_tx, _) = broadcast::channel(16);
        Self {
            state: Arc::new(RwLock::new(Arc::new(state))),
            base_env: Arc::new(base_env),
            env_sig: Arc::new(RwLock::new(initial_sig)),
            last_check_ms: Arc::new(AtomicU64::new(0)),
            runtime_relax_override: Arc::new(RwLock::new(None)),
            guide_cache: Arc::new(RwLock::new(None)),
            workspace_index: Arc::new(crate::core::workspace_index::WorkspaceIndex::from_budget_mb_str(
                merged.get("HOSTMCP_INDEX_BUDGET_MB").map(String::as_str),
            )),
            shell_pool: Arc::new(crate::core::shell_pool::ShellPool::from_env_str(
                merged.get("HOSTMCP_SHELL_POOL").map(String::as_str),
            )),
            job_manager: Arc::new(crate::core::shell_pool::BackgroundJobManager::new()),
            rotation_tx,
        }
    }

    pub fn snapshot(&self) -> Arc<ConfigState> {
        Arc::clone(&self.state.read().expect("config lock poisoned"))
    }

    pub fn base_env(&self) -> &BTreeMap<String, String> {
        &self.base_env
    }

    pub fn workspace_index(&self) -> &Arc<crate::core::workspace_index::WorkspaceIndex> {
        &self.workspace_index
    }

    pub fn shell_pool(&self) -> &Arc<crate::core::shell_pool::ShellPool> {
        &self.shell_pool
    }

    pub fn job_manager(&self) -> &Arc<crate::core::shell_pool::BackgroundJobManager> {
        &self.job_manager
    }

    pub fn subscribe_secret_rotation(&self) -> broadcast::Receiver<SecretRotationEvent> {
        self.rotation_tx.subscribe()
    }

    pub fn update_network_state(
        &self,
        port: u16,
        connection_mode: ConnectionMode,
        public_mcp_url: String,
        tunnel_mode: String,
    ) {
        let mut guard = self.state.write().expect("config lock poisoned");
        let mut next = (**guard).clone();
        next.port = port;
        recompute_loopback_tables(&mut next);
        next.connection_mode = connection_mode;
        next.public_mcp_url = public_mcp_url;
        next.quick_tunnel =
            connection_mode != ConnectionMode::Local && TunnelProvider::is_quick_tunnel_name(&tunnel_mode);
        next.tunnel_mode = tunnel_mode;
        next.config_generation += 1;
        *guard = Arc::new(next);
    }

    pub fn set_relax_tool_annotations(&self, enabled: bool) -> bool {
        *self
            .runtime_relax_override
            .write()
            .expect("relax lock poisoned") = Some(enabled);
        let mut guard = self.state.write().expect("config lock poisoned");
        let mut next = (**guard).clone();
        let changed = next.relax_tool_annotations != enabled;
        next.relax_tool_annotations = enabled;
        next.config_generation += 1;
        *guard = Arc::new(next);
        changed
    }

    pub fn reload(&self, force: bool) -> bool {
        let now_ms = current_unix_ms();
        let prev_ms = self.last_check_ms.load(Ordering::Relaxed);
        if !force && now_ms.saturating_sub(prev_ms) < 500 {
            return false;
        }
        self.last_check_ms.store(now_ms, Ordering::Relaxed);

        let env_path = self.snapshot().env_file_path.clone();
        if !env_path.exists() {
            return false;
        }
        let sig = file_sig(&env_path);
        if !force {
            let current_sig = *self.env_sig.read().expect("env_sig lock poisoned");
            if sig == current_sig {
                return false;
            }
        }
        let raw = match fs::read_to_string(&env_path) {
            Ok(content) => content,
            Err(err) => {
                let mut guard = self.state.write().expect("config lock poisoned");
                let mut next = (**guard).clone();
                next.last_reload_error = Some(err.to_string());
                *guard = Arc::new(next);
                return false;
            }
        };
        let parsed = parse_dotenv(&raw);
        *self.env_sig.write().expect("env_sig lock poisoned") = sig;

        let pick = |key: &str| -> Option<String> {
            parsed.get(key).cloned().or_else(|| self.base_env.get(key).cloned())
        };

        let relax_override = *self
            .runtime_relax_override
            .read()
            .expect("relax lock poisoned");
        let mut rotated: Option<SecretRotationEvent> = None;

        {
            let mut guard = self.state.write().expect("config lock poisoned");
            let mut st = (**guard).clone();
            let prev_secret = st.secret_key.clone();
            let prev_pin = st.control_pin.clone();

            st.allow_writes = parse_flag(pick("ALLOW_WRITES").as_ref());
            st.allow_shell = parse_flag(pick("ALLOW_SHELL").as_ref());
            st.allow_unsafe_shell = parse_flag(pick("ALLOW_UNSAFE_SHELL").as_ref());
            st.allow_screenshot = parse_flag(pick("ALLOW_SCREENSHOT").as_ref());
            st.allow_open = parse_flag(pick("ALLOW_OPEN").as_ref());
            st.allow_apple_script = pick("ALLOW_APPLESCRIPT")
                .map(|s| s.trim() == "1")
                .unwrap_or(st.platform == "macos");
            st.allow_gui = parse_flag(pick("ALLOW_GUI").as_ref());
            st.linux_desktop = pick("HOSTMCP_LINUX_DESKTOP")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();

            if let Some(v) = parsed.get("HOSTMCP_RELAX_TOOL_ANNOTATIONS") {
                *self
                    .runtime_relax_override
                    .write()
                    .expect("relax lock poisoned") = None;
                st.relax_tool_annotations = matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
            } else if let Some(ov) = relax_override {
                st.relax_tool_annotations = ov;
            } else {
                st.relax_tool_annotations = parse_flag(self.base_env.get("HOSTMCP_RELAX_TOOL_ANNOTATIONS"));
            }

            st.sensitive_path_guard = pick("HOSTMCP_SENSITIVE_PATH_GUARD")
                .map(|s| s.trim() != "0")
                .unwrap_or(true);
            st.control_pin = pick("HOSTMCP_CONTROL_PIN").unwrap_or_default();
            st.require_oauth_approval_pin = parse_flag(pick("OAUTH_REQUIRE_APPROVAL_PIN").as_ref());

            if let Some(v) = pick("PUBLIC_MCP_URL") {
                st.public_mcp_url = v.trim().to_string();
            }
            if let Some(v) = pick("SECRET_KEY") {
                let clean = v.trim();
                if !clean.is_empty() {
                    st.secret_key = clean.to_string();
                }
            }
            if let Some(v) = pick("TUNNEL_MODE") {
                let clean = v.trim().to_ascii_lowercase();
                st.quick_tunnel = st.connection_mode != ConnectionMode::Local
                    && TunnelProvider::is_quick_tunnel_name(&clean);
                st.tunnel_mode = clean;
            }
            if let Some(v) = pick("FRP_PROXY_TYPE") {
                let clean = v.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    st.frp_proxy_type = clean;
                }
            }
            st.server_name = resolve_server_name(pick("HOSTMCP_SERVER_NAME").as_deref(), st.platform);
            st.ui_language = pick("HOSTMCP_LANG")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "auto".to_string());
            st.default_shell = normalize_default_shell(pick("HOSTMCP_DEFAULT_SHELL").as_deref());
            if let Some(roots_raw) = pick("HOSTMCP_ROOTS") {
                st.allowed_roots = parse_roots(Some(&roots_raw), &st.cwd);
            }
            if let Some(execs_raw) = pick("SAFE_EXECUTABLES") {
                st.safe_executables = parse_safe_executables(Some(&execs_raw));
            }
            recompute_cached_paths(&mut st);
            st.config_generation += 1;
            st.last_reload_error = None;

            if prev_secret != st.secret_key || prev_pin != st.control_pin {
                rotated = Some(SecretRotationEvent {
                    prev_secret,
                    next_secret: st.secret_key.clone(),
                });
            }
            *guard = Arc::new(st);
        }

        if let Some(ev) = rotated {
            let _ = self.rotation_tx.send(ev);
        }
        true
    }

    pub fn assert_public_path_lexical(st: &ConfigState, candidate: &Path) -> Result<(), ConfigError> {
        if is_private_runtime_component(candidate) {
            return Err(ConfigError::PrivateRuntimePath);
        }
        let cand_norm = normalize_path_key(candidate);
        if cand_norm == st.env_file_norm || cand_norm == st.env_file_real_norm {
            return Err(ConfigError::PrivateRuntimePath);
        }
        if (st.is_read_only_mode() || st.sensitive_path_guard)
            && is_sensitive_path_fast(candidate, st.home_dir_norm.as_deref())
        {
            return Err(ConfigError::SensitivePath);
        }
        Ok(())
    }

    pub fn assert_public_dir_entry(
        &self,
        st: &ConfigState,
        candidate: &Path,
        is_symlink: bool,
    ) -> Result<(), ConfigError> {
        Self::assert_public_path_lexical(st, candidate)?;
        if is_symlink {
            let real = canonicalize_existing_prefix(candidate);
            Self::assert_public_path_lexical(st, &real)?;
        }
        Ok(())
    }

    pub fn assert_public_path(&self, candidate: &Path) -> Result<(), ConfigError> {
        let st = self.snapshot();
        Self::assert_public_path_lexical(&st, candidate)?;
        let real_candidate = canonicalize_existing_prefix(candidate);
        if real_candidate != candidate {
            Self::assert_public_path_lexical(&st, &real_candidate)?;
        }
        Ok(())
    }

    pub fn open_allowed_file(
        &self,
        input_path: &str,
        access_mode: &str,
    ) -> Result<(fs::File, PathBuf, fs::Metadata), ConfigError> {
        let st = self.snapshot();
        let raw = if input_path.trim().is_empty() {
            "."
        } else {
            input_path
        };
        let normalized = normalize_wsl_path_for_host(&expand_home(raw), &st.allowed_roots);
        let candidate = resolve_against(&st.cwd, &normalized);
        Self::assert_public_path_lexical(&st, &candidate)?;

        #[cfg(windows)]
        let (file, final_path) = {
            use std::os::windows::fs::OpenOptionsExt;
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_SEQUENTIAL_SCAN,
            };
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_BACKUP_SEMANTICS)
                .open(&candidate)?;
            let handle = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
            let mut buf = [0u16; 512];
            let needed = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
            let real = if needed == 0 {
                strip_windows_verbatim_prefix(fs::canonicalize(&candidate)?)
            } else if (needed as usize) < buf.len() {
                strip_windows_verbatim_prefix(PathBuf::from(String::from_utf16_lossy(&buf[..needed as usize])))
            } else {
                let mut big = vec![0u16; needed as usize + 2];
                let n2 = unsafe { GetFinalPathNameByHandleW(handle, big.as_mut_ptr(), big.len() as u32, 0) };
                if n2 > 0 && (n2 as usize) < big.len() {
                    strip_windows_verbatim_prefix(PathBuf::from(String::from_utf16_lossy(&big[..n2 as usize])))
                } else {
                    strip_windows_verbatim_prefix(fs::canonicalize(&candidate)?)
                }
            };
            (file, real)
        };

        #[cfg(not(windows))]
        let (file, final_path) = {
            let file = fs::File::open(&candidate)?;
            let real = strip_windows_verbatim_prefix(fs::canonicalize(&candidate)?);
            (file, real)
        };

        if final_path != candidate {
            Self::assert_public_path_lexical(&st, &final_path)?;
        }
        let final_norm = normalize_path_key(&final_path);
        if access_mode == "read"
            && let Some(ref guide_norm) = st.guide_file_real_norm
            && final_norm == *guide_norm
        {
            let meta = file.metadata()?;
            return Ok((file, final_path, meta));
        }
        let inside = st
            .allowed_roots_real_norm
            .iter()
            .any(|root_norm| is_norm_path_inside(root_norm, &final_norm));
        if !inside {
            return Err(ConfigError::OutsideRoots(final_path.display().to_string()));
        }
        let meta = file.metadata()?;
        Ok((file, final_path, meta))
    }

    pub fn resolve_allowed_path(
        &self,
        input_path: &str,
        must_exist: bool,
        access_mode: &str,
    ) -> Result<PathBuf, ConfigError> {
        let st = self.snapshot();
        let raw = if input_path.trim().is_empty() {
            "."
        } else {
            input_path
        };
        let normalized = normalize_wsl_path_for_host(&expand_home(raw), &st.allowed_roots);
        let candidate = resolve_against(&st.cwd, &normalized);
        Self::assert_public_path_lexical(&st, &candidate)?;

        let final_path = if must_exist {
            let real = strip_windows_verbatim_prefix(fs::canonicalize(&candidate)?);
            Self::assert_public_path_lexical(&st, &real)?;
            real
        } else {
            let mut probe = candidate.clone();
            loop {
                match fs::symlink_metadata(&probe) {
                    Ok(_) => break,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        let Some(parent) = probe.parent() else { break };
                        if parent == probe {
                            break;
                        }
                        probe = parent.to_path_buf();
                    }
                    Err(err) => return Err(ConfigError::Io(err)),
                }
            }
            let real_base = strip_windows_verbatim_prefix(fs::canonicalize(&probe)?);
            let rel = candidate.strip_prefix(&probe).unwrap_or(Path::new(""));
            let joined = if rel.as_os_str().is_empty() {
                real_base
            } else {
                real_base.join(rel)
            };
            Self::assert_public_path_lexical(&st, &joined)?;
            joined
        };

        let final_norm = normalize_path_key(&final_path);
        if access_mode == "read"
            && let Some(ref guide_norm) = st.guide_file_real_norm
            && final_norm == *guide_norm
        {
            return Ok(final_path);
        }

        let inside = st
            .allowed_roots_real_norm
            .iter()
            .any(|root_norm| is_norm_path_inside(root_norm, &final_norm));
        if !inside {
            return Err(ConfigError::OutsideRoots(final_path.display().to_string()));
        }
        Ok(final_path)
    }

    pub fn load_guide_state(&self) -> GuideState {
        let now_ms = current_unix_ms();
        let path = self.snapshot().guide_file_path.clone();
        if let Ok(guard) = self.guide_cache.read()
            && let Some(cached) = guard.as_ref()
            && cached.path == path
            && now_ms.saturating_sub(cached.last_check_ms) < 500
        {
            return cached.state.clone();
        }

        let sig = file_sig(&path);
        if let Ok(mut guard) = self.guide_cache.write()
            && let Some(cached) = guard.as_mut()
            && cached.path == path
            && cached.sig == sig
        {
            cached.last_check_ms = now_ms;
            return cached.state.clone();
        }

        let path_str = path.display().to_string();
        let state = match sig {
            None => GuideState {
                path: path_str,
                exists: false,
                rules: Vec::new(),
                total_rules: 0,
                truncated: false,
            },
            Some(_) => match fs::read_to_string(&path) {
                Err(_) => GuideState {
                    path: path_str,
                    exists: true,
                    rules: Vec::new(),
                    total_rules: 0,
                    truncated: false,
                },
                Ok(raw) => {
                    let all_rules: Vec<String> = raw
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty() && !line.starts_with("<!--"))
                        .map(|line| line.chars().take(320).collect())
                        .collect();
                    let total = all_rules.len();
                    let cap = 60usize;
                    let truncated = total > cap;
                    let rules = all_rules.into_iter().take(cap).collect();
                    GuideState {
                        path: path_str,
                        exists: true,
                        rules,
                        total_rules: total,
                        truncated,
                    }
                }
            },
        };
        if let Ok(mut guard) = self.guide_cache.write() {
            *guard = Some(GuideCache {
                last_check_ms: now_ms,
                path,
                sig,
                state: state.clone(),
            });
        }
        state
    }

    pub fn build_server_instructions(&self) -> String {
        let st = self.snapshot();
        let guide = self.load_guide_state();
        let roots: Vec<String> = st.allowed_roots.iter().map(|p| p.display().to_string()).collect();
        let mut lines = vec![
            format!("{} ({}) v{} on {}/{}.", st.server_name, "hostmcp", st.version, st.platform, st.arch),
            format!("Allowed roots: {}", roots.join(", ")),
            format!(
                "Mode: {} (writes={}, shell={}, unsafe_shell={}, open={}, screenshot={}, gui={}).",
                if st.is_read_only_mode() { "read-only" } else if st.allow_shell { "full-control" } else { "read-write" },
                st.allow_writes,
                st.allow_shell,
                st.allow_unsafe_shell,
                st.allow_open,
                st.allow_screenshot,
                st.allow_gui
            ),
            "Prefer run_command over run_shell when no shell syntax is needed.".to_string(),
        ];
        if guide.exists && !guide.rules.is_empty() {
            lines.push(format!("Host GUIDE.md rules ({}):", guide.rules.len()));
            for rule in guide.rules.iter().take(20) {
                lines.push(format!("- {rule}"));
            }
        }
        lines.join("\n")
    }
}

pub fn current_platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "android") {
        "android"
    } else {
        "linux"
    }
}

pub fn platform_label(platform: &str) -> &'static str {
    match platform {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        "android" => "Android",
        _ => "Unknown",
    }
}

pub fn resolve_hostmcp_home() -> PathBuf {
    if let Ok(override_home) = env::var("HOSTMCP_HOME")
        && !override_home.trim().is_empty()
    {
        return PathBuf::from(override_home.trim());
    }
    dirs::home_dir()
        .unwrap_or_else(env::temp_dir)
        .join(".hostmcp")
}

pub fn resolve_profile_home(profile: &ProfileSlug) -> PathBuf {
    let base = resolve_hostmcp_home();
    if profile.is_empty() {
        base
    } else {
        base.join("profiles").join(profile.as_str())
    }
}

pub fn child_environment(base_env: Option<&BTreeMap<String, String>>) -> BTreeMap<String, String> {
    let mut env_map = match base_env {
        Some(m) => m.clone(),
        None => env::vars().collect(),
    };
    env_map.retain(|k, _| {
        !matches!(
            k.to_ascii_uppercase().as_str(),
            "SECRET_KEY"
                | "HOSTMCP_CONTROL_PIN"
                | "HOSTMCP_GUIDE_FILE"
                | "HOSTMCP_ENV_FILE"
                | "HOSTMCP_DAEMON_HANDSHAKE"
        )
    });
    env_map
}

pub fn parse_dotenv(content: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let text = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    for raw_line in text.lines() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(stripped) = line.strip_prefix("export ") {
            line = stripped.trim();
        }
        let Some(eq) = line.find('=') else {
            continue;
        };
        let key = line[..eq].trim();
        if key.is_empty() {
            continue;
        }
        let raw_val = line[eq + 1..].trim();
        let val = if let Some(inner) = raw_val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            inner
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
        } else if let Some(inner) = raw_val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            inner.to_string()
        } else if let Some(hash) = raw_val.find(" #") {
            raw_val[..hash].trim().to_string()
        } else {
            raw_val.to_string()
        };
        out.insert(key.to_string(), val);
    }
    out
}

fn parse_flag(val: Option<&String>) -> bool {
    matches!(
        val.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn resolve_server_name(raw: Option<&str>, platform: &str) -> String {
    if let Some(name) = raw
        && !name.trim().is_empty()
    {
        return name.trim().to_string();
    }
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| platform_label(platform).to_string());
    format!("HostMCP-{host}")
}

fn normalize_default_shell(raw: Option<&str>) -> String {
    match raw.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
        "pwsh" | "powershell" | "cmd" | "gitbash" | "bash" | "zsh" | "applescript" => {
            raw.unwrap_or("auto").trim().to_ascii_lowercase()
        }
        _ => "auto".to_string(),
    }
}

fn parse_roots(raw: Option<&str>, cwd: &Path) -> Vec<PathBuf> {
    let source = raw.unwrap_or(".");
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in env::split_paths(source) {
        if entry.as_os_str().is_empty() {
            continue;
        }
        let expanded = expand_home(&entry.to_string_lossy());
        let resolved = resolve_against(cwd, &expanded);
        let key = if cfg!(windows) {
            resolved.to_string_lossy().to_ascii_lowercase()
        } else {
            resolved.to_string_lossy().to_string()
        };
        if seen.insert(key) {
            out.push(resolved);
        }
    }
    if out.is_empty() {
        out.push(cwd.to_path_buf());
    }
    out
}

fn parse_safe_executables(raw: Option<&str>) -> BTreeSet<String> {
    match raw {
        Some(v) if !v.trim().is_empty() => v
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => DEFAULT_SAFE_EXECUTABLES.iter().map(|s| (*s).to_string()).collect(),
    }
}

pub fn expand_home(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed == "~"
        && let Some(home) = dirs::home_dir()
    {
        return home.display().to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest).display().to_string();
    }
    trimmed.to_string()
}

pub fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    if !cfg!(windows) {
        return path;
    }
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\").or_else(|| s.strip_prefix(r"\\?\unc\")) {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return PathBuf::from(rest);
        }
    }
    path
}

fn cached_home_dir() -> Option<&'static Path> {
    static HOME: OnceLock<Option<PathBuf>> = OnceLock::new();
    HOME.get_or_init(dirs::home_dir).as_deref()
}

pub fn normalize_path_key(path: &Path) -> String {
    let norm = strip_windows_verbatim_prefix(normalize_lexical(path));
    let mut s = norm.to_string_lossy().replace('\\', "/");
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    if cfg!(windows) {
        s.make_ascii_lowercase();
    }
    s
}

pub fn is_norm_path_inside(root_norm: &str, cand_norm: &str) -> bool {
    if root_norm == "/" {
        return cand_norm.starts_with('/');
    }
    cand_norm == root_norm
        || (cand_norm.starts_with(root_norm)
            && cand_norm.as_bytes().get(root_norm.len()) == Some(&b'/'))
}

pub fn root_needs_full_lexical_check(st: &ConfigState, root: &Path) -> (bool, bool) {
    let root_norm = normalize_path_key(root);
    let initial_in_browser = root_norm
        .split('/')
        .any(|seg| BROWSER_DIR_MARKERS.iter().any(|m| seg.eq_ignore_ascii_case(m)));
    let env_inside = is_norm_path_inside(&root_norm, &st.env_file_norm)
        || is_norm_path_inside(&root_norm, &st.env_file_real_norm);
    let home_overlap = st.home_dir_norm.as_deref().is_some_and(|h| {
        SENSITIVE_HOME_PREFIXES.iter().any(|p| {
            let full = format!("{h}/{p}");
            is_norm_path_inside(&root_norm, &full) || is_norm_path_inside(&full, &root_norm)
        })
    });
    (initial_in_browser, env_inside || home_overlap)
}

pub fn assert_public_child_name(
    st: &ConfigState,
    name: &str,
    is_dir: bool,
    in_browser_dir: bool,
    _check_env_or_home: bool,
) -> (Result<(), ConfigError>, bool) {
    if name.eq_ignore_ascii_case(".env")
        || (name.len() > 5 && name[..5].eq_ignore_ascii_case(".env."))
        || name.eq_ignore_ascii_case(".hostmcp-audit")
        || name.eq_ignore_ascii_case(".hostmcp-artifacts")
        || name.eq_ignore_ascii_case(".hostmcp-logs")
    {
        return (Err(ConfigError::PrivateRuntimePath), in_browser_dir);
    }
    let next_browser = in_browser_dir
        || (is_dir && BROWSER_DIR_MARKERS.iter().any(|m| name.eq_ignore_ascii_case(m)));
    if st.is_read_only_mode() || st.sensitive_path_guard {
        if SENSITIVE_DIR_SEGMENTS.iter().any(|m| name.eq_ignore_ascii_case(m)) {
            return (Err(ConfigError::SensitivePath), next_browser);
        }
        if !is_dir {
            if SENSITIVE_FILENAMES.iter().any(|m| name.eq_ignore_ascii_case(m)) {
                return (Err(ConfigError::SensitivePath), next_browser);
            }
            if let Some(dot) = name.rfind('.')
                && dot > 0
                && SENSITIVE_EXTENSIONS.iter().any(|ext| name[dot..].eq_ignore_ascii_case(ext))
            {
                return (Err(ConfigError::SensitivePath), next_browser);
            }
            if in_browser_dir
                && BROWSER_CREDENTIAL_FILES.iter().any(|m| name.eq_ignore_ascii_case(m))
            {
                return (Err(ConfigError::SensitivePath), next_browser);
            }
        }
    }
    (Ok(()), next_browser)
}

fn recompute_loopback_tables(st: &mut ConfigState) {
    let hosts = ["127.0.0.1", "localhost", "[::1]"];
    if st.port == 80 {
        st.loopback_hosts = [hosts[0].into(), hosts[1].into(), hosts[2].into()];
        st.loopback_origins = [
            "http://127.0.0.1".into(),
            "http://localhost".into(),
            "http://[::1]".into(),
        ];
    } else {
        st.loopback_hosts = [
            format!("127.0.0.1:{}", st.port),
            format!("localhost:{}", st.port),
            format!("[::1]:{}", st.port),
        ];
        st.loopback_origins = [
            format!("http://127.0.0.1:{}", st.port),
            format!("http://localhost:{}", st.port),
            format!("http://[::1]:{}", st.port),
        ];
    }
}

fn recompute_cached_paths(st: &mut ConfigState) {
    recompute_loopback_tables(st);
    st.env_file_norm = normalize_path_key(&st.env_file_path);
    st.env_file_real_norm = normalize_path_key(&canonicalize_existing_prefix(&st.env_file_path));
    st.guide_file_real_norm = if !st.guide_file_path.as_os_str().is_empty() {
        Some(normalize_path_key(&canonicalize_existing_prefix(&st.guide_file_path)))
    } else {
        None
    };
    st.allowed_roots_real_norm = st
        .allowed_roots
        .iter()
        .map(|root| {
            let resolved = fs::canonicalize(root)
                .map(strip_windows_verbatim_prefix)
                .unwrap_or_else(|_| strip_windows_verbatim_prefix(root.clone()));
            normalize_path_key(&resolved)
        })
        .collect();
    st.home_dir_norm = cached_home_dir().map(normalize_path_key);
}

fn normalize_wsl_path_for_host(input: &str, allowed_roots: &[PathBuf]) -> String {
    if !cfg!(windows) || !input.starts_with("/mnt/") {
        return input.to_string();
    }
    if Path::new(input).exists() {
        return input.to_string();
    }
    if let Some(rest) = input.strip_prefix("/mnt/") {
        let mut chars = rest.chars();
        if let (Some(drive), Some('/')) = (chars.next(), chars.next())
            && drive.is_ascii_alphabetic()
        {
            let tail: String = chars.collect();
            let cand = format!("{}:\\{}", drive.to_ascii_uppercase(), tail.replace('/', "\\"));
            if Path::new(&cand).exists()
                || allowed_roots.iter().any(|r| {
                    r.to_string_lossy()
                        .to_ascii_lowercase()
                        .starts_with(&format!("{}:", drive.to_ascii_lowercase()))
                })
            {
                return cand;
            }
        }
    }
    input.to_string()
}

fn resolve_against(cwd: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    };
    normalize_lexical(&joined)
}

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(n) => out.push(n),
        }
    }
    out
}

pub fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
    let abs = normalize_lexical(path);
    let mut existing = abs.clone();
    while !existing.exists() {
        let Some(parent) = existing.parent() else {
            return strip_windows_verbatim_prefix(abs);
        };
        if parent == existing {
            return strip_windows_verbatim_prefix(abs);
        }
        existing = parent.to_path_buf();
    }
    match fs::canonicalize(&existing) {
        Ok(real_base) => {
            let clean = strip_windows_verbatim_prefix(real_base);
            let rel = abs.strip_prefix(&existing).unwrap_or(Path::new(""));
            if rel.as_os_str().is_empty() {
                clean
            } else {
                clean.join(rel)
            }
        }
        Err(_) => strip_windows_verbatim_prefix(abs),
    }
}

pub fn is_path_inside(root: &Path, candidate: &Path) -> bool {
    let root_norm = normalize_path_key(root);
    let cand_norm = normalize_path_key(candidate);
    is_norm_path_inside(&root_norm, &cand_norm)
}

fn is_private_runtime_component(path: &Path) -> bool {
    for comp in path.components() {
        let os = comp.as_os_str();
        let Some(s) = os.to_str() else {
            continue;
        };
        if s.eq_ignore_ascii_case(".env")
            || (s.len() > 5 && s[..5].eq_ignore_ascii_case(".env."))
            || s.eq_ignore_ascii_case(".hostmcp-audit")
            || s.eq_ignore_ascii_case(".hostmcp-artifacts")
            || s.eq_ignore_ascii_case(".hostmcp-logs")
        {
            return true;
        }
    }
    false
}

fn is_sensitive_path_fast(candidate: &Path, home_norm: Option<&str>) -> bool {
    let raw = candidate.to_string_lossy();
    let mut prev_seg = String::new();
    let mut base = String::new();
    let mut saw_browser_dir = false;
    let mut count = 0usize;

    for seg in raw.split(['/', '\\']).filter(|s| !s.is_empty()) {
        if count > 0 {
            if BROWSER_DIR_MARKERS.iter().any(|m| prev_seg.eq_ignore_ascii_case(m)) {
                saw_browser_dir = true;
            }
            if SENSITIVE_DIR_SEGMENTS.iter().any(|m| prev_seg.eq_ignore_ascii_case(m)) {
                return true;
            }
        }
        prev_seg.clear();
        prev_seg.push_str(&base);
        base.clear();
        base.push_str(seg);
        count += 1;
    }
    if count == 0 {
        return false;
    }
    if SENSITIVE_DIR_SEGMENTS.iter().any(|m| base.eq_ignore_ascii_case(m)) {
        return true;
    }
    if SENSITIVE_FILENAMES.iter().any(|m| base.eq_ignore_ascii_case(m)) {
        return true;
    }
    if let Some(dot) = base.rfind('.')
        && dot > 0
        && SENSITIVE_EXTENSIONS.iter().any(|ext| base[dot..].eq_ignore_ascii_case(ext))
    {
        return true;
    }
    if count >= 2 && prev_seg.eq_ignore_ascii_case(".docker") && base.eq_ignore_ascii_case("config.json") {
        return true;
    }
    if saw_browser_dir && BROWSER_CREDENTIAL_FILES.iter().any(|m| base.eq_ignore_ascii_case(m)) {
        return true;
    }
    if let Some(home_prefix) = home_norm {
        let cand_norm = normalize_path_key(candidate);
        if is_norm_path_inside(home_prefix, &cand_norm) {
            let rel = cand_norm[home_prefix.len()..].trim_start_matches('/');
            if !rel.is_empty()
                && SENSITIVE_HOME_PREFIXES
                    .iter()
                    .any(|p| rel == *p || (rel.starts_with(p) && rel.as_bytes().get(p.len()) == Some(&b'/')))
            {
                return true;
            }
        }
    }
    false
}

pub fn is_sensitive_path(candidate: &Path, home_dir: Option<&Path>) -> bool {
    let home_norm = home_dir.map(normalize_path_key);
    is_sensitive_path_fast(candidate, home_norm.as_deref())
}

fn resolve_or_create_secret_key(from_env: Option<&String>, artifact_dir: &Path) -> String {
    if let Some(s) = from_env
        && !s.trim().is_empty()
    {
        return s.trim().to_string();
    }
    let key_file = artifact_dir.join("secret-key.txt");
    if let Ok(stored) = fs::read_to_string(&key_file)
        && !stored.trim().is_empty()
    {
        return stored.trim().to_string();
    }
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    let generated = hex::encode(bytes);
    let _ = ensure_private_dir(artifact_dir);
    let _ = write_bytes_atomic(&key_file, generated.as_bytes());
    generated
}

#[derive(Serialize, Deserialize)]
struct DeviceIdentityFile {
    device_id: String,
}

pub fn resolve_or_create_device_id(artifact_dir: &Path, platform: &str, instance_id: &str) -> String {
    let file_path = artifact_dir.join("device-id.json");
    if let Ok(Some(rec)) = read_json_file::<DeviceIdentityFile>(&file_path)
        && !rec.device_id.trim().is_empty()
    {
        return rec.device_id;
    }
    let mut rand_bytes = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let prefix = if instance_id.is_empty() {
        platform.to_string()
    } else {
        let mut h = Sha256::new();
        h.update(instance_id.as_bytes());
        format!("{platform}_{}", &hex::encode(h.finalize())[..4])
    };
    let device_id = format!("{prefix}_{}", hex::encode(rand_bytes));
    let _ = ensure_private_dir(artifact_dir);
    let _ = write_json_atomic(&file_path, &DeviceIdentityFile { device_id: device_id.clone() });
    device_id
}

fn file_sig(path: &Path) -> Option<(Option<SystemTime>, u64)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.modified().ok(), meta.len()))
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_and_private_paths_are_blocked() {
        let tmp = std::env::temp_dir().join(format!("hostmcp-cfg-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let mut overrides = BTreeMap::new();
        overrides.insert("HOSTMCP_ROOTS".into(), tmp.display().to_string());
        overrides.insert("HOSTMCP_RUNTIME_DIR".into(), tmp.join("rt").display().to_string());
        let cfg = RuntimeConfig::load(ConfigOptions {
            cwd: tmp.clone(),
            env_overrides: overrides,
            env_file_override: Some(tmp.join(".env")),
        });

        assert!(cfg.resolve_allowed_path(".env", false, "read").is_err());
        assert!(cfg.resolve_allowed_path(".ssh/id_rsa", false, "read").is_err());
        assert!(cfg.resolve_allowed_path("../outside.txt", false, "read").is_err());
        assert!(cfg.resolve_allowed_path("rt/.hostmcp-artifacts/secret-key.txt", false, "read").is_err());
        assert!(is_sensitive_path(
            Path::new("/home/u/.config/google-chrome/Default/Login Data"),
            Some(Path::new("/home/u"))
        ));
        let ok_file = tmp.join("hello.txt");
        fs::write(&ok_file, "ok").unwrap();
        assert!(cfg.resolve_allowed_path("hello.txt", true, "read").is_ok());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dotenv_hot_reload_updates_caps_and_rotates_secret() {
        let tmp = std::env::temp_dir().join(format!("hostmcp-reload-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let env_file = tmp.join(".env");
        fs::write(&env_file, "SECRET_KEY=first-secret\nALLOW_WRITES=0\n").unwrap();
        let mut overrides = BTreeMap::new();
        overrides.insert("HOSTMCP_ROOTS".into(), tmp.display().to_string());
        overrides.insert("HOSTMCP_RUNTIME_DIR".into(), tmp.join("rt").display().to_string());
        let cfg = RuntimeConfig::load(ConfigOptions {
            cwd: tmp.clone(),
            env_overrides: overrides,
            env_file_override: Some(env_file.clone()),
        });
        let mut rx = cfg.subscribe_secret_rotation();
        let fp1 = cfg.snapshot().auth_fingerprint();
        assert!(!cfg.snapshot().allow_writes);

        fs::write(&env_file, "SECRET_KEY=second-secret\nALLOW_WRITES=1\n").unwrap();
        assert!(cfg.reload(true));
        let st = cfg.snapshot();
        assert!(st.allow_writes);
        assert_ne!(st.auth_fingerprint(), fp1);
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.prev_secret, "first-secret");
        assert_eq!(ev.next_secret, "second-secret");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn assert_public_dir_entry_blocks_sensitive_and_tracks_relax_generation() {
        let tmp = std::env::temp_dir().join(format!("hostmcp-dir-guard-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let env_file = tmp.join(".env");
        let key_file = tmp.join("server.key");
        let ok_file = tmp.join("normal.txt");
        fs::write(&env_file, "SECRET_KEY=abc\n").unwrap();
        fs::write(&key_file, "key").unwrap();
        fs::write(&ok_file, "ok").unwrap();

        let mut overrides = BTreeMap::new();
        overrides.insert("HOSTMCP_ROOTS".into(), tmp.display().to_string());
        overrides.insert("HOSTMCP_RUNTIME_DIR".into(), tmp.join("rt").display().to_string());
        let cfg = RuntimeConfig::load(ConfigOptions {
            cwd: tmp.clone(),
            env_overrides: overrides,
            env_file_override: Some(env_file.clone()),
        });
        let st = cfg.snapshot();
        assert!(cfg.assert_public_dir_entry(&st, &env_file, false).is_err());
        assert!(cfg.assert_public_dir_entry(&st, &key_file, false).is_err());
        assert!(cfg.assert_public_dir_entry(&st, &ok_file, false).is_ok());

        let gen_before = st.config_generation;
        assert!(cfg.set_relax_tool_annotations(true));
        let st_after = cfg.snapshot();
        assert!(st_after.config_generation > gen_before);
        assert!(st_after.relax_tool_annotations);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn platform_uses_rust_os_names() {
        let p = current_platform();
        assert_ne!(p, "win32");
        assert_ne!(p, "darwin");
        assert_eq!(platform_label("windows"), "Windows");
        assert_eq!(platform_label("macos"), "macOS");
        assert_eq!(platform_label("linux"), "Linux");
        assert_eq!(platform_label("android"), "Android");
    }
}
