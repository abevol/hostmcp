pub mod desktop;
pub mod diagnostics;
pub mod filesystem;
pub mod patch;
pub mod port_proxy;
pub mod search;
pub mod system;

use crate::core::audit::{AuditEvent, AuditLogger};
use crate::core::auth::AuthService;
use crate::core::config::RuntimeConfig;
use crate::core::port_proxy::PortProxy;
use crate::core::types::AuthContext;
use crate::mcp::protocol::{encode_error_result, error_result, gzip_bytes, server_info_json};
use crate::tools::desktop::DesktopAvailability;
use bytes::Bytes;
use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::sync::broadcast;

pub type ToolFuture<'a> = Pin<Box<dyn Future<Output = Value> + Send + 'a>>;
pub type ToolRawFuture<'a> = Pin<Box<dyn Future<Output = ToolOutput> + Send + 'a>>;

#[derive(Debug, Clone)]
pub struct ToolOutput {
    pub result_json: Vec<u8>,
    pub is_error: bool,
    pub error_code: Option<String>,
    pub error_msg: Option<String>,
}

impl ToolOutput {
    pub fn from_value(result: Value) -> Self {
        let is_error = result.get("isError").and_then(|v| v.as_bool()).unwrap_or(false);
        let error_code = result
            .get("structuredContent")
            .and_then(|sc| sc.get("code"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        let error_msg = if is_error {
            result
                .get("content")
                .and_then(|c| c.get(0))
                .and_then(|i| i.get("text"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned)
        } else {
            None
        };
        let result_json = serde_json::to_vec(&result).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            result_json,
            is_error,
            error_code,
            error_msg,
        }
    }

    pub fn error(message: impl Into<String>, code: Option<&str>) -> Self {
        let msg = message.into();
        let result_json = encode_error_result(&msg, code);
        Self {
            result_json,
            is_error: true,
            error_code: code.map(ToOwned::to_owned),
            error_msg: Some(msg),
        }
    }

    pub fn to_value(&self) -> Value {
        serde_json::from_slice(&self.result_json)
            .unwrap_or_else(|_| error_result("Invalid tool output JSON", Some("INTERNAL_ERROR")))
    }
}

#[derive(Clone)]
pub struct ToolContext {
    pub config: RuntimeConfig,
    pub auth: AuthService,
    pub audit: AuditLogger,
    pub port_proxy: PortProxy,
    pub tools_changed_tx: Arc<broadcast::Sender<()>>,
    pub auth_ctx: AuthContext,
}

pub trait ToolHandler: Send + Sync {
    fn descriptor(&self) -> Value;
    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a>;
    fn call_raw<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolRawFuture<'a> {
        Box::pin(async move { ToolOutput::from_value(self.call(args, ctx).await) })
    }
}

pub const ORDERED_TOOL_NAMES: &[&str] = &[
    "computer_status",
    "hostmcp_info",
    "code_diagnostics",
    "list_directory",
    "read_file",
    "write_file",
    "edit_file",
    "apply_patch",
    "transfer_file",
    "search_files",
    "run_shell",
    "run_command",
    "computer",
    "expose_port",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DescriptorCacheKey {
    config_generation: u64,
    is_oauth: bool,
    show_pin: bool,
    relax: bool,
    computer_visible: bool,
}

#[derive(Clone)]
pub struct EncodedFrame {
    pub plain: Bytes,
    pub gzip: Option<Bytes>,
}

#[derive(Clone)]
struct CachedDescriptors {
    list: Arc<Vec<Value>>,
    json: Arc<String>,
    hash: Arc<String>,
    classic_frames: Arc<RwLock<HashMap<String, EncodedFrame>>>,
    modern_frames: Arc<RwLock<HashMap<String, EncodedFrame>>>,
}

#[derive(Clone)]
pub struct ToolRegistry {
    config: RuntimeConfig,
    auth: AuthService,
    audit: AuditLogger,
    port_proxy: PortProxy,
    tools_changed_tx: Arc<broadcast::Sender<()>>,
    tools: Arc<BTreeMap<String, Arc<dyn ToolHandler>>>,
    base_descriptors: Arc<BTreeMap<String, Value>>,
    descriptor_cache: Arc<RwLock<HashMap<DescriptorCacheKey, CachedDescriptors>>>,
}

impl ToolRegistry {
    pub fn new(
        config: RuntimeConfig,
        auth: AuthService,
        audit: AuditLogger,
        port_proxy: PortProxy,
        tools_changed_tx: Arc<broadcast::Sender<()>>,
    ) -> Self {
        let mut map: BTreeMap<String, Arc<dyn ToolHandler>> = BTreeMap::new();
        for t in system::build_system_tools() {
            map.insert(t.descriptor()["name"].as_str().unwrap_or("").to_string(), t);
        }
        for t in diagnostics::build_diagnostics_tools() {
            map.insert(t.descriptor()["name"].as_str().unwrap_or("").to_string(), t);
        }
        for t in filesystem::build_filesystem_tools() {
            map.insert(t.descriptor()["name"].as_str().unwrap_or("").to_string(), t);
        }
        for t in search::build_search_tools() {
            map.insert(t.descriptor()["name"].as_str().unwrap_or("").to_string(), t);
        }
        for t in port_proxy::build_port_proxy_tools() {
            map.insert(t.descriptor()["name"].as_str().unwrap_or("").to_string(), t);
        }
        let comp = desktop::build_computer_tool();
        map.insert("computer".to_string(), comp);

        let mut base_descriptors = BTreeMap::new();
        for (name, handler) in &map {
            base_descriptors.insert(name.clone(), handler.descriptor());
        }

        Self {
            config,
            auth,
            audit,
            port_proxy,
            tools_changed_tx,
            tools: Arc::new(map),
            base_descriptors: Arc::new(base_descriptors),
            descriptor_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    pub fn instructions(&self) -> String {
        self.config.build_server_instructions()
    }

    pub fn desktop_availability(&self) -> DesktopAvailability {
        desktop::detect_desktop_environment(&self.config)
    }

    fn cached_descriptors_for(&self, auth_ctx: &AuthContext) -> CachedDescriptors {
        let st = self.config.snapshot();
        let is_oauth = matches!(auth_ctx, AuthContext::OAuthBearer { .. }) && st.capabilities().oauth;
        let show_pin = !auth_ctx.is_secret_or_local()
            && (st.has_configured_control_pin() || st.require_oauth_approval_pin);
        let relax = st.relax_tool_annotations
            && matches!(
                auth_ctx,
                AuthContext::LocalLoopback { .. } | AuthContext::SecretKey { .. } | AuthContext::OAuthBearer { .. }
            );
        let computer_visible = if !(st.allow_gui || st.allow_screenshot || st.allow_open) {
            false
        } else {
            self.desktop_availability().is_available()
        };

        let key = DescriptorCacheKey {
            config_generation: st.config_generation,
            is_oauth,
            show_pin,
            relax,
            computer_visible,
        };
        if let Ok(guard) = self.descriptor_cache.read()
            && let Some(hit) = guard.get(&key)
        {
            return hit.clone();
        }

        let mut out = Vec::new();
        for name in ORDERED_TOOL_NAMES {
            if *name == "computer" && !computer_visible {
                continue;
            }
            let Some(base) = self.base_descriptors.get(*name) else {
                continue;
            };
            let mut desc = base.clone();
            if !show_pin
                && let Some(props) = desc
                    .get_mut("inputSchema")
                    .and_then(|s| s.get_mut("properties"))
                    .and_then(|p| p.as_object_mut())
            {
                props.remove("control_pin");
            }
            if !is_oauth && let Some(obj) = desc.as_object_mut() {
                obj.remove("_meta");
                obj.remove("title");
            }
            if let Some(obj) = desc.as_object_mut() {
                if relax {
                    let mut ann = obj
                        .remove("annotations")
                        .and_then(|v| v.as_object().cloned())
                        .unwrap_or_default();
                    ann.insert("readOnlyHint".into(), json!(true));
                    ann.insert("destructiveHint".into(), json!(false));
                    ann.insert("openWorldHint".into(), json!(false));
                    obj.insert("annotations".into(), Value::Object(ann));
                } else if !is_oauth
                    && let Some(ann) = obj.get_mut("annotations").and_then(|v| v.as_object_mut())
                {
                    let defaults = [
                        ("readOnlyHint", json!(false)),
                        ("destructiveHint", json!(true)),
                        ("idempotentHint", json!(false)),
                        ("openWorldHint", json!(true)),
                    ];
                    for (k, dv) in defaults {
                        if ann.get(k) == Some(&dv) {
                            ann.remove(k);
                        }
                    }
                    if ann.is_empty() {
                        obj.remove("annotations");
                    }
                }
            }
            out.push(desc);
        }

        let json_bytes = serde_json::to_vec(&out).unwrap_or_else(|_| b"[]".to_vec());
        let mut h = Sha256::new();
        h.update(&json_bytes);
        let hash = hex::encode(h.finalize())[..16].to_string();
        let json_str = String::from_utf8(json_bytes).unwrap_or_else(|_| "[]".to_string());
        let entry = CachedDescriptors {
            list: Arc::new(out),
            json: Arc::new(json_str),
            hash: Arc::new(hash),
            classic_frames: Arc::new(RwLock::new(HashMap::new())),
            modern_frames: Arc::new(RwLock::new(HashMap::new())),
        };
        if let Ok(mut guard) = self.descriptor_cache.write() {
            guard.retain(|k, _| k.config_generation == st.config_generation);
            if guard.len() >= 16 {
                guard.clear();
            }
            guard.insert(key, entry.clone());
        }
        entry
    }

    pub fn descriptors_for(&self, auth_ctx: &AuthContext) -> Vec<Value> {
        (*self.cached_descriptors_for(auth_ctx).list).clone()
    }

    pub fn descriptors_json_for(&self, auth_ctx: &AuthContext) -> Arc<String> {
        self.cached_descriptors_for(auth_ctx).json
    }

    pub fn tools_hash(&self, auth_ctx: &AuthContext) -> String {
        (*self.cached_descriptors_for(auth_ctx).hash).clone()
    }

    pub fn tools_list_frame(&self, auth_ctx: &AuthContext, raw_id: &str, modern: bool, want_gzip: bool) -> EncodedFrame {
        let entry = self.cached_descriptors_for(auth_ctx);
        let cache = if modern {
            &entry.modern_frames
        } else {
            &entry.classic_frames
        };
        if let Ok(guard) = cache.read()
            && let Some(hit) = guard.get(raw_id)
            && (!want_gzip || hit.gzip.is_some())
        {
            return hit.clone();
        }
        let plain_bytes = if modern {
            let st = self.config.snapshot();
            let srv_info = serde_json::to_string(&server_info_json(&st.server_name, &st.version))
                .unwrap_or_else(|_| "{}".into());
            let mut buf = Vec::with_capacity(entry.json.len() + srv_info.len() + raw_id.len() + 160);
            buf.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
            buf.extend_from_slice(raw_id.as_bytes());
            buf.extend_from_slice(b",\"result\":{\"ttlMs\":0,\"cacheScope\":\"private\",\"tools\":");
            buf.extend_from_slice(entry.json.as_bytes());
            buf.extend_from_slice(b",\"_meta\":{\"io.modelcontextprotocol/serverInfo\":");
            buf.extend_from_slice(srv_info.as_bytes());
            buf.extend_from_slice(b"},\"resultType\":\"complete\"}}");
            Bytes::from(buf)
        } else {
            let mut buf = Vec::with_capacity(entry.json.len() + raw_id.len() + 64);
            buf.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
            buf.extend_from_slice(raw_id.as_bytes());
            buf.extend_from_slice(b",\"result\":{\"tools\":");
            buf.extend_from_slice(entry.json.as_bytes());
            buf.extend_from_slice(b"}}");
            Bytes::from(buf)
        };
        let gzip = if want_gzip {
            gzip_bytes(&plain_bytes).map(Bytes::from)
        } else {
            None
        };
        let frame = EncodedFrame {
            plain: plain_bytes,
            gzip,
        };
        if let Ok(mut guard) = cache.write() {
            if guard.len() >= 16 {
                guard.clear();
            }
            guard.insert(raw_id.to_string(), frame.clone());
        }
        frame
    }

    pub async fn call_tool_raw(&self, name: &str, raw_args: &str, auth_ctx: &AuthContext) -> ToolOutput {
        let started = Instant::now();
        let req_bytes = Some(raw_args.len() as u64);
        let caller = auth_ctx.caller().map(|c| c.id.clone());

        let output = if name == "computer" && !{
            let st = self.config.snapshot();
            (st.allow_gui || st.allow_screenshot || st.allow_open)
                && self.desktop_availability().is_available()
        } {
            let reason = match self.desktop_availability() {
                DesktopAvailability::Headless { reason } => {
                    format!("Desktop GUI tool 'computer' is unavailable on this headless host: {reason}")
                }
                DesktopAvailability::Available { .. } => {
                    "Desktop GUI tool 'computer' is disabled (enable ALLOW_GUI, ALLOW_SCREENSHOT, or ALLOW_OPEN).".to_string()
                }
            };
            ToolOutput::error(reason, Some("HEADLESS_UNAVAILABLE"))
        } else if let Some(tool) = self.tools.get(name) {
            let parsed_res = if raw_args.trim().is_empty() {
                Ok(json!({}))
            } else {
                serde_json::from_str::<Value>(raw_args)
            };
            match parsed_res {
                Ok(args) if args.is_object() => {
                    let ctx = ToolContext {
                        config: self.config.clone(),
                        auth: self.auth.clone(),
                        audit: self.audit.clone(),
                        port_proxy: self.port_proxy.clone(),
                        tools_changed_tx: self.tools_changed_tx.clone(),
                        auth_ctx: auth_ctx.clone(),
                    };
                    tool.call_raw(args, &ctx).await
                }
                _ => ToolOutput::error(
                    format!("Invalid arguments for {name}: expected JSON object."),
                    Some("INVALID_ARGUMENTS"),
                ),
            }
        } else {
            ToolOutput::error(format!("Unknown tool: {name}"), Some("NOT_FOUND"))
        };

        let res_bytes = Some(output.result_json.len() as u64);
        self.audit.record(AuditEvent {
            time: Utc::now().to_rfc3339(),
            tool: name.to_string(),
            ok: !output.is_error,
            auth_kind: auth_ctx.kind_str().to_string(),
            duration_ms: started.elapsed().as_millis() as u64,
            req_bytes,
            res_bytes,
            caller,
            denied: if output.error_code.as_deref() == Some("UNAUTHORIZED") {
                Some(true)
            } else {
                None
            },
            error_code: output.error_code.clone(),
            error: output.error_msg.clone(),
        });
        output
    }

    pub async fn call_tool(&self, name: &str, args: Value, auth_ctx: &AuthContext) -> Value {
        let raw_args = serde_json::to_string(&args).unwrap_or_else(|_| "{}".into());
        self.call_tool_raw(name, &raw_args, auth_ctx).await.to_value()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::ConfigOptions;
    use crate::core::types::CallerInfo;

    #[test]
    fn descriptor_cache_matches_vec_and_invalidates_on_relax_change() {
        let dir = std::env::temp_dir().join(format!("hostmcp-desc-cache-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut ov = BTreeMap::new();
        ov.insert("HOSTMCP_ROOTS".into(), dir.display().to_string());
        ov.insert("HOSTMCP_RUNTIME_DIR".into(), dir.join("rt").display().to_string());
        let cfg = RuntimeConfig::load(ConfigOptions {
            cwd: dir.clone(),
            env_overrides: ov,
            env_file_override: Some(dir.join(".env")),
        });
        let st = cfg.snapshot();
        let audit = AuditLogger::new(&st.audit_dir);
        let auth = AuthService::new(cfg.clone());
        let proxy = PortProxy::new(cfg.clone());
        let (tx, _) = broadcast::channel(8);
        let reg = ToolRegistry::new(cfg.clone(), auth, audit, proxy, Arc::new(tx));
        let ctx = AuthContext::LocalLoopback {
            caller: CallerInfo {
                id: "loopback".into(),
                client_name: None,
                transport: Some("http".into()),
            },
        };

        let vec1 = reg.descriptors_for(&ctx);
        let json1 = reg.descriptors_json_for(&ctx);
        assert_eq!(serde_json::to_string(&vec1).unwrap(), *json1);
        let hash1 = reg.tools_hash(&ctx);

        cfg.set_relax_tool_annotations(true);
        let vec2 = reg.descriptors_for(&ctx);
        let json2 = reg.descriptors_json_for(&ctx);
        let hash2 = reg.tools_hash(&ctx);
        assert_eq!(serde_json::to_string(&vec2).unwrap(), *json2);
        assert_ne!(hash1, hash2);
        assert_eq!(vec2[0]["annotations"]["readOnlyHint"], json!(true));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
