pub mod desktop;
pub mod diagnostics;
pub mod filesystem;
pub mod patch;
pub mod port_proxy;
pub mod search;
pub mod system;

use crate::core::audit::{json_byte_len, AuditEvent, AuditLogger};
use crate::core::auth::AuthService;
use crate::core::config::RuntimeConfig;
use crate::core::port_proxy::PortProxy;
use crate::core::types::AuthContext;
use crate::mcp::protocol::error_result;
use crate::tools::desktop::DesktopAvailability;
use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast;

pub type ToolFuture<'a> = Pin<Box<dyn Future<Output = Value> + Send + 'a>>;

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

#[derive(Clone)]
pub struct ToolRegistry {
    config: RuntimeConfig,
    auth: AuthService,
    audit: AuditLogger,
    port_proxy: PortProxy,
    tools_changed_tx: Arc<broadcast::Sender<()>>,
    tools: Arc<BTreeMap<String, Arc<dyn ToolHandler>>>,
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

        Self {
            config,
            auth,
            audit,
            port_proxy,
            tools_changed_tx,
            tools: Arc::new(map),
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

    fn is_computer_visible(&self) -> bool {
        let st = self.config.snapshot();
        if !(st.allow_gui || st.allow_screenshot || st.allow_open) {
            return false;
        }
        self.desktop_availability().is_available()
    }

    pub fn descriptors_for(&self, auth_ctx: &AuthContext) -> Vec<Value> {
        let st = self.config.snapshot();
        let is_oauth = matches!(auth_ctx, AuthContext::OAuthBearer { .. }) && st.capabilities().oauth;
        let show_pin = !auth_ctx.is_secret_or_local()
            && (st.has_configured_control_pin() || st.require_oauth_approval_pin);
        let relax = st.relax_tool_annotations
            && matches!(
                auth_ctx,
                AuthContext::LocalLoopback { .. } | AuthContext::SecretKey { .. } | AuthContext::OAuthBearer { .. }
            );
        let computer_visible = self.is_computer_visible();

        let mut out = Vec::new();
        for name in ORDERED_TOOL_NAMES {
            if *name == "computer" && !computer_visible {
                continue;
            }
            let Some(tool) = self.tools.get(*name) else {
                continue;
            };
            let mut desc = tool.descriptor();
            if !show_pin && let Some(props) = desc.get_mut("inputSchema").and_then(|s| s.get_mut("properties")).and_then(|p| p.as_object_mut()) {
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
                } else if !is_oauth && let Some(ann) = obj.get_mut("annotations").and_then(|v| v.as_object_mut()) {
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
        out
    }

    pub fn tools_hash(&self, auth_ctx: &AuthContext) -> String {
        let list = self.descriptors_for(auth_ctx);
        let bytes = serde_json::to_vec(&list).unwrap_or_default();
        let mut h = Sha256::new();
        h.update(bytes);
        hex::encode(h.finalize())[..16].to_string()
    }

    pub async fn call_tool(&self, name: &str, args: Value, auth_ctx: &AuthContext) -> Value {
        let started = Instant::now();
        let req_bytes = json_byte_len(&args);
        let caller = auth_ctx.caller().map(|c| c.id.clone());

        let result = if name == "computer" && !self.is_computer_visible() {
            let reason = match self.desktop_availability() {
                DesktopAvailability::Headless { reason } => {
                    format!("Desktop GUI tool 'computer' is unavailable on this headless host: {reason}")
                }
                DesktopAvailability::Available { .. } => {
                    "Desktop GUI tool 'computer' is disabled (enable ALLOW_GUI, ALLOW_SCREENSHOT, or ALLOW_OPEN).".to_string()
                }
            };
            error_result(reason, Some("HEADLESS_UNAVAILABLE"))
        } else if let Some(tool) = self.tools.get(name) {
            if !args.is_object() {
                error_result(
                    format!("Invalid arguments for {name}: expected JSON object."),
                    Some("INVALID_ARGUMENTS"),
                )
            } else {
                let ctx = ToolContext {
                    config: self.config.clone(),
                    auth: self.auth.clone(),
                    audit: self.audit.clone(),
                    port_proxy: self.port_proxy.clone(),
                    tools_changed_tx: self.tools_changed_tx.clone(),
                    auth_ctx: auth_ctx.clone(),
                };
                tool.call(args, &ctx).await
            }
        } else {
            error_result(format!("Unknown tool: {name}"), Some("NOT_FOUND"))
        };

        let is_err = result.get("isError").and_then(|v| v.as_bool()).unwrap_or(false);
        let error_code = result
            .get("structuredContent")
            .and_then(|sc| sc.get("code"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        let error_msg = if is_err {
            result
                .get("content")
                .and_then(|c| c.get(0))
                .and_then(|i| i.get("text"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned)
        } else {
            None
        };
        let res_bytes = json_byte_len(&result);
        self.audit.record(AuditEvent {
            time: Utc::now().to_rfc3339(),
            tool: name.to_string(),
            ok: !is_err,
            auth_kind: auth_ctx.kind_str().to_string(),
            duration_ms: started.elapsed().as_millis() as u64,
            req_bytes,
            res_bytes,
            caller,
            denied: if error_code.as_deref() == Some("UNAUTHORIZED") { Some(true) } else { None },
            error_code,
            error: error_msg,
        });
        result
    }
}
