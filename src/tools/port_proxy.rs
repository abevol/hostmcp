use crate::mcp::protocol::{error_result, ok_result};
use crate::tools::{ToolContext, ToolFuture, ToolHandler};
use serde_json::{json, Value};
use std::sync::Arc;

struct ExposePortTool;

impl ToolHandler for ExposePortTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "expose_port",
            "title": "Expose local port preview",
            "description": "Expose local HTTP port or reverse relay under /p/<token>/; returns url, expiresAt, relayUrl/relayKey.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "action": { "type": "string", "enum": ["open", "list", "close"] },
                    "mode": { "type": "string", "enum": ["local", "reverse"] },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "ttlMinutes": { "type": "integer", "minimum": 1, "maximum": 120 },
                    "label": { "type": "string", "maxLength": 60 },
                    "token": { "type": "string", "maxLength": 64 },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let pin = args.get("control_pin").and_then(|v| v.as_str());
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("open")
                .trim()
                .to_ascii_lowercase();

            if action == "list" {
                if let Err(err) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                    return error_result(err.message, Some(err.code));
                }
                let tunnels = ctx.port_proxy.list();
                let payload = json!({ "ok": true, "count": tunnels.len(), "tunnels": tunnels });
                return ok_result(payload.to_string(), Some(payload));
            }

            let allow_open = ctx.config.snapshot().allow_open;
            if let Err(err) = ctx.auth.require_capability("ALLOW_OPEN", allow_open, pin, &ctx.auth_ctx) {
                return error_result(err.message, Some(err.code));
            }

            if action == "close" {
                let tok = args.get("token").and_then(|v| v.as_str());
                let port = args.get("port").and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok());
                let (removed, active_count) = ctx.port_proxy.close(tok, port);
                let payload = json!({
                    "ok": true,
                    "removedCount": removed.len(),
                    "removed": removed,
                    "activeCount": active_count,
                });
                return ok_result(payload.to_string(), Some(payload));
            }

            let mode = args
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("local");
            let port = args.get("port").and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok());
            let ttl = args.get("ttlMinutes").and_then(|v| v.as_u64());
            let label = args.get("label").and_then(|v| v.as_str());

            match ctx.port_proxy.open(mode, port, ttl, label) {
                Ok((info, reused, active_count)) => {
                    let mut payload = serde_json::to_value(info).unwrap_or_else(|_| json!({}));
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert("ok".into(), json!(true));
                        obj.insert("reused".into(), json!(reused));
                        obj.insert("activeCount".into(), json!(active_count));
                    }
                    ok_result(payload.to_string(), Some(payload))
                }
                Err(msg) => error_result(msg, Some("INVALID_ARGUMENTS")),
            }
        })
    }
}

pub fn build_port_proxy_tools() -> Vec<Arc<dyn ToolHandler>> {
    vec![Arc::new(ExposePortTool)]
}
