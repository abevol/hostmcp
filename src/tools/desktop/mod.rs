pub mod linux;
pub mod macos;
pub mod windows;

use crate::core::config::RuntimeConfig;
use crate::core::types::DesktopBackendInfo;
use crate::mcp::protocol::{error_result, ok_result};
use crate::tools::{ToolContext, ToolFuture, ToolHandler};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

pub const COMPUTER_ACTIONS: &[&str] = &[
    "windows",
    "list_apps",
    "window_state",
    "screenshot",
    "cursor",
    "open",
    "click",
    "right_click",
    "double_click",
    "middle_click",
    "move",
    "type",
    "key",
    "wait",
    "focus",
    "batch",
];

#[derive(Debug, Clone)]
pub enum DesktopAvailability {
    Available { backend: String },
    Headless { reason: String },
}

impl DesktopAvailability {
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }

    pub fn info(&self) -> DesktopBackendInfo {
        match self {
            Self::Available { backend } => DesktopBackendInfo {
                available: true,
                backend: backend.clone(),
                reason: None,
            },
            Self::Headless { reason } => DesktopBackendInfo {
                available: false,
                backend: "none".into(),
                reason: Some(reason.clone()),
            },
        }
    }
}

pub fn detect_desktop_environment(config: &RuntimeConfig) -> DesktopAvailability {
    let base = config.base_env();
    let is_forced_headless = |k: &str| {
        base.get(k)
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    };
    if is_forced_headless("HOSTMCP_PRELOGIN_HEADLESS")
        || is_forced_headless("HOSTMCP_HEADLESS")
        || std::env::var("HOSTMCP_PRELOGIN_HEADLESS").ok().as_deref() == Some("1")
        || std::env::var("HOSTMCP_HEADLESS").ok().as_deref() == Some("1")
    {
        return DesktopAvailability::Headless {
            reason: "Forced headless mode via HOSTMCP_HEADLESS/HOSTMCP_PRELOGIN_HEADLESS".into(),
        };
    }

    #[cfg(windows)]
    {
        windows::detect_windows_desktop()
    }
    #[cfg(target_os = "macos")]
    {
        macos::detect_macos_desktop()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux::detect_linux_desktop(config)
    }
}

fn validate_coords(args: &Value) -> Result<(i32, i32), String> {
    let x = args.get("x").and_then(|v| v.as_i64()).ok_or("x and y are required.")?;
    let y = args.get("y").and_then(|v| v.as_i64()).ok_or("x and y are required.")?;
    if !(-32768..=32767).contains(&x) || !(-32768..=32767).contains(&y) {
        return Err("Invalid screen coordinates.".into());
    }
    Ok((x as i32, y as i32))
}

async fn run_one(args: &Value, ctx: &ToolContext) -> Value {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("").trim();
    let pin = args.get("control_pin").and_then(|v| v.as_str());
    let st = ctx.config.snapshot();

    if action == "wait" {
        if let Err(e) = ctx.auth.require_control_auth(pin, &ctx.auth_ctx) {
            return error_result(e.message, Some(e.code));
        }
        let ms = args.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(0).min(5000);
        tokio::time::sleep(Duration::from_millis(ms)).await;
        let payload = json!({ "ok": true, "wait_ms": ms });
        return ok_result("Wait completed.", Some(payload));
    }

    if action == "screenshot" {
        if let Err(e) = ctx.auth.require_capability("ALLOW_SCREENSHOT", st.allow_screenshot, pin, &ctx.auth_ctx) {
            return error_result(e.message, Some(e.code));
        }
        let window_id = args.get("window_id").and_then(|v| v.as_str().map(ToOwned::to_owned).or_else(|| v.as_u64().map(|n| n.to_string())));
        let app = args.get("app").and_then(|v| v.as_str()).unwrap_or("");
        return dispatch_screenshot(ctx, window_id.as_deref(), app).await;
    }

    if action == "open" {
        if let Err(e) = ctx.auth.require_capability("ALLOW_OPEN", st.allow_open, pin, &ctx.auth_ctx) {
            return error_result(e.message, Some(e.code));
        }
        let Some(target) = args.get("target").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
            return error_result("target is required for open.", Some("INVALID_ARGUMENTS"));
        };
        let background = args.get("background").and_then(|v| v.as_bool()).unwrap_or(false);
        return dispatch_open(ctx, target, background).await;
    }

    let is_readonly_action = matches!(action, "windows" | "list_apps" | "window_state" | "cursor");
    if is_readonly_action {
        if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
            return error_result(e.message, Some(e.code));
        }
        if !st.allow_gui && !st.allow_screenshot {
            return error_result("ALLOW_GUI or ALLOW_SCREENSHOT is disabled.", Some("CAPABILITY_DISABLED"));
        }
    } else if let Err(e) = ctx.auth.require_capability("ALLOW_GUI", st.allow_gui, pin, &ctx.auth_ctx) {
        return error_result(e.message, Some(e.code));
    }

    match action {
        "windows" | "list_apps" | "window_state" | "focus" | "cursor" => {
            dispatch_window_or_cursor(ctx, action, args).await
        }
        "move" | "click" | "right_click" | "double_click" | "middle_click" => {
            let (x, y) = match validate_coords(args) {
                Ok(c) => c,
                Err(msg) => return error_result(msg, Some("INVALID_ARGUMENTS")),
            };
            dispatch_pointer(ctx, action, x, y).await
        }
        "type" => {
            let Some(text) = args.get("text").and_then(|v| v.as_str()) else {
                return error_result("text is required.", Some("INVALID_ARGUMENTS"));
            };
            if text.len() > 16_000 {
                return error_result("Text exceeds 16KB limit.", Some("INVALID_ARGUMENTS"));
            }
            let restore = args.get("restoreClipboard").and_then(|v| v.as_bool()).unwrap_or(true);
            dispatch_type(ctx, text, restore).await
        }
        "key" => {
            let keys: Vec<String> = if let Some(arr) = args.get("keys").and_then(|v| v.as_array()) {
                arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).filter(|s| !s.is_empty()).collect()
            } else if let Some(single) = args.get("key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                vec![single.to_string()]
            } else {
                Vec::new()
            };
            if keys.is_empty() || keys.len() > 8 {
                return error_result("Provide 1-8 key names in key or keys.", Some("INVALID_ARGUMENTS"));
            }
            let hold_ms = args.get("holdMs").and_then(|v| v.as_u64()).unwrap_or(60).clamp(10, 2000);
            dispatch_keys(ctx, &keys, hold_ms).await
        }
        _ => error_result(format!("Unsupported computer action: {action}"), Some("INVALID_ARGUMENTS")),
    }
}

async fn dispatch_screenshot(ctx: &ToolContext, window_id: Option<&str>, app: &str) -> Value {
    let artifact_dir = ctx.config.snapshot().artifact_dir.clone();
    let _ = std::fs::create_dir_all(&artifact_dir);
    let out_file = artifact_dir.join(format!("screenshot-{}.png", uuid::Uuid::new_v4().simple()));
    let res = {
        #[cfg(windows)]
        { windows::screenshot(&out_file, window_id, app).await }
        #[cfg(target_os = "macos")]
        { macos::screenshot(&out_file, window_id, app).await }
        #[cfg(all(unix, not(target_os = "macos")))]
        { linux::screenshot(&out_file, window_id, app).await }
    };
    let out = match res {
        Ok(bytes) => {
            use base64::engine::general_purpose::STANDARD as B64;
            use base64::Engine;
            json!({
                "content": [
                    { "type": "image", "data": B64.encode(&bytes), "mimeType": "image/png" },
                    { "type": "text", "text": format!("Captured screenshot ({} bytes).", bytes.len()) }
                ],
                "structuredContent": { "mimeType": "image/png", "bytes": bytes.len() }
            })
        }
        Err(msg) => error_result(msg, Some("INTERNAL_ERROR")),
    };
    let _ = std::fs::remove_file(&out_file);
    out
}

async fn dispatch_open(ctx: &ToolContext, target: &str, background: bool) -> Value {
    let is_url = target.starts_with("http://") || target.starts_with("https://");
    let resolved = if is_url {
        target.to_string()
    } else if target.contains('/') || target.contains('\\') || target.starts_with('.') || target.starts_with('~') {
        match ctx.config.resolve_allowed_path(target, true, "read") {
            Ok(p) => p.display().to_string(),
            Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
        }
    } else {
        target.to_string()
    };
    let res = {
        #[cfg(windows)]
        { windows::open_target(&resolved, background).await }
        #[cfg(target_os = "macos")]
        { macos::open_target(&resolved, background).await }
        #[cfg(all(unix, not(target_os = "macos")))]
        { linux::open_target(&resolved).await }
    };
    match res {
        Ok(()) => {
            let payload = json!({ "ok": true, "target": resolved, "background": background });
            ok_result(payload.to_string(), Some(payload))
        }
        Err(msg) => error_result(msg, Some("INTERNAL_ERROR")),
    }
}

async fn dispatch_window_or_cursor(_ctx: &ToolContext, action: &str, args: &Value) -> Value {
    let res = {
        #[cfg(windows)]
        { windows::window_or_cursor(action, args).await }
        #[cfg(target_os = "macos")]
        { macos::window_or_cursor(action, args).await }
        #[cfg(all(unix, not(target_os = "macos")))]
        { linux::window_or_cursor(action, args).await }
    };
    match res {
        Ok(val) => ok_result(val.to_string(), Some(val)),
        Err(msg) => error_result(msg, Some("INTERNAL_ERROR")),
    }
}

async fn dispatch_pointer(_ctx: &ToolContext, action: &str, x: i32, y: i32) -> Value {
    let res = {
        #[cfg(windows)]
        { windows::pointer(action, x, y).await }
        #[cfg(target_os = "macos")]
        { macos::pointer(action, x, y).await }
        #[cfg(all(unix, not(target_os = "macos")))]
        { linux::pointer(action, x, y).await }
    };
    match res {
        Ok(val) => ok_result(val.to_string(), Some(val)),
        Err(msg) => error_result(msg, Some("INTERNAL_ERROR")),
    }
}

async fn dispatch_type(
    _ctx: &ToolContext,
    text: &str,
    #[cfg_attr(not(windows), allow(unused_variables))] restore: bool,
) -> Value {
    let res = {
        #[cfg(windows)]
        { windows::type_text(text, restore).await }
        #[cfg(target_os = "macos")]
        { macos::type_text(text).await }
        #[cfg(all(unix, not(target_os = "macos")))]
        { linux::type_text(text).await }
    };
    match res {
        Ok(val) => ok_result(val.to_string(), Some(val)),
        Err(msg) => error_result(msg, Some("INTERNAL_ERROR")),
    }
}

async fn dispatch_keys(
    _ctx: &ToolContext,
    keys: &[String],
    #[cfg_attr(not(windows), allow(unused_variables))] hold_ms: u64,
) -> Value {
    let res = {
        #[cfg(windows)]
        { windows::press_keys(keys, hold_ms).await }
        #[cfg(target_os = "macos")]
        { macos::press_keys(keys).await }
        #[cfg(all(unix, not(target_os = "macos")))]
        { linux::press_keys(keys).await }
    };
    match res {
        Ok(val) => ok_result(val.to_string(), Some(val)),
        Err(msg) => error_result(msg, Some("INTERNAL_ERROR")),
    }
}

struct ComputerTool;
impl ToolHandler for ComputerTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "computer",
            "title": "Control computer",
            "description": "Inspect or control desktop windows, capture screenshots, open targets, or execute batch steps (up to 20, screenshot last).",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "action": { "type": "string", "enum": COMPUTER_ACTIONS },
                    "window_id": { "type": "string" },
                    "app": { "type": "string" },
                    "target": { "type": "string" },
                    "background": { "type": "boolean" },
                    "x": { "type": "integer", "minimum": -32768, "maximum": 32767 },
                    "y": { "type": "integer", "minimum": -32768, "maximum": 32767 },
                    "text": { "type": "string" },
                    "key": { "type": "string" },
                    "keys": { "type": "array", "items": { "type": "string" } },
                    "holdMs": { "type": "integer", "minimum": 10, "maximum": 2000 },
                    "restoreClipboard": { "type": "boolean" },
                    "wait_ms": { "type": "integer", "minimum": 0, "maximum": 5000 },
                    "steps": { "type": "array", "minItems": 1, "maxItems": 20, "items": { "type": "object" } },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let pin = args.get("control_pin").cloned();
            if let Some(steps) = args.get("steps").and_then(|v| v.as_array()) {
                if steps.is_empty() || steps.len() > 20 {
                    return error_result("steps must contain 1 to 20 items.", Some("INVALID_ARGUMENTS"));
                }
                for (idx, step) in steps.iter().enumerate() {
                    let act = step.get("action").and_then(|v| v.as_str()).unwrap_or("");
                    if act.is_empty() || act == "batch" || !COMPUTER_ACTIONS.contains(&act) {
                        return error_result(format!("Invalid batch step action at index {idx}: {act}"), Some("INVALID_ARGUMENTS"));
                    }
                    if act == "screenshot" && idx + 1 != steps.len() {
                        return error_result("screenshot is only allowed as the final batch step.", Some("INVALID_ARGUMENTS"));
                    }
                }
                let mut results = Vec::new();
                let mut images = Vec::new();
                for (idx, step) in steps.iter().enumerate() {
                    let mut s = step.clone();
                    if let (Some(p), Some(m)) = (&pin, s.as_object_mut()) {
                        m.insert("control_pin".into(), p.clone());
                    }
                    let res = run_one(&s, ctx).await;
                    let is_err = res.get("isError").and_then(|v| v.as_bool()).unwrap_or(false);
                    if let Some(content) = res.get("content").and_then(|v| v.as_array()) {
                        for item in content {
                            if item.get("type").and_then(|v| v.as_str()) == Some("image") {
                                images.push(item.clone());
                            }
                        }
                    }
                    results.push(json!({
                        "action": step.get("action"),
                        "ok": !is_err,
                        "result": res.get("structuredContent").cloned().unwrap_or(Value::Null),
                    }));
                    if is_err {
                        let payload = json!({ "ok": false, "failed_step": idx, "executed": results.len(), "results": results });
                        let mut content = images;
                        content.push(json!({ "type": "text", "text": payload.to_string() }));
                        return json!({ "isError": true, "content": content, "structuredContent": payload });
                    }
                }
                let payload = json!({ "ok": true, "results": results });
                let mut content = images;
                content.push(json!({ "type": "text", "text": payload.to_string() }));
                return json!({ "content": content, "structuredContent": payload });
            }

            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
            if action.is_empty() || action == "batch" {
                return error_result("action or steps is required.", Some("INVALID_ARGUMENTS"));
            }
            run_one(&args, ctx).await
        })
    }
}

pub fn build_computer_tool() -> Arc<dyn ToolHandler> {
    Arc::new(ComputerTool)
}
