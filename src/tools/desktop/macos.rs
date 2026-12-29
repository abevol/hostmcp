#[cfg(target_os = "macos")]
use crate::tools::desktop::DesktopAvailability;
#[cfg(target_os = "macos")]
use serde_json::{json, Value};
#[cfg(target_os = "macos")]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Stdio;
#[cfg(target_os = "macos")]
use std::time::Duration;
#[cfg(target_os = "macos")]
use tokio::process::Command;

#[cfg(target_os = "macos")]
pub fn detect_macos_desktop() -> DesktopAvailability {
    let ok = std::process::Command::new("/usr/bin/pgrep")
        .args(["-x", "WindowServer"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if ok {
        DesktopAvailability::Available {
            backend: "macos-osascript".into(),
        }
    } else {
        DesktopAvailability::Headless {
            reason: "No active macOS WindowServer session detected".into(),
        }
    }
}

#[cfg(target_os = "macos")]
async fn run_cmd(bin: &str, args: &[&str], timeout_ms: u64) -> Result<String, String> {
    let child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| e.to_string())?;
    let out = tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait_with_output())
        .await
        .map_err(|_| format!("{bin} timed out"))?
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(target_os = "macos")]
pub async fn window_or_cursor(action: &str, args: &Value) -> Result<Value, String> {
    if action == "cursor" {
        let out = run_cmd(
            "/usr/bin/osascript",
            &["-l", "JavaScript", "-e", r#"ObjC.import("CoreGraphics"); const e=$.CGEventCreate(null); const p=$.CGEventGetLocation(e); JSON.stringify({x:p.x,y:p.y})"#],
            5_000,
        )
        .await?;
        return serde_json::from_str(out.trim()).map_err(|e| e.to_string());
    }
    if action == "list_apps" {
        let out = run_cmd(
            "/usr/bin/osascript",
            &["-l", "JavaScript", "-e", r#"const se=Application("System Events"); JSON.stringify(se.processes.whose({backgroundOnly:false}).name())"#],
            10_000,
        )
        .await?;
        let apps: Value = serde_json::from_str(out.trim()).unwrap_or_else(|_| json!([]));
        return Ok(json!({ "backend": "macos-osascript", "apps": apps }));
    }
    if action == "focus" {
        let app = args.get("app").and_then(|v| v.as_str()).unwrap_or("");
        if app.is_empty() {
            return Err("app is required to focus on macOS.".into());
        }
        let escaped = app.replace('\\', "\\\\").replace('"', "\\\"");
        run_cmd(
            "/usr/bin/osascript",
            &["-e", &format!("tell application \"{escaped}\" to activate")],
            8_000,
        )
        .await?;
        return Ok(json!({ "ok": true, "app": app }));
    }
    let out = run_cmd(
        "/usr/bin/osascript",
        &["-l", "JavaScript", "-e", r#"const se=Application("System Events"); const rows=[]; se.processes.whose({backgroundOnly:false})().forEach(p=>{try{p.windows().forEach(w=>{rows.push({app:p.name(),title:w.name()});});}catch(e){}}); JSON.stringify(rows)"#],
        10_000,
    )
    .await?;
    let windows: Value = serde_json::from_str(out.trim()).unwrap_or_else(|_| json!([]));
    Ok(json!({ "backend": "macos-osascript", "windows": windows }))
}

#[cfg(target_os = "macos")]
pub async fn pointer(action: &str, x: i32, y: i32) -> Result<Value, String> {
    let script = format!(
        r#"ObjC.import("CoreGraphics");
const pt = {{x:{x},y:{y}}};
const move = $.CGEventCreateMouseEvent(null, $.kCGEventMouseMoved, pt, 0);
$.CGEventPost($.kCGHIDEventTap, move);
const act = "{action}";
if (act !== "move") {{
  const downT = act === "right_click" ? $.kCGEventRightMouseDown : act === "middle_click" ? $.kCGEventOtherMouseDown : $.kCGEventLeftMouseDown;
  const upT = act === "right_click" ? $.kCGEventRightMouseUp : act === "middle_click" ? $.kCGEventOtherMouseUp : $.kCGEventLeftMouseUp;
  const btn = act === "right_click" ? 1 : act === "middle_click" ? 2 : 0;
  const clicks = act === "double_click" ? 2 : 1;
  for (let i=0;i<clicks;i++) {{
    $.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent(null, downT, pt, btn));
    $.CGEventPost($.kCGHIDEventTap, $.CGEventCreateMouseEvent(null, upT, pt, btn));
  }}
}}
JSON.stringify({{ok:true,action:act,x:{x},y:{y}}})"#
    );
    let out = run_cmd("/usr/bin/osascript", &["-l", "JavaScript", "-e", &script], 8_000).await?;
    serde_json::from_str(out.trim()).map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
pub async fn type_text(text: &str) -> Result<Value, String> {
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    run_cmd(
        "/usr/bin/osascript",
        &["-e", &format!("tell application \"System Events\" to keystroke \"{escaped}\"")],
        10_000,
    )
    .await?;
    Ok(json!({ "ok": true, "length": text.chars().count() }))
}

#[cfg(target_os = "macos")]
pub async fn press_keys(keys: &[String]) -> Result<Value, String> {
    let joined = keys.join("+");
    let escaped = joined.replace('\\', "\\\\").replace('"', "\\\"");
    run_cmd(
        "/usr/bin/osascript",
        &["-e", &format!("tell application \"System Events\" to keystroke \"{escaped}\"")],
        8_000,
    )
    .await?;
    Ok(json!({ "ok": true, "keys": keys }))
}

#[cfg(target_os = "macos")]
pub async fn screenshot(out_file: &Path, window_id: Option<&str>, _app: &str) -> Result<Vec<u8>, String> {
    let out_s = out_file.display().to_string();
    if let Some(wid) = window_id && !wid.is_empty() {
        run_cmd("/usr/sbin/screencapture", &["-x", "-l", wid, &out_s], 15_000).await?;
    } else {
        run_cmd("/usr/sbin/screencapture", &["-x", &out_s], 15_000).await?;
    }
    std::fs::read(out_file).map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
pub async fn open_target(target: &str, background: bool) -> Result<(), String> {
    if background {
        run_cmd("/usr/bin/open", &["-g", target], 10_000).await?;
    } else {
        run_cmd("/usr/bin/open", &[target], 10_000).await?;
    }
    Ok(())
}
