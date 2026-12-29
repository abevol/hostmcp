#[cfg(all(unix, not(target_os = "macos")))]
use crate::core::config::RuntimeConfig;
#[cfg(all(unix, not(target_os = "macos")))]
use crate::tools::desktop::DesktopAvailability;
#[cfg(all(unix, not(target_os = "macos")))]
use serde_json::{json, Value};
#[cfg(all(unix, not(target_os = "macos")))]
use std::path::Path;
#[cfg(all(unix, not(target_os = "macos")))]
use std::process::Stdio;
#[cfg(all(unix, not(target_os = "macos")))]
use std::time::Duration;
#[cfg(all(unix, not(target_os = "macos")))]
use tokio::process::Command;

#[cfg(all(unix, not(target_os = "macos")))]
fn resolve_backend(config: &RuntimeConfig) -> &'static str {
    let mode = config.snapshot().linux_desktop.to_ascii_lowercase();
    if mode == "0" || mode == "false" || mode == "off" || mode == "none" {
        return "none";
    }
    if mode == "hyprland" || std::env::var("HYPRLAND_INSTANCE_SIGNATURE").is_ok_and(|v| !v.is_empty()) {
        return "hyprland";
    }
    if mode == "x11" {
        return "x11";
    }
    if std::env::var("WAYLAND_DISPLAY").is_ok_and(|v| !v.is_empty()) {
        return "wayland";
    }
    if std::env::var("DISPLAY").is_ok_and(|v| !v.is_empty()) {
        return "x11";
    }
    "none"
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn detect_linux_desktop(config: &RuntimeConfig) -> DesktopAvailability {
    match resolve_backend(config) {
        "none" => DesktopAvailability::Headless {
            reason: "No active Linux display session (DISPLAY/WAYLAND_DISPLAY/HYPRLAND_INSTANCE_SIGNATURE unset)".into(),
        },
        backend => DesktopAvailability::Available {
            backend: format!("linux-{backend}"),
        },
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
async fn run_cmd(bin: &str, args: &[&str], timeout_ms: u64) -> Result<String, String> {
    let child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("Missing Linux desktop utility \"{bin}\". Install it to enable this action.")
            } else {
                e.to_string()
            }
        })?;
    let out = tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait_with_output())
        .await
        .map_err(|_| format!("{bin} timed out"))?
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub async fn window_or_cursor(action: &str, args: &Value) -> Result<Value, String> {
    if action == "cursor" {
        let out = run_cmd("xdotool", &["getmouselocation", "--shell"], 5_000).await?;
        let mut x = None;
        let mut y = None;
        for line in out.lines() {
            if let Some(v) = line.strip_prefix("X=") { x = v.trim().parse::<i32>().ok(); }
            if let Some(v) = line.strip_prefix("Y=") { y = v.trim().parse::<i32>().ok(); }
        }
        return match (x, y) {
            (Some(xv), Some(yv)) => Ok(json!({ "x": xv, "y": yv })),
            _ => Err("Could not parse xdotool cursor location.".into()),
        };
    }
    let is_hypr = std::env::var("HYPRLAND_INSTANCE_SIGNATURE").is_ok_and(|v| !v.is_empty());
    if is_hypr {
        if action == "focus" {
            let wid = args.get("window_id").and_then(|v| v.as_str()).ok_or("window_id required")?;
            run_cmd("hyprctl", &["dispatch", "focuswindow", &format!("address:{wid}")], 5_000).await?;
            return Ok(json!({ "ok": true, "window_id": wid }));
        }
        let out = run_cmd("hyprctl", &["-j", "clients"], 5_000).await?;
        let windows: Value = serde_json::from_str(&out).unwrap_or_else(|_| json!([]));
        if action == "list_apps" {
            let apps: Vec<String> = windows
                .as_array()
                .map(|arr| {
                    let mut list = Vec::new();
                    for w in arr {
                        if let Some(c) = w.get("class").and_then(|v| v.as_str())
                            && !c.is_empty()
                            && !list.contains(&c.to_string())
                        {
                            list.push(c.to_string());
                        }
                    }
                    list
                })
                .unwrap_or_default();
            return Ok(json!({ "backend": "linux-hyprland", "apps": apps }));
        }
        return Ok(json!({ "backend": "linux-hyprland", "windows": windows }));
    }
    if action == "focus" {
        let wid = args.get("window_id").and_then(|v| v.as_str()).ok_or("window_id required")?;
        run_cmd("xdotool", &["windowactivate", wid], 5_000).await?;
        return Ok(json!({ "ok": true, "window_id": wid }));
    }
    let out = run_cmd("wmctrl", &["-lpGx"], 5_000).await?;
    let rows: Vec<Value> = out
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 9 { return None; }
            Some(json!({
                "window_id": parts[0],
                "desktop": parts[1],
                "pid": parts[2].parse::<u32>().unwrap_or(0),
                "class": parts[7],
                "title": parts[8..].join(" "),
            }))
        })
        .collect();
    if action == "list_apps" {
        let mut apps = Vec::new();
        for w in &rows {
            if let Some(c) = w.get("class").and_then(|v| v.as_str())
                && !apps.contains(&c.to_string())
            {
                apps.push(c.to_string());
            }
        }
        return Ok(json!({ "backend": "linux-x11", "apps": apps }));
    }
    Ok(json!({ "backend": "linux-x11", "windows": rows }))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub async fn pointer(action: &str, x: i32, y: i32) -> Result<Value, String> {
    let xs = x.to_string();
    let ys = y.to_string();
    run_cmd("xdotool", &["mousemove", "--", &xs, &ys], 5_000).await?;
    if action != "move" {
        let button = match action {
            "right_click" => "3",
            "middle_click" => "2",
            _ => "1",
        };
        if action == "double_click" {
            run_cmd("xdotool", &["click", "--repeat", "2", "--delay", "80", button], 5_000).await?;
        } else {
            run_cmd("xdotool", &["click", button], 5_000).await?;
        }
    }
    Ok(json!({ "ok": true, "action": action, "x": x, "y": y }))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub async fn type_text(text: &str) -> Result<Value, String> {
    if std::env::var("WAYLAND_DISPLAY").is_ok_and(|v| !v.is_empty()) {
        if run_cmd("wtype", &["--", text], 10_000).await.is_ok() {
            return Ok(json!({ "ok": true, "length": text.chars().count(), "tool": "wtype" }));
        }
    }
    run_cmd("xdotool", &["type", "--clearmodifiers", "--delay", "12", "--", text], 15_000).await?;
    Ok(json!({ "ok": true, "length": text.chars().count(), "tool": "xdotool" }))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub async fn press_keys(keys: &[String]) -> Result<Value, String> {
    let combo = keys.join("+");
    run_cmd("xdotool", &["key", "--clearmodifiers", "--", &combo], 8_000).await?;
    Ok(json!({ "ok": true, "keys": keys }))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub async fn screenshot(out_file: &Path, window_id: Option<&str>, _app: &str) -> Result<Vec<u8>, String> {
    let out_s = out_file.display().to_string();
    if let Some(wid) = window_id && !wid.is_empty() {
        let candidates: &[(&str, Vec<&str>)] = &[
            ("import", vec!["-window", wid, &out_s]),
            ("maim", vec!["-i", wid, &out_s]),
        ];
        for (cmd, args) in candidates {
            if run_cmd(cmd, args, 15_000).await.is_ok() && out_file.exists() {
                return std::fs::read(out_file).map_err(|e| e.to_string());
            }
        }
        return Err("Missing X11 window screenshot tool (import or maim).".into());
    }
    let candidates: Vec<(&str, Vec<&str>)> = if std::env::var("WAYLAND_DISPLAY").is_ok_and(|v| !v.is_empty()) {
        vec![("grim", vec![&out_s]), ("scrot", vec![&out_s]), ("maim", vec![&out_s])]
    } else {
        vec![("scrot", vec![&out_s]), ("maim", vec![&out_s]), ("import", vec!["-window", "root", &out_s])]
    };
    for (cmd, args) in candidates {
        if run_cmd(cmd, &args, 15_000).await.is_ok() && out_file.exists() {
            return std::fs::read(out_file).map_err(|e| e.to_string());
        }
    }
    Err("Missing Linux screenshot tool (tried grim, scrot, maim, import).".into())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub async fn open_target(target: &str) -> Result<(), String> {
    run_cmd("xdg-open", &[target], 10_000).await?;
    Ok(())
}
