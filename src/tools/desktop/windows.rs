#[cfg(windows)]
use crate::tools::desktop::DesktopAvailability;
#[cfg(windows)]
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(windows)]
use base64::Engine;
#[cfg(windows)]
use serde_json::{json, Value};
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::process::Stdio;
#[cfg(windows)]
use std::time::Duration;
#[cfg(windows)]
use tokio::process::Command;

#[cfg(windows)]
pub fn detect_windows_desktop() -> DesktopAvailability {
    static IS_SESSION_ZERO: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let is_zero = *IS_SESSION_ZERO.get_or_init(|| {
        unsafe extern "system" {
            fn GetCurrentProcessId() -> u32;
            fn ProcessIdToSessionId(dwProcessId: u32, pSessionId: *mut u32) -> i32;
        }
        let mut session_id: u32 = 0;
        let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
        ok != 0 && session_id == 0
    });
    if is_zero {
        DesktopAvailability::Headless {
            reason: "Windows Session 0 (non-interactive service)".into(),
        }
    } else {
        DesktopAvailability::Available {
            backend: "windows-powershell".into(),
        }
    }
}

#[cfg(windows)]
async fn run_ps(script: &str, envs: &[(&str, &str)], sta: bool, timeout_ms: u64) -> Result<String, String> {
    let mut cmd = Command::new("powershell.exe");
    cmd.arg("-NoLogo").arg("-NoProfile").arg("-NonInteractive");
    if sta {
        cmd.arg("-STA");
    }
    cmd.arg("-Command")
        .arg(script)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .creation_flags(0x0800_0000);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let child = cmd.spawn().map_err(|e| e.to_string())?;
    let out = tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait_with_output())
        .await
        .map_err(|_| format!("PowerShell desktop bridge timed out after {timeout_ms}ms"))?
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("PowerShell exited with {}", out.status.code().unwrap_or(1))
        } else {
            err
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(windows)]
fn resolve_vk(key: &str) -> Result<u8, String> {
    let norm = key.trim().to_ascii_uppercase().replace(' ', "_");
    if norm.len() == 1 && norm.as_bytes()[0].is_ascii_alphanumeric() {
        return Ok(norm.as_bytes()[0]);
    }
    if let Some(rest) = norm.strip_prefix('F')
        && let Ok(n) = rest.parse::<u8>()
        && (1..=24).contains(&n)
    {
        return Ok(0x6f + n);
    }
    match norm.as_str() {
        "BACKSPACE" => Ok(0x08),
        "TAB" => Ok(0x09),
        "ENTER" | "RETURN" => Ok(0x0d),
        "SHIFT" => Ok(0x10),
        "CTRL" | "CONTROL" => Ok(0x11),
        "ALT" => Ok(0x12),
        "PAUSE" => Ok(0x13),
        "CAPSLOCK" | "CAPS_LOCK" => Ok(0x14),
        "ESC" | "ESCAPE" => Ok(0x1b),
        "SPACE" => Ok(0x20),
        "PAGEUP" | "PAGE_UP" => Ok(0x21),
        "PAGEDOWN" | "PAGE_DOWN" => Ok(0x22),
        "END" => Ok(0x23),
        "HOME" => Ok(0x24),
        "LEFT" => Ok(0x25),
        "UP" => Ok(0x26),
        "RIGHT" => Ok(0x27),
        "DOWN" => Ok(0x28),
        "PRINTSCREEN" | "PRINT_SCREEN" => Ok(0x2c),
        "INSERT" | "INS" => Ok(0x2d),
        "DELETE" | "DEL" => Ok(0x2e),
        "WIN" | "WINDOWS" | "META" | "COMMAND" => Ok(0x5b),
        "NUMLOCK" | "NUM_LOCK" => Ok(0x90),
        "SCROLLLOCK" | "SCROLL_LOCK" => Ok(0x91),
        _ => Err(format!("Unsupported Windows key \"{key}\".")),
    }
}

#[cfg(windows)]
pub async fn window_or_cursor(action: &str, args: &Value) -> Result<Value, String> {
    if action == "cursor" {
        let out = run_ps(
            "Add-Type -AssemblyName System.Windows.Forms; $p=[System.Windows.Forms.Cursor]::Position; Write-Output \"$($p.X),$($p.Y)\"",
            &[],
            true,
            10_000,
        )
        .await?;
        let trimmed = out.trim();
        let (xs, ys) = trimmed.split_once(',').ok_or("Could not read cursor position.")?;
        let x: i32 = xs.trim().parse().map_err(|_| "Invalid cursor X")?;
        let y: i32 = ys.trim().parse().map_err(|_| "Invalid cursor Y")?;
        return Ok(json!({ "x": x, "y": y }));
    }

    if action == "focus" {
        let wid = args.get("window_id").and_then(|v| v.as_str()).unwrap_or("");
        let app = args.get("app").and_then(|v| v.as_str()).unwrap_or("");
        let script = r#"
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class HmcpFocus {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
}
"@
$target = [IntPtr]::Zero
if ($env:HMCP_WID) {
  $target = [IntPtr][int64]$env:HMCP_WID
} else {
  $p = Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and ($_.ProcessName -like "*$env:HMCP_APP*" -or $_.MainWindowTitle -like "*$env:HMCP_APP*") } | Select-Object -First 1
  if ($p) { $target = $p.MainWindowHandle }
}
if ($target -eq [IntPtr]::Zero) { throw "Window not found." }
[HmcpFocus]::ShowWindow($target, 9) | Out-Null
[HmcpFocus]::SetForegroundWindow($target) | Out-Null
Write-Output ([int64]$target)
"#;
        let out = run_ps(script, &[("HMCP_WID", wid), ("HMCP_APP", app)], false, 10_000).await?;
        return Ok(json!({ "ok": true, "window_id": out.trim() }));
    }

    let script = r#"
$ErrorActionPreference='Stop'
$list = @(Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -ne '' } | ForEach-Object {
  [PSCustomObject]@{
    window_id = [string][int64]$_.MainWindowHandle
    pid = [int]$_.Id
    app = [string]$_.ProcessName
    title = [string]$_.MainWindowTitle
  }
})
ConvertTo-Json -InputObject $list -Compress
"#;
    let out = run_ps(script, &[], false, 10_000).await?;
    let trimmed = out.trim();
    let windows: Value = if trimmed.is_empty() {
        json!([])
    } else {
        serde_json::from_str(trimmed).unwrap_or_else(|_| json!([]))
    };
    if action == "list_apps" {
        let mut apps = Vec::new();
        if let Some(arr) = windows.as_array() {
            for w in arr {
                if let Some(a) = w.get("app").and_then(|v| v.as_str())
                    && !apps.contains(&a.to_string())
                {
                    apps.push(a.to_string());
                }
            }
        }
        return Ok(json!({ "backend": "windows-powershell", "apps": apps }));
    }
    if action == "window_state" {
        let wid = args.get("window_id").and_then(|v| v.as_str()).unwrap_or("");
        let app = args.get("app").and_then(|v| v.as_str()).unwrap_or("");
        let matched = windows.as_array().and_then(|arr| {
            arr.iter().find(|w| {
                (!wid.is_empty() && w.get("window_id").and_then(|v| v.as_str()) == Some(wid))
                    || (!app.is_empty()
                        && w.get("app")
                            .and_then(|v| v.as_str())
                            .is_some_and(|a| a.to_ascii_lowercase().contains(&app.to_ascii_lowercase())))
            })
        });
        return Ok(json!({ "backend": "windows-powershell", "window": matched }));
    }
    Ok(json!({ "backend": "windows-powershell", "windows": windows }))
}

#[cfg(windows)]
pub async fn pointer(action: &str, x: i32, y: i32) -> Result<Value, String> {
    let xs = x.to_string();
    let ys = y.to_string();
    if action == "move" {
        run_ps(
            "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point([int]$env:HMCP_X, [int]$env:HMCP_Y)",
            &[("HMCP_X", &xs), ("HMCP_Y", &ys)],
            true,
            8_000,
        )
        .await?;
        return Ok(json!({ "ok": true, "action": action, "x": x, "y": y }));
    }
    let (down, up, clicks) = match action {
        "right_click" => ("8", "16", "1"),
        "middle_click" => ("32", "64", "1"),
        "double_click" => ("2", "4", "2"),
        _ => ("2", "4", "1"),
    };
    let script = r#"
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class HmcpMouse {
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extraInfo);
}
"@
[HmcpMouse]::SetCursorPos([int]$env:HMCP_X, [int]$env:HMCP_Y) | Out-Null
Start-Sleep -Milliseconds 40
for ($i=0; $i -lt [int]$env:HMCP_CLICKS; $i++) {
  [HmcpMouse]::mouse_event([uint32]$env:HMCP_DOWN, 0, 0, 0, [UIntPtr]::Zero)
  Start-Sleep -Milliseconds 30
  [HmcpMouse]::mouse_event([uint32]$env:HMCP_UP, 0, 0, 0, [UIntPtr]::Zero)
  Start-Sleep -Milliseconds 60
}
"#;
    run_ps(
        script,
        &[("HMCP_X", &xs), ("HMCP_Y", &ys), ("HMCP_DOWN", down), ("HMCP_UP", up), ("HMCP_CLICKS", clicks)],
        false,
        10_000,
    )
    .await?;
    Ok(json!({ "ok": true, "action": action, "x": x, "y": y }))
}

#[cfg(windows)]
pub async fn press_keys(keys: &[String], hold_ms: u64) -> Result<Value, String> {
    let mut codes = Vec::with_capacity(keys.len());
    for k in keys {
        codes.push(resolve_vk(k)?.to_string());
    }
    let joined = codes.join(",");
    let hold_s = hold_ms.to_string();
    let script = r#"
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class HmcpKey {
  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extraInfo);
}
"@
$codes = $env:HMCP_KEYS -split ',' | ForEach-Object { [byte]$_ }
foreach ($c in $codes) { [HmcpKey]::keybd_event($c, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 20 }
Start-Sleep -Milliseconds ([int]$env:HMCP_HOLD)
[array]::Reverse($codes)
foreach ($c in $codes) { [HmcpKey]::keybd_event($c, 0, 2, [UIntPtr]::Zero); Start-Sleep -Milliseconds 20 }
"#;
    run_ps(script, &[("HMCP_KEYS", &joined), ("HMCP_HOLD", &hold_s)], false, 10_000).await?;
    Ok(json!({ "ok": true, "keys": keys, "holdMs": hold_ms }))
}

#[cfg(windows)]
pub async fn type_text(text: &str, restore: bool) -> Result<Value, String> {
    let b64 = B64.encode(text.as_bytes());
    let restore_s = if restore { "1" } else { "0" };
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$text = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:HMCP_TEXT_B64))
$had = [System.Windows.Forms.Clipboard]::ContainsText()
$prev = if ($had) { [System.Windows.Forms.Clipboard]::GetText() } else { '' }
[System.Windows.Forms.Clipboard]::SetText($text)
Start-Sleep -Milliseconds 80
[System.Windows.Forms.SendKeys]::SendWait('^v')
Start-Sleep -Milliseconds 250
if ($env:HMCP_RESTORE -eq '1' -and $had) { [System.Windows.Forms.Clipboard]::SetText($prev) }
"#;
    run_ps(script, &[("HMCP_TEXT_B64", &b64), ("HMCP_RESTORE", restore_s)], true, 15_000).await?;
    Ok(json!({ "ok": true, "length": text.chars().count(), "restoreClipboard": restore }))
}

#[cfg(windows)]
pub async fn screenshot(out_file: &Path, window_id: Option<&str>, app: &str) -> Result<Vec<u8>, String> {
    let out_str = out_file.display().to_string();
    let wid = window_id.unwrap_or("");
    let script = if !wid.is_empty() || !app.is_empty() {
        r#"
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class HmcpWinCap {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdc, uint flags);
}
"@
$hwnd = [IntPtr]::Zero
if ($env:HMCP_WID) {
  $hwnd = [IntPtr][int64]$env:HMCP_WID
} else {
  $p = Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and ($_.ProcessName -like "*$env:HMCP_APP*" -or $_.MainWindowTitle -like "*$env:HMCP_APP*") } | Select-Object -First 1
  if ($p) { $hwnd = $p.MainWindowHandle }
}
if ($hwnd -eq [IntPtr]::Zero) { throw "Window not found." }
$rect = New-Object HmcpWinCap+RECT
[HmcpWinCap]::GetWindowRect($hwnd, [ref]$rect) | Out-Null
$w = [Math]::Max(1, $rect.Right - $rect.Left)
$h = [Math]::Max(1, $rect.Bottom - $rect.Top)
$bmp = New-Object System.Drawing.Bitmap($w, $h)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$hdc = $g.GetHdc()
[HmcpWinCap]::PrintWindow($hwnd, $hdc, 2) | Out-Null
$g.ReleaseHdc($hdc)
$bmp.Save($env:HMCP_OUT, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
"#
    } else {
        r#"
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
$bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
$bmp.Save($env:HMCP_OUT, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
"#
    };
    run_ps(script, &[("HMCP_OUT", &out_str), ("HMCP_WID", wid), ("HMCP_APP", app)], true, 15_000).await?;
    std::fs::read(out_file).map_err(|e| e.to_string())
}

#[cfg(windows)]
pub async fn open_target(target: &str, background: bool) -> Result<(), String> {
    let style = if background { "Minimized" } else { "Normal" };
    run_ps(
        &format!("$ErrorActionPreference='Stop'; Start-Process -FilePath $env:HMCP_TARGET -WindowStyle {style}"),
        &[("HMCP_TARGET", target)],
        false,
        10_000,
    )
    .await?;
    Ok(())
}
