#[cfg(windows)]
use crate::tools::desktop::DesktopAvailability;
#[cfg(windows)]
use flate2::write::ZlibEncoder;
#[cfg(windows)]
use flate2::Compression;
#[cfg(windows)]
use serde_json::{json, Value};
#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::io::Write;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::time::Duration;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HWND, LPARAM, POINT, RECT};
#[cfg(windows)]
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC,
    HGDIOBJ, SRCCOPY,
};
#[cfg(windows)]
use windows_sys::Win32::Storage::Xps::PrintWindow;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
#[cfg(windows)]
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEINPUT,
};
#[cfg(windows)]
use windows_sys::Win32::UI::Shell::ShellExecuteW;
#[cfg(windows)]
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetCursorPos, GetSystemMetrics, GetWindowRect, GetWindowTextW,
    GetWindowThreadProcessId, IsWindowVisible, SetCursorPos, SetForegroundWindow, ShowWindow,
    SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_RESTORE,
    SW_SHOWMINNOACTIVE, SW_SHOWNORMAL,
};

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
            backend: "windows-native".into(),
        }
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn resolve_vk(key: &str) -> Result<u16, String> {
    let norm = key.trim().to_ascii_uppercase().replace(' ', "_");
    if norm.len() == 1 && norm.as_bytes()[0].is_ascii_alphanumeric() {
        return Ok(norm.as_bytes()[0] as u16);
    }
    if let Some(rest) = norm.strip_prefix('F')
        && let Ok(n) = rest.parse::<u16>()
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
struct WinInfo {
    hwnd: HWND,
    pid: u32,
    app: String,
    title: String,
}

#[cfg(windows)]
fn process_basename(pid: u32, cache: &mut HashMap<u32, String>) -> String {
    if let Some(name) = cache.get(&pid) {
        return name.clone();
    }
    let mut name = String::new();
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !handle.is_null() {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0 {
                let full = String::from_utf16_lossy(&buf[..len as usize]);
                let base = Path::new(&full)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&full);
                name = base.to_string();
            }
            CloseHandle(handle);
        }
    }
    cache.insert(pid, name.clone());
    name
}

#[cfg(windows)]
struct EnumCtx {
    list: Vec<WinInfo>,
    pid_cache: HashMap<u32, String>,
    title_buf: Vec<u16>,
}

#[cfg(windows)]
unsafe extern "system" fn enum_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = unsafe { &mut *(lparam as *mut EnumCtx) };
    if unsafe { IsWindowVisible(hwnd) } == 0 {
        return 1;
    }
    let len = unsafe { GetWindowTextW(hwnd, ctx.title_buf.as_mut_ptr(), ctx.title_buf.len() as i32) };
    if len <= 0 {
        return 1;
    }
    let title = String::from_utf16_lossy(&ctx.title_buf[..len as usize]);
    if title.trim().is_empty() {
        return 1;
    }
    let mut pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    let app = process_basename(pid, &mut ctx.pid_cache);
    ctx.list.push(WinInfo {
        hwnd,
        pid,
        app,
        title,
    });
    1
}

#[cfg(windows)]
fn enumerate_visible_windows() -> Vec<WinInfo> {
    let mut ctx = EnumCtx {
        list: Vec::with_capacity(64),
        pid_cache: HashMap::with_capacity(32),
        title_buf: vec![0u16; 512],
    };
    unsafe {
        EnumWindows(Some(enum_windows_cb), &mut ctx as *mut EnumCtx as LPARAM);
    }
    ctx.list
}

#[cfg(windows)]
fn find_target_hwnd(window_id: Option<&str>, app: &str) -> Result<HWND, String> {
    if let Some(wid) = window_id.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = wid
            .parse::<isize>()
            .map_err(|_| format!("Invalid window_id \"{wid}\"."))?;
        if parsed != 0 {
            return Ok(parsed as HWND);
        }
    }
    let needle = app.trim().to_ascii_lowercase();
    if !needle.is_empty() {
        for w in enumerate_visible_windows() {
            if w.app.to_ascii_lowercase().contains(&needle)
                || w.title.to_ascii_lowercase().contains(&needle)
            {
                return Ok(w.hwnd);
            }
        }
    }
    Err("Window not found.".into())
}

#[cfg(windows)]
pub async fn window_or_cursor(action: &str, args: &Value) -> Result<Value, String> {
    let action = action.to_string();
    let wid = args.get("window_id").and_then(|v| v.as_str()).map(ToOwned::to_owned);
    let app = args.get("app").and_then(|v| v.as_str()).unwrap_or("").to_string();
    tokio::task::spawn_blocking(move || match action.as_str() {
        "cursor" => {
            let mut pt = POINT { x: 0, y: 0 };
            let ok = unsafe { GetCursorPos(&mut pt) };
            if ok == 0 {
                return Err("Could not read cursor position.".into());
            }
            Ok(json!({ "x": pt.x, "y": pt.y }))
        }
        "focus" => {
            let hwnd = find_target_hwnd(wid.as_deref(), &app)?;
            unsafe {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            Ok(json!({ "ok": true, "window_id": (hwnd as isize).to_string() }))
        }
        "list_apps" => {
            let mut apps = Vec::new();
            for w in enumerate_visible_windows() {
                if !w.app.is_empty() && !apps.contains(&w.app) {
                    apps.push(w.app);
                }
            }
            Ok(json!({ "backend": "windows-native", "apps": apps }))
        }
        "window_state" => {
            let wid_s = wid.as_deref().unwrap_or("");
            let app_low = app.to_ascii_lowercase();
            let matched = enumerate_visible_windows().into_iter().find(|w| {
                (!wid_s.is_empty() && (w.hwnd as isize).to_string() == wid_s)
                    || (!app_low.is_empty() && w.app.to_ascii_lowercase().contains(&app_low))
            });
            let win_json = matched.map(|w| {
                json!({
                    "window_id": (w.hwnd as isize).to_string(),
                    "pid": w.pid,
                    "app": w.app,
                    "title": w.title,
                })
            });
            Ok(json!({ "backend": "windows-native", "window": win_json }))
        }
        _ => {
            let windows: Vec<Value> = enumerate_visible_windows()
                .into_iter()
                .map(|w| {
                    json!({
                        "window_id": (w.hwnd as isize).to_string(),
                        "pid": w.pid,
                        "app": w.app,
                        "title": w.title,
                    })
                })
                .collect();
            Ok(json!({ "backend": "windows-native", "windows": windows }))
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(windows)]
fn mouse_input(flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

#[cfg(windows)]
pub async fn pointer(action: &str, x: i32, y: i32) -> Result<Value, String> {
    let action = action.to_string();
    tokio::task::spawn_blocking(move || {
        let ok = unsafe { SetCursorPos(x, y) };
        if ok == 0 {
            return Err("SetCursorPos failed.".into());
        }
        if action != "move" {
            let (down, up, clicks) = match action.as_str() {
                "right_click" => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, 1),
                "middle_click" => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, 1),
                "double_click" => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, 2),
                _ => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, 1),
            };
            for i in 0..clicks {
                let events = [mouse_input(down), mouse_input(up)];
                let sent = unsafe {
                    SendInput(
                        events.len() as u32,
                        events.as_ptr(),
                        std::mem::size_of::<INPUT>() as i32,
                    )
                };
                if sent != events.len() as u32 {
                    return Err("SendInput failed for mouse event.".into());
                }
                if i + 1 < clicks {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        Ok(json!({ "ok": true, "action": action, "x": x, "y": y }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(windows)]
fn key_input(vk: u16, scan: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

#[cfg(windows)]
pub async fn press_keys(keys: &[String], hold_ms: u64) -> Result<Value, String> {
    let mut codes = Vec::with_capacity(keys.len());
    for k in keys {
        codes.push(resolve_vk(k)?);
    }
    let keys_owned = keys.to_vec();
    tokio::task::spawn_blocking(move || {
        let downs: Vec<INPUT> = codes.iter().map(|&vk| key_input(vk, 0, 0)).collect();
        let sent_down = unsafe {
            SendInput(
                downs.len() as u32,
                downs.as_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            )
        };
        if sent_down != downs.len() as u32 {
            return Err("SendInput failed for key down events.".into());
        }
        if hold_ms > 0 {
            std::thread::sleep(Duration::from_millis(hold_ms));
        }
        let ups: Vec<INPUT> = codes
            .iter()
            .rev()
            .map(|&vk| key_input(vk, 0, KEYEVENTF_KEYUP))
            .collect();
        let sent_up = unsafe {
            SendInput(
                ups.len() as u32,
                ups.as_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            )
        };
        if sent_up != ups.len() as u32 {
            return Err("SendInput failed for key up events.".into());
        }
        Ok(json!({ "ok": true, "keys": keys_owned, "holdMs": hold_ms }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(windows)]
pub async fn type_text(text: &str, restore: bool) -> Result<Value, String> {
    let text_owned = text.to_string();
    let char_count = text.chars().count();
    tokio::task::spawn_blocking(move || {
        let units: Vec<u16> = text_owned.encode_utf16().collect();
        if !units.is_empty() {
            let mut events = Vec::with_capacity(units.len() * 2);
            for u in units {
                if u == b'\r' as u16 {
                    continue;
                }
                if u == b'\n' as u16 {
                    events.push(key_input(0x0d, 0, 0));
                    events.push(key_input(0x0d, 0, KEYEVENTF_KEYUP));
                } else {
                    events.push(key_input(0, u, KEYEVENTF_UNICODE));
                    events.push(key_input(0, u, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
                }
            }
            for chunk in events.chunks(256) {
                let sent = unsafe {
                    SendInput(
                        chunk.len() as u32,
                        chunk.as_ptr(),
                        std::mem::size_of::<INPUT>() as i32,
                    )
                };
                if sent != chunk.len() as u32 {
                    return Err("SendInput failed while typing Unicode text.".into());
                }
            }
        }
        Ok(json!({ "ok": true, "length": char_count, "restoreClipboard": restore }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(windows)]
struct ScreenDcGuard(HDC);
#[cfg(windows)]
impl Drop for ScreenDcGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { ReleaseDC(std::ptr::null_mut(), self.0) };
        }
    }
}

#[cfg(windows)]
struct MemDcGuard(HDC);
#[cfg(windows)]
impl Drop for MemDcGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { DeleteDC(self.0) };
        }
    }
}

#[cfg(windows)]
struct BitmapGuard(HBITMAP);
#[cfg(windows)]
impl Drop for BitmapGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { DeleteObject(self.0 as HGDIOBJ) };
        }
    }
}

#[cfg(windows)]
struct SelectGuard {
    dc: HDC,
    prev: HGDIOBJ,
}
#[cfg(windows)]
impl Drop for SelectGuard {
    fn drop(&mut self) {
        if !self.dc.is_null() && !self.prev.is_null() {
            unsafe { SelectObject(self.dc, self.prev) };
        }
    }
}

#[cfg(windows)]
fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(chunk_type);
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
}

#[cfg(windows)]
fn encode_bgra_to_png(width: u32, height: u32, bgra: &[u8]) -> Result<Vec<u8>, String> {
    let w = width as usize;
    let h = height as usize;
    let stride = w * 3 + 1;
    let mut enc = ZlibEncoder::new(Vec::with_capacity(bgra.len() / 8 + 1024), Compression::fast());
    let mut row = vec![0u8; stride];
    for y in 0..h {
        row[0] = 0;
        let src_row = &bgra[y * w * 4..(y + 1) * w * 4];
        let mut di = 1usize;
        for px in src_row.as_chunks::<4>().0 {
            row[di] = px[2];
            row[di + 1] = px[1];
            row[di + 2] = px[0];
            di += 3;
        }
        enc.write_all(&row).map_err(|e| e.to_string())?;
    }
    let idat = enc.finish().map_err(|e| e.to_string())?;

    let mut png = Vec::with_capacity(idat.len() + 64);
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // RGB
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat);
    write_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

#[cfg(windows)]
pub async fn screenshot(_out_file: &Path, window_id: Option<&str>, app: &str) -> Result<Vec<u8>, String> {
    let wid = window_id.map(ToOwned::to_owned);
    let app = app.to_string();
    tokio::task::spawn_blocking(move || {
        let capture_window = wid.as_deref().is_some_and(|s| !s.is_empty()) || !app.is_empty();
        let (x, y, width, height, target_hwnd) = if capture_window {
            let hwnd = find_target_hwnd(wid.as_deref(), &app)?;
            let mut rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            if unsafe { GetWindowRect(hwnd, &mut rect) } == 0 {
                return Err("GetWindowRect failed.".into());
            }
            let w = (rect.right - rect.left).max(1);
            let h = (rect.bottom - rect.top).max(1);
            (rect.left, rect.top, w, h, Some(hwnd))
        } else {
            let x = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
            let y = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
            let w = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1);
            let h = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1);
            (x, y, w, h, None)
        };

        let screen_dc = ScreenDcGuard(unsafe { GetDC(std::ptr::null_mut()) });
        if screen_dc.0.is_null() {
            return Err("GetDC failed.".into());
        }
        let mem_dc = MemDcGuard(unsafe { CreateCompatibleDC(screen_dc.0) });
        if mem_dc.0.is_null() {
            return Err("CreateCompatibleDC failed.".into());
        }
        let bmp = BitmapGuard(unsafe { CreateCompatibleBitmap(screen_dc.0, width, height) });
        if bmp.0.is_null() {
            return Err("CreateCompatibleBitmap failed.".into());
        }
        let _sel = SelectGuard {
            dc: mem_dc.0,
            prev: unsafe { SelectObject(mem_dc.0, bmp.0 as HGDIOBJ) },
        };

        let copied = if let Some(hwnd) = target_hwnd {
            let pw = unsafe { PrintWindow(hwnd, mem_dc.0, 2) };
            if pw != 0 {
                true
            } else {
                unsafe { BitBlt(mem_dc.0, 0, 0, width, height, screen_dc.0, x, y, SRCCOPY) != 0 }
            }
        } else {
            unsafe { BitBlt(mem_dc.0, 0, 0, width, height, screen_dc.0, x, y, SRCCOPY) != 0 }
        };
        if !copied {
            return Err("Screen capture BitBlt/PrintWindow failed.".into());
        }

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                biHeight: -height, // top-down scanlines
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [unsafe { std::mem::zeroed() }],
        };
        let mut bgra = vec![0u8; (width as usize) * (height as usize) * 4];
        let lines = unsafe {
            GetDIBits(
                mem_dc.0,
                bmp.0,
                0,
                height as u32,
                bgra.as_mut_ptr() as *mut _,
                &mut bmi,
                DIB_RGB_COLORS,
            )
        };
        if lines == 0 {
            return Err("GetDIBits failed.".into());
        }
        encode_bgra_to_png(width as u32, height as u32, &bgra)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(windows)]
pub async fn open_target(target: &str, background: bool) -> Result<(), String> {
    let target_w = to_wide_null(target);
    let op_w = to_wide_null("open");
    let show = if background { SW_SHOWMINNOACTIVE } else { SW_SHOWNORMAL };
    tokio::task::spawn_blocking(move || {
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op_w.as_ptr(),
                target_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                show,
            )
        };
        let code = rc as isize;
        if code <= 32 {
            return Err(format!("ShellExecuteW failed with code {code}."));
        }
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn encode_bgra_to_png_produces_valid_signature_and_chunks() {
        let bgra = vec![255u8, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255];
        let png = encode_bgra_to_png(2, 2, &bgra).unwrap();
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }
}
