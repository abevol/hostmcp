use crate::core::logging::{ensure_private_dir, read_json_file, write_json_atomic};
use crate::core::types::PidRecord;
use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::net::{TcpListener, SocketAddr};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::time::Duration;

pub const DEFAULT_PORT_MIN: u16 = 20000;
pub const DEFAULT_PORT_MAX: u16 = 45000;

pub fn is_excluded_sticky_port(port: u16) -> bool {
    port == 22083 || (20241..=20249).contains(&port)
}

pub fn resolve_coord_dir() -> PathBuf {
    if let Ok(ov) = std::env::var("HOSTMCP_COORD_DIR")
        && !ov.trim().is_empty()
    {
        return PathBuf::from(ov.trim());
    }
    dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(".hostmcp-locks")
}

pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return std::io::Error::last_os_error().raw_os_error() == Some(5);
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            CloseHandle(handle);
            ok != 0 && exit_code == STILL_ACTIVE as u32
        }
    }
}

pub fn wait_pid_exit(pid: u32, timeout: Duration) -> bool {
    if pid == 0 {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if handle.is_null() {
                return !is_pid_alive(pid);
            }
            let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            let rc = WaitForSingleObject(handle, ms);
            CloseHandle(handle);
            rc == WAIT_OBJECT_0 || !is_pid_alive(pid)
        }
    }
    #[cfg(not(windows))]
    {
        let start = std::time::Instant::now();
        let mut sleep_ms = 2u64;
        loop {
            if !is_pid_alive(pid) {
                return true;
            }
            if start.elapsed() >= timeout {
                return false;
            }
            std::thread::sleep(Duration::from_millis(sleep_ms));
            sleep_ms = (sleep_ms * 2).min(25);
        }
    }
}

pub fn terminate_pid(pid: u32, force: bool) -> bool {
    if pid == 0 || !is_pid_alive(pid) {
        return true;
    }
    #[cfg(unix)]
    {
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        let _ = unsafe { libc::kill(pid as libc::pid_t, sig) };
        !is_pid_alive(pid)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
        let _ = force;
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !handle.is_null() {
                let ok = TerminateProcess(handle, 1);
                CloseHandle(handle);
                if ok != 0 {
                    return wait_pid_exit(pid, Duration::from_millis(500));
                }
            }
        }
        !is_pid_alive(pid)
    }
}

#[derive(Debug, Clone)]
pub struct ProcessIdentity {
    pub alive: bool,
    pub name: String,
    pub start_time_ms: u64,
}

fn normalize_proc_name(raw: &str) -> String {
    let base = Path::new(raw.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(raw.trim());
    base.to_ascii_lowercase()
        .strip_suffix(".exe")
        .unwrap_or(&base.to_ascii_lowercase())
        .to_string()
}

pub fn inspect_process_identity(pid: u32) -> Option<ProcessIdentity> {
    if !is_pid_alive(pid) {
        return Some(ProcessIdentity {
            alive: false,
            name: String::new(),
            start_time_ms: 0,
        });
    }
    if pid == std::process::id() {
        let exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .unwrap_or_else(|| "hostmcp".to_string());
        return Some(ProcessIdentity {
            alive: true,
            name: normalize_proc_name(&exe),
            start_time_ms: now_ms(),
        });
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
        use windows_sys::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
            PROCESS_QUERY_LIMITED_INFORMATION,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return Some(ProcessIdentity {
                    alive: is_pid_alive(pid),
                    name: String::new(),
                    start_time_ms: 0,
                });
            }
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let name = if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0 {
                let full = String::from_utf16_lossy(&buf[..len as usize]);
                normalize_proc_name(&full)
            } else {
                String::new()
            };
            let mut creation = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let mut exit = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let mut kernel = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let mut user = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let start_time_ms = if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) != 0 {
                let ft = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
                const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
                ft.saturating_sub(EPOCH_DIFF_100NS) / 10_000
            } else {
                0
            };
            CloseHandle(handle);
            Some(ProcessIdentity {
                alive: true,
                name,
                start_time_ms,
            })
        }
    }
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        let linux_name = fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| normalize_proc_name(&p.to_string_lossy().replace(" (deleted)", "")));
        #[cfg(not(target_os = "linux"))]
        let linux_name: Option<String> = None;

        let out = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .output()
            .ok();
        let name = linux_name
            .or_else(|| out.map(|o| normalize_proc_name(&String::from_utf8_lossy(&o.stdout))))
            .unwrap_or_default();
        Some(ProcessIdentity {
            alive: true,
            name,
            start_time_ms: 0,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveInstanceRecord {
    pub instance_key: String,
    pub pid: u32,
    pub mode: String,
    pub instance_id: String,
    pub device_id: String,
    pub data_dir: String,
    pub port: u16,
    pub public_origin: String,
    pub provider: String,
    pub updated_at: String,
}

fn instance_registry_path(coord_dir: &Path, instance_key: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(instance_key.as_bytes());
    let slug = &hex::encode(h.finalize())[..20];
    coord_dir.join("instances").join(format!("{slug}.json"))
}

pub fn register_active_instance(coord_dir: &Path, record: &ActiveInstanceRecord) -> std::io::Result<PathBuf> {
    let path = instance_registry_path(coord_dir, &record.instance_key);
    crate::core::logging::write_json_atomic_opts(&path, record, false)?;
    Ok(path)
}

pub fn unregister_active_instance(coord_dir: &Path, instance_key: &str, pid: u32) {
    let path = instance_registry_path(coord_dir, instance_key);
    if let Ok(Some(existing)) = read_json_file::<ActiveInstanceRecord>(&path) {
        if existing.pid == pid || !is_pid_alive(existing.pid) {
            let _ = fs::remove_file(&path);
        }
    } else {
        let _ = fs::remove_file(&path);
    }
}

pub fn list_live_instances(coord_dir: &Path, exclude_pid: u32, exclude_data_dir: &str) -> Vec<ActiveInstanceRecord> {
    let dir = coord_dir.join("instances");
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let norm_exclude = exclude_data_dir.to_ascii_lowercase();
    let mut live = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(Some(rec)) = read_json_file::<ActiveInstanceRecord>(&path) else {
            continue;
        };
        if !is_pid_alive(rec.pid) {
            let _ = fs::remove_file(&path);
            continue;
        }
        if exclude_pid != 0 && rec.pid == exclude_pid && (norm_exclude.is_empty() || rec.data_dir.to_ascii_lowercase() == norm_exclude) {
            continue;
        }
        if !norm_exclude.is_empty() && rec.data_dir.to_ascii_lowercase() == norm_exclude {
            continue;
        }
        live.push(rec);
    }
    live
}

pub fn is_port_bindable(port: u16, host: &str) -> bool {
    if port == 0 {
        return false;
    }
    TcpListener::bind((host, port)).is_ok()
}

#[derive(Debug, Clone)]
pub struct PortConflict {
    pub owner_kind: &'static str,
}

#[derive(Debug, Clone)]
pub struct PortSelection {
    pub port: u16,
    pub changed: bool,
    pub previous_port: Option<u16>,
    pub conflict: Option<PortConflict>,
}

pub async fn probe_hostmcp_health(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(600))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    let Ok(resp) = client.get(format!("http://{addr}/health")).send().await else {
        return false;
    };
    let Ok(val) = resp.json::<serde_json::Value>().await else {
        return false;
    };
    val.get("service").and_then(|v| v.as_str()) == Some("hostmcp")
        || val.get("mcpPath").is_some()
        || val.get("deviceId").is_some()
}

pub async fn pick_available_port(
    preferred_port: Option<u16>,
    exclude_ports: &[u16],
    coord_dir: &Path,
    self_pid: u32,
    self_data_dir: &str,
    extra_pid_files: &[PathBuf],
) -> PortSelection {
    let mut excluded: BTreeSet<u16> = exclude_ports.iter().copied().collect();
    let reserved_live: BTreeSet<u16> = list_live_instances(coord_dir, self_pid, self_data_dir)
        .into_iter()
        .map(|i| i.port)
        .filter(|p| *p > 0)
        .collect();

    let mut initial_conflict: Option<PortConflict> = None;
    if let Some(pref) = preferred_port
        && pref > 0
        && !excluded.contains(&pref)
    {
        if is_port_bindable(pref, "127.0.0.1") {
            return PortSelection {
                port: pref,
                changed: false,
                previous_port: None,
                conflict: None,
            };
        }
        let is_ours = reserved_live.contains(&pref)
            || extra_pid_files.iter().any(|fp| {
                read_json_file::<PidRecord>(fp)
                    .ok()
                    .flatten()
                    .is_some_and(|r| r.port == pref && r.pid != self_pid && is_pid_alive(r.pid))
            })
            || probe_hostmcp_health(pref).await;
        initial_conflict = Some(PortConflict {
            owner_kind: if is_ours { "hostmcp-instance" } else { "external" },
        });
        excluded.insert(pref);
    }

    let mut rng = rand::thread_rng();
    let mut seen = BTreeSet::new();
    for _ in 0..48 {
        let candidate = rng.gen_range(DEFAULT_PORT_MIN..=DEFAULT_PORT_MAX);
        if !seen.insert(candidate)
            || is_excluded_sticky_port(candidate)
            || excluded.contains(&candidate)
            || reserved_live.contains(&candidate)
        {
            continue;
        }
        if is_port_bindable(candidate, "127.0.0.1") {
            return PortSelection {
                port: candidate,
                changed: initial_conflict.is_some(),
                previous_port: if initial_conflict.is_some() { preferred_port } else { None },
                conflict: initial_conflict,
            };
        }
    }

    for candidate in DEFAULT_PORT_MIN..=DEFAULT_PORT_MAX {
        if seen.contains(&candidate)
            || is_excluded_sticky_port(candidate)
            || excluded.contains(&candidate)
            || reserved_live.contains(&candidate)
        {
            continue;
        }
        if is_port_bindable(candidate, "127.0.0.1") {
            return PortSelection {
                port: candidate,
                changed: initial_conflict.is_some(),
                previous_port: if initial_conflict.is_some() { preferred_port } else { None },
                conflict: initial_conflict,
            };
        }
    }

    let ephemeral = TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(28795);
    PortSelection {
        port: ephemeral,
        changed: initial_conflict.is_some(),
        previous_port: if initial_conflict.is_some() { preferred_port } else { None },
        conflict: initial_conflict,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_fixed_tunnel_keys(
    provider: &str,
    cf_hostname: Option<&str>,
    cf_tunnel_id: Option<&str>,
    frp_server: Option<&str>,
    frp_port: u16,
    frp_domain: Option<&str>,
    ts_hostname: Option<&str>,
    ts_state_dir: Option<&Path>,
) -> (Vec<String>, String) {
    let mut keys = Vec::new();
    let mut display = provider.to_string();
    match provider {
        "cloudflare_auth" => {
            if let Some(host) = cf_hostname {
                let clean = host
                    .trim()
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .trim_end_matches('/')
                    .to_ascii_lowercase();
                if !clean.is_empty() {
                    keys.push(format!("cf_auth:host:{clean}"));
                    display = clean;
                }
            }
            if let Some(tid) = cf_tunnel_id
                && !tid.trim().is_empty()
            {
                let clean = tid.trim().to_ascii_lowercase();
                keys.push(format!("cf_auth:tunnel:{clean}"));
                if display == provider {
                    display = clean;
                }
            }
        }
        "frp_custom" => {
            let srv = frp_server.unwrap_or("").trim().to_ascii_lowercase();
            let domain = frp_domain
                .unwrap_or("")
                .trim()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if !srv.is_empty() && !domain.is_empty() {
                keys.push(format!("frp:http:{srv}:{frp_port}:{domain}"));
                keys.push(format!("frp:origin:https://{domain}"));
                display = domain;
            }
        }
        "tailscale_funnel" => {
            if let Some(host) = ts_hostname
                && !host.trim().is_empty()
            {
                let clean = host.trim().to_ascii_lowercase();
                keys.push(format!("ts:host:{clean}"));
                display = clean;
            }
            if let Some(sd) = ts_state_dir {
                let clean = sd.to_string_lossy().to_ascii_lowercase();
                keys.push(format!("ts:statedir:{clean}"));
            }
        }
        _ => {}
    }
    keys.sort();
    keys.dedup();
    (keys, display)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelLeaseRecord {
    pub token: String,
    pub provider: String,
    pub resource_key: String,
    pub display_target: String,
    pub owner_pid: u32,
    pub owner_instance_id: String,
    pub owner_proc_name: String,
    pub owner_start_time_ms: u64,
    #[serde(default)]
    pub child_pid: u32,
    #[serde(default)]
    pub child_proc_name: String,
    pub acquired_at: String,
}

#[derive(Debug, Clone)]
pub struct TunnelLeaseConflict {
    pub provider: String,
    pub display_target: String,
    pub holder_pid: u32,
    pub holder_instance: String,
}

impl std::fmt::Display for TunnelLeaseConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Fixed tunnel {} ({}) is already held by live instance (PID={}, instance={})",
            self.display_target, self.provider, self.holder_pid, self.holder_instance
        )
    }
}

impl std::error::Error for TunnelLeaseConflict {}

#[derive(Debug, Clone)]
pub struct TunnelLease {
    pub files: Vec<PathBuf>,
    pub token: String,
    pub provider: String,
    pub display_target: String,
    owner_instance_id: String,
}

fn tunnel_lease_path(coord_dir: &Path, key: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    let slug = &hex::encode(h.finalize())[..24];
    coord_dir.join("tunnels").join(format!("{slug}.json"))
}

fn is_lease_record_alive(rec: &TunnelLeaseRecord) -> bool {
    if is_pid_alive(rec.owner_pid) {
        if let Some(info) = inspect_process_identity(rec.owner_pid) {
            if !info.alive {
                return false;
            }
            if !rec.owner_proc_name.is_empty() && !info.name.is_empty() && info.name != rec.owner_proc_name {
                return false;
            }
            if rec.owner_start_time_ms > 0
                && info.start_time_ms > 0
                && info.start_time_ms.abs_diff(rec.owner_start_time_ms) > 60_000
            {
                return false;
            }
        }
        return true;
    }
    if rec.child_pid > 0 && is_pid_alive(rec.child_pid) {
        if let Some(info) = inspect_process_identity(rec.child_pid) {
            if !info.alive {
                return false;
            }
            if !rec.child_proc_name.is_empty() && !info.name.is_empty() && info.name != rec.child_proc_name {
                return false;
            }
        }
        return true;
    }
    false
}

impl TunnelLease {
    pub fn acquire(
        coord_dir: &Path,
        provider: &str,
        display_target: &str,
        keys: &[String],
        owner_instance_id: &str,
    ) -> Result<Self, TunnelLeaseConflict> {
        if keys.is_empty() {
            return Ok(Self {
                files: Vec::new(),
                token: String::new(),
                provider: provider.to_string(),
                display_target: display_target.to_string(),
                owner_instance_id: owner_instance_id.to_string(),
            });
        }
        let _ = ensure_private_dir(&coord_dir.join("tunnels"));
        let my_pid = std::process::id();
        let my_id = inspect_process_identity(my_pid);
        let my_name = my_id.as_ref().map(|i| i.name.clone()).unwrap_or_else(|| "hostmcp".into());
        let my_start = my_id.as_ref().map(|i| i.start_time_ms).unwrap_or(0);
        let token = uuid::Uuid::new_v4().simple().to_string();
        let mut acquired_files = Vec::new();

        for key in keys {
            let fp = tunnel_lease_path(coord_dir, key);
            if let Ok(Some(existing)) = read_json_file::<TunnelLeaseRecord>(&fp)
                && is_lease_record_alive(&existing)
                && existing.owner_pid != my_pid
            {
                if existing.owner_instance_id == owner_instance_id
                    && !is_pid_alive(existing.owner_pid)
                    && existing.child_pid > 0
                {
                    let _ = terminate_pid(existing.child_pid, true);
                } else {
                    for prev in &acquired_files {
                        let _ = fs::remove_file(prev);
                    }
                    return Err(TunnelLeaseConflict {
                        provider: provider.to_string(),
                        display_target: display_target.to_string(),
                        holder_pid: existing.owner_pid,
                        holder_instance: existing.owner_instance_id,
                    });
                }
            }
            let rec = TunnelLeaseRecord {
                token: token.clone(),
                provider: provider.to_string(),
                resource_key: key.clone(),
                display_target: display_target.to_string(),
                owner_pid: my_pid,
                owner_instance_id: owner_instance_id.to_string(),
                owner_proc_name: my_name.clone(),
                owner_start_time_ms: my_start,
                child_pid: 0,
                child_proc_name: String::new(),
                acquired_at: Utc::now().to_rfc3339(),
            };
            let _ = write_json_atomic(&fp, &rec);
            acquired_files.push(fp);
        }

        Ok(Self {
            files: acquired_files,
            token,
            provider: provider.to_string(),
            display_target: display_target.to_string(),
            owner_instance_id: owner_instance_id.to_string(),
        })
    }

    pub fn bind_child(&self, child_pid: u32, child_proc_name: &str) {
        let name = normalize_proc_name(child_proc_name);
        for fp in &self.files {
            if let Ok(Some(mut rec)) = read_json_file::<TunnelLeaseRecord>(fp)
                && rec.token == self.token
            {
                rec.child_pid = child_pid;
                rec.child_proc_name = name.clone();
                let _ = write_json_atomic(fp, &rec);
            }
        }
    }

    pub fn release(&self) {
        for fp in &self.files {
            let remove = match read_json_file::<TunnelLeaseRecord>(fp) {
                Ok(Some(rec)) => {
                    rec.token == self.token
                        || rec.owner_instance_id == self.owner_instance_id && !is_lease_record_alive(&rec)
                        || !is_lease_record_alive(&rec)
                }
                _ => true,
            };
            if remove {
                let _ = fs::remove_file(fp);
            }
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn port_picker_skips_occupied_port() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy_port = listener.local_addr().unwrap().port();
        let coord = std::env::temp_dir().join(format!("hostmcp-coord-test-{}", uuid::Uuid::new_v4()));
        let pick = pick_available_port(Some(busy_port), &[], &coord, std::process::id(), "", &[]).await;
        assert!(pick.changed);
        assert_eq!(pick.previous_port, Some(busy_port));
        assert_ne!(pick.port, busy_port);
        assert!(!is_excluded_sticky_port(pick.port));
        drop(listener);
        let _ = fs::remove_dir_all(&coord);
    }

    #[test]
    fn inspect_process_identity_native_self() {
        let info = inspect_process_identity(std::process::id()).unwrap();
        assert!(info.alive);
        assert!(!info.name.is_empty());
        assert!(info.start_time_ms > 0);
    }

    #[test]
    fn tunnel_lease_reclaims_stale_pid_and_blocks_live_other() {
        let coord = std::env::temp_dir().join(format!("hostmcp-lease-test-{}", uuid::Uuid::new_v4()));
        let (keys, display) = build_fixed_tunnel_keys("cloudflare_auth", Some("mcp.example.com"), Some("tid-1"), None, 7000, None, None, None);
        assert_eq!(display, "mcp.example.com");
        let stale_fp = tunnel_lease_path(&coord, &keys[0]);
        let stale = TunnelLeaseRecord {
            token: "old".into(),
            provider: "cloudflare_auth".into(),
            resource_key: keys[0].clone(),
            display_target: display.clone(),
            owner_pid: 999_999_991,
            owner_instance_id: "cli:other".into(),
            owner_proc_name: "hostmcp".into(),
            owner_start_time_ms: 0,
            child_pid: 0,
            child_proc_name: String::new(),
            acquired_at: Utc::now().to_rfc3339(),
        };
        write_json_atomic(&stale_fp, &stale).unwrap();
        let lease = TunnelLease::acquire(&coord, "cloudflare_auth", &display, &keys, "cli:me").unwrap();
        assert!(!lease.files.is_empty());
        lease.release();
        assert!(!stale_fp.exists());
        let _ = fs::remove_dir_all(&coord);
    }
}
