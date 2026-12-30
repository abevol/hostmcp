pub mod cloudflare;
pub mod frp;
pub mod proxy;
pub mod ssh;
pub mod supervisor;
pub mod tsfunnel;

use crate::core::coord::TunnelLease;
use crate::core::types::TunnelProvider;
use crate::tunnel::proxy::EdgeProxyRelay;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdout};
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub provider: TunnelProvider,
    pub coord_dir: PathBuf,
    pub profile: String,
    pub instance_id: String,
    pub device_id: String,
    pub cf_token: Option<String>,
    pub cf_hostname: Option<String>,
    pub cf_state_ready: bool,
    pub cf_relogin: bool,
    pub frp_server: Option<String>,
    pub frp_port: Option<u16>,
    pub frp_token: Option<String>,
    pub frp_domain: Option<String>,
    pub ts_auth_key: Option<String>,
    pub ts_hostname: Option<String>,
    pub ts_state_ready: bool,
    pub allow_conflict_fallback: bool,
}

type StopperFn = Box<dyn FnOnce() + Send>;

pub struct TunnelHandle {
    pub origin: String,
    pub provider: String,
    pub exit_rx: watch::Receiver<bool>,
    stopper: Arc<Mutex<Option<StopperFn>>>,
}

impl TunnelHandle {
    pub fn local(port: u16) -> Self {
        let (_tx, rx) = watch::channel(false);
        Self {
            origin: format!("http://127.0.0.1:{port}"),
            provider: "local".into(),
            exit_rx: rx,
            stopper: Arc::new(Mutex::new(None)),
        }
    }

    pub fn stop(self) {
        if let Some(f) = self.stopper.lock().expect("stopper lock").take() {
            f();
        }
    }
}

pub fn create_managed_handle(
    origin: String,
    provider: String,
    mut child: Child,
    lease: Option<TunnelLease>,
    relay: Option<EdgeProxyRelay>,
) -> TunnelHandle {
    let pid = child.id().unwrap_or(0);
    let (exit_tx, exit_rx) = watch::channel(false);
    let lease_for_wait = lease.clone();

    let wait_task = tokio::spawn(async move {
        let _ = child.wait().await;
        if let Some(l) = lease_for_wait {
            l.release();
        }
        let _ = exit_tx.send(true);
    });

    let stopper: Box<dyn FnOnce() + Send> = Box::new(move || {
        wait_task.abort();
        if pid > 0 {
            let _ = crate::core::coord::terminate_pid(pid, true);
        }
        if let Some(r) = relay {
            r.close();
        }
        if let Some(l) = lease {
            l.release();
        }
    });

    TunnelHandle {
        origin,
        provider,
        exit_rx,
        stopper: Arc::new(Mutex::new(Some(stopper))),
    }
}

pub fn command_exists(cmd: &str) -> bool {
    crate::tools::system::which_exists(cmd)
}

pub fn resolve_ssh_binary() -> String {
    if cfg!(windows) {
        let sys_ssh = Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe");
        if sys_ssh.is_file() {
            return sys_ssh.display().to_string();
        }
        "ssh.exe".into()
    } else {
        let sys_ssh = Path::new("/usr/bin/ssh");
        if sys_ssh.is_file() {
            return "/usr/bin/ssh".into();
        }
        "ssh".into()
    }
}

pub fn has_ssh_binary() -> bool {
    if cfg!(windows) && Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe").is_file() {
        return true;
    }
    if !cfg!(windows) && Path::new("/usr/bin/ssh").is_file() {
        return true;
    }
    command_exists(if cfg!(windows) { "ssh.exe" } else { "ssh" })
}

pub fn has_active_tun_interface() -> bool {
    static TUN_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let explicit = TUN_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^a-z0-9])(mihomo|clash|meta|sing-?box|wintun)(?:$|[^a-z0-9])").unwrap()
    });
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
            GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
        unsafe {
            let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
            let mut buf_len: u32 = 15 * 1024;
            let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
            let mut rc = GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            );
            if rc == ERROR_BUFFER_OVERFLOW {
                buf.resize(buf_len as usize, 0);
                rc = GetAdaptersAddresses(
                    AF_INET as u32,
                    flags,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut buf_len,
                );
            }
            if rc == 0 {
                let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
                while !cur.is_null() {
                    let ad = &*cur;
                    let friendly = wide_ptr_to_string(ad.FriendlyName);
                    let desc = wide_ptr_to_string(ad.Description);
                    if explicit.is_match(&friendly) || explicit.is_match(&desc) {
                        return true;
                    }
                    let mut ua = ad.FirstUnicastAddress;
                    while !ua.is_null() {
                        let sock = (*ua).Address.lpSockaddr;
                        if !sock.is_null() && (*sock).sa_family == AF_INET {
                            let sin = &*(sock as *const SOCKADDR_IN);
                            let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                            if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
                                return true;
                            }
                        }
                        ua = (*ua).Next;
                    }
                    cur = ad.Next;
                }
            }
        }
    }
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("ifconfig").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if explicit.is_match(&text) || text.contains("198.18.") || text.contains("198.19.") {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
        if len > 512 {
            break;
        }
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

pub fn build_clean_tunnel_env() -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        env.remove(key);
    }
    let mut parts: Vec<String> = env
        .get("NO_PROXY")
        .or_else(|| env.get("no_proxy"))
        .map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    for req in ["127.0.0.1", "localhost", "::1"] {
        if !parts.iter().any(|p| p == req) {
            parts.push(req.to_string());
        }
    }
    let merged = parts.join(",");
    env.insert("NO_PROXY".into(), merged.clone());
    if env.contains_key("no_proxy") {
        env.insert("no_proxy".into(), merged);
    }
    env
}

pub fn resolve_auto_order(cfg: &TunnelConfig, ssh_available: bool, tun_active: bool) -> Vec<TunnelProvider> {
    let mut order = Vec::new();
    if (cfg.cf_token.as_deref().is_some_and(|s| !s.trim().is_empty())
        && cfg.cf_hostname.as_deref().is_some_and(|s| !s.trim().is_empty()))
        || cfg.cf_state_ready
    {
        order.push(TunnelProvider::CloudflareAuth);
    }
    if cfg.ts_auth_key.as_deref().is_some_and(|s| !s.trim().is_empty()) || cfg.ts_state_ready {
        order.push(TunnelProvider::TailscaleFunnel);
    }
    if cfg.frp_server.as_deref().is_some_and(|s| !s.trim().is_empty())
        && cfg.frp_domain.as_deref().is_some_and(|s| !s.trim().is_empty())
    {
        order.push(TunnelProvider::FrpCustom);
    }
    if ssh_available {
        order.push(TunnelProvider::LocalhostRun);
    }
    order.push(TunnelProvider::CloudflareQuick);
    if ssh_available && !tun_active {
        order.push(TunnelProvider::TunnlGg);
    }
    order
}

pub async fn wait_for_url(
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    re: &Regex,
    filter: Option<fn(&str) -> bool>,
    timeout: Duration,
    provider: &str,
) -> Result<String, String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    let spawn_drain = |lines_tx: tokio::sync::mpsc::UnboundedSender<String>, pipe: Option<Box<dyn tokio::io::AsyncRead + Unpin + Send>>| {
        if let Some(p) = pipe {
            tokio::spawn(async move {
                let mut reader = BufReader::new(p).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let _ = lines_tx.send(line);
                }
            });
        }
    };

    if let Some(s) = stdout {
        spawn_drain(tx.clone(), Some(Box::new(s)));
    }
    if let Some(e) = stderr {
        spawn_drain(tx.clone(), Some(Box::new(e)));
    }
    drop(tx);

    let mut last_line = String::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                return Err(if last_line.is_empty() {
                    format!("{provider} timed out")
                } else {
                    format!("{provider} timed out: {last_line}")
                });
            }
            maybe_line = rx.recv() => {
                let Some(line) = maybe_line else {
                    return Err(if last_line.is_empty() {
                        format!("{provider} exited before emitting ready URL")
                    } else {
                        format!("{provider} exited: {last_line}")
                    });
                };
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    last_line = trimmed.chars().take(160).collect();
                }
                for m in re.find_iter(trimmed) {
                    let cand = m.as_str().trim_end_matches('/');
                    if filter.is_none_or(|f| f(cand)) {
                        let matched = cand.to_string();
                        tokio::spawn(async move {
                            while rx.recv().await.is_some() {}
                        });
                        return Ok(matched);
                    }
                }
            }
        }
    }
}

pub async fn start_single_provider(
    provider: TunnelProvider,
    cfg: &TunnelConfig,
    port: u16,
    home_dir: &Path,
    on_status: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<TunnelHandle, String> {
    match provider {
        TunnelProvider::Local => Ok(TunnelHandle::local(port)),
        TunnelProvider::TunnlGg => ssh::start_ssh_provider("tunnl_gg", port).await,
        TunnelProvider::LocalhostRun => ssh::start_ssh_provider("localhost_run", port).await,
        TunnelProvider::CloudflareQuick => cloudflare::start_cloudflare_quick(port, home_dir).await,
        TunnelProvider::CloudflareAuth => {
            cloudflare::start_cloudflare_auth(cfg, port, home_dir, on_status).await
        }
        TunnelProvider::FrpCustom => frp::start_frp_custom(cfg, port, home_dir).await,
        TunnelProvider::TailscaleFunnel => {
            tsfunnel::start_tailscale_funnel(cfg, port, home_dir, on_status).await
        }
        TunnelProvider::Auto => Err("Auto is not a single provider".into()),
    }
}

pub async fn start_tunnel(
    cfg: &TunnelConfig,
    port: u16,
    home_dir: &Path,
    on_status: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<TunnelHandle, String> {
    if cfg.provider != TunnelProvider::Auto {
        match start_single_provider(cfg.provider, cfg, port, home_dir, on_status.clone()).await {
            Ok(h) => return Ok(h),
            Err(err) if err.contains("TUNNEL_LEASE_CONFLICT") && cfg.allow_conflict_fallback => {
                on_status(&err);
                if let Ok(quick) = cloudflare::start_cloudflare_quick(port, home_dir).await {
                    return Ok(quick);
                }
                return Ok(TunnelHandle::local(port));
            }
            Err(err) => return Err(err),
        }
    }

    let order = resolve_auto_order(cfg, has_ssh_binary(), has_active_tun_interface());
    let mut last_err = String::new();
    for candidate in order {
        match start_single_provider(candidate, cfg, port, home_dir, on_status.clone()).await {
            Ok(h) => return Ok(h),
            Err(err) => {
                if err.contains("TUNNEL_LEASE_CONFLICT") || err.contains("TSFUNNEL_MISSING") {
                    on_status(&format!("Skipping {}: {err}", candidate.as_str()));
                }
                last_err = err;
            }
        }
    }
    Err(if last_err.is_empty() {
        "All tunnel providers failed".into()
    } else {
        last_err
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_cfg() -> TunnelConfig {
        TunnelConfig {
            provider: TunnelProvider::Auto,
            coord_dir: PathBuf::from("."),
            profile: String::new(),
            instance_id: "cli".into(),
            device_id: "windows_abcd".into(),
            cf_token: None,
            cf_hostname: None,
            cf_state_ready: false,
            cf_relogin: false,
            frp_server: None,
            frp_port: None,
            frp_token: None,
            frp_domain: None,
            ts_auth_key: None,
            ts_hostname: None,
            ts_state_ready: false,
            allow_conflict_fallback: true,
        }
    }

    #[test]
    fn auto_order_respects_credentials_and_tun() {
        let mut cfg = dummy_cfg();
        cfg.cf_token = Some("tok".into());
        cfg.cf_hostname = Some("h.example.com".into());
        cfg.ts_state_ready = true;
        let with_tun = resolve_auto_order(&cfg, true, true);
        assert_eq!(with_tun[0], TunnelProvider::CloudflareAuth);
        assert_eq!(with_tun[1], TunnelProvider::TailscaleFunnel);
        assert!(!with_tun.contains(&TunnelProvider::TunnlGg));
        let no_tun = resolve_auto_order(&cfg, true, false);
        assert!(no_tun.contains(&TunnelProvider::TunnlGg));
    }

    #[test]
    fn auto_order_prioritizes_ready_cf_cli_state() {
        let mut cfg = dummy_cfg();
        cfg.cf_state_ready = true;
        let order = resolve_auto_order(&cfg, true, false);
        assert_eq!(order[0], TunnelProvider::CloudflareAuth);
    }

    #[test]
    fn clean_env_strips_proxy_and_sets_no_proxy() {
        let env = build_clean_tunnel_env();
        assert!(!env.contains_key("HTTP_PROXY"));
        assert!(!env.contains_key("HTTPS_PROXY"));
        let np = env.get("NO_PROXY").unwrap();
        assert!(np.contains("127.0.0.1"));
        assert!(np.contains("localhost"));
    }

    #[test]
    fn tsfunnel_jsonl_and_missing_hint() {
        let ev = tsfunnel::parse_tsfunnel_event(r#"{"event":"ready","url":"https://node.ts.net","funnel":true}"#).unwrap();
        assert_eq!(ev.event, "ready");
        assert_eq!(ev.url, "https://node.ts.net");
        assert_eq!(tsfunnel::sanitize_ts_hostname(Some("  Host_01! "), "d1"), "host-01");
        assert!(tsfunnel::TSFUNNEL_BUILD_HINT.contains("go build"));
        let tmp = std::env::temp_dir().join(format!("hostmcp-ts-miss-{}", uuid::Uuid::new_v4()));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt.block_on(tsfunnel::start_tailscale_funnel(
            &dummy_cfg(),
            8787,
            &tmp,
            Arc::new(|_| {}),
        ));
        let msg = err.err().unwrap();
        assert!(msg.contains("TSFUNNEL_MISSING"));
        assert!(msg.contains("go build"));
    }

    #[test]
    fn supervisor_backoff_caps_at_15s() {
        assert_eq!(supervisor::compute_backoff(1), Duration::from_secs(2));
        assert_eq!(supervisor::compute_backoff(2), Duration::from_secs(4));
        assert_eq!(supervisor::compute_backoff(3), Duration::from_secs(8));
        assert_eq!(supervisor::compute_backoff(4), Duration::from_secs(15));
        assert_eq!(supervisor::compute_backoff(9), Duration::from_secs(15));
    }

    #[test]
    fn localhost_run_filter_skips_admin_www_docs() {
        assert!(!ssh::is_valid_localhost_run_url("https://admin.localhost.run"));
        assert!(!ssh::is_valid_localhost_run_url("https://www.localhost.run"));
        assert!(ssh::is_valid_localhost_run_url("https://abc123.lhr.life"));
    }
}
