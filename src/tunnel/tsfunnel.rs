use crate::core::coord::{build_fixed_tunnel_keys, TunnelLease};
use crate::core::logging::ensure_private_dir;
use crate::tunnel::{
    build_clean_tunnel_env, command_exists, create_managed_handle, TunnelConfig, TunnelHandle,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

pub const TSFUNNEL_BUILD_HINT: &str =
    "Build the local sidecar first: cd tools/tsfunnel && go build -trimpath -ldflags=\"-s -w\" -o ../../target/release/hostmcp-tsfunnel .";

#[derive(Debug, Clone, Deserialize)]
pub struct TsFunnelEvent {
    pub event: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub fqdn: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
}

pub fn parse_tsfunnel_event(line: &str) -> Option<TsFunnelEvent> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

pub fn sanitize_ts_hostname(raw: Option<&str>, device_id: &str) -> String {
    let host_env = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "node".into());
    let base = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            if !device_id.is_empty() {
                format!("hostmcp-{}", device_id.replace('_', "-"))
            } else {
                format!("hostmcp-{host_env}")
            }
        });
    let mut out = String::new();
    let mut last_dash = false;
    for ch in base.to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 63 {
            break;
        }
    }
    let clean = out.trim_matches('-').to_string();
    if clean.is_empty() { "hostmcp".into() } else { clean }
}

pub fn resolve_tsfunnel_binary(home_dir: &Path) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "hostmcp-tsfunnel.exe"
    } else {
        "hostmcp-tsfunnel"
    };
    if let Ok(env_bin) = std::env::var("HOSTMCP_TSFUNNEL_BIN") {
        let p = PathBuf::from(env_bin.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(cur_exe) = std::env::current_exe()
        && let Some(dir) = cur_exe.parent()
    {
        let sibling = dir.join(exe_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let local_bin = home_dir.join("bin").join(exe_name);
    if local_bin.is_file() {
        return Some(local_bin);
    }
    if command_exists(exe_name) {
        return Some(PathBuf::from(exe_name));
    }
    None
}

pub async fn start_tailscale_funnel(
    cfg: &TunnelConfig,
    port: u16,
    home_dir: &Path,
    on_status: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<TunnelHandle, String> {
    let Some(bin) = resolve_tsfunnel_binary(home_dir) else {
        return Err(format!(
            "TSFUNNEL_MISSING: hostmcp-tsfunnel sidecar binary not found. {TSFUNNEL_BUILD_HINT}"
        ));
    };

    let state_dir = home_dir.join("tsfunnel-state");
    let hostname = sanitize_ts_hostname(cfg.ts_hostname.as_deref(), &cfg.device_id);
    let (keys, display) = build_fixed_tunnel_keys(
        "tailscale_funnel",
        None,
        None,
        None,
        0,
        None,
        Some(&hostname),
        Some(&state_dir),
    );
    let lease = TunnelLease::acquire(&cfg.coord_dir, "tailscale_funnel", &display, &keys, &cfg.instance_id)
        .map_err(|e| format!("TUNNEL_LEASE_CONFLICT: {e}"))?;

    if let Err(e) = ensure_private_dir(&state_dir) {
        lease.release();
        return Err(e.to_string());
    }

    let mut env = build_clean_tunnel_env();
    if let Some(key) = cfg.ts_auth_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        env.insert("TS_AUTHKEY".into(), key.to_string());
    }

    let mut cmd = Command::new(&bin);
    cmd.args([
        "--hostname",
        &hostname,
        "--state-dir",
        &state_dir.display().to_string(),
        "--target",
        &format!("http://127.0.0.1:{port}"),
        "--retry-interval",
        "3s",
    ])
    .envs(env)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            lease.release();
            return Err(format!("Failed to spawn {}: {e}", bin.display()));
        }
    };
    if let Some(pid) = child.id() {
        lease.bind_child(pid, "hostmcp-tsfunnel");
    }

    let stdout = child.stdout.take().ok_or_else(|| {
        lease.release();
        "Missing stdout pipe from hostmcp-tsfunnel".to_string()
    })?;
    let stderr = child.stderr.take();
    if let Some(err_pipe) = stderr {
        tokio::spawn(async move {
            let mut lines = BufReader::new(err_pipe).lines();
            while let Ok(Some(_)) = lines.next_line().await {}
        });
    }

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<String, String>>();
    let status_cb = on_status.clone();
    tokio::spawn(async move {
        let mut ready_tx = Some(ready_tx);
        let mut last_stage = String::new();
        let mut last_auth = String::new();
        let mut lines = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Some(ev) = parse_tsfunnel_event(&line) else {
                continue;
            };
            match ev.event.as_str() {
                "auth_url" if !ev.url.is_empty() && ev.url != last_auth => {
                    last_auth = ev.url.clone();
                    status_cb(&format!("Tailscale login required: {}", ev.url));
                }
                "ready" if !ev.url.is_empty() => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Ok(ev.url.trim_end_matches('/').to_string()));
                    }
                }
                "cert_ready" => {
                    status_cb(&format!("Tailscale TLS certificate ready for {}", ev.fqdn));
                }
                "cert_error" => {
                    status_cb(&format!("Tailscale TLS cert warning ({}): {}", ev.fqdn, ev.message));
                }
                "error" => match ev.code.as_str() {
                    "https_disabled" if last_stage != "https_disabled" => {
                        last_stage = "https_disabled".into();
                        status_cb("Enable MagicDNS & HTTPS: https://login.tailscale.com/admin/dns (auto-checking every 3s...)");
                    }
                    "funnel_disabled" if last_stage != "funnel_disabled" => {
                        last_stage = "funnel_disabled".into();
                        status_cb("Enable Funnel: https://login.tailscale.com/f/funnel (auto-checking every 3s...)");
                    }
                    "https_disabled" | "funnel_disabled" => {}
                    _ => {
                        if let Some(tx) = ready_tx.take() {
                            let msg = if ev.message.is_empty() { "tailscale_funnel failed".into() } else { ev.message };
                            let _ = tx.send(Err(msg));
                        }
                    }
                },
                _ => {}
            }
        }
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err("hostmcp-tsfunnel exited before ready".into()));
        }
    });

    match tokio::time::timeout(Duration::from_secs(120), ready_rx).await {
        Ok(Ok(Ok(origin))) => Ok(create_managed_handle(
            origin,
            "tailscale_funnel".into(),
            child,
            Some(lease),
            None,
        )),
        Ok(Ok(Err(msg))) => {
            let _ = child.kill().await;
            lease.release();
            Err(msg)
        }
        _ => {
            let _ = child.kill().await;
            lease.release();
            Err("tailscale_funnel startup timed out".into())
        }
    }
}
