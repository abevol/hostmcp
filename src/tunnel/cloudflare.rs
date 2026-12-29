use crate::core::coord::{build_fixed_tunnel_keys, TunnelLease};
use crate::core::logging::ensure_private_dir;
use crate::tunnel::proxy::{build_proxy_tunnel_env, create_cloudflare_edge_relay, detect_system_proxy, EdgeProxyRelay, SystemProxyInfo};
use crate::tunnel::{
    build_clean_tunnel_env, command_exists, create_managed_handle, has_active_tun_interface,
    wait_for_url, TunnelConfig, TunnelHandle,
};
use base64::engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD};
use base64::Engine;
use regex::Regex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

fn extract_tunnel_id_from_token(token: &str) -> String {
    let raw = token.trim();
    if raw.is_empty() {
        return String::new();
    }
    let decoded = B64.decode(raw).or_else(|_| STANDARD_NO_PAD.decode(raw));
    let Ok(bytes) = decoded else {
        return String::new();
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return String::new();
    };
    val.get("t")
        .or_else(|| val.get("TunnelID"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

pub async fn ensure_cloudflared(home_dir: &Path) -> Result<PathBuf, String> {
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let bin_name = format!("cloudflared{ext}");
    let local_bin = home_dir.join("bin").join(&bin_name);
    for cand in [
        local_bin.clone(),
        PathBuf::from("/opt/homebrew/bin/cloudflared"),
        PathBuf::from("/usr/local/bin/cloudflared"),
        PathBuf::from("/usr/bin/cloudflared"),
    ] {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    if command_exists(&bin_name) {
        return Ok(PathBuf::from(bin_name));
    }

    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => return Err(format!("Unsupported architecture for cloudflared: {other}")),
    };
    let asset = if cfg!(target_os = "linux") {
        format!("cloudflared-linux-{arch}")
    } else if cfg!(windows) {
        format!("cloudflared-windows-{arch}.exe")
    } else {
        return Err("cloudflared not found; please install cloudflared first.".into());
    };
    let url = format!("https://github.com/cloudflare/cloudflared/releases/latest/download/{asset}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("Failed to download cloudflared ({})", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    let bin_dir = home_dir.join("bin");
    ensure_private_dir(&bin_dir).map_err(|e| e.to_string())?;
    let tmp = local_bin.with_extension("tmp");
    fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }
    crate::core::logging::rename_with_retry(&tmp, &local_bin).map_err(|e| e.to_string())?;
    Ok(local_bin)
}

#[allow(clippy::too_many_arguments)]
async fn attempt_cloudflared(
    bin: &Path,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    wait_re: &Regex,
    timeout: Duration,
    provider: &str,
    relay: Option<EdgeProxyRelay>,
    lease: Option<TunnelLease>,
) -> Result<(TunnelHandle, String), String> {
    let mut cmd = Command::new(bin);
    cmd.args(&args)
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
            if let Some(r) = relay { r.close(); }
            return Err(format!("Failed to spawn cloudflared: {e}"));
        }
    };
    if let (Some(l), Some(pid)) = (&lease, child.id()) {
        l.bind_child(pid, "cloudflared");
    }
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    match wait_for_url(stdout, stderr, wait_re, None, timeout, provider).await {
        Ok(matched) => {
            let handle = create_managed_handle(matched.clone(), provider.to_string(), child, lease, relay);
            Ok((handle, matched))
        }
        Err(err) => {
            let _ = child.kill().await;
            if let Some(r) = relay { r.close(); }
            Err(err)
        }
    }
}

fn is_rate_limited(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("429") || lower.contains("rate limit")
}

async fn spawn_cloudflared_with_fallback(
    bin: &Path,
    base_args_fn: impl Fn(&str, &[String]) -> Vec<String>,
    wait_re: &Regex,
    timeout: Duration,
    provider: &str,
    lease: Option<TunnelLease>,
) -> Result<(TunnelHandle, String), String> {
    let clean_env = build_clean_tunnel_env();
    let mut last_err = String::new();

    for protocol in ["auto", "http2"] {
        let args = base_args_fn(protocol, &[]);
        match attempt_cloudflared(bin, args, clean_env.clone(), wait_re, timeout, provider, None, lease.clone()).await {
            Ok(ok) => return Ok(ok),
            Err(e) => {
                if is_rate_limited(&e) {
                    return Err(e);
                }
                last_err = e;
            }
        }
    }

    let proxy: Option<SystemProxyInfo> = if has_active_tun_interface() {
        None
    } else {
        detect_system_proxy()
    };
    let Some(proxy_info) = proxy else {
        return Err(last_err);
    };
    let proxy_env = build_proxy_tunnel_env(&proxy_info);
    match attempt_cloudflared(
        bin,
        base_args_fn("http2", &[]),
        proxy_env.clone(),
        wait_re,
        timeout,
        provider,
        None,
        lease.clone(),
    )
    .await
    {
        Ok(ok) => return Ok(ok),
        Err(e) => {
            if is_rate_limited(&e) {
                return Err(e);
            }
        }
    }

    let relay = create_cloudflare_edge_relay(&proxy_info).await?;
    let mut edge_args = Vec::new();
    for addr in &relay.edges {
        edge_args.push("--edge".into());
        edge_args.push(addr.clone());
    }
    attempt_cloudflared(
        bin,
        base_args_fn("http2", &edge_args),
        proxy_env,
        wait_re,
        timeout,
        provider,
        Some(relay),
        lease,
    )
    .await
}

pub async fn start_cloudflare_quick(port: u16, home_dir: &Path) -> Result<TunnelHandle, String> {
    let bin = ensure_cloudflared(home_dir).await?;
    let re = Regex::new(r"(?i)https://[a-z0-9-]+\.trycloudflare\.com").unwrap();
    let (handle, _) = spawn_cloudflared_with_fallback(
        &bin,
        |protocol, edge_args| {
            let mut a = vec![
                "tunnel".into(),
                "--url".into(),
                format!("http://127.0.0.1:{port}"),
                "--protocol".into(),
                protocol.into(),
            ];
            a.extend_from_slice(edge_args);
            a.push("--no-autoupdate".into());
            a
        },
        &re,
        Duration::from_secs(30),
        "cloudflare_quick",
        None,
    )
    .await?;
    Ok(handle)
}

pub async fn start_cloudflare_auth(cfg: &TunnelConfig, _port: u16, home_dir: &Path) -> Result<TunnelHandle, String> {
    let token = cfg.cf_token.as_deref().unwrap_or("").trim();
    let hostname = cfg.cf_hostname.as_deref().unwrap_or("").trim();
    if token.is_empty() || hostname.is_empty() {
        return Err("cloudflare_auth requires --cf-token and --cf-hostname".into());
    }
    let clean_host = hostname
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string();
    let tunnel_id = extract_tunnel_id_from_token(token);
    let (keys, display) = build_fixed_tunnel_keys(
        "cloudflare_auth",
        Some(&clean_host),
        if tunnel_id.is_empty() { None } else { Some(&tunnel_id) },
        None,
        7000,
        None,
        None,
        None,
    );
    let lease = TunnelLease::acquire(&cfg.coord_dir, "cloudflare_auth", &display, &keys, &cfg.instance_id)
        .map_err(|e| format!("TUNNEL_LEASE_CONFLICT: {e}"))?;

    let bin = match ensure_cloudflared(home_dir).await {
        Ok(b) => b,
        Err(e) => {
            lease.release();
            return Err(e);
        }
    };
    let re = Regex::new(r"(?i)Registered tunnel connection").unwrap();
    let token_owned = token.to_string();
    match spawn_cloudflared_with_fallback(
        &bin,
        |protocol, edge_args| {
            let mut a = vec!["tunnel".into(), "--protocol".into(), protocol.into()];
            a.extend_from_slice(edge_args);
            a.extend(["--no-autoupdate".into(), "run".into(), "--token".into(), token_owned.clone()]);
            a
        },
        &re,
        Duration::from_secs(25),
        "cloudflare_auth",
        Some(lease.clone()),
    )
    .await
    {
        Ok((mut handle, _)) => {
            handle.origin = format!("https://{clean_host}");
            Ok(handle)
        }
        Err(e) => {
            lease.release();
            Err(e)
        }
    }
}
