use crate::core::coord::{build_fixed_tunnel_keys, TunnelLease};
use crate::core::logging::write_bytes_atomic;
use crate::tunnel::{build_clean_tunnel_env, create_managed_handle, wait_for_url, TunnelConfig, TunnelHandle};
use regex::Regex;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

fn resolve_frpc_binary(home_dir: &Path) -> PathBuf {
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let name = format!("frpc{ext}");
    for cand in [
        home_dir.join("bin").join(&name),
        PathBuf::from("/usr/local/bin/frpc"),
        PathBuf::from("/usr/bin/frpc"),
    ] {
        if cand.is_file() {
            return cand;
        }
    }
    PathBuf::from(name)
}

pub async fn start_frp_custom(cfg: &TunnelConfig, port: u16, home_dir: &Path) -> Result<TunnelHandle, String> {
    let server = cfg.frp_server.as_deref().unwrap_or("").trim();
    let domain_raw = cfg.frp_domain.as_deref().unwrap_or("").trim();
    if server.is_empty() || domain_raw.is_empty() {
        return Err("frp_custom requires --frp-server and --frp-domain".into());
    }
    let server_port = cfg.frp_port.unwrap_or(7000);
    let domain = domain_raw
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string();

    let (keys, display) = build_fixed_tunnel_keys(
        "frp_custom",
        None,
        None,
        Some(server),
        server_port,
        Some(&domain),
        None,
        None,
    );
    let lease = TunnelLease::acquire(&cfg.coord_dir, "frp_custom", &display, &keys, &cfg.instance_id)
        .map_err(|e| format!("TUNNEL_LEASE_CONFLICT: {e}"))?;

    let bin = resolve_frpc_binary(home_dir);
    let cfg_file = home_dir.join("cli-frpc.toml");
    let mut lines = vec![
        format!("serverAddr = {}", serde_json::to_string(server).unwrap()),
        format!("serverPort = {server_port}"),
    ];
    if let Some(tok) = cfg.frp_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        lines.push("auth.method = \"token\"".into());
        lines.push(format!("auth.token = {}", serde_json::to_string(tok).unwrap()));
    }
    lines.extend([
        "[[proxies]]".into(),
        "name = \"hostmcp-cli\"".into(),
        "type = \"http\"".into(),
        "localIP = \"127.0.0.1\"".into(),
        format!("localPort = {port}"),
        format!("customDomains = [{}]", serde_json::to_string(&domain).unwrap()),
    ]);
    let toml_body = format!("{}\n", lines.join("\n"));
    if let Err(e) = write_bytes_atomic(&cfg_file, toml_body.as_bytes()) {
        lease.release();
        return Err(e.to_string());
    }

    let mut cmd = Command::new(&bin);
    cmd.args(["-c", &cfg_file.display().to_string()])
        .envs(build_clean_tunnel_env())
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
        lease.bind_child(pid, "frpc");
    }
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let re = Regex::new(r"(?i)start proxy success").unwrap();
    match wait_for_url(stdout, stderr, &re, None, Duration::from_secs(20), "frp_custom").await {
        Ok(_) => Ok(create_managed_handle(
            format!("https://{domain}"),
            "frp_custom".into(),
            child,
            Some(lease),
            None,
        )),
        Err(err) => {
            let _ = child.kill().await;
            lease.release();
            Err(err)
        }
    }
}
