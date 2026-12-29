use crate::tunnel::{
    build_clean_tunnel_env, create_managed_handle, resolve_ssh_binary, wait_for_url, TunnelHandle,
};
use regex::Regex;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

pub fn build_ssh_tunnel_args(provider: &str, port: u16) -> Vec<String> {
    let known_hosts = if cfg!(windows) {
        "UserKnownHostsFile=NUL"
    } else {
        "UserKnownHostsFile=/dev/null"
    };
    let mut args = vec![
        "-T".into(),
        "-o".into(), "BatchMode=yes".into(),
        "-o".into(), "StrictHostKeyChecking=no".into(),
        "-o".into(), known_hosts.into(),
        "-o".into(), "ExitOnForwardFailure=yes".into(),
        "-o".into(), "ConnectTimeout=15".into(),
        "-o".into(), "ServerAliveInterval=15".into(),
        "-o".into(), "ServerAliveCountMax=3".into(),
        "-R".into(), format!("80:127.0.0.1:{port}"),
    ];
    if provider == "localhost_run" {
        let mut prefix = vec!["-p".into(), "2222".into()];
        prefix.append(&mut args);
        prefix.push("nokey@localhost.run".into());
        prefix
    } else {
        args.push("proxy.tunnl.gg".into());
        args
    }
}

pub fn localhost_run_url_regex() -> Regex {
    Regex::new(r"(?i)https://(?:[a-z0-9-]+\.)+(?:lhr\.life|localhost\.run)\b").unwrap()
}

pub fn is_valid_localhost_run_url(candidate: &str) -> bool {
    let lower = candidate.to_ascii_lowercase();
    !lower.starts_with("https://admin.")
        && !lower.starts_with("https://www.")
        && !lower.starts_with("https://docs.")
}

pub fn tunnl_gg_url_regex() -> Regex {
    Regex::new(r"(?i)https://[a-z0-9.-]+\.tunnl\.gg\b").unwrap()
}

pub async fn start_ssh_provider(provider: &str, port: u16) -> Result<TunnelHandle, String> {
    let bin = resolve_ssh_binary();
    let args = build_ssh_tunnel_args(provider, port);
    let mut cmd = Command::new(&bin);
    cmd.args(&args)
        .envs(build_clean_tunnel_env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);

    let mut child = cmd.spawn().map_err(|e| format!("Failed to spawn {bin}: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let origin = if provider == "localhost_run" {
        let re = localhost_run_url_regex();
        wait_for_url(stdout, stderr, &re, Some(is_valid_localhost_run_url), Duration::from_secs(20), provider).await
    } else {
        let re = tunnl_gg_url_regex();
        wait_for_url(stdout, stderr, &re, None, Duration::from_secs(20), provider).await
    };

    match origin {
        Ok(url) => Ok(create_managed_handle(url, provider.to_string(), child, None, None)),
        Err(err) => {
            let _ = child.kill().await;
            Err(err)
        }
    }
}
