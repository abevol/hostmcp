use crate::core::coord::{build_fixed_tunnel_keys, TunnelLease};
use crate::core::logging::{ensure_private_dir, read_json_file, write_bytes_atomic, write_json_atomic};
use crate::tunnel::proxy::{
    build_proxy_tunnel_env, create_cloudflare_edge_relay, detect_system_proxy, EdgeProxyRelay,
    SystemProxyInfo,
};
use crate::tunnel::{
    build_clean_tunnel_env, command_exists, create_managed_handle, has_active_tun_interface,
    wait_for_url, TunnelConfig, TunnelHandle,
};
use base64::engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD};
use base64::Engine;
use flate2::read::GzDecoder;
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const CLI_API_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const ORIGIN_CERT_BEGIN: &str = "-----BEGIN ARGO TUNNEL TOKEN-----";
const ORIGIN_CERT_END: &str = "-----END ARGO TUNNEL TOKEN-----";

pub type RootDomainPrompt<'a> = &'a mut (dyn FnMut(&str) -> Option<String> + Send);
pub type SubdomainConfirmPrompt<'a> =
    &'a mut (dyn FnMut(&str, Option<&str>) -> Option<String> + Send);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareCliState {
    pub tunnel_id: String,
    pub tunnel_name: String,
    pub hostname: String,
    pub zone_id: String,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub root_domain: String,
    pub credentials_file: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct OriginCertToken {
    #[serde(rename = "zoneID")]
    pub zone_id: String,
    #[serde(rename = "accountID", default)]
    pub account_id: String,
    #[serde(rename = "apiToken")]
    pub api_token: String,
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct CfTunnelListItem {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub deleted_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CfTunnelCreateResp {
    id: String,
}

#[derive(Debug, Deserialize)]
struct CfZoneResp {
    success: bool,
    result: Option<CfZoneResult>,
}

#[derive(Debug, Deserialize)]
struct CfZoneResult {
    name: String,
}

pub fn cloudflare_dir(home_dir: &Path) -> PathBuf {
    home_dir.join("cloudflare")
}

pub fn cloudflare_cert_path(home_dir: &Path) -> PathBuf {
    cloudflare_dir(home_dir).join(".cloudflared").join("cert.pem")
}

pub fn cloudflare_state_path(home_dir: &Path) -> PathBuf {
    cloudflare_dir(home_dir).join("state.json")
}

pub fn read_cloudflare_cli_state(home_dir: &Path) -> Option<CloudflareCliState> {
    read_json_file::<CloudflareCliState>(&cloudflare_state_path(home_dir))
        .ok()
        .flatten()
}

pub fn has_ready_cloudflare_cli_state(home_dir: &Path) -> bool {
    let Some(state) = read_cloudflare_cli_state(home_dir) else {
        return false;
    };
    !state.tunnel_id.trim().is_empty()
        && state.hostname.contains('.')
        && !state.credentials_file.trim().is_empty()
        && Path::new(&state.credentials_file).is_file()
}

fn is_non_empty_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}

pub fn parse_origin_cert_token(pem: &str) -> Result<OriginCertToken, String> {
    let start_idx = pem
        .find(ORIGIN_CERT_BEGIN)
        .ok_or_else(|| "Cloudflare cert.pem missing ARGO TUNNEL TOKEN header".to_string())?;
    let after_begin = &pem[start_idx + ORIGIN_CERT_BEGIN.len()..];
    let end_idx = after_begin
        .find(ORIGIN_CERT_END)
        .ok_or_else(|| "Cloudflare cert.pem missing ARGO TUNNEL TOKEN footer".to_string())?;
    let b64: String = after_begin[..end_idx]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if b64.is_empty() {
        return Err("Cloudflare cert.pem token block is empty".into());
    }
    let decoded = B64
        .decode(&b64)
        .or_else(|_| STANDARD_NO_PAD.decode(&b64))
        .map_err(|e| format!("Failed to decode Cloudflare cert.pem token: {e}"))?;
    let tok: OriginCertToken = serde_json::from_slice(&decoded)
        .map_err(|e| format!("Failed to parse Cloudflare cert.pem JSON: {e}"))?;
    if tok.zone_id.trim().is_empty() || tok.api_token.trim().is_empty() {
        return Err("Cloudflare cert.pem token missing zoneID or apiToken".into());
    }
    Ok(tok)
}

pub fn sanitize_cf_label(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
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
    if clean.is_empty() {
        "hostmcp".into()
    } else {
        clean
    }
}

pub fn default_cf_subdomain(profile: &str, device_id: &str) -> String {
    let prof = profile.trim();
    if !prof.is_empty() && !prof.eq_ignore_ascii_case("default") {
        let label = sanitize_cf_label(prof);
        if label == "mcp" || label.starts_with("mcp-") {
            return label;
        }
        return sanitize_cf_label(&format!("mcp-{label}"));
    }
    let trimmed = device_id.trim();
    if trimmed.is_empty() {
        "mcp".into()
    } else {
        let digest = Sha256::digest(trimmed.as_bytes());
        format!("mcp-{}", hex::encode(&digest[..3]))
    }
}

pub fn default_cf_tunnel_name(profile: &str, device_id: &str) -> String {
    let base = default_cf_subdomain(profile, device_id);
    let prof = profile.trim();
    let trimmed_dev = device_id.trim();
    if prof.is_empty() || prof.eq_ignore_ascii_case("default") || trimmed_dev.is_empty() {
        return base;
    }
    let digest = Sha256::digest(trimmed_dev.as_bytes());
    let suffix = hex::encode(&digest[..2]);
    let prefix = if base.len() > 58 {
        base[..58].trim_end_matches('-')
    } else {
        base.as_str()
    };
    format!("{prefix}-{suffix}")
}

pub fn normalize_cf_host_input(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    let stripped = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("HTTPS://"))
        .or_else(|| s.strip_prefix("http://"))
        .or_else(|| s.strip_prefix("HTTP://"))
        .unwrap_or(s);
    let clean = stripped
        .trim_end_matches('/')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn root_domain_from_fqdn(fqdn: &str) -> String {
    fqdn.split_once('.')
        .map(|(_, rest)| rest.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default()
}

pub fn parse_route_dns_fqdn(output: &str) -> Option<String> {
    static ADDED_RE: OnceLock<Regex> = OnceLock::new();
    static UPDATED_RE: OnceLock<Regex> = OnceLock::new();
    static ALREADY_RE: OnceLock<Regex> = OnceLock::new();

    let added = ADDED_RE.get_or_init(|| {
        Regex::new(r"(?i)Added CNAME\s+([^\s]+)\s+which will route to this tunnel").unwrap()
    });
    let updated = UPDATED_RE.get_or_init(|| {
        Regex::new(r"(?i)([^\s]+)\s+updated to route to your tunnel").unwrap()
    });
    let already = ALREADY_RE.get_or_init(|| {
        Regex::new(r"(?i)([^\s]+)\s+is already configured to route to your tunnel").unwrap()
    });

    for re in [added, updated, already] {
        if let Some(caps) = re.captures(output)
            && let Some(m) = caps.get(1)
        {
            let clean = m
                .as_str()
                .trim_matches(|c| c == '"' || c == '\'' || c == '`' || c == '.')
                .to_ascii_lowercase();
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

fn slice_json_payload(raw: &str, open: char, close: char) -> &str {
    let trimmed = raw.trim();
    if trimmed == "null" {
        return trimmed;
    }
    if let (Some(start), Some(end)) = (trimmed.find(open), trimmed.rfind(close))
        && start <= end
    {
        return &trimmed[start..=end];
    }
    trimmed
}

pub fn parse_tunnel_list_json(raw: &str) -> Result<Vec<CfTunnelListItem>, String> {
    let payload = slice_json_payload(raw, '[', ']');
    let parsed: Option<Vec<CfTunnelListItem>> = serde_json::from_str(payload)
        .map_err(|e| format!("Failed to parse cloudflared tunnel list JSON: {e}"))?;
    Ok(parsed.unwrap_or_default())
}

pub fn parse_tunnel_create_json(raw: &str) -> Result<String, String> {
    let payload = slice_json_payload(raw, '{', '}');
    let parsed: CfTunnelCreateResp = serde_json::from_str(payload)
        .map_err(|e| format!("Failed to parse cloudflared tunnel create JSON: {e}"))?;
    let id = parsed.id.trim().to_string();
    if id.is_empty() {
        return Err("cloudflared tunnel create returned empty tunnel ID".into());
    }
    Ok(id)
}

pub fn render_local_tunnel_config(
    tunnel_id: &str,
    credentials_file: &Path,
    hostname: &str,
    port: u16,
) -> String {
    let tid = serde_json::to_string(tunnel_id).unwrap();
    let creds = serde_json::to_string(&credentials_file.display().to_string()).unwrap();
    let host = serde_json::to_string(hostname).unwrap();
    let service = serde_json::to_string(&format!("http://127.0.0.1:{port}")).unwrap();
    format!(
        "tunnel: {tid}\ncredentials-file: {creds}\ningress:\n  - hostname: {host}\n    service: {service}\n  - service: http_status:404\n"
    )
}

fn parse_octal_field(field: &[u8]) -> Result<usize, String> {
    let s = std::str::from_utf8(field)
        .map_err(|e| format!("Invalid tar header field: {e}"))?
        .trim_matches(|c| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(s, 8).map_err(|e| format!("Invalid tar octal size '{s}': {e}"))
}

fn header_cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

pub fn extract_tar_gz_binary(tgz_bytes: &[u8], file_name: &str) -> Result<Vec<u8>, String> {
    let mut decoder = GzDecoder::new(tgz_bytes);
    let mut tar_data = Vec::new();
    decoder
        .read_to_end(&mut tar_data)
        .map_err(|e| format!("Failed to decompress cloudflared archive: {e}"))?;

    let mut offset = 0usize;
    let mut long_name: Option<String> = None;
    while offset + 512 <= tar_data.len() {
        let header = &tar_data[offset..offset + 512];
        offset += 512;
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let size = parse_octal_field(&header[124..136])?;
        let typeflag = header[156];
        let raw_end = offset
            .checked_add(size)
            .ok_or_else(|| "Tar entry size overflow".to_string())?;
        if raw_end > tar_data.len() {
            return Err("Truncated tar archive".into());
        }
        let payload = &tar_data[offset..raw_end];
        let padded = size.div_ceil(512) * 512;
        offset = offset.saturating_add(padded);

        if typeflag == b'L' {
            let text = header_cstr(payload);
            long_name = Some(text);
            continue;
        }

        let name = if let Some(ln) = long_name.take() {
            ln
        } else {
            let base = header_cstr(&header[0..100]);
            let prefix = header_cstr(&header[345..500]);
            if prefix.is_empty() {
                base
            } else {
                format!("{prefix}/{base}")
            }
        };

        let is_regular = typeflag == b'0' || typeflag == 0;
        let entry_base = name.rsplit('/').next().unwrap_or(&name);
        if is_regular && entry_base == file_name {
            return Ok(payload.to_vec());
        }
    }
    Err(format!("Binary '{file_name}' not found inside cloudflared archive"))
}

fn build_cf_reqwest_client(timeout: Duration) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if !has_active_tun_interface()
        && let Some(proxy) = detect_system_proxy()
        && let Ok(rp) = reqwest::Proxy::all(&proxy.preferred_http_url)
    {
        builder = builder.proxy(rp);
    }
    builder.build().map_err(|e| e.to_string())
}

pub fn build_cf_api_env() -> BTreeMap<String, String> {
    if !has_active_tun_interface()
        && let Some(proxy) = detect_system_proxy()
    {
        return build_proxy_tunnel_env(&proxy);
    }
    build_clean_tunnel_env()
}

pub fn build_cf_login_env(cf_dir: &Path) -> BTreeMap<String, String> {
    let mut env = build_cf_api_env();
    let dir_str = cf_dir.display().to_string();
    env.insert("HOME".into(), dir_str.clone());
    env.insert("USERPROFILE".into(), dir_str);
    env.remove("HOMEDRIVE");
    env.remove("HOMEPATH");
    env.remove("TUNNEL_ORIGIN_CERT");
    env
}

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
    let (asset, is_tgz) = if cfg!(target_os = "linux") {
        (format!("cloudflared-linux-{arch}"), false)
    } else if cfg!(windows) {
        (format!("cloudflared-windows-{arch}.exe"), false)
    } else if cfg!(target_os = "macos") {
        (format!("cloudflared-darwin-{arch}.tgz"), true)
    } else {
        return Err("cloudflared not found; please install cloudflared first.".into());
    };
    let url = format!("https://github.com/cloudflare/cloudflared/releases/latest/download/{asset}");
    let client = build_cf_reqwest_client(Duration::from_secs(60))?;
    let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("Failed to download cloudflared ({})", resp.status()));
    }
    let raw_bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    let bin_bytes = if is_tgz {
        extract_tar_gz_binary(&raw_bytes, "cloudflared")?
    } else {
        raw_bytes.to_vec()
    };
    let bin_dir = home_dir.join("bin");
    ensure_private_dir(&bin_dir).map_err(|e| e.to_string())?;
    let tmp = local_bin.with_extension("tmp");
    fs::write(&tmp, &bin_bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }
    crate::core::logging::rename_with_retry(&tmp, &local_bin).map_err(|e| e.to_string())?;
    Ok(local_bin)
}

async fn run_cloudflared_capture(
    bin: &Path,
    args: &[String],
    env: BTreeMap<String, String>,
    timeout: Duration,
) -> Result<(bool, String, String), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);

    let out = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| format!("cloudflared command timed out: {}", args.join(" ")))?
        .map_err(|e| format!("Failed to spawn cloudflared: {e}"))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

async fn run_cloudflared_login(
    bin: &Path,
    cf_dir: &Path,
    on_status: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<(), String> {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_RE.get_or_init(|| Regex::new(r#"https://[^\s"'<>]+"#).unwrap());

    on_status("Opening Cloudflare login in browser. Select the root domain you want to authorize...");
    let mut cmd = Command::new(bin);
    cmd.args(["tunnel", "login"])
        .envs(build_cf_login_env(cf_dir))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn cloudflared tunnel login: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let spawn_pipe = |lines_tx: tokio::sync::mpsc::UnboundedSender<String>,
                      pipe: Option<Box<dyn tokio::io::AsyncRead + Unpin + Send>>| {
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
        spawn_pipe(tx.clone(), Some(Box::new(s)));
    }
    if let Some(e) = stderr {
        spawn_pipe(tx.clone(), Some(Box::new(e)));
    }
    drop(tx);

    let mut last_line = String::new();
    let mut printed_url = String::new();
    let deadline = tokio::time::Instant::now() + LOGIN_TIMEOUT;

    let wait_res = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                let _ = child.kill().await;
                break Err("Cloudflare login timed out after 300s".to_string());
            }
            maybe_line = rx.recv() => {
                let Some(line) = maybe_line else {
                    break Ok(());
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                last_line = trimmed.chars().take(200).collect();
                for m in url_re.find_iter(trimmed) {
                    let found = m.as_str().trim_end_matches(['.', ',']);
                    if found != printed_url && (found.contains("dash.cloudflare.com") || printed_url.is_empty()) {
                        printed_url = found.to_string();
                        on_status(&format!("Cloudflare login URL: {found}"));
                    }
                }
            }
        }
    };
    wait_res?;

    let status = child
        .wait()
        .await
        .map_err(|e| format!("Failed waiting for cloudflared tunnel login: {e}"))?;
    let cert_path = cf_dir.join(".cloudflared").join("cert.pem");
    if is_non_empty_file(&cert_path) {
        return Ok(());
    }
    if !status.success() {
        return Err(if last_line.is_empty() {
            format!("cloudflared tunnel login failed ({status})")
        } else {
            format!("cloudflared tunnel login failed ({status}): {last_line}")
        });
    }
    Err(if last_line.is_empty() {
        format!("cloudflared tunnel login completed without writing {}", cert_path.display())
    } else {
        format!(
            "cloudflared tunnel login completed without writing {}: {last_line}",
            cert_path.display()
        )
    })
}

async fn fetch_zone_name(cert: &OriginCertToken) -> Option<String> {
    let base = cert
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CF_API_BASE)
        .trim_end_matches('/');
    let api_base = if base.ends_with("/client/v4") {
        base.to_string()
    } else {
        format!("{base}/client/v4")
    };
    let url = format!("{api_base}/zones/{}", cert.zone_id.trim());
    let client = build_cf_reqwest_client(Duration::from_secs(10)).ok()?;
    let resp = client
        .get(&url)
        .bearer_auth(cert.api_token.trim())
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<CfZoneResp>().await.ok()?;
    if !body.success {
        return None;
    }
    let name = body.result?.name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.contains('.') { Some(name) } else { None }
}

async fn route_tunnel_dns(
    bin: &Path,
    cert_path: &Path,
    tunnel_id: &str,
    hostname: &str,
) -> Result<Option<String>, String> {
    let args = vec![
        "tunnel".into(),
        "--origincert".into(),
        cert_path.display().to_string(),
        "--no-autoupdate".into(),
        "route".into(),
        "dns".into(),
        "--overwrite-dns".into(),
        tunnel_id.to_string(),
        hostname.to_string(),
    ];
    let (ok, stdout, stderr) = run_cloudflared_capture(bin, &args, build_cf_api_env(), CLI_API_TIMEOUT).await?;
    let combined = format!("{stderr}\n{stdout}");
    if !ok {
        let detail = stderr.trim();
        let msg = if detail.is_empty() { stdout.trim() } else { detail };
        return Err(format!("cloudflared tunnel route dns failed for {hostname}: {msg}"));
    }
    Ok(parse_route_dns_fqdn(&combined))
}

async fn ensure_named_tunnel(
    bin: &Path,
    cf_dir: &Path,
    cert_path: &Path,
    preferred_name: &str,
    existing_state: Option<&CloudflareCliState>,
    zone_id: &str,
) -> Result<(String, String, PathBuf), String> {
    if let Some(st) = existing_state
        && st.zone_id == zone_id
        && !st.tunnel_id.trim().is_empty()
        && !st.credentials_file.trim().is_empty()
        && Path::new(&st.credentials_file).is_file()
    {
        return Ok((
            st.tunnel_id.clone(),
            if st.tunnel_name.trim().is_empty() {
                preferred_name.to_string()
            } else {
                st.tunnel_name.clone()
            },
            PathBuf::from(&st.credentials_file),
        ));
    }

    let list_args = vec![
        "tunnel".into(),
        "--origincert".into(),
        cert_path.display().to_string(),
        "--no-autoupdate".into(),
        "list".into(),
        "--output".into(),
        "json".into(),
        "--name".into(),
        preferred_name.to_string(),
    ];
    let mut create_name = preferred_name.to_string();
    if let Ok((true, stdout, _)) =
        run_cloudflared_capture(bin, &list_args, build_cf_api_env(), CLI_API_TIMEOUT).await
        && let Ok(items) = parse_tunnel_list_json(&stdout)
        && let Some(found) = items
            .into_iter()
            .find(|it| it.name == preferred_name && it.deleted_at.is_none() && !it.id.trim().is_empty())
    {
        let cred_path = cf_dir.join(format!("{}.json", found.id));
        let tok_args = vec![
            "tunnel".into(),
            "--origincert".into(),
            cert_path.display().to_string(),
            "--no-autoupdate".into(),
            "token".into(),
            "--cred-file".into(),
            cred_path.display().to_string(),
            found.id.clone(),
        ];
        if let Ok((true, _, _)) =
            run_cloudflared_capture(bin, &tok_args, build_cf_api_env(), CLI_API_TIMEOUT).await
            && is_non_empty_file(&cred_path)
        {
            return Ok((found.id, found.name, cred_path));
        }
        let mut suffix = [0u8; 3];
        rand::thread_rng().fill_bytes(&mut suffix);
        create_name = sanitize_cf_label(&format!("{preferred_name}-{}", hex::encode(suffix)));
    }

    let tmp_cred = cf_dir.join(format!("creating-{}.json.tmp", uuid::Uuid::new_v4().simple()));
    let create_args = vec![
        "tunnel".into(),
        "--origincert".into(),
        cert_path.display().to_string(),
        "--no-autoupdate".into(),
        "create".into(),
        "--credentials-file".into(),
        tmp_cred.display().to_string(),
        "--output".into(),
        "json".into(),
        create_name.clone(),
    ];
    let (ok, stdout, stderr) =
        run_cloudflared_capture(bin, &create_args, build_cf_api_env(), CLI_API_TIMEOUT).await?;
    if !ok {
        let _ = fs::remove_file(&tmp_cred);
        let msg = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(format!("cloudflared tunnel create failed for {create_name}: {msg}"));
    }
    let tunnel_id = match parse_tunnel_create_json(&stdout) {
        Ok(id) => id,
        Err(e) => {
            let _ = fs::remove_file(&tmp_cred);
            return Err(e);
        }
    };
    let final_cred = cf_dir.join(format!("{tunnel_id}.json"));
    crate::core::logging::rename_with_retry(&tmp_cred, &final_cred)
        .map_err(|e| format!("Failed to persist tunnel credentials: {e}"))?;
    Ok((tunnel_id, create_name, final_cred))
}

fn state_matches_request(state: &CloudflareCliState, zone_id: &str, requested: Option<&str>) -> bool {
    if state.zone_id != zone_id
        || state.tunnel_id.trim().is_empty()
        || !state.hostname.contains('.')
        || !Path::new(&state.credentials_file).is_file()
    {
        return false;
    }
    match requested {
        None => true,
        Some(req) if req.contains('.') => state.hostname.eq_ignore_ascii_case(req),
        Some(label) => {
            let clean = sanitize_cf_label(label);
            !state.root_domain.trim().is_empty()
                && state
                    .hostname
                    .eq_ignore_ascii_case(&format!("{clean}.{}", state.root_domain))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn ensure_cloudflare_cli_ready(
    home_dir: &Path,
    profile: &str,
    device_id: &str,
    requested_hostname: Option<&str>,
    force_relogin: bool,
    on_status: Arc<dyn Fn(&str) + Send + Sync>,
    prompt_root_domain: Option<RootDomainPrompt<'_>>,
    confirm_subdomain: Option<SubdomainConfirmPrompt<'_>>,
) -> Result<CloudflareCliState, String> {
    let bin = ensure_cloudflared(home_dir).await?;
    let cf_dir = cloudflare_dir(home_dir);
    let cert_dir = cf_dir.join(".cloudflared");
    let cert_path = cloudflare_cert_path(home_dir);
    let state_path = cloudflare_state_path(home_dir);
    ensure_private_dir(&cf_dir).map_err(|e| e.to_string())?;
    ensure_private_dir(&cert_dir).map_err(|e| e.to_string())?;

    if force_relogin {
        let _ = fs::remove_file(&cert_path);
        let _ = fs::remove_file(&state_path);
    }

    let mut requested = normalize_cf_host_input(requested_hostname);
    let existing_state = if force_relogin {
        None
    } else {
        read_cloudflare_cli_state(home_dir)
    };

    if !force_relogin
        && is_non_empty_file(&cert_path)
        && let Some(ref st) = existing_state
        && let Ok(pem) = fs::read_to_string(&cert_path)
        && let Ok(cert) = parse_origin_cert_token(&pem)
        && state_matches_request(st, &cert.zone_id, requested.as_deref())
    {
        return Ok(st.clone());
    }

    if !is_non_empty_file(&cert_path) {
        run_cloudflared_login(&bin, &cf_dir, on_status.clone()).await?;
    }

    let pem = fs::read_to_string(&cert_path)
        .map_err(|e| format!("Failed to read {}: {e}", cert_path.display()))?;
    let cert = parse_origin_cert_token(&pem)?;

    let default_subdomain = default_cf_subdomain(profile, device_id);
    let preferred_tunnel_name = default_cf_tunnel_name(profile, device_id);
    let known_root = existing_state
        .as_ref()
        .filter(|st| st.zone_id == cert.zone_id && !st.root_domain.trim().is_empty())
        .map(|st| st.root_domain.clone());
    let resolved_root = match known_root {
        Some(r) => Some(r),
        None => fetch_zone_name(&cert).await,
    };

    if requested.is_none()
        && let Some(confirm_fn) = confirm_subdomain
    {
        let Some(input) = confirm_fn(&default_subdomain, resolved_root.as_deref()) else {
            return Err("Cloudflare tunnel setup cancelled.".into());
        };
        requested = normalize_cf_host_input(Some(&input));
    }

    let (tunnel_id, tunnel_name, cred_path) = ensure_named_tunnel(
        &bin,
        &cf_dir,
        &cert_path,
        &preferred_tunnel_name,
        existing_state.as_ref(),
        &cert.zone_id,
    )
    .await?;

    let (hostname, root_domain) = match requested.as_deref() {
        Some(req) if req.contains('.') => {
            let parsed = route_tunnel_dns(&bin, &cert_path, &tunnel_id, req).await?;
            let final_fqdn = parsed
                .filter(|f| f.contains('.'))
                .unwrap_or_else(|| req.to_string());
            let root = root_domain_from_fqdn(&final_fqdn);
            (final_fqdn, root)
        }
        opt_label => {
            let label = opt_label
                .map(sanitize_cf_label)
                .unwrap_or_else(|| default_subdomain.clone());

            if let Some(root) = resolved_root {
                let fqdn = format!("{label}.{root}");
                let parsed = route_tunnel_dns(&bin, &cert_path, &tunnel_id, &fqdn).await?;
                let final_fqdn = parsed
                    .filter(|f| f.contains('.'))
                    .unwrap_or(fqdn);
                let final_root = root_domain_from_fqdn(&final_fqdn);
                (final_fqdn, final_root)
            } else {
                let bare_fqdn = route_tunnel_dns(&bin, &cert_path, &tunnel_id, &label)
                    .await
                    .ok()
                    .flatten()
                    .filter(|f| f.contains('.'));
                if let Some(fqdn) = bare_fqdn {
                    let final_root = root_domain_from_fqdn(&fqdn);
                    (fqdn, final_root)
                } else if let Some(prompt_fn) = prompt_root_domain {
                    let Some(input) = prompt_fn(&label) else {
                        return Err(format!(
                            "Cloudflare root domain is required. Re-run with `--cf-hostname {label}.<your-domain>`."
                        ));
                    };
                    let Some(clean_root) = normalize_cf_host_input(Some(&input)) else {
                        return Err(format!(
                            "Invalid Cloudflare root domain. Re-run with `--cf-hostname {label}.<your-domain>`."
                        ));
                    };
                    let fqdn = if clean_root.starts_with(&format!("{label}.")) {
                        clean_root
                    } else {
                        format!("{label}.{clean_root}")
                    };
                    let parsed = route_tunnel_dns(&bin, &cert_path, &tunnel_id, &fqdn).await?;
                    let final_fqdn = parsed
                        .filter(|f| f.contains('.'))
                        .unwrap_or(fqdn);
                    let final_root = root_domain_from_fqdn(&final_fqdn);
                    (final_fqdn, final_root)
                } else {
                    return Err(format!(
                        "Could not detect Cloudflare root domain automatically. Pass `--cf-hostname {label}.<your-domain>` and retry."
                    ));
                }
            }
        }
    };

    let state = CloudflareCliState {
        tunnel_id,
        tunnel_name,
        hostname: hostname.clone(),
        zone_id: cert.zone_id,
        account_id: cert.account_id,
        root_domain,
        credentials_file: cred_path.display().to_string(),
    };
    write_json_atomic(&state_path, &state).map_err(|e| e.to_string())?;
    on_status(&format!("Cloudflare tunnel ready: https://{hostname}"));
    Ok(state)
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
            if let Some(r) = relay {
                r.close();
            }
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
            let handle =
                create_managed_handle(matched.clone(), provider.to_string(), child, lease, relay);
            Ok((handle, matched))
        }
        Err(err) => {
            let _ = child.kill().await;
            if let Some(r) = relay {
                r.close();
            }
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
        match attempt_cloudflared(
            bin,
            args,
            clean_env.clone(),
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

pub async fn start_cloudflare_auth(
    cfg: &TunnelConfig,
    port: u16,
    home_dir: &Path,
    on_status: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<TunnelHandle, String> {
    let token = cfg.cf_token.as_deref().unwrap_or("").trim();
    if !token.is_empty() {
        let hostname = cfg.cf_hostname.as_deref().unwrap_or("").trim();
        if hostname.is_empty() {
            return Err("cloudflare_auth with --cf-token requires --cf-hostname".into());
        }
        let clean_host = normalize_cf_host_input(Some(hostname)).unwrap_or_default();
        let tunnel_id = extract_tunnel_id_from_token(token);
        let (keys, display) = build_fixed_tunnel_keys(
            "cloudflare_auth",
            Some(&clean_host),
            if tunnel_id.is_empty() {
                None
            } else {
                Some(&tunnel_id)
            },
            None,
            7000,
            None,
            None,
            None,
        );
        let lease = TunnelLease::acquire(
            &cfg.coord_dir,
            "cloudflare_auth",
            &display,
            &keys,
            &cfg.instance_id,
        )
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
        return match spawn_cloudflared_with_fallback(
            &bin,
            |protocol, edge_args| {
                let mut a = vec!["tunnel".into(), "--protocol".into(), protocol.into()];
                a.extend_from_slice(edge_args);
                a.extend([
                    "--no-autoupdate".into(),
                    "run".into(),
                    "--token".into(),
                    token_owned.clone(),
                ]);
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
        };
    }

    let state = ensure_cloudflare_cli_ready(
        home_dir,
        &cfg.profile,
        &cfg.device_id,
        cfg.cf_hostname.as_deref(),
        cfg.cf_relogin,
        on_status,
        None,
        None,
    )
    .await?;

    let (keys, display) = build_fixed_tunnel_keys(
        "cloudflare_auth",
        Some(&state.hostname),
        Some(&state.tunnel_id),
        None,
        7000,
        None,
        None,
        None,
    );
    let lease = TunnelLease::acquire(
        &cfg.coord_dir,
        "cloudflare_auth",
        &display,
        &keys,
        &cfg.instance_id,
    )
    .map_err(|e| format!("TUNNEL_LEASE_CONFLICT: {e}"))?;

    let bin = match ensure_cloudflared(home_dir).await {
        Ok(b) => b,
        Err(e) => {
            lease.release();
            return Err(e);
        }
    };

    let cf_dir = cloudflare_dir(home_dir);
    let config_path = cf_dir.join("config.yml");
    let config_yaml = render_local_tunnel_config(
        &state.tunnel_id,
        Path::new(&state.credentials_file),
        &state.hostname,
        port,
    );
    if let Err(e) = write_bytes_atomic(&config_path, config_yaml.as_bytes()) {
        lease.release();
        return Err(format!("Failed to write {}: {e}", config_path.display()));
    }

    let re = Regex::new(r"(?i)Registered tunnel connection").unwrap();
    let cfg_str = config_path.display().to_string();
    let tid = state.tunnel_id.clone();
    match spawn_cloudflared_with_fallback(
        &bin,
        |protocol, edge_args| {
            let mut a = vec![
                "tunnel".into(),
                "--config".into(),
                cfg_str.clone(),
                "--protocol".into(),
                protocol.into(),
            ];
            a.extend_from_slice(edge_args);
            a.extend(["--no-autoupdate".into(), "run".into(), tid.clone()]);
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
            handle.origin = format!("https://{}", state.hostname);
            Ok(handle)
        }
        Err(e) => {
            lease.release();
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn parses_origin_cert_token_block() {
        let json = r#"{"zoneID":"z-123","accountID":"a-456","apiToken":"tok-789","endpoint":"https://api.fed.cloudflare.com"}"#;
        let encoded = B64.encode(json.as_bytes());
        let pem = format!(
            "-----BEGIN ARGO TUNNEL TOKEN-----\n{}\n{}\n-----END ARGO TUNNEL TOKEN-----\n",
            &encoded[..20],
            &encoded[20..]
        );
        let parsed = parse_origin_cert_token(&pem).unwrap();
        assert_eq!(parsed.zone_id, "z-123");
        assert_eq!(parsed.account_id, "a-456");
        assert_eq!(parsed.api_token, "tok-789");
        assert_eq!(
            parsed.endpoint.as_deref(),
            Some("https://api.fed.cloudflare.com")
        );
        assert!(parse_origin_cert_token("no block").is_err());
    }

    #[test]
    fn parses_route_dns_fqdn_variants() {
        assert_eq!(
            parse_route_dns_fqdn("2026-12-30 INF Added CNAME hostmcp-abc.example.com which will route to this tunnel tunnelID=123").as_deref(),
            Some("hostmcp-abc.example.com")
        );
        assert_eq!(
            parse_route_dns_fqdn("INF mcp.example.com. updated to route to your tunnel").as_deref(),
            Some("mcp.example.com")
        );
        assert_eq!(
            parse_route_dns_fqdn("INF \"app.example.com\" is already configured to route to your tunnel").as_deref(),
            Some("app.example.com")
        );
        assert_eq!(parse_route_dns_fqdn("something unrelated"), None);
    }

    #[test]
    fn parses_tunnel_list_and_create_json_including_null() {
        assert!(parse_tunnel_list_json("null").unwrap().is_empty());
        assert!(parse_tunnel_list_json("[]").unwrap().is_empty());
        let list = parse_tunnel_list_json(
            r#"[{"id":"t1","name":"hostmcp-dev","created_at":"2026-01-01","deleted_at":null}]"#,
        )
        .unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "t1");
        assert_eq!(list[0].name, "hostmcp-dev");
        assert!(list[0].deleted_at.is_none());

        let id = parse_tunnel_create_json(
            r#"{"id":"uuid-99","name":"hostmcp-dev","token":"abc"}"#,
        )
        .unwrap();
        assert_eq!(id, "uuid-99");
        assert!(parse_tunnel_create_json(r#"{"id":""}"#).is_err());
    }

    #[test]
    fn renders_local_tunnel_config_with_escaped_windows_path() {
        let yaml = render_local_tunnel_config(
            "tid-1",
            Path::new(r"C:\Users\demo\.hostmcp\cloudflare\tid-1.json"),
            "hostmcp-abc.example.com",
            8787,
        );
        assert!(yaml.contains("tunnel: \"tid-1\""));
        assert!(yaml.contains(r#"credentials-file: "C:\\Users\\demo\\.hostmcp\\cloudflare\\tid-1.json""#));
        assert!(yaml.contains("hostname: \"hostmcp-abc.example.com\""));
        assert!(yaml.contains("service: \"http://127.0.0.1:8787\""));
        assert!(yaml.contains("- service: http_status:404"));
    }

    #[test]
    fn login_env_isolates_home_dir() {
        let cf_dir = Path::new("/tmp/hostmcp-test-cf");
        let env = build_cf_login_env(cf_dir);
        assert_eq!(env.get("HOME").map(String::as_str), Some("/tmp/hostmcp-test-cf"));
        assert_eq!(
            env.get("USERPROFILE").map(String::as_str),
            Some("/tmp/hostmcp-test-cf")
        );
        assert!(!env.contains_key("HOMEDRIVE"));
        assert!(!env.contains_key("HOMEPATH"));
        assert!(!env.contains_key("TUNNEL_ORIGIN_CERT"));
    }

    #[test]
    fn extracts_binary_from_tar_gz() {
        let content = b"fake-cloudflared-binary-bytes";
        let mut tar_buf = Vec::new();
        let mut header = [0u8; 512];
        let name = b"./cloudflared";
        header[..name.len()].copy_from_slice(name);
        let size_octal = format!("{:011o}\0", content.len());
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[156] = b'0';
        tar_buf.extend_from_slice(&header);
        tar_buf.extend_from_slice(content);
        let pad = (512 - (content.len() % 512)) % 512;
        tar_buf.extend(std::iter::repeat_n(0u8, pad));
        tar_buf.extend(std::iter::repeat_n(0u8, 1024));

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        let tgz = gz.finish().unwrap();

        let extracted = extract_tar_gz_binary(&tgz, "cloudflared").unwrap();
        assert_eq!(extracted, content);
        assert!(extract_tar_gz_binary(&tgz, "missing").is_err());
    }

    #[test]
    fn sanitize_and_normalize_helpers() {
        assert_eq!(default_cf_subdomain("work", "windows_ab12_cd"), "mcp-work");
        assert_eq!(default_cf_subdomain("My_PC", "windows_ab12_cd"), "mcp-my-pc");
        assert_eq!(default_cf_subdomain("mcp-lab", "windows_ab12_cd"), "mcp-lab");
        assert_eq!(default_cf_subdomain("mcp", "windows_ab12_cd"), "mcp");

        let sub = default_cf_subdomain("", "windows_ab12_cd");
        assert!(sub.starts_with("mcp-"));
        assert_eq!(sub.len(), 10);
        assert!(sub[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(sub, default_cf_subdomain("default", "windows_ab12_cd"));
        assert_ne!(sub, default_cf_subdomain("", "windows_ef34_gh"));
        assert_eq!(default_cf_subdomain("", ""), "mcp");

        let t1 = default_cf_tunnel_name("work", "windows_ab12_cd");
        let t2 = default_cf_tunnel_name("work", "windows_ef34_gh");
        assert!(t1.starts_with("mcp-work-"));
        assert_eq!(t1.len(), "mcp-work-".len() + 4);
        assert!(t1["mcp-work-".len()..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_ne!(t1, t2);
        assert_eq!(default_cf_tunnel_name("", "windows_ab12_cd"), sub);
        assert_eq!(default_cf_tunnel_name("default", "windows_ab12_cd"), sub);
        assert_eq!(default_cf_tunnel_name("work", ""), "mcp-work");
        assert_eq!(default_cf_tunnel_name("", ""), "mcp");
        let long_prof = "a".repeat(80);
        let long_tunnel = default_cf_tunnel_name(&long_prof, "windows_ab12_cd");
        assert!(long_tunnel.len() <= 63);
        let (long_prefix, long_suffix) = long_tunnel.rsplit_once('-').unwrap();
        assert_eq!(long_suffix.len(), 4);
        assert!(long_suffix.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert!(long_prefix.starts_with("mcp-"));

        assert_eq!(
            normalize_cf_host_input(Some("  HTTPS://MCP.Example.COM/ ")).as_deref(),
            Some("mcp.example.com")
        );
        assert_eq!(normalize_cf_host_input(Some("   ")), None);
    }
}
