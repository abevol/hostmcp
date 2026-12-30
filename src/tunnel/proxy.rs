use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;

const DEFAULT_CF_EDGES: &[(&str, u16)] = &[
    ("region1.v2.argotunnel.com", 7844),
    ("region2.v2.argotunnel.com", 7844),
];

#[derive(Debug, Clone)]
pub struct SystemProxyInfo {
    pub preferred_http_url: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

pub fn parse_proxy_url(raw: &str) -> Option<SystemProxyInfo> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cand = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = Url::parse(&cand).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = parsed.port_or_known_default()?;
    Some(SystemProxyInfo {
        preferred_http_url: parsed.as_str().trim_end_matches('/').to_string(),
        host,
        port,
        username: percent_encoding::percent_decode_str(parsed.username()).decode_utf8_lossy().into_owned(),
        password: percent_encoding::percent_decode_str(parsed.password().unwrap_or("")).decode_utf8_lossy().into_owned(),
    })
}

pub fn detect_system_proxy() -> Option<SystemProxyInfo> {
    for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(v) = std::env::var(key)
            && let Some(info) = parse_proxy_url(&v)
        {
            return Some(info);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ])
            .creation_flags(0x0800_0000)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut enabled = false;
        let mut server = String::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("ProxyEnable") && (trimmed.ends_with("0x1") || trimmed.ends_with(" 1")) {
                enabled = true;
            } else if trimmed.starts_with("ProxyServer")
                && let Some((_, val)) = trimmed.split_once("REG_SZ")
            {
                server = val.trim().to_string();
            }
        }
        if enabled && !server.is_empty() {
            let candidate = server
                .split(';')
                .find_map(|part| {
                    let p = part.trim();
                    p.strip_prefix("https=").or_else(|| p.strip_prefix("http="))
                })
                .unwrap_or(&server);
            return parse_proxy_url(candidate);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/scutil")
            .arg("--proxy")
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut enabled = false;
        let mut host = String::new();
        let mut port = String::new();
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with("HTTPSEnable : 1") || t.starts_with("HTTPEnable : 1") {
                enabled = true;
            } else if host.is_empty()
                && let Some(v) = t.strip_prefix("HTTPSProxy :").or_else(|| t.strip_prefix("HTTPProxy :"))
            {
                host = v.trim().to_string();
            } else if port.is_empty()
                && let Some(v) = t.strip_prefix("HTTPSPort :").or_else(|| t.strip_prefix("HTTPPort :"))
            {
                port = v.trim().to_string();
            }
        }
        if enabled && !host.is_empty() && !port.is_empty() {
            return parse_proxy_url(&format!("http://{host}:{port}"));
        }
    }
    None
}

pub fn build_proxy_tunnel_env(proxy: &SystemProxyInfo) -> BTreeMap<String, String> {
    let mut env = crate::tunnel::build_clean_tunnel_env();
    env.insert("HTTP_PROXY".into(), proxy.preferred_http_url.clone());
    env.insert("HTTPS_PROXY".into(), proxy.preferred_http_url.clone());
    env.insert("http_proxy".into(), proxy.preferred_http_url.clone());
    env.insert("https_proxy".into(), proxy.preferred_http_url.clone());
    env
}

pub struct EdgeProxyRelay {
    pub edges: Vec<String>,
    tasks: Vec<JoinHandle<()>>,
}

impl EdgeProxyRelay {
    pub fn close(self) {
        for t in self.tasks {
            t.abort();
        }
    }
}

pub async fn create_cloudflare_edge_relay(proxy: &SystemProxyInfo) -> Result<EdgeProxyRelay, String> {
    let mut edges = Vec::new();
    let mut tasks = Vec::new();

    for &(target_host, target_port) in DEFAULT_CF_EDGES {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
        let local_addr: SocketAddr = listener.local_addr().map_err(|e| e.to_string())?;
        edges.push(local_addr.to_string());

        let proxy_cfg = proxy.clone();
        let host = target_host.to_string();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut client_sock, _)) = listener.accept().await else {
                    break;
                };
                let p = proxy_cfg.clone();
                let h = host.clone();
                tokio::spawn(async move {
                    if let Ok(mut upstream) = connect_via_http_proxy(&p, &h, target_port).await {
                        let _ = copy_bidirectional(&mut client_sock, &mut upstream).await;
                    }
                });
            }
        });
        tasks.push(handle);
    }

    Ok(EdgeProxyRelay { edges, tasks })
}

async fn connect_via_http_proxy(
    proxy: &SystemProxyInfo,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((proxy.host.as_str(), proxy.port)),
    )
    .await
    .map_err(|_| "Proxy connect timed out".to_string())?
    .map_err(|e| e.to_string())?;

    let mut req = format!("CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n");
    if !proxy.username.is_empty() || !proxy.password.is_empty() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;
        let auth = B64.encode(format!("{}:{}", proxy.username, proxy.password));
        req.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;

    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
        .await
        .map_err(|_| "Proxy CONNECT read timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let resp = String::from_utf8_lossy(&buf[..n]);
    if !resp.starts_with("HTTP/1.1 200") && !resp.starts_with("HTTP/1.0 200") {
        return Err(format!("Proxy CONNECT rejected: {}", resp.lines().next().unwrap_or("")));
    }
    Ok(stream)
}
