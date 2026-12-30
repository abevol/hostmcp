use hostmcp::core::audit::AuditLogger;
use hostmcp::core::auth::AuthService;
use hostmcp::core::config::{ConfigOptions, RuntimeConfig};
use hostmcp::core::port_proxy::PortProxy;
use hostmcp::mcp::http::{build_router, AppState};
use hostmcp::tools::ToolRegistry;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

async fn spawn_test_server(extra_env: &[(&str, &str)]) -> (SocketAddr, std::path::PathBuf, Arc<broadcast::Sender<()>>) {
    let dir = std::env::temp_dir().join(format!("hostmcp-proto-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mut overrides = BTreeMap::new();
    overrides.insert("HOSTMCP_ROOTS".into(), dir.display().to_string());
    overrides.insert("HOSTMCP_RUNTIME_DIR".into(), dir.join("rt").display().to_string());
    overrides.insert("PORT".into(), addr.port().to_string());
    overrides.insert("SECRET_KEY".into(), "test-secret-key".into());
    overrides.insert("CONNECTION_MODE".into(), "tunnel".into());
    overrides.insert("TUNNEL_MODE".into(), "cloudflare_quick".into());
    overrides.insert("ALLOW_WRITES".into(), "0".into());
    overrides.insert("ALLOW_SHELL".into(), "0".into());
    overrides.insert("ALLOW_GUI".into(), "0".into());
    overrides.insert("ALLOW_SCREENSHOT".into(), "0".into());
    overrides.insert("ALLOW_OPEN".into(), "0".into());
    for (k, v) in extra_env {
        overrides.insert((*k).to_string(), (*v).to_string());
    }

    let config = RuntimeConfig::load(ConfigOptions {
        cwd: dir.clone(),
        env_overrides: overrides,
        env_file_override: Some(dir.join(".env")),
    });
    let st = config.snapshot();
    let audit = AuditLogger::new(&st.audit_dir);
    let auth = AuthService::new(config.clone());
    let port_proxy = PortProxy::new(config.clone());
    let (tx, _) = broadcast::channel(32);
    let tx = Arc::new(tx);
    let registry = ToolRegistry::new(config.clone(), auth.clone(), audit.clone(), port_proxy.clone(), tx.clone());
    let app = build_router(AppState {
        config,
        auth,
        audit,
        port_proxy,
        registry,
        tools_changed_tx: tx.clone(),
        shutdown_tx: None,
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    (addr, dir, tx)
}

#[tokio::test]
async fn classic_and_modern_mcp_and_quick_tunnel_auth() {
    let (addr, dir, _tx) = spawn_test_server(&[]).await;
    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    let health: Value = client.get(format!("{base}/health")).send().await.unwrap().json().await.unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["service"], "hostmcp");
    assert_eq!(health["quickTunnelProtected"], true);

    let unauth = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("x-forwarded-for", "203.0.113.10")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    let init_resp = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("x-secret-key", "test-secret-key")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "clientInfo": { "name": "test-client" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), 200);
    let sid = init_resp.headers().get("mcp-session-id").unwrap().to_str().unwrap().to_string();
    let init_json: Value = init_resp.json().await.unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], "2025-11-25");

    let notif = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("x-secret-key", "test-secret-key")
        .header("mcp-session-id", &sid)
        .json(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
        .send()
        .await
        .unwrap();
    assert_eq!(notif.status(), 202);

    let modern_list: Value = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("x-secret-key", "test-secret-key")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/list")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(modern_list["result"]["resultType"], "complete");
    assert_eq!(modern_list["result"]["ttlMs"], 0);
    assert_eq!(modern_list["result"]["cacheScope"], "private");
    let tools = modern_list["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "computer_status"));
    assert!(tools.iter().any(|t| t["name"] == "hostmcp_info"));
    assert!(!tools.iter().any(|t| t["name"] == "computer"));

    let modern_call: Value = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("x-secret-key", "test-secret-key")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/call")
        .header("mcp-name", "computer_status")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "computer_status",
                "arguments": {},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(modern_call["result"]["resultType"], "complete");
    assert!(modern_call["result"]["structuredContent"]["deviceId"].is_string());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sse_broadcasts_tools_list_changed() {
    let (addr, dir, tx) = spawn_test_server(&[]).await;
    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    let init_resp = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("x-secret-key", "test-secret-key")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}))
        .send()
        .await
        .unwrap();
    let sid = init_resp.headers().get("mcp-session-id").unwrap().to_str().unwrap().to_string();

    let mut sse_resp = client
        .get(format!("{base}/mcp"))
        .header("x-secret-key", "test-secret-key")
        .header("mcp-session-id", &sid)
        .header("accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let sent = tx.send(()).unwrap();
    assert!(sent >= 1);

    let chunk = tokio::time::timeout(std::time::Duration::from_secs(3), sse_resp.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.contains("notifications/tools/list_changed"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_ui_serves_loopback_and_blocks_spoofed_headers() {
    let (addr, dir, _tx) = spawn_test_server(&[]).await;
    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    let ok_resp = client.get(format!("{base}/__local_admin/ui")).send().await.unwrap();
    assert_eq!(ok_resp.status(), 200);
    assert!(ok_resp.headers().get("content-type").unwrap().to_str().unwrap().contains("text/html"));
    assert!(ok_resp.headers().get("content-security-policy").is_some());
    assert_eq!(ok_resp.headers().get("x-frame-options").unwrap().to_str().unwrap(), "DENY");
    let body = ok_resp.text().await.unwrap();
    assert!(body.contains("history.replaceState"));

    let xff_resp = client
        .get(format!("{base}/__local_admin/ui"))
        .header("x-forwarded-for", "1.2.3.4")
        .send()
        .await
        .unwrap();
    assert_eq!(xff_resp.status(), 404);

    let host_resp = client
        .get(format!("{base}/__local_admin/ui"))
        .header("host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(host_resp.status(), 404);

    let _ = std::fs::remove_dir_all(&dir);
}
