use hostmcp::core::audit::AuditLogger;
use hostmcp::core::auth::{pkce_challenge, AuthService};
use hostmcp::core::config::{ConfigOptions, RuntimeConfig};
use hostmcp::core::port_proxy::PortProxy;
use hostmcp::mcp::http::{build_router, AppState};
use hostmcp::tools::ToolRegistry;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[tokio::test]
async fn oauth_pkce_full_lifecycle_and_secret_rotation() {
    let dir = std::env::temp_dir().join(format!("hostmcp-oauth-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let env_file = dir.join(".env");
    std::fs::write(&env_file, "SECRET_KEY=oauth-secret-1\nALLOW_WRITES=1\n").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pub_url = "https://mcp.example.test/mcp".to_string();

    let mut overrides = BTreeMap::new();
    overrides.insert("HOSTMCP_ROOTS".into(), dir.display().to_string());
    overrides.insert("HOSTMCP_RUNTIME_DIR".into(), dir.join("rt").display().to_string());
    overrides.insert("PORT".into(), addr.port().to_string());
    overrides.insert("CONNECTION_MODE".into(), "tunnel".into());
    overrides.insert("TUNNEL_MODE".into(), "cloudflare_auth".into());
    overrides.insert("PUBLIC_MCP_URL".into(), pub_url);
    overrides.insert("ALLOW_WRITES".into(), "1".into());

    let config = RuntimeConfig::load(ConfigOptions {
        cwd: dir.clone(),
        env_overrides: overrides,
        env_file_override: Some(env_file.clone()),
    });
    let st = config.snapshot();
    let audit = AuditLogger::new(&st.audit_dir);
    let auth = AuthService::new(config.clone());
    let port_proxy = PortProxy::new(config.clone());
    let (tx, _) = broadcast::channel(16);
    let tx = Arc::new(tx);
    let registry = ToolRegistry::new(config.clone(), auth.clone(), audit.clone(), port_proxy.clone(), tx.clone());
    let app = build_router(AppState {
        config: config.clone(),
        auth,
        audit,
        port_proxy,
        registry,
        tools_changed_tx: tx,
        shutdown_tx: None,
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{addr}");

    let meta: Value = client
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta["issuer"], "https://mcp.example.test");
    assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));

    let reg: Value = client
        .post(format!("{base}/oauth/register"))
        .json(&json!({
            "client_name": "Web AI",
            "redirect_uris": ["https://client.example.test/callback"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    assert!(client_id.starts_with("hmcp_"));

    let verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH";
    let challenge = pkce_challenge(verifier);

    let auth_html = client
        .get(format!("{base}/oauth/authorize"))
        .query(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("state", "st123"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "local.read local.control"),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf_re = Regex::new(r#"name="csrf_token" value="([^"]+)""#).unwrap();
    let csrf = csrf_re.captures(&auth_html).unwrap()[1].to_string();

    let bad_approve = client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("state", "st123"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "local.read local.control"),
            ("csrf_token", csrf.as_str()),
            ("approve", "1"),
            ("pin", "wrong-key"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_approve.status(), 403);

    let approve_resp = client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("state", "st123"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "local.read local.control"),
            ("csrf_token", csrf.as_str()),
            ("approve", "1"),
            ("pin", "oauth-secret-1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), 302);
    let loc = approve_resp.headers().get("location").unwrap().to_str().unwrap().to_string();
    let loc_url = url::Url::parse(&loc).unwrap();
    let code = loc_url.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    assert!(code.starts_with("hmcp_ac_"));

    let tok_resp = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("code", code.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), 200);
    let tok_json: Value = tok_resp.json().await.unwrap();
    let access_token = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();
    assert!(access_token.starts_with("hmcp_at_"));
    assert!(refresh_token.starts_with("hmcp_rt_"));

    let replay = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("code", code.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 400);

    let call_ok: Value = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "computer_status", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(call_ok["result"]["structuredContent"]["deviceId"].is_string());

    let refreshed: Value = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id.as_str()),
            ("refresh_token", refresh_token.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(refreshed["access_token"].as_str().unwrap().starts_with("hmcp_at_"));

    std::fs::write(&env_file, "SECRET_KEY=oauth-secret-2\nALLOW_WRITES=1\n").unwrap();
    assert!(config.reload(true));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let revoked = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {access_token}"))
        .header("x-forwarded-for", "198.51.100.5")
        .json(&json!({"jsonrpc":"2.0","id":2,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), 401);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn oauth_authorize_accepts_full_mcp_url_and_preserves_pin_mode() {
    let dir = std::env::temp_dir().join(format!("hostmcp-oauth-url-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let env_file = dir.join(".env");
    std::fs::write(&env_file, "SECRET_KEY=oauth-secret-url-1\nALLOW_WRITES=1\n").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pub_url = "https://mcp.example.test/mcp".to_string();

    let mut overrides = BTreeMap::new();
    overrides.insert("HOSTMCP_ROOTS".into(), dir.display().to_string());
    overrides.insert("HOSTMCP_RUNTIME_DIR".into(), dir.join("rt").display().to_string());
    overrides.insert("PORT".into(), addr.port().to_string());
    overrides.insert("CONNECTION_MODE".into(), "tunnel".into());
    overrides.insert("TUNNEL_MODE".into(), "cloudflare_auth".into());
    overrides.insert("PUBLIC_MCP_URL".into(), pub_url);
    overrides.insert("ALLOW_WRITES".into(), "1".into());

    let config = RuntimeConfig::load(ConfigOptions {
        cwd: dir.clone(),
        env_overrides: overrides,
        env_file_override: Some(env_file.clone()),
    });
    let st = config.snapshot();
    let audit = AuditLogger::new(&st.audit_dir);
    let auth = AuthService::new(config.clone());
    let port_proxy = PortProxy::new(config.clone());
    let (tx, _) = broadcast::channel(16);
    let tx = Arc::new(tx);
    let registry = ToolRegistry::new(config.clone(), auth.clone(), audit.clone(), port_proxy.clone(), tx.clone());
    let app = build_router(AppState {
        config: config.clone(),
        auth,
        audit,
        port_proxy,
        registry,
        tools_changed_tx: tx,
        shutdown_tx: None,
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{addr}");

    let reg: Value = client
        .post(format!("{base}/oauth/register"))
        .json(&json!({
            "client_name": "Web AI",
            "redirect_uris": ["https://client.example.test/callback"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    let verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH";
    let challenge = pkce_challenge(verifier);

    let auth_html = client
        .get(format!("{base}/oauth/authorize"))
        .query(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("state", "st-url-1"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "local.read local.control"),
            ("lang", "zh"),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(auth_html.contains("粘贴完整 MCP 链接"));
    let csrf_re = Regex::new(r#"name="csrf_token" value="([^"]+)""#).unwrap();
    let csrf = csrf_re.captures(&auth_html).unwrap()[1].to_string();

    let bad_url_resp = client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("state", "st-url-1"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "local.read local.control"),
            ("csrf_token", csrf.as_str()),
            ("approve", "1"),
            ("pin", "https://mcp.example.test/mcp?secret-key=wrong-key"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_url_resp.status(), 403);

    let ok_url_resp = client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("state", "st-url-1"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "local.read local.control"),
            ("csrf_token", csrf.as_str()),
            ("approve", "1"),
            ("pin", "https://mcp.example.test/mcp?secret-key=oauth-secret-url-1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_url_resp.status(), 302);
    let loc = ok_url_resp.headers().get("location").unwrap().to_str().unwrap().to_string();
    let loc_url = url::Url::parse(&loc).unwrap();
    let code = loc_url.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    assert!(code.starts_with("hmcp_ac_"));

    std::fs::write(
        &env_file,
        "SECRET_KEY=oauth-secret-url-1\nHOSTMCP_CONTROL_PIN=246810\nALLOW_WRITES=1\n",
    )
    .unwrap();
    assert!(config.reload(true));

    let pin_html = client
        .get(format!("{base}/oauth/authorize"))
        .query(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("state", "st-url-1"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "local.read local.control"),
            ("lang", "zh"),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!pin_html.contains("粘贴完整 MCP 链接"));
    let pin_csrf = csrf_re.captures(&pin_html).unwrap()[1].to_string();

    let url_rejected_in_pin_mode = client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("state", "st-url-1"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "local.read local.control"),
            ("csrf_token", pin_csrf.as_str()),
            ("approve", "1"),
            ("pin", "https://mcp.example.test/mcp?secret-key=oauth-secret-url-1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(url_rejected_in_pin_mode.status(), 403);

    let pin_ok_resp = client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://client.example.test/callback"),
            ("state", "st-url-1"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "local.read local.control"),
            ("csrf_token", pin_csrf.as_str()),
            ("approve", "1"),
            ("pin", "246810"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(pin_ok_resp.status(), 302);

    let _ = std::fs::remove_dir_all(&dir);
}
