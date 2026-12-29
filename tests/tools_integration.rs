use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hostmcp::core::audit::AuditLogger;
use hostmcp::core::auth::AuthService;
use hostmcp::core::config::{ConfigOptions, RuntimeConfig};
use hostmcp::core::port_proxy::PortProxy;
use hostmcp::core::types::{AuthContext, CallerInfo};
use hostmcp::mcp::http::{build_router, AppState};
use hostmcp::tools::ToolRegistry;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

fn owner_ctx() -> AuthContext {
    AuthContext::SecretKey {
        caller: CallerInfo {
            id: "test-owner".into(),
            client_name: None,
            transport: Some("test".into()),
        },
    }
}

fn setup_registry(extra: &[(&str, &str)]) -> (ToolRegistry, RuntimeConfig, PortProxy, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("hostmcp-tools-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut overrides = BTreeMap::new();
    overrides.insert("HOSTMCP_ROOTS".into(), dir.display().to_string());
    overrides.insert("HOSTMCP_RUNTIME_DIR".into(), dir.join("rt").display().to_string());
    overrides.insert("CONNECTION_MODE".into(), "local".into());
    overrides.insert("ALLOW_WRITES".into(), "1".into());
    overrides.insert("ALLOW_SHELL".into(), "1".into());
    overrides.insert("ALLOW_UNSAFE_SHELL".into(), "0".into());
    overrides.insert("ALLOW_OPEN".into(), "1".into());
    overrides.insert("ALLOW_GUI".into(), "1".into());
    overrides.insert("ALLOW_SCREENSHOT".into(), "1".into());
    for (k, v) in extra {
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
    let (tx, _) = broadcast::channel(16);
    let registry = ToolRegistry::new(config.clone(), auth, audit, port_proxy.clone(), Arc::new(tx));
    (registry, config, port_proxy, dir)
}

#[tokio::test]
async fn filesystem_patch_search_and_sandbox_work() {
    let (reg, _cfg, _proxy, dir) = setup_registry(&[("HOSTMCP_HEADLESS", "1")]);
    let ctx = owner_ctx();

    let tools = reg.descriptors_for(&ctx);
    assert!(!tools.iter().any(|t| t["name"] == "computer"));

    let headless_call = reg.call_tool("computer", json!({"action": "cursor"}), &ctx).await;
    assert_eq!(headless_call["isError"], true);
    assert_eq!(headless_call["structuredContent"]["code"], "HEADLESS_UNAVAILABLE");

    let w = reg.call_tool("write_file", json!({ "path": "a.txt", "content": "alpha\nbeta\ngamma\n" }), &ctx).await;
    assert_ne!(w["isError"], true);

    let e = reg.call_tool("edit_file", json!({ "path": "a.txt", "old_string": "beta", "new_string": "BETA" }), &ctx).await;
    assert_eq!(e["structuredContent"]["replacements"], 1);

    let r = reg.call_tool("read_file", json!({ "path": "a.txt", "startLine": 1, "endLine": 3, "withLineNumbers": true }), &ctx).await;
    assert!(r["content"][0]["text"].as_str().unwrap().contains("2: BETA"));

    let bad_patch = "*** Begin Patch\n*** Update File: a.txt\n@@\n-nonexistent\n+boom\n*** Add File: should_not_exist.txt\n+x\n*** End Patch\n";
    let p_err = reg.call_tool("apply_patch", json!({ "patch": bad_patch }), &ctx).await;
    assert_eq!(p_err["isError"], true);
    assert!(!dir.join("should_not_exist.txt").exists());

    let good_patch = "*** Begin Patch\n*** Update File: a.txt\n@@\n alpha\n-BETA\n+delta\n gamma\n*** Add File: b.txt\n+hello\n*** End Patch\n";
    let p_ok = reg.call_tool("apply_patch", json!({ "patch": good_patch }), &ctx).await;
    assert_eq!(p_ok["structuredContent"]["ok"], true);
    assert!(dir.join("b.txt").exists());

    let zip_path = dir.join("sample.zip");
    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("note.txt", zip::write::SimpleFileOptions::default()).unwrap();
        zw.write_all(b"zipped").unwrap();
        zw.finish().unwrap();
    }
    let zr = reg.call_tool("read_file", json!({ "path": "sample.zip" }), &ctx).await;
    assert_eq!(zr["structuredContent"]["extracted"], true);
    assert!(zr["content"][0]["text"].as_str().unwrap().contains("note.txt"));

    let chunk_data = B64.encode(b"0123456789");
    let wc = reg.call_tool("transfer_file", json!({ "action": "write_chunk", "path": "bin.dat", "offset": 0, "dataBase64": chunk_data, "truncate": true }), &ctx).await;
    assert_eq!(wc["structuredContent"]["bytesWritten"], 10);
    let rc = reg.call_tool("transfer_file", json!({ "action": "read_chunk", "path": "bin.dat", "offset": 4, "length": 4 }), &ctx).await;
    assert_eq!(B64.decode(rc["structuredContent"]["dataBase64"].as_str().unwrap()).unwrap(), b"4567");

    let sf = reg.call_tool("search_files", json!({ "content": "delta", "extensions": ["txt"] }), &ctx).await;
    assert_eq!(sf["structuredContent"]["count"], 1);
    assert!(sf["structuredContent"]["results"][0]["path"].as_str().unwrap().ends_with("a.txt"));

    let outside = reg.call_tool("read_file", json!({ "path": "../outside.txt" }), &ctx).await;
    assert_eq!(outside["isError"], true);

    let denied_cmd = reg.call_tool("run_command", json!({ "command": ["not_in_whitelist_exe"] }), &ctx).await;
    assert_eq!(denied_cmd["isError"], true);
    assert_eq!(denied_cmd["structuredContent"]["code"], "CAPABILITY_DISABLED");

    let denied_shell = reg.call_tool("run_shell", json!({ "command": "echo hi" }), &ctx).await;
    assert_eq!(denied_shell["isError"], true);

    let stats = reg.call_tool("hostmcp_info", json!({ "action": "stats" }), &ctx).await;
    assert!(stats["structuredContent"]["totalCalls"].as_u64().unwrap() >= 5);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn expose_port_proxies_local_and_reverse() {
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let up_app = axum::Router::new().route("/hello", axum::routing::get(|| async { "from-upstream" }));
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, up_app).await;
    });

    let (reg, cfg, proxy, dir) = setup_registry(&[]);
    let st = cfg.snapshot();
    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    cfg.update_network_state(mcp_addr.port(), st.connection_mode, String::new(), "local".into());

    let (tx, _) = broadcast::channel(8);
    let app = build_router(AppState {
        config: cfg.clone(),
        auth: AuthService::new(cfg.clone()),
        audit: AuditLogger::new(&st.audit_dir),
        port_proxy: proxy.clone(),
        registry: reg.clone(),
        tools_changed_tx: Arc::new(tx),
        shutdown_tx: None,
    });
    tokio::spawn(async move {
        let _ = axum::serve(mcp_listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    let ctx = owner_ctx();
    let opened = reg.call_tool("expose_port", json!({ "action": "open", "mode": "local", "port": up_port }), &ctx).await;
    let url = opened["structuredContent"]["url"].as_str().unwrap().to_string();
    let client = reqwest::Client::new();
    let body = client.get(format!("{url}hello")).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "from-upstream");

    let rev = reg.call_tool("expose_port", json!({ "action": "open", "mode": "reverse" }), &ctx).await;
    let rev_url = rev["structuredContent"]["url"].as_str().unwrap().to_string();
    let relay_http = rev["structuredContent"]["relayHttpUrl"].as_str().unwrap().to_string();

    let poll_client = client.clone();
    let relay_poll = relay_http.clone();
    let worker = tokio::spawn(async move {
        let req_msg: Value = poll_client.get(&relay_poll).send().await.unwrap().json().await.unwrap();
        let req_id = req_msg["id"].as_str().unwrap().to_string();
        poll_client
            .post(&relay_poll)
            .json(&json!({
                "type": "http_res",
                "id": req_id,
                "status": 200,
                "headers": { "content-type": "text/plain" },
                "bodyBase64": B64.encode(b"from-reverse")
            }))
            .send()
            .await
            .unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let rev_body = client.get(format!("{rev_url}ping")).send().await.unwrap().text().await.unwrap();
    worker.await.unwrap();
    assert_eq!(rev_body, "from-reverse");

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_desktop_bridge_reads_cursor_and_windows() {
    let (reg, _cfg, _proxy, dir) = setup_registry(&[]);
    let ctx = owner_ctx();
    let tools = reg.descriptors_for(&ctx);
    assert!(tools.iter().any(|t| t["name"] == "computer"));
    let cursor = reg.call_tool("computer", json!({ "action": "cursor" }), &ctx).await;
    assert_ne!(cursor["isError"], true);
    assert!(cursor["structuredContent"]["x"].is_i64());
    let wins = reg.call_tool("computer", json!({ "action": "windows" }), &ctx).await;
    assert_ne!(wins["isError"], true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[tokio::test]
async fn search_files_falls_back_to_rust_walk_when_everything_returns_empty() {
    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, val: &str) -> Self {
            let prev = std::env::var_os(key);
            unsafe {
                std::env::set_var(key, val);
            }
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                match self.prev.take() {
                    Some(v) => std::env::set_var(self.key, v),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    let (reg, _cfg, _proxy, dir) = setup_registry(&[]);
    let target = dir.join("fresh-file.txt");
    std::fs::write(&target, "fresh-content").unwrap();
    let ctx = owner_ctx();

    let empty_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let empty_addr = empty_listener.local_addr().unwrap();
    let empty_app = axum::Router::new().route(
        "/",
        axum::routing::get(|| async {
            axum::Json(json!({ "totalResults": 0, "results": [] }))
        }),
    );
    let empty_srv = tokio::spawn(async move {
        let _ = axum::serve(empty_listener, empty_app).await;
    });

    {
        let _env = EnvGuard::set("HOSTMCP_EVERYTHING_URL", &format!("http://{empty_addr}"));
        let res = reg.call_tool("search_files", json!({ "pattern": "fresh-file.txt" }), &ctx).await;
        assert_ne!(res["isError"], true);
        assert_eq!(res["structuredContent"]["backend"], "rust-walk");
        assert_eq!(res["structuredContent"]["count"], 1);
        assert_eq!(res["structuredContent"]["results"][0]["name"], "fresh-file.txt");
    }
    empty_srv.abort();

    let hit_dir = dir.display().to_string();
    let hit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hit_addr = hit_listener.local_addr().unwrap();
    let hit_app = axum::Router::new().route(
        "/",
        axum::routing::get(move || {
            let p = hit_dir.clone();
            async move {
                axum::Json(json!({
                    "totalResults": 1,
                    "results": [{ "type": "file", "name": "fresh-file.txt", "path": p }]
                }))
            }
        }),
    );
    let hit_srv = tokio::spawn(async move {
        let _ = axum::serve(hit_listener, hit_app).await;
    });

    {
        let _env = EnvGuard::set("HOSTMCP_EVERYTHING_URL", &format!("http://{hit_addr}"));
        let res = reg.call_tool("search_files", json!({ "pattern": "fresh-file.txt" }), &ctx).await;
        assert_ne!(res["isError"], true);
        assert_eq!(res["structuredContent"]["backend"], "everything-http");
        assert_eq!(res["structuredContent"]["count"], 1);
        assert_eq!(res["structuredContent"]["results"][0]["name"], "fresh-file.txt");
    }
    hit_srv.abort();

    let _ = std::fs::remove_dir_all(&dir);
}
