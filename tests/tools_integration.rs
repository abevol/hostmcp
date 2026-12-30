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

#[tokio::test]
async fn phase4_open_guard_freshness_watcher_and_batch_budget() {
    let (reg, cfg, _proxy, dir) = setup_registry(&[]);
    let ctx = owner_ctx();

    // Directory target fails with INVALID_ARGUMENTS after handle containment check.
    std::fs::create_dir_all(dir.join("subdir")).unwrap();
    let dir_read = reg.call_tool("read_file", json!({ "path": "subdir" }), &ctx).await;
    assert_eq!(dir_read["isError"], true);
    assert_eq!(dir_read["structuredContent"]["code"], "INVALID_ARGUMENTS");

    // Sensitive .env is rejected by open_allowed_file.
    std::fs::write(dir.join(".env"), "SECRET_KEY=topsecret\n").unwrap();
    let env_read = reg.call_tool("read_file", json!({ "path": ".env" }), &ctx).await;
    assert_eq!(env_read["isError"], true);
    assert_eq!(env_read["structuredContent"]["code"], "PATH_DENIED");

    // Symlink escaping outside root is rejected by open_allowed_file (when OS permits symlink creation).
    let outside_dir = std::env::temp_dir().join(format!("hostmcp-outside-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_file = outside_dir.join("escape.txt");
    std::fs::write(&outside_file, "secret").unwrap();
    let link_path = dir.join("escape_link.txt");
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&outside_file, &link_path).is_ok();
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&outside_file, &link_path).is_ok();
    if linked {
        let esc = reg.call_tool("read_file", json!({ "path": "escape_link.txt" }), &ctx).await;
        assert_eq!(esc["isError"], true);
        assert_eq!(esc["structuredContent"]["code"], "PATH_DENIED");
    }

    // Seed workspace and warm both metadata + trigram index.
    let w1 = reg.call_tool("write_file", json!({ "path": "note.txt", "content": "alpha_token_1\n" }), &ctx).await;
    assert_ne!(w1["isError"], true);
    let cold_name = reg.call_tool("search_files", json!({ "pattern": "note.txt", "extensions": ["txt"] }), &ctx).await;
    assert_eq!(cold_name["structuredContent"]["backend"], "rust-walk");
    assert_eq!(cold_name["structuredContent"]["indexHit"], false);
    assert_eq!(cold_name["structuredContent"]["count"], 1);
    let warm_name = reg.call_tool("search_files", json!({ "pattern": "note.txt", "extensions": ["txt"] }), &ctx).await;
    assert_eq!(warm_name["structuredContent"]["backend"], "rust-walk");
    assert_eq!(warm_name["structuredContent"]["indexHit"], true);
    let _cold_content = reg.call_tool("search_files", json!({ "content": "alpha_token_1" }), &ctx).await;
    let warm_content = reg.call_tool("search_files", json!({ "content": "alpha_token_1" }), &ctx).await;
    assert_eq!(warm_content["structuredContent"]["indexHit"], true);
    assert_eq!(warm_content["structuredContent"]["count"], 1);

    // Read-your-writes 0ms freshness after write_file / edit_file / apply_patch.
    let _ = reg.call_tool("write_file", json!({ "path": "ry_w.txt", "content": "ryw_v1_unique\n" }), &ctx).await;
    let s1 = reg.call_tool("search_files", json!({ "content": "ryw_v1_unique" }), &ctx).await;
    assert_eq!(s1["structuredContent"]["count"], 1);

    let _ = reg.call_tool("edit_file", json!({ "path": "ry_w.txt", "old_string": "ryw_v1_unique", "new_string": "ryw_v2_edited" }), &ctx).await;
    let s2 = reg.call_tool("search_files", json!({ "content": "ryw_v2_edited" }), &ctx).await;
    assert_eq!(s2["structuredContent"]["count"], 1);

    let patch = "*** Begin Patch\n*** Update File: ry_w.txt\n@@\n-ryw_v2_edited\n+ryw_v3_patched\n*** End Patch\n";
    let p = reg.call_tool("apply_patch", json!({ "patch": patch }), &ctx).await;
    assert_eq!(p["structuredContent"]["ok"], true);
    let s3 = reg.call_tool("search_files", json!({ "content": "ryw_v3_patched" }), &ctx).await;
    assert_eq!(s3["structuredContent"]["count"], 1);

    // External FS write becomes visible via Windows watcher within <= 250ms.
    #[cfg(windows)]
    {
        std::fs::write(dir.join("ext_watch.txt"), "external_watcher_ping\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        let mut found = false;
        while std::time::Instant::now() < deadline {
            let sw = reg.call_tool("search_files", json!({ "content": "external_watcher_ping" }), &ctx).await;
            if sw["structuredContent"]["count"] == 1 {
                found = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert!(found, "external write was not indexed within 250ms");
    }

    // Batch 20 read_file hitting MAX_BATCH_READ_RESPONSE_BYTES preserves valid UTF-8 and stays under cap.
    let mut paths = Vec::new();
    let chunk = "汉a".repeat(20_000); // ~80 KB UTF-8 per file -> 20 files = ~1.6 MB raw (> budget)
    for i in 0..20 {
        let name = format!("batch_{i}.txt");
        std::fs::write(dir.join(&name), &chunk).unwrap();
        paths.push(name);
    }
    let br = reg.call_tool("read_file", json!({ "paths": paths }), &ctx).await;
    let limit = br["structuredContent"]["responseLimitBytes"].as_u64().unwrap() as usize;
    let encoded_len = serde_json::to_vec(&br).unwrap().len();
    assert!(encoded_len <= limit, "batch response {encoded_len} exceeded limit {limit}");
    let results = br["structuredContent"]["results"].as_array().unwrap();
    assert_eq!(results.len(), 20);
    assert!(results.iter().any(|it| it.get("limitedByBatchBudget").and_then(|v| v.as_bool()) == Some(true)
        || it.get("code").and_then(|v| v.as_str()) == Some("BATCH_LIMIT")));
    drop(cfg);

    let _ = std::fs::remove_dir_all(&outside_dir);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn phase5_agent_ux_ranges_hints_search_jobs_and_shell_pool() {
    let (reg, _cfg, _proxy, dir) = setup_registry(&[("ALLOW_UNSAFE_SHELL", "1")]);
    let ctx = owner_ctx();

    // Multi-range read_file & mixed object paths[]
    let sample = (1..=10).map(|i| format!("line_{i}")).collect::<Vec<_>>().join("\n") + "\n";
    std::fs::write(dir.join("multi.txt"), &sample).unwrap();
    let mr = reg.call_tool("read_file", json!({ "path": "multi.txt", "ranges": [[1, 2], [9, 10]], "withLineNumbers": true }), &ctx).await;
    assert_ne!(mr["isError"], true);
    let mr_txt = mr["content"][0]["text"].as_str().unwrap();
    assert!(mr_txt.contains("1: line_1"));
    assert!(mr_txt.contains("10: line_10"));
    assert!(!mr_txt.contains("line_5"));
    assert_eq!(mr["structuredContent"]["ranges"].as_array().unwrap().len(), 2);

    std::fs::write(dir.join("other.txt"), "a\nb\nc\nd\n").unwrap();
    let obj_batch = reg.call_tool("read_file", json!({
        "paths": [
            "other.txt",
            { "path": "multi.txt", "startLine": 4, "endLine": 5, "withLineNumbers": true }
        ]
    }), &ctx).await;
    assert_ne!(obj_batch["isError"], true);
    let br = obj_batch["structuredContent"]["results"].as_array().unwrap();
    assert_eq!(br[0]["ok"], true);
    assert!(br[1]["file"]["content"].as_str().unwrap().contains("4: line_4"));

    // edit_file NOT_FOUND returns nearest lines + EOL mismatch hint
    std::fs::write(dir.join("crlf.txt"), "alpha\r\n  beta_value = 123\r\ngamma\r\n").unwrap();
    let ef = reg.call_tool("edit_file", json!({
        "path": "crlf.txt",
        "old_string": "alpha\n\tbeta_value = 999",
        "new_string": "ok"
    }), &ctx).await;
    assert_eq!(ef["isError"], true);
    assert_eq!(ef["structuredContent"]["code"], "NOT_FOUND");
    assert!(ef["structuredContent"]["hint"].as_str().unwrap().contains("EOL mismatch"));
    assert!(!ef["structuredContent"]["nearestLines"].as_array().unwrap().is_empty());

    // apply_patch miss includes nearest line preview
    let bad_p = "*** Begin Patch\n*** Update File: multi.txt\n@@\n-line_5_typo\n+fixed\n*** End Patch\n";
    let pr = reg.call_tool("apply_patch", json!({ "patch": bad_p }), &ctx).await;
    assert_eq!(pr["isError"], true);
    assert!(pr["content"][0]["text"].as_str().unwrap().contains("Nearest match at line 5"));

    // search_files contextLines, outputMode (files_only & count), and respectGitignore
    std::fs::write(dir.join(".gitignore"), "ignored_dir/\n*.log\n").unwrap();
    std::fs::create_dir_all(dir.join("ignored_dir")).unwrap();
    std::fs::write(dir.join("ignored_dir/secret.txt"), "hit_needle\n").unwrap();
    std::fs::write(dir.join("skip.log"), "hit_needle\n").unwrap();
    std::fs::write(dir.join("src_hit.txt"), "before_1\nhit_needle line one\nafter_1\nmiddle\nhit_needle line two\n").unwrap();

    let s_ctx = reg.call_tool("search_files", json!({ "content": "hit_needle", "contextLines": 1 }), &ctx).await;
    assert_eq!(s_ctx["structuredContent"]["count"], 1);
    let m0 = &s_ctx["structuredContent"]["results"][0]["matches"][0];
    assert_eq!(m0["before"][0], "before_1");
    assert_eq!(m0["after"][0], "after_1");

    let s_fo = reg.call_tool("search_files", json!({ "content": "hit_needle", "outputMode": "files_only" }), &ctx).await;
    assert_eq!(s_fo["structuredContent"]["count"], 1);
    assert!(s_fo["structuredContent"]["results"][0].get("matches").is_none());

    let s_cnt = reg.call_tool("search_files", json!({ "content": "hit_needle", "outputMode": "count" }), &ctx).await;
    assert_eq!(s_cnt["structuredContent"]["results"][0]["matchCount"], 2);

    let s_nogi = reg.call_tool("search_files", json!({ "content": "hit_needle", "respectGitignore": false }), &ctx).await;
    assert_eq!(s_nogi["structuredContent"]["count"], 3);

    // Background job lifecycle via run_shell keep_background + jobAction
    let bg_cmd = if cfg!(windows) { "Write-Output bg_ok" } else { "echo bg_ok" };
    let started = reg.call_tool("run_shell", json!({ "command": bg_cmd, "keep_background": true }), &ctx).await;
    assert_eq!(started["structuredContent"]["ok"], true);
    let job_id = started["structuredContent"]["jobId"].as_str().unwrap().to_string();
    assert_eq!(started["structuredContent"]["running"], true);
    let mut done = false;
    for _ in 0..40 {
        let st = reg.call_tool("run_shell", json!({ "jobAction": "status", "jobId": job_id }), &ctx).await;
        if st["structuredContent"]["running"] == false {
            done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(done, "background job did not finish");
    let out = reg.call_tool("run_shell", json!({ "jobAction": "output", "jobId": job_id }), &ctx).await;
    assert!(out["structuredContent"]["stdout"].as_str().unwrap().contains("bg_ok"));
    let listed = reg.call_tool("run_shell", json!({ "jobAction": "list" }), &ctx).await;
    assert!(listed["structuredContent"]["count"].as_u64().unwrap() >= 1);

    // Pooled shell 5x sequential isolation (exitCode, stderr, cwd reset, pooled flag)
    let sub_a = dir.join("cwd_a");
    let sub_b = dir.join("cwd_b");
    std::fs::create_dir_all(&sub_a).unwrap();
    std::fs::create_dir_all(&sub_b).unwrap();
    for i in 0..5 {
        let cwd_pick = if i % 2 == 0 { &sub_a } else { &sub_b };
        let script = if cfg!(windows) {
            format!("$x={i}; Write-Output \"out_${{x}}:$((Get-Location).Path)\"")
        } else {
            format!("x={i}; echo \"out_${{x}}:$(pwd)\"")
        };
        let r = reg.call_tool("run_shell", json!({ "command": script, "cwd": cwd_pick.display().to_string() }), &ctx).await;
        assert_ne!(r["isError"], true, "pooled run {i} failed: {r}");
        assert_eq!(r["structuredContent"]["pooled"], true);
        assert_eq!(r["structuredContent"]["exitCode"], 0);
        let stdout = r["structuredContent"]["stdout"].as_str().unwrap();
        assert!(stdout.contains(&format!("out_{i}:")), "unexpected stdout: {stdout}");
        let expected_leaf = if i % 2 == 0 { "cwd_a" } else { "cwd_b" };
        assert!(stdout.contains(expected_leaf), "cwd leak in run {i}: {stdout}");
    }
    // Error & stderr isolation (external non-zero exit stays pooled)
    let err_script = if cfg!(windows) {
        "[Console]::Error.WriteLine('err_msg'); cmd.exe /d /c exit 7"
    } else {
        "echo err_msg >&2; exit 7"
    };
    let er = reg.call_tool("run_shell", json!({ "command": err_script, "strict": false }), &ctx).await;
    assert_eq!(er["structuredContent"]["pooled"], true);
    assert_eq!(er["structuredContent"]["exitCode"], 7);
    assert!(er["structuredContent"]["stderr"].as_str().unwrap().contains("err_msg"));
    // Verify subsequent call is clean (no leftover exitCode or stderr)
    let clean = reg.call_tool("run_shell", json!({ "command": if cfg!(windows) { "Write-Output clean_after_err" } else { "echo clean_after_err" } }), &ctx).await;
    assert_eq!(clean["structuredContent"]["exitCode"], 0);
    assert!(clean["structuredContent"]["stdout"].as_str().unwrap().contains("clean_after_err"));
    assert!(clean["structuredContent"]["stderr"].as_str().unwrap().trim().is_empty());

    // Standalone exit 7 bypasses pool on Windows PowerShell/cmd without killing workers
    let direct_exit = reg.call_tool("run_shell", json!({ "command": "exit 7", "strict": false }), &ctx).await;
    assert_eq!(direct_exit["structuredContent"]["exitCode"], 7);
    if cfg!(windows) {
        assert!(direct_exit["structuredContent"].get("pooled").is_none());
    }

    // HOSTMCP_SHELL_POOL=0 disables pooling
    let (reg_off, _cfg2, _p2, dir2) = setup_registry(&[("ALLOW_UNSAFE_SHELL", "1"), ("HOSTMCP_SHELL_POOL", "0")]);
    let off_r = reg_off.call_tool("run_shell", json!({ "command": if cfg!(windows) { "Write-Output no_pool" } else { "echo no_pool" } }), &ctx).await;
    assert_eq!(off_r["structuredContent"]["exitCode"], 0);
    assert!(off_r["structuredContent"].get("pooled").is_none());

    let _ = std::fs::remove_dir_all(&dir2);
    let _ = std::fs::remove_dir_all(&dir);
}
