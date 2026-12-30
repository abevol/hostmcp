use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct DaemonGuard {
    bin: &'static str,
    profile: &'static str,
    dir: PathBuf,
    home: PathBuf,
    coord: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(self.bin)
            .args(["stop", "--profile", self.profile])
            .env("HOSTMCP_HOME", &self.home)
            .env("HOSTMCP_COORD_DIR", &self.coord)
            .output();
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_dir_all(&self.home);
        let _ = std::fs::remove_dir_all(&self.coord);
    }
}

#[test]
fn daemon_lifecycle_start_status_url_call_stop() {
    let dir = std::env::temp_dir().join(format!("hostmcp-daemon-e2e-{}", uuid::Uuid::new_v4()));
    let home = std::env::temp_dir().join(format!("hostmcp-daemon-home-{}", uuid::Uuid::new_v4()));
    let coord = std::env::temp_dir().join(format!("hostmcp-daemon-coord-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("note.txt"), "daemon-works").unwrap();

    let bin = env!("CARGO_BIN_EXE_hostmcp");
    let profile = "e2e-test";
    let _guard = DaemonGuard {
        bin,
        profile,
        dir: dir.clone(),
        home: home.clone(),
        coord: coord.clone(),
    };

    let start_out = Command::new(bin)
        .args([
            "--local-only",
            "--read-only",
            "--root",
            &dir.display().to_string(),
            "--daemon",
            "--profile",
            profile,
        ])
        .env("HOSTMCP_HOME", &home)
        .env("HOSTMCP_COORD_DIR", &coord)
        .output()
        .unwrap();
    assert!(
        start_out.status.success(),
        "start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr)
    );
    let url = String::from_utf8_lossy(&start_out.stdout).trim().to_string();
    assert!(url.starts_with("http://127.0.0.1:") && url.ends_with("/mcp"), "unexpected url: {url}");

    let status_out = Command::new(bin)
        .args(["status", "--profile", profile])
        .env("HOSTMCP_HOME", &home)
        .env("HOSTMCP_COORD_DIR", &coord)
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_text.contains("PID") && status_text.contains(&url), "unexpected status: {status_text}");

    let url_out = Command::new(bin)
        .args(["url", "--profile", profile])
        .env("HOSTMCP_HOME", &home)
        .env("HOSTMCP_COORD_DIR", &coord)
        .output()
        .unwrap();
    assert!(url_out.status.success());
    assert_eq!(String::from_utf8_lossy(&url_out.stdout).trim(), url);

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let list_res: Value = client
            .post(&url)
            .header("content-type", "application/json")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(list_res["result"]["tools"].as_array().unwrap().iter().any(|t| t["name"] == "computer_status"));

        let read_res: Value = client
            .post(&url)
            .header("content-type", "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "read_file", "arguments": { "path": "note.txt" } }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(read_res["result"]["content"][0]["text"], "daemon-works");
    });

    let stop_out = Command::new(bin)
        .args(["stop", "--profile", profile])
        .env("HOSTMCP_HOME", &home)
        .env("HOSTMCP_COORD_DIR", &coord)
        .output()
        .unwrap();
    assert!(stop_out.status.success(), "stop failed: {}", String::from_utf8_lossy(&stop_out.stderr));

    let pid_file = home.join("profiles").join(profile).join("cli.pid.json");
    assert!(!pid_file.exists(), "cli.pid.json should be removed by graceful stop: {}", pid_file.display());

    let after_stop = Command::new(bin)
        .args(["status", "--profile", profile])
        .env("HOSTMCP_HOME", &home)
        .env("HOSTMCP_COORD_DIR", &coord)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&after_stop.stdout).contains("Stopped"));
}

#[test]
fn bare_invocation_without_tty_fails_fast() {
    let home = std::env::temp_dir().join(format!("hostmcp-notty-home-{}", uuid::Uuid::new_v4()));
    let coord = std::env::temp_dir().join(format!("hostmcp-notty-coord-{}", uuid::Uuid::new_v4()));
    let bin = env!("CARGO_BIN_EXE_hostmcp");

    for args in [vec![], vec!["--profile", "test"]] {
        let out = Command::new(bin)
            .args(&args)
            .stdin(Stdio::null())
            .env("HOSTMCP_HOME", &home)
            .env("HOSTMCP_COORD_DIR", &coord)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected non-zero exit for args {args:?}, got status={} stdout={}",
            out.status,
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.to_ascii_lowercase().contains("tty") && stderr.contains("hostmcp"),
            "unexpected stderr for args {args:?}: {stderr}"
        );
    }

    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&coord);
}
