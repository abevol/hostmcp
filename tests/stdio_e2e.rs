use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn stdio_mode_clean_jsonrpc_and_readonly_hides_computer() {
    let dir = std::env::temp_dir().join(format!("hostmcp-stdio-e2e-{}", uuid::Uuid::new_v4()));
    let home = std::env::temp_dir().join(format!("hostmcp-stdio-home-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hello.txt"), "stdio-ok").unwrap();

    let bin = env!("CARGO_BIN_EXE_hostmcp");
    let mut child = Command::new(bin)
        .args(["stdio", "--read-only", "--root", &dir.display().to_string()])
        .env("HOSTMCP_HOME", &home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        let reqs = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"e2e"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"hello.txt"}}}),
        ];
        for r in reqs {
            writeln!(stdin, "{r}").unwrap();
        }
        stdin.flush().unwrap();
    }

    let stdout = child.stdout.take().unwrap();
    let lines: Vec<Value> = BufReader::new(stdout)
        .lines()
        .map(|l| {
            let line = l.unwrap();
            serde_json::from_str::<Value>(&line).unwrap_or_else(|e| panic!("Non-JSON stdout line: {line:?} ({e})"))
        })
        .collect();

    let status = child.wait().unwrap();
    assert!(status.success(), "expected exit 0, got {status}");
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-11-25");
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "read_file"));
    assert!(!tools.iter().any(|t| t["name"] == "computer"));
    assert_eq!(lines[2]["result"]["content"][0]["text"], "stdio-ok");

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn stdio_concurrent_pipeline_and_batch_return_all_ids() {
    let dir = std::env::temp_dir().join(format!("hostmcp-stdio-conc-{}", uuid::Uuid::new_v4()));
    let home = std::env::temp_dir().join(format!("hostmcp-stdio-conc-home-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..8 {
        std::fs::write(dir.join(format!("f{i}.txt")), format!("payload-{i}")).unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_hostmcp");
    let mut child = Command::new(bin)
        .args(["stdio", "--read-only", "--root", &dir.display().to_string()])
        .env("HOSTMCP_HOME", &home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        for i in 0..8 {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 100 + i,
                "method": "tools/call",
                "params": { "name": "read_file", "arguments": { "path": format!("f{i}.txt") } }
            });
            writeln!(stdin, "{req}").unwrap();
        }
        let batch = json!([
            {"jsonrpc":"2.0","id":200,"method":"ping"},
            {"jsonrpc":"2.0","id":201,"method":"tools/list"}
        ]);
        writeln!(stdin, "{batch}").unwrap();
        stdin.flush().unwrap();
    }

    let stdout = child.stdout.take().unwrap();
    let lines: Vec<Value> = BufReader::new(stdout)
        .lines()
        .map(|l| serde_json::from_str::<Value>(&l.unwrap()).unwrap())
        .collect();
    let status = child.wait().unwrap();
    assert!(status.success());

    let mut seen_ids = std::collections::BTreeSet::new();
    let mut saw_batch = false;
    for v in lines {
        if let Some(arr) = v.as_array() {
            assert_eq!(arr.len(), 2);
            assert_eq!(arr[0]["id"], 200);
            assert_eq!(arr[1]["id"], 201);
            saw_batch = true;
        } else {
            let id = v["id"].as_u64().unwrap();
            let idx = id - 100;
            assert_eq!(v["result"]["content"][0]["text"], format!("payload-{idx}"));
            seen_ids.insert(id);
        }
    }
    assert_eq!(seen_ids.len(), 8);
    assert!(saw_batch);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&home);
}
