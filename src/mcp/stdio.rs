use crate::core::types::{AuthContext, CallerInfo};
use crate::mcp::protocol::{
    jsonrpc_error, jsonrpc_ok, server_info_json, CLASSIC_PROTOCOL_VERSIONS,
};
use crate::tools::ToolRegistry;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::Notify;

pub async fn run_stdio(registry: ToolRegistry) -> anyhow::Result<()> {
    let auth_ctx = AuthContext::SecretKey {
        caller: CallerInfo {
            id: "stdio".into(),
            client_name: Some("stdio".into()),
            transport: Some("stdio".into()),
        },
    };
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin).lines();
    let stdout = Arc::new(std::sync::Mutex::new(std::io::BufWriter::new(std::io::stdout())));
    let pending = Arc::new(AtomicUsize::new(0));
    let drained = Arc::new(Notify::new());

    let write_raw_line = |line: &str| {
        if let Ok(mut w) = stdout.lock() {
            let _ = w.write_all(line.as_bytes());
            let _ = w.write_all(b"\n");
            let _ = w.flush();
        }
    };

    let write_frame = |frame: &Value| {
        if let Ok(mut w) = stdout.lock()
            && let Ok(line) = serde_json::to_string(frame)
        {
            let _ = w.write_all(line.as_bytes());
            let _ = w.write_all(b"\n");
            let _ = w.flush();
        }
    };

    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                break;
            }
            line_res = reader.next_line() => {
                let line = match line_res {
                    Ok(Some(l)) => l,
                    Ok(None) => break,
                    Err(err) => {
                        eprintln!("[hostmcp:stdio] stdin error: {err}");
                        break;
                    }
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let body: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(err) => {
                        write_frame(&jsonrpc_error(Value::Null, -32700, &format!("Parse error: {err}"), None));
                        continue;
                    }
                };
                if let Some(arr) = body.as_array() {
                    let mut responses = Vec::new();
                    for item in arr {
                        if let Some(resp) = handle_one(item, &registry, &auth_ctx).await {
                            responses.push(resp);
                        }
                    }
                    if !responses.is_empty() {
                        write_frame(&Value::Array(responses));
                    }
                    continue;
                }
                pending.fetch_add(1, Ordering::SeqCst);
                if let Some(raw) = handle_one_raw(&body, &registry, &auth_ctx) {
                    write_raw_line(&raw);
                } else if let Some(frame) = handle_one(&body, &registry, &auth_ctx).await {
                    write_frame(&frame);
                }
                if pending.fetch_sub(1, Ordering::SeqCst) == 1 {
                    drained.notify_waiters();
                }
            }
        }
    }

    while pending.load(Ordering::SeqCst) > 0 {
        drained.notified().await;
    }
    Ok(())
}

fn handle_one_raw(body: &Value, registry: &ToolRegistry, auth_ctx: &AuthContext) -> Option<String> {
    let method = body.get("method").and_then(|v| v.as_str())?;
    if method != "tools/list" {
        return None;
    }
    let id = body.get("id")?;
    if id.is_null() {
        return None;
    }
    registry.config().reload(false);
    let tools_json = registry.descriptors_json_for(auth_ctx);
    let id_json = serde_json::to_string(id).ok()?;
    let mut out = String::with_capacity(tools_json.len() + id_json.len() + 64);
    out.push_str("{\"jsonrpc\":\"2.0\",\"id\":");
    out.push_str(&id_json);
    out.push_str(",\"result\":{\"tools\":");
    out.push_str(&tools_json);
    out.push_str("}}");
    Some(out)
}

async fn handle_one(body: &Value, registry: &ToolRegistry, auth_ctx: &AuthContext) -> Option<Value> {
    let method = body.get("method").and_then(|v| v.as_str())?;
    let id = body.get("id").cloned()?;
    if id.is_null() {
        return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request", None));
    }

    match method {
        "initialize" => {
            let requested = body
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let proto = if CLASSIC_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                CLASSIC_PROTOCOL_VERSIONS[0]
            };
            let st = registry.config().snapshot();
            Some(jsonrpc_ok(
                id,
                json!({
                    "protocolVersion": proto,
                    "capabilities": { "tools": { "listChanged": true } },
                    "serverInfo": server_info_json(&st.server_name, &st.version),
                    "instructions": registry.instructions(),
                }),
            ))
        }
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => {
            registry.config().reload(false);
            let tools = registry.descriptors_for(auth_ctx);
            Some(jsonrpc_ok(id, json!({ "tools": tools })))
        }
        "tools/call" => {
            registry.config().reload(false);
            let name = body
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = body
                .get("params")
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = registry.call_tool(name, args, auth_ctx).await;
            Some(jsonrpc_ok(id, result))
        }
        _ => Some(jsonrpc_error(id, -32601, &format!("Method not found: {method}"), None)),
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
