use crate::core::types::{AuthContext, CallerInfo};
use crate::mcp::protocol::{
    jsonrpc_error, jsonrpc_ok, server_info_json, CLASSIC_PROTOCOL_VERSIONS,
};
use crate::tools::ToolRegistry;
use futures_util::future::join_all;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{mpsc, Notify};

#[derive(Deserialize)]
struct StdioParams<'a> {
    #[serde(default)]
    name: Option<&'a str>,
    #[serde(default)]
    arguments: Option<&'a RawValue>,
    #[serde(rename = "protocolVersion", default)]
    protocol_version: Option<&'a str>,
}

#[derive(Deserialize)]
struct StdioEnvelope<'a> {
    #[serde(default)]
    id: Option<&'a RawValue>,
    #[serde(default)]
    method: Option<&'a str>,
    #[serde(default, borrow)]
    params: Option<StdioParams<'a>>,
}

fn splice_ok_line(raw_id: &str, raw_result: &[u8]) -> String {
    let mut out = String::with_capacity(raw_id.len() + raw_result.len() + 36);
    out.push_str("{\"jsonrpc\":\"2.0\",\"id\":");
    out.push_str(raw_id);
    out.push_str(",\"result\":");
    out.push_str(std::str::from_utf8(raw_result).unwrap_or("null"));
    out.push('}');
    out
}

pub async fn run_stdio(registry: ToolRegistry) -> anyhow::Result<()> {
    let auth_ctx = Arc::new(AuthContext::SecretKey {
        caller: CallerInfo {
            id: "stdio".into(),
            client_name: Some("stdio".into()),
            transport: Some("stdio".into()),
        },
    });
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin).lines();
    let (write_tx, mut write_rx) = mpsc::channel::<String>(256);

    let writer_task = tokio::spawn(async move {
        let mut out = std::io::BufWriter::with_capacity(64 * 1024, std::io::stdout());
        while let Some(line) = write_rx.recv().await {
            let _ = out.write_all(line.as_bytes());
            let _ = out.write_all(b"\n");
            // Drain any immediately queued responses before flushing to coalesce syscalls.
            while let Ok(next) = write_rx.try_recv() {
                let _ = out.write_all(next.as_bytes());
                let _ = out.write_all(b"\n");
            }
            let _ = out.flush();
        }
        let _ = out.flush();
    });

    let pending = Arc::new(AtomicUsize::new(0));
    let drained = Arc::new(Notify::new());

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
                if trimmed.starts_with('[') {
                    let arr: Vec<Box<RawValue>> = match serde_json::from_str(trimmed) {
                        Ok(v) => v,
                        Err(err) => {
                            let err_line = serde_json::to_string(&jsonrpc_error(
                                Value::Null,
                                -32700,
                                &format!("Parse error: {err}"),
                                None,
                            )).unwrap_or_default();
                            let _ = write_tx.send(err_line).await;
                            continue;
                        }
                    };
                    let reg = registry.clone();
                    let ctx = auth_ctx.clone();
                    let tx = write_tx.clone();
                    let p_cnt = pending.clone();
                    let dr = drained.clone();
                    p_cnt.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let futs = arr.into_iter().map(|item| {
                            let r = reg.clone();
                            let c = ctx.clone();
                            async move { handle_one_raw_str(item.get(), &r, &c).await }
                        });
                        let responses: Vec<String> = join_all(futs).await.into_iter().flatten().collect();
                        if !responses.is_empty() {
                            let mut joined = String::with_capacity(responses.iter().map(|s| s.len() + 1).sum::<usize>() + 2);
                            joined.push('[');
                            for (idx, r) in responses.iter().enumerate() {
                                if idx > 0 {
                                    joined.push(',');
                                }
                                joined.push_str(r);
                            }
                            joined.push(']');
                            let _ = tx.send(joined).await;
                        }
                        if p_cnt.fetch_sub(1, Ordering::SeqCst) == 1 {
                            dr.notify_waiters();
                        }
                    });
                    continue;
                }

                // Validate JSON syntax before dispatching and fast-path tools/list inline.
                let env_check = serde_json::from_str::<StdioEnvelope<'_>>(trimmed);
                if let Err(err) = env_check {
                    let err_line = serde_json::to_string(&jsonrpc_error(
                        Value::Null,
                        -32700,
                        &format!("Parse error: {err}"),
                        None,
                    )).unwrap_or_default();
                    let _ = write_tx.send(err_line).await;
                    continue;
                }
                let env = env_check.unwrap();
                if env.method == Some("tools/list")
                    && let Some(id_raw) = env.id
                    && id_raw.get().trim() != "null"
                {
                    registry.config().reload(false);
                    let frame = registry.tools_list_frame(&auth_ctx, id_raw.get(), false, false);
                    if let Ok(s) = String::from_utf8(frame.plain.to_vec()) {
                        let _ = write_tx.send(s).await;
                    }
                    continue;
                }
                // Notifications have no id and produce no response.
                if env.id.is_none() {
                    continue;
                }

                let reg = registry.clone();
                let ctx = auth_ctx.clone();
                let tx = write_tx.clone();
                let p_cnt = pending.clone();
                let dr = drained.clone();
                p_cnt.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Some(resp) = handle_one_raw_str(&line, &reg, &ctx).await {
                        let _ = tx.send(resp).await;
                    }
                    if p_cnt.fetch_sub(1, Ordering::SeqCst) == 1 {
                        dr.notify_waiters();
                    }
                });
            }
        }
    }

    while pending.load(Ordering::SeqCst) > 0 {
        drained.notified().await;
    }
    drop(write_tx);
    let _ = writer_task.await;
    Ok(())
}

async fn handle_one_raw_str(raw: &str, registry: &ToolRegistry, auth_ctx: &AuthContext) -> Option<String> {
    let env: StdioEnvelope<'_> = serde_json::from_str(raw.trim()).ok()?;
    let method = env.method?;
    let id_raw = env.id?.get().trim();
    if id_raw == "null" {
        return serde_json::to_string(&jsonrpc_error(Value::Null, -32600, "Invalid Request", None)).ok();
    }

    match method {
        "initialize" => {
            let requested = env
                .params
                .as_ref()
                .and_then(|p| p.protocol_version)
                .unwrap_or("");
            let proto = if CLASSIC_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                CLASSIC_PROTOCOL_VERSIONS[0]
            };
            let st = registry.config().snapshot();
            let id_val = serde_json::from_str::<Value>(id_raw).unwrap_or(Value::Null);
            let frame = jsonrpc_ok(
                id_val,
                json!({
                    "protocolVersion": proto,
                    "capabilities": { "tools": { "listChanged": true } },
                    "serverInfo": server_info_json(&st.server_name, &st.version),
                    "instructions": registry.instructions(),
                }),
            );
            serde_json::to_string(&frame).ok()
        }
        "ping" => Some(splice_ok_line(id_raw, b"{}")),
        "tools/list" => {
            registry.config().reload(false);
            let frame = registry.tools_list_frame(auth_ctx, id_raw, false, false);
            String::from_utf8(frame.plain.to_vec()).ok()
        }
        "tools/call" => {
            registry.config().reload(false);
            let name = env.params.as_ref().and_then(|p| p.name).unwrap_or("");
            let raw_args = env
                .params
                .as_ref()
                .and_then(|p| p.arguments)
                .map(|r| r.get())
                .unwrap_or("{}");
            let out = registry.call_tool_raw(name, raw_args, auth_ctx).await;
            Some(splice_ok_line(id_raw, &out.result_json))
        }
        _ => {
            let id_val = serde_json::from_str::<Value>(id_raw).unwrap_or(Value::Null);
            serde_json::to_string(&jsonrpc_error(
                id_val,
                -32601,
                &format!("Method not found: {method}"),
                None,
            ))
            .ok()
        }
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
