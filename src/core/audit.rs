use crate::core::logging::{append_bounded_log, backup_log_path, bound_existing_log, ensure_private_dir, read_tail_lines, LOG_LIMIT_BYTES};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

const MAX_MEMORY_EVENTS: usize = 200;

const SAFE_ERROR_CODES: &[&str] = &[
    "INVALID_ARGUMENTS",
    "UNAUTHORIZED",
    "CAPABILITY_DISABLED",
    "HEADLESS_UNAVAILABLE",
    "PATH_DENIED",
    "SENSITIVE_PATH",
    "TIMEOUT",
    "RATE_LIMITED",
    "NOT_FOUND",
    "INTERNAL_ERROR",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub time: String,
    pub tool: String,
    pub ok: bool,
    pub auth_kind: String,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub req_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub res_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denied: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn sanitize_string(value: &str, max_len: usize) -> Option<String> {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(max_len).collect())
}

fn sanitize_code(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if SAFE_ERROR_CODES.contains(&trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub fn sanitize_event(mut ev: AuditEvent) -> AuditEvent {
    ev.tool = sanitize_string(&ev.tool, 128).unwrap_or_default();
    ev.auth_kind = sanitize_string(&ev.auth_kind, 32).unwrap_or_else(|| "unknown".into());
    ev.caller = ev.caller.as_deref().and_then(|s| sanitize_string(s, 160));
    ev.error_code = ev.error_code.as_deref().and_then(sanitize_code);
    ev.error = ev.error.as_deref().and_then(|s| sanitize_string(s, 240));
    ev
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditStats {
    pub total_calls: usize,
    pub ok_count: usize,
    pub fail_count: usize,
    pub denied_count: usize,
    pub last_24h_calls: usize,
    pub by_tool: BTreeMap<String, usize>,
    pub by_auth_kind: BTreeMap<String, usize>,
    pub total_req_bytes: u64,
    pub total_res_bytes: u64,
}

pub fn build_audit_stats(entries: &[AuditEvent]) -> AuditStats {
    let cutoff = Utc::now() - Duration::hours(24);
    let mut stats = AuditStats {
        total_calls: entries.len(),
        ok_count: 0,
        fail_count: 0,
        denied_count: 0,
        last_24h_calls: 0,
        by_tool: BTreeMap::new(),
        by_auth_kind: BTreeMap::new(),
        total_req_bytes: 0,
        total_res_bytes: 0,
    };
    for ev in entries {
        if ev.ok {
            stats.ok_count += 1;
        } else {
            stats.fail_count += 1;
        }
        if ev.denied == Some(true) {
            stats.denied_count += 1;
        }
        if let Ok(dt) = DateTime::parse_from_rfc3339(&ev.time)
            && dt.with_timezone(&Utc) >= cutoff
        {
            stats.last_24h_calls += 1;
        }
        if !ev.tool.is_empty() {
            *stats.by_tool.entry(ev.tool.clone()).or_insert(0) += 1;
        }
        if !ev.auth_kind.is_empty() {
            *stats.by_auth_kind.entry(ev.auth_kind.clone()).or_insert(0) += 1;
        }
        stats.total_req_bytes = stats.total_req_bytes.saturating_add(ev.req_bytes.unwrap_or(0));
        stats.total_res_bytes = stats.total_res_bytes.saturating_add(ev.res_bytes.unwrap_or(0));
    }
    stats
}

#[derive(Clone)]
pub struct AuditLogger {
    actions_file: PathBuf,
    memory: Arc<Mutex<VecDeque<AuditEvent>>>,
    events_tx: broadcast::Sender<AuditEvent>,
}

impl AuditLogger {
    pub fn new(audit_dir: &Path) -> Self {
        let _ = ensure_private_dir(audit_dir);
        let actions_file = audit_dir.join("actions.jsonl");
        let _ = bound_existing_log(&actions_file, LOG_LIMIT_BYTES);

        let tail_budget = (64 * 1024).max(MAX_MEMORY_EVENTS * 512);
        let primary_lines = read_tail_lines(&actions_file, tail_budget);
        let mut combined = if primary_lines.len() >= MAX_MEMORY_EVENTS {
            primary_lines
        } else {
            let mut prev = read_tail_lines(&backup_log_path(&actions_file), tail_budget);
            prev.extend(primary_lines);
            prev
        };
        if combined.len() > MAX_MEMORY_EVENTS {
            let drain = combined.len() - MAX_MEMORY_EVENTS;
            combined.drain(0..drain);
        }

        let mut memory = VecDeque::with_capacity(MAX_MEMORY_EVENTS);
        for line in combined {
            if let Ok(parsed) = serde_json::from_str::<AuditEvent>(&line) {
                memory.push_back(sanitize_event(parsed));
            }
        }

        let (events_tx, _) = broadcast::channel(128);
        Self {
            actions_file,
            memory: Arc::new(Mutex::new(memory)),
            events_tx,
        }
    }

    pub fn record(&self, mut ev: AuditEvent) {
        if ev.time.is_empty() {
            ev.time = Utc::now().to_rfc3339();
        }
        let safe = sanitize_event(ev);
        if let Ok(mut line) = serde_json::to_vec(&safe) {
            line.push(b'\n');
            let _ = append_bounded_log(&self.actions_file, &line, true, LOG_LIMIT_BYTES);
        }
        if let Ok(mut guard) = self.memory.lock() {
            guard.push_back(safe.clone());
            while guard.len() > MAX_MEMORY_EVENTS {
                guard.pop_front();
            }
        }
        let _ = self.events_tx.send(safe);
    }

    pub fn recent(&self, limit: usize) -> Vec<AuditEvent> {
        let cap = limit.max(1);
        let Ok(guard) = self.memory.lock() else {
            return Vec::new();
        };
        let skip = guard.len().saturating_sub(cap);
        guard.iter().skip(skip).cloned().collect()
    }

    pub fn read_all_bounded(&self) -> Vec<AuditEvent> {
        let mut out = Vec::new();
        for path in [backup_log_path(&self.actions_file), self.actions_file.clone()] {
            for line in read_tail_lines(&path, LOG_LIMIT_BYTES as usize) {
                if let Ok(parsed) = serde_json::from_str::<AuditEvent>(&line) {
                    out.push(sanitize_event(parsed));
                }
            }
        }
        if out.is_empty() {
            return self.recent(MAX_MEMORY_EVENTS);
        }
        out
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AuditEvent> {
        self.events_tx.subscribe()
    }
}

pub fn json_byte_len<T: Serialize>(value: &T) -> Option<u64> {
    serde_json::to_vec(value).ok().map(|v| v.len() as u64)
}
