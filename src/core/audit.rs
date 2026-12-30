use crate::core::logging::{backup_log_path, bound_existing_log, ensure_private_dir, read_tail_lines, rename_with_retry, LOG_LIMIT_BYTES};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use tokio::sync::broadcast;

const MAX_MEMORY_EVENTS: usize = 200;
const MAX_BATCH_WRITE: usize = 256;
const AUDIT_QUEUE_CAP: usize = 512;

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

fn sanitize_in_place(field: &mut String, max_len: usize) {
    let trimmed = field.trim();
    if trimmed.len() == field.len()
        && trimmed.len() <= max_len
        && trimmed.bytes().all(|b| b >= 0x20 && b != 0x7f)
    {
        return;
    }
    let cleaned = sanitize_string(trimmed, max_len).unwrap_or_default();
    *field = cleaned;
}

fn sanitize_opt_in_place(field: &mut Option<String>, max_len: usize) {
    if let Some(s) = field.as_mut() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            *field = None;
            return;
        }
        if trimmed.len() == s.len()
            && trimmed.len() <= max_len
            && trimmed.bytes().all(|b| b >= 0x20 && b != 0x7f)
        {
            return;
        }
        *field = sanitize_string(trimmed, max_len);
    }
}

pub fn sanitize_event(mut ev: AuditEvent) -> AuditEvent {
    sanitize_in_place(&mut ev.tool, 128);
    sanitize_in_place(&mut ev.auth_kind, 32);
    if ev.auth_kind.is_empty() {
        ev.auth_kind = "unknown".into();
    }
    sanitize_opt_in_place(&mut ev.caller, 160);
    ev.error_code = ev.error_code.as_deref().and_then(sanitize_code);
    sanitize_opt_in_place(&mut ev.error, 240);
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

enum AuditWriteMsg {
    Event(AuditEvent),
    Flush(mpsc::SyncSender<()>),
}

struct AuditWriterHandle {
    tx: Option<mpsc::SyncSender<AuditWriteMsg>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for AuditWriterHandle {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn open_audit_writer(path: &Path) -> io::Result<(BufWriter<File>, u64)> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let f = OpenOptions::new().create(true).append(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let size = f.metadata().map(|m| m.len()).unwrap_or(0);
    Ok((BufWriter::with_capacity(16 * 1024, f), size))
}

fn write_audit_line(
    actions_file: &Path,
    bak_file: &Path,
    writer_opt: &mut Option<BufWriter<File>>,
    cur_bytes: &mut u64,
    line: &[u8],
) {
    if line.len() as u64 > LOG_LIMIT_BYTES {
        return;
    }
    if writer_opt.is_none() {
        match open_audit_writer(actions_file) {
            Ok((w, sz)) => {
                *writer_opt = Some(w);
                *cur_bytes = sz;
            }
            Err(_) => return,
        }
    }
    if cur_bytes.saturating_add(line.len() as u64) > LOG_LIMIT_BYTES {
        if let Some(mut w) = writer_opt.take() {
            let _ = w.flush();
        }
        let _ = rename_with_retry(actions_file, bak_file);
        match open_audit_writer(actions_file) {
            Ok((w, sz)) => {
                *writer_opt = Some(w);
                *cur_bytes = sz;
            }
            Err(_) => return,
        }
    }
    if let Some(w) = writer_opt.as_mut()
        && w.write_all(line).is_ok()
    {
        *cur_bytes = cur_bytes.saturating_add(line.len() as u64);
    }
}

#[allow(clippy::too_many_arguments)]
fn process_audit_event(
    mut ev: AuditEvent,
    actions_file: &Path,
    bak_file: &Path,
    writer_opt: &mut Option<BufWriter<File>>,
    cur_bytes: &mut u64,
    scratch: &mut Vec<u8>,
    memory: &Arc<Mutex<VecDeque<AuditEvent>>>,
    events_tx: &broadcast::Sender<AuditEvent>,
) {
    if ev.time.is_empty() {
        ev.time = Utc::now().to_rfc3339();
    }
    let safe = sanitize_event(ev);
    scratch.clear();
    if serde_json::to_writer(&mut *scratch, &safe).is_ok() {
        scratch.push(b'\n');
        write_audit_line(actions_file, bak_file, writer_opt, cur_bytes, scratch);
    }
    if events_tx.receiver_count() > 0 {
        let _ = events_tx.send(safe.clone());
    }
    if let Ok(mut guard) = memory.lock() {
        guard.push_back(safe);
        while guard.len() > MAX_MEMORY_EVENTS {
            guard.pop_front();
        }
    }
}

fn audit_writer_loop(
    actions_file: PathBuf,
    memory: Arc<Mutex<VecDeque<AuditEvent>>>,
    events_tx: broadcast::Sender<AuditEvent>,
    rx: mpsc::Receiver<AuditWriteMsg>,
) {
    let bak_file = backup_log_path(&actions_file);
    let mut writer_opt: Option<BufWriter<File>> = None;
    let mut cur_bytes: u64 = 0;
    let mut scratch = Vec::with_capacity(512);

    while let Ok(first) = rx.recv() {
        let mut flush_acks = Vec::new();
        match first {
            AuditWriteMsg::Event(ev) => {
                process_audit_event(ev, &actions_file, &bak_file, &mut writer_opt, &mut cur_bytes, &mut scratch, &memory, &events_tx);
            }
            AuditWriteMsg::Flush(ack) => flush_acks.push(ack),
        }
        for _ in 1..MAX_BATCH_WRITE {
            match rx.try_recv() {
                Ok(AuditWriteMsg::Event(ev)) => {
                    process_audit_event(ev, &actions_file, &bak_file, &mut writer_opt, &mut cur_bytes, &mut scratch, &memory, &events_tx);
                }
                Ok(AuditWriteMsg::Flush(ack)) => flush_acks.push(ack),
                Err(_) => break,
            }
        }
        if let Some(w) = writer_opt.as_mut() {
            let _ = w.flush();
        }
        for ack in flush_acks {
            let _ = ack.send(());
        }
    }
    if let Some(mut w) = writer_opt.take() {
        let _ = w.flush();
    }
}

#[derive(Clone)]
pub struct AuditLogger {
    actions_file: PathBuf,
    writer: Arc<OnceLock<AuditWriterHandle>>,
    memory: Arc<Mutex<VecDeque<AuditEvent>>>,
    memory_loaded: Arc<OnceLock<()>>,
    events_tx: broadcast::Sender<AuditEvent>,
}

impl AuditLogger {
    pub fn new(audit_dir: &Path) -> Self {
        let _ = ensure_private_dir(audit_dir);
        let actions_file = audit_dir.join("actions.jsonl");
        let _ = bound_existing_log(&actions_file, LOG_LIMIT_BYTES);
        let (events_tx, _) = broadcast::channel(128);
        Self {
            actions_file,
            writer: Arc::new(OnceLock::new()),
            memory: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_MEMORY_EVENTS))),
            memory_loaded: Arc::new(OnceLock::new()),
            events_tx,
        }
    }

    fn ensure_memory_loaded(&self) {
        self.memory_loaded.get_or_init(|| {
            let tail_budget = (64 * 1024).max(MAX_MEMORY_EVENTS * 512);
            let primary_lines = read_tail_lines(&self.actions_file, tail_budget);
            let mut combined = if primary_lines.len() >= MAX_MEMORY_EVENTS {
                primary_lines
            } else {
                let mut prev = read_tail_lines(&backup_log_path(&self.actions_file), tail_budget);
                prev.extend(primary_lines);
                prev
            };
            if combined.len() > MAX_MEMORY_EVENTS {
                let drain = combined.len() - MAX_MEMORY_EVENTS;
                combined.drain(0..drain);
            }
            if let Ok(mut memory) = self.memory.lock() {
                for line in combined {
                    if let Ok(parsed) = serde_json::from_str::<AuditEvent>(&line) {
                        memory.push_back(sanitize_event(parsed));
                    }
                }
            }
        });
    }

    fn ensure_writer(&self) -> &AuditWriterHandle {
        self.writer.get_or_init(|| {
            self.ensure_memory_loaded();
            let (tx, rx) = mpsc::sync_channel::<AuditWriteMsg>(AUDIT_QUEUE_CAP);
            let writer_file = self.actions_file.clone();
            let memory = self.memory.clone();
            let events_tx = self.events_tx.clone();
            let join = std::thread::Builder::new()
                .name("hostmcp-audit-writer".into())
                .spawn(move || audit_writer_loop(writer_file, memory, events_tx, rx))
                .ok();
            AuditWriterHandle { tx: Some(tx), join }
        })
    }

    pub fn flush(&self) {
        if let Some(handle) = self.writer.get()
            && let Some(ref tx) = handle.tx
        {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if tx.send(AuditWriteMsg::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv_timeout(std::time::Duration::from_secs(2));
            }
        }
    }

    pub fn record(&self, ev: AuditEvent) {
        if let Some(ref tx) = self.ensure_writer().tx {
            let _ = tx.send(AuditWriteMsg::Event(ev));
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<AuditEvent> {
        self.ensure_memory_loaded();
        self.flush();
        let cap = limit.max(1);
        let Ok(guard) = self.memory.lock() else {
            return Vec::new();
        };
        let skip = guard.len().saturating_sub(cap);
        guard.iter().skip(skip).cloned().collect()
    }

    pub fn read_all_bounded(&self) -> Vec<AuditEvent> {
        self.flush();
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

struct CountingWriter(u64);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn json_byte_len<T: Serialize>(value: &T) -> Option<u64> {
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, value).ok()?;
    Some(counter.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_writer_flushes_and_reads_back_bounded_events() {
        let dir = std::env::temp_dir().join(format!("hostmcp-audit-test-{}", uuid::Uuid::new_v4()));
        let logger = AuditLogger::new(&dir);
        for i in 0..10 {
            logger.record(AuditEvent {
                tool: format!("read_file_{i}"),
                ok: true,
                auth_kind: "local".into(),
                duration_ms: i,
                req_bytes: Some(12),
                res_bytes: Some(42),
                ..Default::default()
            });
        }
        logger.flush();
        let loaded = logger.read_all_bounded();
        assert_eq!(loaded.len(), 10);
        assert_eq!(loaded[0].tool, "read_file_0");
        assert_eq!(loaded[9].tool, "read_file_9");
        assert_eq!(json_byte_len(&serde_json::json!({"a": 123})), Some(9));
        drop(logger);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writer_rotates_log_at_limit() {
        let dir = std::env::temp_dir().join(format!("hostmcp-audit-rot-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("actions.jsonl");
        let bak = backup_log_path(&log);
        let mut writer = None;
        let mut cur = 0u64;
        write_audit_line(&log, &bak, &mut writer, &mut cur, &vec![b'a'; 1024]);
        let mut large = vec![b'b'; (LOG_LIMIT_BYTES as usize).saturating_sub(100)];
        large.push(b'\n');
        write_audit_line(&log, &bak, &mut writer, &mut cur, &large);
        if let Some(mut w) = writer.take() {
            let _ = w.flush();
        }
        assert!(bak.exists());
        assert!(log.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
