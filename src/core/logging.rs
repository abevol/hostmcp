use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const LOG_LIMIT_BYTES: u64 = 5 * 1024 * 1024;

pub fn backup_log_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".1");
    path.with_file_name(name)
}

fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn set_owner_only_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub fn bound_existing_log(path: &Path, limit: u64) -> io::Result<()> {
    let limit = limit.max(1);
    let cur = file_size(path);
    let bak = backup_log_path(path);
    if cur > limit {
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(limit)?;
        drop(f);
        rename_with_retry(path, &bak)?;
    } else if file_size(&bak) > limit {
        let f = OpenOptions::new().write(true).open(&bak)?;
        f.set_len(limit)?;
    }
    Ok(())
}

pub fn append_bounded_log(path: &Path, data: &[u8], whole_record: bool, limit: u64) -> io::Result<()> {
    let limit = limit.max(1);
    let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
    if whole_record && data.len() as u64 > limit {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bak = backup_log_path(path);
    let mut cur = file_size(path);
    if cur > limit {
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(limit)?;
        drop(f);
        rename_with_retry(path, &bak)?;
        cur = 0;
    }

    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + limit_usize).min(data.len());
        let chunk = &data[offset..end];
        if cur.saturating_add(chunk.len() as u64) > limit {
            if cur > limit {
                let f = OpenOptions::new().write(true).open(path)?;
                f.set_len(limit)?;
            }
            let _ = rename_with_retry(path, &bak);
            cur = 0;
        }
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(chunk)?;
        set_owner_only_permissions(path);
        cur = cur.saturating_add(chunk.len() as u64);
        offset = end;
    }
    Ok(())
}

pub fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    let mut attempt = 0u64;
    loop {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) => {
                #[cfg(windows)]
                let retryable = matches!(
                    err.raw_os_error(),
                    Some(5) | Some(32) | Some(33)
                ) || err.kind() == io::ErrorKind::PermissionDenied;
                #[cfg(not(windows))]
                let retryable = false;

                if !retryable || attempt >= 6 {
                    return Err(err);
                }
                attempt += 1;
                std::thread::sleep(Duration::from_millis(15 * attempt));
            }
        }
    }
}

pub fn write_bytes_atomic_opts(path: &Path, bytes: &[u8], durable: bool) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_file_name(format!(
        "{}.{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        if durable {
            f.sync_all()?;
        }
        drop(f);
        set_owner_only_permissions(&tmp);
        rename_with_retry(&tmp, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_bytes_atomic_opts(path, bytes, true)
}

pub fn write_json_atomic_opts<T: Serialize>(path: &Path, value: &T, durable: bool) -> io::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    write_bytes_atomic_opts(path, &bytes, durable)
}

pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    write_json_atomic_opts(path, value, true)
}

pub fn read_json_file<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(raw) => {
            let sliced = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
            let parsed = serde_json::from_slice(sliced)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Some(parsed))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn read_tail_lines(path: &Path, max_bytes: usize) -> Vec<String> {
    let Ok(meta) = fs::metadata(path) else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() == 0 {
        return Vec::new();
    }
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    use std::io::{Read, Seek, SeekFrom};
    let len = meta.len();
    let mut buf = Vec::new();
    let skipped_head = len > max_bytes as u64;
    if skipped_head && f.seek(SeekFrom::Start(len - max_bytes as u64)).is_err() {
        return Vec::new();
    }
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let body = if skipped_head {
        match text.find('\n') {
            Some(idx) => &text[idx + 1..],
            None => "",
        }
    } else {
        &text
    };
    body.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_log_rotates_into_backup_file() {
        let dir = std::env::temp_dir().join(format!("hostmcp-log-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("cli.log");
        let bak = backup_log_path(&log);
        let limit = 64;
        append_bounded_log(&log, b"1234567890123456789012345678901234567890\n", false, limit).unwrap();
        append_bounded_log(&log, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN\n", false, limit).unwrap();
        assert!(log.exists());
        assert!(bak.exists());
        assert!(file_size(&log) <= limit);
        assert!(file_size(&bak) <= limit);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_json_roundtrips() {
        let dir = std::env::temp_dir().join(format!("hostmcp-json-test-{}", uuid::Uuid::new_v4()));
        let target = dir.join("state.json");
        let val = serde_json::json!({ "ok": true, "port": 23456 });
        write_json_atomic(&target, &val).unwrap();
        let loaded: Option<serde_json::Value> = read_json_file(&target).unwrap();
        assert_eq!(loaded, Some(val));
        let _ = fs::remove_dir_all(&dir);
    }
}
