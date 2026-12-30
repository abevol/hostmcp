use crate::core::audit::json_byte_len;
use crate::core::config::{ConfigState, RuntimeConfig};
use crate::mcp::protocol::{error_result, ok_result};
use crate::tools::patch::apply_patch_operations;
use crate::tools::{ToolContext, ToolFuture, ToolHandler};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use zip::ZipArchive;

const MAX_BATCH_READ_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_LINE_READ_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_OFFICE_EXTRACT_FILE_BYTES: u64 = 20 * 1024 * 1024;
const MAX_TRANSFER_CHUNK_BYTES: usize = 512 * 1024;
const MAX_URL_TRANSFER_BYTES: u64 = 64 * 1024 * 1024;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn sha256_file(path: &Path) -> Result<String, std::io::Error> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn detect_eol(text: &str) -> &'static str {
    if text.contains("\r\n") { "\r\n" } else { "\n" }
}

fn normalize_eol(text: &str, eol: &str) -> String {
    let lf = text.replace("\r\n", "\n");
    if eol == "\r\n" { lf.replace('\n', "\r\n") } else { lf }
}

fn is_protected_root_or_home(target: &Path) -> bool {
    let clean = crate::core::config::strip_windows_verbatim_prefix(
        crate::core::config::normalize_lexical(target),
    );
    if clean.parent().is_none() {
        return true;
    }
    if let Some(home) = dirs::home_dir() {
        let h = crate::core::config::strip_windows_verbatim_prefix(
            crate::core::config::normalize_lexical(&home),
        );
        if cfg!(windows) {
            if clean.to_string_lossy().eq_ignore_ascii_case(&h.to_string_lossy()) {
                return true;
            }
        } else if clean == h {
            return true;
        }
    }
    false
}

fn is_zip_magic(head: &[u8]) -> bool {
    head.len() >= 4 && head[0] == 0x50 && head[1] == 0x4b && matches!(head[2], 0x03 | 0x05 | 0x07)
}

fn looks_binary(head: &[u8]) -> bool {
    if head.is_empty() {
        return false;
    }
    if head.contains(&0) {
        return true;
    }
    let non_text = head
        .iter()
        .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20))
        .count();
    non_text * 10 > head.len() * 3
}

fn strip_xml_tags(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len() / 2);
    let mut in_tag = false;
    let mut tag_buf = String::new();
    for ch in xml.chars() {
        if ch == '<' {
            in_tag = true;
            tag_buf.clear();
        } else if ch == '>' && in_tag {
            in_tag = false;
            let t = tag_buf.trim().to_ascii_lowercase();
            if t.starts_with("/w:p") || t.starts_with("/p") || t.starts_with("/a:p") || t.starts_with("/row") || t.starts_with("w:br") {
                out.push('\n');
            } else if t.starts_with("/w:tc") || t.starts_with("/c") || t.starts_with("w:tab") {
                out.push('\t');
            }
        } else if in_tag {
            tag_buf.push(ch);
        } else {
            out.push(ch);
        }
    }
    out.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn extract_archive_text(path: &Path, ext: &str, max_bytes: usize) -> Result<(String, String), String> {
    let f = File::open(path).map_err(|e| e.to_string())?;
    let mut archive = ZipArchive::new(f).map_err(|e| e.to_string())?;
    let mut parts = Vec::new();
    let mut format = ext.trim_start_matches('.').to_string();

    if ext == ".zip" {
        let mut names = Vec::new();
        for i in 0..archive.len().min(300) {
            if let Ok(entry) = archive.by_index(i) {
                names.push(format!("{} ({} bytes)", entry.name(), entry.size()));
            }
        }
        let body = format!(
            "ZIP archive ({} entries):\n{}",
            archive.len(),
            names.join("\n")
        );
        return Ok(("zip".into(), body.chars().take(max_bytes).collect()));
    }

    let targets: Vec<String> = (0..archive.len())
        .filter_map(|i| archive.by_index(i).ok().map(|e| e.name().to_string()))
        .filter(|name| match ext {
            ".docx" => name == "word/document.xml" || name.starts_with("word/header") || name.starts_with("word/footer"),
            ".pptx" => name.starts_with("ppt/slides/slide") && name.ends_with(".xml"),
            ".xlsx" => name == "xl/sharedStrings.xml" || (name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml")),
            _ => false,
        })
        .collect();
    if targets.is_empty() {
        format = "zip".into();
        let names: Vec<String> = (0..archive.len().min(200))
            .filter_map(|i| archive.by_index(i).ok().map(|e| e.name().to_string()))
            .collect();
        return Ok((format, names.join("\n")));
    }

    let mut total = 0usize;
    for name in targets {
        if total >= max_bytes {
            break;
        }
        if let Ok(mut entry) = archive.by_name(&name) {
            let mut raw = String::new();
            let _ = (&mut entry).take(2 * 1024 * 1024).read_to_string(&mut raw);
            let text = strip_xml_tags(&raw);
            let clean: String = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n");
            if !clean.is_empty() {
                parts.push(format!("[{name}]\n{clean}"));
                total += clean.len();
            }
        }
    }
    let joined = parts.join("\n\n");
    let clipped: String = joined.chars().take(max_bytes).collect();
    Ok((format, clipped))
}

fn build_compact_diff(original: &str, updated: &str, display_path: &str) -> String {
    if original == updated {
        return String::new();
    }
    let old_lines: Vec<&str> = original.lines().collect();
    let new_lines: Vec<&str> = updated.lines().collect();
    let mut prefix = 0usize;
    while prefix < old_lines.len() && prefix < new_lines.len() && old_lines[prefix] == new_lines[prefix] {
        prefix += 1;
    }
    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix && new_end > prefix && old_lines[old_end - 1] == new_lines[new_end - 1] {
        old_end -= 1;
        new_end -= 1;
    }
    let ctx_start = prefix.saturating_sub(2);
    let old_ctx_end = (old_end + 2).min(old_lines.len());
    let new_ctx_end = (new_end + 2).min(new_lines.len());
    let mut out = vec![
        format!("--- {display_path}"),
        format!("+++ {display_path}"),
        format!(
            "@@ -{},{} +{},{} @@",
            ctx_start + 1,
            old_ctx_end - ctx_start,
            ctx_start + 1,
            new_ctx_end - ctx_start
        ),
    ];
    for line in &old_lines[ctx_start..prefix] {
        out.push(format!(" {line}"));
    }
    for line in &old_lines[prefix..old_end] {
        out.push(format!("-{line}"));
    }
    for line in &new_lines[prefix..new_end] {
        out.push(format!("+{line}"));
    }
    for line in &old_lines[old_end..old_ctx_end] {
        out.push(format!(" {line}"));
    }
    out.join("\n")
}

fn walk_dir_entries(
    config: &RuntimeConfig,
    root: &Path,
    max_depth: usize,
    include_hidden: bool,
    offset: usize,
    limit: usize,
) -> (Vec<Value>, bool, Vec<String>) {
    let st = config.snapshot();
    let mut entries = Vec::new();
    let mut unreadable = Vec::new();
    let mut seen = 0usize;
    let mut truncated = false;

    #[allow(clippy::too_many_arguments)]
    fn recurse(
        config: &RuntimeConfig,
        st: &ConfigState,
        dir: &Path,
        root: &Path,
        depth: usize,
        max_depth: usize,
        include_hidden: bool,
        offset: usize,
        limit: usize,
        seen: &mut usize,
        out: &mut Vec<Value>,
        truncated: &mut bool,
        unreadable: &mut Vec<String>,
    ) {
        if *truncated {
            return;
        }
        let read = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => {
                unreadable.push(dir.display().to_string());
                return;
            }
        };
        let mut items: Vec<(String, fs::DirEntry)> = Vec::new();
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            items.push((name, entry));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, entry) in items {
            let item = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let is_symlink = ft.is_symlink();
            if config.assert_public_dir_entry(st, &item, is_symlink).is_err() {
                continue;
            }
            let is_dir = ft.is_dir();
            let is_file = ft.is_file();
            let kind = if is_symlink {
                "symlink"
            } else if is_dir {
                "directory"
            } else if is_file {
                "file"
            } else {
                "other"
            };
            if *seen >= offset {
                if out.len() >= limit {
                    *truncated = true;
                    return;
                }
                let size = if is_file {
                    entry.metadata().map(|m| m.len()).unwrap_or(0)
                } else {
                    0
                };
                let rel = item
                    .strip_prefix(root)
                    .unwrap_or(&item)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(json!({
                    "name": name,
                    "path": rel,
                    "type": kind,
                    "size": size,
                }));
            }
            *seen += 1;
            if is_dir && !is_symlink && depth < max_depth {
                recurse(
                    config,
                    st,
                    &item,
                    root,
                    depth + 1,
                    max_depth,
                    include_hidden,
                    offset,
                    limit,
                    seen,
                    out,
                    truncated,
                    unreadable,
                );
                if *truncated {
                    return;
                }
            }
        }
    }

    recurse(
        config,
        &st,
        root,
        root,
        1,
        max_depth,
        include_hidden,
        offset,
        limit,
        &mut seen,
        &mut entries,
        &mut truncated,
        &mut unreadable,
    );
    (entries, truncated, unreadable)
}

type SingleReadOutput = Result<(Value, Option<Vec<u8>>), (String, &'static str)>;

fn read_single_file(
    config: &RuntimeConfig,
    args: &Value,
    strict_batch_utf8: bool,
) -> SingleReadOutput {
    let raw_path = args
        .get("path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ("path is required.".into(), "INVALID_ARGUMENTS"))?;
    let file_path = config
        .resolve_allowed_path(raw_path, true, "read")
        .map_err(|e| (e.to_string(), "PATH_DENIED"))?;
    let mut f = File::open(&file_path).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
    let meta = f.metadata().map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
    if !meta.is_file() {
        return Err((format!("Target \"{}\" is not a regular file.", file_path.display()), "INVALID_ARGUMENTS"));
    }

    let encoding = if args.get("encoding").and_then(|v| v.as_str()) == Some("base64") {
        "base64"
    } else {
        "utf8"
    };
    let st = config.snapshot();
    let max_bytes = args
        .get("maxBytes")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(st.max_read_bytes)
        .clamp(1, st.max_read_bytes.min(1_048_576));
    let has_byte_offset = args.get("byteOffset").is_some();
    let has_line_opts = args.get("startLine").is_some()
        || args.get("endLine").is_some()
        || args.get("maxLines").is_some()
        || args.get("offset").is_some()
        || args.get("limit").is_some()
        || args.get("withLineNumbers").and_then(|v| v.as_bool()).unwrap_or(false);
    let check_archive_or_binary = encoding == "utf8" && !has_byte_offset && !strict_batch_utf8;

    let check_head = |head: &[u8]| -> Option<Result<(Value, Option<Vec<u8>>), (String, &'static str)>> {
        if !check_archive_or_binary {
            return None;
        }
        let ext = file_path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();
        if matches!(ext.as_str(), ".docx" | ".xlsx" | ".pptx" | ".zip") && is_zip_magic(head) {
            if meta.len() > MAX_OFFICE_EXTRACT_FILE_BYTES {
                let msg = format!(
                    "Binary archive too large for auto-extract ({} bytes). Use encoding=\"base64\" with byteOffset or transfer_file.",
                    meta.len()
                );
                let payload = json!({
                    "path": file_path.display().to_string(),
                    "encoding": "utf8",
                    "size": meta.len(),
                    "binary": true,
                    "format": ext.trim_start_matches('.'),
                    "content": msg,
                });
                return Some(Ok((payload, None)));
            }
            if let Ok((fmt, extracted)) = extract_archive_text(&file_path, &ext, max_bytes) {
                let payload = json!({
                    "path": file_path.display().to_string(),
                    "encoding": "utf8",
                    "size": meta.len(),
                    "extracted": true,
                    "format": fmt,
                    "content": extracted,
                });
                return Some(Ok((payload, None)));
            }
        }
        if looks_binary(head) {
            let msg = format!(
                "Binary file detected ({} bytes). Use encoding=\"base64\" and byteOffset/maxBytes to read raw bytes.",
                meta.len()
            );
            let payload = json!({
                "path": file_path.display().to_string(),
                "encoding": "utf8",
                "size": meta.len(),
                "binary": true,
                "content": msg,
            });
            return Some(Ok((payload, None)));
        }
        None
    };

    if encoding == "utf8" && has_line_opts && !has_byte_offset {
        if meta.len() > MAX_LINE_READ_FILE_BYTES {
            return Err((format!("File size ({}) exceeds line-read limit ({MAX_LINE_READ_FILE_BYTES}).", meta.len()), "INVALID_ARGUMENTS"));
        }
        let mut raw_bytes = Vec::with_capacity(meta.len() as usize);
        f.read_to_end(&mut raw_bytes).map_err(|e| (e.to_string(), "INVALID_ARGUMENTS"))?;
        if let Some(early) = check_head(&raw_bytes[..raw_bytes.len().min(4096)]) {
            return early;
        }
        let raw = String::from_utf8(raw_bytes).map_err(|e| (e.to_string(), "INVALID_ARGUMENTS"))?;
        let start_1 = if let Some(s) = args.get("startLine").and_then(|v| v.as_u64()) {
            (s as usize).max(1)
        } else if let Some(off) = args.get("offset").and_then(|v| v.as_u64()) {
            off as usize + 1
        } else {
            1
        };
        let max_lines = args
            .get("maxLines")
            .or_else(|| args.get("limit"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(2000)
            .clamp(1, 2000);
        let requested_end = args.get("endLine").and_then(|v| v.as_u64()).map(|n| n as usize);
        let with_nums = args.get("withLineNumbers").and_then(|v| v.as_bool()).unwrap_or(false);

        let mut total_lines = 0usize;
        let mut selected_count = 0usize;
        let mut content = String::new();
        for (idx, line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            total_lines = line_no;
            if line_no < start_1 || selected_count >= max_lines {
                continue;
            }
            if let Some(end_lim) = requested_end
                && line_no > end_lim
            {
                continue;
            }
            if selected_count > 0 {
                content.push('\n');
            }
            if with_nums {
                use std::fmt::Write as _;
                let _ = write!(&mut content, "{line_no}: {line}");
            } else {
                content.push_str(line);
            }
            selected_count += 1;
        }
        let end_1 = if selected_count == 0 {
            start_1 - 1
        } else {
            start_1 - 1 + selected_count
        };
        let truncated = end_1 < total_lines;
        let payload = json!({
            "path": file_path.display().to_string(),
            "encoding": "utf8",
            "size": meta.len(),
            "totalLines": total_lines,
            "startLine": start_1,
            "endLine": end_1,
            "truncated": truncated,
            "content": content,
        });
        return Ok((payload, None));
    }

    let byte_offset = args.get("byteOffset").and_then(|v| v.as_u64()).unwrap_or(0);
    if byte_offset > 0 {
        f.seek(SeekFrom::Start(byte_offset)).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
    }
    let read_cap = if meta.len() > byte_offset {
        ((meta.len() - byte_offset) as usize).min(max_bytes)
    } else {
        0
    };
    let mut buf = vec![0u8; read_cap];
    let n = if read_cap > 0 {
        f.read(&mut buf).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?
    } else {
        0
    };
    buf.truncate(n);
    if let Some(early) = check_head(&buf[..buf.len().min(4096)]) {
        return early;
    }
    let next_offset = byte_offset + n as u64;
    let eof = next_offset >= meta.len();

    let content = if encoding == "base64" {
        B64.encode(&buf)
    } else if strict_batch_utf8 {
        String::from_utf8(buf.clone()).map_err(|_| ("Invalid UTF-8 bytes.".into(), "BATCH_UTF8_INVALID"))?
    } else {
        String::from_utf8_lossy(&buf).into_owned()
    };

    let payload = json!({
        "path": file_path.display().to_string(),
        "encoding": encoding,
        "size": meta.len(),
        "byteOffset": byte_offset,
        "bytesRead": n,
        "nextOffset": next_offset,
        "eof": eof,
        "truncated": !eof,
        "content": content,
    });
    Ok((payload, Some(buf)))
}

struct ListDirectoryTool;
impl ToolHandler for ListDirectoryTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "list_directory",
            "title": "List directory",
            "description": "List directory entries (depth 1-3).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string" },
                    "depth": { "type": "integer", "minimum": 1, "maximum": 3 },
                    "includeHidden": { "type": "boolean" },
                    "offset": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 2000 }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                return error_result(e.message, Some(e.code));
            }
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or(".").to_string();
            let depth = args.get("depth").and_then(|v| v.as_u64()).unwrap_or(1).clamp(1, 3) as usize;
            let include_hidden = args.get("includeHidden").and_then(|v| v.as_bool()).unwrap_or(false);
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let default_limit = ctx.config.snapshot().max_directory_entries;
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(default_limit)
                .clamp(1, 2000);
            let cfg = ctx.config.clone();
            match tokio::task::spawn_blocking(move || {
                let dir = cfg.resolve_allowed_path(&raw, true, "read")?;
                Ok::<_, crate::core::config::ConfigError>((
                    dir.clone(),
                    walk_dir_entries(&cfg, &dir, depth, include_hidden, offset, limit),
                ))
            })
            .await
            {
                Ok(Ok((dir, (entries, truncated, unreadable)))) => {
                    let mut payload = json!({
                        "root": dir.display().to_string(),
                        "offset": offset,
                        "limit": limit,
                        "count": entries.len(),
                        "truncated": truncated,
                        "hasMore": truncated,
                        "nextOffset": if truncated { json!(offset + entries.len()) } else { Value::Null },
                        "entries": entries,
                    });
                    if !unreadable.is_empty() {
                        payload["unreadableDirs"] = json!(unreadable);
                        payload["warnings"] = json!([format!("Skipped {} unreadable subdirectory(s).", unreadable.len())]);
                    }
                    ok_result(payload.to_string(), Some(payload))
                }
                Ok(Err(e)) => error_result(e.to_string(), Some("PATH_DENIED")),
                Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
            }
        })
    }
}

struct ReadFileTool;
impl ToolHandler for ReadFileTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "read_file",
            "title": "Read file",
            "description": "Read text, auto-extract docx/xlsx/pptx/zip, or raw base64; supports batch paths[] and line ranges.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "minLength": 1 },
                    "paths": { "type": "array", "minItems": 1, "maxItems": 20, "items": { "type": "string", "minLength": 1 } },
                    "encoding": { "type": "string", "enum": ["utf8", "base64"] },
                    "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 },
                    "offset": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 2000 },
                    "byteOffset": { "type": "integer", "minimum": 0 },
                    "startLine": { "type": "integer", "minimum": 1 },
                    "endLine": { "type": "integer", "minimum": 1 },
                    "maxLines": { "type": "integer", "minimum": 1, "maximum": 2000 },
                    "withLineNumbers": { "type": "boolean" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                return error_result(e.message, Some(e.code));
            }
            let has_path = args.get("path").is_some();
            let has_paths = args.get("paths").is_some();
            if has_path == has_paths {
                return error_result("Specify exactly one of path or paths.", Some("INVALID_ARGUMENTS"));
            }
            if has_paths {
                let Some(arr) = args.get("paths").and_then(|v| v.as_array()) else {
                    return error_result("paths must be an array.", Some("INVALID_ARGUMENTS"));
                };
                if arr.is_empty() || arr.len() > 20 {
                    return error_result("paths must contain 1 to 20 valid paths.", Some("INVALID_ARGUMENTS"));
                }
                let arr_owned = arr.clone();
                let cfg = ctx.config.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let mut results: Vec<Value> = (0..arr_owned.len())
                        .map(|i| json!({ "index": i, "ok": false, "code": "BATCH_LIMIT" }))
                        .collect();
                    let render = |res: &[Value]| {
                        let payload = json!({
                            "results": res,
                            "responseLimitBytes": MAX_BATCH_READ_RESPONSE_BYTES,
                            "responseLimitScope": "tool_result_json",
                        });
                        ok_result(payload.to_string(), Some(payload))
                    };
                    let rendered_len = |res: &[Value]| -> usize {
                        let payload = json!({
                            "results": res,
                            "responseLimitBytes": MAX_BATCH_READ_RESPONSE_BYTES,
                            "responseLimitScope": "tool_result_json",
                        });
                        let text_len = json_byte_len(&payload).unwrap_or(0) as usize;
                        // Conservative check via exact tool_result_json serialization without cloning payload text twice.
                        let envelope = json!({
                            "content": [{ "type": "text", "text": payload.to_string() }],
                            "structuredContent": payload,
                        });
                        json_byte_len(&envelope).map(|v| v as usize).unwrap_or(text_len)
                    };
                    for (index, item) in arr_owned.iter().enumerate() {
                        let Some(p) = item.as_str().filter(|s| !s.is_empty() && s.len() <= 4096) else {
                            results[index] = json!({ "index": index, "ok": false, "code": "READ_FAILED" });
                            continue;
                        };
                        let mut sub = args.clone();
                        if let Some(m) = sub.as_object_mut() {
                            m.remove("paths");
                            m.insert("path".into(), json!(p));
                        }
                        match read_single_file(&cfg, &sub, true) {
                            Ok((original, maybe_raw)) => {
                                results[index] = json!({ "index": index, "ok": true, "file": original, "limitedByBatchBudget": false });
                                if rendered_len(&results) <= MAX_BATCH_READ_RESPONSE_BYTES {
                                    continue;
                                }
                                let Some(raw_bytes) = maybe_raw else {
                                    results[index] = json!({ "index": index, "ok": false, "code": "BATCH_LIMIT", "reason": "USE_SMALLER_RANGE_OR_BYTE_OFFSET" });
                                    continue;
                                };
                                let encoded = original.get("encoding").and_then(|v| v.as_str()) == Some("base64");
                                let base_off = original.get("byteOffset").and_then(|v| v.as_u64()).unwrap_or(0);
                                let total_sz = original.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                                let make_partial = |len: usize| {
                                    let mut end = len.min(raw_bytes.len());
                                    if !encoded {
                                        while end > 0 && end < raw_bytes.len() && (raw_bytes[end] & 0xc0) == 0x80 {
                                            end -= 1;
                                        }
                                    }
                                    let next_off = base_off + end as u64;
                                    let eof = next_off >= total_sz;
                                    let mut fobj = original.clone();
                                    if let Some(m) = fobj.as_object_mut() {
                                        let txt = if encoded {
                                            B64.encode(&raw_bytes[..end])
                                        } else {
                                            String::from_utf8_lossy(&raw_bytes[..end]).into_owned()
                                        };
                                        m.insert("content".into(), json!(txt));
                                        m.insert("bytesRead".into(), json!(end));
                                        m.insert("nextOffset".into(), json!(next_off));
                                        m.insert("eof".into(), json!(eof));
                                        m.insert("truncated".into(), json!(!eof));
                                    }
                                    json!({ "index": index, "ok": true, "file": fobj, "limitedByBatchBudget": end < raw_bytes.len() })
                                };
                                let mut low = 0usize;
                                let mut high = raw_bytes.len();
                                while low < high {
                                    let mid = (low + high).div_ceil(2);
                                    results[index] = make_partial(mid);
                                    if rendered_len(&results) <= MAX_BATCH_READ_RESPONSE_BYTES {
                                        low = mid;
                                    } else {
                                        high = mid - 1;
                                    }
                                }
                                if low == 0 {
                                    results[index] = json!({ "index": index, "ok": false, "code": "BATCH_LIMIT" });
                                } else {
                                    results[index] = make_partial(low);
                                }
                            }
                            Err((_, "BATCH_UTF8_INVALID")) => {
                                results[index] = json!({
                                    "index": index,
                                    "ok": false,
                                    "code": "UTF8_BYTES_INVALID",
                                    "retryEncoding": "base64",
                                    "byteOffset": args.get("byteOffset").and_then(|v| v.as_u64()).unwrap_or(0),
                                });
                            }
                            Err(_) => {
                                results[index] = json!({ "index": index, "ok": false, "code": "READ_FAILED" });
                            }
                        }
                    }
                    render(&results)
                })
                .await;
                return match res {
                    Ok(v) => v,
                    Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
                };
            }

            let cfg = ctx.config.clone();
            match tokio::task::spawn_blocking(move || read_single_file(&cfg, &args, false)).await {
                Ok(Ok((payload, _))) => {
                    let text = payload.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    ok_result(text, Some(payload))
                }
                Ok(Err((msg, code))) => error_result(msg, Some(code)),
                Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
            }
        })
    }
}

struct WriteFileTool;
impl ToolHandler for WriteFileTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "write_file",
            "title": "Write file",
            "description": "Write/append UTF-8 or base64 file; returns sha256.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": false, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string", "minLength": 1 },
                    "content": { "type": "string" },
                    "encoding": { "type": "string", "enum": ["utf8", "base64"] },
                    "mode": { "type": "string", "enum": ["create", "overwrite", "append"] },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let pin = args.get("control_pin").and_then(|v| v.as_str());
            let allow = ctx.config.snapshot().allow_writes;
            if let Err(e) = ctx.auth.require_capability("ALLOW_WRITES", allow, pin, &ctx.auth_ctx) {
                return error_result(e.message, Some(e.code));
            }
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                return error_result("path is required.", Some("INVALID_ARGUMENTS"));
            };
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("overwrite");
            let encoding = args.get("encoding").and_then(|v| v.as_str()).unwrap_or("utf8");
            let content = args.get("content").and_then(|v| v.as_str()).unwrap_or("");
            let file_path = match ctx.config.resolve_allowed_path(raw_path, false, "write") {
                Ok(p) => p,
                Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
            };
            if let Some(parent) = file_path.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                return error_result(e.to_string(), Some("INTERNAL_ERROR"));
            }
            let bytes = if encoding == "base64" {
                let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
                match B64.decode(compact) {
                    Ok(b) => b,
                    Err(e) => return error_result(format!("Invalid base64: {e}"), Some("INVALID_ARGUMENTS")),
                }
            } else {
                content.as_bytes().to_vec()
            };
            let write_res = match mode {
                "append" => OpenOptions::new().create(true).append(true).open(&file_path).and_then(|mut f| f.write_all(&bytes)),
                "create" => OpenOptions::new().create_new(true).write(true).open(&file_path).and_then(|mut f| f.write_all(&bytes)),
                _ => fs::write(&file_path, &bytes),
            };
            if let Err(e) = write_res {
                return error_result(e.to_string(), Some("INTERNAL_ERROR"));
            }
            let total_size = fs::metadata(&file_path).map(|m| m.len()).unwrap_or(bytes.len() as u64);
            let payload = json!({
                "path": file_path.display().to_string(),
                "mode": mode,
                "encoding": encoding,
                "bytesWritten": bytes.len(),
                "totalSize": total_size,
                "sha256": sha256_hex(&bytes),
            });
            ok_result(payload.to_string(), Some(payload))
        })
    }
}

struct EditFileTool;
impl ToolHandler for EditFileTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "edit_file",
            "title": "Edit file (partial replace)",
            "description": "Edit UTF-8 file by old_string/new_string, edits[], or startLine/endLine/content.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": false, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "minLength": 1 },
                    "old_string": { "type": "string" },
                    "new_string": { "type": "string" },
                    "replace_all": { "type": "boolean" },
                    "expected_replacements": { "type": "integer", "minimum": 1 },
                    "edits": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 50,
                        "items": {
                            "type": "object",
                            "required": ["old_string", "new_string"],
                            "additionalProperties": false,
                            "properties": {
                                "old_string": { "type": "string", "minLength": 1 },
                                "new_string": { "type": "string" },
                                "replace_all": { "type": "boolean" },
                                "expected_replacements": { "type": "integer", "minimum": 1 }
                            }
                        }
                    },
                    "startLine": { "type": "integer", "minimum": 1 },
                    "endLine": { "type": "integer", "minimum": 0 },
                    "content": { "type": "string" },
                    "dryRun": { "type": "boolean" },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let pin = args.get("control_pin").and_then(|v| v.as_str());
            let allow = ctx.config.snapshot().allow_writes;
            if let Err(e) = ctx.auth.require_capability("ALLOW_WRITES", allow, pin, &ctx.auth_ctx) {
                return error_result(e.message, Some(e.code));
            }
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                return error_result("path is required.", Some("INVALID_ARGUMENTS"));
            };
            let file_path = match ctx.config.resolve_allowed_path(raw_path, true, "write") {
                Ok(p) => p,
                Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
            };
            let meta = match fs::metadata(&file_path) {
                Ok(m) if m.is_file() => m,
                _ => return error_result("Target is not a regular file.", Some("INVALID_ARGUMENTS")),
            };
            if meta.len() > MAX_LINE_READ_FILE_BYTES {
                return error_result("File exceeds edit_file size limit.", Some("INVALID_ARGUMENTS"));
            }

            let has_single = args.get("old_string").is_some()
                || args.get("new_string").is_some()
                || args.get("replace_all").is_some()
                || args.get("expected_replacements").is_some();
            let has_edits = args.get("edits").is_some();
            let has_line = args.get("startLine").is_some()
                || args.get("endLine").is_some()
                || args.get("content").is_some();
            if (has_single as u8 + has_edits as u8 + has_line as u8) != 1 {
                return error_result(
                    "Use exactly one of old_string/new_string, edits[], or startLine/content.",
                    Some("INVALID_ARGUMENTS"),
                );
            }
            let original = match fs::read_to_string(&file_path) {
                Ok(s) => s,
                Err(e) => return error_result(e.to_string(), Some("INVALID_ARGUMENTS")),
            };
            let eol = detect_eol(&original);
            let lines_before = if original.is_empty() { 0 } else { original.replace("\r\n", "\n").split('\n').count() };
            let mut updated = original.clone();
            let mut replacements = 0usize;
            let mut edits_applied = 0usize;

            if has_line {
                let Some(start_line) = args.get("startLine").and_then(|v| v.as_u64()).map(|n| n as usize) else {
                    return error_result("startLine is required for line mode.", Some("INVALID_ARGUMENTS"));
                };
                let Some(rep_raw) = args.get("content").and_then(|v| v.as_str()) else {
                    return error_result("content is required for line mode.", Some("INVALID_ARGUMENTS"));
                };
                let norm = original.replace("\r\n", "\n");
                let had_trailing = norm.ends_with('\n');
                let mut lines: Vec<String> = if norm.is_empty() {
                    Vec::new()
                } else {
                    norm.split('\n').map(ToOwned::to_owned).collect()
                };
                if had_trailing {
                    lines.pop();
                }
                let end_line = args.get("endLine").and_then(|v| v.as_u64()).map(|n| n as usize).unwrap_or(start_line);
                if start_line < 1 || start_line > lines.len() + 1 || end_line + 1 < start_line || end_line > lines.len() {
                    return error_result("startLine/endLine out of range.", Some("INVALID_ARGUMENTS"));
                }
                let rep_norm = rep_raw.replace("\r\n", "\n");
                let mut rep_lines: Vec<String> = if rep_norm.is_empty() {
                    Vec::new()
                } else {
                    rep_norm.split('\n').map(ToOwned::to_owned).collect()
                };
                if !rep_lines.is_empty() && rep_norm.ends_with('\n') {
                    rep_lines.pop();
                }
                let del_end = if end_line >= start_line { end_line } else { start_line - 1 };
                lines.splice(start_line - 1..del_end, rep_lines);
                updated = if lines.is_empty() {
                    String::new()
                } else {
                    format!("{}{}", lines.join(eol), if had_trailing { eol } else { "" })
                };
                replacements = 1;
                edits_applied = 1;
            } else {
                let edit_list: Vec<Value> = if has_edits {
                    args.get("edits").and_then(|v| v.as_array()).cloned().unwrap_or_default()
                } else {
                    vec![json!({
                        "old_string": args.get("old_string").and_then(|v| v.as_str()).unwrap_or(""),
                        "new_string": args.get("new_string").and_then(|v| v.as_str()).unwrap_or(""),
                        "replace_all": args.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false),
                        "expected_replacements": args.get("expected_replacements"),
                    })]
                };
                if edit_list.is_empty() {
                    return error_result("Provide at least one edit.", Some("INVALID_ARGUMENTS"));
                }
                for (i, item) in edit_list.iter().enumerate() {
                    let old_s = item.get("old_string").and_then(|v| v.as_str()).unwrap_or("");
                    if old_s.is_empty() {
                        return error_result(format!("Edit #{} has an empty old_string.", i + 1), Some("INVALID_ARGUMENTS"));
                    }
                    let new_s = item.get("new_string").and_then(|v| v.as_str()).unwrap_or("");
                    let replace_all = item.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
                    let expected = item.get("expected_replacements").and_then(|v| v.as_u64()).map(|n| n as usize);
                    let needle = normalize_eol(old_s, eol);
                    let rep = normalize_eol(new_s, eol);
                    let count = updated.matches(&needle).count();
                    if count == 0 {
                        return error_result(format!("Edit #{}: old_string not found.", i + 1), Some("NOT_FOUND"));
                    }
                    if let Some(exp) = expected && count != exp {
                        return error_result(format!("Edit #{}: expected {exp} occurrence(s), found {count}.", i + 1), Some("INVALID_ARGUMENTS"));
                    }
                    if !replace_all && expected.is_none() && count > 1 {
                        return error_result(format!("Edit #{}: matched {count} times; provide more context or set replace_all: true.", i + 1), Some("INVALID_ARGUMENTS"));
                    }
                    updated = if replace_all || expected.is_some_and(|e| e > 1) {
                        updated.replace(&needle, &rep)
                    } else {
                        updated.replacen(&needle, &rep, 1)
                    };
                    replacements += count;
                    edits_applied += 1;
                }
            }

            let dry_run = args.get("dryRun").and_then(|v| v.as_bool()).unwrap_or(false);
            if !dry_run && let Err(e) = fs::write(&file_path, &updated) {
                return error_result(e.to_string(), Some("INTERNAL_ERROR"));
            }
            let lines_after = if updated.is_empty() { 0 } else { updated.replace("\r\n", "\n").split('\n').count() };
            let diff = build_compact_diff(&original, &updated, &file_path.display().to_string());
            let payload = json!({
                "ok": true,
                "path": file_path.display().to_string(),
                "dryRun": dry_run,
                "editsApplied": edits_applied,
                "replacements": replacements,
                "totalLinesBefore": lines_before,
                "totalLinesAfter": lines_after,
                "diff": diff,
            });
            let text = if diff.is_empty() { payload.to_string() } else { diff };
            ok_result(text, Some(payload))
        })
    }
}

struct ApplyPatchTool;
impl ToolHandler for ApplyPatchTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "apply_patch",
            "title": "Apply patch",
            "description": "Apply Codex '*** Begin Patch' or standard unified diff atomically.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": false, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["patch"],
                "properties": {
                    "patch": { "type": "string", "minLength": 1 },
                    "cwd": { "type": "string" },
                    "dryRun": { "type": "boolean" },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let pin = args.get("control_pin").and_then(|v| v.as_str());
            let allow = ctx.config.snapshot().allow_writes;
            if let Err(e) = ctx.auth.require_capability("ALLOW_WRITES", allow, pin, &ctx.auth_ctx) {
                return error_result(e.message, Some(e.code));
            }
            let Some(patch_text) = args.get("patch").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                return error_result("patch is required.", Some("INVALID_ARGUMENTS"));
            };
            let cwd = args.get("cwd").and_then(|v| v.as_str());
            let dry_run = args.get("dryRun").and_then(|v| v.as_bool()).unwrap_or(false);
            match apply_patch_operations(patch_text, cwd, dry_run, |cand, must_exist| {
                ctx.config.resolve_allowed_path(cand, must_exist, "write")
            }) {
                Ok(res) => {
                    let payload = serde_json::to_value(res).unwrap_or_else(|_| json!({}));
                    ok_result(payload.to_string(), Some(payload))
                }
                Err(msg) => error_result(msg, Some("INVALID_ARGUMENTS")),
            }
        })
    }
}

struct TransferFileTool;
impl ToolHandler for TransferFileTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "transfer_file",
            "title": "Transfer and manage files",
            "description": "Stat, chunk I/O, copy/move, delete, or download/upload URL; returns sha256 hashes.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["action", "path"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["stat", "read_chunk", "write_chunk", "copy", "move", "delete", "download_url", "upload_url"]
                    },
                    "path": { "type": "string", "minLength": 1 },
                    "destination": { "type": "string", "minLength": 1 },
                    "url": { "type": "string", "minLength": 1 },
                    "offset": { "type": "integer", "minimum": 0 },
                    "length": { "type": "integer", "minimum": 1, "maximum": MAX_TRANSFER_CHUNK_BYTES },
                    "dataBase64": { "type": "string" },
                    "truncate": { "type": "boolean" },
                    "overwrite": { "type": "boolean" },
                    "recursive": { "type": "boolean" },
                    "includeSha256": { "type": "boolean" },
                    "method": { "type": "string", "enum": ["PUT", "POST"] },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let pin = args.get("control_pin").and_then(|v| v.as_str());
            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                return error_result("path is required.", Some("INVALID_ARGUMENTS"));
            };

            if matches!(action, "stat" | "read_chunk") {
                if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                    return error_result(e.message, Some(e.code));
                }
            } else {
                let allow = ctx.config.snapshot().allow_writes;
                if let Err(e) = ctx.auth.require_capability("ALLOW_WRITES", allow, pin, &ctx.auth_ctx) {
                    return error_result(e.message, Some(e.code));
                }
            }

            match action {
                "stat" => {
                    let p = match ctx.config.resolve_allowed_path(raw_path, true, "read") {
                        Ok(p) => p,
                        Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
                    };
                    let meta = match fs::metadata(&p) {
                        Ok(m) => m,
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    let sha = if meta.is_file() && args.get("includeSha256").and_then(|v| v.as_bool()).unwrap_or(false) {
                        sha256_file(&p).ok()
                    } else {
                        None
                    };
                    let mut payload = json!({
                        "ok": true,
                        "path": p.display().to_string(),
                        "type": if meta.is_dir() { "directory" } else if meta.is_file() { "file" } else { "other" },
                        "size": meta.len(),
                    });
                    if let Some(h) = sha {
                        payload["sha256"] = json!(h);
                    }
                    ok_result(payload.to_string(), Some(payload))
                }
                "read_chunk" => {
                    let p = match ctx.config.resolve_allowed_path(raw_path, true, "read") {
                        Ok(p) => p,
                        Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
                    };
                    let meta = match fs::metadata(&p) {
                        Ok(m) if m.is_file() => m,
                        _ => return error_result("Target is not a regular file.", Some("INVALID_ARGUMENTS")),
                    };
                    let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
                    let length = args.get("length").and_then(|v| v.as_u64()).unwrap_or(MAX_TRANSFER_CHUNK_BYTES as u64).clamp(1, MAX_TRANSFER_CHUNK_BYTES as u64) as usize;
                    let mut f = match File::open(&p) {
                        Ok(f) => f,
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    if let Err(e) = f.seek(SeekFrom::Start(offset)) {
                        return error_result(e.to_string(), Some("INTERNAL_ERROR"));
                    }
                    let mut buf = vec![0u8; length];
                    let n = match f.read(&mut buf) {
                        Ok(n) => n,
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    buf.truncate(n);
                    let next_offset = offset + n as u64;
                    let payload = json!({
                        "ok": true,
                        "path": p.display().to_string(),
                        "offset": offset,
                        "bytesRead": n,
                        "totalSize": meta.len(),
                        "nextOffset": next_offset,
                        "eof": next_offset >= meta.len(),
                        "chunkSha256": sha256_hex(&buf),
                        "dataBase64": B64.encode(&buf),
                    });
                    ok_result(payload.to_string(), Some(payload))
                }
                "write_chunk" => {
                    let p = match ctx.config.resolve_allowed_path(raw_path, false, "write") {
                        Ok(p) => p,
                        Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
                    };
                    if let Some(parent) = p.parent()
                        && let Err(e) = fs::create_dir_all(parent)
                    {
                        return error_result(e.to_string(), Some("INTERNAL_ERROR"));
                    }
                    let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
                    let truncate = args.get("truncate").and_then(|v| v.as_bool()).unwrap_or(false);
                    let data_b64 = args.get("dataBase64").and_then(|v| v.as_str()).unwrap_or("");
                    let compact: String = data_b64.chars().filter(|c| !c.is_whitespace()).collect();
                    let buf = match B64.decode(compact) {
                        Ok(b) => b,
                        Err(e) => return error_result(format!("Invalid dataBase64: {e}"), Some("INVALID_ARGUMENTS")),
                    };
                    let mut opts = OpenOptions::new();
                    opts.create(true).write(true).read(true);
                    if truncate {
                        opts.truncate(true);
                    }
                    let mut f = match opts.open(&p) {
                        Ok(f) => f,
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    if let Err(e) = f.seek(SeekFrom::Start(offset)).and_then(|_| f.write_all(&buf)) {
                        return error_result(e.to_string(), Some("INTERNAL_ERROR"));
                    }
                    let total_size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    let payload = json!({
                        "ok": true,
                        "path": p.display().to_string(),
                        "offset": offset,
                        "bytesWritten": buf.len(),
                        "totalSize": total_size,
                        "chunkSha256": sha256_hex(&buf),
                        "fileSha256": sha256_file(&p).ok(),
                    });
                    ok_result(payload.to_string(), Some(payload))
                }
                "copy" | "move" => {
                    let Some(dest_raw) = args.get("destination").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                        return error_result("destination is required.", Some("INVALID_ARGUMENTS"));
                    };
                    let src = match ctx.config.resolve_allowed_path(raw_path, true, if action == "copy" { "read" } else { "write" }) {
                        Ok(p) => p,
                        Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
                    };
                    let dest = match ctx.config.resolve_allowed_path(dest_raw, false, "write") {
                        Ok(p) => p,
                        Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
                    };
                    let overwrite = args.get("overwrite").and_then(|v| v.as_bool()).unwrap_or(false);
                    if dest.exists() && !overwrite {
                        return error_result("Destination already exists; set overwrite: true to replace.", Some("INVALID_ARGUMENTS"));
                    }
                    if let Some(parent) = dest.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let res = if action == "copy" {
                        fs::copy(&src, &dest).map(|_| ())
                    } else if fs::rename(&src, &dest).is_ok() {
                        Ok(())
                    } else {
                        fs::copy(&src, &dest).and_then(|_| fs::remove_file(&src))
                    };
                    if let Err(e) = res {
                        return error_result(e.to_string(), Some("INTERNAL_ERROR"));
                    }
                    let payload = json!({
                        "ok": true,
                        "action": action,
                        "source": src.display().to_string(),
                        "destination": dest.display().to_string(),
                        "sha256": if dest.is_file() { sha256_file(&dest).ok() } else { None },
                    });
                    ok_result(payload.to_string(), Some(payload))
                }
                "delete" => {
                    let p = match ctx.config.resolve_allowed_path(raw_path, true, "write") {
                        Ok(p) => p,
                        Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
                    };
                    if is_protected_root_or_home(&p) {
                        return error_result("Refusing to delete protected root or home directory.", Some("PATH_DENIED"));
                    }
                    let recursive = args.get("recursive").and_then(|v| v.as_bool()).unwrap_or(false);
                    let res = if p.is_dir() {
                        if recursive { fs::remove_dir_all(&p) } else { fs::remove_dir(&p) }
                    } else {
                        fs::remove_file(&p)
                    };
                    if let Err(e) = res {
                        return error_result(e.to_string(), Some("INTERNAL_ERROR"));
                    }
                    let payload = json!({ "ok": true, "deleted": p.display().to_string() });
                    ok_result(payload.to_string(), Some(payload))
                }
                "download_url" => {
                    let Some(url_str) = args.get("url").and_then(|v| v.as_str()).filter(|s| s.starts_with("http://") || s.starts_with("https://")) else {
                        return error_result("Valid http(s) url is required.", Some("INVALID_ARGUMENTS"));
                    };
                    let dest = match ctx.config.resolve_allowed_path(raw_path, false, "write") {
                        Ok(p) => p,
                        Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
                    };
                    let client = match reqwest::Client::builder().timeout(Duration::from_secs(60)).build() {
                        Ok(c) => c,
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    let resp = match client.get(url_str).send().await {
                        Ok(r) if r.status().is_success() => r,
                        Ok(r) => return error_result(format!("HTTP {}", r.status()), Some("INTERNAL_ERROR")),
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    if resp.content_length().is_some_and(|l| l > MAX_URL_TRANSFER_BYTES) {
                        return error_result("Remote file exceeds 64 MiB download limit.", Some("INVALID_ARGUMENTS"));
                    }
                    let bytes = match resp.bytes().await {
                        Ok(b) if b.len() as u64 <= MAX_URL_TRANSFER_BYTES => b,
                        Ok(_) => return error_result("Remote file exceeds 64 MiB download limit.", Some("INVALID_ARGUMENTS")),
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    if let Some(parent) = dest.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if let Err(e) = fs::write(&dest, &bytes) {
                        return error_result(e.to_string(), Some("INTERNAL_ERROR"));
                    }
                    let payload = json!({
                        "ok": true,
                        "path": dest.display().to_string(),
                        "bytesWritten": bytes.len(),
                        "sha256": sha256_hex(&bytes),
                    });
                    ok_result(payload.to_string(), Some(payload))
                }
                "upload_url" => {
                    let Some(url_str) = args.get("url").and_then(|v| v.as_str()).filter(|s| s.starts_with("http://") || s.starts_with("https://")) else {
                        return error_result("Valid http(s) url is required.", Some("INVALID_ARGUMENTS"));
                    };
                    let src = match ctx.config.resolve_allowed_path(raw_path, true, "read") {
                        Ok(p) => p,
                        Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
                    };
                    let bytes = match fs::read(&src) {
                        Ok(b) if b.len() as u64 <= MAX_URL_TRANSFER_BYTES => b,
                        Ok(_) => return error_result("Local file exceeds 64 MiB upload limit.", Some("INVALID_ARGUMENTS")),
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    let client = match reqwest::Client::builder().timeout(Duration::from_secs(60)).build() {
                        Ok(c) => c,
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    let method = args.get("method").and_then(|v| v.as_str()).unwrap_or("PUT");
                    let req = if method == "POST" { client.post(url_str) } else { client.put(url_str) };
                    let resp = match req.body(bytes.clone()).send().await {
                        Ok(r) => r,
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    let payload = json!({
                        "ok": resp.status().is_success(),
                        "status": resp.status().as_u16(),
                        "path": src.display().to_string(),
                        "bytesUploaded": bytes.len(),
                        "sha256": sha256_hex(&bytes),
                    });
                    ok_result(payload.to_string(), Some(payload))
                }
                _ => error_result(format!("Unsupported transfer_file action: {action}"), Some("INVALID_ARGUMENTS")),
            }
        })
    }
}

pub fn build_filesystem_tools() -> Vec<Arc<dyn ToolHandler>> {
    vec![
        Arc::new(ListDirectoryTool),
        Arc::new(ReadFileTool),
        Arc::new(WriteFileTool),
        Arc::new(EditFileTool),
        Arc::new(ApplyPatchTool),
        Arc::new(TransferFileTool),
    ]
}
