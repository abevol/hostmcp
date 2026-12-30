use crate::core::config::{assert_public_child_name, ConfigState, RuntimeConfig};
use crate::core::workspace_index::read_dir_fast;
use crate::mcp::protocol::{encode_ok_json_result, encode_ok_text_and_struct, error_result, ok_result};
use crate::tools::patch::apply_patch_operations;
use crate::tools::{ToolContext, ToolFuture, ToolHandler, ToolOutput, ToolRawFuture};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, OnceLock};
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
    if memchr::memmem::find(text.as_bytes(), b"\r\n").is_some() {
        "\r\n"
    } else {
        "\n"
    }
}

fn normalize_eol<'a>(text: &'a str, eol: &str) -> Cow<'a, str> {
    let has_crlf = memchr::memmem::find(text.as_bytes(), b"\r\n").is_some();
    if eol == "\n" {
        if has_crlf {
            Cow::Owned(text.replace("\r\n", "\n"))
        } else {
            Cow::Borrowed(text)
        }
    } else if has_crlf {
        let lf = text.replace("\r\n", "\n");
        Cow::Owned(lf.replace('\n', "\r\n"))
    } else if memchr::memchr(b'\n', text.as_bytes()).is_some() {
        Cow::Owned(text.replace('\n', "\r\n"))
    } else {
        Cow::Borrowed(text)
    }
}

fn count_lines_fast(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    memchr::memchr_iter(b'\n', text.as_bytes()).count() + 1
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
    if memchr::memchr(0, head).is_some() {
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

fn json_escaped_extra_len(raw: &[u8]) -> usize {
    let mut extra = 0usize;
    for &b in raw {
        match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => extra += 1,
            0x00..=0x1f => extra += 5,
            _ => {}
        }
    }
    extra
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
    // Fast path: if root is already covered by a warm WorkspaceIndex and hidden files aren't requested.
    if !include_hidden
        && let Some((root_idx, rel_prefix)) = config.workspace_index().find_covering_root(root)
        && !root_idx.needs_rebuild.load(std::sync::atomic::Ordering::Acquire)
    {
        let mut items = root_idx.list_direct_and_sub(&rel_prefix, max_depth, false);
        items.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let truncated = items.len() > offset + limit;
        let out: Vec<Value> = items
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|e| {
                let rel = if rel_prefix.is_empty() {
                    e.rel_path.as_str()
                } else {
                    e.rel_path
                        .strip_prefix(&rel_prefix)
                        .and_then(|s| s.strip_prefix('/'))
                        .unwrap_or(&e.rel_path)
                };
                json!({
                    "name": e.name(),
                    "path": rel,
                    "type": if e.is_dir { "directory" } else { "file" },
                    "size": e.size,
                })
            })
            .collect();
        // Only trust index fast path if index actually covers non-empty skipped dirs or regular dirs.
        if !out.is_empty() {
            return (out, truncated, Vec::new());
        }
    }

    let (initial_in_browser, needs_full_lexical) =
        crate::core::config::root_needs_full_lexical_check(&st, root);
    let mut entries = Vec::new();
    let mut unreadable = Vec::new();
    let mut seen = 0usize;
    let mut truncated = false;

    #[allow(clippy::too_many_arguments)]
    fn recurse(
        st: &ConfigState,
        dir: &Path,
        root: &Path,
        rel_dir: &str,
        depth: usize,
        max_depth: usize,
        include_hidden: bool,
        in_browser: bool,
        check_home: bool,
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
        let mut items = read_dir_fast(dir);
        if items.is_empty() && fs::read_dir(dir).is_err() {
            unreadable.push(dir.display().to_string());
            return;
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, is_dir, is_symlink, size, _mtime_ms, _ctime_ms) in items {
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            let (guard_res, next_browser) =
                assert_public_child_name(st, &name, is_dir, in_browser, check_home);
            if guard_res.is_err() {
                continue;
            }
            let item = dir.join(&name);
            if is_symlink {
                let real = crate::core::config::canonicalize_existing_prefix(&item);
                if RuntimeConfig::assert_public_path_lexical(st, &real).is_err() {
                    continue;
                }
            }
            if check_home && RuntimeConfig::assert_public_path_lexical(st, &item).is_err() {
                continue;
            }
            let kind = if is_symlink {
                "symlink"
            } else if is_dir {
                "directory"
            } else {
                "file"
            };
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            if *seen >= offset {
                if out.len() >= limit {
                    *truncated = true;
                    return;
                }
                let _ = root;
                out.push(json!({
                    "name": name,
                    "path": rel,
                    "type": kind,
                    "size": if is_dir { 0 } else { size },
                }));
            }
            *seen += 1;
            if is_dir && !is_symlink && depth < max_depth {
                recurse(
                    st,
                    &item,
                    root,
                    &rel,
                    depth + 1,
                    max_depth,
                    include_hidden,
                    next_browser,
                    check_home,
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
        &st,
        root,
        root,
        "",
        1,
        max_depth,
        include_hidden,
        initial_in_browser,
        needs_full_lexical,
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

fn extract_line_range(raw: &str, start_1: usize, requested_end: Option<usize>, max_lines: usize, with_nums: bool) -> (String, usize, usize, bool) {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return (String::new(), 0, start_1.saturating_sub(1), false);
    }
    let end_lim = requested_end
        .map(|e| e.min(start_1.saturating_add(max_lines).saturating_sub(1)))
        .unwrap_or_else(|| start_1.saturating_add(max_lines).saturating_sub(1));

    let mut content = String::new();
    let mut itoa_buf = itoa::Buffer::new();
    let mut line_no = 1usize;
    let mut line_start = 0usize;
    let mut selected_count = 0usize;
    let mut total_lines = 0usize;

    for nl_pos in memchr::memchr_iter(b'\n', bytes) {
        total_lines = line_no;
        if line_no >= start_1 && line_no <= end_lim && selected_count < max_lines {
            let mut end_idx = nl_pos;
            if end_idx > line_start && bytes[end_idx - 1] == b'\r' {
                end_idx -= 1;
            }
            if selected_count > 0 {
                content.push('\n');
            }
            if with_nums {
                content.push_str(itoa_buf.format(line_no));
                content.push_str(": ");
            }
            content.push_str(&raw[line_start..end_idx]);
            selected_count += 1;
        }
        line_start = nl_pos + 1;
        line_no += 1;
    }

    // Handle trailing segment after last '\n' if non-empty.
    if line_start < bytes.len() {
        total_lines = line_no;
        if line_no >= start_1 && line_no <= end_lim && selected_count < max_lines {
            let mut end_idx = bytes.len();
            if end_idx > line_start && bytes[end_idx - 1] == b'\r' {
                end_idx -= 1;
            }
            if selected_count > 0 {
                content.push('\n');
            }
            if with_nums {
                content.push_str(itoa_buf.format(line_no));
                content.push_str(": ");
            }
            content.push_str(&raw[line_start..end_idx]);
            selected_count += 1;
        }
    }

    let end_1 = if selected_count == 0 {
        start_1 - 1
    } else {
        start_1 - 1 + selected_count
    };
    let truncated = end_1 < total_lines;
    (content, total_lines, end_1, truncated)
}

type ParsedRanges = Result<Option<Vec<(usize, usize)>>, (String, &'static str)>;

fn parse_ranges(raw: Option<&Value>) -> ParsedRanges {
    let Some(val) = raw else { return Ok(None) };
    let Some(arr) = val.as_array() else {
        return Err(("ranges must be an array of [startLine, endLine] pairs.".into(), "INVALID_ARGUMENTS"));
    };
    if arr.is_empty() || arr.len() > 20 {
        return Err(("ranges must contain 1 to 20 [startLine, endLine] pairs.".into(), "INVALID_ARGUMENTS"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let Some(pair) = item.as_array().filter(|a| a.len() == 2) else {
            return Err((format!("ranges[{i}] must be [startLine, endLine]."), "INVALID_ARGUMENTS"));
        };
        let (Some(s), Some(e)) = (pair[0].as_u64(), pair[1].as_u64()) else {
            return Err((format!("ranges[{i}] elements must be positive integers."), "INVALID_ARGUMENTS"));
        };
        if s < 1 || e < s {
            return Err((format!("ranges[{i}] must satisfy 1 <= startLine <= endLine."), "INVALID_ARGUMENTS"));
        }
        out.push((s as usize, e as usize));
    }
    Ok(Some(out))
}

fn build_edit_not_found_hint(haystack: &str, old_s: &str, file_eol: &str) -> (String, Vec<Value>) {
    let mut hints = Vec::new();
    let old_has_crlf = old_s.contains("\r\n");
    let old_has_lf_only = !old_has_crlf && old_s.contains('\n');
    if (old_has_crlf && file_eol == "\n") || (old_has_lf_only && file_eol == "\r\n") {
        hints.push(format!(
            "EOL mismatch: file uses {}.",
            if file_eol == "\r\n" { "CRLF" } else { "LF" }
        ));
    }
    let anchor_raw = old_s.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let anchor_trim = anchor_raw.trim().to_ascii_lowercase();
    let anchor_tabs = anchor_raw.starts_with('\t');
    let anchor_spaces = anchor_raw.starts_with(' ');
    let mut scored: Vec<(usize, usize, &str)> = Vec::new();
    if !anchor_trim.is_empty() {
        let tokens: Vec<&str> = anchor_trim
            .split_whitespace()
            .filter(|t| t.len() >= 2)
            .collect();
        for (idx, line) in haystack.lines().enumerate() {
            let lt = line.trim();
            if lt.is_empty() {
                continue;
            }
            let low = lt.to_ascii_lowercase();
            let score = if low == anchor_trim {
                1000
            } else if low.contains(&anchor_trim) || anchor_trim.contains(&low) {
                500
            } else {
                tokens.iter().filter(|t| low.contains(**t)).count() * 20
            };
            if score > 0 {
                scored.push((score, idx + 1, line));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        scored.truncate(3);
    }
    if let Some((_, _, first_line)) = scored.first()
        && ((anchor_tabs && first_line.starts_with(' '))
            || (anchor_spaces && first_line.starts_with('\t')))
    {
        hints.push(format!(
            "Indentation mismatch: file line uses {}.",
            if first_line.starts_with('\t') { "tabs" } else { "spaces" }
        ));
    }
    let nearest: Vec<Value> = scored
        .into_iter()
        .map(|(_, ln, txt)| {
            let short: String = txt.trim_end().chars().take(160).collect();
            json!({ "line": ln, "text": short })
        })
        .collect();
    if !nearest.is_empty() {
        let lines_desc: Vec<String> = nearest
            .iter()
            .map(|n| format!("L{}: {}", n["line"], n["text"].as_str().unwrap_or("")))
            .collect();
        hints.push(format!("Nearest: {}", lines_desc.join(" | ")));
    }
    (hints.join(" "), nearest)
}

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
    let (mut f, file_path, meta) = config
        .open_allowed_file(raw_path, "read")
        .map_err(|e| (e.to_string(), "PATH_DENIED"))?;
    if !meta.is_file() {
        return Err((
            format!("Target \"{}\" is not a regular file.", file_path.display()),
            "INVALID_ARGUMENTS",
        ));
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
    let ranges_opt = parse_ranges(args.get("ranges"))?;
    let has_line_opts = ranges_opt.is_some()
        || args.get("startLine").is_some()
        || args.get("endLine").is_some()
        || args.get("maxLines").is_some()
        || args.get("offset").is_some()
        || args.get("limit").is_some()
        || args.get("withLineNumbers").and_then(|v| v.as_bool()).unwrap_or(false);
    let check_archive_or_binary = encoding == "utf8" && !has_byte_offset && !strict_batch_utf8;

    let check_head = |head: &[u8]| -> Option<SingleReadOutput> {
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
            return Err((
                format!("File size ({}) exceeds line-read limit ({MAX_LINE_READ_FILE_BYTES}).", meta.len()),
                "INVALID_ARGUMENTS",
            ));
        }
        let mut raw_bytes = Vec::with_capacity(meta.len() as usize);
        f.read_to_end(&mut raw_bytes).map_err(|e| (e.to_string(), "INVALID_ARGUMENTS"))?;
        if let Some(early) = check_head(&raw_bytes[..raw_bytes.len().min(4096)]) {
            return early;
        }
        let raw = String::from_utf8(raw_bytes).map_err(|e| (e.to_string(), "INVALID_ARGUMENTS"))?;
        let with_nums = args.get("withLineNumbers").and_then(|v| v.as_bool()).unwrap_or(false);
        if let Some(ranges) = ranges_opt {
            let mut total_lines = 0usize;
            let mut range_items = Vec::with_capacity(ranges.len());
            let mut sections = Vec::with_capacity(ranges.len());
            for (s, e) in ranges {
                let (chunk, tl, end_1, _) = extract_line_range(&raw, s, Some(e), (e - s + 1).min(2000), with_nums);
                total_lines = tl;
                sections.push(format!("--- L{s}-L{end_1} ---\n{chunk}"));
                range_items.push(json!({
                    "startLine": s,
                    "endLine": end_1,
                    "content": chunk,
                }));
            }
            let combined = sections.join("\n\n");
            let payload = json!({
                "path": file_path.display().to_string(),
                "encoding": "utf8",
                "size": meta.len(),
                "totalLines": total_lines,
                "ranges": range_items,
                "content": combined,
            });
            return Ok((payload, None));
        }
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

        let (content, total_lines, end_1, truncated) =
            extract_line_range(&raw, start_1, requested_end, max_lines, with_nums);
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
    let mut buf = Vec::with_capacity(read_cap);
    if read_cap > 0 {
        (&mut f)
            .take(read_cap as u64)
            .read_to_end(&mut buf)
            .map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
    }
    let n = buf.len();
    if let Some(early) = check_head(&buf[..buf.len().min(4096)]) {
        return early;
    }
    let next_offset = byte_offset + n as u64;
    let eof = next_offset >= meta.len();

    let (content, maybe_raw) = if encoding == "base64" {
        let encoded = B64.encode(&buf);
        (encoded, if strict_batch_utf8 { Some(buf) } else { None })
    } else if strict_batch_utf8 {
        match String::from_utf8(buf) {
            Ok(s) => {
                let raw = s.as_bytes().to_vec();
                (s, Some(raw))
            }
            Err(_) => return Err(("Invalid UTF-8 bytes.".into(), "BATCH_UTF8_INVALID")),
        }
    } else {
        let s = match String::from_utf8(buf) {
            Ok(valid) => valid,
            Err(e) => String::from_utf8_lossy(&e.into_bytes()).into_owned(),
        };
        (s, None)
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
    Ok((payload, maybe_raw))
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

    fn call_raw<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolRawFuture<'a> {
        Box::pin(async move {
            if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                return ToolOutput::error(e.message, Some(e.code));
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
                    let struct_bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
                    ToolOutput {
                        result_json: encode_ok_json_result(&struct_bytes),
                        is_error: false,
                        error_code: None,
                        error_msg: None,
                    }
                }
                Ok(Err(e)) => ToolOutput::error(e.to_string(), Some("PATH_DENIED")),
                Err(e) => ToolOutput::error(e.to_string(), Some("INTERNAL_ERROR")),
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move { self.call_raw(args, ctx).await.to_value() })
    }
}

struct ReadFileTool;
impl ToolHandler for ReadFileTool {
    fn descriptor(&self) -> Value {
        let ranges_schema = json!({
            "type": "array",
            "minItems": 1,
            "maxItems": 20,
            "items": { "type": "array", "minItems": 2, "maxItems": 2, "items": { "type": "integer", "minimum": 1 } }
        });
        let path_item_obj = json!({
            "type": "object",
            "required": ["path"],
            "additionalProperties": false,
            "properties": {
                "path": { "type": "string", "minLength": 1 },
                "startLine": { "type": "integer", "minimum": 1 },
                "endLine": { "type": "integer", "minimum": 1 },
                "maxLines": { "type": "integer", "minimum": 1, "maximum": 2000 },
                "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 },
                "byteOffset": { "type": "integer", "minimum": 0 },
                "withLineNumbers": { "type": "boolean" },
                "ranges": ranges_schema.clone()
            }
        });
        json!({
            "name": "read_file",
            "title": "Read file",
            "description": "Read text/base64 or auto-extract docx/xlsx/pptx/zip; supports batch paths[] and multi-ranges.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "minLength": 1 },
                    "paths": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": { "oneOf": [{ "type": "string", "minLength": 1 }, path_item_obj] }
                    },
                    "ranges": ranges_schema,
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

    fn call_raw<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolRawFuture<'a> {
        Box::pin(async move {
            if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                return ToolOutput::error(e.message, Some(e.code));
            }
            let has_path = args.get("path").is_some();
            let has_paths = args.get("paths").is_some();
            if has_path == has_paths {
                return ToolOutput::error("Specify exactly one of path or paths.", Some("INVALID_ARGUMENTS"));
            }
            if has_paths {
                let Some(arr) = args.get("paths").and_then(|v| v.as_array()) else {
                    return ToolOutput::error("paths must be an array.", Some("INVALID_ARGUMENTS"));
                };
                if arr.is_empty() || arr.len() > 20 {
                    return ToolOutput::error("paths must contain 1 to 20 valid paths.", Some("INVALID_ARGUMENTS"));
                }
                let arr_owned = arr.clone();
                let cfg = ctx.config.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let count = arr_owned.len();
                    let read_one = |index: usize, item: &Value| -> (Value, Option<Vec<u8>>) {
                        let mut sub = args.clone();
                        let Some(m) = sub.as_object_mut() else {
                            return (json!({ "index": index, "ok": false, "code": "READ_FAILED" }), None);
                        };
                        m.remove("paths");
                        if let Some(p) = item.as_str().filter(|s| !s.is_empty() && s.len() <= 4096) {
                            m.insert("path".into(), json!(p));
                        } else if let Some(obj) = item.as_object() {
                            let Some(p) = obj.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty() && s.len() <= 4096) else {
                                return (json!({ "index": index, "ok": false, "code": "READ_FAILED" }), None);
                            };
                            m.insert("path".into(), json!(p));
                            for (k, v) in obj {
                                if k != "path" {
                                    m.insert(k.clone(), v.clone());
                                }
                            }
                        } else {
                            return (json!({ "index": index, "ok": false, "code": "READ_FAILED" }), None);
                        }
                        match read_single_file(&cfg, &sub, true) {
                            Ok((original, maybe_raw)) => (
                                json!({ "index": index, "ok": true, "file": original, "limitedByBatchBudget": false }),
                                maybe_raw,
                            ),
                            Err((_, "BATCH_UTF8_INVALID")) => (
                                json!({
                                    "index": index,
                                    "ok": false,
                                    "code": "UTF8_BYTES_INVALID",
                                    "retryEncoding": "base64",
                                    "byteOffset": args.get("byteOffset").and_then(|v| v.as_u64()).unwrap_or(0),
                                }),
                                None,
                            ),
                            Err(_) => (json!({ "index": index, "ok": false, "code": "READ_FAILED" }), None),
                        }
                    };

                    // Read batch items in parallel when batch size > 4, preserving index order.
                    let mut fetched: Vec<(Value, Option<Vec<u8>>)> = if count > 4 {
                        let workers = std::thread::available_parallelism()
                            .map(|n| n.get())
                            .unwrap_or(4)
                            .clamp(2, 6)
                            .min(count);
                        let chunk_size = count.div_ceil(workers);
                        let mut ordered: Vec<Option<(Value, Option<Vec<u8>>)>> = (0..count).map(|_| None).collect();
                        std::thread::scope(|scope| {
                            let handles: Vec<_> = arr_owned
                                .chunks(chunk_size)
                                .enumerate()
                                .map(|(ci, chunk)| {
                                    let base_idx = ci * chunk_size;
                                    let read_ref = &read_one;
                                    scope.spawn(move || {
                                        chunk
                                            .iter()
                                            .enumerate()
                                            .map(|(j, item)| (base_idx + j, read_ref(base_idx + j, item)))
                                            .collect::<Vec<_>>()
                                    })
                                })
                                .collect();
                            for h in handles {
                                if let Ok(part) = h.join() {
                                    for (idx, val) in part {
                                        ordered[idx] = Some(val);
                                    }
                                }
                            }
                        });
                        ordered
                            .into_iter()
                            .enumerate()
                            .map(|(i, o)| o.unwrap_or_else(|| (json!({ "index": i, "ok": false, "code": "READ_FAILED" }), None)))
                            .collect()
                    } else {
                        arr_owned.iter().enumerate().map(|(i, it)| read_one(i, it)).collect()
                    };

                    // O(N) incremental budget tracker (exact envelope byte size: content[0].text escaped + structuredContent verbatim).
                    let limit_items: Vec<Value> = (0..count)
                        .map(|i| json!({ "index": i, "ok": false, "code": "BATCH_LIMIT" }))
                        .collect();
                    let limit_sizes: Vec<usize> = limit_items
                        .iter()
                        .map(|v| {
                            let b = serde_json::to_vec(v).unwrap_or_default();
                            b.len() * 2 + json_escaped_extra_len(&b)
                        })
                        .collect();
                    let empty_struct = serde_json::to_vec(&json!({
                        "results": [],
                        "responseLimitBytes": MAX_BATCH_READ_RESPONSE_BYTES,
                        "responseLimitScope": "tool_result_json",
                    }))
                    .unwrap_or_default();
                    // +16 covers ,"isError":false added by ToolOutput::to_value; commas appear twice (text + structured).
                    let empty_envelope_overhead =
                        encode_ok_json_result(&empty_struct).len() + 16 + count.saturating_sub(1) * 2;
                    let mut total_est: usize = empty_envelope_overhead + limit_sizes.iter().sum::<usize>();
                    let mut results: Vec<Value> = limit_items;

                    let encoded_mode = args.get("encoding").and_then(|v| v.as_str()) == Some("base64");
                    let base_off = args.get("byteOffset").and_then(|v| v.as_u64()).unwrap_or(0);

                    for index in 0..count {
                        let (item_val, maybe_raw) = std::mem::replace(&mut fetched[index], (Value::Null, None));
                        let item_bytes = serde_json::to_vec(&item_val).unwrap_or_default();
                        let item_cost = item_bytes.len() * 2 + json_escaped_extra_len(&item_bytes);
                        let delta = item_cost as isize - limit_sizes[index] as isize;
                        if (total_est as isize + delta) as usize <= MAX_BATCH_READ_RESPONSE_BYTES {
                            total_est = (total_est as isize + delta) as usize;
                            results[index] = item_val;
                            continue;
                        }
                        if item_val.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                            results[index] = item_val;
                            continue;
                        }
                        let Some(raw_bytes) = maybe_raw else {
                            results[index] = json!({ "index": index, "ok": false, "code": "BATCH_LIMIT", "reason": "USE_SMALLER_RANGE_OR_BYTE_OFFSET" });
                            continue;
                        };
                        let original = item_val.get("file").cloned().unwrap_or(Value::Null);
                        let total_sz = original.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                        let make_partial = |len: usize| -> (Value, usize) {
                            let mut end = len.min(raw_bytes.len());
                            if !encoded_mode {
                                while end > 0 && end < raw_bytes.len() && (raw_bytes[end] & 0xc0) == 0x80 {
                                    end -= 1;
                                }
                            }
                            let next_off = base_off + end as u64;
                            let eof = next_off >= total_sz;
                            let mut fobj = original.clone();
                            if let Some(m) = fobj.as_object_mut() {
                                let txt = if encoded_mode {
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
                            let v = json!({ "index": index, "ok": true, "file": fobj, "limitedByBatchBudget": end < raw_bytes.len() });
                            let b = serde_json::to_vec(&v).unwrap_or_default();
                            let cost = b.len() * 2 + json_escaped_extra_len(&b);
                            (v, cost)
                        };
                        let base_without_this = total_est.saturating_sub(limit_sizes[index]);
                        let mut low = 0usize;
                        let mut high = raw_bytes.len();
                        while low < high {
                            let mid = (low + high).div_ceil(2);
                            let (_, cost) = make_partial(mid);
                            if base_without_this + cost <= MAX_BATCH_READ_RESPONSE_BYTES {
                                low = mid;
                            } else {
                                high = mid - 1;
                            }
                        }
                        if low == 0 {
                            results[index] = json!({ "index": index, "ok": false, "code": "BATCH_LIMIT" });
                        } else {
                            let (partial_val, cost) = make_partial(low);
                            results[index] = partial_val;
                            total_est = base_without_this + cost;
                        }
                    }

                    let payload = json!({
                        "results": results,
                        "responseLimitBytes": MAX_BATCH_READ_RESPONSE_BYTES,
                        "responseLimitScope": "tool_result_json",
                    });
                    let struct_bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
                    ToolOutput {
                        result_json: encode_ok_json_result(&struct_bytes),
                        is_error: false,
                        error_code: None,
                        error_msg: None,
                    }
                })
                .await;
                return match res {
                    Ok(v) => v,
                    Err(e) => ToolOutput::error(e.to_string(), Some("INTERNAL_ERROR")),
                };
            }

            let cfg = ctx.config.clone();
            match tokio::task::spawn_blocking(move || read_single_file(&cfg, &args, false)).await {
                Ok(Ok((payload, _))) => {
                    let struct_bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
                    let text = payload.get("content").and_then(|v| v.as_str()).unwrap_or("");
                    ToolOutput {
                        result_json: encode_ok_text_and_struct(text, &struct_bytes),
                        is_error: false,
                        error_code: None,
                        error_msg: None,
                    }
                }
                Ok(Err((msg, code))) => ToolOutput::error(msg, Some(code)),
                Err(e) => ToolOutput::error(e.to_string(), Some("INTERNAL_ERROR")),
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move { self.call_raw(args, ctx).await.to_value() })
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
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(ToOwned::to_owned) else {
                return error_result("path is required.", Some("INVALID_ARGUMENTS"));
            };
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("overwrite").to_string();
            let encoding = args.get("encoding").and_then(|v| v.as_str()).unwrap_or("utf8").to_string();
            let content = args.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let cfg = ctx.config.clone();

            match tokio::task::spawn_blocking(move || {
                let file_path = cfg.resolve_allowed_path(&raw_path, false, "write")
                    .map_err(|e| (e.to_string(), "PATH_DENIED"))?;
                let decoded_storage: Vec<u8>;
                let bytes: &[u8] = if encoding == "base64" {
                    let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
                    decoded_storage = B64
                        .decode(compact)
                        .map_err(|e| (format!("Invalid base64: {e}"), "INVALID_ARGUMENTS"))?;
                    &decoded_storage
                } else {
                    content.as_bytes()
                };

                let do_write = || -> std::io::Result<()> {
                    match mode.as_str() {
                        "append" => OpenOptions::new().create(true).append(true).open(&file_path)?.write_all(bytes),
                        "create" => OpenOptions::new().create_new(true).write(true).open(&file_path)?.write_all(bytes),
                        _ => fs::write(&file_path, bytes),
                    }
                };
                if let Err(err) = do_write() {
                    if err.kind() == std::io::ErrorKind::NotFound
                        && let Some(parent) = file_path.parent()
                    {
                        fs::create_dir_all(parent).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                        do_write().map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                    } else {
                        return Err((err.to_string(), "INTERNAL_ERROR"));
                    }
                }
                let total_size = if mode == "append" {
                    fs::metadata(&file_path).map(|m| m.len()).unwrap_or(bytes.len() as u64)
                } else {
                    bytes.len() as u64
                };
                cfg.workspace_index().notify_mutated(&file_path);
                let payload = json!({
                    "path": file_path.display().to_string(),
                    "mode": mode,
                    "encoding": encoding,
                    "bytesWritten": bytes.len(),
                    "totalSize": total_size,
                    "sha256": sha256_hex(bytes),
                });
                Ok::<Value, (String, &'static str)>(payload)
            })
            .await
            {
                Ok(Ok(payload)) => ok_result(payload.to_string(), Some(payload)),
                Ok(Err((msg, code))) => error_result(msg, Some(code)),
                Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
            }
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
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(ToOwned::to_owned) else {
                return error_result("path is required.", Some("INVALID_ARGUMENTS"));
            };
            let cfg = ctx.config.clone();

            match tokio::task::spawn_blocking(move || {
                type EditErr = (String, &'static str, Option<(String, Vec<Value>)>);
                let (mut f, file_path, meta) = cfg
                    .open_allowed_file(&raw_path, "write")
                    .map_err(|e| (e.to_string(), "PATH_DENIED", None))?;
                if !meta.is_file() {
                    return Err(("Target is not a regular file.".into(), "INVALID_ARGUMENTS", None));
                }
                if meta.len() > MAX_LINE_READ_FILE_BYTES {
                    return Err(("File exceeds edit_file size limit.".into(), "INVALID_ARGUMENTS", None));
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
                    return Err((
                        "Use exactly one of old_string/new_string, edits[], or startLine/content.".into(),
                        "INVALID_ARGUMENTS",
                        None,
                    ));
                }
                let mut raw_bytes = Vec::with_capacity(meta.len() as usize);
                f.read_to_end(&mut raw_bytes).map_err(|e| (e.to_string(), "INVALID_ARGUMENTS", None))?;
                drop(f);
                let original = String::from_utf8(raw_bytes).map_err(|e| (e.to_string(), "INVALID_ARGUMENTS", None))?;
                let eol = detect_eol(&original);
                let lines_before = count_lines_fast(&original);
                let mut updated = String::new();
                let mut replacements = 0usize;
                let mut edits_applied = 0usize;

                if has_line {
                    let Some(start_line) = args.get("startLine").and_then(|v| v.as_u64()).map(|n| n as usize) else {
                        return Err(("startLine is required for line mode.".into(), "INVALID_ARGUMENTS", None));
                    };
                    let Some(rep_raw) = args.get("content").and_then(|v| v.as_str()) else {
                        return Err(("content is required for line mode.".into(), "INVALID_ARGUMENTS", None));
                    };
                    let norm = normalize_eol(&original, "\n");
                    let had_trailing = norm.ends_with('\n');
                    let mut lines: Vec<&str> = if norm.is_empty() {
                        Vec::new()
                    } else {
                        norm.split('\n').collect()
                    };
                    if had_trailing {
                        lines.pop();
                    }
                    let end_line = args.get("endLine").and_then(|v| v.as_u64()).map(|n| n as usize).unwrap_or(start_line);
                    if start_line < 1 || start_line > lines.len() + 1 || end_line + 1 < start_line || end_line > lines.len() {
                        return Err(("startLine/endLine out of range.".into(), "INVALID_ARGUMENTS", None));
                    }
                    let rep_norm = normalize_eol(rep_raw, "\n");
                    let mut rep_lines: Vec<&str> = if rep_norm.is_empty() {
                        Vec::new()
                    } else {
                        rep_norm.split('\n').collect()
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
                    updated.clone_from(&original);
                    let single_arr;
                    let edit_list: &[Value] = if has_edits {
                        args.get("edits").and_then(|v| v.as_array()).map(Vec::as_slice).unwrap_or(&[])
                    } else {
                        single_arr = [json!({
                            "old_string": args.get("old_string").and_then(|v| v.as_str()).unwrap_or(""),
                            "new_string": args.get("new_string").and_then(|v| v.as_str()).unwrap_or(""),
                            "replace_all": args.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false),
                            "expected_replacements": args.get("expected_replacements"),
                        })];
                        &single_arr
                    };
                    if edit_list.is_empty() {
                        return Err(("Provide at least one edit.".into(), "INVALID_ARGUMENTS", None));
                    }
                    for (i, item) in edit_list.iter().enumerate() {
                        let old_s = item.get("old_string").and_then(|v| v.as_str()).unwrap_or("");
                        if old_s.is_empty() {
                            return Err((format!("Edit #{} has an empty old_string.", i + 1), "INVALID_ARGUMENTS", None));
                        }
                        let new_s = item.get("new_string").and_then(|v| v.as_str()).unwrap_or("");
                        let replace_all = item.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
                        let expected = item.get("expected_replacements").and_then(|v| v.as_u64()).map(|n| n as usize);
                        let needle = normalize_eol(old_s, eol);
                        let rep = normalize_eol(new_s, eol);
                        let count = memchr::memmem::find_iter(updated.as_bytes(), needle.as_bytes()).count();
                        if count == 0 {
                            let (hint, nearest) = build_edit_not_found_hint(&updated, old_s, eol);
                            let msg = if hint.is_empty() {
                                format!("Edit #{}: old_string not found.", i + 1)
                            } else {
                                format!("Edit #{}: old_string not found. {hint}", i + 1)
                            };
                            return Err((msg, "NOT_FOUND", Some((hint, nearest))));
                        }
                        if let Some(exp) = expected && count != exp {
                            return Err((format!("Edit #{}: expected {exp} occurrence(s), found {count}.", i + 1), "INVALID_ARGUMENTS", None));
                        }
                        if !replace_all && expected.is_none() && count > 1 {
                            return Err((format!("Edit #{}: matched {count} times; provide more context or set replace_all: true.", i + 1), "INVALID_ARGUMENTS", None));
                        }
                        updated = if replace_all || expected.is_some_and(|e| e > 1) {
                            updated.replace(needle.as_ref(), rep.as_ref())
                        } else {
                            updated.replacen(needle.as_ref(), rep.as_ref(), 1)
                        };
                        replacements += count;
                        edits_applied += 1;
                    }
                }

                let dry_run = args.get("dryRun").and_then(|v| v.as_bool()).unwrap_or(false);
                if !dry_run {
                    fs::write(&file_path, &updated).map_err(|e| (e.to_string(), "INTERNAL_ERROR", None))?;
                    cfg.workspace_index().notify_mutated(&file_path);
                }
                let lines_after = count_lines_fast(&updated);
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
                Ok::<(String, Value), EditErr>((text, payload))
            })
            .await
            {
                Ok(Ok((text, payload))) => ok_result(text, Some(payload)),
                Ok(Err((msg, code, Some((hint, nearest))))) => json!({
                    "content": [{ "type": "text", "text": msg }],
                    "structuredContent": { "error": msg, "code": code, "hint": hint, "nearestLines": nearest },
                    "isError": true
                }),
                Ok(Err((msg, code, None))) => error_result(msg, Some(code)),
                Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
            }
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
            let Some(patch_text) = args.get("patch").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(ToOwned::to_owned) else {
                return error_result("patch is required.", Some("INVALID_ARGUMENTS"));
            };
            let cwd = args.get("cwd").and_then(|v| v.as_str()).map(ToOwned::to_owned);
            let dry_run = args.get("dryRun").and_then(|v| v.as_bool()).unwrap_or(false);
            let cfg = ctx.config.clone();
            match tokio::task::spawn_blocking(move || {
                let res = apply_patch_operations(&patch_text, cwd.as_deref(), dry_run, |cand, must_exist| {
                    cfg.resolve_allowed_path(cand, must_exist, "write")
                })?;
                if !dry_run {
                    let idx = cfg.workspace_index();
                    for f in &res.files {
                        idx.notify_mutated(Path::new(&f.path));
                        if let Some(ref dest) = f.move_to {
                            idx.notify_mutated(Path::new(dest));
                        }
                    }
                }
                Ok::<_, String>(res)
            })
            .await
            {
                Ok(Ok(res)) => {
                    let payload = serde_json::to_value(res).unwrap_or_else(|_| json!({}));
                    ok_result(payload.to_string(), Some(payload))
                }
                Ok(Err(msg)) => error_result(msg, Some("INVALID_ARGUMENTS")),
                Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
            }
        })
    }
}

fn transfer_http_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(Clone::clone)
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
            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(ToOwned::to_owned) else {
                return error_result("path is required.", Some("INVALID_ARGUMENTS"));
            };

            if matches!(action.as_str(), "stat" | "read_chunk") {
                if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                    return error_result(e.message, Some(e.code));
                }
            } else {
                let allow = ctx.config.snapshot().allow_writes;
                if let Err(e) = ctx.auth.require_capability("ALLOW_WRITES", allow, pin, &ctx.auth_ctx) {
                    return error_result(e.message, Some(e.code));
                }
            }

            let cfg = ctx.config.clone();
            match action.as_str() {
                "stat" => {
                    let include_sha = args.get("includeSha256").and_then(|v| v.as_bool()).unwrap_or(false);
                    match tokio::task::spawn_blocking(move || {
                        let p = cfg.resolve_allowed_path(&raw_path, true, "read").map_err(|e| (e.to_string(), "PATH_DENIED"))?;
                        let meta = fs::metadata(&p).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                        let sha = if meta.is_file() && include_sha { sha256_file(&p).ok() } else { None };
                        let mut payload = json!({
                            "ok": true,
                            "path": p.display().to_string(),
                            "type": if meta.is_dir() { "directory" } else if meta.is_file() { "file" } else { "other" },
                            "size": meta.len(),
                        });
                        if let Some(h) = sha {
                            payload["sha256"] = json!(h);
                        }
                        Ok::<Value, (String, &'static str)>(payload)
                    }).await {
                        Ok(Ok(p)) => ok_result(p.to_string(), Some(p)),
                        Ok(Err((m, c))) => error_result(m, Some(c)),
                        Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    }
                }
                "read_chunk" => {
                    let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
                    let length = args.get("length").and_then(|v| v.as_u64()).unwrap_or(MAX_TRANSFER_CHUNK_BYTES as u64).clamp(1, MAX_TRANSFER_CHUNK_BYTES as u64) as usize;
                    match tokio::task::spawn_blocking(move || {
                        let (mut f, p, meta) = cfg.open_allowed_file(&raw_path, "read").map_err(|e| (e.to_string(), "PATH_DENIED"))?;
                        if !meta.is_file() {
                            return Err(("Target is not a regular file.".into(), "INVALID_ARGUMENTS"));
                        }
                        f.seek(SeekFrom::Start(offset)).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                        let mut buf = Vec::with_capacity(length);
                        (&mut f).take(length as u64).read_to_end(&mut buf).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                        let n = buf.len();
                        let next_offset = offset + n as u64;
                        Ok::<Value, (String, &'static str)>(json!({
                            "ok": true,
                            "path": p.display().to_string(),
                            "offset": offset,
                            "bytesRead": n,
                            "totalSize": meta.len(),
                            "nextOffset": next_offset,
                            "eof": next_offset >= meta.len(),
                            "chunkSha256": sha256_hex(&buf),
                            "dataBase64": B64.encode(&buf),
                        }))
                    }).await {
                        Ok(Ok(p)) => ok_result(p.to_string(), Some(p)),
                        Ok(Err((m, c))) => error_result(m, Some(c)),
                        Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    }
                }
                "write_chunk" => {
                    let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
                    let truncate = args.get("truncate").and_then(|v| v.as_bool()).unwrap_or(false);
                    let data_b64 = args.get("dataBase64").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    match tokio::task::spawn_blocking(move || {
                        let p = cfg.resolve_allowed_path(&raw_path, false, "write").map_err(|e| (e.to_string(), "PATH_DENIED"))?;
                        let compact: String = data_b64.chars().filter(|c| !c.is_whitespace()).collect();
                        let buf = B64.decode(compact).map_err(|e| (format!("Invalid dataBase64: {e}"), "INVALID_ARGUMENTS"))?;
                        let mut opts = OpenOptions::new();
                        opts.create(true).write(true).read(true);
                        if truncate {
                            opts.truncate(true);
                        }
                        let mut f = match opts.open(&p) {
                            Ok(f) => f,
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                if let Some(parent) = p.parent() {
                                    fs::create_dir_all(parent).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                                }
                                opts.open(&p).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?
                            }
                            Err(e) => return Err((e.to_string(), "INTERNAL_ERROR")),
                        };
                        f.seek(SeekFrom::Start(offset)).and_then(|_| f.write_all(&buf)).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                        drop(f);
                        let total_size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        cfg.workspace_index().notify_mutated(&p);
                        Ok::<Value, (String, &'static str)>(json!({
                            "ok": true,
                            "path": p.display().to_string(),
                            "offset": offset,
                            "bytesWritten": buf.len(),
                            "totalSize": total_size,
                            "chunkSha256": sha256_hex(&buf),
                            "fileSha256": sha256_file(&p).ok(),
                        }))
                    }).await {
                        Ok(Ok(p)) => ok_result(p.to_string(), Some(p)),
                        Ok(Err((m, c))) => error_result(m, Some(c)),
                        Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    }
                }
                "copy" | "move" => {
                    let Some(dest_raw) = args.get("destination").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(ToOwned::to_owned) else {
                        return error_result("destination is required.", Some("INVALID_ARGUMENTS"));
                    };
                    let overwrite = args.get("overwrite").and_then(|v| v.as_bool()).unwrap_or(false);
                    match tokio::task::spawn_blocking(move || {
                        let src = cfg.resolve_allowed_path(&raw_path, true, if action == "copy" { "read" } else { "write" }).map_err(|e| (e.to_string(), "PATH_DENIED"))?;
                        let dest = cfg.resolve_allowed_path(&dest_raw, false, "write").map_err(|e| (e.to_string(), "PATH_DENIED"))?;
                        if dest.exists() && !overwrite {
                            return Err(("Destination already exists; set overwrite: true to replace.".into(), "INVALID_ARGUMENTS"));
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
                        res.map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                        if action == "move" {
                            cfg.workspace_index().notify_mutated(&src);
                        }
                        cfg.workspace_index().notify_mutated(&dest);
                        Ok::<Value, (String, &'static str)>(json!({
                            "ok": true,
                            "action": action,
                            "source": src.display().to_string(),
                            "destination": dest.display().to_string(),
                            "sha256": if dest.is_file() { sha256_file(&dest).ok() } else { None },
                        }))
                    }).await {
                        Ok(Ok(p)) => ok_result(p.to_string(), Some(p)),
                        Ok(Err((m, c))) => error_result(m, Some(c)),
                        Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    }
                }
                "delete" => {
                    let recursive = args.get("recursive").and_then(|v| v.as_bool()).unwrap_or(false);
                    match tokio::task::spawn_blocking(move || {
                        let p = cfg.resolve_allowed_path(&raw_path, true, "write").map_err(|e| (e.to_string(), "PATH_DENIED"))?;
                        if is_protected_root_or_home(&p) {
                            return Err(("Refusing to delete protected root or home directory.".into(), "PATH_DENIED"));
                        }
                        let res = if p.is_dir() {
                            if recursive { fs::remove_dir_all(&p) } else { fs::remove_dir(&p) }
                        } else {
                            fs::remove_file(&p)
                        };
                        res.map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                        cfg.workspace_index().notify_mutated(&p);
                        Ok::<Value, (String, &'static str)>(json!({ "ok": true, "deleted": p.display().to_string() }))
                    }).await {
                        Ok(Ok(p)) => ok_result(p.to_string(), Some(p)),
                        Ok(Err((m, c))) => error_result(m, Some(c)),
                        Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    }
                }
                "download_url" => {
                    let Some(url_str) = args.get("url").and_then(|v| v.as_str()).filter(|s| s.starts_with("http://") || s.starts_with("https://")) else {
                        return error_result("Valid http(s) url is required.", Some("INVALID_ARGUMENTS"));
                    };
                    let dest = match cfg.resolve_allowed_path(&raw_path, false, "write") {
                        Ok(p) => p,
                        Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
                    };
                    let client = match transfer_http_client() {
                        Ok(c) => c,
                        Err(e) => return error_result(e, Some("INTERNAL_ERROR")),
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
                    let sha = sha256_hex(&bytes);
                    let len = bytes.len();
                    let cfg_bg = cfg.clone();
                    match tokio::task::spawn_blocking(move || {
                        if let Some(parent) = dest.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        fs::write(&dest, &bytes).map_err(|e| e.to_string())?;
                        cfg_bg.workspace_index().notify_mutated(&dest);
                        Ok::<String, String>(dest.display().to_string())
                    }).await {
                        Ok(Ok(path_str)) => {
                            let payload = json!({
                                "ok": true,
                                "path": path_str,
                                "bytesWritten": len,
                                "sha256": sha,
                            });
                            ok_result(payload.to_string(), Some(payload))
                        }
                        Ok(Err(e)) => error_result(e, Some("INTERNAL_ERROR")),
                        Err(e) => error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    }
                }
                "upload_url" => {
                    let Some(url_str) = args.get("url").and_then(|v| v.as_str()).filter(|s| s.starts_with("http://") || s.starts_with("https://")).map(ToOwned::to_owned) else {
                        return error_result("Valid http(s) url is required.", Some("INVALID_ARGUMENTS"));
                    };
                    let cfg_bg = cfg.clone();
                    let loaded = tokio::task::spawn_blocking(move || {
                        let (mut f, src, meta) = cfg_bg.open_allowed_file(&raw_path, "read").map_err(|e| (e.to_string(), "PATH_DENIED"))?;
                        if meta.len() > MAX_URL_TRANSFER_BYTES {
                            return Err(("Local file exceeds 64 MiB upload limit.".into(), "INVALID_ARGUMENTS"));
                        }
                        let mut bytes = Vec::with_capacity(meta.len() as usize);
                        f.read_to_end(&mut bytes).map_err(|e| (e.to_string(), "INTERNAL_ERROR"))?;
                        let sha = sha256_hex(&bytes);
                        Ok::<(String, Vec<u8>, String), (String, &'static str)>((src.display().to_string(), bytes, sha))
                    }).await;
                    let (src_str, bytes, sha) = match loaded {
                        Ok(Ok(t)) => t,
                        Ok(Err((m, c))) => return error_result(m, Some(c)),
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    let len = bytes.len();
                    let client = match transfer_http_client() {
                        Ok(c) => c,
                        Err(e) => return error_result(e, Some("INTERNAL_ERROR")),
                    };
                    let method = args.get("method").and_then(|v| v.as_str()).unwrap_or("PUT");
                    let req = if method == "POST" { client.post(&url_str) } else { client.put(&url_str) };
                    let resp = match req.body(bytes).send().await {
                        Ok(r) => r,
                        Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                    };
                    let payload = json!({
                        "ok": resp.status().is_success(),
                        "status": resp.status().as_u16(),
                        "path": src_str,
                        "bytesUploaded": len,
                        "sha256": sha,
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
