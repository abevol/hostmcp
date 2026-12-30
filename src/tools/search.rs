use crate::mcp::protocol::{error_result, ok_result};
use crate::tools::{ToolContext, ToolFuture, ToolHandler};
use chrono::{DateTime, NaiveDate};
use globset::{GlobBuilder, GlobMatcher};
use regex::{Regex, RegexBuilder};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};
use walkdir::WalkDir;

const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "target", ".pnpm-store", "__pycache__", ".venv",
    "dist", "build", ".next", ".cache", "WinSxS", "$Recycle.Bin",
];
const MAX_CONTENT_SCAN_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone)]
struct SearchEntry {
    path: PathBuf,
    name: String,
    is_dir: bool,
    size: u64,
    mtime_ms: i64,
    ctime_ms: i64,
    score: i64,
    matches: Vec<Value>,
}

fn parse_time_filter(raw: Option<&str>) -> Option<i64> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return d.and_hms_opt(0, 0, 0).map(|ndt| ndt.and_utc().timestamp_millis());
    }
    if let Ok(ms) = s.parse::<i64>() {
        return Some(ms);
    }
    None
}

fn system_time_ms(t: std::io::Result<std::time::SystemTime>) -> i64 {
    t.ok()
        .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

enum PatternClause {
    Glob(GlobMatcher),
    Text(String),
}

fn compile_pattern_groups(pattern: &str, case_sensitive: bool) -> Vec<Vec<PatternClause>> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split('|')
        .filter_map(|branch| {
            let clauses: Vec<PatternClause> = branch
                .split_whitespace()
                .filter(|t| !t.is_empty())
                .map(|tok| {
                    if tok.contains('*') || tok.contains('?') {
                        let pat = if case_sensitive { tok.to_string() } else { tok.to_ascii_lowercase() };
                        match GlobBuilder::new(&pat).case_insensitive(!case_sensitive).build() {
                            Ok(g) => PatternClause::Glob(g.compile_matcher()),
                            Err(_) => PatternClause::Text(pat),
                        }
                    } else {
                        PatternClause::Text(if case_sensitive { tok.to_string() } else { tok.to_ascii_lowercase() })
                    }
                })
                .collect();
            if clauses.is_empty() { None } else { Some(clauses) }
        })
        .collect()
}

fn matches_name(name: &str, rel_path: &str, groups: &[Vec<PatternClause>], keywords: &[String], case_sensitive: bool) -> Option<i64> {
    let target_name = if case_sensitive { name.to_string() } else { name.to_ascii_lowercase() };
    let target_rel = if case_sensitive { rel_path.to_string() } else { rel_path.to_ascii_lowercase() };
    let mut score = 1i64;

    if !keywords.is_empty() {
        for kw in keywords {
            let k = if case_sensitive { kw.clone() } else { kw.to_ascii_lowercase() };
            if !target_name.contains(&k) && !target_rel.contains(&k) {
                return None;
            }
            if target_name == k {
                score += 10;
            } else if target_name.contains(&k) {
                score += 5;
            } else {
                score += 2;
            }
        }
    }

    if !groups.is_empty() {
        let mut matched_any_branch = false;
        for branch in groups {
            let all_ok = branch.iter().all(|clause| match clause {
                PatternClause::Glob(m) => m.is_match(&target_name) || m.is_match(&target_rel),
                PatternClause::Text(t) => target_name.contains(t) || target_rel.contains(t),
            });
            if all_ok {
                matched_any_branch = true;
                score += 4;
                break;
            }
        }
        if !matched_any_branch {
            return None;
        }
    }
    Some(score)
}

fn looks_binary_slice(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(2048)];
    sample.contains(&0)
}

fn search_file_content(path: &Path, known_len: u64, re: &Regex, max_snippets: usize) -> Option<Vec<Value>> {
    if known_len > MAX_CONTENT_SCAN_BYTES {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(known_len.min(MAX_CONTENT_SCAN_BYTES) as usize);
    (&mut f).take(MAX_CONTENT_SCAN_BYTES).read_to_end(&mut buf).ok()?;
    if looks_binary_slice(&buf) {
        return None;
    }
    let text = String::from_utf8_lossy(&buf);
    if !re.is_match(&text) {
        return None;
    }
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if re.is_match(line) {
            hits.push(json!({
                "line": idx + 1,
                "text": line.trim().chars().take(240).collect::<String>(),
            }));
            if hits.len() >= max_snippets {
                break;
            }
        }
    }
    if hits.is_empty() { None } else { Some(hits) }
}

fn everything_http_client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(800))
                .pool_max_idle_per_host(8)
                .build()
                .ok()
        })
        .as_ref()
}

async fn try_everything_http(
    root: &Path,
    pattern: &str,
    max_results: usize,
    offset: usize,
) -> Option<Vec<PathBuf>> {
    if !cfg!(windows) || pattern.trim().is_empty() {
        return None;
    }
    let urls = if let Ok(custom) = std::env::var("HOSTMCP_EVERYTHING_URL")
        && !custom.trim().is_empty()
    {
        vec![custom.trim().trim_end_matches('/').to_string()]
    } else {
        vec![
            "http://127.0.0.1:54321".to_string(),
            "http://127.0.0.1:22083".to_string(),
        ]
    };

    let client = everything_http_client()?;
    let scope_q = format!("\"{}\" {}", root.display(), pattern.trim());
    for base in urls {
        let Ok(resp) = client
            .get(&base)
            .query(&[
                ("s", scope_q.as_str()),
                ("j", "1"),
                ("path_column", "1"),
                ("c", &max_results.min(200).to_string()),
                ("o", &offset.to_string()),
            ])
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(val) = resp.json::<Value>().await else {
            continue;
        };
        let Some(arr) = val.get("results").and_then(|v| v.as_array()) else {
            continue;
        };
        let paths: Vec<PathBuf> = arr
            .iter()
            .filter_map(|item| {
                let p = item.get("path")?.as_str()?;
                let n = item.get("name")?.as_str()?;
                Some(PathBuf::from(p).join(n))
            })
            .collect();
        return Some(paths);
    }
    None
}

struct SearchFilesTool;
impl ToolHandler for SearchFilesTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "search_files",
            "title": "Search files and content",
            "description": "Search filenames or file bodies (pass content/query) with optional Everything HTTP acceleration.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string" },
                    "pattern": { "type": "string" },
                    "keywords": { "type": "array", "items": { "type": "string" } },
                    "content": { "type": "string" },
                    "query": { "type": "string" },
                    "isRegex": { "type": "boolean" },
                    "caseSensitive": { "type": "boolean" },
                    "includeHidden": { "type": "boolean" },
                    "filterDirs": { "type": "boolean" },
                    "excludeDirs": { "type": "array", "items": { "type": "string" } },
                    "maxResults": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "offset": { "type": "integer", "minimum": 0 },
                    "extensions": { "type": "array", "items": { "type": "string" } },
                    "fileType": { "type": "string", "enum": ["file", "dir", "any"] },
                    "modifiedAfter": { "type": "string" },
                    "modifiedBefore": { "type": "string" },
                    "createdAfter": { "type": "string" },
                    "createdBefore": { "type": "string" },
                    "maxDepth": { "type": "integer", "minimum": 1 },
                    "sortBy": { "type": "string", "enum": ["relevance", "mtime", "ctime", "size", "name"] },
                    "sortOrder": { "type": "string", "enum": ["asc", "desc"] }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                return error_result(e.message, Some(e.code));
            }
            let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let root = match ctx.config.resolve_allowed_path(raw_path, true, "read") {
                Ok(p) => p,
                Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
            };

            let pattern = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
            let keywords: Vec<String> = args
                .get("keywords")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default();
            let content_q = args
                .get("content")
                .or_else(|| args.get("query"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let is_regex = args.get("isRegex").and_then(|v| v.as_bool()).unwrap_or(false);
            let case_sensitive = args.get("caseSensitive").and_then(|v| v.as_bool()).unwrap_or(false);
            let include_hidden = args.get("includeHidden").and_then(|v| v.as_bool()).unwrap_or(false);
            let filter_dirs = args.get("filterDirs").and_then(|v| v.as_bool()).unwrap_or(true);
            let max_depth = args.get("maxDepth").and_then(|v| v.as_u64()).unwrap_or(12).max(1) as usize;
            let max_results = args.get("maxResults").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 500) as usize;
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let file_type = args.get("fileType").and_then(|v| v.as_str()).unwrap_or("any");
            let sort_by = args.get("sortBy").and_then(|v| v.as_str()).unwrap_or("relevance");
            let sort_order = args.get("sortOrder").and_then(|v| v.as_str()).unwrap_or("desc");

            let mod_after = parse_time_filter(args.get("modifiedAfter").and_then(|v| v.as_str()));
            let mod_before = parse_time_filter(args.get("modifiedBefore").and_then(|v| v.as_str()));
            let cre_after = parse_time_filter(args.get("createdAfter").and_then(|v| v.as_str()));
            let cre_before = parse_time_filter(args.get("createdBefore").and_then(|v| v.as_str()));

            let mut skip_dirs = BTreeSet::new();
            if filter_dirs {
                for d in DEFAULT_SKIP_DIRS {
                    skip_dirs.insert((*d).to_ascii_lowercase());
                }
            }
            if let Some(arr) = args.get("excludeDirs").and_then(|v| v.as_array()) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        skip_dirs.insert(s.trim().to_ascii_lowercase());
                    }
                }
            }
            let exts: BTreeSet<String> = args
                .get("extensions")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let allow_all_exts = exts.is_empty() || exts.contains("*");

            let content_re = if !content_q.is_empty() {
                let pat = if is_regex { content_q.to_string() } else { regex::escape(content_q) };
                match RegexBuilder::new(&pat).case_insensitive(!case_sensitive).build() {
                    Ok(re) => Some(re),
                    Err(e) => return error_result(format!("Invalid regex: {e}"), Some("INVALID_ARGUMENTS")),
                }
            } else {
                None
            };

            let groups = compile_pattern_groups(pattern, case_sensitive);
            let mut backend = "rust-walk";
            let mut results: Vec<SearchEntry> = Vec::new();

            if content_re.is_none()
                && keywords.is_empty()
                && allow_all_exts
                && mod_after.is_none()
                && mod_before.is_none()
                && cre_after.is_none()
                && cre_before.is_none()
                && file_type == "any"
                && !pattern.is_empty()
                && let Some(ev_paths) = try_everything_http(&root, pattern, max_results + 50, offset).await
            {
                let st = ctx.config.snapshot();
                for p in ev_paths {
                    let Ok(meta) = fs::symlink_metadata(&p) else { continue };
                    if ctx
                        .config
                        .assert_public_dir_entry(&st, &p, meta.file_type().is_symlink())
                        .is_err()
                    {
                        continue;
                    }
                    if !crate::core::config::is_path_inside(&root, &p) {
                        continue;
                    }
                    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
                    results.push(SearchEntry {
                        path: p,
                        name,
                        is_dir: meta.is_dir(),
                        size: if meta.is_file() { meta.len() } else { 0 },
                        mtime_ms: system_time_ms(meta.modified()),
                        ctime_ms: system_time_ms(meta.created()),
                        score: 10,
                        matches: Vec::new(),
                    });
                }
                if !results.is_empty() {
                    backend = "everything-http";
                }
            }

            if backend == "rust-walk" {
                let cfg = ctx.config.clone();
                let walk_root = root.clone();
                let walk_file_type = file_type.to_string();
                let walk_res = tokio::task::spawn_blocking(move || {
                    let st = cfg.snapshot();
                    let walker = WalkDir::new(&walk_root)
                        .max_depth(max_depth)
                        .follow_links(false)
                        .into_iter()
                        .filter_entry(|entry| {
                            if entry.depth() == 0 {
                                return true;
                            }
                            let name = entry.file_name().to_string_lossy();
                            if !include_hidden && name.starts_with('.') {
                                return false;
                            }
                            if entry.file_type().is_dir() && skip_dirs.contains(&name.to_ascii_lowercase()) {
                                return false;
                            }
                            cfg.assert_public_dir_entry(&st, entry.path(), entry.file_type().is_symlink())
                                .is_ok()
                        });

                    if let Some(re) = content_re {
                        let mut candidates: Vec<(PathBuf, String, u64, i64, i64, i64)> = Vec::new();
                        for entry in walker.flatten() {
                            if entry.depth() == 0 {
                                continue;
                            }
                            if entry.file_type().is_dir() {
                                continue;
                            }
                            if walk_file_type == "dir" {
                                continue;
                            }
                            let path = entry.path();
                            let name = entry.file_name().to_string_lossy().into_owned();
                            if !allow_all_exts {
                                let ext = path
                                    .extension()
                                    .and_then(|e| e.to_str())
                                    .map(|s| s.to_ascii_lowercase())
                                    .unwrap_or_default();
                                if !exts.contains(&ext) {
                                    continue;
                                }
                            }
                            let rel = path.strip_prefix(&walk_root).unwrap_or(path).to_string_lossy().replace('\\', "/");
                            let Some(score) = matches_name(&name, &rel, &groups, &keywords, case_sensitive) else {
                                continue;
                            };
                            let Ok(meta) = entry.metadata() else { continue };
                            let mtime_ms = system_time_ms(meta.modified());
                            let ctime_ms = system_time_ms(meta.created());
                            if mod_after.is_some_and(|v| mtime_ms < v)
                                || mod_before.is_some_and(|v| mtime_ms > v)
                                || cre_after.is_some_and(|v| ctime_ms < v)
                                || cre_before.is_some_and(|v| ctime_ms > v)
                            {
                                continue;
                            }
                            if meta.len() > MAX_CONTENT_SCAN_BYTES {
                                continue;
                            }
                            candidates.push((path.to_path_buf(), name, meta.len(), mtime_ms, ctime_ms, score));
                        }

                        if candidates.len() >= 32 {
                            let workers = std::thread::available_parallelism()
                                .map(|n| n.get())
                                .unwrap_or(4)
                                .clamp(2, 8)
                                .min(candidates.len());
                            let chunk_size = candidates.len().div_ceil(workers);
                            let mut out = Vec::new();
                            std::thread::scope(|scope| {
                                let mut handles = Vec::with_capacity(workers);
                                for chunk in candidates.chunks(chunk_size) {
                                    let re_ref = &re;
                                    handles.push(scope.spawn(move || {
                                        let mut local = Vec::new();
                                        for (path, name, size, mtime_ms, ctime_ms, score) in chunk {
                                            if let Some(hits) = search_file_content(path, *size, re_ref, 5) {
                                                local.push(SearchEntry {
                                                    path: path.clone(),
                                                    name: name.clone(),
                                                    is_dir: false,
                                                    size: *size,
                                                    mtime_ms: *mtime_ms,
                                                    ctime_ms: *ctime_ms,
                                                    score: *score + hits.len() as i64 * 3,
                                                    matches: hits,
                                                });
                                            }
                                        }
                                        local
                                    }));
                                }
                                for h in handles {
                                    if let Ok(local) = h.join() {
                                        out.extend(local);
                                        if out.len() >= 5000 {
                                            out.truncate(5000);
                                            break;
                                        }
                                    }
                                }
                            });
                            out
                        } else {
                            let mut out = Vec::new();
                            for (path, name, size, mtime_ms, ctime_ms, score) in candidates {
                                if let Some(hits) = search_file_content(&path, size, &re, 5) {
                                    out.push(SearchEntry {
                                        path,
                                        name,
                                        is_dir: false,
                                        size,
                                        mtime_ms,
                                        ctime_ms,
                                        score: score + hits.len() as i64 * 3,
                                        matches: hits,
                                    });
                                    if out.len() >= 5000 {
                                        break;
                                    }
                                }
                            }
                            out
                        }
                    } else {
                        let mut out = Vec::new();
                        for entry in walker.flatten() {
                            if entry.depth() == 0 {
                                continue;
                            }
                            let path = entry.path();
                            let is_dir = entry.file_type().is_dir();
                            if (walk_file_type == "file" && is_dir) || (walk_file_type == "dir" && !is_dir) {
                                continue;
                            }
                            let name = entry.file_name().to_string_lossy().into_owned();
                            if !allow_all_exts && !is_dir {
                                let ext = path
                                    .extension()
                                    .and_then(|e| e.to_str())
                                    .map(|s| s.to_ascii_lowercase())
                                    .unwrap_or_default();
                                if !exts.contains(&ext) {
                                    continue;
                                }
                            }
                            let rel = path.strip_prefix(&walk_root).unwrap_or(path).to_string_lossy().replace('\\', "/");
                            let Some(score) = matches_name(&name, &rel, &groups, &keywords, case_sensitive) else {
                                continue;
                            };
                            let Ok(meta) = entry.metadata() else { continue };
                            let mtime_ms = system_time_ms(meta.modified());
                            let ctime_ms = system_time_ms(meta.created());
                            if mod_after.is_some_and(|v| mtime_ms < v)
                                || mod_before.is_some_and(|v| mtime_ms > v)
                                || cre_after.is_some_and(|v| ctime_ms < v)
                                || cre_before.is_some_and(|v| ctime_ms > v)
                            {
                                continue;
                            }
                            out.push(SearchEntry {
                                path: path.to_path_buf(),
                                name,
                                is_dir,
                                size: if is_dir { 0 } else { meta.len() },
                                mtime_ms,
                                ctime_ms,
                                score,
                                matches: Vec::new(),
                            });
                            if out.len() >= 5000 {
                                break;
                            }
                        }
                        out
                    }
                })
                .await;
                results = match walk_res {
                    Ok(v) => v,
                    Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                };
            }

            let asc = sort_order.eq_ignore_ascii_case("asc");
            results.sort_by(|a, b| {
                let ord = match sort_by {
                    "mtime" => a.mtime_ms.cmp(&b.mtime_ms),
                    "ctime" => a.ctime_ms.cmp(&b.ctime_ms),
                    "size" => a.size.cmp(&b.size),
                    "name" => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                    _ => a.score.cmp(&b.score).then_with(|| a.mtime_ms.cmp(&b.mtime_ms)),
                };
                if asc { ord } else { ord.reverse() }
            });

            let total = results.len();
            let paged: Vec<Value> = if backend == "everything-http" {
                results.into_iter().take(max_results).collect::<Vec<_>>()
            } else {
                results.into_iter().skip(offset).take(max_results).collect::<Vec<_>>()
            }
            .into_iter()
            .map(|e| {
                let mut item = json!({
                    "path": e.path.display().to_string(),
                    "name": e.name,
                    "type": if e.is_dir { "directory" } else { "file" },
                    "size": e.size,
                    "mtimeMs": e.mtime_ms,
                });
                if !e.matches.is_empty() {
                    item["matches"] = json!(e.matches);
                }
                item
            })
            .collect();

            let has_more = if backend == "everything-http" {
                paged.len() >= max_results
            } else {
                offset + paged.len() < total
            };
            let payload = json!({
                "ok": true,
                "root": root.display().to_string(),
                "backend": backend,
                "total": total,
                "offset": offset,
                "count": paged.len(),
                "hasMore": has_more,
                "nextOffset": if has_more { json!(offset + paged.len()) } else { Value::Null },
                "results": paged,
            });
            ok_result(payload.to_string(), Some(payload))
        })
    }
}

pub fn build_search_tools() -> Vec<Arc<dyn ToolHandler>> {
    vec![Arc::new(SearchFilesTool)]
}
