use crate::core::config::{
    assert_public_child_name, root_needs_full_lexical_check, RuntimeConfig,
};
use crate::core::workspace_index::{read_dir_fast, IndexEntry};
use crate::mcp::protocol::{error_result, ok_result};
use crate::tools::{ToolContext, ToolFuture, ToolHandler};
use chrono::{DateTime, NaiveDate};
use globset::{GlobBuilder, GlobMatcher, GlobSet, GlobSetBuilder};
use memchr::memmem;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "target", ".pnpm-store", "__pycache__", ".venv",
    "dist", "build", ".next", ".cache", "WinSxS", "$Recycle.Bin",
];
const MAX_CONTENT_SCAN_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Snippets,
    FilesOnly,
    Count,
}

struct GitignoreMatcher {
    ignore: GlobSet,
    allow: GlobSet,
}

impl GitignoreMatcher {
    fn load(root: &Path) -> Option<Self> {
        let content = fs::read_to_string(root.join(".gitignore")).ok()?;
        let mut ign = GlobSetBuilder::new();
        let mut alw = GlobSetBuilder::new();
        let mut has_ign = false;
        for raw_line in content.lines() {
            let line = raw_line.trim_end_matches('\r').trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (target, is_neg) = if let Some(rest) = line.strip_prefix('!') {
                (rest.trim(), true)
            } else {
                (line, false)
            };
            if target.is_empty() {
                continue;
            }
            let anchored = target.starts_with('/');
            let core = target.trim_matches('/');
            if core.is_empty() {
                continue;
            }
            let mut pats = vec![core.to_string(), format!("{core}/**")];
            if !anchored && !core.contains('/') {
                pats.push(format!("**/{core}"));
                pats.push(format!("**/{core}/**"));
            }
            for p in pats {
                if let Ok(g) = GlobBuilder::new(&p).literal_separator(true).build() {
                    if is_neg {
                        alw.add(g);
                    } else {
                        ign.add(g);
                        has_ign = true;
                    }
                }
            }
        }
        if !has_ign {
            return None;
        }
        Some(Self {
            ignore: ign.build().ok()?,
            allow: alw.build().unwrap_or_else(|_| GlobSet::empty()),
        })
    }

    fn is_ignored(&self, rel: &str) -> bool {
        let norm = rel.trim_start_matches('/');
        self.ignore.is_match(norm) && !self.allow.is_match(norm)
    }
}

#[derive(Clone)]
struct SearchEntry {
    path: PathBuf,
    name: String,
    is_dir: bool,
    size: u64,
    mtime_ms: i64,
    ctime_ms: i64,
    score: i64,
    match_count: usize,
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
                        let pat = if case_sensitive {
                            tok.to_string()
                        } else {
                            tok.to_ascii_lowercase()
                        };
                        match GlobBuilder::new(&pat).case_insensitive(!case_sensitive).build() {
                            Ok(g) => PatternClause::Glob(g.compile_matcher()),
                            Err(_) => PatternClause::Text(pat),
                        }
                    } else {
                        PatternClause::Text(if case_sensitive {
                            tok.to_string()
                        } else {
                            tok.to_ascii_lowercase()
                        })
                    }
                })
                .collect();
            if clauses.is_empty() { None } else { Some(clauses) }
        })
        .collect()
}

fn contains_ignore_ascii_case(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    if n.is_ascii() {
        let first = n[0];
        let limit = h.len() - n.len();
        for i in 0..=limit {
            if h[i].to_ascii_lowercase() == first
                && h[i + 1..i + n.len()]
                    .iter()
                    .zip(&n[1..])
                    .all(|(a, b)| a.to_ascii_lowercase() == *b)
            {
                return true;
            }
        }
        false
    } else {
        haystack.to_lowercase().contains(needle_lower)
    }
}

fn matches_name_buf(
    name: &str,
    rel_path: &str,
    groups: &[Vec<PatternClause>],
    keywords: &[String],
    case_sensitive: bool,
    name_buf: &mut String,
    rel_buf: &mut String,
) -> Option<i64> {
    let (target_name, target_rel): (&str, &str) = if case_sensitive {
        (name, rel_path)
    } else {
        name_buf.clear();
        name_buf.push_str(name);
        name_buf.make_ascii_lowercase();
        rel_buf.clear();
        rel_buf.push_str(rel_path);
        rel_buf.make_ascii_lowercase();
        (name_buf.as_str(), rel_buf.as_str())
    };
    let mut score = 1i64;

    if !keywords.is_empty() {
        for kw in keywords {
            let k_eq = if case_sensitive {
                target_name == kw.as_str()
            } else {
                target_name.eq_ignore_ascii_case(kw)
            };
            let in_name = if case_sensitive {
                target_name.contains(kw.as_str())
            } else {
                contains_ignore_ascii_case(target_name, &kw.to_ascii_lowercase())
            };
            let in_rel = in_name
                || if case_sensitive {
                    target_rel.contains(kw.as_str())
                } else {
                    contains_ignore_ascii_case(target_rel, &kw.to_ascii_lowercase())
                };
            if !in_rel {
                return None;
            }
            if k_eq {
                score += 10;
            } else if in_name {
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
                PatternClause::Glob(m) => m.is_match(target_name) || m.is_match(target_rel),
                PatternClause::Text(t) => target_name.contains(t.as_str()) || target_rel.contains(t.as_str()),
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

fn matches_name(
    name: &str,
    rel_path: &str,
    groups: &[Vec<PatternClause>],
    keywords: &[String],
    case_sensitive: bool,
) -> Option<i64> {
    let mut nb = String::new();
    let mut rb = String::new();
    matches_name_buf(name, rel_path, groups, keywords, case_sensitive, &mut nb, &mut rb)
}

fn looks_binary_slice(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(2048)];
    memchr::memchr(0, sample).is_some()
}

#[derive(Clone)]
enum ContentMatcher {
    LiteralCs(Vec<u8>),
    Regex(BytesRegex),
}

fn extract_regex_literal_anchor(pat: &str) -> Option<String> {
    let mut best = String::new();
    let mut cur = String::new();
    let bytes = pat.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if matches!(next, b'.' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'+' | b'*' | b'?' | b'^' | b'$' | b'|') {
                    cur.push(next as char);
                } else {
                    if cur.len() > best.len() {
                        best = std::mem::take(&mut cur);
                    } else {
                        cur.clear();
                    }
                }
                i += 2;
                continue;
            }
            break;
        }
        if matches!(b, b'.' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'+' | b'*' | b'?' | b'^' | b'$' | b'|') {
            if matches!(b, b'?' | b'*') && !cur.is_empty() {
                cur.pop();
            }
            if cur.len() > best.len() {
                best = std::mem::take(&mut cur);
            } else {
                cur.clear();
            }
        } else if b.is_ascii() {
            cur.push(b as char);
        }
        i += 1;
    }
    if cur.len() > best.len() {
        best = cur;
    }
    if best.len() >= 3 && !pat.contains('|') {
        Some(best)
    } else {
        None
    }
}

fn line_bounds_before(bytes: &[u8], cur_line_start: usize, count: usize) -> Vec<String> {
    if count == 0 || cur_line_start == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count);
    let mut end = cur_line_start - 1;
    for _ in 0..count {
        let start = memchr::memrchr(b'\n', &bytes[..end]).map(|i| i + 1).unwrap_or(0);
        let slice_end = if end > start && bytes[end - 1] == b'\r' { end - 1 } else { end };
        out.push(String::from_utf8_lossy(&bytes[start..slice_end]).trim_end().chars().take(240).collect());
        if start == 0 {
            break;
        }
        end = start - 1;
    }
    out.reverse();
    out
}

fn line_bounds_after(bytes: &[u8], cur_line_end: usize, count: usize) -> Vec<String> {
    if count == 0 || cur_line_end >= bytes.len() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count);
    let mut start = cur_line_end + 1;
    for _ in 0..count {
        if start >= bytes.len() {
            break;
        }
        let nl = memchr::memchr(b'\n', &bytes[start..]).map(|r| start + r).unwrap_or(bytes.len());
        let slice_end = if nl > start && bytes[nl - 1] == b'\r' { nl - 1 } else { nl };
        out.push(String::from_utf8_lossy(&bytes[start..slice_end]).trim_end().chars().take(240).collect());
        if nl >= bytes.len() {
            break;
        }
        start = nl + 1;
    }
    out
}

fn collect_hits_from_bytes(
    bytes: &[u8],
    matcher: &ContentMatcher,
    max_snippets: usize,
    context_lines: usize,
    output_mode: OutputMode,
) -> Option<(Vec<Value>, usize)> {
    if looks_binary_slice(bytes) {
        return None;
    }
    let mut hits = Vec::new();
    let mut cur_pos = 0usize;
    let mut cur_line = 1usize;
    let mut last_hit_line = 0usize;
    let mut match_lines = 0usize;

    let mut push_match = |m_start: usize| -> bool {
        let line_start = memchr::memrchr(b'\n', &bytes[..m_start]).map(|i| i + 1).unwrap_or(0);
        if line_start > cur_pos {
            cur_line += memchr::memchr_iter(b'\n', &bytes[cur_pos..line_start]).count();
            cur_pos = line_start;
        }
        if cur_line == last_hit_line {
            return match output_mode {
                OutputMode::FilesOnly => false,
                OutputMode::Count => true,
                OutputMode::Snippets => hits.len() < max_snippets,
            };
        }
        last_hit_line = cur_line;
        match_lines += 1;
        match output_mode {
            OutputMode::FilesOnly => return false,
            OutputMode::Count => return true,
            OutputMode::Snippets => {}
        }
        let line_end = memchr::memchr(b'\n', &bytes[m_start..])
            .map(|rel| m_start + rel)
            .unwrap_or(bytes.len());
        let trim_end = if line_end > line_start && bytes[line_end - 1] == b'\r' {
            line_end - 1
        } else {
            line_end
        };
        let line_text = String::from_utf8_lossy(&bytes[line_start..trim_end]);
        let mut hit = json!({
            "line": cur_line,
            "text": line_text.trim().chars().take(240).collect::<String>(),
        });
        if context_lines > 0 {
            hit["before"] = json!(line_bounds_before(bytes, line_start, context_lines));
            hit["after"] = json!(line_bounds_after(bytes, line_end, context_lines));
        }
        hits.push(hit);
        hits.len() < max_snippets
    };

    match matcher {
        ContentMatcher::LiteralCs(needle) => {
            let finder = memmem::Finder::new(needle);
            for pos in finder.find_iter(bytes) {
                if !push_match(pos) {
                    break;
                }
            }
        }
        ContentMatcher::Regex(re) => {
            for m in re.find_iter(bytes) {
                if !push_match(m.start()) {
                    break;
                }
            }
        }
    }
    if match_lines == 0 {
        None
    } else {
        Some((hits, match_lines))
    }
}

fn search_file_with_buf(
    path: &Path,
    known_len: u64,
    matcher: &ContentMatcher,
    max_snippets: usize,
    context_lines: usize,
    output_mode: OutputMode,
    buf: &mut Vec<u8>,
) -> Option<(Vec<Value>, usize)> {
    if known_len > MAX_CONTENT_SCAN_BYTES {
        return None;
    }
    let mut f = File::open(path).ok()?;
    buf.clear();
    let cap = known_len.min(MAX_CONTENT_SCAN_BYTES) as usize;
    if buf.capacity() < cap {
        buf.reserve(cap - buf.capacity());
    }
    (&mut f).take(MAX_CONTENT_SCAN_BYTES).read_to_end(buf).ok()?;
    collect_hits_from_bytes(buf, matcher, max_snippets, context_lines, output_mode)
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

struct SearchFilters<'a> {
    walk_file_type: &'a str,
    include_hidden: bool,
    skip_dirs: &'a BTreeSet<String>,
    has_extra_skip_dirs: bool,
    exts: &'a BTreeSet<String>,
    allow_all_exts: bool,
    groups: &'a [Vec<PatternClause>],
    keywords: &'a [String],
    case_sensitive: bool,
    mod_after: Option<i64>,
    mod_before: Option<i64>,
    cre_after: Option<i64>,
    cre_before: Option<i64>,
    gitignore: Option<&'a GitignoreMatcher>,
}

fn entry_matches_filters(
    entry: &IndexEntry,
    rel: &str,
    f: &SearchFilters<'_>,
    from_index: bool,
    name_buf: &mut String,
    rel_buf: &mut String,
) -> Option<i64> {
    let name = entry.name();
    let is_dir = entry.is_dir;
    let mtime_ms = entry.mtime_ms;
    let ctime_ms = entry.ctime_ms;
    if rel.is_empty() {
        return None;
    }
    if (f.walk_file_type == "file" && is_dir) || (f.walk_file_type == "dir" && !is_dir) {
        return None;
    }
    if !f.include_hidden && rel.split('/').any(|s| s.starts_with('.')) {
        return None;
    }
    if (!from_index || f.has_extra_skip_dirs) && !f.skip_dirs.is_empty() {
        for seg in rel.split('/') {
            if (is_dir || seg != name) && f.skip_dirs.contains(&seg.to_ascii_lowercase()) {
                return None;
            }
        }
    }
    if let Some(gi) = f.gitignore
        && gi.is_ignored(rel)
    {
        return None;
    }
    if !f.allow_all_exts && !is_dir {
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        if !f.exts.contains(&ext) {
            return None;
        }
    }
    if f.mod_after.is_some_and(|v| mtime_ms < v)
        || f.mod_before.is_some_and(|v| mtime_ms > v)
        || f.cre_after.is_some_and(|v| ctime_ms < v)
        || f.cre_before.is_some_and(|v| ctime_ms > v)
    {
        return None;
    }
    matches_name_buf(name, rel, f.groups, f.keywords, f.case_sensitive, name_buf, rel_buf)
}

fn walk_cold_entries(
    st: &crate::core::config::ConfigState,
    walk_root: &Path,
    max_depth: usize,
    want_content: bool,
    f: &SearchFilters<'_>,
) -> Vec<(PathBuf, String, bool, u64, i64, i64, i64)> {
    let (initial_in_browser, needs_full_lexical) = root_needs_full_lexical_check(st, walk_root);

    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, String, usize, bool)> =
        vec![(walk_root.to_path_buf(), String::new(), 0, initial_in_browser)];

    while let Some((dir, rel_dir, depth, in_browser)) = stack.pop() {
        if depth >= max_depth {
            continue;
        }
        for (name, is_dir, is_symlink, size, mtime_ms, ctime_ms) in read_dir_fast(&dir) {
            if !f.include_hidden && name.starts_with('.') {
                continue;
            }
            if is_dir && !f.skip_dirs.is_empty() && f.skip_dirs.contains(&name.to_ascii_lowercase()) {
                continue;
            }
            let (guard_res, next_browser) =
                assert_public_child_name(st, &name, is_dir, in_browser, needs_full_lexical);
            if guard_res.is_err() {
                continue;
            }
            let path = dir.join(&name);
            if is_symlink {
                let real = crate::core::config::canonicalize_existing_prefix(&path);
                if RuntimeConfig::assert_public_path_lexical(st, &real).is_err() {
                    continue;
                }
            }
            if needs_full_lexical && RuntimeConfig::assert_public_path_lexical(st, &path).is_err() {
                continue;
            }
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            if let Some(gi) = f.gitignore
                && gi.is_ignored(&rel)
            {
                continue;
            }
            if is_dir {
                if !want_content && f.walk_file_type != "file"
                    && let Some(score) = matches_name(&name, &rel, f.groups, f.keywords, f.case_sensitive)
                    && f.mod_after.is_none_or(|v| mtime_ms >= v)
                    && f.mod_before.is_none_or(|v| mtime_ms <= v)
                    && f.cre_after.is_none_or(|v| ctime_ms >= v)
                    && f.cre_before.is_none_or(|v| ctime_ms <= v)
                {
                    out.push((path.clone(), name, true, 0, mtime_ms, ctime_ms, score));
                    if out.len() >= 5000 {
                        return out;
                    }
                }
                if !is_symlink && depth + 1 < max_depth {
                    stack.push((path, rel, depth + 1, next_browser));
                }
                continue;
            }
            if f.walk_file_type == "dir" {
                continue;
            }
            if want_content && size > MAX_CONTENT_SCAN_BYTES {
                continue;
            }
            if !f.allow_all_exts {
                let ext = name
                    .rsplit_once('.')
                    .map(|(_, e)| e.to_ascii_lowercase())
                    .unwrap_or_default();
                if !f.exts.contains(&ext) {
                    continue;
                }
            }
            if f.mod_after.is_some_and(|v| mtime_ms < v)
                || f.mod_before.is_some_and(|v| mtime_ms > v)
                || f.cre_after.is_some_and(|v| ctime_ms < v)
                || f.cre_before.is_some_and(|v| ctime_ms > v)
            {
                continue;
            }
            let Some(score) = matches_name(&name, &rel, f.groups, f.keywords, f.case_sensitive) else {
                continue;
            };
            out.push((path, name, false, size, mtime_ms, ctime_ms, score));
            if !want_content && out.len() >= 5000 {
                return out;
            }
        }
    }
    out
}

fn sub_rel_under<'a>(entry: &'a IndexEntry, rel_prefix: &str) -> Option<&'a str> {
    if rel_prefix.is_empty() {
        Some(entry.rel_path.as_str())
    } else {
        entry
            .rel_path
            .strip_prefix(rel_prefix)
            .and_then(|s| s.strip_prefix('/'))
    }
}

struct SearchFilesTool;
impl ToolHandler for SearchFilesTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "search_files",
            "title": "Search files and content",
            "description": "Search filenames/content with contextLines, outputMode, gitignore, and index acceleration.",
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
                    "respectGitignore": { "type": "boolean" },
                    "contextLines": { "type": "integer", "minimum": 0, "maximum": 10 },
                    "outputMode": { "type": "string", "enum": ["snippets", "files_only", "count"] },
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
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let content_q = args
                .get("content")
                .or_else(|| args.get("query"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let is_regex = args.get("isRegex").and_then(|v| v.as_bool()).unwrap_or(false);
            let case_sensitive = args.get("caseSensitive").and_then(|v| v.as_bool()).unwrap_or(false);
            let include_hidden = args.get("includeHidden").and_then(|v| v.as_bool()).unwrap_or(false);
            let filter_dirs = args.get("filterDirs").and_then(|v| v.as_bool()).unwrap_or(true);
            let respect_gitignore = args.get("respectGitignore").and_then(|v| v.as_bool()).unwrap_or(true);
            let context_lines = args.get("contextLines").and_then(|v| v.as_u64()).unwrap_or(0).min(10) as usize;
            let output_mode = match args.get("outputMode").and_then(|v| v.as_str()).unwrap_or("snippets") {
                "files_only" => OutputMode::FilesOnly,
                "count" => OutputMode::Count,
                _ => OutputMode::Snippets,
            };
            let max_depth = args.get("maxDepth").and_then(|v| v.as_u64()).unwrap_or(12).max(1) as usize;
            let max_results = args.get("maxResults").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 500) as usize;
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let file_type = args.get("fileType").and_then(|v| v.as_str()).unwrap_or("any").to_string();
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
            let mut has_extra_skip_dirs = false;
            if let Some(arr) = args.get("excludeDirs").and_then(|v| v.as_array()) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        let low = s.trim().to_ascii_lowercase();
                        if !low.is_empty() {
                            if !DEFAULT_SKIP_DIRS.iter().any(|d| d.eq_ignore_ascii_case(&low)) {
                                has_extra_skip_dirs = true;
                            }
                            skip_dirs.insert(low);
                        }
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

            let (content_matcher, trigram_anchor) = if !content_q.is_empty() {
                if !is_regex && case_sensitive {
                    (
                        Some(ContentMatcher::LiteralCs(content_q.as_bytes().to_vec())),
                        if content_q.len() >= 3 { Some(content_q.clone()) } else { None },
                    )
                } else {
                    let pat = if is_regex {
                        content_q.clone()
                    } else {
                        regex::escape(&content_q)
                    };
                    match BytesRegexBuilder::new(&pat)
                        .case_insensitive(!case_sensitive)
                        .build()
                    {
                        Ok(re) => {
                            let anchor = if !is_regex && content_q.len() >= 3 {
                                Some(content_q.clone())
                            } else {
                                extract_regex_literal_anchor(&pat)
                            };
                            (Some(ContentMatcher::Regex(re)), anchor)
                        }
                        Err(e) => return error_result(format!("Invalid regex: {e}"), Some("INVALID_ARGUMENTS")),
                    }
                }
            } else {
                (None, None)
            };

            let groups = compile_pattern_groups(pattern, case_sensitive);
            let mut backend = "rust-walk";
            let mut index_hit = false;
            let mut results: Vec<SearchEntry> = Vec::new();

            if content_matcher.is_none()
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
                    if !crate::core::config::is_path_inside(&root, &p)
                        && !crate::core::config::is_path_inside(
                            &root,
                            &crate::core::config::canonicalize_existing_prefix(&p),
                        )
                    {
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
                        match_count: 0,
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
                let walk_res = tokio::task::spawn_blocking(move || {
                    let st = cfg.snapshot();
                    let gitignore = if respect_gitignore {
                        GitignoreMatcher::load(&walk_root)
                    } else {
                        None
                    };
                    let filters = SearchFilters {
                        walk_file_type: &file_type,
                        include_hidden,
                        skip_dirs: &skip_dirs,
                        has_extra_skip_dirs,
                        exts: &exts,
                        allow_all_exts,
                        groups: &groups,
                        keywords: &keywords,
                        case_sensitive,
                        mod_after,
                        mod_before,
                        cre_after,
                        cre_before,
                        gitignore: gitignore.as_ref(),
                    };
                    let can_use_index = !include_hidden && filter_dirs && max_depth >= 1;
                    let idx_opt = if can_use_index {
                        cfg.workspace_index().get_or_build(&walk_root, &cfg, &st)
                    } else {
                        None
                    };

                    if let Some((root_idx, rel_prefix, was_warm)) = idx_opt {
                        if let Some(matcher) = content_matcher {
                            let trigrams_was_warm = root_idx.ensure_trigrams_built();
                            let hit_flag = was_warm && trigrams_was_warm;
                            let use_trigrams = trigram_anchor
                                .as_deref()
                                .and_then(|a| root_idx.candidate_indices_for_literal(a));
                            if let Some((cand_ids, true)) = use_trigrams {
                                let verify_one = |cid: usize, nb: &mut String, rb: &mut String, buf: &mut Vec<u8>| -> Option<SearchEntry> {
                                    let (entry, cached) = root_idx.get_entry_and_cached_text(cid)?;
                                    if entry.is_dir || entry.rel_path.is_empty() {
                                        return None;
                                    }
                                    let sub_rel = sub_rel_under(&entry, &rel_prefix)?;
                                    let depth = sub_rel.bytes().filter(|&b| b == b'/').count() + 1;
                                    if depth > max_depth {
                                        return None;
                                    }
                                    let score = entry_matches_filters(
                                        &entry,
                                        sub_rel,
                                        &filters,
                                        true,
                                        nb,
                                        rb,
                                    )?;
                                    let (hits, match_count) = if let Some(bytes) = cached {
                                        collect_hits_from_bytes(&bytes, &matcher, 5, context_lines, output_mode)
                                    } else {
                                        search_file_with_buf(&entry.abs_path, entry.size, &matcher, 5, context_lines, output_mode, buf)
                                    }?;
                                    Some(SearchEntry {
                                        path: entry.abs_path.clone(),
                                        name: entry.name().to_string(),
                                        is_dir: false,
                                        size: entry.size,
                                        mtime_ms: entry.mtime_ms,
                                        ctime_ms: entry.ctime_ms,
                                        score: score + match_count as i64 * 3,
                                        match_count,
                                        matches: hits,
                                    })
                                };
                                let out = if cand_ids.len() >= 64 {
                                    let workers = std::thread::available_parallelism()
                                        .map(|n| n.get())
                                        .unwrap_or(4)
                                        .clamp(2, 8)
                                        .min(cand_ids.len());
                                    let chunk_size = cand_ids.len().div_ceil(workers);
                                    let mut merged = Vec::new();
                                    std::thread::scope(|scope| {
                                        let handles: Vec<_> = cand_ids
                                            .chunks(chunk_size)
                                            .map(|chunk| {
                                                let vref = &verify_one;
                                                scope.spawn(move || {
                                                    let mut local = Vec::new();
                                                    let mut nb = String::new();
                                                    let mut rb = String::new();
                                                    let mut buf = Vec::new();
                                                    for &cid in chunk {
                                                        if let Some(se) = vref(cid, &mut nb, &mut rb, &mut buf) {
                                                            local.push(se);
                                                        }
                                                    }
                                                    local
                                                })
                                            })
                                            .collect();
                                        for h in handles {
                                            if let Ok(local) = h.join() {
                                                merged.extend(local);
                                                if merged.len() >= 5000 {
                                                    merged.truncate(5000);
                                                    break;
                                                }
                                            }
                                        }
                                    });
                                    merged
                                } else {
                                    let mut out = Vec::new();
                                    let mut nb = String::new();
                                    let mut rb = String::new();
                                    let mut buf = Vec::new();
                                    for cid in cand_ids {
                                        if let Some(se) = verify_one(cid, &mut nb, &mut rb, &mut buf) {
                                            out.push(se);
                                            if out.len() >= 5000 {
                                                break;
                                            }
                                        }
                                    }
                                    out
                                };
                                return (out, hit_flag);
                            }

                            let entries = root_idx.snapshot_entries();
                            let mut out = Vec::new();
                            let mut buf = Vec::new();
                            let mut nb = String::new();
                            let mut rb = String::new();
                            for (idx_i, entry) in entries.into_iter().enumerate() {
                                if entry.is_dir || entry.rel_path.is_empty() {
                                    continue;
                                }
                                let Some(sub_rel) = sub_rel_under(&entry, &rel_prefix) else {
                                    continue;
                                };
                                let depth = sub_rel.bytes().filter(|&b| b == b'/').count() + 1;
                                if depth > max_depth {
                                    continue;
                                }
                                let Some(score) = entry_matches_filters(
                                    &entry,
                                    sub_rel,
                                    &filters,
                                    true,
                                    &mut nb,
                                    &mut rb,
                                ) else {
                                    continue;
                                };
                                let cached = root_idx.get_entry_and_cached_text(idx_i).and_then(|(_, c)| c);
                                let hits = if let Some(bytes) = cached {
                                    collect_hits_from_bytes(&bytes, &matcher, 5, context_lines, output_mode)
                                } else {
                                    search_file_with_buf(&entry.abs_path, entry.size, &matcher, 5, context_lines, output_mode, &mut buf)
                                };
                                if let Some((h, match_count)) = hits {
                                    out.push(SearchEntry {
                                        path: entry.abs_path.clone(),
                                        name: entry.name().to_string(),
                                        is_dir: false,
                                        size: entry.size,
                                        mtime_ms: entry.mtime_ms,
                                        ctime_ms: entry.ctime_ms,
                                        score: score + match_count as i64 * 3,
                                        match_count,
                                        matches: h,
                                    });
                                    if out.len() >= 5000 {
                                        break;
                                    }
                                }
                            }
                            return (out, hit_flag);
                        }

                        let mut nb = String::new();
                        let mut rb = String::new();
                        let matched = root_idx.query_filenames(|entry| {
                            if entry.rel_path.is_empty() {
                                return None;
                            }
                            let sub_rel = sub_rel_under(entry, &rel_prefix)?;
                            let depth = sub_rel.bytes().filter(|&b| b == b'/').count() + 1;
                            if depth > max_depth {
                                return None;
                            }
                            entry_matches_filters(
                                entry,
                                sub_rel,
                                &filters,
                                true,
                                &mut nb,
                                &mut rb,
                            )
                        });
                        let out: Vec<SearchEntry> = matched
                            .into_iter()
                            .take(5000)
                            .map(|(entry, score)| {
                                let name = entry.name().to_string();
                                SearchEntry {
                                    path: entry.abs_path,
                                    name,
                                    is_dir: entry.is_dir,
                                    size: entry.size,
                                    mtime_ms: entry.mtime_ms,
                                    ctime_ms: entry.ctime_ms,
                                    score,
                                    match_count: 0,
                                    matches: Vec::new(),
                                }
                            })
                            .collect();
                        return (out, was_warm);
                    }

                    // Cold fast path using FindFirstFileExW + zero-alloc child guard + memchr/bytes regex
                    let candidates = walk_cold_entries(
                        &st,
                        &walk_root,
                        max_depth,
                        content_matcher.is_some(),
                        &filters,
                    );
                    if let Some(matcher) = content_matcher {
                        let out = if candidates.len() >= 32 {
                            let workers = std::thread::available_parallelism()
                                .map(|n| n.get())
                                .unwrap_or(4)
                                .clamp(2, 8)
                                .min(candidates.len());
                            let chunk_size = candidates.len().div_ceil(workers);
                            let mut merged = Vec::new();
                            std::thread::scope(|scope| {
                                let handles: Vec<_> = candidates
                                    .chunks(chunk_size)
                                    .map(|chunk| {
                                        let m_ref = &matcher;
                                        scope.spawn(move || {
                                            thread_local! {
                                                static TLS_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
                                            }
                                            let mut local = Vec::new();
                                            TLS_BUF.with(|cell| {
                                                let mut buf = cell.borrow_mut();
                                                for (path, name, _is_dir, size, mtime_ms, ctime_ms, score) in chunk {
                                                    if let Some((hits, match_count)) = search_file_with_buf(path, *size, m_ref, 5, context_lines, output_mode, &mut buf) {
                                                        local.push(SearchEntry {
                                                            path: path.clone(),
                                                            name: name.clone(),
                                                            is_dir: false,
                                                            size: *size,
                                                            mtime_ms: *mtime_ms,
                                                            ctime_ms: *ctime_ms,
                                                            score: *score + match_count as i64 * 3,
                                                            match_count,
                                                            matches: hits,
                                                        });
                                                    }
                                                }
                                            });
                                            local
                                        })
                                    })
                                    .collect();
                                for h in handles {
                                    if let Ok(local) = h.join() {
                                        merged.extend(local);
                                        if merged.len() >= 5000 {
                                            merged.truncate(5000);
                                            break;
                                        }
                                    }
                                }
                            });
                            merged
                        } else {
                            let mut out = Vec::new();
                            let mut buf = Vec::new();
                            for (path, name, _is_dir, size, mtime_ms, ctime_ms, score) in candidates {
                                if let Some((hits, match_count)) = search_file_with_buf(&path, size, &matcher, 5, context_lines, output_mode, &mut buf) {
                                    out.push(SearchEntry {
                                        path,
                                        name,
                                        is_dir: false,
                                        size,
                                        mtime_ms,
                                        ctime_ms,
                                        score: score + match_count as i64 * 3,
                                        match_count,
                                        matches: hits,
                                    });
                                    if out.len() >= 5000 {
                                        break;
                                    }
                                }
                            }
                            out
                        };
                        (out, false)
                    } else {
                        let out = candidates
                            .into_iter()
                            .map(|(path, name, is_dir, size, mtime_ms, ctime_ms, score)| SearchEntry {
                                path,
                                name,
                                is_dir,
                                size,
                                mtime_ms,
                                ctime_ms,
                                score,
                                match_count: 0,
                                matches: Vec::new(),
                            })
                            .collect();
                        (out, false)
                    }
                })
                .await;
                match walk_res {
                    Ok((v, hit)) => {
                        results = v;
                        index_hit = hit;
                    }
                    Err(e) => return error_result(e.to_string(), Some("INTERNAL_ERROR")),
                }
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
                if output_mode == OutputMode::Count {
                    item["matchCount"] = json!(e.match_count);
                } else if output_mode == OutputMode::Snippets && !e.matches.is_empty() {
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
                "indexHit": index_hit,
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
