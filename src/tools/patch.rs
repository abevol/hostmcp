use crate::core::config::ConfigError;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const BEGIN_PATCH: &str = "*** Begin Patch";
const END_PATCH: &str = "*** End Patch";
const ADD_FILE: &str = "*** Add File: ";
const DELETE_FILE: &str = "*** Delete File: ";
const UPDATE_FILE: &str = "*** Update File: ";
const MOVE_TO: &str = "*** Move to: ";
const END_OF_FILE: &str = "*** End of File";

#[derive(Debug, Clone)]
struct Hunk {
    header: String,
    old_start: Option<usize>,
    old_lines: Vec<String>,
    new_lines: Vec<String>,
    is_eof: bool,
}

#[derive(Debug, Clone)]
enum PatchOp {
    Add { path: String, lines: Vec<String> },
    Delete { path: String },
    Update { path: String, move_to: Option<String>, hunks: Vec<Hunk> },
}

#[derive(Debug, Clone)]
struct ParsedPatch {
    format: &'static str,
    ops: Vec<PatchOp>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchFileReport {
    pub action: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub move_to: Option<String>,
    pub hunks_applied: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PatchSummary {
    pub added: usize,
    pub updated: usize,
    pub moved: usize,
    pub deleted: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchResult {
    pub ok: bool,
    pub dry_run: bool,
    pub format: String,
    pub summary: PatchSummary,
    pub files: Vec<PatchFileReport>,
}

fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn detect_eol(text: &str) -> &'static str {
    if text.contains("\r\n") { "\r\n" } else { "\n" }
}

fn split_lines_preserve_final(text: &str) -> (Vec<String>, bool) {
    let norm = normalize_newlines(text);
    if norm.is_empty() {
        return (Vec::new(), false);
    }
    let had_trailing = norm.ends_with('\n');
    let mut lines: Vec<String> = norm.split('\n').map(ToOwned::to_owned).collect();
    if had_trailing {
        lines.pop();
    }
    (lines, had_trailing)
}

fn join_lines_preserve_final(lines: &[String], had_trailing: bool, eol: &str) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut body = lines.join(eol);
    if had_trailing {
        body.push_str(eol);
    }
    body
}

fn parse_codex_patch(patch_text: &str) -> Result<ParsedPatch, String> {
    let raw_lines: Vec<String> = normalize_newlines(patch_text)
        .split('\n')
        .map(ToOwned::to_owned)
        .collect();
    let Some(start) = raw_lines.iter().position(|l| l.trim() == BEGIN_PATCH) else {
        return Err("Codex patch must start with '*** Begin Patch'.".into());
    };
    let Some(end_rel) = raw_lines[start + 1..].iter().position(|l| l.trim() == END_PATCH) else {
        return Err("Codex patch must end with '*** End Patch'.".into());
    };
    let lines = &raw_lines[start + 1..start + 1 + end_rel];
    let mut ops = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line = &lines[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix(ADD_FILE) {
            let target = rest.trim().to_string();
            if target.is_empty() {
                return Err("Add File operation is missing a path.".into());
            }
            i += 1;
            let mut content_lines = Vec::new();
            while i < lines.len() && !lines[i].starts_with("*** ") {
                if let Some(body) = lines[i].strip_prefix('+') {
                    content_lines.push(body.to_string());
                } else {
                    return Err(format!("Invalid Add File line for \"{target}\": expected '+' prefix."));
                }
                i += 1;
            }
            ops.push(PatchOp::Add { path: target, lines: content_lines });
            continue;
        }
        if let Some(rest) = line.strip_prefix(DELETE_FILE) {
            let target = rest.trim().to_string();
            if target.is_empty() {
                return Err("Delete File operation is missing a path.".into());
            }
            ops.push(PatchOp::Delete { path: target });
            i += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix(UPDATE_FILE) {
            let target = rest.trim().to_string();
            if target.is_empty() {
                return Err("Update File operation is missing a path.".into());
            }
            i += 1;
            let mut move_to = None;
            if i < lines.len() && let Some(dest) = lines[i].strip_prefix(MOVE_TO) {
                let d = dest.trim();
                if d.is_empty() {
                    return Err(format!("Move to target is empty for \"{target}\"."));
                }
                move_to = Some(d.to_string());
                i += 1;
            }
            let mut hunks = Vec::new();
            let mut current: Option<Hunk> = None;
            while i < lines.len() {
                let cur = &lines[i];
                if cur.starts_with(ADD_FILE) || cur.starts_with(DELETE_FILE) || cur.starts_with(UPDATE_FILE) {
                    break;
                }
                if cur == END_OF_FILE {
                    if let Some(h) = current.as_mut() {
                        h.is_eof = true;
                    }
                    i += 1;
                    continue;
                }
                if let Some(hdr) = cur.strip_prefix("@@") {
                    if let Some(h) = current.take() {
                        hunks.push(h);
                    }
                    current = Some(Hunk {
                        header: hdr.trim().to_string(),
                        old_start: None,
                        old_lines: Vec::new(),
                        new_lines: Vec::new(),
                        is_eof: false,
                    });
                    i += 1;
                    continue;
                }
                if current.is_none() {
                    if cur.trim().is_empty() {
                        i += 1;
                        continue;
                    }
                    current = Some(Hunk {
                        header: String::new(),
                        old_start: None,
                        old_lines: Vec::new(),
                        new_lines: Vec::new(),
                        is_eof: false,
                    });
                }
                let h = current.as_mut().unwrap();
                if cur.is_empty() {
                    h.old_lines.push(String::new());
                    h.new_lines.push(String::new());
                } else if let Some(b) = cur.strip_prefix(' ') {
                    h.old_lines.push(b.to_string());
                    h.new_lines.push(b.to_string());
                } else if let Some(b) = cur.strip_prefix('-') {
                    h.old_lines.push(b.to_string());
                } else if let Some(b) = cur.strip_prefix('+') {
                    h.new_lines.push(b.to_string());
                } else {
                    return Err(format!("Invalid hunk line in \"{target}\": \"{cur}\""));
                }
                i += 1;
            }
            if let Some(h) = current.take() {
                hunks.push(h);
            }
            if hunks.is_empty() && move_to.is_none() {
                return Err(format!("Update File \"{target}\" has no hunks and no Move to target."));
            }
            ops.push(PatchOp::Update { path: target, move_to, hunks });
            continue;
        }
        return Err(format!("Unexpected patch directive: \"{line}\""));
    }

    if ops.is_empty() {
        return Err("Patch contains no file operations.".into());
    }
    Ok(ParsedPatch { format: "codex", ops })
}

fn strip_diff_prefix(raw: &str) -> String {
    let clean = raw.split('\t').next().unwrap_or("").trim();
    if clean == "/dev/null" {
        return "/dev/null".to_string();
    }
    if let Some(rest) = clean.strip_prefix("a/").or_else(|| clean.strip_prefix("b/")) {
        return rest.to_string();
    }
    clean.to_string()
}

fn unified_hunk_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$").unwrap())
}

fn parse_unified_diff(patch_text: &str) -> Result<ParsedPatch, String> {
    let lines: Vec<String> = normalize_newlines(patch_text)
        .split('\n')
        .map(ToOwned::to_owned)
        .collect();
    let mut ops = Vec::new();
    let mut i = 0usize;
    let hunk_re = unified_hunk_re();

    while i < lines.len() {
        if lines[i].starts_with("diff --git ") || !lines[i].starts_with("--- ") {
            i += 1;
            continue;
        }
        let old_path = strip_diff_prefix(&lines[i][4..]);
        i += 1;
        if i >= lines.len() || !lines[i].starts_with("+++ ") {
            return Err(format!("Unified diff missing '+++' header after '--- {old_path}'."));
        }
        let new_path = strip_diff_prefix(&lines[i][4..]);
        i += 1;

        let mut hunks = Vec::new();
        while i < lines.len() && !lines[i].starts_with("--- ") && !lines[i].starts_with("diff --git ") {
            let line = &lines[i];
            if !line.starts_with("@@") {
                i += 1;
                continue;
            }
            let Some(cap) = hunk_re.captures(line) else {
                return Err(format!("Invalid unified diff hunk header: \"{line}\""));
            };
            let old_start = cap[1].parse::<usize>().ok();
            let header = cap[5].trim().to_string();
            let mut hunk = Hunk {
                header,
                old_start,
                old_lines: Vec::new(),
                new_lines: Vec::new(),
                is_eof: false,
            };
            i += 1;
            while i < lines.len() {
                let cur = &lines[i];
                if cur.starts_with("@@") || cur.starts_with("--- ") || cur.starts_with("diff --git ") {
                    break;
                }
                if cur.starts_with("\\ No newline at end of file") {
                    i += 1;
                    continue;
                }
                if let Some(b) = cur.strip_prefix(' ') {
                    hunk.old_lines.push(b.to_string());
                    hunk.new_lines.push(b.to_string());
                } else if let Some(b) = cur.strip_prefix('-') {
                    hunk.old_lines.push(b.to_string());
                } else if let Some(b) = cur.strip_prefix('+') {
                    hunk.new_lines.push(b.to_string());
                } else if cur.is_empty() && i + 1 == lines.len() {
                    i += 1;
                    break;
                } else if cur.is_empty() {
                    hunk.old_lines.push(String::new());
                    hunk.new_lines.push(String::new());
                } else {
                    return Err(format!("Invalid unified diff hunk line: \"{cur}\""));
                }
                i += 1;
            }
            hunks.push(hunk);
        }

        if old_path == "/dev/null" && new_path != "/dev/null" {
            let added = hunks.into_iter().flat_map(|h| h.new_lines).collect();
            ops.push(PatchOp::Add { path: new_path, lines: added });
        } else if new_path == "/dev/null" && old_path != "/dev/null" {
            ops.push(PatchOp::Delete { path: old_path });
        } else {
            let move_to = if new_path != old_path { Some(new_path) } else { None };
            ops.push(PatchOp::Update { path: old_path, move_to, hunks });
        }
    }

    if ops.is_empty() {
        return Err("Could not parse any valid patch operations.".into());
    }
    Ok(ParsedPatch { format: "unified", ops })
}

fn find_sequence(haystack: &[String], needle: &[String], start_at: usize, fuzzy: bool, prefer_end: bool) -> Option<usize> {
    if needle.is_empty() {
        return Some(if prefer_end { haystack.len() } else { start_at.min(haystack.len()) });
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let max_start = haystack.len() - needle.len();
    let eq = |a: &str, b: &str| {
        if fuzzy {
            a.trim_end() == b.trim_end()
        } else {
            a == b
        }
    };
    let matches_at = |idx: usize| -> bool {
        (0..needle.len()).all(|j| eq(&haystack[idx + j], &needle[j]))
    };
    if prefer_end && matches_at(max_start) {
        return Some(max_start);
    }
    let clamped = start_at.min(max_start);
    (clamped..=max_start)
        .chain(0..clamped)
        .find(|&i| matches_at(i))
}

fn apply_hunks(original: &[String], hunks: &[Hunk], display: &str) -> Result<(Vec<String>, usize, usize), String> {
    let mut lines = original.to_vec();
    let mut cursor = 0usize;
    let mut added = 0usize;
    let mut removed = 0usize;

    for (idx, h) in hunks.iter().enumerate() {
        let mut search_start = cursor;
        if let Some(os) = h.old_start
            && os > 0
        {
            search_start = os - 1;
        } else if !h.header.is_empty()
            && let Some(anchor) = find_sequence(&lines, std::slice::from_ref(&h.header), cursor, true, false)
        {
            search_start = anchor;
        }

        let match_idx = find_sequence(&lines, &h.old_lines, search_start, false, h.is_eof)
            .or_else(|| find_sequence(&lines, &h.old_lines, search_start, true, h.is_eof))
            .ok_or_else(|| {
                let preview = h.old_lines.iter().take(3).cloned().collect::<Vec<_>>().join(" | ");
                let anchor = h
                    .old_lines
                    .iter()
                    .find(|l| !l.trim().is_empty())
                    .map(|l| l.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                let nearest = if !anchor.is_empty() {
                    lines
                        .iter()
                        .enumerate()
                        .filter_map(|(i, l)| {
                            let lt = l.trim().to_ascii_lowercase();
                            if lt.is_empty() {
                                return None;
                            }
                            let score: usize = if lt == anchor {
                                1000
                            } else if lt.contains(&anchor) || anchor.contains(&lt) {
                                500
                            } else {
                                anchor
                                    .split_whitespace()
                                    .filter(|tok| tok.len() >= 2 && lt.contains(tok))
                                    .count()
                                    * 20
                            };
                            (score > 0).then_some((score, i + 1, l.trim()))
                        })
                        .max_by_key(|(s, _, _)| *s)
                        .map(|(_, ln, txt)| {
                            let short: String = txt.chars().take(120).collect();
                            format!(" Nearest match at line {ln}: \"{short}\"")
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                format!("Failed to match hunk #{} in \"{display}\". Expected: {preview}{nearest}", idx + 1)
            })?;

        lines.splice(match_idx..match_idx + h.old_lines.len(), h.new_lines.clone());
        cursor = match_idx + h.new_lines.len();
        removed += h.old_lines.len();
        added += h.new_lines.len();
    }
    Ok((lines, added, removed))
}

pub fn apply_patch_operations<F>(
    patch: &str,
    cwd: Option<&str>,
    dry_run: bool,
    resolve_path: F,
) -> Result<PatchResult, String>
where
    F: Fn(&str, bool) -> Result<PathBuf, ConfigError>,
{
    let parsed = if patch.contains(BEGIN_PATCH) {
        parse_codex_patch(patch)?
    } else {
        parse_unified_diff(patch)?
    };
    let base_dir = match cwd {
        Some(c) if !c.trim().is_empty() => Some(resolve_path(c, true).map_err(|e| e.to_string())?),
        _ => None,
    };
    let resolve_target = |raw: &str, must_exist: bool| -> Result<PathBuf, String> {
        let p = Path::new(raw);
        let full = match (&base_dir, p.is_absolute()) {
            (Some(base), false) => base.join(p).display().to_string(),
            _ => raw.to_string(),
        };
        resolve_path(&full, must_exist).map_err(|e| e.to_string())
    };

    let mut virtual_files: BTreeMap<PathBuf, Option<(String, &'static str)>> = BTreeMap::new();
    let mut staged_writes: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut staged_deletes: BTreeSet<PathBuf> = BTreeSet::new();
    let mut report = Vec::new();
    let mut summary = PatchSummary { added: 0, updated: 0, moved: 0, deleted: 0 };

    let read_virtual = |vf: &mut BTreeMap<PathBuf, Option<(String, &'static str)>>, path: &PathBuf| -> Result<(String, &'static str), String> {
        if let Some(entry) = vf.get(path) {
            return entry
                .clone()
                .ok_or_else(|| format!("File \"{}\" was already deleted by an earlier patch operation.", path.display()));
        }
        let raw = fs::read_to_string(path).map_err(|e| format!("Failed reading \"{}\": {e}", path.display()))?;
        let eol = detect_eol(&raw);
        let tuple = (raw, eol);
        vf.insert(path.clone(), Some(tuple.clone()));
        Ok(tuple)
    };

    for op in parsed.ops {
        match op {
            PatchOp::Add { path, lines } => {
                let abs = resolve_target(&path, false)?;
                let content = if lines.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", lines.join("\n"))
                };
                virtual_files.insert(abs.clone(), Some((content.clone(), "\n")));
                staged_writes.insert(abs.clone(), content);
                staged_deletes.remove(&abs);
                summary.added += 1;
                report.push(PatchFileReport {
                    action: "add".into(),
                    path: abs.display().to_string(),
                    move_to: None,
                    hunks_applied: 1,
                    lines_added: lines.len(),
                    lines_removed: 0,
                });
            }
            PatchOp::Delete { path } => {
                let abs = resolve_target(&path, true)?;
                let _ = read_virtual(&mut virtual_files, &abs)?;
                virtual_files.insert(abs.clone(), None);
                staged_writes.remove(&abs);
                staged_deletes.insert(abs.clone());
                summary.deleted += 1;
                report.push(PatchFileReport {
                    action: "delete".into(),
                    path: abs.display().to_string(),
                    move_to: None,
                    hunks_applied: 0,
                    lines_added: 0,
                    lines_removed: 0,
                });
            }
            PatchOp::Update { path, move_to, hunks } => {
                let abs = resolve_target(&path, true)?;
                let (raw, eol) = read_virtual(&mut virtual_files, &abs)?;
                let (lines, had_trailing) = split_lines_preserve_final(&raw);
                let hunk_count = hunks.len();
                let (next_lines, added, removed) = if hunk_count > 0 {
                    apply_hunks(&lines, &hunks, &path)?
                } else {
                    (lines, 0, 0)
                };
                let next_content = join_lines_preserve_final(&next_lines, had_trailing, eol);

                if let Some(dest_raw) = move_to {
                    let dest = resolve_target(&dest_raw, false)?;
                    virtual_files.insert(abs.clone(), None);
                    virtual_files.insert(dest.clone(), Some((next_content.clone(), eol)));
                    if dest != abs {
                        staged_writes.remove(&abs);
                        staged_deletes.insert(abs.clone());
                    }
                    staged_writes.insert(dest.clone(), next_content);
                    staged_deletes.remove(&dest);
                    summary.moved += 1;
                    report.push(PatchFileReport {
                        action: "move".into(),
                        path: abs.display().to_string(),
                        move_to: Some(dest.display().to_string()),
                        hunks_applied: hunk_count,
                        lines_added: added,
                        lines_removed: removed,
                    });
                } else {
                    virtual_files.insert(abs.clone(), Some((next_content.clone(), eol)));
                    staged_writes.insert(abs.clone(), next_content);
                    staged_deletes.remove(&abs);
                    summary.updated += 1;
                    report.push(PatchFileReport {
                        action: "update".into(),
                        path: abs.display().to_string(),
                        move_to: None,
                        hunks_applied: hunk_count,
                        lines_added: added,
                        lines_removed: removed,
                    });
                }
            }
        }
    }

    if !dry_run {
        for (abs, content) in staged_writes {
            if let Some(parent) = abs.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&abs, content).map_err(|e| e.to_string())?;
        }
        for abs in staged_deletes {
            let _ = fs::remove_file(&abs);
        }
    }

    Ok(PatchResult {
        ok: true,
        dry_run,
        format: parsed.format.to_string(),
        summary,
        files: report,
    })
}
