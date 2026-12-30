use crate::core::config::{
    assert_public_child_name, canonicalize_existing_prefix, is_norm_path_inside,
    normalize_path_key, root_needs_full_lexical_check, ConfigState, RuntimeConfig,
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_INDEX_BUDGET_MB: usize = 8;
const MAX_INDEX_FILES_PER_ROOT: usize = 100_000;
const MAX_HOT_FILE_BYTES: u64 = 64 * 1024;
const MAX_TRIGRAM_FILE_BYTES: u64 = 2 * 1024 * 1024;
const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "target", ".pnpm-store", "__pycache__", ".venv",
    "dist", "build", ".next", ".cache", "WinSxS", "$Recycle.Bin",
];

#[derive(Debug, Clone)]
pub struct IndexEntry {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub name_start: u32,
    pub is_dir: bool,
    pub size: u64,
    pub mtime_ms: i64,
    pub ctime_ms: i64,
    pub has_trigrams: bool,
}

impl IndexEntry {
    pub fn name(&self) -> &str {
        &self.rel_path[self.name_start as usize..]
    }
}

struct HotTextCache {
    entries: HashMap<String, (i64, u64, Arc<Vec<u8>>)>,
    order: VecDeque<String>,
    current_bytes: usize,
    max_bytes: usize,
}

impl HotTextCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            current_bytes: 0,
            max_bytes,
        }
    }

    fn get(&self, key: &str, mtime_ms: i64, size: u64) -> Option<Arc<Vec<u8>>> {
        let (m, s, data) = self.entries.get(key)?;
        if *m == mtime_ms && *s == size {
            Some(Arc::clone(data))
        } else {
            None
        }
    }

    fn insert(&mut self, key: String, mtime_ms: i64, size: u64, data: Arc<Vec<u8>>) {
        let len = data.len();
        if self.max_bytes == 0 || len > self.max_bytes || len as u64 > MAX_HOT_FILE_BYTES {
            return;
        }
        if let Some((_, _, old)) = self.entries.remove(&key) {
            self.current_bytes = self.current_bytes.saturating_sub(old.len());
        }
        while self.current_bytes + len > self.max_bytes {
            let Some(evict_key) = self.order.pop_front() else {
                break;
            };
            if let Some((_, _, old)) = self.entries.remove(&evict_key) {
                self.current_bytes = self.current_bytes.saturating_sub(old.len());
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, (mtime_ms, size, data));
        self.current_bytes += len;
    }

    fn remove(&mut self, key: &str) {
        if let Some((_, _, old)) = self.entries.remove(key) {
            self.current_bytes = self.current_bytes.saturating_sub(old.len());
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.current_bytes = 0;
    }
}

struct RootSnapshot {
    entries: Vec<IndexEntry>,
    path_to_idx: HashMap<String, usize>,
    trigrams: HashMap<u32, Vec<u32>>,
    trigram_bytes: usize,
    meta_bytes: usize,
    trigram_budget: usize,
    trigram_complete: bool,
    hot_text: HotTextCache,
    #[allow(dead_code)]
    built_ms: i64,
}

impl RootSnapshot {
    fn total_bytes(&self) -> usize {
        self.meta_bytes + self.trigram_bytes + self.hot_text.current_bytes
    }

    fn remove_trigrams_for(&mut self, entry_idx: u32) {
        self.trigrams.retain(|_, list| {
            if let Ok(pos) = list.binary_search(&entry_idx) {
                list.remove(pos);
                self.trigram_bytes = self.trigram_bytes.saturating_sub(4);
            }
            if list.is_empty() {
                self.trigram_bytes = self.trigram_bytes.saturating_sub(32);
                false
            } else {
                true
            }
        });
    }
}

fn make_rel_key(rel: &str) -> String {
    if cfg!(windows) {
        rel.to_ascii_lowercase()
    } else {
        rel.to_string()
    }
}

fn has_skipped_dir_segment(rel: &str) -> bool {
    rel.split('/')
        .any(|seg| DEFAULT_SKIP_DIRS.iter().any(|s| s.eq_ignore_ascii_case(seg)))
}

struct WatcherGuard {
    stop: Arc<AtomicBool>,
    #[cfg(windows)]
    stop_event: isize,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for WatcherGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        if self.stop_event != 0 {
            unsafe {
                windows_sys::Win32::System::Threading::SetEvent(
                    self.stop_event as windows_sys::Win32::Foundation::HANDLE,
                );
            }
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        #[cfg(windows)]
        if self.stop_event != 0 {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(
                    self.stop_event as windows_sys::Win32::Foundation::HANDLE,
                );
            }
        }
    }
}

pub struct RootIndex {
    pub root: PathBuf,
    pub root_norm: String,
    pub cfg: RuntimeConfig,
    pub epoch: AtomicU64,
    pub needs_rebuild: AtomicBool,
    pub trigrams_ready: AtomicBool,
    pub watcher_active: AtomicBool,
    trigram_build_lock: Mutex<()>,
    snapshot: RwLock<RootSnapshot>,
    #[allow(dead_code)]
    watcher: Mutex<Option<WatcherGuard>>,
}

impl RootIndex {
    pub fn snapshot_entries(&self) -> Vec<IndexEntry> {
        self.snapshot.read().map(|g| g.entries.clone()).unwrap_or_default()
    }

    pub fn query_filenames<T, F>(&self, mut accept: F) -> Vec<(IndexEntry, T)>
    where
        F: FnMut(&IndexEntry) -> Option<T>,
    {
        let Ok(guard) = self.snapshot.read() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in &guard.entries {
            if let Some(score) = accept(entry) {
                out.push((entry.clone(), score));
            }
        }
        out
    }

    pub fn ensure_trigrams_built(&self) -> bool {
        if self.trigrams_ready.load(Ordering::Acquire) {
            return true;
        }
        let _build_guard = self.trigram_build_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.trigrams_ready.load(Ordering::Acquire) {
            return true;
        }

        let (candidates, trigram_budget, hot_budget) = {
            let Ok(guard) = self.snapshot.read() else {
                return false;
            };
            let cands: Vec<(usize, PathBuf, String, u64, i64)> = guard
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !e.is_dir && !e.rel_path.is_empty() && e.size <= MAX_TRIGRAM_FILE_BYTES)
                .map(|(i, e)| (i, e.abs_path.clone(), make_rel_key(&e.rel_path), e.size, e.mtime_ms))
                .collect();
            (cands, guard.trigram_budget, guard.hot_text.max_bytes)
        };

        if trigram_budget == 0 {
            if let Ok(mut guard) = self.snapshot.write() {
                guard.trigram_complete = false;
            }
            self.trigrams_ready.store(true, Ordering::Release);
            return false;
        }

        type BuiltFileItem = (usize, String, i64, u64, Vec<u32>, Option<Vec<u8>>);
        let worker_count = if candidates.len() >= 16 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(2, 6)
                .min(candidates.len())
        } else {
            1
        };

        let mut scanned: Vec<BuiltFileItem> = Vec::with_capacity(candidates.len());
        let mut had_read_error = false;
        let hot_claimed = AtomicUsize::new(0);
        if worker_count == 1 {
            let mut buf = Vec::with_capacity(16 * 1024);
            for (idx, abs_path, rel_key, size, mtime_ms) in candidates {
                buf.clear();
                let Ok(mut f) = File::open(&abs_path) else {
                    had_read_error = true;
                    continue;
                };
                if (&mut f).take(MAX_TRIGRAM_FILE_BYTES).read_to_end(&mut buf).is_err() {
                    had_read_error = true;
                    continue;
                }
                if looks_binary(&buf) {
                    continue;
                }
                let tris = extract_file_trigrams(&buf);
                let hot = if size <= MAX_HOT_FILE_BYTES
                    && hot_budget > 0
                    && hot_claimed.fetch_add(buf.len(), Ordering::Relaxed) + buf.len() <= hot_budget
                {
                    Some(buf.clone())
                } else {
                    None
                };
                scanned.push((idx, rel_key, mtime_ms, size, tris, hot));
            }
        } else {
            let chunk_size = candidates.len().div_ceil(worker_count);
            let hot_claimed_ref = &hot_claimed;
            std::thread::scope(|scope| {
                let handles: Vec<_> = candidates
                    .chunks(chunk_size)
                    .map(|chunk| {
                        scope.spawn(move || {
                            let mut buf = Vec::with_capacity(16 * 1024);
                            let mut local = Vec::with_capacity(chunk.len());
                            let mut local_err = false;
                            for (idx, abs_path, rel_key, size, mtime_ms) in chunk {
                                buf.clear();
                                let Ok(mut f) = File::open(abs_path) else {
                                    local_err = true;
                                    continue;
                                };
                                if (&mut f).take(MAX_TRIGRAM_FILE_BYTES).read_to_end(&mut buf).is_err() {
                                    local_err = true;
                                    continue;
                                }
                                if looks_binary(&buf) {
                                    continue;
                                }
                                let tris = extract_file_trigrams(&buf);
                                let hot = if *size <= MAX_HOT_FILE_BYTES
                                    && hot_budget > 0
                                    && hot_claimed_ref.fetch_add(buf.len(), Ordering::Relaxed) + buf.len() <= hot_budget
                                {
                                    Some(buf.clone())
                                } else {
                                    None
                                };
                                local.push((*idx, rel_key.clone(), *mtime_ms, *size, tris, hot));
                            }
                            (local, local_err)
                        })
                    })
                    .collect();
                for h in handles {
                    if let Ok((local, err)) = h.join() {
                        scanned.extend(local);
                        had_read_error |= err;
                    } else {
                        had_read_error = true;
                    }
                }
            });
        }

        // Sort by entry index before locking so posting lists stay strictly sorted with zero post-sort.
        scanned.sort_unstable_by_key(|x| x.0);

        if let Ok(mut guard) = self.snapshot.write() {
            guard.trigrams.clear();
            guard.trigrams.reserve(4096);
            guard.trigram_bytes = 0;
            guard.hot_text.clear();
            let mut trigram_complete = !had_read_error;

            for (idx, rel_key, mtime_ms, size, tris, hot) in scanned {
                let Some(entry) = guard.entries.get(idx) else {
                    trigram_complete = false;
                    continue;
                };
                if entry.rel_path.is_empty() || entry.mtime_ms != mtime_ms || entry.size != size {
                    trigram_complete = false;
                    continue;
                }
                if trigram_complete && guard.trigram_bytes + 36 <= guard.trigram_budget {
                    let ei = idx as u32;
                    let mut inserted_all = true;
                    for t in tris {
                        if guard.trigram_bytes + 36 > guard.trigram_budget {
                            inserted_all = false;
                            break;
                        }
                        match guard.trigrams.entry(t) {
                            std::collections::hash_map::Entry::Occupied(mut occ) => {
                                occ.get_mut().push(ei);
                                guard.trigram_bytes += 4;
                            }
                            std::collections::hash_map::Entry::Vacant(vac) => {
                                vac.insert(vec![ei]);
                                guard.trigram_bytes += 36;
                            }
                        }
                    }
                    if inserted_all {
                        guard.entries[idx].has_trigrams = true;
                    } else {
                        trigram_complete = false;
                    }
                } else {
                    trigram_complete = false;
                }
                if let Some(bytes) = hot {
                    guard.hot_text.insert(rel_key, mtime_ms, size, Arc::new(bytes));
                }
            }
            guard.trigram_complete = trigram_complete;
            self.trigrams_ready.store(true, Ordering::Release);
        }
        false
    }

    pub fn candidate_indices_for_literal(&self, needle: &str) -> Option<(Vec<usize>, bool)> {
        let tris = extract_query_trigrams(needle);
        if tris.is_empty() {
            return None;
        }
        let guard = self.snapshot.read().ok()?;
        let mut lists: Vec<&Vec<u32>> = Vec::with_capacity(tris.len());
        for t in tris {
            let Some(list) = guard.trigrams.get(&t) else {
                // If trigrams are complete, absence guarantees 0 matches.
                return Some((Vec::new(), guard.trigram_complete));
            };
            lists.push(list);
        }
        lists.sort_by_key(|l| l.len());
        let mut acc: Vec<u32> = lists[0].clone();
        for list in &lists[1..] {
            acc = intersect_sorted(&acc, list);
            if acc.is_empty() {
                break;
            }
        }
        let out: Vec<usize> = acc.into_iter().map(|i| i as usize).collect();
        Some((out, guard.trigram_complete))
    }

    pub fn get_entry_and_cached_text(&self, idx: usize) -> Option<(IndexEntry, Option<Arc<Vec<u8>>>)> {
        let guard = self.snapshot.read().ok()?;
        let entry = guard.entries.get(idx)?.clone();
        let rel_key = make_rel_key(&entry.rel_path);
        let cached = guard.hot_text.get(&rel_key, entry.mtime_ms, entry.size);
        Some((entry, cached))
    }

    pub fn list_direct_and_sub(&self, rel_prefix: &str, max_depth: usize, include_hidden: bool) -> Vec<IndexEntry> {
        let Ok(guard) = self.snapshot.read() else {
            return Vec::new();
        };
        let norm_prefix = rel_prefix.trim_matches('/');
        let mut out = Vec::new();
        for entry in &guard.entries {
            let sub = if norm_prefix.is_empty() {
                entry.rel_path.as_str()
            } else if let Some(rest) = entry
                .rel_path
                .strip_prefix(norm_prefix)
                .and_then(|s| s.strip_prefix('/'))
            {
                rest
            } else {
                continue;
            };
            if sub.is_empty() {
                continue;
            }
            let depth = sub.bytes().filter(|&b| b == b'/').count() + 1;
            if depth > max_depth {
                continue;
            }
            if !include_hidden && sub.split('/').any(|seg| seg.starts_with('.')) {
                continue;
            }
            out.push(entry.clone());
        }
        out
    }

    pub fn cache_file_text(&self, rel_path: &str, mtime_ms: i64, size: u64, data: Arc<Vec<u8>>) {
        if size > MAX_HOT_FILE_BYTES {
            return;
        }
        let rel_key = make_rel_key(rel_path);
        if let Ok(mut guard) = self.snapshot.write() {
            guard.hot_text.insert(rel_key, mtime_ms, size, data);
        }
    }

    pub fn total_bytes(&self) -> usize {
        self.snapshot.read().map(|g| g.total_bytes()).unwrap_or(0)
    }

    pub fn entry_count(&self) -> usize {
        self.snapshot.read().map(|g| g.entries.len()).unwrap_or(0)
    }
}

pub struct WorkspaceIndex {
    budget_bytes: usize,
    roots: RwLock<HashMap<String, Arc<RootIndex>>>,
}

impl Default for WorkspaceIndex {
    fn default() -> Self {
        Self::new_from_env()
    }
}

impl WorkspaceIndex {
    pub fn new(budget_bytes: usize) -> Self {
        Self {
            budget_bytes,
            roots: RwLock::new(HashMap::new()),
        }
    }

    pub fn new_from_env() -> Self {
        Self::from_budget_mb_str(std::env::var("HOSTMCP_INDEX_BUDGET_MB").ok().as_deref())
    }

    pub fn from_budget_mb_str(raw: Option<&str>) -> Self {
        let mb = raw
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_INDEX_BUDGET_MB);
        Self::new(mb.saturating_mul(1024 * 1024))
    }

    pub fn is_enabled(&self) -> bool {
        self.budget_bytes > 0
    }

    pub fn budget_bytes(&self) -> usize {
        self.budget_bytes
    }

    pub fn find_covering_root(&self, abs_path: &Path) -> Option<(Arc<RootIndex>, String)> {
        if !self.is_enabled() {
            return None;
        }
        let guard = self.roots.read().ok()?;
        let lookup = |candidate: &Path| {
            let path_norm = normalize_path_key(candidate);
            let mut best: Option<(usize, Arc<RootIndex>)> = None;
            for (root_norm, idx) in guard.iter() {
                if is_norm_path_inside(root_norm, &path_norm)
                    && best.as_ref().is_none_or(|(len, _)| root_norm.len() > *len)
                {
                    best = Some((root_norm.len(), Arc::clone(idx)));
                }
            }
            let (root_len, root_idx) = best?;
            let rel = path_norm[root_len..].trim_start_matches('/').to_string();
            Some((root_idx, rel))
        };
        if let Some(found) = lookup(abs_path) {
            return Some(found);
        }
        let canonical = canonicalize_existing_prefix(abs_path);
        lookup(&canonical)
    }

    pub fn get_or_build(
        &self,
        root: &Path,
        cfg: &RuntimeConfig,
        st: &ConfigState,
    ) -> Option<(Arc<RootIndex>, String, bool /* was_warm */)> {
        if !self.is_enabled() || is_volume_root(root) {
            return None;
        }
        if let Some((existing, rel)) = self.find_covering_root(root) {
            if !existing.needs_rebuild.load(Ordering::Acquire) {
                return Some((existing, rel, true));
            }
            // Rebuild invalidated root in place under trigram_build_lock to prevent stale overwrite.
            let build_guard = existing.trigram_build_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !existing.needs_rebuild.load(Ordering::Acquire) {
                drop(build_guard);
                return Some((existing, rel, true));
            }
            let rebuilt = build_meta_snapshot(&existing.root, st, self.budget_bytes)?;
            if let Ok(mut guard) = existing.snapshot.write() {
                *guard = rebuilt;
            }
            existing.trigrams_ready.store(false, Ordering::Release);
            existing.needs_rebuild.store(false, Ordering::Release);
            existing.epoch.fetch_add(1, Ordering::AcqRel);
            drop(build_guard);
            return Some((existing, rel, false));
        }

        // Only lazily index roots that are actual subdirectories inside allowed roots.
        let canonical_root = canonicalize_existing_prefix(root);
        let root_norm = normalize_path_key(&canonical_root);
        let inside_allowed = st
            .allowed_roots_real_norm
            .iter()
            .any(|ar| is_norm_path_inside(ar, &root_norm));
        if !inside_allowed || !canonical_root.is_dir() {
            return None;
        }

        // Start OS watcher BEFORE taking the initial snapshot to prevent race gaps.
        let stop = Arc::new(AtomicBool::new(false));
        let root_index = Arc::new(RootIndex {
            root: canonical_root.clone(),
            root_norm: root_norm.clone(),
            cfg: cfg.clone(),
            epoch: AtomicU64::new(1),
            needs_rebuild: AtomicBool::new(false),
            trigrams_ready: AtomicBool::new(false),
            watcher_active: AtomicBool::new(false),
            trigram_build_lock: Mutex::new(()),
            snapshot: RwLock::new(RootSnapshot {
                entries: Vec::new(),
                path_to_idx: HashMap::new(),
                trigrams: HashMap::new(),
                trigram_bytes: 0,
                meta_bytes: 0,
                trigram_budget: self.budget_bytes / 2,
                trigram_complete: false,
                hot_text: HotTextCache::new((self.budget_bytes / 2).min(4 * 1024 * 1024)),
                built_ms: now_unix_ms(),
            }),
            watcher: Mutex::new(None),
        });

        let watcher_guard = start_os_watcher(Arc::clone(&root_index), stop);
        if watcher_guard.is_some() {
            root_index.watcher_active.store(true, Ordering::Release);
        }
        if let Ok(mut wg) = root_index.watcher.lock() {
            *wg = watcher_guard;
        }

        let built = build_meta_snapshot(&canonical_root, st, self.budget_bytes)?;
        if let Ok(mut sg) = root_index.snapshot.write() {
            *sg = built;
        }

        if let Ok(mut guard) = self.roots.write() {
            guard.insert(root_norm, Arc::clone(&root_index));
        }
        Some((root_index, String::new(), false))
    }

    pub fn notify_mutated(&self, abs_path: &Path) {
        if !self.is_enabled() {
            return;
        }
        let collect_matches = |candidate: &Path| -> Vec<(Arc<RootIndex>, String)> {
            let path_norm = normalize_path_key(candidate);
            let Ok(guard) = self.roots.read() else { return Vec::new() };
            guard
                .iter()
                .filter(|(root_norm, _)| is_norm_path_inside(root_norm, &path_norm))
                .map(|(root_norm, idx)| {
                    let rel = path_norm[root_norm.len()..].trim_start_matches('/').to_string();
                    (Arc::clone(idx), rel)
                })
                .collect()
        };
        let mut target_path = abs_path.to_path_buf();
        let mut matching = collect_matches(abs_path);
        if matching.is_empty() {
            let canonical_abs = canonicalize_existing_prefix(abs_path);
            matching = collect_matches(&canonical_abs);
            target_path = canonical_abs;
        }
        for (root_idx, rel) in matching {
            update_single_entry(&root_idx, &target_path, &rel);
        }
    }

    pub fn total_bytes(&self) -> usize {
        self.roots
            .read()
            .map(|g| g.values().map(|r| r.total_bytes()).sum())
            .unwrap_or(0)
    }
}

fn update_single_entry(root_idx: &RootIndex, abs_path: &Path, norm_rel: &str) {
    let rel = match abs_path.strip_prefix(&root_idx.root) {
        Ok(r) => r.to_string_lossy().replace('\\', "/"),
        Err(_) => {
            if !norm_rel.is_empty() {
                norm_rel.replace('\\', "/")
            } else {
                root_idx.needs_rebuild.store(true, Ordering::Release);
                return;
            }
        }
    };
    if rel.is_empty() {
        root_idx.needs_rebuild.store(true, Ordering::Release);
        return;
    }
    if has_skipped_dir_segment(&rel) {
        return;
    }
    let rel_key = make_rel_key(&rel);

    let cfg_st = root_idx.cfg.snapshot();
    if is_norm_path_inside(
        &normalize_path_key(&canonicalize_existing_prefix(&cfg_st.runtime_dir)),
        &normalize_path_key(abs_path),
    ) {
        return;
    }
    if RuntimeConfig::assert_public_path_lexical(&cfg_st, abs_path).is_err() {
        if let Ok(mut guard) = root_idx.snapshot.write() {
            guard.hot_text.remove(&rel_key);
            if let Some(&idx) = guard.path_to_idx.get(&rel_key) {
                guard.remove_trigrams_for(idx as u32);
                guard.entries[idx].size = 0;
                guard.entries[idx].mtime_ms = -1;
                guard.entries[idx].has_trigrams = false;
                guard.entries[idx].rel_path.clear();
                guard.path_to_idx.remove(&rel_key);
            }
            root_idx.epoch.fetch_add(1, Ordering::AcqRel);
        }
        return;
    }

    let Ok(meta) = fs::symlink_metadata(abs_path) else {
        // File or dir was deleted.
        let child_prefix = format!("{rel_key}/");
        if let Ok(mut guard) = root_idx.snapshot.write() {
            guard.hot_text.remove(&rel_key);
            let mut deleted_dir = false;
            if let Some(&idx) = guard.path_to_idx.get(&rel_key) {
                deleted_dir = guard.entries[idx].is_dir;
                guard.remove_trigrams_for(idx as u32);
                guard.entries[idx].size = 0;
                guard.entries[idx].mtime_ms = -1;
                guard.entries[idx].has_trigrams = false;
                guard.entries[idx].rel_path.clear();
                guard.path_to_idx.remove(&rel_key);
            }
            if !deleted_dir {
                deleted_dir = guard
                    .entries
                    .iter()
                    .any(|e| !e.rel_path.is_empty() && make_rel_key(&e.rel_path).starts_with(&child_prefix));
            }
            if deleted_dir {
                root_idx.needs_rebuild.store(true, Ordering::Release);
            }
            root_idx.epoch.fetch_add(1, Ordering::AcqRel);
        }
        return;
    };

    if meta.file_type().is_symlink() {
        return;
    }
    let is_dir = meta.is_dir();
    if is_dir {
        let already_indexed = root_idx
            .snapshot
            .read()
            .ok()
            .is_some_and(|g| g.path_to_idx.contains_key(&rel_key));
        if !already_indexed && !read_dir_fast(abs_path).is_empty() {
            root_idx.needs_rebuild.store(true, Ordering::Release);
        }
    }
    let size = if is_dir { 0 } else { meta.len() };
    let mtime_ms = system_time_ms(meta.modified());
    let ctime_ms = system_time_ms(meta.created());
    let name_start = rel.rfind('/').map(|i| i + 1).unwrap_or(0) as u32;

    let trigrams_active = root_idx.trigrams_ready.load(Ordering::Acquire);
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut new_tris: Vec<u32> = Vec::new();
    if trigrams_active && !is_dir && size <= MAX_TRIGRAM_FILE_BYTES && let Ok(mut f) = File::open(abs_path) {
        let mut buf = Vec::with_capacity(size as usize);
        if (&mut f).take(MAX_TRIGRAM_FILE_BYTES).read_to_end(&mut buf).is_ok()
            && !looks_binary(&buf)
        {
            new_tris = extract_file_trigrams(&buf);
            if size <= MAX_HOT_FILE_BYTES {
                file_bytes = Some(buf);
            }
        }
    }

    if let Ok(mut guard) = root_idx.snapshot.write() {
        let entry_idx = if let Some(&idx) = guard.path_to_idx.get(&rel_key) {
            guard.remove_trigrams_for(idx as u32);
            guard.entries[idx] = IndexEntry {
                abs_path: abs_path.to_path_buf(),
                rel_path: rel.clone(),
                name_start,
                is_dir,
                size,
                mtime_ms,
                ctime_ms,
                has_trigrams: false,
            };
            idx
        } else {
            let idx = guard.entries.len();
            if idx >= MAX_INDEX_FILES_PER_ROOT {
                root_idx.needs_rebuild.store(true, Ordering::Release);
                return;
            }
            guard.meta_bytes += rel.len() + std::mem::size_of::<IndexEntry>() + 32;
            guard.entries.push(IndexEntry {
                abs_path: abs_path.to_path_buf(),
                rel_path: rel.clone(),
                name_start,
                is_dir,
                size,
                mtime_ms,
                ctime_ms,
                has_trigrams: false,
            });
            guard.path_to_idx.insert(rel_key.clone(), idx);
            idx
        };

        guard.hot_text.remove(&rel_key);
        if trigrams_active {
            if let Some(bytes) = file_bytes {
                guard.hot_text.insert(rel_key, mtime_ms, size, Arc::new(bytes));
            }
            if !new_tris.is_empty() {
                let est_add: usize = new_tris
                    .iter()
                    .map(|t| 4 + if guard.trigrams.contains_key(t) { 0 } else { 32 })
                    .sum();
                if guard.trigram_bytes + est_add <= guard.trigram_budget {
                    let ei = entry_idx as u32;
                    for t in new_tris {
                        let is_new = !guard.trigrams.contains_key(&t);
                        let list = guard.trigrams.entry(t).or_default();
                        if let Err(pos) = list.binary_search(&ei) {
                            list.insert(pos, ei);
                            guard.trigram_bytes += 4 + if is_new { 32 } else { 0 };
                        }
                    }
                    guard.entries[entry_idx].has_trigrams = true;
                } else if !is_dir && size <= MAX_TRIGRAM_FILE_BYTES {
                    guard.trigram_complete = false;
                }
            }
        }
        root_idx.epoch.fetch_add(1, Ordering::AcqRel);
    }
}

fn build_meta_snapshot(
    root: &Path,
    st: &ConfigState,
    budget_bytes: usize,
) -> Option<RootSnapshot> {
    let trigram_budget = budget_bytes / 2;
    let hot_budget = (budget_bytes / 2).min(4 * 1024 * 1024);
    let mut entries: Vec<IndexEntry> = Vec::with_capacity(512);
    let mut path_to_idx: HashMap<String, usize> = HashMap::with_capacity(512);
    let mut meta_bytes = 0usize;

    let (initial_in_browser, needs_full_lexical) = root_needs_full_lexical_check(st, root);
    let root_norm = normalize_path_key(root);
    let runtime_dir_norm = normalize_path_key(&canonicalize_existing_prefix(&st.runtime_dir));
    let runtime_inside_root = is_norm_path_inside(&root_norm, &runtime_dir_norm);

    let mut stack: Vec<(PathBuf, String, bool)> = vec![(root.to_path_buf(), String::new(), initial_in_browser)];

    while let Some((dir, rel_dir, in_browser)) = stack.pop() {
        let children = read_dir_fast(&dir);
        for (name, is_dir, is_symlink, size, mtime_ms, ctime_ms) in children {
            if is_symlink {
                continue;
            }
            let (guard_res, next_browser) =
                assert_public_child_name(st, &name, is_dir, in_browser, needs_full_lexical);
            if guard_res.is_err() {
                continue;
            }
            let abs_path = dir.join(&name);
            if is_dir
                && runtime_inside_root
                && is_norm_path_inside(&runtime_dir_norm, &normalize_path_key(&abs_path))
            {
                continue;
            }
            if needs_full_lexical
                && RuntimeConfig::assert_public_path_lexical(st, &abs_path).is_err()
            {
                continue;
            }
            if is_dir && DEFAULT_SKIP_DIRS.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                continue;
            }
            let rel_path = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let name_start = rel_path.len() - name.len();
            let rel_key = make_rel_key(&rel_path);
            let idx = entries.len();
            if idx >= MAX_INDEX_FILES_PER_ROOT {
                return None;
            }
            meta_bytes += rel_path.len() + std::mem::size_of::<IndexEntry>() + 32;
            entries.push(IndexEntry {
                abs_path: abs_path.clone(),
                rel_path,
                name_start: name_start as u32,
                is_dir,
                size: if is_dir { 0 } else { size },
                mtime_ms,
                ctime_ms,
                has_trigrams: false,
            });
            path_to_idx.insert(rel_key, idx);
            if is_dir {
                stack.push((abs_path, entries[idx].rel_path.clone(), next_browser));
            }
        }
    }

    Some(RootSnapshot {
        entries,
        path_to_idx,
        trigrams: HashMap::new(),
        trigram_bytes: 0,
        meta_bytes,
        trigram_budget,
        trigram_complete: false,
        hot_text: HotTextCache::new(hot_budget),
        built_ms: now_unix_ms(),
    })
}

pub fn read_dir_fast(dir: &Path) -> Vec<(String, bool, bool, u64, i64, i64)> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, FILETIME};
        use windows_sys::Win32::Storage::FileSystem::{
            FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
            WIN32_FIND_DATAW,
        };

        let mut pattern: Vec<u16> = OsStr::new(dir).encode_wide().collect();
        if pattern.last() != Some(&(b'\\' as u16)) && pattern.last() != Some(&(b'/' as u16)) {
            pattern.push(b'\\' as u16);
        }
        pattern.push(b'*' as u16);
        pattern.push(0);

        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        let handle = unsafe {
            FindFirstFileExW(
                pattern.as_ptr(),
                FindExInfoBasic,
                &mut data as *mut _ as *mut _,
                FindExSearchNameMatch,
                std::ptr::null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(32);
        let ft_to_ms = |ft: FILETIME| -> i64 {
            let v = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
            const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
            (v.saturating_sub(EPOCH_DIFF_100NS) / 10_000) as i64
        };
        loop {
            let name_len = data
                .cFileName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(data.cFileName.len());
            let name_u16 = &data.cFileName[..name_len];
            let is_dot = name_u16 == [b'.' as u16] || name_u16 == [b'.' as u16, b'.' as u16];
            if !is_dot && name_len > 0 {
                let name = String::from_utf16_lossy(name_u16);
                let is_symlink = (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                let is_dir = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let size = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
                let mtime_ms = ft_to_ms(data.ftLastWriteTime);
                let ctime_ms = ft_to_ms(data.ftCreationTime);
                out.push((name, is_dir, is_symlink, size, mtime_ms, ctime_ms));
            }
            if unsafe { FindNextFileW(handle, &mut data) } == 0 {
                break;
            }
        }
        unsafe { FindClose(handle) };
        out
    }
    #[cfg(not(windows))]
    {
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_symlink = ft.is_symlink();
            let is_dir = ft.is_dir();
            let (size, mtime_ms, ctime_ms) = if let Ok(m) = entry.metadata() {
                (
                    if is_dir { 0 } else { m.len() },
                    system_time_ms(m.modified()),
                    system_time_ms(m.created()),
                )
            } else {
                (0, 0, 0)
            };
            out.push((name, is_dir, is_symlink, size, mtime_ms, ctime_ms));
        }
        out
    }
}

fn is_volume_root(path: &Path) -> bool {
    let real = canonicalize_existing_prefix(path);
    real.parent().is_none()
}

fn looks_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(2048)];
    memchr::memchr(0, sample).is_some()
}

pub fn extract_query_trigrams(needle: &str) -> Vec<u32> {
    let bytes = needle.as_bytes();
    if bytes.len() < 3 {
        return Vec::new();
    }
    let mut set: BTreeMap<u32, ()> = BTreeMap::new();
    for w in bytes.windows(3) {
        let k = ((w[0].to_ascii_lowercase() as u32) << 16)
            | ((w[1].to_ascii_lowercase() as u32) << 8)
            | (w[2].to_ascii_lowercase() as u32);
        set.insert(k, ());
        if set.len() >= 64 {
            break;
        }
    }
    set.into_keys().collect()
}

fn extract_file_trigrams(bytes: &[u8]) -> Vec<u32> {
    if bytes.len() < 3 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity((bytes.len() / 2).min(2048));
    for w in bytes.windows(3) {
        let k = ((w[0].to_ascii_lowercase() as u32) << 16)
            | ((w[1].to_ascii_lowercase() as u32) << 8)
            | (w[2].to_ascii_lowercase() as u32);
        out.push(k);
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn intersect_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn system_time_ms(t: std::io::Result<SystemTime>) -> i64 {
    t.ok()
        .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(windows)]
fn start_os_watcher(root_index: Arc<RootIndex>, stop: Arc<AtomicBool>) -> Option<WatcherGuard> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadDirectoryChangesW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED,
        FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
        FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::{CancelIo, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE,
    };

    let wide: Vec<u16> = OsStr::new(&root_index.root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dir_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if dir_handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let io_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    let stop_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if io_event.is_null() || stop_event.is_null() {
        unsafe {
            if !io_event.is_null() {
                CloseHandle(io_event);
            }
            if !stop_event.is_null() {
                CloseHandle(stop_event);
            }
            CloseHandle(dir_handle);
        }
        return None;
    }

    let dir_raw = dir_handle as isize;
    let io_raw = io_event as isize;
    let stop_raw = stop_event as isize;
    let stop_bg = Arc::clone(&stop);

    let join = std::thread::Builder::new()
        .name("hostmcp-fs-watch".into())
        .spawn(move || {
            let dir_h = dir_raw as windows_sys::Win32::Foundation::HANDLE;
            let io_h = io_raw as windows_sys::Win32::Foundation::HANDLE;
            let stop_h = stop_raw as windows_sys::Win32::Foundation::HANDLE;
            let mut buf = vec![0u32; 16 * 1024]; // 64 KiB aligned to 4 bytes
            let notify_filter = FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_DIR_NAME
                | FILE_NOTIFY_CHANGE_SIZE
                | FILE_NOTIFY_CHANGE_LAST_WRITE;

            while !stop_bg.load(Ordering::Acquire) {
                unsafe { ResetEvent(io_h) };
                let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
                overlapped.hEvent = io_h;
                let mut bytes_returned: u32 = 0;
                let issued = unsafe {
                    ReadDirectoryChangesW(
                        dir_h,
                        buf.as_mut_ptr() as *mut _,
                        (buf.len() * 4) as u32,
                        1,
                        notify_filter,
                        &mut bytes_returned,
                        &mut overlapped,
                        None,
                    )
                };
                if issued == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_NOTIFY_ENUM_DIR {
                        root_index.needs_rebuild.store(true, Ordering::Release);
                        continue;
                    }
                    if err != ERROR_IO_PENDING {
                        root_index.needs_rebuild.store(true, Ordering::Release);
                        break;
                    }
                }
                let handles = [stop_h, io_h];
                let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                if wait == WAIT_OBJECT_0 || stop_bg.load(Ordering::Acquire) {
                    unsafe { CancelIo(dir_h) };
                    break;
                }
                if wait != WAIT_OBJECT_0 + 1 {
                    root_index.needs_rebuild.store(true, Ordering::Release);
                    break;
                }
                let mut transferred: u32 = 0;
                let ok = unsafe { GetOverlappedResult(dir_h, &overlapped, &mut transferred, 0) };
                if ok == 0 || transferred == 0 {
                    root_index.needs_rebuild.store(true, Ordering::Release);
                    continue;
                }
                let raw_bytes = unsafe {
                    std::slice::from_raw_parts(buf.as_ptr() as *const u8, transferred as usize)
                };
                let mut offset = 0usize;
                loop {
                    if offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() > raw_bytes.len() {
                        break;
                    }
                    let info = unsafe {
                        &*(raw_bytes.as_ptr().add(offset) as *const FILE_NOTIFY_INFORMATION)
                    };
                    let name_bytes = info.FileNameLength as usize;
                    let name_start = offset + 12;
                    if name_start + name_bytes <= raw_bytes.len() {
                        let name_u16 = unsafe {
                            std::slice::from_raw_parts(
                                raw_bytes.as_ptr().add(name_start) as *const u16,
                                name_bytes / 2,
                            )
                        };
                        let rel = String::from_utf16_lossy(name_u16);
                        let abs = root_index.root.join(&rel);
                        let norm_rel = rel.replace('\\', "/").to_ascii_lowercase();
                        update_single_entry(&root_index, &abs, &norm_rel);
                    }
                    if info.NextEntryOffset == 0 {
                        break;
                    }
                    offset += info.NextEntryOffset as usize;
                }
            }
            unsafe {
                CloseHandle(io_h);
                CloseHandle(dir_h);
            }
        })
        .ok();

    if join.is_none() {
        unsafe {
            CloseHandle(io_event);
            CloseHandle(stop_event);
            CloseHandle(dir_handle);
        }
        return None;
    }

    Some(WatcherGuard {
        stop,
        stop_event: stop_raw,
        join,
    })
}

#[cfg(not(windows))]
fn start_os_watcher(_root_index: Arc<RootIndex>, _stop: Arc<AtomicBool>) -> Option<WatcherGuard> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::ConfigOptions;
    use std::collections::BTreeMap;

    fn test_cfg(dir: &Path, extra: &[(&str, &str)]) -> RuntimeConfig {
        let mut overrides = BTreeMap::new();
        overrides.insert("HOSTMCP_ROOTS".into(), dir.display().to_string());
        overrides.insert("HOSTMCP_RUNTIME_DIR".into(), dir.join("rt").display().to_string());
        overrides.insert("CONNECTION_MODE".into(), "local".into());
        for (k, v) in extra {
            overrides.insert((*k).to_string(), (*v).to_string());
        }
        RuntimeConfig::load(ConfigOptions {
            cwd: dir.to_path_buf(),
            env_overrides: overrides,
            env_file_override: Some(dir.join(".env")),
        })
    }

    #[test]
    fn budget_zero_disables_index() {
        let dir = std::env::temp_dir().join(format!("hostmcp-wsidx-off-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cfg = test_cfg(&dir, &[("HOSTMCP_INDEX_BUDGET_MB", "0")]);
        let st = cfg.snapshot();
        assert!(!cfg.workspace_index().is_enabled());
        assert!(cfg.workspace_index().get_or_build(&dir, &cfg, &st).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn excludes_skip_dirs_and_env_and_tracks_trigram_bytes() {
        let dir = std::env::temp_dir().join(format!("hostmcp-wsidx-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("node_modules")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/hello.rs"), "fn hello_world() {}\n").unwrap();
        fs::write(dir.join("node_modules/skip.js"), "skip_me\n").unwrap();
        fs::write(dir.join(".env"), "SECRET=123\n").unwrap();

        let cfg = test_cfg(&dir, &[("HOSTMCP_INDEX_BUDGET_MB", "2")]);
        let st = cfg.snapshot();
        let (idx, _, was_warm) = cfg.workspace_index().get_or_build(&dir, &cfg, &st).unwrap();
        assert!(!was_warm);
        assert!(!idx.trigrams_ready.load(Ordering::Acquire));

        let entries = idx.snapshot_entries();
        assert!(entries.iter().any(|e| e.rel_path == "src/hello.rs"));
        assert!(!entries.iter().any(|e| e.rel_path.contains("node_modules")));
        assert!(!entries.iter().any(|e| e.rel_path == ".env"));

        // Ensure update_single_entry also excludes skipped dirs and .env.
        fs::write(dir.join("node_modules/late.js"), "late\n").unwrap();
        cfg.workspace_index().notify_mutated(&dir.join("node_modules/late.js"));
        cfg.workspace_index().notify_mutated(&dir.join(".env"));
        let entries2 = idx.snapshot_entries();
        assert!(!entries2.iter().any(|e| e.rel_path.contains("late.js")));
        assert!(!entries2.iter().any(|e| e.rel_path == ".env"));

        // Lazy trigram build + case-normalized hot_text cache + exact byte drop on delete.
        assert!(!idx.ensure_trigrams_built());
        assert!(idx.ensure_trigrams_built());
        let bytes_before = idx.snapshot.read().unwrap().trigram_bytes;
        assert!(bytes_before > 0);
        if cfg!(windows) {
            let guard = idx.snapshot.read().unwrap();
            let pos = guard.entries.iter().position(|e| e.rel_path == "src/hello.rs").unwrap();
            assert!(guard
                .hot_text
                .get(&make_rel_key("SRC/HELLO.RS"), guard.entries[pos].mtime_ms, guard.entries[pos].size)
                .is_some());
            drop(guard);
            assert!(idx.get_entry_and_cached_text(pos).and_then(|(_, c)| c).is_some());
        }

        fs::remove_file(dir.join("src/hello.rs")).unwrap();
        cfg.workspace_index().notify_mutated(&dir.join("src/hello.rs"));
        assert_eq!(idx.snapshot.read().unwrap().trigram_bytes, 0);

        // Moving in a non-empty directory triggers rebuild flag (no race with OS watcher indexing it empty first).
        let staging_pkg = std::env::temp_dir().join(format!("hostmcp-wsidx-pkg-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&staging_pkg).unwrap();
        fs::write(staging_pkg.join("mod.rs"), "pub fn x() {}\n").unwrap();
        fs::rename(&staging_pkg, dir.join("pkg")).unwrap();
        cfg.workspace_index().notify_mutated(&dir.join("pkg"));
        assert!(idx.needs_rebuild.load(Ordering::Acquire));

        let _ = fs::remove_dir_all(&dir);
    }
}
