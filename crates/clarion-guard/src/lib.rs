use clarion_schema::{
    ApprovedBuildScript, ApprovedProcMacro, ManifestHashes, PolicyLock, SCHEMA_VERSION,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

use std::sync::mpsc;

/// Reusable streaming buffer size for single-file SHA-256 hashing (16 KiB fits in L1d).
const FILE_HASH_BUF_SIZE: usize = 16 * 1024;

/// File-count threshold above which `sha256_crate_sources` pipelines file reads on a
/// dedicated reader thread while the caller thread saturates SHA-NI on the main core.
const PIPELINE_FILE_THRESHOLD: usize = 32;
/// Target slab size (< 128 KiB glibc `M_MMAP_THRESHOLD` to stay in heap arena + L2 cache).
const PIPELINE_SLAB_TARGET: usize = 96 * 1024;
const PIPELINE_SLAB_CAP: usize = 112 * 1024;

/// Lock, policy, and Cargo configuration files protected against unreviewed drift
/// relative to `--base-ref` in CI / `--agent` mode.
const PROTECTED_POLICY_FILES: [&str; 6] = [
    "clarion.policy.lock",
    "clarion.policy.toml",
    "clarion.caps.lock",
    "clarion.locks.toml",
    ".cargo/config",
    ".cargo/config.toml",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardViolation {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct GuardReport {
    pub violations: Vec<GuardViolation>,
}

impl GuardReport {
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub project_root: PathBuf,
    pub ro_bind_dirs: Vec<PathBuf>,
    pub writable_dirs: Vec<PathBuf>,
    pub allow_network: bool,
    pub env_overrides: Vec<(String, String)>,
    pub cache_dir: Option<PathBuf>,
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn stream_file_into_hasher(
    path: &Path,
    hasher: &mut Sha256,
    buf: &mut [u8],
) -> Result<bool, String> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
    };
    loop {
        let n = file
            .read(buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(true)
}

fn sha256_file_or_none_with_buf(path: &Path, buf: &mut [u8]) -> Result<String, String> {
    let mut hasher = Sha256::new();
    if stream_file_into_hasher(path, &mut hasher, buf)? {
        Ok(hex::encode(hasher.finalize()))
    } else {
        Ok("none".to_string())
    }
}

fn sha256_first_existing_or_none(paths: &[PathBuf], buf: &mut [u8]) -> Result<String, String> {
    for path in paths {
        let mut hasher = Sha256::new();
        if stream_file_into_hasher(path, &mut hasher, buf)? {
            return Ok(hex::encode(hasher.finalize()));
        }
    }
    Ok("none".to_string())
}

pub fn sha256_file_or_none(path: &Path) -> Result<String, String> {
    let mut buf = [0u8; FILE_HASH_BUF_SIZE];
    sha256_file_or_none_with_buf(path, &mut buf)
}

fn cargo_config_candidates(project_root: &Path) -> [PathBuf; 2] {
    [
        project_root.join(".cargo/config.toml"),
        project_root.join(".cargo/config"),
    ]
}

fn rust_toolchain_candidates(project_root: &Path) -> [PathBuf; 2] {
    [
        project_root.join("rust-toolchain.toml"),
        project_root.join("rust-toolchain"),
    ]
}

/// Collect `(normalized_rel_path, full_path)` for every `.rs` file and `Cargo.toml`
/// under `crate_dir` without redundant `stat()` syscalls (uses kernel `d_type` via
/// `DirEntry::file_type()`, falling back to `metadata()` only for symlinks).
fn collect_crate_source_files(crate_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(crate_dir.to_path_buf(), String::new())];
    let mut visited_symlink_dirs: Option<HashSet<PathBuf>> = None;

    while let Some((dir, rel_prefix)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("failed to read dir {}: {e}", dir.display())),
        };
        for entry in rd {
            let entry = match entry {
                Ok(de) => de,
                Err(_) => continue,
            };
            let os_name = entry.file_name();
            let name = os_name.to_string_lossy();
            if name == "target" || name == ".git" {
                continue;
            }
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            let path = entry.path();

            let (is_dir, is_file) = if ft.is_dir() {
                (true, false)
            } else if ft.is_file() {
                (false, true)
            } else if ft.is_symlink() {
                match fs::metadata(&path) {
                    Ok(meta) if meta.is_dir() => {
                        let canonical =
                            fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                        let seen = visited_symlink_dirs.get_or_insert_with(HashSet::new);
                        if !seen.insert(canonical) {
                            continue;
                        }
                        (true, false)
                    }
                    Ok(meta) => (false, meta.is_file()),
                    Err(_) => (false, false),
                }
            } else {
                (false, false)
            };

            if is_dir {
                let next_prefix = if rel_prefix.is_empty() {
                    name.into_owned()
                } else {
                    let mut s = String::with_capacity(rel_prefix.len() + 1 + name.len());
                    s.push_str(&rel_prefix);
                    s.push('/');
                    s.push_str(&name);
                    s
                };
                stack.push((path, next_prefix));
            } else if is_file && (name == "Cargo.toml" || name.ends_with(".rs")) {
                let rel = if rel_prefix.is_empty() {
                    name.into_owned()
                } else {
                    let mut s = String::with_capacity(rel_prefix.len() + 1 + name.len());
                    s.push_str(&rel_prefix);
                    s.push('/');
                    s.push_str(&name);
                    s
                };
                out.push((rel, path));
            }
        }
    }

    out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn hash_crate_sources_sequential(files: &[(String, PathBuf)]) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; FILE_HASH_BUF_SIZE];
    for (rel, full_path) in files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        if !stream_file_into_hasher(full_path, &mut hasher, &mut buf)? {
            return Err(format!("failed to read {rel}: file vanished during scan"));
        }
        hasher.update(b"\0");
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Lock-free 1-reader + 1-hasher FIFO double-buffered pipeline.
/// Keeps recycled slabs below glibc's 128 KiB `mmap` threshold and inside L2 cache,
/// overlapping VFS `open`/`read`/`close` syscalls with SHA-NI hashing while preserving
/// the exact sequential SHA-256 stream digest.
fn hash_crate_sources_pipelined(files: &[(String, PathBuf)]) -> Result<String, String> {
    let (data_tx, data_rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(4);
    let (free_tx, free_rx) = mpsc::sync_channel::<Vec<u8>>(4);
    for _ in 0..4 {
        let _ = free_tx.send(Vec::with_capacity(PIPELINE_SLAB_CAP));
    }

    std::thread::scope(|s| {
        s.spawn(move || {
            let mut rbuf = [0u8; 32 * 1024];
            let mut slab = free_rx
                .recv()
                .unwrap_or_else(|_| Vec::with_capacity(PIPELINE_SLAB_CAP));
            slab.clear();

            for (rel, full_path) in files {
                slab.extend_from_slice(rel.as_bytes());
                slab.push(0);
                match File::open(full_path) {
                    Ok(mut f) => loop {
                        match f.read(&mut rbuf) {
                            Ok(0) => break,
                            Ok(n) => slab.extend_from_slice(&rbuf[..n]),
                            Err(e) => {
                                let _ = data_tx.send(Err(format!("failed to read {rel}: {e}")));
                                return;
                            }
                        }
                    },
                    Err(e) => {
                        let _ = data_tx.send(Err(format!("failed to read {rel}: {e}")));
                        return;
                    }
                }
                slab.push(0);

                if slab.len() >= PIPELINE_SLAB_TARGET {
                    if data_tx.send(Ok(slab)).is_err() {
                        return;
                    }
                    slab = match free_rx.recv() {
                        Ok(mut b) => {
                            b.clear();
                            b
                        }
                        Err(_) => return,
                    };
                }
            }
            if !slab.is_empty() {
                let _ = data_tx.send(Ok(slab));
            }
        });

        let mut hasher = Sha256::new();
        for msg in data_rx {
            let slab = msg?;
            hasher.update(&slab);
            let _ = free_tx.try_send(slab);
        }
        Ok(hex::encode(hasher.finalize()))
    })
}

pub fn sha256_crate_sources(crate_dir: &Path) -> Result<String, String> {
    let files = collect_crate_source_files(crate_dir)?;
    if files.len() >= PIPELINE_FILE_THRESHOLD {
        hash_crate_sources_pipelined(&files)
    } else {
        hash_crate_sources_sequential(&files)
    }
}

// ---------------------------------------------------------------------------
// Path normalization & Cargo workspace glob helpers
// ---------------------------------------------------------------------------

/// Lexically collapse `.` and `..` components without touching the filesystem,
/// returning a `/`-separated string.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn path_to_slash_string(path: &Path) -> String {
    let mut s = String::new();
    for (idx, comp) in path.components().enumerate() {
        match comp {
            Component::RootDir => s.push('/'),
            Component::Prefix(p) => s.push_str(&p.as_os_str().to_string_lossy()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !s.is_empty() && !s.ends_with('/') {
                    s.push('/');
                }
                s.push_str("..");
            }
            Component::Normal(seg) => {
                if idx > 0 && !s.is_empty() && !s.ends_with('/') {
                    s.push('/');
                }
                s.push_str(&seg.to_string_lossy());
            }
        }
    }
    if s.is_empty() { ".".to_string() } else { s }
}

/// Normalize a Cargo `path = "..."` dependency declared inside `crate_dir` so that
/// it is relative to `project_root` (when `crate_dir` is under `project_root`) or a
/// lexically normalized absolute path otherwise.
fn normalize_dep_path(
    project_root: &Path,
    canon_root: Option<&Path>,
    crate_dir: &Path,
    canon_crate: &Path,
    raw_path: &str,
) -> String {
    let raw = Path::new(raw_path);
    if raw.is_absolute() {
        return path_to_slash_string(&lexical_normalize(raw));
    }
    if let Ok(owner_rel) = crate_dir.strip_prefix(project_root) {
        return path_to_slash_string(&lexical_normalize(&owner_rel.join(raw)));
    }
    if let Some(cr) = canon_root {
        if let Ok(owner_rel) = canon_crate.strip_prefix(cr) {
            return path_to_slash_string(&lexical_normalize(&owner_rel.join(raw)));
        }
    }
    path_to_slash_string(&lexical_normalize(&crate_dir.join(raw)))
}

/// Relative directory path of `crate_dir` within `project_root` (`None` if outside).
fn project_relative_dir(
    project_root: &Path,
    canon_root: Option<&Path>,
    crate_dir: &Path,
    canon_crate: &Path,
) -> Option<PathBuf> {
    if let Ok(rel) = crate_dir.strip_prefix(project_root) {
        return Some(lexical_normalize(rel));
    }
    canon_crate
        .strip_prefix(canon_root?)
        .ok()
        .map(lexical_normalize)
}

/// Match a single path segment against a glob pattern supporting `*`, `?`, and `[...]`.
/// Iterative O(N*M) worst-case, O(N) typical, no recursion.
fn glob_match_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p, pi, t[ti]) {
                if matched {
                    pi = next_pi;
                    ti += 1;
                } else if let Some(sp) = star_pi {
                    star_ti += 1;
                    ti = star_ti;
                    pi = sp + 1;
                } else {
                    return false;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
            } else if let Some(sp) = star_pi {
                star_ti += 1;
                ti = star_ti;
                pi = sp + 1;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negate = p[i] == '!' || p[i] == '^';
    if negate {
        i += 1;
    }
    let mut matched = false;
    let first = i;
    while i < p.len() {
        if p[i] == ']' && i > first {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if ch >= p[i] && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == p[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn has_glob_meta(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

/// Match a normalized `/`-separated relative path against an `exclude` pattern
/// (prefix match or glob match, mirroring Cargo workspace exclude rules).
fn is_excluded(rel_slash: &str, excludes: &[String]) -> bool {
    for raw_ex in excludes {
        let ex = raw_ex.trim_matches('/');
        if ex.is_empty() {
            continue;
        }
        if rel_slash == ex {
            return true;
        }
        if rel_slash.starts_with(ex) && rel_slash.as_bytes().get(ex.len()) == Some(&b'/') {
            return true;
        }
        if has_glob_meta(ex) {
            let ex_segs: Vec<&str> = ex.split('/').collect();
            let rel_segs: Vec<&str> = rel_slash.split('/').collect();
            if ex_segs.len() <= rel_segs.len()
                && ex_segs
                    .iter()
                    .zip(rel_segs.iter())
                    .all(|(p, s)| glob_match_segment(p, s))
            {
                return true;
            }
        }
    }
    false
}

/// Expand a single `[workspace].members` entry (literal path or glob pattern) under
/// `ws_root`, skipping dot-directories, `target`, `.git`, and excluded paths.
fn expand_workspace_member_pattern(
    ws_root: &Path,
    pattern: &str,
    excludes: &[String],
    out: &mut BTreeSet<PathBuf>,
) {
    let trimmed = pattern.trim_matches('/');
    if trimmed.is_empty() {
        return;
    }
    if !has_glob_meta(trimmed) {
        let rel_norm = path_to_slash_string(&lexical_normalize(Path::new(trimmed)));
        if !is_excluded(&rel_norm, excludes) {
            let dir = ws_root.join(trimmed);
            if dir.exists() {
                out.insert(dir);
            }
        }
        return;
    }

    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    let mut current: Vec<(PathBuf, String)> = vec![(ws_root.to_path_buf(), String::new())];

    for seg in segments {
        let mut next = Vec::new();
        if seg == "**" {
            // Zero-or-more nested directory descent
            let mut queue = current;
            let mut seen = HashSet::new();
            while let Some((dir, rel)) = queue.pop() {
                if !seen.insert(dir.clone()) {
                    continue;
                }
                if !rel.is_empty() && is_excluded(&rel, excludes) {
                    continue;
                }
                next.push((dir.clone(), rel.clone()));
                if let Ok(rd) = fs::read_dir(&dir) {
                    for entry in rd.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name.starts_with('.') || name == "target" {
                            continue;
                        }
                        if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                            let child_rel = if rel.is_empty() {
                                name.clone()
                            } else {
                                format!("{rel}/{name}")
                            };
                            if !is_excluded(&child_rel, excludes) {
                                queue.push((entry.path(), child_rel));
                            }
                        }
                    }
                }
            }
        } else if !has_glob_meta(seg) {
            for (dir, rel) in current {
                let child = dir.join(seg);
                let child_rel = if rel.is_empty() {
                    seg.to_string()
                } else {
                    format!("{rel}/{seg}")
                };
                if !is_excluded(&child_rel, excludes) && child.is_dir() {
                    next.push((child, child_rel));
                }
            }
        } else {
            for (dir, rel) in current {
                let Ok(rd) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') || name == "target" {
                        continue;
                    }
                    if !glob_match_segment(seg, &name) {
                        continue;
                    }
                    let is_dir = entry
                        .file_type()
                        .map(|ft| {
                            ft.is_dir()
                                || (ft.is_symlink()
                                    && fs::metadata(entry.path())
                                        .map(|m| m.is_dir())
                                        .unwrap_or(false))
                        })
                        .unwrap_or(false);
                    if !is_dir {
                        continue;
                    }
                    let child_rel = if rel.is_empty() {
                        name
                    } else {
                        format!("{rel}/{name}")
                    };
                    if !is_excluded(&child_rel, excludes) {
                        next.push((entry.path(), child_rel));
                    }
                }
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }

    for (dir, rel) in current {
        if !is_excluded(&rel, excludes) && dir.join("Cargo.toml").is_file() {
            out.insert(dir);
        }
    }
}

// ---------------------------------------------------------------------------
// Static manifest & dependency scanner (zero Cargo invocation)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ScannedCrateInfo {
    key: String,
    dir: PathBuf,
    build_rs_path: Option<PathBuf>,
    is_proc_macro: bool,
}

#[derive(Debug, Clone)]
struct ScannedPathDep {
    dep_name: String,
    owner_rel: String,
    normalized_path: String,
}

#[derive(Debug)]
struct StaticScanResult {
    root_cargo_toml_sha256: String,
    member_cargo_tomls: BTreeMap<String, String>,
    crates: Vec<ScannedCrateInfo>,
    path_deps: Vec<ScannedPathDep>,
    git_deps: Vec<String>,
    has_patch_or_replace: bool,
}

fn read_workspace_package_version_from_manifest(manifest_path: &Path) -> Option<String> {
    let text = fs::read_to_string(manifest_path).ok()?;
    let val: toml::Value = toml::from_str(&text).ok()?;
    val.get("workspace")?
        .get("package")?
        .get("version")?
        .as_str()
        .map(ToString::to_string)
}

fn resolve_enclosing_workspace_version(crate_dir: &Path) -> Option<String> {
    let start = fs::canonicalize(crate_dir).unwrap_or_else(|_| crate_dir.to_path_buf());
    for ancestor in start.ancestors().skip(1) {
        let candidate = ancestor.join("Cargo.toml");
        if candidate.is_file() {
            if let Ok(text) = fs::read_to_string(&candidate) {
                if let Ok(val) = toml::from_str::<toml::Value>(&text) {
                    if let Some(ws) = val.get("workspace") {
                        return ws
                            .get("package")
                            .and_then(|p| p.get("version"))
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string);
                    }
                }
            }
        }
    }
    None
}

fn resolve_package_version(
    pkg: &toml::map::Map<String, toml::Value>,
    manifest_path: &Path,
    crate_dir: &Path,
    in_project_root: bool,
    workspace_version: Option<&str>,
) -> Result<String, String> {
    match pkg.get("version") {
        None => Ok("0.0.0".to_string()),
        Some(toml::Value::String(s)) => Ok(s.clone()),
        Some(toml::Value::Table(t)) => {
            if t.get("workspace").and_then(|v| v.as_bool()) != Some(true) {
                return Err(format!(
                    "unsupported [package].version table in {} (expected `workspace = true`)",
                    manifest_path.display()
                ));
            }
            if let Some(ws_rel) = pkg.get("workspace").and_then(|v| v.as_str()) {
                let ws_manifest = crate_dir.join(ws_rel).join("Cargo.toml");
                if let Some(v) = read_workspace_package_version_from_manifest(&ws_manifest) {
                    return Ok(v);
                }
            }
            if in_project_root {
                if let Some(v) = workspace_version {
                    return Ok(v.to_string());
                }
            }
            if let Some(v) = resolve_enclosing_workspace_version(crate_dir) {
                return Ok(v);
            }
            Err(format!(
                "{} specifies version.workspace = true, but no enclosing [workspace.package].version was found",
                manifest_path.display()
            ))
        }
        Some(other) => Err(format!(
            "invalid [package].version value ({other}) in {}",
            manifest_path.display()
        )),
    }
}

fn scan_dependency_table(
    table: &toml::map::Map<String, toml::Value>,
    crate_dir: &Path,
    canon_crate: &Path,
    owner_rel: &str,
    project_root: &Path,
    canon_root: Option<&Path>,
    workspace_version: Option<&str>,
    result: &mut StaticScanResult,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<(), String> {
    for (dep_name, dep_val) in table {
        let Some(dt) = dep_val.as_table() else {
            continue;
        };
        if let Some(git_url) = dt.get("git").and_then(|v| v.as_str()) {
            result.git_deps.push(format!("{dep_name} ({git_url})"));
        }
        if let Some(rel_path) = dt.get("path").and_then(|v| v.as_str()) {
            let normalized_path =
                normalize_dep_path(project_root, canon_root, crate_dir, canon_crate, rel_path);
            result.path_deps.push(ScannedPathDep {
                dep_name: dep_name.clone(),
                owner_rel: owner_rel.to_string(),
                normalized_path,
            });
            let dep_dir = crate_dir.join(rel_path);
            if dep_dir.exists() {
                inspect_crate_manifest(
                    &dep_dir,
                    project_root,
                    canon_root,
                    workspace_version,
                    result,
                    visited,
                )?;
            }
        }
    }
    Ok(())
}

fn inspect_crate_manifest(
    crate_dir: &Path,
    project_root: &Path,
    canon_root: Option<&Path>,
    workspace_version: Option<&str>,
    result: &mut StaticScanResult,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<(), String> {
    let canonical = fs::canonicalize(crate_dir).unwrap_or_else(|_| crate_dir.to_path_buf());
    if !visited.insert(canonical.clone()) {
        return Ok(());
    }

    let manifest_path = crate_dir.join("Cargo.toml");
    let bytes = match fs::read(&manifest_path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("failed to read {}: {e}", manifest_path.display())),
    };

    // Single-pass: hash the raw bytes once and parse TOML from the exact same buffer.
    let manifest_hash = sha256_bytes(&bytes);
    let rel_dir = project_relative_dir(project_root, canon_root, crate_dir, &canonical);
    let owner_rel = rel_dir
        .as_deref()
        .map(path_to_slash_string)
        .unwrap_or_else(|| path_to_slash_string(&lexical_normalize(crate_dir)));
    let in_project_root = rel_dir.is_some();

    if let Some(rel_dir) = &rel_dir {
        if rel_dir.as_os_str().is_empty() {
            result.root_cargo_toml_sha256 = manifest_hash;
        } else {
            let rel_manifest = format!("{owner_rel}/Cargo.toml");
            result.member_cargo_tomls.insert(rel_manifest, manifest_hash);
        }
    }

    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("non-UTF-8 manifest {}: {e}", manifest_path.display()))?;
    let val: toml::Value = toml::from_str(text)
        .map_err(|e| format!("failed to parse {}: {e}", manifest_path.display()))?;

    if val.get("patch").is_some() || val.get("replace").is_some() {
        result.has_patch_or_replace = true;
    }

    let effective_ws_version = val
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .or(workspace_version);

    if let Some(pkg) = val.get("package").and_then(|v| v.as_table()) {
        let name = pkg
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let version = resolve_package_version(
            pkg,
            &manifest_path,
            crate_dir,
            in_project_root,
            effective_ws_version,
        )?;

        let build_rs_path = match pkg.get("build") {
            Some(toml::Value::Boolean(false)) => None,
            Some(toml::Value::String(custom)) => {
                let p = crate_dir.join(custom);
                if p.exists() { Some(p) } else { None }
            }
            _ => {
                let default_build = crate_dir.join("build.rs");
                if default_build.exists() {
                    Some(default_build)
                } else {
                    None
                }
            }
        };

        // Cargo accepts both `proc-macro = true` and legacy `proc_macro = true`.
        let is_proc_macro = val
            .get("lib")
            .and_then(|l| l.as_table())
            .and_then(|t| t.get("proc-macro").or_else(|| t.get("proc_macro")))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);

        result.crates.push(ScannedCrateInfo {
            key: format!("{name}@{version}"),
            dir: crate_dir.to_path_buf(),
            build_rs_path,
            is_proc_macro,
        });
    }

    // 1. Top-level dependency tables
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = val.get(section).and_then(|v| v.as_table()) {
            scan_dependency_table(
                table,
                crate_dir,
                &canonical,
                &owner_rel,
                project_root,
                canon_root,
                effective_ws_version,
                result,
                visited,
            )?;
        }
    }

    // 2. [workspace.dependencies]
    if let Some(ws_deps) = val
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        scan_dependency_table(
            ws_deps,
            crate_dir,
            &canonical,
            &owner_rel,
            project_root,
            canon_root,
            effective_ws_version,
            result,
            visited,
        )?;
    }

    // 3. [target.<cfg>.{dependencies,dev-dependencies,build-dependencies}]
    if let Some(targets) = val.get("target").and_then(|t| t.as_table()) {
        for target_cfg in targets.values() {
            if let Some(cfg_table) = target_cfg.as_table() {
                for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(table) = cfg_table.get(section).and_then(|v| v.as_table()) {
                        scan_dependency_table(
                            table,
                            crate_dir,
                            &canonical,
                            &owner_rel,
                            project_root,
                            canon_root,
                            effective_ws_version,
                            result,
                            visited,
                        )?;
                    }
                }
            }
        }
    }

    // 4. [workspace].members (literal + glob expansion, honoring [workspace].exclude)
    if let Some(ws) = val.get("workspace").and_then(|w| w.as_table()) {
        let excludes: Vec<String> = ws
            .get("exclude")
            .and_then(|e| e.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(members) = ws.get("members").and_then(|m| m.as_array()) {
            let mut member_dirs = BTreeSet::new();
            for m in members {
                if let Some(pattern) = m.as_str() {
                    expand_workspace_member_pattern(crate_dir, pattern, &excludes, &mut member_dirs);
                }
            }
            for member_dir in member_dirs {
                inspect_crate_manifest(
                    &member_dir,
                    project_root,
                    canon_root,
                    effective_ws_version,
                    result,
                    visited,
                )?;
            }
        }
    }

    Ok(())
}

fn scan_project_static(project_root: &Path) -> Result<StaticScanResult, String> {
    let mut res = StaticScanResult {
        root_cargo_toml_sha256: "none".to_string(),
        member_cargo_tomls: BTreeMap::new(),
        crates: Vec::new(),
        path_deps: Vec::new(),
        git_deps: Vec::new(),
        has_patch_or_replace: false,
    };
    let canon_root = fs::canonicalize(project_root).ok();
    let mut visited = BTreeSet::new();
    inspect_crate_manifest(
        project_root,
        project_root,
        canon_root.as_deref(),
        None,
        &mut res,
        &mut visited,
    )?;
    Ok(res)
}

fn build_approved_path_deps(path_deps: &[ScannedPathDep]) -> BTreeMap<String, String> {
    let mut by_name: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for pd in path_deps {
        by_name
            .entry(pd.dep_name.as_str())
            .or_default()
            .insert(pd.normalized_path.as_str());
    }
    let mut out = BTreeMap::new();
    for pd in path_deps {
        let distinct = by_name.get(pd.dep_name.as_str()).map(BTreeSet::len).unwrap_or(0);
        if distinct <= 1 {
            out.insert(pd.dep_name.clone(), pd.normalized_path.clone());
        } else {
            out.insert(
                format!("{}@{}", pd.dep_name, pd.owner_rel),
                pd.normalized_path.clone(),
            );
        }
    }
    out
}

fn is_path_dep_approved(
    approved: &BTreeMap<String, String>,
    pd: &ScannedPathDep,
) -> bool {
    if approved.get(&pd.dep_name).map(String::as_str) == Some(pd.normalized_path.as_str()) {
        return true;
    }
    let qualified = format!("{}@{}", pd.dep_name, pd.owner_rel);
    approved.get(&qualified).map(String::as_str) == Some(pd.normalized_path.as_str())
}

pub fn generate_policy_lock(project_root: &Path) -> Result<PolicyLock, String> {
    let mut hash_buf = [0u8; FILE_HASH_BUF_SIZE];
    let scan = scan_project_static(project_root)?;
    let manifests = ManifestHashes {
        cargo_toml_sha256: scan.root_cargo_toml_sha256,
        cargo_lock_sha256: sha256_file_or_none_with_buf(
            &project_root.join("Cargo.lock"),
            &mut hash_buf,
        )?,
        cargo_config_sha256: sha256_first_existing_or_none(
            &cargo_config_candidates(project_root),
            &mut hash_buf,
        )?,
        rust_toolchain_sha256: sha256_first_existing_or_none(
            &rust_toolchain_candidates(project_root),
            &mut hash_buf,
        )?,
        policy_toml_sha256: sha256_file_or_none_with_buf(
            &project_root.join("clarion.policy.toml"),
            &mut hash_buf,
        )?,
        member_cargo_tomls: scan.member_cargo_tomls,
    };

    let mut approved_build_scripts = BTreeMap::new();
    let mut approved_proc_macros = BTreeMap::new();

    for c in &scan.crates {
        if let Some(build_rs) = &c.build_rs_path {
            let hash = sha256_file_or_none_with_buf(build_rs, &mut hash_buf)?;
            approved_build_scripts.insert(
                c.key.clone(),
                ApprovedBuildScript {
                    build_rs_sha256: hash,
                },
            );
        }
        if c.is_proc_macro {
            let hash = sha256_crate_sources(&c.dir)?;
            approved_proc_macros.insert(
                c.key.clone(),
                ApprovedProcMacro {
                    crate_sha256: hash,
                    trusted_internal: false,
                    audit_post_expansion: true,
                },
            );
        }
    }

    Ok(PolicyLock {
        schema_version: SCHEMA_VERSION,
        mode: "strict".to_string(),
        manifests,
        approved_build_scripts,
        approved_proc_macros,
        approved_path_deps: build_approved_path_deps(&scan.path_deps),
    })
}

pub fn verify_policy(
    project_root: &Path,
    policy: &PolicyLock,
    agent_mode: bool,
) -> Result<GuardReport, String> {
    let mut violations = Vec::new();
    let mut hash_buf = [0u8; FILE_HASH_BUF_SIZE];

    // 1. Always enforce .cargo/config.toml freeze (prevents rustc-wrapper/linker hijack)
    let actual_cfg =
        sha256_first_existing_or_none(&cargo_config_candidates(project_root), &mut hash_buf)?;
    if actual_cfg != policy.manifests.cargo_config_sha256 {
        violations.push(GuardViolation {
            code: "CL001_CARGO_CONFIG_TAMPER".to_string(),
            message: format!(
                "unapproved .cargo/config.toml change detected (expected {}, got {})",
                policy.manifests.cargo_config_sha256, actual_cfg
            ),
        });
    }

    // 2. Single-pass static scan of root + member manifests, deps, build.rs & proc-macros
    let scan = scan_project_static(project_root)?;

    // 3. Enforce manifest, policy & toolchain hashes in strict / agent mode
    let enforce_manifests = agent_mode || policy.mode == "strict";
    if enforce_manifests {
        if scan.root_cargo_toml_sha256 != policy.manifests.cargo_toml_sha256 {
            violations.push(GuardViolation {
                code: "CL002_MANIFEST_FROZEN".to_string(),
                message: format!(
                    "frozen manifest Cargo.toml modified without human policy re-sign (expected {}, got {})",
                    policy.manifests.cargo_toml_sha256, scan.root_cargo_toml_sha256
                ),
            });
        }

        let actual_lock =
            sha256_file_or_none_with_buf(&project_root.join("Cargo.lock"), &mut hash_buf)?;
        if actual_lock != policy.manifests.cargo_lock_sha256 {
            violations.push(GuardViolation {
                code: "CL002_MANIFEST_FROZEN".to_string(),
                message: format!(
                    "frozen manifest Cargo.lock modified without human policy re-sign (expected {}, got {})",
                    policy.manifests.cargo_lock_sha256, actual_lock
                ),
            });
        }

        let actual_tc = sha256_first_existing_or_none(
            &rust_toolchain_candidates(project_root),
            &mut hash_buf,
        )?;
        if actual_tc != policy.manifests.rust_toolchain_sha256 {
            violations.push(GuardViolation {
                code: "CL002_MANIFEST_FROZEN".to_string(),
                message: format!(
                    "frozen manifest rust-toolchain.toml modified without human policy re-sign (expected {}, got {})",
                    policy.manifests.rust_toolchain_sha256, actual_tc
                ),
            });
        }

        let actual_policy_toml = sha256_file_or_none_with_buf(
            &project_root.join("clarion.policy.toml"),
            &mut hash_buf,
        )?;
        if actual_policy_toml != policy.manifests.policy_toml_sha256 {
            violations.push(GuardViolation {
                code: "CL002_MANIFEST_FROZEN".to_string(),
                message: format!(
                    "frozen manifest clarion.policy.toml modified without human policy re-sign (expected {}, got {})",
                    policy.manifests.policy_toml_sha256, actual_policy_toml
                ),
            });
        }

        for (rel_manifest, expected) in &policy.manifests.member_cargo_tomls {
            let actual = match scan.member_cargo_tomls.get(rel_manifest) {
                Some(h) => h.clone(),
                None => sha256_file_or_none_with_buf(
                    &project_root.join(rel_manifest),
                    &mut hash_buf,
                )?,
            };
            if &actual != expected {
                violations.push(GuardViolation {
                    code: "CL002_MANIFEST_FROZEN".to_string(),
                    message: format!(
                        "frozen member manifest {rel_manifest} modified without human policy re-sign (expected {expected}, got {actual})"
                    ),
                });
            }
        }

        for (rel_manifest, actual) in &scan.member_cargo_tomls {
            if !policy.manifests.member_cargo_tomls.contains_key(rel_manifest) {
                violations.push(GuardViolation {
                    code: "CL002_MANIFEST_FROZEN".to_string(),
                    message: format!(
                        "unapproved workspace member manifest {rel_manifest} added without human policy re-sign (sha256 {actual})"
                    ),
                });
            }
        }
    }

    if scan.has_patch_or_replace {
        violations.push(GuardViolation {
            code: "CL003_UNAPPROVED_PATCH".to_string(),
            message: "unapproved [patch] or [replace] table detected in Cargo.toml".to_string(),
        });
    }

    for g in &scan.git_deps {
        violations.push(GuardViolation {
            code: "CL004_UNAPPROVED_GIT_DEP".to_string(),
            message: format!("unapproved git dependency detected: {g}"),
        });
    }

    for pd in &scan.path_deps {
        if !is_path_dep_approved(&policy.approved_path_deps, pd) {
            violations.push(GuardViolation {
                code: "CL005_UNAPPROVED_PATH_DEP".to_string(),
                message: format!(
                    "unapproved path dependency '{}' = '{}' (in {}) not in clarion.policy.lock",
                    pd.dep_name, pd.normalized_path, pd.owner_rel
                ),
            });
        }
    }

    for c in &scan.crates {
        if let Some(build_rs) = &c.build_rs_path {
            let actual_hash = sha256_file_or_none_with_buf(build_rs, &mut hash_buf)?;
            match policy.approved_build_scripts.get(&c.key) {
                Some(entry) if entry.build_rs_sha256 == actual_hash => {}
                Some(entry) => {
                    violations.push(GuardViolation {
                        code: "CL006_BUILD_RS_MODIFIED".to_string(),
                        message: format!(
                            "build.rs for {} hash mismatch (expected {}, got {})",
                            c.key, entry.build_rs_sha256, actual_hash
                        ),
                    });
                }
                None => {
                    violations.push(GuardViolation {
                        code: "CL006_UNAPPROVED_BUILD_RS".to_string(),
                        message: format!(
                            "unapproved build.rs detected for {} at {} — blocked before cargo starts",
                            c.key,
                            build_rs.display()
                        ),
                    });
                }
            }
        }

        if c.is_proc_macro {
            let actual_hash = sha256_crate_sources(&c.dir)?;
            match policy.approved_proc_macros.get(&c.key) {
                Some(entry) if entry.crate_sha256 == actual_hash => {}
                Some(entry) => {
                    violations.push(GuardViolation {
                        code: "CL007_PROC_MACRO_MODIFIED".to_string(),
                        message: format!(
                            "proc-macro crate {} source hash mismatch (expected {}, got {})",
                            c.key, entry.crate_sha256, actual_hash
                        ),
                    });
                }
                None => {
                    violations.push(GuardViolation {
                        code: "CL007_UNAPPROVED_PROC_MACRO".to_string(),
                        message: format!(
                            "unapproved proc-macro crate {} detected — blocked before cargo starts",
                            c.key
                        ),
                    });
                }
            }
        }
    }

    Ok(GuardReport { violations })
}

// ---------------------------------------------------------------------------
// Git `--base-ref` lock/policy drift detection (trust root in CI)
// ---------------------------------------------------------------------------

fn strip_repo_prefix<'a>(path: &'a str, prefix: &str) -> &'a str {
    if prefix.is_empty() {
        path
    } else {
        path.strip_prefix(prefix).unwrap_or(path)
    }
}

/// Detect any committed, staged, unstaged, untracked, or gitignored drift in the
/// protected lock/policy/Cargo-config files relative to `base_ref`.
pub fn check_git_base_ref_drift(
    project_root: &Path,
    base_ref: &str,
) -> Result<Vec<GuardViolation>, String> {
    if base_ref.is_empty() || base_ref.starts_with('-') {
        return Err(format!("invalid git base_ref '{base_ref}'"));
    }

    // 1. Resolve `base_ref` to a concrete commit OID and obtain `project_root`'s
    //    repo-relative prefix in a single git invocation.
    let rev_out = Command::new("git")
        .arg("-C")
        .arg(project_root)
        .args(["rev-parse", "--show-prefix", "--verify"])
        .arg(format!("{base_ref}^{{commit}}"))
        .output()
        .map_err(|e| format!("failed to execute git rev-parse: {e}"))?;
    if !rev_out.status.success() {
        return Err(format!(
            "failed to resolve git base_ref '{base_ref}': {}",
            String::from_utf8_lossy(&rev_out.stderr).trim()
        ));
    }
    let rev_stdout = String::from_utf8_lossy(&rev_out.stdout);
    let mut lines = rev_stdout.lines();
    let repo_prefix = lines.next().unwrap_or("").to_string();
    let commit_oid = lines
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("git rev-parse returned no commit OID for '{base_ref}'"))?
        .to_string();

    let mut drifted: BTreeSet<String> = BTreeSet::new();

    // 2. Compare `base_ref` tree directly against working tree (covers committed + staged + unstaged diffs).
    let diff_out = Command::new("git")
        .arg("-C")
        .arg(project_root)
        .args(["diff", "--name-only", "-z", "--relative", &commit_oid, "--"])
        .args(PROTECTED_POLICY_FILES)
        .output()
        .map_err(|e| format!("failed to execute git diff: {e}"))?;
    if !diff_out.status.success() {
        return Err(format!(
            "git diff against '{base_ref}' failed: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        ));
    }
    for raw in diff_out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let path = String::from_utf8_lossy(raw).into_owned();
        drifted.insert(path);
    }

    // 3. Inspect git status (covers untracked, gitignored, and staged-then-reverted working-tree states).
    let status_out = Command::new("git")
        .arg("-C")
        .arg(project_root)
        .args([
            "status",
            "--porcelain=v1",
            "-z",
            "-uall",
            "--ignored=matching",
            "--",
        ])
        .args(PROTECTED_POLICY_FILES)
        .output()
        .map_err(|e| format!("failed to execute git status: {e}"))?;
    if !status_out.status.success() {
        return Err(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&status_out.stderr).trim()
        ));
    }
    let tokens: Vec<&[u8]> = status_out.stdout.split(|&b| b == 0).collect();
    let mut i = 0;
    while i < tokens.len() {
        let entry = tokens[i];
        i += 1;
        if entry.len() < 4 {
            continue;
        }
        let x = entry[0];
        let y = entry[1];
        let raw_path = String::from_utf8_lossy(&entry[3..]);
        let rel = strip_repo_prefix(&raw_path, &repo_prefix);
        if PROTECTED_POLICY_FILES.contains(&rel) {
            drifted.insert(rel.to_string());
        } else if x == b'!' && y == b'!' && (rel.is_empty() || rel.ends_with('/')) {
            // When `.gitignore` ignores a parent directory (e.g. `.cargo/`), `git status`
            // reports the ignored directory itself rather than files inside it.
            for &pf in &PROTECTED_POLICY_FILES {
                if pf.starts_with(rel) && project_root.join(pf).symlink_metadata().is_ok() {
                    drifted.insert(pf.to_string());
                }
            }
        }
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            if let Some(orig_bytes) = tokens.get(i) {
                i += 1;
                let orig_path = String::from_utf8_lossy(orig_bytes);
                let orig_rel = strip_repo_prefix(&orig_path, &repo_prefix);
                if PROTECTED_POLICY_FILES.contains(&orig_rel) {
                    drifted.insert(orig_rel.to_string());
                }
            }
        }
    }

    Ok(drifted
        .into_iter()
        .map(|path| GuardViolation {
            code: "CL008_LOCKFILE_DRIFT".to_string(),
            message: format!(
                "protected lock/policy file '{path}' drifted relative to '{base_ref}' (requires human sign-off)"
            ),
        })
        .collect())
}

pub fn load_policy_lock(path: &Path) -> Result<PolicyLock, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let policy: PolicyLock =
        toml::from_str(&text).map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
    if policy.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "{} uses schema_version = {}; expected {SCHEMA_VERSION} (re-run `clarion policy init`)",
            path.display(),
            policy.schema_version
        ));
    }
    Ok(policy)
}

pub fn save_policy_lock(path: &Path, policy: &PolicyLock) -> Result<(), String> {
    let text = toml::to_string_pretty(policy)
        .map_err(|e| format!("failed to serialize policy lock: {e}"))?;
    fs::write(path, text).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// Bubblewrap (`bwrap`) Linux sandbox
// ---------------------------------------------------------------------------

pub fn is_linux_bwrap_available() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    Command::new("bwrap")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run_in_sandbox(
    config: &SandboxConfig,
    program: &str,
    args: &[String],
) -> Result<Output, String> {
    let mut cmd = Command::new("bwrap");
    cmd.arg("--die-with-parent");
    if !config.allow_network {
        cmd.arg("--unshare-net");
    }
    cmd.args(["--ro-bind", "/", "/"]);
    cmd.args(["--dev", "/dev"]);
    cmd.args(["--proc", "/proc"]);
    cmd.args(["--tmpfs", "/tmp"]);

    // Mask sensitive user secret directories inside the sandbox
    if let Ok(home) = std::env::var("HOME") {
        let home_path = PathBuf::from(home);
        for sensitive in [".ssh", ".aws", ".gnupg", ".copilot", ".config/gh"] {
            let full = home_path.join(sensitive);
            if full.exists() {
                cmd.arg("--tmpfs").arg(&full);
            }
        }
    }

    // Explicitly re-mount project root and approved path-dep directories read-only
    // so projects located under `/tmp` remain readable while the rest of host `/tmp` stays hidden.
    if config.project_root.exists() {
        cmd.arg("--ro-bind")
            .arg(&config.project_root)
            .arg(&config.project_root);
    }
    for ro_dir in &config.ro_bind_dirs {
        if ro_dir.exists() {
            cmd.arg("--ro-bind").arg(ro_dir).arg(ro_dir);
        }
    }

    // Bind explicitly approved writable directories (e.g. target/)
    for dir in &config.writable_dirs {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed to prepare writable dir {}: {e}", dir.display()))?;
        cmd.arg("--bind").arg(dir).arg(dir);
    }

    // Bind optional user-level dep-caps cache directory read-write
    if let Some(cache_dir) = &config.cache_dir {
        fs::create_dir_all(cache_dir).map_err(|e| {
            format!(
                "failed to prepare cache dir {}: {e}",
                cache_dir.display()
            )
        })?;
        cmd.arg("--bind").arg(cache_dir).arg(cache_dir);
    }

    // Strip common credential environment variables & agent sockets
    for secret_env in [
        "SSH_AUTH_SOCK",
        "GPG_AGENT_INFO",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
    ] {
        cmd.arg("--unsetenv").arg(secret_env);
    }

    for (k, v) in &config.env_overrides {
        cmd.arg("--setenv").arg(k).arg(v);
    }

    cmd.arg("--chdir").arg(&config.project_root);
    cmd.arg("--").arg(program);
    for a in args {
        cmd.arg(a);
    }

    cmd.output()
        .map_err(|e| format!("failed to invoke bwrap sandbox for {program}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipelined_and_sequential_crate_source_hashes_match_bit_for_bit() {
        let dir = tempfile::TempDir::new().unwrap();
        let body = "pub fn f(x: u32) -> u32 { x.wrapping_add(1) }\n".repeat(120);
        for d in 0..4 {
            let sub = dir.path().join(format!("src/m{d}"));
            fs::create_dir_all(&sub).unwrap();
            for i in 0..16 {
                fs::write(sub.join(format!("f{i:02}.rs")), &body).unwrap();
            }
        }
        let files = collect_crate_source_files(dir.path()).unwrap();
        assert_eq!(files.len(), 64);
        let seq = hash_crate_sources_sequential(&files).unwrap();
        let pipe = hash_crate_sources_pipelined(&files).unwrap();
        assert_eq!(seq, pipe);
        assert_eq!(sha256_crate_sources(dir.path()).unwrap(), seq);
    }

    #[test]
    fn glob_segment_matcher_handles_wildcards_and_classes() {
        assert!(glob_match_segment("clarion-*", "clarion-guard"));
        assert!(!glob_match_segment("clarion-*", "other-guard"));
        assert!(glob_match_segment("crate_?", "crate_a"));
        assert!(!glob_match_segment("crate_?", "crate_ab"));
        assert!(glob_match_segment("m[0-9]", "m7"));
        assert!(!glob_match_segment("m[0-9]", "ma"));
        assert!(glob_match_segment("m[!0-9]", "ma"));
    }
}
