use clarion_schema::{
    ApprovedBuildScript, ApprovedProcMacro, ManifestHashes, PolicyLock, SCHEMA_VERSION,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Reusable streaming buffer size for single-file SHA-256 hashing (64 KiB constant buffer).
const FILE_HASH_BUF_SIZE: usize = 64 * 1024;

/// Explicit environment variable allowlist forwarded into the `bwrap` sandbox after `--clearenv`.
/// All other host variables (e.g. `CARGO_REGISTRY_TOKEN`, `NPM_TOKEN`, `AWS_*`, `GITHUB_TOKEN`)
/// are stripped by default.
const SANDBOX_ENV_ALLOWLIST: [&str; 13] = [
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTC",
    "RUSTFLAGS",
    "RUST_BACKTRACE",
    "CARGO_TERM_COLOR",
];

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

/// Collect `(normalized_rel_path, full_path)` for EVERY regular file under `crate_dir`
/// (excluding `target/` and `.git/`), following symlinks with cycle detection and failing
/// closed on any I/O error, unreadable entry, or broken symlink.
///
/// Uses `DirEntry::file_type()` to avoid redundant `stat()` syscalls on ordinary entries,
/// calling `fs::metadata()` only to resolve symlinks.
///
/// # Security boundary
/// Hashing the crate directory covers all files located inside `crate_dir` (including
/// `include_str!` / `include_bytes!` payloads such as `.txt`, `.json`, or `.bin`), but
/// cannot statically discover out-of-crate paths such as `include_str!("../../outside")`.
/// Those out-of-crate reads must be closed jointly by the OS sandbox (`bwrap`) and Stage 0
/// rustc dep-info (`.d`) verification.
fn collect_crate_source_files(crate_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let canon_root = fs::canonicalize(crate_dir)
        .map_err(|e| format!("failed to canonicalize crate dir {}: {e}", crate_dir.display()))?;
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(crate_dir.to_path_buf(), String::new())];
    let mut visited_dirs: HashSet<PathBuf> = HashSet::from([canon_root]);

    while let Some((dir, rel_prefix)) = stack.pop() {
        let rd = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read dir {}: {e}", dir.display()))?;
        for entry_res in rd {
            let entry = entry_res
                .map_err(|e| format!("failed to read dir entry in {}: {e}", dir.display()))?;
            let os_name = entry.file_name();
            let name = os_name.to_string_lossy();
            if name == "target" || name == ".git" {
                continue;
            }
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| format!("failed to inspect file type of {}: {e}", path.display()))?;

            let (is_dir, is_file) = if ft.is_dir() {
                (true, false)
            } else if ft.is_file() {
                (false, true)
            } else if ft.is_symlink() {
                let meta = fs::metadata(&path)
                    .map_err(|e| format!("failed to follow symlink {}: {e}", path.display()))?;
                if meta.is_dir() {
                    let canonical = fs::canonicalize(&path).map_err(|e| {
                        format!("failed to canonicalize symlink dir {}: {e}", path.display())
                    })?;
                    if !visited_dirs.insert(canonical) {
                        continue;
                    }
                    (true, false)
                } else if meta.is_file() {
                    (false, true)
                } else {
                    return Err(format!(
                        "unsupported special file behind symlink {}",
                        path.display()
                    ));
                }
            } else {
                return Err(format!(
                    "unsupported special file {} inside crate directory",
                    path.display()
                ));
            };

            let rel = if rel_prefix.is_empty() {
                name.into_owned()
            } else {
                let mut s = String::with_capacity(rel_prefix.len() + 1 + name.len());
                s.push_str(&rel_prefix);
                s.push('/');
                s.push_str(&name);
                s
            };

            if is_dir {
                stack.push((path, rel));
            } else if is_file {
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

pub fn sha256_crate_sources(crate_dir: &Path) -> Result<String, String> {
    let files = collect_crate_source_files(crate_dir)?;
    hash_crate_sources_sequential(&files)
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

fn has_glob_meta(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

/// Match a normalized workspace-relative path against `[workspace].exclude` entries.
///
/// Mirrors Cargo's exact semantics: `exclude` entries are literal paths (NOT globs);
/// a member is excluded iff its path equals an exclude path or is nested under it.
fn is_excluded(rel_path: &Path, excludes: &[PathBuf]) -> bool {
    excludes
        .iter()
        .any(|ex| !ex.as_os_str().is_empty() && (rel_path == ex || rel_path.starts_with(ex)))
}

fn contains_git_component(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::Normal(seg) if seg == ".git"))
}

/// Expand a single `[workspace].members` entry (literal path or glob pattern) under
/// `ws_root` using the same `glob` crate and default `MatchOptions` (`require_literal_leading_dot: false`)
/// that Cargo uses:
/// - Explicit literal members are NEVER filtered by `[workspace].exclude`.
/// - Glob members match hidden dot-directories (e.g. `crates/.evil`) and directories named
///   `target` (e.g. `crates/target`), skipping only `.git` and literal `[workspace].exclude` paths.
fn expand_workspace_member_pattern(
    ws_root: &Path,
    pattern: &str,
    excludes: &[PathBuf],
    out: &mut BTreeSet<PathBuf>,
) -> Result<(), String> {
    let trimmed = pattern.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(());
    }
    if !has_glob_meta(trimmed) {
        let dir = ws_root.join(trimmed);
        if dir.exists() {
            out.insert(dir);
        }
        return Ok(());
    }

    let full_pattern = ws_root.join(trimmed);
    let full_pattern_str = full_pattern.to_str().ok_or_else(|| {
        format!(
            "non-UTF-8 workspace member glob pattern '{}'",
            full_pattern.display()
        )
    })?;
    let paths = glob::glob_with(full_pattern_str, glob::MatchOptions::new()).map_err(|e| {
        format!("invalid workspace member glob pattern '{pattern}': {e}")
    })?;

    for entry_res in paths {
        let matched = entry_res.map_err(|e| {
            format!("failed while expanding workspace member glob '{pattern}': {e}")
        })?;
        let rel = match matched.strip_prefix(ws_root) {
            Ok(r) => lexical_normalize(r),
            Err(_) => lexical_normalize(&matched),
        };
        if contains_git_component(&rel) {
            continue;
        }
        if is_excluded(&rel, excludes) {
            continue;
        }
        if matched.is_dir() && matched.join("Cargo.toml").is_file() {
            out.insert(matched);
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct CargoMetadataOutput {
    #[serde(default)]
    packages: Vec<CargoMetadataPackage>,
    #[serde(default)]
    workspace_members: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CargoMetadataPackage {
    id: String,
    manifest_path: PathBuf,
}

/// Invoke `cargo metadata --no-deps --offline --format-version 1` to obtain Cargo's
/// ground-truth set of canonical workspace member `Cargo.toml` paths without running
/// any `build.rs` or `proc-macro`.
fn cargo_metadata_workspace_manifests(project_root: &Path) -> Result<BTreeSet<PathBuf>, String> {
    let manifest_path = project_root.join("Cargo.toml");
    let cargo_bin = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo_bin)
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(&manifest_path)
        .env("CARGO_NET_OFFLINE", "true")
        .output()
        .map_err(|e| format!("failed to execute cargo metadata: {e}"))?;

    if !out.status.success() {
        return Err(format!(
            "cargo metadata --no-deps --offline failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let parsed: CargoMetadataOutput = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("failed to parse cargo metadata JSON: {e}"))?;
    let member_ids: HashSet<&str> = parsed
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();

    let mut manifests = BTreeSet::new();
    for pkg in parsed.packages {
        if member_ids.contains(pkg.id.as_str()) {
            let canon = fs::canonicalize(&pkg.manifest_path)
                .unwrap_or_else(|_| lexical_normalize(&pkg.manifest_path));
            manifests.insert(canon);
        }
    }
    Ok(manifests)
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
    visited_manifests: BTreeSet<PathBuf>,
    explicit_ws_member_manifests: BTreeSet<PathBuf>,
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
    let canon_manifest =
        fs::canonicalize(&manifest_path).unwrap_or_else(|_| lexical_normalize(&manifest_path));
    result.visited_manifests.insert(canon_manifest);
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

    // 4. [workspace].members (literal + glob expansion, honoring Cargo's literal [workspace].exclude)
    if let Some(ws) = val.get("workspace").and_then(|w| w.as_table()) {
        let excludes: Vec<PathBuf> = ws
            .get("exclude")
            .and_then(|e| e.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| lexical_normalize(Path::new(s.trim_matches('/'))))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(members) = ws.get("members").and_then(|m| m.as_array()) {
            let mut member_dirs = BTreeSet::new();
            for m in members {
                if let Some(pattern) = m.as_str() {
                    expand_workspace_member_pattern(
                        crate_dir,
                        pattern,
                        &excludes,
                        &mut member_dirs,
                    )?;
                }
            }
            for member_dir in member_dirs {
                let member_manifest = member_dir.join("Cargo.toml");
                if member_manifest.is_file() {
                    let canon_member_manifest = fs::canonicalize(&member_manifest)
                        .unwrap_or_else(|_| lexical_normalize(&member_manifest));
                    result
                        .explicit_ws_member_manifests
                        .insert(canon_member_manifest);
                }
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
        visited_manifests: BTreeSet::new(),
        explicit_ws_member_manifests: BTreeSet::new(),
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

    // Cross-check static workspace discovery against `cargo metadata --no-deps --offline`
    // (does not execute build.rs or proc-macros) so policy.lock can never omit a member Cargo builds.
    let cargo_manifests = cargo_metadata_workspace_manifests(project_root)?;
    for cm in &cargo_manifests {
        if !scan.visited_manifests.contains(cm) {
            return Err(format!(
                "cargo metadata discovered workspace member {} that static scan missed",
                cm.display()
            ));
        }
    }
    for sm in &scan.explicit_ws_member_manifests {
        if !cargo_manifests.contains(sm) {
            return Err(format!(
                "static scan included workspace member {} that cargo metadata did not recognize",
                sm.display()
            ));
        }
    }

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

    // 1. Always enforce .cargo/config(.toml) and check rust-toolchain(.toml) BEFORE
    //    any `cargo metadata` invocation (prevents rustc-wrapper/linker/toolchain hijack).
    let actual_cfg =
        sha256_first_existing_or_none(&cargo_config_candidates(project_root), &mut hash_buf)?;
    let cfg_trusted = actual_cfg == policy.manifests.cargo_config_sha256;
    if !cfg_trusted {
        violations.push(GuardViolation {
            code: "CL001_CARGO_CONFIG_TAMPER".to_string(),
            message: format!(
                "unapproved .cargo/config.toml change detected (expected {}, got {})",
                policy.manifests.cargo_config_sha256, actual_cfg
            ),
        });
    }

    let actual_tc = sha256_first_existing_or_none(
        &rust_toolchain_candidates(project_root),
        &mut hash_buf,
    )?;
    let tc_trusted = actual_tc == policy.manifests.rust_toolchain_sha256;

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

        if !tc_trusted {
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

    // 4. Cross-check static workspace member discovery against `cargo metadata --no-deps --offline`
    //    (only after `.cargo/config(.toml)` and `rust-toolchain(.toml)` verified clean).
    //    Preserves any CL003-CL005 violations already detected on intentionally invalid manifests.
    if cfg_trusted && tc_trusted {
        match cargo_metadata_workspace_manifests(project_root) {
            Ok(cargo_manifests) => {
                let canon_root = fs::canonicalize(project_root).ok();
                for cm in &cargo_manifests {
                    if !scan.visited_manifests.contains(cm) {
                        violations.push(GuardViolation {
                            code: "CL002_MANIFEST_FROZEN".to_string(),
                            message: format!(
                                "cargo metadata discovered workspace member {} that static scan missed",
                                cm.display()
                            ),
                        });
                    } else if enforce_manifests {
                        if let Some(cr) = &canon_root {
                            if let Ok(rel) = cm.strip_prefix(cr) {
                                let rel_str = path_to_slash_string(&lexical_normalize(rel));
                                if rel_str != "Cargo.toml"
                                    && !policy.manifests.member_cargo_tomls.contains_key(&rel_str)
                                    && !scan.member_cargo_tomls.contains_key(&rel_str)
                                {
                                    violations.push(GuardViolation {
                                        code: "CL002_MANIFEST_FROZEN".to_string(),
                                        message: format!(
                                            "unapproved workspace member manifest {rel_str} reported by cargo metadata"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
                for sm in &scan.explicit_ws_member_manifests {
                    if !cargo_manifests.contains(sm) {
                        violations.push(GuardViolation {
                            code: "CL002_MANIFEST_FROZEN".to_string(),
                            message: format!(
                                "workspace member mismatch: static scan included {} but cargo metadata did not",
                                sm.display()
                            ),
                        });
                    }
                }
            }
            Err(meta_err) => {
                if violations.is_empty() {
                    violations.push(GuardViolation {
                        code: "CL002_MANIFEST_FROZEN".to_string(),
                        message: format!(
                            "cargo metadata workspace cross-check failed (fail-closed): {meta_err}"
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
    // Canonicalize all sandbox paths at entry so relative paths from library callers
    // never fail inside `bwrap` (`Can't mkdir ./a: Read-only file system` / `Can't chdir`).
    let canon_project_root = fs::canonicalize(&config.project_root).map_err(|e| {
        format!(
            "failed to canonicalize project_root {}: {e}",
            config.project_root.display()
        )
    })?;

    let mut canon_ro_dirs = Vec::with_capacity(config.ro_bind_dirs.len());
    for ro_dir in &config.ro_bind_dirs {
        if ro_dir.exists() {
            let canon = fs::canonicalize(ro_dir).map_err(|e| {
                format!("failed to canonicalize ro_bind_dir {}: {e}", ro_dir.display())
            })?;
            canon_ro_dirs.push(canon);
        }
    }

    let mut canon_writable_dirs = Vec::with_capacity(config.writable_dirs.len());
    for dir in &config.writable_dirs {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed to prepare writable dir {}: {e}", dir.display()))?;
        let canon = fs::canonicalize(dir).map_err(|e| {
            format!("failed to canonicalize writable dir {}: {e}", dir.display())
        })?;
        canon_writable_dirs.push(canon);
    }

    let canon_cache_dir = match &config.cache_dir {
        Some(cache_dir) => {
            fs::create_dir_all(cache_dir).map_err(|e| {
                format!("failed to prepare cache dir {}: {e}", cache_dir.display())
            })?;
            Some(fs::canonicalize(cache_dir).map_err(|e| {
                format!(
                    "failed to canonicalize cache dir {}: {e}",
                    cache_dir.display()
                )
            })?)
        }
        None => None,
    };

    // Build explicit allowlist environment (default-deny via `--clearenv`).
    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    for key in SANDBOX_ENV_ALLOWLIST {
        if let Ok(val) = std::env::var(key) {
            env_map.insert(key.to_string(), val);
        }
    }
    for (k, v) in &config.env_overrides {
        env_map.insert(k.clone(), v.clone());
    }

    let mut cmd = Command::new("bwrap");
    cmd.args([
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ]);
    if !config.allow_network {
        cmd.arg("--unshare-net");
    }
    cmd.args(["--ro-bind", "/", "/"]);
    cmd.args(["--dev", "/dev"]);
    cmd.args(["--proc", "/proc"]);
    cmd.args(["--tmpfs", "/tmp"]);

    // Default-deny `$HOME`: mask the ENTIRE home directory with an empty tmpfs, then
    // selectively re-mount ONLY the read-only Rust/Cargo toolchain subdirectories
    // (`~/.rustup`, `~/.cargo/{bin,registry,git}` — NEVER `~/.cargo/credentials*`,
    // `~/.netrc`, `~/.git-credentials`, `~/.docker`, `~/.kube`, `~/.ssh`, etc.).
    let mut masked_homes: BTreeSet<PathBuf> = BTreeSet::new();
    if let Ok(host_home) = std::env::var("HOME") {
        let p = PathBuf::from(&host_home);
        if p.is_dir() {
            let canon = fs::canonicalize(&p).unwrap_or(p);
            masked_homes.insert(canon);
        }
    }
    let effective_home = env_map.get("HOME").map(PathBuf::from).and_then(|p| {
        if p.is_dir() {
            Some(fs::canonicalize(&p).unwrap_or(p))
        } else {
            None
        }
    });
    if let Some(eh) = &effective_home {
        masked_homes.insert(eh.clone());
    }
    for home in &masked_homes {
        cmd.arg("--tmpfs").arg(home);
    }

    if let Some(home_path) = &effective_home {
        let rustup_home = env_map
            .get("RUSTUP_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_path.join(".rustup"));
        if rustup_home.exists() {
            let canon_rustup = fs::canonicalize(&rustup_home).unwrap_or(rustup_home.clone());
            cmd.arg("--ro-bind").arg(&canon_rustup).arg(&rustup_home);
        }

        let cargo_home = env_map
            .get("CARGO_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_path.join(".cargo"));
        for sub in ["bin", "registry", "git"] {
            let sub_path = cargo_home.join(sub);
            if sub_path.exists() {
                let canon_sub = fs::canonicalize(&sub_path).unwrap_or(sub_path.clone());
                cmd.arg("--ro-bind").arg(&canon_sub).arg(&sub_path);
            }
        }

        // Defense-in-depth: if CARGO_HOME lives outside masked `$HOME`, explicitly hide
        // Cargo registry credentials files there as well.
        let canon_cargo = fs::canonicalize(&cargo_home).unwrap_or(cargo_home.clone());
        if !masked_homes.iter().any(|h| canon_cargo.starts_with(h)) {
            for cred in ["credentials", "credentials.toml"] {
                let cred_path = canon_cargo.join(cred);
                if cred_path.is_file() {
                    cmd.args(["--ro-bind", "/dev/null"]).arg(&cred_path);
                }
            }
        }
    }

    // If `program` itself is an explicit path inside a masked `$HOME`, bind just that binary RO.
    let prog_path = Path::new(program);
    if prog_path.is_absolute() && prog_path.exists() {
        let canon_prog = fs::canonicalize(prog_path).unwrap_or_else(|_| prog_path.to_path_buf());
        if masked_homes.iter().any(|h| canon_prog.starts_with(h)) {
            cmd.arg("--ro-bind").arg(&canon_prog).arg(prog_path);
        }
    }

    // Explicitly re-mount project root and approved path-dep directories read-only
    // (works cleanly whether they reside under `$HOME` or `/tmp`).
    cmd.arg("--ro-bind")
        .arg(&canon_project_root)
        .arg(&canon_project_root);
    for ro_dir in &canon_ro_dirs {
        cmd.arg("--ro-bind").arg(ro_dir).arg(ro_dir);
    }

    // Bind explicitly approved writable directories (e.g. target/)
    for dir in &canon_writable_dirs {
        cmd.arg("--bind").arg(dir).arg(dir);
    }

    // Bind optional user-level dep-caps cache directory read-write
    if let Some(cache_dir) = &canon_cache_dir {
        cmd.arg("--bind").arg(cache_dir).arg(cache_dir);
    }

    // Clear all inherited environment variables, then re-populate ONLY the allowlist + overrides.
    cmd.arg("--clearenv");
    for (k, v) in &env_map {
        cmd.arg("--setenv").arg(k).arg(v);
    }

    cmd.arg("--chdir").arg(&canon_project_root);
    cmd.arg("--").arg(program);
    for a in args {
        cmd.arg(a);
    }

    cmd.output()
        .map_err(|e| format!("failed to invoke bwrap sandbox for {program}: {e}"))
}
