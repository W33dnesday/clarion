use clarion_schema::{
    ApprovedBuildScript, ApprovedProcMacro, ManifestHashes, PolicyLock, SCHEMA_VERSION,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[derive(Debug, Clone)]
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
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn sha256_file_or_none(path: &Path) -> Result<String, String> {
    if !path.exists() {
        return Ok("none".to_string());
    }
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    Ok(sha256_bytes(&bytes))
}

fn find_cargo_config(project_root: &Path) -> PathBuf {
    let toml_path = project_root.join(".cargo/config.toml");
    if toml_path.exists() {
        toml_path
    } else {
        project_root.join(".cargo/config")
    }
}

fn find_rust_toolchain(project_root: &Path) -> PathBuf {
    let toml_path = project_root.join("rust-toolchain.toml");
    if toml_path.exists() {
        toml_path
    } else {
        project_root.join("rust-toolchain")
    }
}

fn collect_sorted_files(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read dir {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    entries.sort();

    for entry in entries {
        let name = entry.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "target" || name == ".git" {
            continue;
        }
        if entry.is_dir() {
            collect_sorted_files(&entry, base, out)?;
        } else if entry.is_file() {
            let ext = entry.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext == "rs" || name == "Cargo.toml" {
                if let Ok(rel) = entry.strip_prefix(base) {
                    out.push(rel.to_path_buf());
                }
            }
        }
    }
    Ok(())
}

pub fn sha256_crate_sources(crate_dir: &Path) -> Result<String, String> {
    let mut rel_files = Vec::new();
    collect_sorted_files(crate_dir, crate_dir, &mut rel_files)?;
    rel_files.sort();
    let mut hasher = Sha256::new();
    for rel in rel_files {
        hasher.update(rel.to_string_lossy().as_bytes());
        hasher.update(b"\0");
        let bytes = fs::read(crate_dir.join(&rel))
            .map_err(|e| format!("failed to read {}: {e}", rel.display()))?;
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    Ok(hex::encode(hasher.finalize()))
}

#[derive(Debug)]
struct ScannedCrateInfo {
    key: String,
    name: String,
    dir: PathBuf,
    build_rs_path: Option<PathBuf>,
    is_proc_macro: bool,
}

#[derive(Debug)]
struct StaticScanResult {
    crates: Vec<ScannedCrateInfo>,
    path_deps: BTreeMap<String, String>,
    git_deps: Vec<String>,
    has_patch_or_replace: bool,
}

fn inspect_crate_manifest(
    crate_dir: &Path,
    project_root: &Path,
    result: &mut StaticScanResult,
    visited: &mut std::collections::BTreeSet<PathBuf>,
) -> Result<(), String> {
    let canonical = fs::canonicalize(crate_dir).unwrap_or_else(|_| crate_dir.to_path_buf());
    if !visited.insert(canonical) {
        return Ok(());
    }

    let manifest_path = crate_dir.join("Cargo.toml");
    if !manifest_path.exists() {
        return Ok(());
    }
    let text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let val: toml::Value = toml::from_str(&text)
        .map_err(|e| format!("failed to parse {}: {e}", manifest_path.display()))?;

    if val.get("patch").is_some() || val.get("replace").is_some() {
        result.has_patch_or_replace = true;
    }

    if let Some(pkg) = val.get("package").and_then(|v| v.as_table()) {
        let name = pkg
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let version = pkg
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("0.0.0")
            .to_string();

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

        let is_proc_macro = val
            .get("lib")
            .and_then(|l| l.as_table())
            .and_then(|t| t.get("proc-macro"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);

        result.crates.push(ScannedCrateInfo {
            key: format!("{name}@{version}"),
            name,
            dir: crate_dir.to_path_buf(),
            build_rs_path,
            is_proc_macro,
        });
    }

    // Check dependency tables statically
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = val.get(section).and_then(|v| v.as_table()) {
            for (dep_name, dep_val) in table {
                if let Some(dt) = dep_val.as_table() {
                    if let Some(git_url) = dt.get("git").and_then(|v| v.as_str()) {
                        result.git_deps.push(format!("{dep_name} ({git_url})"));
                    }
                    if let Some(rel_path) = dt.get("path").and_then(|v| v.as_str()) {
                        let dep_dir = crate_dir.join(rel_path);
                        result
                            .path_deps
                            .insert(dep_name.clone(), rel_path.to_string());
                        if dep_dir.exists() {
                            inspect_crate_manifest(&dep_dir, project_root, result, visited)?;
                        }
                    }
                }
            }
        }
    }

    // Also inspect workspace members if present
    if let Some(members) = val
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
    {
        for m in members {
            if let Some(member_rel) = m.as_str() {
                let member_dir = crate_dir.join(member_rel);
                if member_dir.exists() {
                    inspect_crate_manifest(&member_dir, project_root, result, visited)?;
                }
            }
        }
    }

    Ok(())
}

fn scan_project_static(project_root: &Path) -> Result<StaticScanResult, String> {
    let mut res = StaticScanResult {
        crates: Vec::new(),
        path_deps: BTreeMap::new(),
        git_deps: Vec::new(),
        has_patch_or_replace: false,
    };
    let mut visited = std::collections::BTreeSet::new();
    inspect_crate_manifest(project_root, project_root, &mut res, &mut visited)?;
    Ok(res)
}

pub fn generate_policy_lock(project_root: &Path) -> Result<PolicyLock, String> {
    let manifests = ManifestHashes {
        cargo_toml_sha256: sha256_file_or_none(&project_root.join("Cargo.toml"))?,
        cargo_lock_sha256: sha256_file_or_none(&project_root.join("Cargo.lock"))?,
        cargo_config_sha256: sha256_file_or_none(&find_cargo_config(project_root))?,
        rust_toolchain_sha256: sha256_file_or_none(&find_rust_toolchain(project_root))?,
        policy_toml_sha256: sha256_file_or_none(&project_root.join("clarion.policy.toml"))?,
        member_cargo_tomls: BTreeMap::new(),
    };

    let scan = scan_project_static(project_root)?;
    let mut approved_build_scripts = BTreeMap::new();
    let mut approved_proc_macros = BTreeMap::new();

    for c in &scan.crates {
        if let Some(build_rs) = &c.build_rs_path {
            let hash = sha256_file_or_none(build_rs)?;
            approved_build_scripts.insert(
                c.key.clone(),
                ApprovedBuildScript {
                    build_rs_sha256: hash,
                },
            );
        }
        if c.is_proc_macro {
            let hash = sha256_crate_sources(&c.dir)?;
            let is_clarion_marks = c.name == "clarion-marks";
            approved_proc_macros.insert(
                c.key.clone(),
                ApprovedProcMacro {
                    crate_sha256: hash,
                    trusted_internal: is_clarion_marks,
                    audit_post_expansion: !is_clarion_marks,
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
        approved_path_deps: scan.path_deps,
    })
}

pub fn verify_policy(
    project_root: &Path,
    policy: &PolicyLock,
    agent_mode: bool,
) -> Result<GuardReport, String> {
    let mut violations = Vec::new();

    // 1. Always enforce .cargo/config.toml freeze (prevents rustc-wrapper/linker hijack)
    let actual_cfg = sha256_file_or_none(&find_cargo_config(project_root))?;
    if actual_cfg != policy.manifests.cargo_config_sha256 {
        violations.push(GuardViolation {
            code: "CL001_CARGO_CONFIG_TAMPER".to_string(),
            message: format!(
                "unapproved .cargo/config.toml change detected (expected {}, got {})",
                policy.manifests.cargo_config_sha256, actual_cfg
            ),
        });
    }

    // 2. Enforce manifest & toolchain hashes in strict / agent mode
    let enforce_manifests = agent_mode || policy.mode == "strict";
    if enforce_manifests {
        let checks = [
            (
                "Cargo.toml",
                project_root.join("Cargo.toml"),
                &policy.manifests.cargo_toml_sha256,
            ),
            (
                "Cargo.lock",
                project_root.join("Cargo.lock"),
                &policy.manifests.cargo_lock_sha256,
            ),
            (
                "rust-toolchain.toml",
                find_rust_toolchain(project_root),
                &policy.manifests.rust_toolchain_sha256,
            ),
        ];
        for (label, path, expected) in checks {
            let actual = sha256_file_or_none(&path)?;
            if &actual != expected {
                violations.push(GuardViolation {
                    code: "CL002_MANIFEST_FROZEN".to_string(),
                    message: format!(
                        "frozen manifest {label} modified without human policy re-sign (expected {expected}, got {actual})"
                    ),
                });
            }
        }
    }

    // 3. Static scan of build.rs, proc-macros, git deps, patch/replace, and path escapes
    let scan = scan_project_static(project_root)?;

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

    for (dep_name, rel_path) in &scan.path_deps {
        match policy.approved_path_deps.get(dep_name) {
            Some(approved_rel) if approved_rel == rel_path => {}
            _ => {
                violations.push(GuardViolation {
                    code: "CL005_UNAPPROVED_PATH_DEP".to_string(),
                    message: format!(
                        "unapproved path dependency '{dep_name}' = '{rel_path}' not in clarion.policy.lock"
                    ),
                });
            }
        }
    }

    for c in &scan.crates {
        if let Some(build_rs) = &c.build_rs_path {
            let actual_hash = sha256_file_or_none(build_rs)?;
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

pub fn load_policy_lock(path: &Path) -> Result<PolicyLock, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("failed to parse {}: {e}", path.display()))
}

pub fn save_policy_lock(path: &Path, policy: &PolicyLock) -> Result<(), String> {
    let text = toml::to_string_pretty(policy)
        .map_err(|e| format!("failed to serialize policy lock: {e}"))?;
    fs::write(path, text).map_err(|e| format!("failed to write {}: {e}", path.display()))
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
