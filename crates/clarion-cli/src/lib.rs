use clap::{Parser, Subcommand, ValueEnum};
use clarion_caps::{
    generate_initial_caps_lock, load_caps_lock, save_caps_lock, verify_caps_against_cargo_lock,
};
use clarion_guard::{
    SandboxConfig, generate_policy_lock, load_policy_lock, run_in_sandbox, save_policy_lock,
    verify_policy,
};
use clarion_lens::{RenderFormat, render_projection};
use clarion_schema::{
    ContractLockEntry, Effect, LocksManifest, SCHEMA_VERSION, SemanticOverlay, Severity,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser, Debug)]
#[command(name = "clarion", about = "Clarion Rust security gate & read-only audit lens")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Manage Stage -1 policy and contract lockfiles
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Run Stage -1 guard + Stage 0 rustc_driver MIR/HIR semantic verification
    Check {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Strict AI-agent submission mode (blocks any unapproved manifest or @lock changes)
        #[arg(long)]
        agent: bool,
        /// Disable bwrap OS sandbox (for debugging only)
        #[arg(long)]
        no_sandbox: bool,
        /// Print SemanticOverlay JSON to stdout
        #[arg(long)]
        json: bool,
    },
    /// Project a Rust source file into the read-only Clarion audit view
    Lens {
        file: PathBuf,
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        format: LensFormatArg,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify clarion.caps.lock against Cargo.lock and overlay capability calls
    Cap {
        #[command(subcommand)]
        action: CapAction,
    },
}

#[derive(Subcommand, Debug)]
enum PolicyAction {
    /// Generate human-signed clarion.policy.lock, clarion.caps.lock, and clarion.locks.toml
    Init {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Skip running clarion-driver to snapshot @lock hashes
        #[arg(long)]
        skip_locks_scan: bool,
    },
}

#[derive(Subcommand, Debug)]
enum CapAction {
    /// Validate clarion.caps.lock checksums and report unverified external calls
    Check {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum LensFormatArg {
    Text,
    Plain,
    Html,
}

pub fn run(args: Vec<String>) -> i32 {
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { 2 } else { 0 };
        }
    };

    let res = match cli.command {
        Commands::Policy {
            action:
                PolicyAction::Init {
                    dir,
                    skip_locks_scan,
                },
        } => cmd_policy_init(&dir, skip_locks_scan),
        Commands::Check {
            dir,
            agent,
            no_sandbox,
            json,
        } => cmd_check(&dir, agent, no_sandbox, json),
        Commands::Lens {
            file,
            dir,
            format,
            out,
        } => cmd_lens(&dir, &file, format, out.as_deref()),
        Commands::Cap {
            action: CapAction::Check { dir },
        } => cmd_cap_check(&dir),
    };

    match res {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("[clarion error] {msg}");
            1
        }
    }
}

fn resolve_approved_path_dep_dirs(
    project_root: &Path,
    policy: &clarion_schema::PolicyLock,
) -> Vec<PathBuf> {
    let mut ro_paths = Vec::new();
    for rel in policy.approved_path_deps.values() {
        let Ok(canon) = fs::canonicalize(project_root.join(rel)) else {
            continue;
        };
        ro_paths.push(canon.clone());
        // If an external path dependency inherits workspace fields (`version.workspace = true`,
        // `edition.workspace = true`), Cargo walks ancestors for the enclosing `[workspace]`
        // `Cargo.toml`. Bind ONLY that single manifest file read-only so `--tmpfs $HOME` does
        // not hide it while keeping sibling directories isolated.
        if !canon.starts_with(project_root) {
            for ancestor in canon.ancestors().skip(1) {
                let candidate = ancestor.join("Cargo.toml");
                if candidate.is_file() {
                    if let Ok(txt) = fs::read_to_string(&candidate) {
                        if toml::from_str::<toml::Value>(&txt)
                            .ok()
                            .and_then(|v| v.get("workspace").cloned())
                            .is_some()
                        {
                            ro_paths.push(candidate);
                            break;
                        }
                    }
                }
            }
        }
    }
    ro_paths
}

fn canonical_dir(dir: &Path) -> Result<PathBuf, String> {
    fs::canonicalize(dir).map_err(|e| format!("invalid project directory {}: {e}", dir.display()))
}

fn resolve_driver_binary() -> Result<PathBuf, String> {
    if let Ok(explicit) = std::env::var("CLARION_DRIVER") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return Ok(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let sibling = parent.join("clarion-driver");
            if sibling.exists() {
                return Ok(sibling);
            }
        }
    }
    Err("could not locate `clarion-driver` binary (build workspace or set CLARION_DRIVER)"
        .to_string())
}

fn resolve_nightly_sysroot_lib() -> Result<PathBuf, String> {
    let out = Command::new("rustc")
        .args(["+nightly", "--print", "sysroot"])
        .output()
        .map_err(|e| format!("failed to query nightly sysroot: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "rustc +nightly --print sysroot failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(PathBuf::from(sysroot).join("lib"))
}

fn resolve_cargo_binary() -> String {
    if let Ok(out) = Command::new("rustup")
        .args(["which", "--toolchain", "nightly", "cargo"])
        .output()
    {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return p;
            }
        }
    }
    "cargo".to_string()
}

fn invoke_driver_check(
    project_root: &Path,
    ro_bind_dirs: &[PathBuf],
    agent_mode: bool,
    no_sandbox: bool,
    init_locks_mode: bool,
) -> Result<(bool, SemanticOverlay, String), String> {
    let driver_bin = resolve_driver_binary()?;
    let sysroot_lib = resolve_nightly_sysroot_lib()?;
    let cargo_bin = resolve_cargo_binary();

    let target_root = project_root.join("target");
    let clarion_out_dir = target_root.join("clarion");
    let driver_target_dir = target_root.join("clarion-build");
    fs::create_dir_all(&clarion_out_dir)
        .map_err(|e| format!("failed to create {}: {e}", clarion_out_dir.display()))?;
    fs::create_dir_all(&driver_target_dir)
        .map_err(|e| format!("failed to create {}: {e}", driver_target_dir.display()))?;

    let overlay_path = clarion_out_dir.join("SemanticOverlay.json");
    if overlay_path.exists() {
        let _ = fs::remove_file(&overlay_path);
    }

    // Clear incremental metadata of root crate so RUSTC_WORKSPACE_WRAPPER always runs fresh
    // (supports both legacy `debug/.fingerprint` and Cargo 1.103+ `debug/build/<pkg>` layout)
    let fingerprint_dir = driver_target_dir.join("debug/.fingerprint");
    if fingerprint_dir.exists() {
        let _ = fs::remove_dir_all(&fingerprint_dir);
    }
    if let Ok(manifest_txt) = fs::read_to_string(project_root.join("Cargo.toml")) {
        if let Ok(val) = toml::from_str::<toml::Value>(&manifest_txt) {
            if let Some(pkg_name) = val
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
            {
                let pkg_build_dir = driver_target_dir.join("debug/build").join(pkg_name);
                if pkg_build_dir.exists() {
                    let _ = fs::remove_dir_all(&pkg_build_dir);
                }
            }
        }
    }

    let ld_lib_path = match std::env::var("LD_LIBRARY_PATH") {
        Ok(existing) if !existing.is_empty() => {
            format!("{}:{}", sysroot_lib.display(), existing)
        }
        _ => sysroot_lib.display().to_string(),
    };

    let mut env_overrides = vec![
        (
            "RUSTC_WORKSPACE_WRAPPER".to_string(),
            driver_bin.display().to_string(),
        ),
        ("RUSTUP_TOOLCHAIN".to_string(), "nightly".to_string()),
        ("LD_LIBRARY_PATH".to_string(), ld_lib_path),
        (
            "CARGO_TARGET_DIR".to_string(),
            driver_target_dir.display().to_string(),
        ),
        (
            "CLARION_PROJECT_ROOT".to_string(),
            project_root.display().to_string(),
        ),
        (
            "CLARION_OVERLAY_OUT".to_string(),
            overlay_path.display().to_string(),
        ),
        (
            "CLARION_AGENT_MODE".to_string(),
            if agent_mode { "1" } else { "0" }.to_string(),
        ),
        (
            "CLARION_INIT_LOCKS".to_string(),
            if init_locks_mode { "1" } else { "0" }.to_string(),
        ),
    ];
    if let Ok(home) = std::env::var("HOME") {
        env_overrides.push(("HOME".to_string(), home));
    }

    let mut cargo_args = vec!["check".to_string(), "--offline".to_string()];
    if project_root.join("Cargo.lock").exists() {
        cargo_args.push("--locked".to_string());
    }

    let output = if no_sandbox {
        let mut cmd = Command::new(&cargo_bin);
        cmd.current_dir(project_root).args(&cargo_args);
        for (k, v) in &env_overrides {
            cmd.env(k, v);
        }
        cmd.output()
            .map_err(|e| format!("failed to run cargo check: {e}"))?
    } else {
        let mut sandbox_ro_dirs = ro_bind_dirs.to_vec();
        if let Ok(canon_driver) = fs::canonicalize(&driver_bin) {
            sandbox_ro_dirs.push(canon_driver);
        }
        let cfg = SandboxConfig {
            project_root: project_root.to_path_buf(),
            ro_bind_dirs: sandbox_ro_dirs,
            writable_dirs: vec![target_root.clone()],
            allow_network: false,
            env_overrides,
            cache_dir: None,
        };
        run_in_sandbox(&cfg, &cargo_bin, &cargo_args)?
    };

    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let overlay = if overlay_path.exists() {
        let txt = fs::read_to_string(&overlay_path)
            .map_err(|e| format!("failed to read {}: {e}", overlay_path.display()))?;
        serde_json::from_str(&txt)
            .map_err(|e| format!("failed to parse {}: {e}", overlay_path.display()))?
    } else {
        SemanticOverlay::new("unknown", "unknown")
    };

    Ok((output.status.success(), overlay, stderr))
}

fn cmd_policy_init(dir: &Path, skip_locks_scan: bool) -> Result<i32, String> {
    let root = canonical_dir(dir)?;

    // 1. Policy lock
    let policy = generate_policy_lock(&root)?;
    let policy_path = root.join("clarion.policy.lock");
    save_policy_lock(&policy_path, &policy)?;
    println!("[clarion] wrote {}", policy_path.display());

    // 2. Caps lock (create initial if absent)
    let caps_path = root.join("clarion.caps.lock");
    if !caps_path.exists() {
        let caps = generate_initial_caps_lock(&root.join("Cargo.lock"))?;
        save_caps_lock(&caps_path, &caps)?;
        println!("[clarion] wrote {}", caps_path.display());
    } else {
        println!(
            "[clarion] preserved existing {} (use `clarion cap check` to validate)",
            caps_path.display()
        );
    }

    // 3. Contract locks (`clarion.locks.toml`)
    let locks_path = root.join("clarion.locks.toml");
    let mut locks = LocksManifest {
        schema_version: SCHEMA_VERSION,
        locks: BTreeMap::new(),
    };

    if !skip_locks_scan {
        let ro_deps = resolve_approved_path_dep_dirs(&root, &policy);
        match invoke_driver_check(&root, &ro_deps, false, false, true) {
            Ok((_ok, overlay, _stderr)) => {
                for file_ov in overlay.files.values() {
                    for func in &file_ov.functions {
                        if let Some(lock_id) = &func.lock_id {
                            let declared = func
                                .inferred_effects
                                .iter()
                                .map(Effect::display_name)
                                .collect();
                            locks.locks.insert(
                                lock_id.clone(),
                                ContractLockEntry {
                                    def_path: func.def_path.clone(),
                                    canonical_hir_sha256: func.canonical_hir_sha256.clone(),
                                    declared_effects: declared,
                                    signature_preview: func.signature_preview.clone(),
                                },
                            );
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("[clarion warning] skipped initial @lock HIR snapshot: {e}");
            }
        }
    }

    let locks_toml = toml::to_string_pretty(&locks)
        .map_err(|e| format!("failed to serialize clarion.locks.toml: {e}"))?;
    fs::write(&locks_path, locks_toml)
        .map_err(|e| format!("failed to write {}: {e}", locks_path.display()))?;
    println!(
        "[clarion] wrote {} ({} locked contracts)",
        locks_path.display(),
        locks.locks.len()
    );
    Ok(0)
}

fn cmd_check(dir: &Path, agent_mode: bool, no_sandbox: bool, print_json: bool) -> Result<i32, String> {
    let root = canonical_dir(dir)?;

    // Stage -1: Pre-Cargo policy freeze gate
    let policy_path = root.join("clarion.policy.lock");
    if !policy_path.exists() {
        return Err(format!(
            "missing {} — run `clarion policy init --dir {}` first",
            policy_path.display(),
            root.display()
        ));
    }
    let policy = load_policy_lock(&policy_path)?;
    let guard_report = verify_policy(&root, &policy, agent_mode)?;
    if !guard_report.is_ok() {
        eprintln!("=== CLARION STAGE -1 GUARD BLOCKED (before cargo started) ===");
        for v in &guard_report.violations {
            eprintln!("  [ERROR] {}: {}", v.code, v.message);
        }
        return Ok(1);
    }

    // Stage -1b: Capability lockfile integrity check
    let caps = load_caps_lock(&root.join("clarion.caps.lock"))?;
    let caps_report = verify_caps_against_cargo_lock(&caps, &root.join("Cargo.lock"))?;
    if !caps_report.ok {
        eprintln!("=== CLARION CAPABILITY LEDGER MISMATCH ===");
        for m in &caps_report.mismatches {
            eprintln!("  [ERROR] CL050_CAPS_LOCK_DRIFT: {m}");
        }
        return Ok(1);
    }

    // Stage 0: Run clarion-driver inside bwrap sandbox
    let ro_deps = resolve_approved_path_dep_dirs(&root, &policy);
    let (cargo_ok, overlay, stderr) =
        invoke_driver_check(&root, &ro_deps, agent_mode, no_sandbox, false)?;

    if print_json {
        let pretty = serde_json::to_string_pretty(&overlay)
            .map_err(|e| format!("failed to serialize overlay: {e}"))?;
        println!("{pretty}");
    } else {
        for diag in &overlay.diagnostics {
            let sev = match diag.severity {
                Severity::Error => "ERROR",
                Severity::Warning => "WARN",
                Severity::Info => "INFO",
            };
            if let Some(sp) = &diag.span {
                eprintln!(
                    "  [{sev}] {} ({}:{}): {}",
                    diag.code, sp.file, sp.line_start, diag.message
                );
            } else {
                eprintln!("  [{sev}] {}: {}", diag.code, diag.message);
            }
        }
    }

    let has_errors = overlay
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error);
    if !cargo_ok || has_errors {
        if !cargo_ok && overlay.diagnostics.is_empty() {
            eprintln!("{stderr}");
        }
        eprintln!(
            "[clarion] FAILED ({} diagnostics, sandbox={})",
            overlay.diagnostics.len(),
            if no_sandbox { "off" } else { "bwrap-offline" }
        );
        return Ok(1);
    }

    println!(
        "[clarion] PASS (Stage -1 guard OK, Stage 0 MIR/HIR verified, {} files analyzed, sandbox={})",
        overlay.files.len(),
        if no_sandbox { "off" } else { "bwrap-offline" }
    );
    Ok(0)
}

fn cmd_lens(
    dir: &Path,
    file: &Path,
    format: LensFormatArg,
    out_path: Option<&Path>,
) -> Result<i32, String> {
    let root = canonical_dir(dir)?;
    let full_file = if file.is_absolute() {
        file.to_path_buf()
    } else {
        root.join(file)
    };
    let source = fs::read_to_string(&full_file)
        .map_err(|e| format!("failed to read {}: {e}", full_file.display()))?;

    let rel_name = full_file
        .strip_prefix(&root)
        .unwrap_or(&full_file)
        .to_string_lossy()
        .replace('\\', "/");

    let overlay_path = root.join("target/clarion/SemanticOverlay.json");
    let overlay: Option<SemanticOverlay> = if overlay_path.exists() {
        let txt = fs::read_to_string(&overlay_path)
            .map_err(|e| format!("failed to read {}: {e}", overlay_path.display()))?;
        Some(
            serde_json::from_str(&txt)
                .map_err(|e| format!("failed to parse {}: {e}", overlay_path.display()))?,
        )
    } else {
        None
    };

    let file_overlay = overlay.as_ref().and_then(|ov| {
        ov.files.get(&rel_name).or_else(|| {
            ov.files
                .iter()
                .find(|(k, _)| k.ends_with(&rel_name) || rel_name.ends_with(k.as_str()))
                .map(|(_, v)| v)
        })
    });

    let render_fmt = match format {
        LensFormatArg::Text => RenderFormat::TextAnsi,
        LensFormatArg::Plain => RenderFormat::TextPlain,
        LensFormatArg::Html => RenderFormat::Html,
    };

    let rendered = render_projection(&source, &rel_name, file_overlay, render_fmt);
    if let Some(out) = out_path {
        fs::write(out, &rendered)
            .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
        println!("[clarion] wrote lens output to {}", out.display());
    } else {
        print!("{rendered}");
    }
    Ok(0)
}

fn cmd_cap_check(dir: &Path) -> Result<i32, String> {
    let root = canonical_dir(dir)?;
    let caps = load_caps_lock(&root.join("clarion.caps.lock"))?;
    let report = verify_caps_against_cargo_lock(&caps, &root.join("Cargo.lock"))?;

    let mut failed = false;
    for m in &report.mismatches {
        eprintln!("  [ERROR] {m}");
        failed = true;
    }
    for u in &report.unverified_crates {
        eprintln!("  [WARN] external crate not yet registered in clarion.caps.lock: {u}");
    }

    // Also inspect latest SemanticOverlay for any Unverified(...) calls
    let overlay_path = root.join("target/clarion/SemanticOverlay.json");
    if overlay_path.exists() {
        if let Ok(txt) = fs::read_to_string(&overlay_path) {
            if let Ok(ov) = serde_json::from_str::<SemanticOverlay>(&txt) {
                for f in ov.files.values() {
                    for func in &f.functions {
                        for eff in &func.inferred_effects {
                            if let Effect::Unverified(target) = eff {
                                eprintln!(
                                    "  [ERROR] unverified external call in {}: {}",
                                    func.def_path, target
                                );
                                failed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    if failed {
        eprintln!("[clarion cap] FAILED");
        Ok(1)
    } else {
        println!(
            "[clarion cap] OK ({} tracked crates, {} untracked registry crates)",
            caps.crates.len(),
            report.unverified_crates.len()
        );
        Ok(0)
    }
}
