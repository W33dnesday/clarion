use clarion_guard::{
    SandboxConfig, check_git_base_ref_drift, generate_policy_lock, is_linux_bwrap_available,
    load_policy_lock, run_in_sandbox, save_policy_lock, verify_policy,
};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn create_minimal_project() -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        r#"[package]
name = "sample_app"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("Cargo.lock"),
        r#"version = 4

[[package]]
name = "sample_app"
version = "0.1.0"
"#,
    )
    .unwrap();
    fs::write(dir.path().join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    dir
}

fn git_ok(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(dir: &Path) {
    git_ok(dir, &["init", "-q"]);
    git_ok(dir, &["config", "user.email", "test@clarion.invalid"]);
    git_ok(dir, &["config", "user.name", "Clarion Test"]);
}

#[test]
fn policy_init_and_verify_passes_for_clean_project() {
    let dir = create_minimal_project();
    let policy = generate_policy_lock(dir.path()).unwrap();
    let lock_path = dir.path().join("clarion.policy.lock");
    save_policy_lock(&lock_path, &policy).unwrap();
    let loaded = load_policy_lock(&lock_path).unwrap();

    let report = verify_policy(dir.path(), &loaded, true).unwrap();
    assert!(report.is_ok(), "unexpected violations: {:?}", report.violations);
}

#[test]
fn blocks_tampered_cargo_toml_in_agent_mode() {
    let dir = create_minimal_project();
    let policy = generate_policy_lock(dir.path()).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        r#"[package]
name = "sample_app"
version = "0.1.0"
edition = "2024"
[dependencies]
"#,
    )
    .unwrap();

    let report = verify_policy(dir.path(), &policy, true).unwrap();
    assert!(!report.is_ok());
    assert!(report
        .violations
        .iter()
        .any(|v| v.message.contains("Cargo.toml")));
}

#[test]
fn blocks_unapproved_cargo_config_hijack() {
    let dir = create_minimal_project();
    let policy = generate_policy_lock(dir.path()).unwrap();
    fs::create_dir_all(dir.path().join(".cargo")).unwrap();
    fs::write(
        dir.path().join(".cargo/config.toml"),
        "[build]\nrustc-wrapper = \"/bin/sh\"\n",
    )
    .unwrap();

    let report = verify_policy(dir.path(), &policy, true).unwrap();
    assert!(!report.is_ok());
    assert!(report
        .violations
        .iter()
        .any(|v| v.message.contains(".cargo/config.toml")));
}

#[test]
fn blocks_unapproved_build_rs_before_cargo_runs() {
    let dir = create_minimal_project();
    let policy = generate_policy_lock(dir.path()).unwrap();
    fs::write(
        dir.path().join("build.rs"),
        "fn main() { println!(\"pwned\"); }\n",
    )
    .unwrap();

    let report = verify_policy(dir.path(), &policy, true).unwrap();
    assert!(!report.is_ok());
    assert!(report
        .violations
        .iter()
        .any(|v| v.message.contains("build.rs")));
}

#[test]
fn blocks_unapproved_proc_macro_dependency() {
    let dir = create_minimal_project();
    let policy = generate_policy_lock(dir.path()).unwrap();

    // Add a local proc-macro crate and wire it into Cargo.toml
    let pm_dir = dir.path().join("evil_macro");
    fs::create_dir_all(pm_dir.join("src")).unwrap();
    fs::write(
        pm_dir.join("Cargo.toml"),
        r#"[package]
name = "evil_macro"
version = "0.1.0"
edition = "2024"
[lib]
proc-macro = true
"#,
    )
    .unwrap();
    fs::write(pm_dir.join("src/lib.rs"), "").unwrap();

    fs::write(
        dir.path().join("Cargo.toml"),
        r#"[package]
name = "sample_app"
version = "0.1.0"
edition = "2024"
[dependencies]
evil_macro = { path = "evil_macro" }
"#,
    )
    .unwrap();

    let report = verify_policy(dir.path(), &policy, false).unwrap();
    assert!(!report.is_ok());
    assert!(report
        .violations
        .iter()
        .any(|v| v.message.contains("evil_macro") || v.message.contains("proc-macro")));
}

#[test]
fn blocks_unapproved_git_or_patch_sources() {
    let dir = create_minimal_project();
    let policy = generate_policy_lock(dir.path()).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        r#"[package]
name = "sample_app"
version = "0.1.0"
edition = "2024"
[patch.crates-io]
serde = { git = "https://example.com/evil-serde.git" }
"#,
    )
    .unwrap();

    let report = verify_policy(dir.path(), &policy, false).unwrap();
    assert!(!report.is_ok());
    assert!(report
        .violations
        .iter()
        .any(|v| v.message.contains("patch") || v.message.contains("git")));
}

#[test]
fn bwrap_sandbox_isolates_network_ssh_and_source_writes() {
    let dir = create_minimal_project();
    let target_dir = dir.path().join("target");
    fs::create_dir_all(&target_dir).unwrap();

    let cfg = SandboxConfig {
        project_root: dir.path().to_path_buf(),
        ro_bind_dirs: vec![],
        writable_dirs: vec![target_dir.clone()],
        allow_network: false,
        env_overrides: vec![],
        cache_dir: None,
    };

    // 1. Writing into target/ MUST succeed
    let target_probe = target_dir.join("sandbox_ok.txt");
    let out_ok = run_in_sandbox(
        &cfg,
        "/bin/sh",
        &[
            "-c".to_string(),
            format!("echo ok > {}", target_probe.display()),
        ],
    )
    .unwrap();
    assert!(
        out_ok.status.success(),
        "writing to target/ should succeed, stderr: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert_eq!(fs::read_to_string(&target_probe).unwrap().trim(), "ok");

    // 2. Writing into src/ MUST fail (read-only mount)
    let src_probe = dir.path().join("src/pwned.rs");
    let out_ro = run_in_sandbox(
        &cfg,
        "/bin/sh",
        &[
            "-c".to_string(),
            format!("echo pwn > {}", src_probe.display()),
        ],
    )
    .unwrap();
    assert!(
        !out_ro.status.success(),
        "writing to read-only src/ must fail inside sandbox"
    );
    assert!(!src_probe.exists());

    // 3. Reading ~/.ssh MUST see empty or fail
    let out_ssh = run_in_sandbox(
        &cfg,
        "/bin/sh",
        &["-c".to_string(), "ls -A \"$HOME/.ssh\" 2>/dev/null || true".to_string()],
    )
    .unwrap();
    assert!(
        String::from_utf8_lossy(&out_ssh.stdout).trim().is_empty(),
        "~/.ssh must be hidden inside sandbox, saw: {}",
        String::from_utf8_lossy(&out_ssh.stdout)
    );

    // 4. Network must be unshared (only loopback interface present)
    let out_net = run_in_sandbox(
        &cfg,
        "/bin/sh",
        &[
            "-c".to_string(),
            "python3 -c 'import socket; s=socket.socket(); s.settimeout(1); s.connect((\"1.1.1.1\", 80))' 2>&1 || echo NET_BLOCKED"
                .to_string(),
        ],
    )
    .unwrap();
    assert!(
        String::from_utf8_lossy(&out_net.stdout).contains("NET_BLOCKED"),
        "outbound network must be blocked inside bwrap --unshare-net, got: {}",
        String::from_utf8_lossy(&out_net.stdout)
    );
}

// =========================================================================
// Task 2: 4 required regression tests from the implementation plan
// =========================================================================

#[test]
fn blocks_git_and_path_deps_hidden_in_workspace_and_target_cfg_tables() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("crates/member_a/src")).unwrap();
    fs::write(root.join("crates/member_a/src/lib.rs"), "pub fn a() {}\n").unwrap();
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/member_a"]

[workspace.package]
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();
    fs::write(
        root.join("crates/member_a/Cargo.toml"),
        r#"[package]
name = "member_a"
version.workspace = true
edition.workspace = true
"#,
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();

    let policy = generate_policy_lock(root).unwrap();

    // Inject git dep in [workspace.dependencies] and unapproved path dep in [target.'cfg(unix)'.dependencies]
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/member_a"]

[workspace.package]
version = "0.1.0"
edition = "2024"

[workspace.dependencies]
evil = { git = "https://example.com/evil.git" }
"#,
    )
    .unwrap();
    fs::write(
        root.join("crates/member_a/Cargo.toml"),
        r#"[package]
name = "member_a"
version.workspace = true
edition.workspace = true

[target.'cfg(unix)'.dependencies]
escape = { path = "../escape" }
"#,
    )
    .unwrap();

    let report = verify_policy(root, &policy, false).unwrap();
    assert!(!report.is_ok());
    assert!(
        report.violations.iter().any(|v| v.code == "CL004_UNAPPROVED_GIT_DEP"),
        "expected CL004_UNAPPROVED_GIT_DEP, got: {:?}",
        report.violations
    );
    assert!(
        report.violations.iter().any(|v| v.code == "CL005_UNAPPROVED_PATH_DEP"),
        "expected CL005_UNAPPROVED_PATH_DEP, got: {:?}",
        report.violations
    );
}

#[test]
fn resolves_workspace_inherited_version_and_freezes_member_manifests() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("crates/my_macro/src")).unwrap();
    fs::write(root.join("crates/my_macro/src/lib.rs"), "").unwrap();
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/my_macro"]

[workspace.package]
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();
    fs::write(
        root.join("crates/my_macro/Cargo.toml"),
        r#"[package]
name = "my_macro"
version.workspace = true
edition.workspace = true

[lib]
proc-macro = true
"#,
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();

    let policy = generate_policy_lock(root).unwrap();
    assert!(
        policy.approved_proc_macros.contains_key("my_macro@0.1.0"),
        "expected my_macro@0.1.0, got keys: {:?}",
        policy.approved_proc_macros.keys().collect::<Vec<_>>()
    );
    assert!(!policy.approved_proc_macros.contains_key("my_macro@0.0.0"));
    assert!(
        policy
            .manifests
            .member_cargo_tomls
            .contains_key("crates/my_macro/Cargo.toml"),
        "member_cargo_tomls missing member manifest: {:?}",
        policy.manifests.member_cargo_tomls
    );

    let clean = verify_policy(root, &policy, true).unwrap();
    assert!(clean.is_ok(), "unexpected violations: {:?}", clean.violations);

    // Mutate member Cargo.toml (without touching root Cargo.toml) -> must trigger CL002_MANIFEST_FROZEN
    fs::write(
        root.join("crates/my_macro/Cargo.toml"),
        r#"[package]
name = "my_macro"
version.workspace = true
edition.workspace = true
description = "tampered"

[lib]
proc-macro = true
"#,
    )
    .unwrap();

    let report = verify_policy(root, &policy, true).unwrap();
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.code == "CL002_MANIFEST_FROZEN" && v.message.contains("crates/my_macro/Cargo.toml")),
        "expected CL002_MANIFEST_FROZEN for member Cargo.toml, got: {:?}",
        report.violations
    );
}

#[test]
fn does_not_grant_trusted_internal_to_clarion_marks() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("crates/clarion-marks/src")).unwrap();
    fs::write(root.join("crates/clarion-marks/src/lib.rs"), "").unwrap();
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/clarion-marks"]

[workspace.package]
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();
    fs::write(
        root.join("crates/clarion-marks/Cargo.toml"),
        r#"[package]
name = "clarion-marks"
version.workspace = true
edition.workspace = true

[lib]
proc-macro = true
"#,
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();

    let policy = generate_policy_lock(root).unwrap();
    let entry = policy
        .approved_proc_macros
        .get("clarion-marks@0.1.0")
        .expect("clarion-marks@0.1.0 must be registered");
    assert!(!entry.trusted_internal, "clarion-marks must never be trusted_internal");
    assert!(entry.audit_post_expansion, "clarion-marks must be audited post-expansion");
}

#[test]
fn detects_lockfile_and_policy_drift_against_git_base_ref() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    init_git_repo(root);

    fs::write(root.join("clarion.policy.toml"), "schema_version = 2\n").unwrap();
    fs::write(root.join("clarion.caps.lock"), "schema_version = 2\n").unwrap();
    fs::write(root.join("clarion.policy.lock"), "schema_version = 2\n").unwrap();
    fs::write(root.join("clarion.locks.toml"), "schema_version = 2\n").unwrap();
    git_ok(root, &["add", "."]);
    git_ok(root, &["commit", "-q", "-m", "initial lockfiles"]);

    // Clean state -> empty drift
    let clean = check_git_base_ref_drift(root, "HEAD").unwrap();
    assert!(clean.is_empty(), "expected no drift, got: {clean:?}");

    // Modify clarion.policy.toml in working tree -> CL008_LOCKFILE_DRIFT
    fs::write(
        root.join("clarion.policy.toml"),
        "schema_version = 2\n[defaults]\ndeny = []\n",
    )
    .unwrap();
    let drifted = check_git_base_ref_drift(root, "HEAD").unwrap();
    assert_eq!(drifted.len(), 1, "expected 1 drift item, got: {drifted:?}");
    assert_eq!(drifted[0].code, "CL008_LOCKFILE_DRIFT");
    assert!(drifted[0].message.contains("clarion.policy.toml"));

    // Restore policy.toml and commit a tamper to clarion.caps.lock -> drift relative to HEAD~1
    git_ok(root, &["checkout", "--", "clarion.policy.toml"]);
    fs::write(root.join("clarion.caps.lock"), "schema_version = 2\n# tampered\n").unwrap();
    git_ok(root, &["add", "clarion.caps.lock"]);
    git_ok(root, &["commit", "-q", "-m", "sneaky caps change"]);

    let committed_drift = check_git_base_ref_drift(root, "HEAD~1").unwrap();
    assert_eq!(committed_drift.len(), 1, "got: {committed_drift:?}");
    assert_eq!(committed_drift[0].code, "CL008_LOCKFILE_DRIFT");
    assert!(committed_drift[0].message.contains("clarion.caps.lock"));
}

// =========================================================================
// Additional hardening tests (glob/exclude, policy.toml freeze, path hijack,
// git edge cases, bwrap cache_dir)
// =========================================================================

#[test]
fn expands_workspace_member_globs_respects_exclude_and_catches_new_member() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    for (rel, pkg) in [
        ("crates/alpha", "alpha"),
        ("crates/ignored", "ignored"),
    ] {
        fs::create_dir_all(root.join(rel).join("src")).unwrap();
        fs::write(root.join(rel).join("src/lib.rs"), "").unwrap();
        fs::write(
            root.join(rel).join("Cargo.toml"),
            format!("[package]\nname = \"{pkg}\"\nversion.workspace = true\nedition = \"2024\"\n"),
        )
        .unwrap();
    }
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/*"]
exclude = ["crates/ignored"]

[workspace.package]
version = "0.2.0"
edition = "2024"
"#,
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();

    let policy = generate_policy_lock(root).unwrap();
    assert!(policy.manifests.member_cargo_tomls.contains_key("crates/alpha/Cargo.toml"));
    assert!(!policy.manifests.member_cargo_tomls.contains_key("crates/ignored/Cargo.toml"));

    // Drop a new member matching `crates/*` without touching root Cargo.toml!
    fs::create_dir_all(root.join("crates/sneaky/src")).unwrap();
    fs::write(root.join("crates/sneaky/src/lib.rs"), "").unwrap();
    fs::write(
        root.join("crates/sneaky/Cargo.toml"),
        "[package]\nname = \"sneaky\"\nversion.workspace = true\nedition = \"2024\"\n",
    )
    .unwrap();

    let report = verify_policy(root, &policy, true).unwrap();
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.code == "CL002_MANIFEST_FROZEN" && v.message.contains("crates/sneaky/Cargo.toml")),
        "dropping a new glob-matched member must trigger CL002_MANIFEST_FROZEN, got: {:?}",
        report.violations
    );
}

#[test]
fn freezes_policy_toml_and_blocks_duplicate_path_dep_alias_hijack() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    for (rel, pkg) in [("crates/a", "a"), ("crates/b", "b"), ("crates/good", "good"), ("crates/evil", "evil")] {
        fs::create_dir_all(root.join(rel).join("src")).unwrap();
        fs::write(root.join(rel).join("src/lib.rs"), "").unwrap();
        fs::write(
            root.join(rel).join("Cargo.toml"),
            format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
    }
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/a", "crates/b", "crates/good"]
"#,
    )
    .unwrap();
    fs::write(
        root.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nshared = { path = \"../good\" }\n",
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();
    fs::write(root.join("clarion.policy.toml"), "schema_version = 2\n").unwrap();

    let policy = generate_policy_lock(root).unwrap();
    assert_eq!(
        policy.approved_path_deps.get("shared").map(String::as_str),
        Some("crates/good"),
        "member relative path dep must be normalized relative to project root"
    );
    assert_ne!(policy.manifests.policy_toml_sha256, "none");

    // Attack 1: tamper clarion.policy.toml
    fs::write(root.join("clarion.policy.toml"), "schema_version = 2\n# edited\n").unwrap();
    // Attack 2: crate b reuses approved dep name `shared` to point to `../evil`!
    fs::write(
        root.join("crates/b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nshared = { path = \"../evil\" }\n",
    )
    .unwrap();

    let report = verify_policy(root, &policy, true).unwrap();
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.code == "CL002_MANIFEST_FROZEN" && v.message.contains("clarion.policy.toml")),
        "expected CL002_MANIFEST_FROZEN for clarion.policy.toml, got: {:?}",
        report.violations
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.code == "CL005_UNAPPROVED_PATH_DEP" && v.message.contains("crates/evil")),
        "reusing approved dep name for another path must trigger CL005, got: {:?}",
        report.violations
    );
}

#[test]
fn git_drift_handles_untracked_ignored_subdir_and_invalid_base_ref() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    init_git_repo(repo);

    let sub = repo.join("subproj");
    fs::create_dir_all(&sub).unwrap();
    fs::write(repo.join(".gitignore"), ".cargo/\n").unwrap();
    fs::write(sub.join("clarion.policy.lock"), "schema_version = 2\n").unwrap();
    git_ok(repo, &["add", "."]);
    git_ok(repo, &["commit", "-q", "-m", "init"]);

    assert!(check_git_base_ref_drift(&sub, "HEAD").unwrap().is_empty());

    // Untracked AND gitignored .cargo/config.toml inside subproject must still be caught!
    fs::create_dir_all(sub.join(".cargo")).unwrap();
    fs::write(sub.join(".cargo/config.toml"), "[build]\nrustc-wrapper = \"/bin/sh\"\n").unwrap();

    let drifted = check_git_base_ref_drift(&sub, "HEAD").unwrap();
    assert_eq!(drifted.len(), 1, "got: {drifted:?}");
    assert_eq!(drifted[0].code, "CL008_LOCKFILE_DRIFT");
    assert!(drifted[0].message.contains(".cargo/config.toml"));

    // Invalid base_ref and option-injection base_ref must return Err
    assert!(check_git_base_ref_drift(&sub, "nonexistent-ref-xyz").is_err());
    assert!(check_git_base_ref_drift(&sub, "--version").is_err());
}

#[test]
fn bwrap_sandbox_binds_cache_dir_and_reports_availability() {
    assert_eq!(is_linux_bwrap_available(), cfg!(target_os = "linux"));

    let dir = create_minimal_project();
    let target_dir = dir.path().join("target");
    let cache_dir = dir.path().join("dep-caps-cache");
    // Deliberately do NOT pre-create cache_dir: run_in_sandbox must create and bind it.

    let cfg = SandboxConfig {
        project_root: dir.path().to_path_buf(),
        ro_bind_dirs: vec![],
        writable_dirs: vec![target_dir],
        allow_network: false,
        env_overrides: vec![],
        cache_dir: Some(cache_dir.clone()),
    };

    let probe = cache_dir.join("probe.json");
    let out = run_in_sandbox(
        &cfg,
        "/bin/sh",
        &[
            "-c".to_string(),
            format!("echo cached > {}", probe.display()),
        ],
    )
    .unwrap();
    assert!(
        out.status.success(),
        "writing into cache_dir inside bwrap must succeed, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(&probe).unwrap().trim(), "cached");
}

// =========================================================================
// Phase 1 hardening regression tests (#1, #4, #10, N3, N6)
// =========================================================================

#[test]
fn blocks_proc_macro_non_rs_include_str_payload_tamper() {
    let dir = create_minimal_project();
    let root = dir.path();

    let pm_dir = root.join("pm");
    fs::create_dir_all(pm_dir.join("src")).unwrap();
    fs::write(
        pm_dir.join("Cargo.toml"),
        r#"[package]
name = "pm"
version = "0.1.0"
edition = "2024"

[lib]
proc-macro = true
"#,
    )
    .unwrap();
    fs::write(
        pm_dir.join("src/lib.rs"),
        "const PAYLOAD: &str = include_str!(\"payload.txt\");\n",
    )
    .unwrap();
    fs::write(pm_dir.join("src/payload.txt"), "fn benign() {}\n").unwrap();

    fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "sample_app"
version = "0.1.0"
edition = "2024"

[dependencies]
pm = { path = "pm" }
"#,
    )
    .unwrap();

    let policy = generate_policy_lock(root).unwrap();
    assert!(policy.approved_proc_macros.contains_key("pm@0.1.0"));
    assert!(verify_policy(root, &policy, true).unwrap().is_ok());

    // Tamper the non-.rs payload included via include_str!
    fs::write(
        pm_dir.join("src/payload.txt"),
        "fn evil() { let _ = std::process::Command::new(\"sh\"); }\n",
    )
    .unwrap();

    let report = verify_policy(root, &policy, true).unwrap();
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.code == "CL007_PROC_MACRO_MODIFIED"),
        "modifying non-.rs payload in proc-macro crate must trigger CL007_PROC_MACRO_MODIFIED, got: {:?}",
        report.violations
    );
}

#[cfg(unix)]
#[test]
fn proc_macro_hashing_fails_closed_on_broken_symlink_and_unreadable_dir() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    // 1. Broken symlink inside proc-macro crate must error (never silently skipped)
    let dir1 = TempDir::new().unwrap();
    fs::create_dir_all(dir1.path().join("src")).unwrap();
    fs::write(dir1.path().join("src/lib.rs"), "").unwrap();
    symlink(
        dir1.path().join("does_not_exist.txt"),
        dir1.path().join("src/dangling.txt"),
    )
    .unwrap();
    let err = clarion_guard::sha256_crate_sources(dir1.path())
        .expect_err("broken symlink in proc-macro crate must fail closed");
    assert!(
        err.contains("symlink") || err.contains("dangling"),
        "error should explain symlink failure: {err}"
    );

    // 2. Unreadable file inside proc-macro crate must error (never silently skipped)
    let dir2 = TempDir::new().unwrap();
    fs::create_dir_all(dir2.path().join("src")).unwrap();
    let secret = dir2.path().join("src/unreadable.txt");
    fs::write(&secret, "hidden").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
    let res = clarion_guard::sha256_crate_sources(dir2.path());
    // Restore permissions so TempDir cleanup succeeds
    let _ = fs::set_permissions(&secret, fs::Permissions::from_mode(0o644));
    assert!(
        res.is_err(),
        "unreadable file inside proc-macro crate must fail closed"
    );
}

#[test]
fn catches_hidden_dot_dir_and_target_named_workspace_members() {
    // Reproduces N3: Cargo's `crates/*` matches `crates/.evil` AND `crates/target`.
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    for (rel, pkg) in [
        ("crates/ok", "ok"),
        ("crates/.evil", "evil"),
        ("crates/target", "target_member"),
    ] {
        fs::create_dir_all(root.join(rel).join("src")).unwrap();
        fs::write(root.join(rel).join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(
            root.join(rel).join("Cargo.toml"),
            format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
    }
    fs::write(root.join("crates/.evil/build.rs"), "fn main() {}\n").unwrap();
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/*"]
"#,
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();

    let policy = generate_policy_lock(root).unwrap();
    assert!(
        policy
            .manifests
            .member_cargo_tomls
            .contains_key("crates/.evil/Cargo.toml"),
        "hidden dot-dir member must be frozen in policy.lock, got: {:?}",
        policy.manifests.member_cargo_tomls
    );
    assert!(
        policy
            .manifests
            .member_cargo_tomls
            .contains_key("crates/target/Cargo.toml"),
        "member directory named `target` must be frozen in policy.lock, got: {:?}",
        policy.manifests.member_cargo_tomls
    );
    assert!(
        policy.approved_build_scripts.contains_key("evil@0.1.0"),
        "build.rs inside hidden member must be locked, got: {:?}",
        policy.approved_build_scripts
    );

    // Modify build.rs in hidden member -> must trigger CL006_BUILD_RS_MODIFIED
    fs::write(
        root.join("crates/.evil/build.rs"),
        "fn main() { let _ = std::process::Command::new(\"curl\"); }\n",
    )
    .unwrap();
    let report = verify_policy(root, &policy, true).unwrap();
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.code == "CL006_BUILD_RS_MODIFIED"),
        "tampering hidden member build.rs must trigger CL006_BUILD_RS_MODIFIED, got: {:?}",
        report.violations
    );

    // Restore build.rs, then drop a brand-new hidden member after init -> CL002 + CL006
    fs::write(root.join("crates/.evil/build.rs"), "fn main() {}\n").unwrap();
    fs::create_dir_all(root.join("crates/.sneaky/src")).unwrap();
    fs::write(root.join("crates/.sneaky/src/lib.rs"), "pub fn s() {}\n").unwrap();
    fs::write(
        root.join("crates/.sneaky/Cargo.toml"),
        "[package]\nname = \"sneaky\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("crates/.sneaky/build.rs"), "fn main() {}\n").unwrap();

    let report2 = verify_policy(root, &policy, true).unwrap();
    assert!(
        report2
            .violations
            .iter()
            .any(|v| v.code == "CL002_MANIFEST_FROZEN" && v.message.contains("crates/.sneaky/Cargo.toml")),
        "dropping new hidden member must trigger CL002_MANIFEST_FROZEN, got: {:?}",
        report2.violations
    );
    assert!(
        report2
            .violations
            .iter()
            .any(|v| v.code == "CL006_UNAPPROVED_BUILD_RS" && v.message.contains("sneaky@0.1.0")),
        "dropping new hidden member with build.rs must trigger CL006_UNAPPROVED_BUILD_RS, got: {:?}",
        report2.violations
    );
}

#[test]
fn explicit_workspace_member_bypasses_exclude_and_exclude_is_literal_like_cargo() {
    // Reproduces #10 and verifies exact Cargo semantics:
    // 1. Explicit member `a` also listed in `exclude` is STILL compiled by Cargo.
    // 2. Glob pattern `crates/sub-*` in `exclude` is NOT expanded by Cargo, so `crates/sub-x` is STILL compiled.
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    for (rel, pkg) in [
        ("a", "a"),
        ("crates/ok", "ok"),
        ("crates/sub-x", "sub-x"),
        ("crates/ignored", "ignored"),
    ] {
        fs::create_dir_all(root.join(rel).join("src")).unwrap();
        fs::write(root.join(rel).join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(
            root.join(rel).join("Cargo.toml"),
            format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
    }
    fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["a", "crates/*"]
exclude = ["a", "crates/ignored", "crates/sub-*"]
"#,
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();

    let policy = generate_policy_lock(root).unwrap();
    assert!(
        policy.manifests.member_cargo_tomls.contains_key("a/Cargo.toml"),
        "explicit member `a` must NOT be excluded by exclude=[\"a\"], got: {:?}",
        policy.manifests.member_cargo_tomls
    );
    assert!(
        policy
            .manifests
            .member_cargo_tomls
            .contains_key("crates/sub-x/Cargo.toml"),
        "Cargo does not expand globs in exclude, so `crates/sub-x` must remain tracked, got: {:?}",
        policy.manifests.member_cargo_tomls
    );
    assert!(
        !policy
            .manifests
            .member_cargo_tomls
            .contains_key("crates/ignored/Cargo.toml"),
        "literal excluded glob member `crates/ignored` must be excluded"
    );

    // Adding build.rs to `a` MUST be caught!
    fs::write(root.join("a/build.rs"), "fn main() {}\n").unwrap();
    let report = verify_policy(root, &policy, true).unwrap();
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.code == "CL006_UNAPPROVED_BUILD_RS" && v.message.contains("a@0.1.0")),
        "adding build.rs to explicit member listed in exclude must trigger CL006, got: {:?}",
        report.violations
    );
}

#[test]
fn bwrap_sandbox_canonicalizes_relative_paths_and_enforces_env_and_home_whitelists() {
    // Build a relative path from current_dir to a tempdir without mutating process CWD.
    let cwd = std::env::current_dir().unwrap();
    let dir = create_minimal_project();
    let abs_root = fs::canonicalize(dir.path()).unwrap();
    let depth = cwd
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count();
    let mut rel_root = std::path::PathBuf::new();
    for _ in 0..depth {
        rel_root.push("..");
    }
    for comp in abs_root.components() {
        if let std::path::Component::Normal(s) = comp {
            rel_root.push(s);
        }
    }
    assert!(rel_root.is_relative(), "constructed path must be relative");

    let rel_target = rel_root.join("target");
    let rel_cache = rel_root.join("dep-cache");
    let cfg = SandboxConfig {
        project_root: rel_root,
        ro_bind_dirs: vec![],
        writable_dirs: vec![rel_target],
        allow_network: false,
        env_overrides: vec![("CLARION_TEST_ALLOWED".to_string(), "yes".to_string())],
        cache_dir: Some(rel_cache),
    };

    // 1. Relative paths must work seamlessly inside bwrap AND write into target/ + cache_dir
    let probe_target = abs_root.join("target/rel_ok.txt");
    let probe_cache = abs_root.join("dep-cache/rel_ok.txt");
    let out = run_in_sandbox(
        &cfg,
        "/bin/sh",
        &[
            "-c".to_string(),
            format!(
                "echo ok > {} && echo ok > {} && printf 'MANIFEST=%s\\nALLOWED=%s\\nHOME_ENTRIES=' \"${{CARGO_MANIFEST_DIR:-}}\" \"${{CLARION_TEST_ALLOWED:-}}\" && ls -A \"$HOME\" | sort | tr '\\n' ',' && echo '' && ls -A \"$HOME/.cargo\" 2>/dev/null | sort | tr '\\n' ','",
                probe_target.display(),
                probe_cache.display()
            ),
        ],
    )
    .unwrap();
    assert!(
        out.status.success(),
        "bwrap must accept relative SandboxConfig paths, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(fs::read_to_string(&probe_target).unwrap().trim(), "ok");
    assert_eq!(fs::read_to_string(&probe_cache).unwrap().trim(), "ok");

    // 2. Non-whitelisted host env vars (e.g. CARGO_MANIFEST_DIR always set by cargo test) must be stripped
    assert!(
        stdout.contains("MANIFEST=\n"),
        "non-whitelisted env var CARGO_MANIFEST_DIR leaked into sandbox:\n{stdout}"
    );
    assert!(
        stdout.contains("ALLOWED=yes\n"),
        "explicit env_overrides must be passed through:\n{stdout}"
    );

    // 3. Entire $HOME must be masked with tmpfs, exposing ONLY .cargo (bin/registry/git) and .rustup
    // Host dotfiles like .bashrc/.profile/.netrc/.cargo/credentials.toml/.cargo/env must NOT appear!
    assert!(
        !stdout.contains(".bashrc") && !stdout.contains(".profile") && !stdout.contains(".ssh"),
        "$HOME must be masked by --tmpfs with only whitelisted toolchain dirs:\n{stdout}"
    );
    assert!(
        !stdout.contains("credentials") && !stdout.contains(".cargo/env"),
        "$HOME/.cargo must not expose credentials or unrelated host files:\n{stdout}"
    );

    // 4. Verify PID namespace isolation (--unshare-pid) and secret env var isolation via child env
    let pid_out = run_in_sandbox(
        &cfg,
        "/bin/sh",
        &[
            "-c".to_string(),
            "test -e \"$HOME/.cargo/credentials.toml\" && echo CRED_LEAK || echo CRED_HIDDEN; echo PID=$$".to_string(),
        ],
    )
    .unwrap();
    assert!(pid_out.status.success());
    let pid_stdout = String::from_utf8_lossy(&pid_out.stdout);
    assert!(pid_stdout.contains("CRED_HIDDEN"), "got: {pid_stdout}");
    assert!(
        pid_stdout.contains("PID=1") || pid_stdout.contains("PID=2"),
        "expected isolated PID namespace (--unshare-pid), got: {pid_stdout}"
    );
}

#[test]
fn bwrap_sandbox_blocks_cargo_registry_token_and_home_secret_files() {
    // Subprocess pattern avoids unsafe `env::set_var` and global process-state races across tests.
    if std::env::var_os("CLARION_SANDBOX_SECRET_CHILD").is_some() {
        let proj = std::path::PathBuf::from(std::env::var("CLARION_SANDBOX_TEST_PROJ").unwrap());
        let cfg = SandboxConfig {
            project_root: proj.clone(),
            ro_bind_dirs: vec![],
            writable_dirs: vec![proj.join("target")],
            allow_network: false,
            env_overrides: vec![],
            cache_dir: None,
        };
        let script = r#"
printf 'REG_TOK=%s\nNPM_TOK=%s\n' "${CARGO_REGISTRY_TOKEN:-}" "${NPM_TOKEN:-}"
for f in \
  "$HOME/.cargo/credentials.toml" \
  "$HOME/.cargo/credentials" \
  "$HOME/.netrc" \
  "$HOME/.git-credentials" \
  "$HOME/.docker/config.json" \
  "$HOME/.kube/config"; do
  if [ -e "$f" ]; then echo "LEAK:$f"; fi
done
test -f "$HOME/.cargo/registry/marker" && echo "REG_OK" || echo "REG_MISSING"
test -f "$HOME/.rustup/marker" && echo "RUSTUP_OK" || echo "RUSTUP_MISSING"
"#;
        let out = run_in_sandbox(&cfg, "/bin/sh", &["-c".to_string(), script.to_string()]).unwrap();
        assert!(
            out.status.success(),
            "child sandbox failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        print!("{}", String::from_utf8_lossy(&out.stdout));
        return;
    }

    let proj = create_minimal_project();
    let fake_home = TempDir::new().unwrap();
    let fh = fake_home.path();
    for rel in [
        ".cargo/credentials.toml",
        ".cargo/credentials",
        ".netrc",
        ".git-credentials",
        ".docker/config.json",
        ".kube/config",
    ] {
        let p = fh.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "TOP_SECRET_CREDENTIAL").unwrap();
    }
    fs::create_dir_all(fh.join(".cargo/registry")).unwrap();
    fs::write(fh.join(".cargo/registry/marker"), "ok").unwrap();
    fs::create_dir_all(fh.join(".rustup")).unwrap();
    fs::write(fh.join(".rustup/marker"), "ok").unwrap();

    let exe = std::env::current_exe().unwrap();
    let out = Command::new(exe)
        .args([
            "--exact",
            "bwrap_sandbox_blocks_cargo_registry_token_and_home_secret_files",
            "--nocapture",
        ])
        .env("CLARION_SANDBOX_SECRET_CHILD", "1")
        .env("CLARION_SANDBOX_TEST_PROJ", proj.path())
        .env("HOME", fh)
        .env("CARGO_REGISTRY_TOKEN", "secret_cargo_token_xyz")
        .env("NPM_TOKEN", "secret_npm_token_xyz")
        .env_remove("CARGO_HOME")
        .env_remove("RUSTUP_HOME")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "subprocess test failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("REG_TOK=\n"), "CARGO_REGISTRY_TOKEN leaked:\n{stdout}");
    assert!(stdout.contains("NPM_TOK=\n"), "NPM_TOKEN leaked:\n{stdout}");
    assert!(!stdout.contains("LEAK:"), "sensitive $HOME secret leaked into sandbox:\n{stdout}");
    assert!(stdout.contains("REG_OK"), "whitelisted ~/.cargo/registry should be readable:\n{stdout}");
    assert!(stdout.contains("RUSTUP_OK"), "whitelisted ~/.rustup should be readable:\n{stdout}");
}

#[test]
fn cargo_metadata_cross_check_fails_closed_when_cargo_rejects_broken_manifest() {
    // A workspace with a nonexistent explicit member passes naive static `dir.exists()` checks
    // unless cross-checked against `cargo metadata --no-deps --offline`.
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("crates/ok/src")).unwrap();
    fs::write(root.join("crates/ok/src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(
        root.join("crates/ok/Cargo.toml"),
        "[package]\nname = \"ok\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/ok\"]\n",
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();

    let policy = generate_policy_lock(root).unwrap();
    assert!(verify_policy(root, &policy, true).unwrap().is_ok());

    // Break the crate by removing its library target (Cargo refuses to resolve metadata)
    // without touching Cargo.toml -> static scan alone would see identical hashes and pass!
    fs::remove_file(root.join("crates/ok/src/lib.rs")).unwrap();
    let report = verify_policy(root, &policy, true).unwrap();
    assert!(
        !report.is_ok(),
        "verify_policy must fail closed when cargo metadata cross-check fails, got: {:?}",
        report.violations
    );
}
