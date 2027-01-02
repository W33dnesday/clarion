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
