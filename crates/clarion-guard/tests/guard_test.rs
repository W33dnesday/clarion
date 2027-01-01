use clarion_guard::{
    SandboxConfig, generate_policy_lock, load_policy_lock, run_in_sandbox, save_policy_lock,
    verify_policy,
};
use std::fs;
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
