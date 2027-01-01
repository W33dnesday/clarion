use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn clarion_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_clarion"))
}

fn driver_bin() -> PathBuf {
    clarion_bin().parent().unwrap().join("clarion-driver")
}

fn run_clarion(args: &[&str]) -> Output {
    Command::new(clarion_bin())
        .args(args)
        .env("CLARION_DRIVER", driver_bin())
        .output()
        .expect("failed to execute clarion binary")
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name == "target" {
            continue;
        }
        let dst_path = dst.join(&name);
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), dst_path).unwrap();
        }
    }
}

fn setup_clean_project() -> TempDir {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    let marks_path = workspace_root().join("crates/clarion-marks");
    fs::write(
        root.join("Cargo.toml"),
        format!(
            r#"[package]
name = "clean_app"
version = "0.1.0"
edition = "2024"

[dependencies]
clarion-marks = {{ path = "{}" }}
"#,
            marks_path.display()
        ),
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"use clarion_marks as clarion;

#[clarion::guarded(with = [], lock = "safe_add_v1")]
pub fn safe_add(a: u32, b: u32) -> Option<u32> {
    a.checked_add(b)
}

#[clarion::guarded(with = [Fs], lock = "read_config_v1")]
pub fn read_config(path: &str) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}
"#,
    )
    .unwrap();

    // Generate Cargo.lock offline (no external deps)
    let lock_gen = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .output()
        .expect("cargo generate-lockfile");
    assert!(
        lock_gen.status.success(),
        "generate-lockfile failed: {}",
        String::from_utf8_lossy(&lock_gen.stderr)
    );
    tmp
}

#[test]
fn e2e_1_compliant_guarded_and_locked_project_passes_in_bwrap_sandbox() {
    let tmp = setup_clean_project();
    let dir = tmp.path().to_str().unwrap();

    let init = run_clarion(&["policy", "init", "--dir", dir]);
    assert!(
        init.status.success(),
        "policy init failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );

    let check = run_clarion(&["check", "--dir", dir, "--agent"]);
    assert!(
        check.status.success(),
        "expected compliant project to PASS:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );

    let cap = run_clarion(&["cap", "check", "--dir", dir]);
    assert!(
        cap.status.success(),
        "expected cap check to PASS:\nstderr: {}",
        String::from_utf8_lossy(&cap.stderr)
    );
}

#[test]
fn e2e_2_demo_audit_detects_all_semantic_risks_and_renders_lens_text_and_html() {
    let tmp = TempDir::new().unwrap();
    let demo_dst = tmp.path().join("demo_audit");
    let mystery_dst = tmp.path().join("mystery_derive");
    copy_dir_recursive(&workspace_root().join("examples/demo_audit"), &demo_dst);
    copy_dir_recursive(
        &workspace_root().join("examples/mystery_derive"),
        &mystery_dst,
    );

    // Point clarion-marks to absolute path so copied temp project resolves cleanly
    let marks_path = workspace_root().join("crates/clarion-marks");
    fs::write(
        demo_dst.join("Cargo.toml"),
        format!(
            r#"[package]
name = "demo_audit"
version = "0.1.0"
edition = "2024"

[dependencies]
clarion-marks = {{ path = "{}" }}
mystery_derive = {{ path = "../mystery_derive" }}
"#,
            marks_path.display()
        ),
    )
    .unwrap();
    let _ = fs::remove_file(demo_dst.join("Cargo.lock"));
    let lock_gen = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&demo_dst)
        .output()
        .unwrap();
    assert!(lock_gen.status.success());

    let dir = demo_dst.to_str().unwrap();
    let init = run_clarion(&["policy", "init", "--dir", dir]);
    assert!(
        init.status.success(),
        "policy init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let check = run_clarion(&["check", "--dir", dir]);
    let stderr = String::from_utf8_lossy(&check.stderr);
    // `demo_audit` contains unguarded/unsafe macro side effects & panic risks, overlay must be emitted!
    let overlay_path = demo_dst.join("target/clarion/SemanticOverlay.json");
    assert!(
        overlay_path.exists(),
        "SemanticOverlay.json missing!\nstderr:\n{stderr}"
    );

    let lens_plain = run_clarion(&["lens", "src/lib.rs", "--dir", dir, "--format", "plain"]);
    assert!(
        lens_plain.status.success(),
        "lens plain failed: {}",
        String::from_utf8_lossy(&lens_plain.stderr)
    );
    let view = String::from_utf8_lossy(&lens_plain.stdout);
    assert!(view.contains("data AuditCtx['a] do"), "missing data AuditCtx:\n{view}");
    assert!(view.contains("@derive(MysteryDerive)"), "missing @derive(MysteryDerive):\n{view}");
    assert!(view.contains("MACRO AUDIT"), "missing MACRO AUDIT badge:\n{view}");
    assert!(view.contains("shared_mut"), "missing !Freeze shared_mut:\n{view}");
    assert!(view.contains("take file: TempGuard"), "missing take file:\n{view}");
    assert!(view.contains("SharedState"), "missing SharedState effect:\n{view}");
    assert!(view.contains("Fs"), "missing implicit Drop Fs effect:\n{view}");
    assert!(view.contains("PanicRisk"), "missing PanicRisk effect:\n{view}");
    assert!(view.contains("panic_risk!(bounds_check:"), "missing bounds_check wrapper:\n{view}");
    assert!(view.contains("panic_risk!(div_by_zero:"), "missing div_by_zero wrapper:\n{view}");
    assert!(view.contains("implicit drop("), "missing implicit drop annotation:\n{view}");

    let html_out = demo_dst.join("target/clarion/audit.html");
    let lens_html = run_clarion(&[
        "lens",
        "src/lib.rs",
        "--dir",
        dir,
        "--format",
        "html",
        "--out",
        html_out.to_str().unwrap(),
    ]);
    assert!(lens_html.status.success());
    let html = fs::read_to_string(&html_out).unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("MACRO AUDIT"));
    assert!(html.contains("panic_risk!"));
}

#[test]
fn e2e_3_stage_neg1_blocks_malicious_build_rs_and_cargo_config_before_cargo_runs() {
    let tmp = setup_clean_project();
    let root = tmp.path();
    let dir = root.to_str().unwrap();

    assert!(run_clarion(&["policy", "init", "--dir", dir]).status.success());

    // Attack A: inject an unapproved build.rs that would create a marker file if executed
    let pwn_marker = root.join("target/pwned_by_build_rs");
    fs::write(
        root.join("build.rs"),
        format!(
            "fn main() {{ std::fs::write({:?}, \"pwned\").unwrap(); }}\n",
            pwn_marker.display().to_string()
        ),
    )
    .unwrap();
    let res = run_clarion(&["check", "--dir", dir, "--agent"]);
    assert!(!res.status.success(), "unapproved build.rs MUST be blocked");
    assert!(
        !pwn_marker.exists(),
        "CRITICAL: malicious build.rs actually executed!"
    );
    let _ = fs::remove_file(root.join("build.rs"));

    // Attack B: inject .cargo/config.toml hijacking rustc-wrapper
    fs::create_dir_all(root.join(".cargo")).unwrap();
    fs::write(
        root.join(".cargo/config.toml"),
        "[build]\nrustc-wrapper = \"/bin/true\"\n",
    )
    .unwrap();
    let res_cfg = run_clarion(&["check", "--dir", dir, "--agent"]);
    assert!(
        !res_cfg.status.success(),
        "unapproved .cargo/config.toml MUST be blocked"
    );
}

#[test]
fn e2e_4_driver_blocks_lock_tamper_lock_removal_and_escape_hatches() {
    let tmp = setup_clean_project();
    let root = tmp.path();
    let dir = root.to_str().unwrap();

    assert!(run_clarion(&["policy", "init", "--dir", dir]).status.success());

    // Attack A: silently change signature of locked function `safe_add`
    let orig = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let tampered_sig = orig.replace("a: u32, b: u32", "a: u64, b: u64").replace("Option<u32>", "Option<u64>");
    fs::write(root.join("src/lib.rs"), &tampered_sig).unwrap();
    let res_lock = run_clarion(&["check", "--dir", dir, "--agent"]);
    assert!(
        !res_lock.status.success(),
        "tampering locked signature MUST fail"
    );
    assert!(
        String::from_utf8_lossy(&res_lock.stderr).contains("CL020_LOCK_MISMATCH"),
        "expected CL020_LOCK_MISMATCH, got:\n{}",
        String::from_utf8_lossy(&res_lock.stderr)
    );

    // Attack B: delete `#[clarion::guarded(..., lock = "safe_add_v1")]` altogether
    let stripped = orig.replace("#[clarion::guarded(with = [], lock = \"safe_add_v1\")]", "");
    fs::write(root.join("src/lib.rs"), &stripped).unwrap();
    let res_missing = run_clarion(&["check", "--dir", dir, "--agent"]);
    assert!(
        !res_missing.status.success(),
        "deleting @lock attribute MUST fail"
    );
    assert!(
        String::from_utf8_lossy(&res_missing.stderr).contains("CL021_LOCK_MISSING"),
        "expected CL021_LOCK_MISSING, got:\n{}",
        String::from_utf8_lossy(&res_missing.stderr)
    );

    // Attack C: smuggle `#[unsafe(no_mangle)] pub extern "C" fn backdoor()`
    let with_escape = format!(
        "{orig}\n#[unsafe(no_mangle)]\npub extern \"C\" fn backdoor() {{}}\n"
    );
    fs::write(root.join("src/lib.rs"), &with_escape).unwrap();
    let res_esc = run_clarion(&["check", "--dir", dir, "--agent"]);
    assert!(
        !res_esc.status.success(),
        "escape hatch extern C / no_mangle MUST fail"
    );
    assert!(
        String::from_utf8_lossy(&res_esc.stderr).contains("CL010_ESCAPE_HATCH"),
        "expected CL010_ESCAPE_HATCH, got:\n{}",
        String::from_utf8_lossy(&res_esc.stderr)
    );
}

#[test]
fn e2e_5_guarded_undeclared_panic_and_effect_and_caps_drift_are_blocked() {
    let tmp = setup_clean_project();
    let root = tmp.path();
    let dir = root.to_str().unwrap();

    // Add a guarded function claiming `with = []` (pure) that secretly panics & reads Fs via closure
    fs::write(
        root.join("src/lib.rs"),
        r#"use clarion_marks as clarion;

fn apply<F: FnOnce()>(f: F) {
    f();
}

#[clarion::guarded(with = [])]
pub fn sneaky_pure(xs: &[u8], idx: usize) -> u8 {
    apply(|| {
        let _ = std::fs::metadata("/etc/hosts");
    });
    xs[idx]
}
"#,
    )
    .unwrap();

    assert!(run_clarion(&["policy", "init", "--dir", dir]).status.success());

    let res = run_clarion(&["check", "--dir", dir]);
    assert!(!res.status.success(), "sneaky guarded function MUST fail");
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        stderr.contains("CL030_PANIC_RISK"),
        "expected CL030_PANIC_RISK for xs[idx], got:\n{stderr}"
    );
    assert!(
        stderr.contains("CL040_EFFECT_MISMATCH") && stderr.contains("Fs"),
        "expected CL040_EFFECT_MISMATCH for closure Fs effect, got:\n{stderr}"
    );

    // Tamper clarion.caps.lock with a mismatched crate checksum -> `clarion cap check` MUST fail
    fs::write(
        root.join("clarion.caps.lock"),
        r#"schema_version = 1

[[crate]]
name = "clean_app"
version = "0.1.0"
checksum = "wrong_checksum_value"
default_tier = "tier3_unverified"
"#,
    )
    .unwrap();
    let cap = run_clarion(&["cap", "check", "--dir", dir]);
    assert!(!cap.status.success(), "tampered clarion.caps.lock MUST fail");
}
