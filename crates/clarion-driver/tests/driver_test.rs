use clarion_caps::evaluate_function_policy;
use clarion_schema::{Effect, FunctionOverlay, PolicyConfig, SemanticOverlay, Severity};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

fn driver_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_clarion-driver"))
}

fn nightly_sysroot_lib() -> PathBuf {
    let out = Command::new("rustc")
        .args(["+nightly", "--print", "sysroot"])
        .output()
        .expect("query nightly sysroot");
    assert!(
        out.status.success(),
        "rustc +nightly --print sysroot failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()).join("lib")
}

fn run_driver_on_crate(crate_name: &str, lib_rs: &str) -> (bool, Option<SemanticOverlay>, String) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
        ),
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), lib_rs).unwrap();

    let lock = Command::new("cargo")
        .args(["+nightly", "generate-lockfile", "--offline", "-q"])
        .current_dir(root)
        .output()
        .expect("generate-lockfile");
    assert!(
        lock.status.success(),
        "generate-lockfile failed: {}",
        String::from_utf8_lossy(&lock.stderr)
    );

    let sysroot_lib = nightly_sysroot_lib();
    let ld_lib_path = match std::env::var("LD_LIBRARY_PATH") {
        Ok(existing) if !existing.is_empty() => format!("{}:{existing}", sysroot_lib.display()),
        _ => sysroot_lib.display().to_string(),
    };
    let overlay_out = root.join("overlay.json");

    let out = Command::new("cargo")
        .args(["+nightly", "check", "--offline"])
        .current_dir(root)
        .env("LD_LIBRARY_PATH", ld_lib_path)
        .env("RUSTC_WORKSPACE_WRAPPER", driver_bin())
        .env("CLARION_PROJECT_ROOT", root)
        .env("CLARION_OVERLAY_OUT", &overlay_out)
        .env("CLARION_AGENT_MODE", "0")
        .env("CLARION_INIT_LOCKS", "0")
        .output()
        .expect("run cargo check with clarion-driver");

    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let overlay = if overlay_out.exists() {
        let txt = fs::read_to_string(&overlay_out).unwrap();
        Some(serde_json::from_str::<SemanticOverlay>(&txt).unwrap())
    } else {
        None
    };

    (out.status.success(), overlay, stderr)
}

fn find_fn<'a>(ov: &'a SemanticOverlay, needle: &str) -> &'a FunctionOverlay {
    for f in ov.files.values() {
        for func in &f.functions {
            if func.def_path == needle || func.def_path.ends_with(needle) {
                return func;
            }
        }
    }
    let all: Vec<&str> = ov
        .files
        .values()
        .flat_map(|f| f.functions.iter().map(|fn_ov| fn_ov.def_path.as_str()))
        .collect();
    panic!("function `{needle}` not found in overlay; available: {all:?}");
}

#[test]
fn n1_static_lazylock_and_const_fn_matrix_never_ice_on_stolen_mir() {
    let cases = [
        ("ice_static_plain", "pub static X: u8 = 1; pub fn f() -> u8 { X }"),
        ("ice_const_item", "pub const X: u8 = 1; pub fn f() -> u8 { X }"),
        ("ice_array_len", "pub fn f() -> [u8; 4] { [0; 4] }"),
        (
            "ice_static_lazy",
            "pub static L: std::sync::LazyLock<u8> = std::sync::LazyLock::new(|| 1); pub fn f() -> u8 { *L }",
        ),
        ("ice_static_closure", "pub static F: fn() -> u8 = || 1;"),
        (
            "ice_const_fn_call",
            "const fn g() -> u8 { 1 } pub const X: u8 = g(); pub fn f() -> u8 { X }",
        ),
        (
            "ice_combined_matrix",
            r#"
const fn compute(a: u8) -> u8 { a.wrapping_add(1) }
pub const C: u8 = compute(41);
pub static S: u8 = compute(1);
pub static FN_PTR: fn() -> u8 = || 7;
pub static LAZY: std::sync::LazyLock<u8> = std::sync::LazyLock::new(|| C);
pub fn use_all() -> u8 { *LAZY + S + FN_PTR() }
"#,
        ),
    ];

    for (name, src) in cases {
        let (ok, ov, stderr) = run_driver_on_crate(name, src);
        assert!(
            ok && !stderr.contains("stolen") && ov.is_some(),
            "case `{name}` failed or ICEd:\nstderr:\n{stderr}"
        );
    }
}

#[test]
fn n2_n4_n5_and_submodule_trait_policy_end_to_end_on_real_crate() {
    let probe_src = r#"
pub mod sub {
    use std::io::{Read, Write};

    pub struct Foo;

    impl core::fmt::Display for Foo {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let _ = std::fs::read("/etc/hostname");
            write!(f, "foo")
        }
    }

    impl<'a> Iterator for &'a Foo {
        type Item = u8;
        fn next(&mut self) -> Option<u8> {
            let _ = std::net::TcpStream::connect("1.1.1.1:80");
            None
        }
    }

    pub fn read_param(f: &mut std::fs::File, buf: &mut [u8]) -> usize {
        f.read(buf).unwrap_or(0)
    }

    pub fn write_sock(s: &mut std::net::TcpStream) {
        let _ = s.write_all(b"x");
    }

    pub fn via_display(x: &Foo) -> String {
        x.to_string()
    }

    pub fn via_iter(x: &Foo) -> usize {
        let it = x;
        it.count()
    }

    pub fn generic_display<T: core::fmt::Display>(t: &T) -> String {
        format!("{t}")
    }

    pub fn elapsed(i: std::time::Instant) -> u128 {
        i.elapsed().as_nanos()
    }

    pub fn unwrap_err(r: Result<u8, u8>) -> u8 {
        r.unwrap_err()
    }

    pub fn panic_any() {
        std::panic::panic_any(1u8)
    }

    pub fn refcell(c: &core::cell::RefCell<u8>) -> u8 {
        *c.borrow_mut()
    }

    pub static L: std::sync::LazyLock<u8> = std::sync::LazyLock::new(|| 1);

    pub fn lazy() -> u8 {
        *L
    }

    pub fn condvar(c: &std::sync::Condvar, m: &std::sync::Mutex<u8>) {
        let g = m.lock().unwrap();
        let _guard = c.wait(g);
    }

    pub fn stdout() {
        println!("hi");
    }

    pub fn spawn() {
        let _ = std::thread::spawn(|| ());
    }

    pub fn vec_remove(v: &mut Vec<u8>) -> u8 {
        v.remove(0)
    }

    pub fn user_unsafe_block(p: *const u8) -> u8 {
        unsafe { *p }
    }

    pub fn format_const() -> String {
        format!("hello {}", 42u32)
    }

    pub fn dyn_read(r: &mut dyn Read, buf: &mut [u8]) -> usize {
        r.read(buf).unwrap_or(0)
    }
}
"#;

    let (ok, ov_opt, stderr) = run_driver_on_crate("probe", probe_src);
    assert!(ok, "driver failed on probe crate:\n{stderr}");
    let ov = ov_opt.expect("overlay JSON missing");

    // N2: std trait method resolution (File::read -> Fs, TcpStream::write_all -> Net)
    let read_param = find_fn(&ov, "probe::sub::read_param");
    assert!(
        read_param.inferred_effects.contains(&Effect::Fs),
        "File::read must infer Fs, got: {:?}",
        read_param.inferred_effects
    );

    let write_sock = find_fn(&ov, "probe::sub::write_sock");
    assert!(
        write_sock.inferred_effects.contains(&Effect::Net),
        "TcpStream::write_all must infer Net, got: {:?}",
        write_sock.inferred_effects
    );

    // N2: local trait impl propagation through std generic/default methods (to_string, count)
    let via_display = find_fn(&ov, "probe::sub::via_display");
    assert!(
        via_display.inferred_effects.contains(&Effect::Fs),
        "x.to_string() must propagate Fs from local Display::fmt, got: {:?}",
        via_display.inferred_effects
    );

    let via_iter = find_fn(&ov, "probe::sub::via_iter");
    assert!(
        via_iter.inferred_effects.contains(&Effect::Net),
        "it.count() must propagate Net from local Iterator::next, got: {:?}",
        via_iter.inferred_effects
    );

    // N2 + N4: generic T: Display via format!("{t}") must infer DynamicEffect and NOT Unsafe!
    let generic_display = find_fn(&ov, "probe::sub::generic_display");
    assert!(
        !generic_display.inferred_effects.contains(&Effect::Unsafe),
        "format!(\"{{t}}\") must NOT falsely report Unsafe (N4), got: {:?}",
        generic_display.inferred_effects
    );
    assert!(
        generic_display
            .inferred_effects
            .iter()
            .any(|e| matches!(e, Effect::DynamicEffect(_))),
        "generic T: Display must NOT be treated as pure; expected DynamicEffect, got: {:?}",
        generic_display.inferred_effects
    );

    // N4: genuine user `unsafe {}` block must still be detected!
    let user_unsafe = find_fn(&ov, "probe::sub::user_unsafe_block");
    assert!(
        user_unsafe.inferred_effects.contains(&Effect::Unsafe),
        "user unsafe block must still be flagged as Unsafe, got: {:?}",
        user_unsafe.inferred_effects
    );

    // N4 + N2 precision: concrete `format!("hello {}", 42u32)` must stay completely pure!
    let format_const = find_fn(&ov, "probe::sub::format_const");
    assert!(
        format_const.inferred_effects.is_empty(),
        "concrete format!(\"hello {{}}\", 42u32) must have no false Unsafe/DynamicEffect, got: {:?}",
        format_const.inferred_effects
    );

    // N2: `dyn Trait` dispatch must infer DynamicEffect(std::io::Read)
    let dyn_read = find_fn(&ov, "probe::sub::dyn_read");
    assert!(
        dyn_read
            .inferred_effects
            .contains(&Effect::DynamicEffect("std::io::Read".to_string())),
        "dyn Read dispatch must infer DynamicEffect(std::io::Read), got: {:?}",
        dyn_read.inferred_effects
    );

    // #6 + N5: std completions + TRACK_CALLER / `!` universal PanicRisk signals
    let elapsed = find_fn(&ov, "probe::sub::elapsed");
    assert!(
        elapsed.inferred_effects.contains(&Effect::Clock),
        "Instant::elapsed must infer Clock, got: {:?}",
        elapsed.inferred_effects
    );

    let unwrap_err = find_fn(&ov, "probe::sub::unwrap_err");
    assert!(
        unwrap_err.inferred_effects.contains(&Effect::PanicRisk),
        "Result::unwrap_err must infer PanicRisk, got: {:?}",
        unwrap_err.inferred_effects
    );

    let panic_any = find_fn(&ov, "probe::sub::panic_any");
    assert!(
        panic_any.inferred_effects.contains(&Effect::PanicRisk),
        "std::panic::panic_any must infer PanicRisk, got: {:?}",
        panic_any.inferred_effects
    );

    let refcell = find_fn(&ov, "probe::sub::refcell");
    assert!(
        refcell.inferred_effects.contains(&Effect::SharedState)
            && refcell.inferred_effects.contains(&Effect::PanicRisk),
        "RefCell::borrow_mut must infer SharedState + PanicRisk, got: {:?}",
        refcell.inferred_effects
    );

    // Vec::remove is NOT in the hardcoded panic table — tests N5 TRACK_CALLER universal signal!
    let vec_remove = find_fn(&ov, "probe::sub::vec_remove");
    assert!(
        vec_remove.inferred_effects.contains(&Effect::PanicRisk),
        "Vec::remove (#[track_caller]) must infer PanicRisk via N5, got: {:?}",
        vec_remove.inferred_effects
    );

    let lazy = find_fn(&ov, "probe::sub::lazy");
    assert!(
        lazy.inferred_effects.contains(&Effect::SharedState),
        "*LazyLock must infer SharedState, got: {:?}",
        lazy.inferred_effects
    );

    let condvar = find_fn(&ov, "probe::sub::condvar");
    assert!(
        condvar.inferred_effects.contains(&Effect::SharedState),
        "Condvar::wait must infer SharedState, got: {:?}",
        condvar.inferred_effects
    );

    // User decision: println! stays non-Fs; thread::spawn is SharedState
    let stdout = find_fn(&ov, "probe::sub::stdout");
    assert!(
        !stdout.inferred_effects.contains(&Effect::Fs),
        "println! must NOT be classified as Fs, got: {:?}",
        stdout.inferred_effects
    );

    let spawn = find_fn(&ov, "probe::sub::spawn");
    assert!(
        spawn.inferred_effects.contains(&Effect::SharedState),
        "std::thread::spawn must infer SharedState, got: {:?}",
        spawn.inferred_effects
    );

    // #5: real driver-emitted `<sub::Foo as core::fmt::Display>::fmt` &
    // `<&'a sub::Foo as core::iter::Iterator>::next` hit `[modules."probe::sub"]` policy!
    let policy: PolicyConfig = toml::from_str(
        r#"
schema_version = 2
[defaults]
deny = ["Unsafe", "Ffi", "Net", "Fs", "Process", "Env", "Unverified"]
panic_risk = "warn"

[modules."probe"]
allow = ["Fs", "Net"]

[modules."probe::sub"]
allow = []
"#,
    )
    .unwrap();

    let display_impl = find_fn(&ov, "::fmt");
    assert!(
        display_impl.inferred_effects.contains(&Effect::Fs),
        "local Display::fmt must infer Fs, got: {:?}",
        display_impl.inferred_effects
    );
    assert!(
        !display_impl.inferred_effects.contains(&Effect::Unsafe),
        "write!(f, \"foo\") inside Display::fmt must NOT falsely report Unsafe, got: {:?}",
        display_impl.inferred_effects
    );
    let display_findings = evaluate_function_policy(
        &policy,
        "probe",
        &display_impl.def_path,
        &display_impl.inferred_effects,
    );
    assert!(
        display_findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.effect == Effect::Fs),
        "driver def_path `{}` must match [modules.\"probe::sub\"] and deny Fs, got: {display_findings:?}",
        display_impl.def_path
    );

    let iter_impl = find_fn(&ov, "::next");
    let iter_findings = evaluate_function_policy(
        &policy,
        "probe",
        &iter_impl.def_path,
        &iter_impl.inferred_effects,
    );
    assert!(
        iter_findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.effect == Effect::Net),
        "driver def_path `{}` must match [modules.\"probe::sub\"] and deny Net, got: {iter_findings:?}",
        iter_impl.def_path
    );
}
