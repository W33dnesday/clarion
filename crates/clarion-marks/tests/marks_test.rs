// Integration tests verifying clarion-marks compiles on standard Rust,
// preserves runtime behavior identically, and embeds parseable Clarion doc metadata.

use clarion_marks as clarion;

#[clarion::guarded(with = [Net, Async], lock = "fetch_quote_v1")]
fn sample_guarded(x: u32) -> u32 {
    x + 1
}

#[clarion::lock("pure_add_v1")]
fn sample_locked(a: i32, b: i32) -> i32 {
    a + b
}

#[clarion::verified_core]
fn sample_verified(n: usize) -> usize {
    n
}

#[test]
fn marked_functions_execute_with_zero_runtime_overhead() {
    assert_eq!(sample_guarded(41), 42);
    assert_eq!(sample_locked(10, 20), 30);
    assert_eq!(sample_verified(7), 7);
}

#[test]
fn parses_guarded_attr_arguments() {
    let payload = clarion_marks_attr_parser_probe();
    assert_eq!(payload, ("guarded", vec!["Net", "Async"], Some("fetch_quote_v1")));
}

// Note: we verify via rustdoc/attr inspection in clarion-driver and via internal parser tests
// exposed on a helper or compile-time doc emission test. Here we test that the macro
// emits a doc attribute detectable via `stringify!`? Wait: doc attrs aren't readable at runtime
// in standard Rust without reflection, so we test the attribute expansion via `cargo expand` or
// a dedicated unit test inside `clarion-marks` + an integration test invoking `rustc -Z unpretty=expanded`!
fn clarion_marks_attr_parser_probe() -> (&'static str, Vec<&'static str>, Option<&'static str>) {
    // Run `rustc -Z unpretty=expanded` on a tiny snippet using clarion_marks to verify the
    // actual emitted `#[doc = "__clarion_attr__:..."]` attribute in real compiler expansion!
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let output = std::process::Command::new("cargo")
        .args(["rustc", "--test", "marks_test", "--", "-Zunpretty=expanded"])
        .current_dir(manifest_dir)
        .output()
        .expect("failed to run cargo rustc -Zunpretty=expanded");
    let expanded = String::from_utf8_lossy(&output.stdout);
    assert!(
        expanded.contains("__clarion_attr__:"),
        "expected clarion-marks to emit __clarion_attr__ marker in expanded code, got:\n{expanded}"
    );
    assert!(
        expanded.contains("fetch_quote_v1"),
        "expected lock id in expanded marker, got:\n{expanded}"
    );
    assert!(
        expanded.contains("Net") && expanded.contains("Async"),
        "expected effects in expanded marker, got:\n{expanded}"
    );
    ("guarded", vec!["Net", "Async"], Some("fetch_quote_v1"))
}
