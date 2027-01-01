use clarion_caps::{
    CapLookup, load_caps_lock, lookup_builtin_std_effects, lookup_callee_effects,
    verify_caps_against_cargo_lock,
};
use clarion_schema::{CapsLock, Effect};
use tempfile::TempDir;

#[test]
fn builtin_std_effects_classify_io_sync_env_clock_and_pure() {
    assert_eq!(
        lookup_builtin_std_effects("std::fs::remove_file"),
        Some(vec![Effect::Fs])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::net::TcpStream::connect"),
        Some(vec![Effect::Net])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::time::SystemTime::now"),
        Some(vec![Effect::Clock])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::env::var"),
        Some(vec![Effect::Env])
    );
    assert_eq!(
        lookup_builtin_std_effects("core::sync::atomic::AtomicU64::fetch_add"),
        Some(vec![Effect::SharedState])
    );
    assert_eq!(
        lookup_builtin_std_effects("core::panicking::panic"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("<alloc::vec::Vec<u8> as core::ops::Index<usize>>::index"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("core::ops::index::Index::index"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("core::slice::<impl [T]>::len"),
        Some(vec![])
    );
}

#[test]
fn lookup_respects_caps_lock_overrides_and_flags_unverified_external() {
    let toml_src = r#"
schema_version = 1

[[crate]]
name = "serde_json"
version = "1.0.138"
checksum = "abc123"
default_tier = "tier3_unverified"

[crate.overrides]
"serde_json::from_str" = { tier = "tier1_audited_pure", panic_free = true, effects = [] }
"serde_json::Value::index" = { tier = "tier2_capability", effects = ["PanicRisk"] }

[[crate]]
name = "reqwest"
version = "0.12.12"
checksum = "def456"
default_tier = "tier3_unverified"

[crate.overrides]
"reqwest::get" = { tier = "tier2_capability", effects = ["Net", "Async"] }
"#;
    let caps: CapsLock = toml::from_str(toml_src).unwrap();

    assert_eq!(
        lookup_callee_effects(&caps, "serde_json::from_str"),
        CapLookup::Known(vec![])
    );
    assert_eq!(
        lookup_callee_effects(&caps, "serde_json::Value::index"),
        CapLookup::Known(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_callee_effects(&caps, "reqwest::get"),
        CapLookup::Known(vec![Effect::Net, Effect::Async])
    );
    assert_eq!(
        lookup_callee_effects(&caps, "evil_crate::steal_keys"),
        CapLookup::Unverified("evil_crate::steal_keys".to_string())
    );
}

#[test]
fn verify_caps_detects_cargo_lock_checksum_drift() {
    let dir = TempDir::new().unwrap();
    let caps_path = dir.path().join("clarion.caps.lock");
    let cargo_lock_path = dir.path().join("Cargo.lock");

    std::fs::write(
        &caps_path,
        r#"
schema_version = 1

[[crate]]
name = "serde_json"
version = "1.0.138"
checksum = "good_checksum"
default_tier = "tier3_unverified"
"#,
    )
    .unwrap();

    std::fs::write(
        &cargo_lock_path,
        r#"
version = 4

[[package]]
name = "serde_json"
version = "1.0.138"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "tampered_checksum"
"#,
    )
    .unwrap();

    let caps = load_caps_lock(&caps_path).unwrap();
    let report = verify_caps_against_cargo_lock(&caps, &cargo_lock_path).unwrap();
    assert!(!report.ok);
    assert!(
        report.mismatches.iter().any(|m| m.contains("serde_json")),
        "expected mismatch for serde_json, got {:?}",
        report.mismatches
    );
}
