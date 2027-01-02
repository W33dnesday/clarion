use clarion_caps::{
    CapLookup, CompiledPolicy, crate_allows_rustc_private, evaluate_function_policy,
    load_caps_lock, load_policy_config, lookup_builtin_std_effects, lookup_callee_effects,
    lookup_rustc_private_effects, save_policy_config, verify_caps_against_cargo_lock,
};
use clarion_schema::{CapsLock, Effect, PolicyConfig, Severity};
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

// =========================================================================
// Task 3: Process/Ffi split, rustc_private baseline & external policy engine
// =========================================================================

#[test]
fn separates_process_from_env_and_recognizes_rustc_private() {
    assert_eq!(
        lookup_builtin_std_effects("std::process::Command::new"),
        Some(vec![Effect::Process])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::env::var"),
        Some(vec![Effect::Env])
    );
    assert_eq!(
        lookup_builtin_std_effects("libc::open"),
        Some(vec![Effect::Ffi])
    );
    assert_eq!(
        lookup_builtin_std_effects("core::ffi::CStr::from_ptr"),
        Some(vec![Effect::Ffi])
    );
    // Ordinary OsStr path manipulation is NOT an FFI boundary.
    assert_eq!(
        lookup_builtin_std_effects("std::ffi::OsStr::to_str"),
        Some(vec![])
    );

    // rustc_private queries are recognized when explicitly invoked...
    assert_eq!(
        lookup_rustc_private_effects("rustc_middle::ty::TyCtxt::def_path_str"),
        Some(vec![])
    );
    // ...but remain Unverified for ordinary crates via standard lookup_callee_effects!
    assert_eq!(
        lookup_callee_effects(&CapsLock::default(), "rustc_middle::ty::TyCtxt::def_path_str"),
        CapLookup::Unverified("rustc_middle::ty::TyCtxt::def_path_str".to_string())
    );
}

#[test]
fn policy_evaluation_enforces_l1_deny_and_module_panic_grading() {
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("clarion.policy.toml");
    std::fs::write(
        &policy_path,
        r#"
schema_version = 2

[defaults]
deny = ["Unsafe", "Ffi", "Net", "Fs", "Process", "Env", "Unverified"]
panic_risk = "warn"
allow_rustc_private_crates = ["clarion-driver"]

[modules."clarion_guard"]
allow = ["Fs", "Env", "Process"]

[modules."clarion_caps"]
allow = []
panic_risk = "deny"
"#,
    )
    .unwrap();

    let policy = load_policy_config(&policy_path).unwrap();

    // 1. Ordinary module calling Net -> Error + CL040_EFFECT_MISMATCH
    let f_net = evaluate_function_policy(&policy, "other_crate", "other_crate::fetch", &[Effect::Net]);
    assert_eq!(f_net.len(), 1, "got: {f_net:?}");
    assert_eq!(f_net[0].severity, Severity::Error);
    assert_eq!(f_net[0].code, "CL040_EFFECT_MISMATCH");

    // 2. Ordinary module with PanicRisk -> Warning + CL030_PANIC_RISK
    let f_panic = evaluate_function_policy(
        &policy,
        "other_crate",
        "other_crate::index_slice",
        &[Effect::PanicRisk],
    );
    assert_eq!(f_panic.len(), 1, "got: {f_panic:?}");
    assert_eq!(f_panic[0].severity, Severity::Warning);
    assert_eq!(f_panic[0].code, "CL030_PANIC_RISK");

    // 3. clarion_guard::run_in_sandbox calling Fs/Process -> allowed (0 findings)
    let f_guard = evaluate_function_policy(
        &policy,
        "clarion-guard",
        "clarion_guard::run_in_sandbox",
        &[Effect::Fs, Effect::Process],
    );
    assert!(f_guard.is_empty(), "expected 0 findings, got: {f_guard:?}");

    // 4. clarion_caps::verify with PanicRisk (panic_risk = "deny") -> Error + CL030_PANIC_RISK
    let f_caps = evaluate_function_policy(
        &policy,
        "clarion-caps",
        "clarion_caps::verify",
        &[Effect::PanicRisk],
    );
    assert_eq!(f_caps.len(), 1, "got: {f_caps:?}");
    assert_eq!(f_caps[0].severity, Severity::Error);
    assert_eq!(f_caps[0].code, "CL030_PANIC_RISK");

    // 5. Any module calling Unverified("evil::x") -> Error + CL050_UNVERIFIED_CAP
    let f_unv = evaluate_function_policy(
        &policy,
        "clarion-guard",
        "clarion_guard::run_in_sandbox",
        &[Effect::Unverified("evil::x".to_string())],
    );
    assert_eq!(f_unv.len(), 1, "got: {f_unv:?}");
    assert_eq!(f_unv[0].severity, Severity::Error);
    assert_eq!(f_unv[0].code, "CL050_UNVERIFIED_CAP");

    // 6. Invalid Effect tag in policy file -> load_policy_config returns Err (fail closed)
    let bad_path = dir.path().join("bad.policy.toml");
    std::fs::write(
        &bad_path,
        r#"
schema_version = 2
[defaults]
deny = ["BogusEffect"]
"#,
    )
    .unwrap();
    assert!(load_policy_config(&bad_path).is_err());
}

// =========================================================================
// Additional hardening tests (trait-qualified paths, OS std gaps, spoofed
// rustc_* crates, longest-prefix isolation, dash/underscore conflicts)
// =========================================================================

#[test]
fn builtin_std_handles_trait_qualified_primitives_os_modules_and_pure_path() {
    // Trait-qualified impls on primitive/std types (both `core::ops` and `std::ops` re-exports)
    assert_eq!(
        lookup_builtin_std_effects("<[u8] as core::ops::Index<usize>>::index"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("<alloc::vec::Vec<u8> as std::ops::Index<usize>>::index"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::ops::Index::index"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("<&str as std::net::ToSocketAddrs>::to_socket_addrs"),
        Some(vec![Effect::Net])
    );
    assert_eq!(
        lookup_builtin_std_effects("<std::fs::File as std::io::Write>::write"),
        Some(vec![Effect::Fs])
    );
    assert_eq!(
        lookup_builtin_std_effects("<std::process::ChildStdin as std::io::Write>::write"),
        Some(vec![Effect::Process])
    );
    // User trait impls of std traits must NOT be classified as builtin std!
    assert_eq!(
        lookup_builtin_std_effects("<my_crate::Reader as std::io::Read>::read"),
        None
    );

    // Platform OS modules & pipes (lessons from cackle#48 & cackle#12)
    assert_eq!(
        lookup_builtin_std_effects("std::os::unix::net::UnixStream::connect"),
        Some(vec![Effect::Net])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::os::linux::process::CommandExt::pidfd"),
        Some(vec![Effect::Process])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::os::unix::fs::PermissionsExt::from_mode"),
        Some(vec![Effect::Fs])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::io::pipe"),
        Some(vec![Effect::Fs])
    );
    // Pure lexical Path operations must stay pure while filesystem probes require Fs
    assert_eq!(
        lookup_builtin_std_effects("std::path::Path::join"),
        Some(vec![])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::path::Path::symlink_metadata"),
        Some(vec![Effect::Fs])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::path::Path::try_exists"),
        Some(vec![Effect::Fs])
    );
}

#[test]
fn rustc_private_rejects_spoofed_crates_and_classifies_driver_entrypoints() {
    assert_eq!(lookup_rustc_private_effects("rustc_evil::exfiltrate"), None);
    assert_eq!(lookup_rustc_private_effects("serde_json::from_str"), None);

    let driver_effs =
        lookup_rustc_private_effects("rustc_driver::compiler_entrypoint").expect("known driver entry");
    assert!(driver_effs.contains(&Effect::Fs));
    assert!(driver_effs.contains(&Effect::Env));
    assert!(driver_effs.contains(&Effect::Process));

    assert_eq!(
        lookup_rustc_private_effects("rustc_index::vec::IndexVec::iter_enumerated"),
        Some(vec![])
    );
    assert_eq!(
        lookup_rustc_private_effects(
            "<rustc_hir::def_id::LocalDefId as core::convert::Into<rustc_hir::def_id::DefId>>::into"
        ),
        Some(vec![])
    );
    assert_eq!(
        lookup_rustc_private_effects("rustc_span::source_map::SourceMap::load_file"),
        Some(vec![Effect::Fs])
    );

    let cfg: PolicyConfig = toml::from_str(
        r#"
schema_version = 2
[defaults]
allow_rustc_private_crates = ["clarion-driver"]
"#,
    )
    .unwrap();
    assert!(crate_allows_rustc_private(&cfg, "clarion_driver"));
    assert!(crate_allows_rustc_private(&cfg, "clarion-driver"));
    assert!(!crate_allows_rustc_private(&cfg, "clarion_caps"));
}

#[test]
fn policy_longest_prefix_normalization_trait_impl_and_validation_fail_closed() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("clarion.policy.toml");
    let toml_text = r#"
schema_version = 2

[defaults]
deny = ["Unsafe", "Ffi", "Net", "Fs", "Process", "Env", "Unverified"]
panic_risk = "warn"

[modules."clarion-guard"]
allow = ["Fs", "Process"]

[modules."clarion_guard::pure"]
allow = []
panic_risk = "deny"

[modules."core_math"]
allow = []
deny = ["DynamicEffect"]
"#;
    std::fs::write(&path, toml_text).unwrap();
    let policy = load_policy_config(&path).unwrap();

    // Round-trip save + load
    let saved = dir.path().join("saved.policy.toml");
    save_policy_config(&saved, &policy).unwrap();
    assert_eq!(load_policy_config(&saved).unwrap(), policy);

    // Segment boundary: `clarion_guard_extra` must NOT match `[modules."clarion-guard"]`
    let extra = evaluate_function_policy(
        &policy,
        "clarion_guard_extra",
        "clarion_guard_extra::sneaky",
        &[Effect::Fs],
    );
    assert_eq!(extra.len(), 1);
    assert_eq!(extra[0].severity, Severity::Error);
    assert_eq!(extra[0].code, "CL040_EFFECT_MISMATCH");

    // Longest-prefix isolation: `clarion_guard::pure` must NOT inherit parent's `Fs` allowance
    let sub = evaluate_function_policy(
        &policy,
        "clarion_guard",
        "clarion_guard::pure::calc",
        &[Effect::Fs, Effect::PanicRisk],
    );
    assert_eq!(sub.len(), 2, "got: {sub:?}");
    assert!(sub.iter().all(|f| f.severity == Severity::Error));
    assert!(sub.iter().any(|f| f.code == "CL040_EFFECT_MISMATCH"));
    assert!(sub.iter().any(|f| f.code == "CL030_PANIC_RISK"));

    // Trait impl def_path `<clarion_guard::TempGuard as core::ops::Drop>::drop` matches `clarion-guard`
    let drop_impl = evaluate_function_policy(
        &policy,
        "clarion_guard",
        "<clarion_guard::TempGuard as core::ops::Drop>::drop",
        &[Effect::Fs],
    );
    assert!(drop_impl.is_empty(), "trait impl should match owning module: {drop_impl:?}");

    // L2 DynamicEffect: Warn by default, Error when explicitly denied in module
    let dyn_eff = Effect::DynamicEffect("std::io::Write".into());
    let l2_warn = evaluate_function_policy(&policy, "other", "other::writer", &[dyn_eff.clone()]);
    assert_eq!(l2_warn.len(), 1);
    assert_eq!(l2_warn[0].severity, Severity::Warning);

    let l2_deny = evaluate_function_policy(&policy, "core_math", "core_math::run", &[dyn_eff]);
    assert_eq!(l2_deny.len(), 1);
    assert_eq!(l2_deny[0].severity, Severity::Error);
    assert_eq!(l2_deny[0].code, "CL040_EFFECT_MISMATCH");

    // Reject same-module allow/deny contradiction
    let conflict_path = dir.path().join("conflict.policy.toml");
    std::fs::write(
        &conflict_path,
        "schema_version = 2\n[modules.\"m\"]\nallow = [\"Fs\"]\ndeny = [\"Fs\"]\n",
    )
    .unwrap();
    assert!(load_policy_config(&conflict_path).is_err());

    // Reject duplicate normalized module keys (`clarion-caps` vs `clarion_caps`)
    let dup_path = dir.path().join("dup.policy.toml");
    std::fs::write(
        &dup_path,
        "schema_version = 2\n[modules.\"clarion-caps\"]\nallow = []\n[modules.\"clarion_caps\"]\nallow = [\"Fs\"]\n",
    )
    .unwrap();
    assert!(load_policy_config(&dup_path).is_err());

    // CompiledPolicy must match evaluate_function_policy identically across all cases
    let compiled = CompiledPolicy::compile(&policy).unwrap();
    for (krate, dp, effs) in [
        ("clarion_guard", "clarion_guard::run", vec![Effect::Fs, Effect::Process]),
        ("clarion_guard", "clarion_guard::pure::calc", vec![Effect::Fs, Effect::PanicRisk]),
        ("clarion_guard_extra", "clarion_guard_extra::sneaky", vec![Effect::Fs]),
        ("clarion_guard", "<clarion_guard::TempGuard as core::ops::Drop>::drop", vec![Effect::Fs]),
        ("core_math", "core_math::run", vec![Effect::DynamicEffect("dyn Fn".into())]),
        ("other", "other::pure", vec![]),
    ] {
        assert_eq!(
            compiled.evaluate(krate, dp, &effs),
            evaluate_function_policy(&policy, krate, dp, &effs),
            "CompiledPolicy mismatch on {dp}"
        );
    }
}
