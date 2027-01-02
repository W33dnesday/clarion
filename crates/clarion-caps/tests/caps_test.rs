use clarion_caps::{
    CapLookup, crate_allows_rustc_private, evaluate_function_policy,
    evaluate_function_policy_in_module, load_caps_lock, load_policy_config,
    lookup_builtin_std_effects, lookup_builtin_std_effects_for_crate, lookup_callee_effects,
    lookup_callee_effects_for_crate, lookup_rustc_private_effects,
    lookup_rustc_private_effects_for_crate, save_policy_config, validate_caps_lock,
    validate_policy_config, verify_caps_against_cargo_lock,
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
}

// =========================================================================
// Phase 1 root-cause hardening regression tests (#5, #6, #7, #8, #9, #11)
// =========================================================================

#[test]
fn caps_lock_blocks_cross_crate_laundering_bad_tiers_and_invalid_effect_tags() {
    let dir = TempDir::new().unwrap();

    // 1. Cross-crate laundering: `benign_crate` trying to register an override for `evil_crate::steal`
    let cross_path = dir.path().join("cross.caps.lock");
    std::fs::write(
        &cross_path,
        r#"
schema_version = 2

[[crate]]
name = "benign_crate"
version = "0.1.0"
checksum = "aaa"
default_tier = "tier3_unverified"

[crate.overrides]
"evil_crate::steal" = { tier = "tier1_audited_pure", effects = [] }
"#,
    )
    .unwrap();
    assert!(
        load_caps_lock(&cross_path).is_err(),
        "load_caps_lock must reject override keys belonging to a different crate"
    );
    // Even if CapsLock is constructed directly in Rust (bypassing load_caps_lock), runtime lookup
    // MUST refuse cross-crate override laundering!
    let raw_cross: CapsLock = toml::from_str(&std::fs::read_to_string(&cross_path).unwrap()).unwrap();
    assert!(validate_caps_lock(&raw_cross).is_err());
    assert_eq!(
        lookup_callee_effects_for_crate(&raw_cross, Some("evil_crate"), "evil_crate::steal"),
        CapLookup::Unverified("evil_crate::steal".to_string())
    );
    assert_eq!(
        lookup_callee_effects(&raw_cross, "evil_crate::steal"),
        CapLookup::Unverified("evil_crate::steal".to_string())
    );

    // 2. Misspelled tier in override or default_tier must fail closed (both load & runtime)
    let bad_tier_toml = r#"
schema_version = 2

[[crate]]
name = "foo"
version = "0.1.0"
checksum = "bbb"
default_tier = "tier3_unverified"

[crate.overrides]
"foo::bar" = { tier = "tier3_unverifed", effects = [] }
"#;
    let bad_tier_path = dir.path().join("bad_tier.caps.lock");
    std::fs::write(&bad_tier_path, bad_tier_toml).unwrap();
    assert!(
        load_caps_lock(&bad_tier_path).is_err(),
        "misspelled override tier must fail load_caps_lock"
    );
    let raw_bad_tier: CapsLock = toml::from_str(bad_tier_toml).unwrap();
    assert_eq!(
        lookup_callee_effects_for_crate(&raw_bad_tier, Some("foo"), "foo::bar"),
        CapLookup::Unverified("foo::bar".to_string()),
        "misspelled override tier must fail closed to Unverified at runtime"
    );

    // 3. Invalid / typo / bare-parameterized effect tags must NEVER be silently dropped into pure `[]`
    for bad_tag in ["Nte", "Unverified", "DynamicEffect"] {
        let bad_eff_toml = format!(
            r#"
schema_version = 2

[[crate]]
name = "foo"
version = "0.1.0"
checksum = "ccc"
default_tier = "tier3_unverified"

[crate.overrides]
"foo::bar" = {{ tier = "tier2_capability", effects = ["{bad_tag}"] }}
"#
        );
        let p = dir.path().join(format!("bad_eff_{bad_tag}.caps.lock"));
        std::fs::write(&p, &bad_eff_toml).unwrap();
        assert!(
            load_caps_lock(&p).is_err(),
            "bad effect tag `{bad_tag}` must fail load_caps_lock"
        );
        let raw_bad_eff: CapsLock = toml::from_str(&bad_eff_toml).unwrap();
        assert_eq!(
            lookup_callee_effects_for_crate(&raw_bad_eff, Some("foo"), "foo::bar"),
            CapLookup::Unverified("foo::bar".to_string()),
            "bad effect tag `{bad_tag}` must fail closed to Unverified at runtime"
        );
    }

    // 4. Legitimate trait-impl override in crate `serde` (e.g. `<alloc::vec::Vec<T> as serde::Serialize>::serialize`)
    let valid_serde_toml = r#"
schema_version = 2

[[crate]]
name = "serde"
version = "1.0.210"
checksum = "ddd"
default_tier = "tier3_unverified"

[crate.overrides]
"<alloc::vec::Vec<u8> as serde::Serialize>::serialize" = { tier = "tier1_audited_pure", effects = [] }
"#;
    let valid_path = dir.path().join("valid_serde.caps.lock");
    std::fs::write(&valid_path, valid_serde_toml).unwrap();
    let loaded = load_caps_lock(&valid_path).unwrap();
    assert_eq!(
        lookup_callee_effects_for_crate(
            &loaded,
            Some("serde"),
            "<alloc::vec::Vec<u8> as serde::Serialize>::serialize"
        ),
        CapLookup::Known(vec![])
    );
}

#[test]
fn policy_rejects_panic_risk_in_allow_deny_and_uses_structured_module_path() {
    // #9: validate_policy_config rejects PanicRisk in defaults.deny, allow, and deny
    let mut cfg = PolicyConfig::strict_default();
    cfg.defaults.deny.push("PanicRisk".to_string());
    assert!(validate_policy_config(&cfg).is_err());

    let mut cfg2 = PolicyConfig::strict_default();
    cfg2.modules.insert(
        "m".to_string(),
        clarion_schema::ModulePolicy {
            allow: vec!["PanicRisk".to_string()],
            deny: vec![],
            panic_risk: None,
        },
    );
    assert!(validate_policy_config(&cfg2).is_err());

    let mut cfg3 = PolicyConfig::strict_default();
    cfg3.modules.insert(
        "m".to_string(),
        clarion_schema::ModulePolicy {
            allow: vec![],
            deny: vec!["PanicRisk".to_string()],
            panic_risk: None,
        },
    );
    assert!(validate_policy_config(&cfg3).is_err());

    // #5: Local trait impl `<sub::Foo as core::fmt::Display>::fmt` and `<&'a sub::Foo as core::iter::Iterator>::next`
    // MUST hit `[modules."probe::sub"]` (both via compiler-provided `module_path` AND via def_path fallback)!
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
panic_risk = "deny"
"#,
    )
    .unwrap();

    // Using compiler-provided exact module_path (`probe::sub` or relative `sub`)
    let f_display = evaluate_function_policy_in_module(
        &policy,
        "probe",
        "probe::sub",
        "<sub::Foo as core::fmt::Display>::fmt",
        &[Effect::Fs],
    );
    assert_eq!(f_display.len(), 1, "local Display impl in sub must NOT inherit crate Fs allowance: {f_display:?}");
    assert_eq!(f_display[0].severity, Severity::Error);
    assert_eq!(f_display[0].code, "CL040_EFFECT_MISMATCH");

    // External type trait impl inside `probe::sub`: `<alloc::string::String as sub::MyTrait>::run`
    let f_ext_ty = evaluate_function_policy_in_module(
        &policy,
        "probe",
        "sub",
        "<alloc::string::String as sub::MyTrait>::run",
        &[Effect::Net],
    );
    assert_eq!(f_ext_ty.len(), 1, "external-type trait impl in sub must match probe::sub: {f_ext_ty:?}");
    assert_eq!(f_ext_ty[0].severity, Severity::Error);

    // Fallback evaluate_function_policy also handles `<&'a sub::Foo as Iterator>::next`
    let f_iter_fallback = evaluate_function_policy(
        &policy,
        "probe",
        "<&'a sub::Foo as core::iter::Iterator>::next",
        &[Effect::Net],
    );
    assert_eq!(
        f_iter_fallback.len(),
        1,
        "lifetime-qualified local trait impl must match probe::sub, got: {f_iter_fallback:?}"
    );
    assert_eq!(f_iter_fallback[0].severity, Severity::Error);
}

#[test]
fn std_and_rustc_private_tables_close_gaps_and_block_trait_spoofing() {
    // #6 std completions (no `need_tail` byte filter!)
    assert_eq!(
        lookup_builtin_std_effects("std::time::Instant::elapsed"),
        Some(vec![Effect::Clock])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::os::net::linux_ext::addr::SocketAddrExt::as_abstract_name"),
        Some(vec![Effect::Net])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::sync::LazyLock::force"),
        Some(vec![Effect::SharedState])
    );
    assert_eq!(
        lookup_builtin_std_effects("<std::sync::LazyLock<u8> as core::ops::Deref>::deref"),
        Some(vec![Effect::SharedState])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::sync::Barrier::wait"),
        Some(vec![Effect::SharedState])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::sync::Condvar::wait"),
        Some(vec![Effect::SharedState])
    );
    assert_eq!(
        lookup_builtin_std_effects("core::cell::RefCell::borrow_mut"),
        Some(vec![Effect::SharedState, Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("core::cell::RefCell::borrow"),
        Some(vec![Effect::SharedState, Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("core::result::Result::unwrap_err"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("core::result::Result::expect_err"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::panic::panic_any"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::panic::resume_unwind"),
        Some(vec![Effect::PanicRisk])
    );
    assert_eq!(
        lookup_builtin_std_effects("alloc::alloc::handle_alloc_error"),
        Some(vec![Effect::PanicRisk])
    );
    // User decision: println! / stdio stays pure (not Fs); thread::spawn is SharedState
    assert_eq!(
        lookup_builtin_std_effects("std::io::_print"),
        Some(vec![])
    );
    assert_eq!(
        lookup_builtin_std_effects("std::thread::spawn"),
        Some(vec![Effect::SharedState])
    );
    // Lifetime-qualified std trait impl
    assert_eq!(
        lookup_builtin_std_effects("<&'a std::fs::File as std::io::Read>::read"),
        Some(vec![Effect::Fs])
    );
    // Structured callee_crate prevents non-std crate from ever matching std builtins
    assert_eq!(
        lookup_builtin_std_effects_for_crate(Some("evil"), "std::fs::read"),
        None
    );

    // #7 rustc_private: block `<evil::X as rustc_driver::Callbacks>` spoofing & catch file_exists
    assert_eq!(
        lookup_rustc_private_effects("<evil::X as rustc_driver::Callbacks>::after_analysis"),
        None,
        "third-party type implementing rustc_driver::Callbacks must NOT inherit rustc_private privilege"
    );
    assert_eq!(
        lookup_rustc_private_effects_for_crate(
            Some("evil"),
            "<evil::X as rustc_driver::Callbacks>::after_analysis"
        ),
        None
    );
    assert_eq!(
        lookup_rustc_private_effects("rustc_span::source_map::FileLoader::file_exists"),
        Some(vec![Effect::Fs])
    );
    assert_eq!(
        lookup_rustc_private_effects(
            "<rustc_span::source_map::RealFileLoader as rustc_span::source_map::FileLoader>::file_exists"
        ),
        Some(vec![Effect::Fs])
    );
    assert_eq!(
        lookup_rustc_private_effects("<&'a rustc_span::Span as core::fmt::Debug>::fmt"),
        Some(vec![])
    );
}
