use clarion_schema::{
    CrateOverlay, Effect, PanicRiskLevel, PolicyConfig, SCHEMA_VERSION, VerificationStatus,
    WorkspaceOverlayIndex,
};

#[test]
fn effect_roundtrips_process_ffi_async_and_dynamic() {
    assert_eq!(SCHEMA_VERSION, 2);
    for (tag, expected) in [
        ("Process", Effect::Process),
        ("Ffi", Effect::Ffi),
        ("Async", Effect::Async),
        ("DynamicEffect(std::io::Write)", Effect::DynamicEffect("std::io::Write".into())),
    ] {
        assert_eq!(Effect::from_tag(tag), Some(expected.clone()));
        assert_eq!(expected.display_name(), tag);
    }
}

#[test]
fn policy_config_rejects_unknown_fields_fail_closed() {
    let bad_toml = r#"
schema_version = 2
[defaults]
denys = ["Net"]
"#;
    assert!(toml::from_str::<PolicyConfig>(bad_toml).is_err());

    let valid_toml = r#"
schema_version = 2
[defaults]
deny = ["Unsafe", "Ffi", "Net", "Fs", "Process", "Env", "Unverified"]
panic_risk = "warn"
allow_rustc_private_crates = ["clarion-driver"]

[modules."clarion_caps"]
allow = []
panic_risk = "deny"
"#;
    let parsed: PolicyConfig = toml::from_str(valid_toml).unwrap();
    assert_eq!(parsed.defaults.panic_risk, PanicRiskLevel::Warn);
    assert_eq!(parsed.modules["clarion_caps"].panic_risk, Some(PanicRiskLevel::Deny));
}

#[test]
fn crate_overlay_and_verification_status_serialize_cleanly() {
    let ov = CrateOverlay::new("clarion_caps", "lib");
    let json = serde_json::to_string(&ov).unwrap();
    let back: CrateOverlay = serde_json::from_str(&json).unwrap();
    assert_eq!(back.crate_type, "lib");
    assert_eq!(VerificationStatus::default(), VerificationStatus::Potential);
    let _idx = WorkspaceOverlayIndex::new("/tmp/ws");
}

// ---- Hardening beyond the plan's three tests (Review Focus #3: never fail open) ----

#[test]
fn policy_config_rejects_unknown_effect_tags_and_unknown_module_fields() {
    // Typo in an Effect tag must not be silently ignored (it would un-deny `Net`).
    let typo_tag = r#"
schema_version = 2
[defaults]
deny = ["Nett"]
"#;
    let err = toml::from_str::<PolicyConfig>(typo_tag).unwrap_err().to_string();
    assert!(err.contains("Nett"), "error must name the bad tag: {err}");

    // Parameterised form is an Effect instance, not a policy kind; reject it too.
    let instance_tag = r#"
schema_version = 2
[modules."m"]
allow = ["Unverified(foo::bar)"]
"#;
    assert!(toml::from_str::<PolicyConfig>(instance_tag).is_err());

    let module_typo = r#"
schema_version = 2
[modules."m"]
alow = ["Fs"]
"#;
    assert!(toml::from_str::<PolicyConfig>(module_typo).is_err());

    let bad_level = r#"
schema_version = 2
[defaults]
panic_risk = "block"
"#;
    assert!(toml::from_str::<PolicyConfig>(bad_level).is_err());
}

#[test]
fn policy_config_rejects_panic_risk_in_allow_and_deny_lists() {
    for (label, doc) in [
        (
            "defaults.deny",
            "schema_version = 2\n[defaults]\ndeny = [\"PanicRisk\"]\n",
        ),
        (
            "modules.allow",
            "schema_version = 2\n[modules.\"m\"]\nallow = [\"PanicRisk\"]\n",
        ),
        (
            "modules.deny",
            "schema_version = 2\n[modules.\"m\"]\ndeny = [\"PanicRisk\"]\n",
        ),
    ] {
        let err = toml::from_str::<PolicyConfig>(doc)
            .expect_err(&format!("{label} must reject PanicRisk"))
            .to_string();
        assert!(
            err.contains("panic_risk"),
            "{label} error must direct users to `panic_risk`: {err}"
        );
    }

    assert!(!clarion_schema::POLICY_EFFECT_KIND_TAGS.contains(&"PanicRisk"));
    assert_eq!(clarion_schema::POLICY_EFFECT_KIND_TAGS.len(), 11);
}

#[test]
fn policy_config_rejects_foreign_schema_versions() {
    for v in ["1", "3"] {
        let text = format!("schema_version = {v}\n");
        let err = toml::from_str::<PolicyConfig>(&text).unwrap_err().to_string();
        assert!(err.contains("schema_version"), "{err}");
    }
    assert!(toml::from_str::<PolicyConfig>("[defaults]\n").is_err(), "schema_version is required");
}

#[test]
fn omitted_policy_sections_default_to_strict_not_empty() {
    // An omitted `deny` must mean "spec L1 defaults", never "deny nothing".
    let parsed: PolicyConfig = toml::from_str("schema_version = 2\n").unwrap();
    assert_eq!(parsed, PolicyConfig::strict_default());
    assert_eq!(
        parsed.defaults.deny,
        ["Unsafe", "Ffi", "Net", "Fs", "Process", "Env", "Unverified"]
    );
    assert_eq!(parsed.defaults.panic_risk, PanicRiskLevel::Warn);
    assert!(parsed.defaults.allow_rustc_private_crates.is_empty());
    assert!(parsed.modules.is_empty());

    let partial: PolicyConfig =
        toml::from_str("schema_version = 2\n[defaults]\npanic_risk = \"deny\"\n").unwrap();
    assert_eq!(partial.defaults.deny, PolicyConfig::strict_default().defaults.deny);
}

#[test]
fn effect_kind_tags_cover_every_variant_and_match_policy_vocabulary() {
    let all = [
        Effect::Fs,
        Effect::Net,
        Effect::Clock,
        Effect::Env,
        Effect::Process,
        Effect::SharedState,
        Effect::Unsafe,
        Effect::Ffi,
        Effect::PanicRisk,
        Effect::Async,
        Effect::DynamicEffect("dyn Fn()".into()),
        Effect::Unverified("ext::f".into()),
    ];
    let kinds: Vec<&str> = all.iter().map(Effect::kind_tag).collect();
    assert_eq!(kinds, clarion_schema::EFFECT_KIND_TAGS);
    for e in &all {
        assert_eq!(Effect::from_tag(&e.display_name()).as_ref(), Some(e));
    }
    // Bare parameterised kinds are policy vocabulary, not Effect instances.
    assert_eq!(Effect::from_tag("Unverified"), None);
    assert_eq!(Effect::from_tag("DynamicEffect"), None);
}

#[test]
fn verification_status_uses_internally_tagged_snake_case_json() {
    let s = VerificationStatus::SafeUnderPrecondition {
        tool: "range".into(),
        expr: "i < len".into(),
    };
    let v: serde_json::Value = serde_json::to_value(&s).unwrap();
    assert_eq!(v["status"], "safe_under_precondition");
    assert_eq!(v["expr"], "i < len");
    let back: VerificationStatus = serde_json::from_value(v).unwrap();
    assert_eq!(back, s);
    assert_eq!(
        serde_json::to_value(VerificationStatus::Potential).unwrap(),
        serde_json::json!({"status": "potential"})
    );
}
