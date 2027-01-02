use serde::de::{Deserializer, Error as _};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Version of every Clarion data / policy / lock contract emitted by this build.
pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail")]
pub enum Effect {
    Fs,
    Net,
    Clock,
    Env,
    /// v1.2: split out of `Env` (`std::process::*`).
    Process,
    SharedState,
    Unsafe,
    /// v1.2: explicit foreign-function boundary (`extern "C"` calls).
    Ffi,
    PanicRisk,
    Async,
    /// `dyn Trait` / fn-pointer black boxes that static analysis cannot see through.
    DynamicEffect(String),
    Unverified(String),
}

/// Every `Effect` variant's kind tag, in declaration order.
pub const EFFECT_KIND_TAGS: [&str; 12] = [
    "Fs",
    "Net",
    "Clock",
    "Env",
    "Process",
    "SharedState",
    "Unsafe",
    "Ffi",
    "PanicRisk",
    "Async",
    "DynamicEffect",
    "Unverified",
];

/// Policy `allow` / `deny` vocabulary: every `Effect` kind tag EXCEPT `"PanicRisk"`.
///
/// `PanicRisk` has its own dedicated `panic_risk = "warn" | "deny"` switch so there is
/// never a second overlapping knob that can contradict or silently fail to suppress it.
pub const POLICY_EFFECT_KIND_TAGS: [&str; 11] = [
    "Fs",
    "Net",
    "Clock",
    "Env",
    "Process",
    "SharedState",
    "Unsafe",
    "Ffi",
    "Async",
    "DynamicEffect",
    "Unverified",
];

impl Effect {
    /// The variant name without payload, i.e. the policy-level kind tag.
    pub fn kind_tag(&self) -> &'static str {
        match self {
            Effect::Fs => "Fs",
            Effect::Net => "Net",
            Effect::Clock => "Clock",
            Effect::Env => "Env",
            Effect::Process => "Process",
            Effect::SharedState => "SharedState",
            Effect::Unsafe => "Unsafe",
            Effect::Ffi => "Ffi",
            Effect::PanicRisk => "PanicRisk",
            Effect::Async => "Async",
            Effect::DynamicEffect(_) => "DynamicEffect",
            Effect::Unverified(_) => "Unverified",
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            Effect::DynamicEffect(t) => format!("DynamicEffect({t})"),
            Effect::Unverified(p) => format!("Unverified({p})"),
            other => other.kind_tag().to_string(),
        }
    }

    /// Inverse of [`Effect::display_name`]. Parameterised kinds require their payload.
    pub fn from_tag(tag: &str) -> Option<Self> {
        let tag = tag.trim();
        if let Some(inner) = strip_call(tag, "DynamicEffect") {
            return Some(Effect::DynamicEffect(inner.to_string()));
        }
        if let Some(inner) = strip_call(tag, "Unverified") {
            return Some(Effect::Unverified(inner.to_string()));
        }
        Some(match tag {
            "Fs" => Effect::Fs,
            "Net" => Effect::Net,
            "Clock" => Effect::Clock,
            "Env" => Effect::Env,
            "Process" => Effect::Process,
            "SharedState" => Effect::SharedState,
            "Unsafe" => Effect::Unsafe,
            "Ffi" => Effect::Ffi,
            "PanicRisk" => Effect::PanicRisk,
            "Async" => Effect::Async,
            _ => return None,
        })
    }
}

fn strip_call<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    tag.strip_prefix(name)?.strip_prefix('(')?.strip_suffix(')')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnershipKind {
    Copy,
    Read,
    SharedMut,
    Mutate,
    Take,
}

impl OwnershipKind {
    pub fn clarion_prefix(&self) -> &'static str {
        match self {
            OwnershipKind::Copy => "",
            OwnershipKind::Read => "read ",
            OwnershipKind::SharedMut => "shared_mut ",
            OwnershipKind::Mutate => "mutate ",
            OwnershipKind::Take => "take ",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanRange {
    pub file: String,
    pub byte_start: u32,
    pub byte_end: u32,
    pub line_start: usize,
    pub col_start: usize,
    pub line_end: usize,
    pub col_end: usize,
}

// ---------------------------------------------------------------------------
// Stage 0 overlays: `target/clarion/overlays/<crate>.json` + `target/clarion/index.json`
// ---------------------------------------------------------------------------

/// `target/clarion/index.json`: written once by `clarion-cli` after Cargo exits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceOverlayIndex {
    pub schema_version: u32,
    pub workspace_root: String,
    /// crate_name -> `overlays/<crate_name>.json`
    pub crates: BTreeMap<String, String>,
}

impl WorkspaceOverlayIndex {
    pub fn new(workspace_root: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            workspace_root: workspace_root.into(),
            crates: BTreeMap::new(),
        }
    }
}

/// Per-crate Stage 0 analysis result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrateOverlay {
    pub schema_version: u32,
    pub crate_name: String,
    /// `lib` | `bin` | `proc-macro` | ...
    pub crate_type: String,
    pub files: BTreeMap<String, FileOverlay>,
    pub diagnostics: Vec<Diagnostic>,
}

impl CrateOverlay {
    pub fn new(crate_name: impl Into<String>, crate_type: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            crate_name: crate_name.into(),
            crate_type: crate_type.into(),
            files: BTreeMap::new(),
            diagnostics: Vec::new(),
        }
    }
}

/// Transitional name kept only until the driver/CLI switch to per-crate overlays (plan Task 4/5).
pub type SemanticOverlay = CrateOverlay;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOverlay {
    pub structs: Vec<StructOverlay>,
    pub functions: Vec<FunctionOverlay>,
    pub macro_audits: Vec<MacroAudit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructOverlay {
    pub def_path: String,
    pub name: String,
    pub span: SpanRange,
    pub is_freeze: bool,
    pub fields: Vec<FieldOverlay>,
    pub macro_audits: Vec<MacroAudit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldOverlay {
    pub name: String,
    pub span: SpanRange,
    pub ty_display: String,
    pub ownership: OwnershipKind,
    pub is_freeze: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionOverlay {
    pub def_path: String,
    pub name: String,
    pub span: SpanRange,
    pub lock_id: Option<String>,
    pub canonical_hir_sha256: String,
    pub signature_preview: String,
    pub inferred_effects: Vec<Effect>,
    pub effect_mismatch: bool,
    /// True when `inferred_effects` violate the module's `clarion.policy.toml` verdict.
    pub policy_violation: bool,
    /// `clarion.caps.lock` overrides that suppressed effects for this function (audit trail).
    pub cap_overrides_used: Vec<CapOverrideRef>,
    pub params: Vec<ParamOverlay>,
    pub panic_sites: Vec<PanicSite>,
    pub drop_sites: Vec<DropSite>,
    pub macro_audits: Vec<MacroAudit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapOverrideRef {
    pub def_path: String,
    /// `name@version` of the crate whose override was applied.
    pub crate_key: String,
    pub auditor: Option<String>,
    pub suppressed_effects: Vec<Effect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamOverlay {
    pub name: String,
    pub span: SpanRange,
    pub ty_display: String,
    pub ownership: OwnershipKind,
    pub is_freeze: bool,
    pub note: Option<String>,
    pub drop_effects: Vec<Effect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanicSite {
    pub span: SpanRange,
    /// `bounds_check` | `div_by_zero` | `overflow` | `panicking_call`
    pub kind: String,
    pub detail: String,
    pub from_macro: Option<String>,
    /// Stage 0.8 verdict.
    pub verification: VerificationStatus,
    pub range_hint: Option<String>,
}

/// Stage 0.8 verdict for a single `PanicSite`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VerificationStatus {
    #[default]
    Potential,
    ConfirmedCounterexample { tool: String, repro: String },
    ProvenSafe { tool: String },
    SafeUnderPrecondition { tool: String, expr: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropSite {
    pub span: SpanRange,
    pub var_name: Option<String>,
    pub type_name: String,
    pub drop_def_path: String,
    pub effects: Vec<Effect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroAudit {
    pub call_site_span: SpanRange,
    pub macro_name: String,
    pub expanded_effects: Vec<Effect>,
    pub detail: String,
    /// Deterministic size fact of the expansion (no natural-language summary).
    pub expanded_lines: usize,
    /// def_paths of effectful callees reached from the expansion.
    pub triggered_callees: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: String,
    pub message: String,
    pub span: Option<SpanRange>,
}

// ---------------------------------------------------------------------------
// `clarion.policy.toml`: zero-intrusion external policy (spec §4.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanicRiskLevel {
    Warn,
    Deny,
}

/// Parsed `clarion.policy.toml`. Every level rejects unknown keys, foreign
/// schema versions and unknown effect kinds: a typo must fail closed, never widen access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(deserialize_with = "de_current_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub defaults: PolicyDefaults,
    #[serde(default)]
    pub modules: BTreeMap<String, ModulePolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicyDefaults {
    #[serde(deserialize_with = "de_effect_kinds")]
    pub deny: Vec<String>,
    pub panic_risk: PanicRiskLevel,
    pub allow_rustc_private_crates: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ModulePolicy {
    #[serde(deserialize_with = "de_effect_kinds")]
    pub allow: Vec<String>,
    #[serde(deserialize_with = "de_effect_kinds")]
    pub deny: Vec<String>,
    pub panic_risk: Option<PanicRiskLevel>,
}

/// Spec §4.2 L1 hard-deny set.
const L1_DENY: [&str; 7] = ["Unsafe", "Ffi", "Net", "Fs", "Process", "Env", "Unverified"];

impl Default for PolicyDefaults {
    /// Omitted keys mean "strict", never "empty".
    fn default() -> Self {
        Self {
            deny: L1_DENY.iter().map(|s| s.to_string()).collect(),
            panic_risk: PanicRiskLevel::Warn,
            allow_rustc_private_crates: Vec::new(),
        }
    }
}

impl PolicyConfig {
    /// Spec §4.2 default: L1 capabilities hard-denied workspace-wide, `PanicRisk` warns.
    pub fn strict_default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            defaults: PolicyDefaults::default(),
            modules: BTreeMap::new(),
        }
    }
}

fn de_current_schema_version<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let v = u32::deserialize(d)?;
    if v == SCHEMA_VERSION {
        Ok(v)
    } else {
        Err(D::Error::custom(format!(
            "unsupported schema_version = {v}; this Clarion reads schema_version = {SCHEMA_VERSION}"
        )))
    }
}

fn de_effect_kinds<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let tags = Vec::<String>::deserialize(d)?;
    for tag in &tags {
        if tag == "PanicRisk" {
            return Err(D::Error::custom(
                "`PanicRisk` cannot be used in `allow`/`deny` lists; configure it via `panic_risk = \"warn\" | \"deny\"` instead",
            ));
        }
        if !POLICY_EFFECT_KIND_TAGS.contains(&tag.as_str()) {
            return Err(D::Error::custom(format!(
                "unknown Effect kind `{tag}`; expected one of {POLICY_EFFECT_KIND_TAGS:?}"
            )));
        }
    }
    Ok(tags)
}

// ---------------------------------------------------------------------------
// Lock files
// ---------------------------------------------------------------------------

/// `clarion.policy.lock` schema (Stage -1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLock {
    pub schema_version: u32,
    pub mode: String,
    pub manifests: ManifestHashes,
    #[serde(default)]
    pub approved_build_scripts: BTreeMap<String, ApprovedBuildScript>,
    #[serde(default)]
    pub approved_proc_macros: BTreeMap<String, ApprovedProcMacro>,
    /// dependency key -> directory relative to the project root (`/`-separated, lexically normalised).
    #[serde(default)]
    pub approved_path_deps: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestHashes {
    pub cargo_toml_sha256: String,
    pub cargo_lock_sha256: String,
    pub cargo_config_sha256: String,
    pub rust_toolchain_sha256: String,
    /// SHA-256 of `clarion.policy.toml` (`"none"` when absent).
    pub policy_toml_sha256: String,
    /// Project-relative member `Cargo.toml` path -> SHA-256 (root manifest excluded).
    pub member_cargo_tomls: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedBuildScript {
    pub build_rs_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedProcMacro {
    pub crate_sha256: String,
    #[serde(default)]
    pub trusted_internal: bool,
    #[serde(default)]
    pub audit_post_expansion: bool,
}

/// `clarion.locks.toml` schema (core-function contract locks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocksManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub locks: BTreeMap<String, ContractLockEntry>,
}

impl Default for LocksManifest {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            locks: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractLockEntry {
    pub def_path: String,
    pub canonical_hir_sha256: String,
    #[serde(default)]
    pub declared_effects: Vec<String>,
    pub signature_preview: String,
}

/// `clarion.caps.lock` schema (Capability Ledger).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsLock {
    pub schema_version: u32,
    #[serde(rename = "crate", default)]
    pub crates: Vec<CrateCapEntry>,
}

impl Default for CapsLock {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            crates: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrateCapEntry {
    pub name: String,
    pub version: String,
    pub checksum: String,
    pub default_tier: String,
    #[serde(default)]
    pub overrides: BTreeMap<String, CapOverride>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapOverride {
    pub tier: String,
    #[serde(default)]
    pub panic_free: bool,
    #[serde(default)]
    pub effects: Vec<String>,
    #[serde(default)]
    pub auditor: Option<String>,
    #[serde(default)]
    pub audit_date: Option<String>,
}

/// User-level dependency capability cache entry (`~/.cache/clarion/dep-caps/<key>.json`).
/// Keyed by `(name, version, checksum, rustc_version_hash)` — never by name alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepCrateCapsSummary {
    pub schema_version: u32,
    pub crate_name: String,
    pub version: String,
    pub checksum: String,
    pub rustc_version_hash: String,
    pub public_fn_effects: BTreeMap<String, Vec<Effect>>,
    pub crate_union_effects: Vec<Effect>,
}
