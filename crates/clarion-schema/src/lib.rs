use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: u32 = 1;
pub const CLARION_DOC_PREFIX: &str = "__clarion_attr__:";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail")]
pub enum Effect {
    Fs,
    Net,
    Clock,
    Env,
    SharedState,
    Unsafe,
    PanicRisk,
    Async,
    DynamicEffect(String),
    Unverified(String),
}

impl Effect {
    pub fn display_name(&self) -> String {
        match self {
            Effect::Fs => "Fs".to_string(),
            Effect::Net => "Net".to_string(),
            Effect::Clock => "Clock".to_string(),
            Effect::Env => "Env".to_string(),
            Effect::SharedState => "SharedState".to_string(),
            Effect::Unsafe => "Unsafe".to_string(),
            Effect::PanicRisk => "PanicRisk".to_string(),
            Effect::Async => "Async".to_string(),
            Effect::DynamicEffect(t) => format!("DynamicEffect({t})"),
            Effect::Unverified(p) => format!("Unverified({p})"),
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag.trim() {
            "Fs" => Some(Effect::Fs),
            "Net" => Some(Effect::Net),
            "Clock" => Some(Effect::Clock),
            "Env" => Some(Effect::Env),
            "SharedState" => Some(Effect::SharedState),
            "Unsafe" => Some(Effect::Unsafe),
            "PanicRisk" => Some(Effect::PanicRisk),
            "Async" => Some(Effect::Async),
            other if other.starts_with("DynamicEffect(") && other.ends_with(')') => {
                let inner = &other["DynamicEffect(".len()..other.len() - 1];
                Some(Effect::DynamicEffect(inner.to_string()))
            }
            other if other.starts_with("Unverified(") && other.ends_with(')') => {
                let inner = &other["Unverified(".len()..other.len() - 1];
                Some(Effect::Unverified(inner.to_string()))
            }
            _ => None,
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticOverlay {
    pub schema_version: u32,
    pub crate_name: String,
    pub files: BTreeMap<String, FileOverlay>,
    pub diagnostics: Vec<Diagnostic>,
}

impl SemanticOverlay {
    pub fn new(crate_name: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            crate_name: crate_name.into(),
            files: BTreeMap::new(),
            diagnostics: Vec::new(),
        }
    }
}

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
    pub is_guarded: bool,
    pub is_verified_core: bool,
    pub lock_id: Option<String>,
    pub canonical_hir_sha256: String,
    pub signature_preview: String,
    pub declared_effects: Option<Vec<Effect>>,
    pub inferred_effects: Vec<Effect>,
    pub effect_mismatch: bool,
    pub params: Vec<ParamOverlay>,
    pub panic_sites: Vec<PanicSite>,
    pub drop_sites: Vec<DropSite>,
    pub macro_audits: Vec<MacroAudit>,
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
    pub kind: String,
    pub detail: String,
    pub from_macro: Option<String>,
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

/// Embedded annotation payload produced by `clarion-marks` inside a `#[doc = "__clarion_attr__:..."]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClarionAttrPayload {
    pub kind: String, // "guarded", "lock", "verified_core"
    #[serde(default)]
    pub with: Vec<String>,
    #[serde(default)]
    pub lock: Option<String>,
}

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
    #[serde(default)]
    pub approved_path_deps: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestHashes {
    pub cargo_toml_sha256: String,
    pub cargo_lock_sha256: String,
    pub cargo_config_sha256: String,
    pub rust_toolchain_sha256: String,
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

/// `clarion.locks.toml` schema (Stage 0 `@lock`).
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
