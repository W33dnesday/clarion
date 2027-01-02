use crate::{EffectMask, parse_def_path};
use clarion_schema::{
    EFFECT_KIND_TAGS, Effect, ModulePolicy, PanicRiskLevel, PolicyConfig, SCHEMA_VERSION, Severity,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyFinding {
    pub severity: Severity,
    pub code: String,
    pub effect: Effect,
    pub message: String,
}

#[inline]
fn norm_byte(b: u8) -> u8 {
    if b == b'-' { b'_' } else { b }
}

/// Compare two crate/module path strings treating `-` and `_` as equivalent,
/// with zero heap allocation and zero panics.
#[inline]
fn eq_norm_path(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    ab.iter()
        .zip(bb.iter())
        .all(|(&x, &y)| norm_byte(x) == norm_byte(y))
}

/// Normalize a module key into an owned canonical string (used only during cold
/// load/save validation and `CompiledPolicy::compile`).
fn normalize_module_key_owned(key: &str) -> String {
    let trimmed = key.trim().trim_matches(':');
    let mut out = String::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        out.push(norm_byte(b) as char);
    }
    out
}

/// Validate a `PolicyConfig` fail-closed.
///
/// Rejects foreign `schema_version`, unknown Effect kind tags, empty module keys,
/// duplicate normalized module keys (`"clarion-caps"` vs `"clarion_caps"`), and
/// contradictory same-module `allow`/`deny` entries.
pub fn validate_policy_config(cfg: &PolicyConfig) -> Result<(), String> {
    if cfg.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported policy schema_version = {}; expected {SCHEMA_VERSION}",
            cfg.schema_version
        ));
    }

    for tag in &cfg.defaults.deny {
        if !EFFECT_KIND_TAGS.contains(&tag.as_str()) {
            return Err(format!(
                "unknown Effect kind `{tag}` in [defaults].deny; expected one of {EFFECT_KIND_TAGS:?}"
            ));
        }
    }

    let mut seen_norm_keys: BTreeMap<String, &str> = BTreeMap::new();
    for (raw_key, mpol) in &cfg.modules {
        let norm_key = normalize_module_key_owned(raw_key);
        if norm_key.is_empty() {
            return Err("empty module path key in [modules]".to_string());
        }
        if let Some(prev) = seen_norm_keys.insert(norm_key.clone(), raw_key.as_str()) {
            return Err(format!(
                "duplicate module policy key `{raw_key}` conflicts with `{prev}` after `-`/`_` normalization"
            ));
        }

        let mut allow_mask = EffectMask::EMPTY;
        for tag in &mpol.allow {
            let bit = EffectMask::from_kind_tag(tag).ok_or_else(|| {
                format!(
                    "unknown Effect kind `{tag}` in [modules.\"{raw_key}\"].allow; expected one of {EFFECT_KIND_TAGS:?}"
                )
            })?;
            allow_mask.insert(bit);
        }

        for tag in &mpol.deny {
            let bit = EffectMask::from_kind_tag(tag).ok_or_else(|| {
                format!(
                    "unknown Effect kind `{tag}` in [modules.\"{raw_key}\"].deny; expected one of {EFFECT_KIND_TAGS:?}"
                )
            })?;
            if allow_mask.contains(bit) {
                return Err(format!(
                    "contradictory policy in [modules.\"{raw_key}\"]: `{tag}` appears in both `allow` and `deny`"
                ));
            }
        }
    }

    Ok(())
}

pub fn load_policy_config(path: &Path) -> Result<PolicyConfig, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let cfg: PolicyConfig = toml::from_str(&text)
        .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
    validate_policy_config(&cfg)?;
    Ok(cfg)
}

pub fn save_policy_config(path: &Path, cfg: &PolicyConfig) -> Result<(), String> {
    validate_policy_config(cfg)?;
    let text = toml::to_string_pretty(cfg)
        .map_err(|e| format!("failed to serialize clarion.policy.toml: {e}"))?;
    fs::write(path, text).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

/// Check whether `crate_name` is explicitly opted in to `rustc_private` rules
/// (normalizing Cargo `-` vs Rust `_` crate names, zero allocation, panic-free).
pub fn crate_allows_rustc_private(policy: &PolicyConfig, crate_name: &str) -> bool {
    policy
        .defaults
        .allow_rustc_private_crates
        .iter()
        .any(|allowed| eq_norm_path(allowed, crate_name))
}

/// Logical module path represented without heap allocation:
/// either `rest` alone, or `prefix` + `"::"` + `rest`.
#[derive(Clone, Copy)]
struct LogicalPath<'a> {
    prefix: Option<&'a str>,
    rest: &'a str,
}

impl<'a> LogicalPath<'a> {
    #[inline]
    fn from_def_path(crate_name: &'a str, def_path: &'a str) -> Self {
        let normalized = def_path.trim_start_matches("::");
        let candidate = if normalized.as_bytes().first() == Some(&b'<') {
            let parsed = parse_def_path(normalized);
            match parsed.self_ty {
                Some(self_ty) => {
                    let stripped = self_ty
                        .trim()
                        .trim_start_matches('&')
                        .trim_start_matches("mut ")
                        .trim_start_matches("*const ")
                        .trim_start_matches("*mut ")
                        .trim();
                    let before_generics = match stripped.split_once('<') {
                        Some((head, _)) => head,
                        None => stripped,
                    };
                    if has_crate_prefix(before_generics, crate_name) {
                        before_generics
                    } else {
                        return Self {
                            prefix: Some(crate_name),
                            rest: "",
                        };
                    }
                }
                None => normalized,
            }
        } else {
            normalized
        };

        if has_crate_prefix(candidate, crate_name) {
            Self {
                prefix: None,
                rest: candidate,
            }
        } else {
            Self {
                prefix: Some(crate_name),
                rest: candidate,
            }
        }
    }

    /// True iff `key` (already trimmed of leading/trailing `:`) matches a full
    /// `::`-delimited prefix of `self` under `-`/`_` normalization.
    /// Direct slice comparisons (no chained iterators, zero allocation, panic-free).
    #[inline]
    fn matches_module_prefix(&self, key: &str) -> bool {
        let kb = key.as_bytes();
        if kb.is_empty() {
            return false;
        }
        match self.prefix {
            None => match_norm_prefix_bytes(self.rest.as_bytes(), kb),
            Some(pref) => {
                let pb = pref.as_bytes();
                let rb = self.rest.as_bytes();
                if kb.len() <= pb.len() {
                    if !match_norm_prefix_bytes(pb, kb) {
                        return false;
                    }
                    // If key matched all of `pref`, it is always at a `::` or end boundary.
                    // If key was shorter than `pref`, `match_norm_prefix_bytes` already checked `::`.
                    true
                } else {
                    if rb.is_empty() {
                        return false;
                    }
                    // Key must start with `pref` + `"::"` + prefix of `rest`.
                    let Some(key_head) = kb.get(..pb.len()) else {
                        return false;
                    };
                    if !key_head
                        .iter()
                        .zip(pb.iter())
                        .all(|(&x, &y)| norm_byte(x) == norm_byte(y))
                    {
                        return false;
                    }
                    let sep_end = pb.len().saturating_add(2);
                    if kb.get(pb.len()..sep_end) != Some(b"::") {
                        return false;
                    }
                    match kb.get(sep_end..) {
                        Some(key_tail) => match_norm_prefix_bytes(rb, key_tail),
                        None => false,
                    }
                }
            }
        }
    }
}

#[inline]
fn match_norm_prefix_bytes(target: &[u8], key: &[u8]) -> bool {
    if key.len() > target.len() {
        return false;
    }
    let Some(head) = target.get(..key.len()) else {
        return false;
    };
    // Hardware-accelerated memcmp fast path (99%+ of rustc `def_path_str` values
    // already use `_` rather than `-`).
    if head != key
        && !head
            .iter()
            .zip(key.iter())
            .all(|(&x, &y)| norm_byte(x) == norm_byte(y))
    {
        return false;
    }
    match target.get(key.len()..) {
        None | Some([]) => true,
        Some(tail) => tail.starts_with(b"::"),
    }
}

#[inline]
fn has_crate_prefix(path: &str, crate_name: &str) -> bool {
    let first = match path.split_once("::") {
        Some((head, _)) => head,
        None => path,
    };
    !crate_name.is_empty() && eq_norm_path(first, crate_name)
}

#[inline]
fn tags_to_mask(tags: &[String]) -> EffectMask {
    let mut mask = EffectMask::EMPTY;
    for tag in tags {
        if let Some(bit) = EffectMask::from_kind_tag(tag) {
            mask.insert(bit);
        }
    }
    mask
}

#[inline]
fn emit_findings(
    def_path: &str,
    scope: &str,
    inferred_effects: &[Effect],
    effective_denied: EffectMask,
    mod_allow: EffectMask,
    effective_panic_risk: PanicRiskLevel,
) -> Vec<PolicyFinding> {
    let mut findings = Vec::new();
    for eff in inferred_effects {
        let bit = EffectMask::from_effect(eff);
        match eff {
            Effect::PanicRisk => {
                let is_error = effective_panic_risk == PanicRiskLevel::Deny
                    || effective_denied.contains(EffectMask::PANIC_RISK);
                let severity = if is_error {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                findings.push(PolicyFinding {
                    severity,
                    code: "CL030_PANIC_RISK".to_string(),
                    effect: eff.clone(),
                    message: format!(
                        "function `{def_path}` has unverified PanicRisk (policy `{scope}`: panic_risk = {})",
                        if is_error { "deny" } else { "warn" }
                    ),
                });
            }
            Effect::Unverified(callee) => {
                if effective_denied.contains(EffectMask::UNVERIFIED) {
                    findings.push(PolicyFinding {
                        severity: Severity::Error,
                        code: "CL050_UNVERIFIED_CAP".to_string(),
                        effect: eff.clone(),
                        message: format!(
                            "function `{def_path}` calls unverified external capability `{callee}`"
                        ),
                    });
                }
            }
            _ => {
                if effective_denied.contains(bit) {
                    findings.push(PolicyFinding {
                        severity: Severity::Error,
                        code: "CL040_EFFECT_MISMATCH".to_string(),
                        effect: eff.clone(),
                        message: format!(
                            "function `{def_path}` uses denied effect `{}` under policy `{scope}`",
                            eff.display_name()
                        ),
                    });
                } else if EffectMask::L2_ADVISORY.contains(bit) && !mod_allow.contains(bit) {
                    findings.push(PolicyFinding {
                        severity: Severity::Warning,
                        code: "CL041_L2_EFFECT_WARNING".to_string(),
                        effect: eff.clone(),
                        message: format!(
                            "function `{def_path}` uses L2 advisory effect `{}`",
                            eff.display_name()
                        ),
                    });
                }
            }
        }
    }
    findings
}

/// Pre-compiled policy table for bulk per-crate evaluation (e.g. `clarion-driver`).
///
/// Compiles all string tags into 16-bit masks once and stores rules in a flat
/// cache-friendly vector sorted by descending prefix length so the first match wins
/// immediately via the SIMD `memcmp` fast path.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    defaults_deny: EffectMask,
    default_panic_risk: PanicRiskLevel,
    allow_rustc_private: Vec<String>,
    /// Pre-normalized module rules sorted by descending `norm_key.len()` (longest match first).
    modules: Vec<CompiledModuleRule>,
}

#[derive(Debug, Clone)]
struct CompiledModuleRule {
    raw_key: String,
    norm_key: String,
    effective_denied: EffectMask,
    mod_allow: EffectMask,
    effective_panic_risk: PanicRiskLevel,
}

impl CompiledPolicy {
    pub fn compile(cfg: &PolicyConfig) -> Result<Self, String> {
        validate_policy_config(cfg)?;
        let defaults_deny = tags_to_mask(&cfg.defaults.deny);
        let default_panic_risk = cfg.defaults.panic_risk;
        let allow_rustc_private = cfg
            .defaults
            .allow_rustc_private_crates
            .iter()
            .map(|c| normalize_module_key_owned(c))
            .collect();

        let mut modules: Vec<CompiledModuleRule> = cfg
            .modules
            .iter()
            .map(|(raw_key, mp)| {
                let norm_key = normalize_module_key_owned(raw_key);
                let mod_allow = tags_to_mask(&mp.allow);
                let mod_deny = tags_to_mask(&mp.deny);
                CompiledModuleRule {
                    raw_key: raw_key.trim().trim_matches(':').to_string(),
                    norm_key,
                    effective_denied: defaults_deny.without(mod_allow).union(mod_deny),
                    mod_allow,
                    effective_panic_risk: mp.panic_risk.unwrap_or(default_panic_risk),
                }
            })
            .collect();

        modules.sort_unstable_by(|a, b| b.norm_key.len().cmp(&a.norm_key.len()));

        Ok(Self {
            defaults_deny,
            default_panic_risk,
            allow_rustc_private,
            modules,
        })
    }

    pub fn allows_rustc_private(&self, crate_name: &str) -> bool {
        self.allow_rustc_private
            .iter()
            .any(|allowed| eq_norm_path(allowed, crate_name))
    }

    /// Evaluate a function's effects against this compiled policy.
    /// Zero allocations when `inferred_effects` is empty or passes with 0 findings; panic-free.
    pub fn evaluate(
        &self,
        crate_name: &str,
        def_path: &str,
        inferred_effects: &[Effect],
    ) -> Vec<PolicyFinding> {
        if inferred_effects.is_empty() {
            return Vec::new();
        }
        let target = LogicalPath::from_def_path(crate_name, def_path);
        for rule in &self.modules {
            if target.matches_module_prefix(&rule.norm_key) {
                return emit_findings(
                    def_path,
                    &rule.raw_key,
                    inferred_effects,
                    rule.effective_denied,
                    rule.mod_allow,
                    rule.effective_panic_risk,
                );
            }
        }
        emit_findings(
            def_path,
            "defaults",
            inferred_effects,
            self.defaults_deny,
            EffectMask::EMPTY,
            self.default_panic_risk,
        )
    }
}

/// Evaluate a function's inferred effects against `clarion.policy.toml`.
///
/// Resolution order:
/// 1. Start from `[defaults]` (`deny` bitmask + `panic_risk` level).
/// 2. Find the **longest matching module prefix** in `[modules]` (normalizing `-`/`_`,
///    enforcing `::` segment boundaries, and handling `<SelfTy as Trait>::item` paths).
///    Longest-prefix replacement on top of `[defaults]` is intentionally fail-closed:
///    a tighter submodule (`allow = []`) never silently inherits parent allowances.
/// 3. Within the resolved module, compute `effective_denied = (defaults.deny \ allow) ∪ deny`
///    (explicit `deny` always overrides `allow`).
/// 4. Emit structured `PolicyFinding`s:
///    - `Effect::PanicRisk` -> `CL030_PANIC_RISK` (`Error` when `Deny`, `Warning` when `Warn`)
///    - `Effect::Unverified(_)` -> `CL050_UNVERIFIED_CAP` (`Error` when denied)
///    - Any other denied effect -> `CL040_EFFECT_MISMATCH` (`Error`)
///    - Non-denied L2 effects (`SharedState`, `Clock`, `Async`, `DynamicEffect`) not
///      explicitly listed in `allow` -> `CL041_L2_EFFECT_WARNING` (`Warning`).
///
/// Panic-free by construction and zero-allocation when a function produces 0 findings.
pub fn evaluate_function_policy(
    policy: &PolicyConfig,
    crate_name: &str,
    def_path: &str,
    inferred_effects: &[Effect],
) -> Vec<PolicyFinding> {
    if inferred_effects.is_empty() {
        return Vec::new();
    }

    let target = LogicalPath::from_def_path(crate_name, def_path);

    let mut matched: Option<(&str, &ModulePolicy, usize)> = None;
    for (mod_key, mod_policy) in &policy.modules {
        let trimmed = mod_key.trim().trim_matches(':');
        let key_len = trimmed.len();
        let best_len = match matched {
            Some((_, _, len)) => len,
            None => 0,
        };
        if key_len > best_len && target.matches_module_prefix(trimmed) {
            matched = Some((trimmed, mod_policy, key_len));
        }
    }

    let defaults_deny = tags_to_mask(&policy.defaults.deny);
    let (scope, mod_allow, effective_denied, effective_panic_risk) = match matched {
        Some((k, mp, _)) => {
            let allow = tags_to_mask(&mp.allow);
            let deny = tags_to_mask(&mp.deny);
            (
                k,
                allow,
                defaults_deny.without(allow).union(deny),
                mp.panic_risk.unwrap_or(policy.defaults.panic_risk),
            )
        }
        None => (
            "defaults",
            EffectMask::EMPTY,
            defaults_deny,
            policy.defaults.panic_risk,
        ),
    };

    emit_findings(
        def_path,
        scope,
        inferred_effects,
        effective_denied,
        mod_allow,
        effective_panic_risk,
    )
}
