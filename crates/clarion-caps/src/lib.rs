pub mod policy;
pub mod rustc_private;

pub use policy::{
    CompiledPolicy, PolicyFinding, crate_allows_rustc_private, evaluate_function_policy,
    load_policy_config, save_policy_config, validate_policy_config,
};
pub use rustc_private::lookup_rustc_private_effects;

use clarion_schema::{CapsLock, CrateCapEntry, Effect, SCHEMA_VERSION};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Compact 12-bit mask mirroring the declaration order of [`Effect`] / `EFFECT_KIND_TAGS`.
/// Enables zero-allocation set arithmetic and canonical sorted `Vec<Effect>` emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EffectMask(u16);

impl EffectMask {
    pub(crate) const EMPTY: Self = Self(0);
    pub(crate) const FS: u16 = 1 << 0;
    pub(crate) const NET: u16 = 1 << 1;
    pub(crate) const CLOCK: u16 = 1 << 2;
    pub(crate) const ENV: u16 = 1 << 3;
    pub(crate) const PROCESS: u16 = 1 << 4;
    pub(crate) const SHARED_STATE: u16 = 1 << 5;
    pub(crate) const UNSAFE: u16 = 1 << 6;
    pub(crate) const FFI: u16 = 1 << 7;
    pub(crate) const PANIC_RISK: u16 = 1 << 8;
    pub(crate) const ASYNC: u16 = 1 << 9;
    pub(crate) const DYNAMIC_EFFECT: u16 = 1 << 10;
    pub(crate) const UNVERIFIED: u16 = 1 << 11;

    /// Spec §4.2 L2 advisory effects (non-PanicRisk) that warn unless allowed or denied.
    pub(crate) const L2_ADVISORY: Self =
        Self(Self::CLOCK | Self::SHARED_STATE | Self::ASYNC | Self::DYNAMIC_EFFECT);

    #[inline]
    pub(crate) fn insert(&mut self, bits: u16) {
        self.0 |= bits;
    }

    #[inline]
    pub(crate) fn contains(self, bits: u16) -> bool {
        (self.0 & bits) != 0
    }

    #[inline]
    pub(crate) fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub(crate) fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[inline]
    pub(crate) fn from_kind_tag(tag: &str) -> Option<u16> {
        Some(match tag {
            "Fs" => Self::FS,
            "Net" => Self::NET,
            "Clock" => Self::CLOCK,
            "Env" => Self::ENV,
            "Process" => Self::PROCESS,
            "SharedState" => Self::SHARED_STATE,
            "Unsafe" => Self::UNSAFE,
            "Ffi" => Self::FFI,
            "PanicRisk" => Self::PANIC_RISK,
            "Async" => Self::ASYNC,
            "DynamicEffect" => Self::DYNAMIC_EFFECT,
            "Unverified" => Self::UNVERIFIED,
            _ => return None,
        })
    }

    #[inline]
    pub(crate) fn from_effect(eff: &Effect) -> u16 {
        match eff {
            Effect::Fs => Self::FS,
            Effect::Net => Self::NET,
            Effect::Clock => Self::CLOCK,
            Effect::Env => Self::ENV,
            Effect::Process => Self::PROCESS,
            Effect::SharedState => Self::SHARED_STATE,
            Effect::Unsafe => Self::UNSAFE,
            Effect::Ffi => Self::FFI,
            Effect::PanicRisk => Self::PANIC_RISK,
            Effect::Async => Self::ASYNC,
            Effect::DynamicEffect(_) => Self::DYNAMIC_EFFECT,
            Effect::Unverified(_) => Self::UNVERIFIED,
        }
    }

    /// Materialize non-parameterized effects in canonical `Effect` declaration order.
    /// Allocates NOTHING when `self == EMPTY`.
    #[inline]
    pub(crate) fn to_vec(self) -> Vec<Effect> {
        if self.0 == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.0.count_ones() as usize);
        if self.contains(Self::FS) {
            out.push(Effect::Fs);
        }
        if self.contains(Self::NET) {
            out.push(Effect::Net);
        }
        if self.contains(Self::CLOCK) {
            out.push(Effect::Clock);
        }
        if self.contains(Self::ENV) {
            out.push(Effect::Env);
        }
        if self.contains(Self::PROCESS) {
            out.push(Effect::Process);
        }
        if self.contains(Self::SHARED_STATE) {
            out.push(Effect::SharedState);
        }
        if self.contains(Self::UNSAFE) {
            out.push(Effect::Unsafe);
        }
        if self.contains(Self::FFI) {
            out.push(Effect::Ffi);
        }
        if self.contains(Self::PANIC_RISK) {
            out.push(Effect::PanicRisk);
        }
        if self.contains(Self::ASYNC) {
            out.push(Effect::Async);
        }
        out
    }
}

/// Zero-allocation parsed view of a trait-qualified `rustc` `def_path_str` (`<SelfTy as Trait>::item`).
pub(crate) struct ParsedDefPath<'a> {
    pub(crate) self_ty: Option<&'a str>,
    pub(crate) trait_path: Option<&'a str>,
    pub(crate) last_segment: &'a str,
}

/// Parse a `rustc` `def_path_str` without allocating or panicking.
/// Handles nested angle brackets inside `<SelfTy<T> as Trait<U>>::item`.
pub(crate) fn parse_def_path(def_path: &str) -> ParsedDefPath<'_> {
    let normalized = def_path.trim_start_matches("::");
    let last_segment = match normalized.rsplit_once("::") {
        Some((_, tail)) => tail,
        None => normalized,
    };

    let Some(after_open) = normalized.strip_prefix('<') else {
        return ParsedDefPath {
            self_ty: None,
            trait_path: None,
            last_segment,
        };
    };

    // Find matching `>` at depth 0, and top-level `" as "` inside `<...>`.
    let bytes = after_open.as_bytes();
    let mut depth: usize = 1;
    let mut close_idx: Option<usize> = None;
    let mut as_idx: Option<usize> = None;
    let mut idx: usize = 0;

    while let Some(&b) = bytes.get(idx) {
        match b {
            b'<' => depth = depth.saturating_add(1),
            b'>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_idx = Some(idx);
                    break;
                }
            }
            b' ' if depth == 1 && as_idx.is_none() => {
                if after_open
                    .get(idx..)
                    .is_some_and(|tail| tail.starts_with(" as "))
                {
                    as_idx = Some(idx);
                }
            }
            _ => {}
        }
        idx = idx.saturating_add(1);
    }

    let Some(end) = close_idx else {
        return ParsedDefPath {
            self_ty: None,
            trait_path: None,
            last_segment,
        };
    };
    let Some(inner) = after_open.get(..end) else {
        return ParsedDefPath {
            self_ty: None,
            trait_path: None,
            last_segment,
        };
    };

    match as_idx {
        Some(split) => {
            let self_ty = inner.get(..split).map(str::trim);
            let trait_path = inner.get(split.saturating_add(4)..).map(str::trim);
            ParsedDefPath {
                self_ty,
                trait_path,
                last_segment,
            }
        }
        None => ParsedDefPath {
            self_ty: Some(inner.trim()),
            trait_path: None,
            last_segment,
        },
    }
}

#[inline]
fn is_primitive_or_builtin_self_ty(self_ty: &str) -> bool {
    let s = self_ty
        .trim()
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim_start_matches("*const ")
        .trim_start_matches("*mut ")
        .trim();
    if s.starts_with('[')
        || s.starts_with('(')
        || s.starts_with("fn(")
        || s.starts_with("unsafe fn(")
        || s.starts_with("extern ")
        || s == "!"
    {
        return true;
    }
    if s.starts_with("core::")
        || s.starts_with("alloc::")
        || s.starts_with("std::")
        || s.starts_with("libc::")
    {
        return true;
    }
    matches!(
        s,
        "bool"
            | "char"
            | "str"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "f16"
            | "f32"
            | "f64"
            | "f128"
    )
}

#[inline]
fn is_std_family_root(root: &str) -> bool {
    matches!(root, "core" | "alloc" | "std" | "libc")
}

#[inline]
fn is_ops_index_tail(after_ops: &str, last_segment: &str) -> bool {
    (last_segment == "index"
        && (after_ops.starts_with("Index<")
            || after_ops.starts_with("Index::")
            || after_ops == "Index"
            || after_ops.starts_with("index::Index<")
            || after_ops.starts_with("index::Index::")
            || after_ops == "index::Index"))
        || (last_segment == "index_mut"
            && (after_ops.starts_with("IndexMut<")
                || after_ops.starts_with("IndexMut::")
                || after_ops == "IndexMut"
                || after_ops.starts_with("index::IndexMut<")
                || after_ops.starts_with("index::IndexMut::")
                || after_ops == "index::IndexMut"))
}

#[inline]
fn split_root_and_rest(path: &str) -> (&str, &str) {
    match path.split_once("::") {
        Some((root, rest)) => (root, rest),
        None => (path, ""),
    }
}

/// Classify an already-split `(root, rest)` std/core/alloc/libc path into `EffectMask` bits.
/// Panic-free and zero-allocation (avoids re-scanning `root` after prefix dispatch).
#[inline]
fn classify_std_root_and_rest(
    root: &str,
    rest: &str,
    last_segment: &str,
    mask: &mut EffectMask,
) {
    let (second, after_second) = split_root_and_rest(rest);

    match root {
        "libc" => {
            mask.insert(EffectMask::FFI);
        }
        "core" => match second {
            "panicking" => mask.insert(EffectMask::PANIC_RISK),
            "ffi" => mask.insert(EffectMask::FFI),
            "cell" => mask.insert(EffectMask::SHARED_STATE),
            "sync" => {
                if after_second.starts_with("atomic::") {
                    mask.insert(EffectMask::SHARED_STATE);
                }
            }
            "ops" => {
                if is_ops_index_tail(after_second, last_segment) {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
            _ => {}
        },
        "alloc" => match second {
            "ffi" => {
                if after_second.starts_with("CString::")
                    || after_second.starts_with("c_str::")
                {
                    mask.insert(EffectMask::FFI);
                }
            }
            "raw_vec" => {
                if after_second.starts_with("handle_error") {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
            _ => {}
        },
        "std" => match second {
            "fs" => mask.insert(EffectMask::FS),
            "net" => mask.insert(EffectMask::NET),
            "env" => mask.insert(EffectMask::ENV),
            "process" => mask.insert(EffectMask::PROCESS),
            "panicking" => mask.insert(EffectMask::PANIC_RISK),
            "ops" => {
                if is_ops_index_tail(after_second, last_segment) {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
            "cell" => mask.insert(EffectMask::SHARED_STATE),
            "rt" => {
                if after_second.starts_with("begin_panic") {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
            "sys" => {
                let (third, _) = split_root_and_rest(after_second);
                match third {
                    "fs" => mask.insert(EffectMask::FS),
                    "net" => mask.insert(EffectMask::NET),
                    "env" => mask.insert(EffectMask::ENV),
                    "process" => mask.insert(EffectMask::PROCESS),
                    _ => {}
                }
            }
            "os" => {
                let (os_sub, os_rest) = split_root_and_rest(after_second);
                if os_sub == "fd" {
                    mask.insert(EffectMask::FS);
                } else if matches!(os_sub, "unix" | "linux" | "darwin" | "windows" | "wasi") {
                    let (cap, _) = split_root_and_rest(os_rest);
                    match cap {
                        "fs" | "io" => mask.insert(EffectMask::FS),
                        "net" => mask.insert(EffectMask::NET),
                        "process" => mask.insert(EffectMask::PROCESS),
                        "ffi" => mask.insert(EffectMask::FFI),
                        _ => {}
                    }
                }
            }
            "io" => {
                if after_second == "pipe"
                    || after_second.starts_with("pipe::")
                    || after_second.starts_with("PipeReader::")
                    || after_second.starts_with("PipeWriter::")
                {
                    mask.insert(EffectMask::FS);
                }
            }
            "path" => {
                if after_second.starts_with("Path::")
                    && matches!(
                        last_segment,
                        "exists"
                            | "try_exists"
                            | "is_file"
                            | "is_dir"
                            | "is_symlink"
                            | "metadata"
                            | "symlink_metadata"
                            | "canonicalize"
                            | "read_link"
                            | "read_dir"
                    )
                {
                    mask.insert(EffectMask::FS);
                }
            }
            "time" => {
                if after_second.starts_with("SystemTime::now")
                    || after_second.starts_with("Instant::now")
                {
                    mask.insert(EffectMask::CLOCK);
                }
            }
            "thread" => {
                if after_second.starts_with("sleep") {
                    mask.insert(EffectMask::CLOCK);
                } else if after_second.starts_with("LocalKey::") {
                    mask.insert(EffectMask::SHARED_STATE);
                }
            }
            "sync" => {
                let (third, _) = split_root_and_rest(after_second);
                if matches!(
                    third,
                    "atomic"
                        | "mutex"
                        | "Mutex"
                        | "rwlock"
                        | "RwLock"
                        | "once_lock"
                        | "OnceLock"
                        | "once"
                        | "Once"
                        | "mpsc"
                ) {
                    mask.insert(EffectMask::SHARED_STATE);
                }
            }
            "ffi" => {
                // C-ABI FFI primitives carry `Ffi`; ordinary Rust `OsStr`/`OsString` stays pure.
                if after_second.starts_with("CStr::")
                    || after_second.starts_with("CString::")
                    || after_second.starts_with("c_str::")
                {
                    mask.insert(EffectMask::FFI);
                }
            }
            _ => {}
        },
        _ => {}
    }
}

#[inline]
fn classify_std_path(path: &str, last_segment: &str, mask: &mut EffectMask) {
    let (root, rest) = split_root_and_rest(path);
    classify_std_root_and_rest(root, rest, last_segment, mask);
}

#[inline]
fn is_panicking_tail_method(last_segment: &str) -> bool {
    matches!(
        last_segment,
        "unwrap"
            | "expect"
            | "unwrap_failed"
            | "expect_failed"
            | "slice_index_fail"
            | "slice_start_index_len_fail"
            | "slice_end_index_len_fail"
            | "slice_index_order_fail"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapLookup {
    Known(Vec<Effect>),
    Unverified(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsCheckReport {
    pub mismatches: Vec<String>,
    pub unverified_crates: Vec<String>,
    pub ok: bool,
}

/// Built-in authoritative capability baseline for `core` / `alloc` / `std` / `libc`.
///
/// Splits `Effect::Process` from `Effect::Env`, tags `libc::` and C-FFI `core::ffi::`
/// boundaries with `Effect::Ffi`, handles trait-qualified `<SelfTy as Trait>::item`
/// paths cleanly without confusing user trait impls for std, and runs zero-allocation
/// for pure calls. Panic-free by construction (safe under `panic_risk = "deny"`).
pub fn lookup_builtin_std_effects(def_path: &str) -> Option<Vec<Effect>> {
    let normalized = def_path.trim_start_matches("::");
    let first_byte = *normalized.as_bytes().first()?;

    // Fast path for non-trait-qualified paths: strip exact crate prefix once
    // without re-splitting root, and skip reverse `::` scan unless the tail byte
    // can actually match a panicking / Path / Index method name.
    if first_byte != b'<' {
        let (root, rest) = match first_byte {
            b'c' => {
                if let Some(r) = normalized.strip_prefix("core::") {
                    ("core", r)
                } else if normalized == "core" {
                    ("core", "")
                } else {
                    return None;
                }
            }
            b'a' => {
                if let Some(r) = normalized.strip_prefix("alloc::") {
                    ("alloc", r)
                } else if normalized == "alloc" {
                    ("alloc", "")
                } else {
                    return None;
                }
            }
            b's' => {
                if let Some(r) = normalized.strip_prefix("std::") {
                    ("std", r)
                } else if normalized == "std" {
                    ("std", "")
                } else {
                    return None;
                }
            }
            b'l' => {
                if normalized.starts_with("libc::") || normalized == "libc" {
                    return Some(vec![Effect::Ffi]);
                } else {
                    return None;
                }
            }
            _ => return None,
        };

        let last_b = rest.as_bytes().last().copied().unwrap_or(0);
        let need_tail = matches!(
            last_b,
            b'p' | b't' | b'd' | b'l' | b'x' | b's' | b'e' | b'r' | b'k' | b'a'
        );
        let last_segment = if need_tail {
            match rest.rsplit_once("::") {
                Some((_, tail)) => tail,
                None => rest,
            }
        } else {
            ""
        };

        let mut mask = EffectMask::EMPTY;
        classify_std_root_and_rest(root, rest, last_segment, &mut mask);
        if !last_segment.is_empty() && is_panicking_tail_method(last_segment) {
            mask.insert(EffectMask::PANIC_RISK);
        }
        return Some(mask.to_vec());
    }

    // Trait-qualified path: `<SelfTy as Trait>::item`
    let parsed = parse_def_path(normalized);
    let self_ty = parsed.self_ty?;
    if !is_primitive_or_builtin_self_ty(self_ty) {
        return None;
    }

    let mut mask = EffectMask::EMPTY;
    if let Some(trait_path) = parsed.trait_path {
        let (tr_root, tr_rest) = split_root_and_rest(trait_path);
        if !is_std_family_root(tr_root) {
            return None;
        }
        classify_std_root_and_rest(tr_root, tr_rest, parsed.last_segment, &mut mask);
    }
    let clean_self = self_ty
        .trim()
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim();
    classify_std_path(clean_self, parsed.last_segment, &mut mask);

    if is_panicking_tail_method(parsed.last_segment) {
        mask.insert(EffectMask::PANIC_RISK);
    }

    Some(mask.to_vec())
}

pub fn lookup_callee_effects(caps: &CapsLock, def_path: &str) -> CapLookup {
    if let Some(builtin) = lookup_builtin_std_effects(def_path) {
        return CapLookup::Known(builtin);
    }

    let normalized = def_path.trim_start_matches("::");
    let crate_prefix = normalized.split("::").next().unwrap_or("");
    let crate_prefix_dash = crate_prefix.replace('_', "-");

    for entry in &caps.crates {
        if let Some(ov) = entry.overrides.get(normalized) {
            if ov.tier == "tier3_unverified" {
                return CapLookup::Unverified(normalized.to_string());
            }
            let parsed: Vec<Effect> = ov
                .effects
                .iter()
                .filter_map(|t| Effect::from_tag(t))
                .collect();
            return CapLookup::Known(parsed);
        }
        let entry_norm = entry.name.replace('-', "_");
        if entry_norm == crate_prefix || entry.name == crate_prefix_dash {
            if entry.default_tier == "tier0_verified_pure"
                || entry.default_tier == "tier1_audited_pure"
            {
                return CapLookup::Known(vec![]);
            }
            return CapLookup::Unverified(normalized.to_string());
        }
    }

    CapLookup::Unverified(normalized.to_string())
}

pub fn load_caps_lock(path: &Path) -> Result<CapsLock, String> {
    if !path.exists() {
        return Ok(CapsLock::default());
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    toml::from_str(&content).map_err(|e| format!("failed to parse {}: {e}", path.display()))
}

pub fn save_caps_lock(path: &Path, caps: &CapsLock) -> Result<(), String> {
    let serialized = toml::to_string_pretty(caps)
        .map_err(|e| format!("failed to serialize clarion.caps.lock: {e}"))?;
    fs::write(path, serialized).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

#[derive(Debug, Deserialize)]
struct CargoLockFile {
    #[serde(default)]
    package: Vec<CargoLockPackage>,
}

#[derive(Debug, Deserialize)]
struct CargoLockPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    checksum: Option<String>,
}

pub fn generate_initial_caps_lock(cargo_lock_path: &Path) -> Result<CapsLock, String> {
    let mut caps = CapsLock {
        schema_version: SCHEMA_VERSION,
        crates: Vec::new(),
    };
    if !cargo_lock_path.exists() {
        return Ok(caps);
    }
    let lock_text = fs::read_to_string(cargo_lock_path)
        .map_err(|e| format!("failed to read {}: {e}", cargo_lock_path.display()))?;
    let parsed: CargoLockFile = toml::from_str(&lock_text)
        .map_err(|e| format!("failed to parse {}: {e}", cargo_lock_path.display()))?;

    for pkg in parsed.package {
        if pkg.source.is_some() {
            caps.crates.push(CrateCapEntry {
                name: pkg.name,
                version: pkg.version,
                checksum: pkg.checksum.unwrap_or_else(|| "none".to_string()),
                default_tier: "tier3_unverified".to_string(),
                overrides: BTreeMap::new(),
            });
        }
    }
    Ok(caps)
}

pub fn verify_caps_against_cargo_lock(
    caps: &CapsLock,
    cargo_lock_path: &Path,
) -> Result<CapsCheckReport, String> {
    let mut mismatches = Vec::new();
    let mut unverified_crates = Vec::new();

    if !cargo_lock_path.exists() {
        if !caps.crates.is_empty() {
            mismatches.push(format!(
                "Cargo.lock missing at {}, cannot validate {} capability entries",
                cargo_lock_path.display(),
                caps.crates.len()
            ));
        }
        return Ok(CapsCheckReport {
            ok: mismatches.is_empty(),
            mismatches,
            unverified_crates,
        });
    }

    let lock_text = fs::read_to_string(cargo_lock_path)
        .map_err(|e| format!("failed to read {}: {e}", cargo_lock_path.display()))?;
    let parsed: CargoLockFile = toml::from_str(&lock_text)
        .map_err(|e| format!("failed to parse {}: {e}", cargo_lock_path.display()))?;

    let mut lock_map: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
    let mut external_pkgs = BTreeSet::new();
    for pkg in &parsed.package {
        lock_map.insert(
            (pkg.name.clone(), pkg.version.clone()),
            pkg.checksum.clone(),
        );
        if pkg.source.is_some() {
            external_pkgs.insert(format!("{}@{}", pkg.name, pkg.version));
        }
    }

    let mut tracked_keys = BTreeSet::new();
    for entry in &caps.crates {
        let key = (entry.name.clone(), entry.version.clone());
        tracked_keys.insert(format!("{}@{}", entry.name, entry.version));
        match lock_map.get(&key) {
            None => {
                mismatches.push(format!(
                    "crate {}@{} declared in clarion.caps.lock is not present in Cargo.lock",
                    entry.name, entry.version
                ));
            }
            Some(actual_checksum) => {
                if entry.checksum != "local" {
                    let actual = actual_checksum.as_deref().unwrap_or("none");
                    if actual != entry.checksum {
                        mismatches.push(format!(
                            "checksum mismatch for {}@{}: caps.lock has '{}', Cargo.lock has '{}'",
                            entry.name, entry.version, entry.checksum, actual
                        ));
                    }
                }
            }
        }
    }

    for ext in external_pkgs {
        if !tracked_keys.contains(&ext) {
            unverified_crates.push(ext);
        }
    }

    Ok(CapsCheckReport {
        ok: mismatches.is_empty(),
        mismatches,
        unverified_crates,
    })
}
