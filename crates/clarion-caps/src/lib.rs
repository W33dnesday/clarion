pub mod policy;
pub mod rustc_private;

pub use policy::{
    PolicyFinding, crate_allows_rustc_private, evaluate_function_policy,
    evaluate_function_policy_in_module, load_policy_config, save_policy_config,
    validate_policy_config,
};
pub use rustc_private::{lookup_rustc_private_effects, lookup_rustc_private_effects_for_crate};

use clarion_schema::{CapsLock, CrateCapEntry, Effect, SCHEMA_VERSION};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Exhaustive set of valid capability tiers accepted in `clarion.caps.lock`.
pub const VALID_CAP_TIERS: [&str; 4] = [
    "tier0_verified_pure",
    "tier1_audited_pure",
    "tier2_capability",
    "tier3_unverified",
];

#[inline]
pub(crate) fn eq_norm_crate_name(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    ab.iter().zip(bb.iter()).all(|(&x, &y)| {
        let nx = if x == b'-' { b'_' } else { x };
        let ny = if y == b'-' { b'_' } else { y };
        nx == ny
    })
}

/// Strip leading Rust reference/pointer/lifetime/mutability qualifiers from a printed type
/// (e.g. `"&'a mut sub::Foo<T>"` -> `"sub::Foo<T>"`), zero-allocation and panic-free.
pub(crate) fn strip_type_qualifiers(mut s: &str) -> &str {
    loop {
        s = s.trim();
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            if let Some(after_quote) = s.strip_prefix('\'') {
                let end = after_quote
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(after_quote.len());
                s = after_quote.get(end..).unwrap_or("").trim_start();
            }
            if let Some(after_mut) = s.strip_prefix("mut ") {
                s = after_mut;
            } else if let Some(after_raw) = s.strip_prefix("raw const ") {
                s = after_raw;
            } else if let Some(after_raw) = s.strip_prefix("raw mut ") {
                s = after_raw;
            }
            continue;
        }
        if let Some(rest) = s.strip_prefix("mut ") {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix("*const ") {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix("*mut ") {
            s = rest;
            continue;
        }
        return s;
    }
}

#[inline]
pub(crate) fn strip_generics(seg: &str) -> &str {
    match seg.split_once('<') {
        Some((head, _)) => head,
        None => seg,
    }
}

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
    let s = strip_type_qualifiers(self_ty);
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
            "cell" => {
                mask.insert(EffectMask::SHARED_STATE);
                let (third, _) = split_root_and_rest(after_second);
                if strip_generics(third) == "RefCell"
                    && matches!(last_segment, "borrow" | "borrow_mut")
                {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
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
            "alloc" => {
                if last_segment == "handle_alloc_error" {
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
            "panic" => {
                if matches!(last_segment, "panic_any" | "resume_unwind") {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
            "ops" => {
                if is_ops_index_tail(after_second, last_segment) {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
            "cell" => {
                mask.insert(EffectMask::SHARED_STATE);
                let (third, _) = split_root_and_rest(after_second);
                if strip_generics(third) == "RefCell"
                    && matches!(last_segment, "borrow" | "borrow_mut")
                {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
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
                } else if os_sub == "net" {
                    mask.insert(EffectMask::NET);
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
                // `std::io::{stdin, stdout, stderr, _print}` (`println!`) intentionally stays
                // non-Fs; OS pipes still carry `Fs`.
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
                    || after_second.starts_with("Instant::elapsed")
                {
                    mask.insert(EffectMask::CLOCK);
                }
            }
            "thread" => {
                if after_second.starts_with("sleep") {
                    mask.insert(EffectMask::CLOCK);
                } else if after_second.starts_with("LocalKey::")
                    || after_second.starts_with("spawn")
                    || after_second.starts_with("scope")
                    || (after_second.starts_with("Builder::")
                        && matches!(last_segment, "spawn" | "spawn_unchecked"))
                {
                    mask.insert(EffectMask::SHARED_STATE);
                }
            }
            "sync" => {
                let (third_raw, _) = split_root_and_rest(after_second);
                let third = strip_generics(third_raw);
                if matches!(
                    third,
                    "atomic"
                        | "mutex"
                        | "Mutex"
                        | "rwlock"
                        | "RwLock"
                        | "once_lock"
                        | "OnceLock"
                        | "lazy_lock"
                        | "LazyLock"
                        | "once"
                        | "Once"
                        | "barrier"
                        | "Barrier"
                        | "condvar"
                        | "Condvar"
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
            | "unwrap_err"
            | "expect_err"
            | "unwrap_failed"
            | "expect_failed"
            | "panic_any"
            | "resume_unwind"
            | "handle_alloc_error"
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

/// Built-in authoritative capability baseline for `core` / `alloc` / `std` / `libc`,
/// preferring the compiler-supplied `callee_crate` (from `tcx.crate_name(resolved_did.krate)`)
/// so external crates can never spoof std paths.
///
/// Panic-free by construction (safe under `panic_risk = "deny"`).
pub fn lookup_builtin_std_effects_for_crate(
    callee_crate: Option<&str>,
    def_path: &str,
) -> Option<Vec<Effect>> {
    if let Some(krate) = callee_crate {
        if !is_std_family_root(krate) {
            return None;
        }
    }

    let normalized = def_path.trim_start_matches("::");
    let first_byte = *normalized.as_bytes().first()?;

    if first_byte != b'<' {
        let (root, rest) = split_root_and_rest(normalized);
        if !is_std_family_root(root) {
            return None;
        }
        if root == "libc" {
            return Some(vec![Effect::Ffi]);
        }

        let last_segment = match rest.rsplit_once("::") {
            Some((_, tail)) => tail,
            None => rest,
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
    let clean_self = strip_type_qualifiers(self_ty);

    // When the compiler didn't give `callee_crate`, require BOTH `SelfTy` and `Trait`
    // to belong to the std family so user impls of std traits are never misclassified.
    if callee_crate.is_none() {
        if !is_primitive_or_builtin_self_ty(clean_self) {
            return None;
        }
        if let Some(trait_path) = parsed.trait_path {
            let (tr_root, _) = split_root_and_rest(trait_path);
            if !is_std_family_root(tr_root) {
                return None;
            }
        }
    }

    let mut mask = EffectMask::EMPTY;
    if let Some(trait_path) = parsed.trait_path {
        let (tr_root, tr_rest) = split_root_and_rest(trait_path);
        if is_std_family_root(tr_root) {
            classify_std_root_and_rest(tr_root, tr_rest, parsed.last_segment, &mut mask);
        }
    }
    classify_std_path(clean_self, parsed.last_segment, &mut mask);

    if is_panicking_tail_method(parsed.last_segment) {
        mask.insert(EffectMask::PANIC_RISK);
    }

    Some(mask.to_vec())
}

/// String-only convenience wrapper around [`lookup_builtin_std_effects_for_crate`].
pub fn lookup_builtin_std_effects(def_path: &str) -> Option<Vec<Effect>> {
    lookup_builtin_std_effects_for_crate(None, def_path)
}

/// Check whether an override key `ov_path` legitimately belongs to `crate_name`
/// (matching Rust orphan rules: either the path starts with `crate_name::`, or in a
/// trait-qualified `<SelfTy as Trait>::item`, either `SelfTy` or `Trait` originates
/// from `crate_name`). Prevents cross-crate laundering in `clarion.caps.lock`.
fn override_belongs_to_crate(crate_name: &str, ov_path: &str) -> bool {
    let normalized = ov_path.trim_start_matches("::");
    if normalized.is_empty() || crate_name.is_empty() {
        return false;
    }
    if !normalized.starts_with('<') {
        let (root, _) = split_root_and_rest(normalized);
        return eq_norm_crate_name(strip_generics(root), crate_name);
    }
    let parsed = parse_def_path(normalized);
    if let Some(self_ty) = parsed.self_ty {
        let clean_self = strip_type_qualifiers(self_ty);
        let (sr, _) = split_root_and_rest(clean_self);
        if eq_norm_crate_name(strip_generics(sr), crate_name) {
            return true;
        }
    }
    if let Some(trait_path) = parsed.trait_path {
        let (tr, _) = split_root_and_rest(trait_path);
        if eq_norm_crate_name(strip_generics(tr), crate_name) {
            return true;
        }
    }
    false
}

/// Extract a best-effort owning crate name from `def_path` when the caller did not
/// supply `callee_crate` from the compiler.
fn infer_crate_from_def_path(def_path: &str) -> Option<&str> {
    let normalized = def_path.trim_start_matches("::");
    if normalized.is_empty() {
        return None;
    }
    if !normalized.starts_with('<') {
        let (root, _) = split_root_and_rest(normalized);
        let r = strip_generics(root);
        return if r.is_empty() { None } else { Some(r) };
    }
    let parsed = parse_def_path(normalized);
    if let Some(self_ty) = parsed.self_ty {
        let clean_self = strip_type_qualifiers(self_ty);
        if !is_primitive_or_builtin_self_ty(clean_self) {
            let (sr, _) = split_root_and_rest(clean_self);
            let r = strip_generics(sr);
            if !r.is_empty() {
                return Some(r);
            }
        }
    }
    if let Some(trait_path) = parsed.trait_path {
        let (tr, _) = split_root_and_rest(trait_path);
        let r = strip_generics(tr);
        if !r.is_empty() && !is_std_family_root(r) {
            return Some(r);
        }
    }
    None
}

/// Fail-closed validation of `clarion.caps.lock`:
/// - Every `default_tier` and override `tier` must be one of [`VALID_CAP_TIERS`].
/// - Every override key must belong to its enclosing `[[crate]].name` (blocks cross-crate laundering).
/// - Every effect tag in `overrides.*.effects` must parse cleanly via [`Effect::from_tag`]
///   (blocks typos and bare `"Unverified"` / `"DynamicEffect"` that would otherwise drop to pure).
pub fn validate_caps_lock(caps: &CapsLock) -> Result<(), String> {
    for entry in &caps.crates {
        if entry.name.trim().is_empty() {
            return Err("clarion.caps.lock contains a [[crate]] entry with empty name".to_string());
        }
        if !VALID_CAP_TIERS.contains(&entry.default_tier.as_str()) {
            return Err(format!(
                "invalid default_tier `{}` for crate `{}` in clarion.caps.lock; expected one of {VALID_CAP_TIERS:?}",
                entry.default_tier, entry.name
            ));
        }
        for (ov_path, ov) in &entry.overrides {
            if !VALID_CAP_TIERS.contains(&ov.tier.as_str()) {
                return Err(format!(
                    "invalid override tier `{}` for `{ov_path}` under crate `{}`; expected one of {VALID_CAP_TIERS:?}",
                    ov.tier, entry.name
                ));
            }
            if !override_belongs_to_crate(&entry.name, ov_path) {
                return Err(format!(
                    "cross-crate override `{ov_path}` is not allowed under crate `{}` in clarion.caps.lock",
                    entry.name
                ));
            }
            for tag in &ov.effects {
                if Effect::from_tag(tag).is_none() {
                    return Err(format!(
                        "invalid effect tag `{tag}` in override `{ov_path}` under crate `{}` (parameterized effects require payload, e.g. `DynamicEffect(...)`)",
                        entry.name
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Resolve capability effects for a callee using compiler-supplied `callee_crate`
/// (from `tcx.crate_name(resolved_did.krate)`) when available, failing closed on any
/// unknown tier, malformed effect tag, or cross-crate override mismatch.
pub fn lookup_callee_effects_for_crate(
    caps: &CapsLock,
    callee_crate: Option<&str>,
    def_path: &str,
) -> CapLookup {
    if let Some(builtin) = lookup_builtin_std_effects_for_crate(callee_crate, def_path) {
        return CapLookup::Known(builtin);
    }

    let normalized = def_path.trim_start_matches("::");
    let Some(target_crate) = callee_crate.or_else(|| infer_crate_from_def_path(normalized)) else {
        return CapLookup::Unverified(normalized.to_string());
    };

    let mut matched_any = false;
    let mut all_matched_default_pure = true;

    for entry in &caps.crates {
        if !eq_norm_crate_name(&entry.name, target_crate) {
            continue;
        }
        matched_any = true;

        if let Some(ov) = entry.overrides.get(normalized) {
            if !override_belongs_to_crate(&entry.name, normalized) {
                return CapLookup::Unverified(normalized.to_string());
            }
            match ov.tier.as_str() {
                "tier0_verified_pure" | "tier1_audited_pure" | "tier2_capability" => {
                    let mut parsed = Vec::with_capacity(ov.effects.len());
                    for tag in &ov.effects {
                        match Effect::from_tag(tag) {
                            Some(eff) => parsed.push(eff),
                            None => return CapLookup::Unverified(normalized.to_string()),
                        }
                    }
                    return CapLookup::Known(parsed);
                }
                // `tier3_unverified` or any misspelled/unknown tier fails closed.
                _ => return CapLookup::Unverified(normalized.to_string()),
            }
        }

        if !matches!(
            entry.default_tier.as_str(),
            "tier0_verified_pure" | "tier1_audited_pure"
        ) {
            all_matched_default_pure = false;
        }
    }

    if matched_any && all_matched_default_pure {
        CapLookup::Known(vec![])
    } else {
        CapLookup::Unverified(normalized.to_string())
    }
}

/// String-only convenience wrapper around [`lookup_callee_effects_for_crate`].
pub fn lookup_callee_effects(caps: &CapsLock, def_path: &str) -> CapLookup {
    lookup_callee_effects_for_crate(caps, None, def_path)
}

pub fn load_caps_lock(path: &Path) -> Result<CapsLock, String> {
    if !path.exists() {
        return Ok(CapsLock::default());
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let caps: CapsLock =
        toml::from_str(&content).map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
    validate_caps_lock(&caps)?;
    Ok(caps)
}

pub fn save_caps_lock(path: &Path, caps: &CapsLock) -> Result<(), String> {
    validate_caps_lock(caps)?;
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
