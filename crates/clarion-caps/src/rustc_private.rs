use crate::{EffectMask, parse_def_path};
use clarion_schema::Effect;

/// Explicit allowlist of official `rustc_private` sysroot crates.
///
/// We deliberately match an explicit table rather than any `"rustc_*"` prefix so
/// a malicious third-party crate named e.g. `rustc_evil` can never inherit compiler
/// privileges even inside an `allow_rustc_private_crates` crate.
#[inline]
fn is_known_rustc_private_crate(root: &str) -> bool {
    matches!(
        root,
        "rustc_abi"
            | "rustc_ast"
            | "rustc_ast_pretty"
            | "rustc_attr_ir"
            | "rustc_data_structures"
            | "rustc_driver"
            | "rustc_errors"
            | "rustc_feature"
            | "rustc_hashes"
            | "rustc_hir"
            | "rustc_hir_pretty"
            | "rustc_index"
            | "rustc_interface"
            | "rustc_lint_defs"
            | "rustc_macros"
            | "rustc_metadata"
            | "rustc_middle"
            | "rustc_query_system"
            | "rustc_serialize"
            | "rustc_session"
            | "rustc_span"
            | "rustc_target"
            | "rustc_type_ir"
    )
}

#[inline]
fn first_segment(path: &str) -> &str {
    match path.split_once("::") {
        Some((head, _)) => head,
        None => path,
    }
}

#[inline]
fn last_segment(path: &str) -> &str {
    match path.rsplit_once("::") {
        Some((_, tail)) => tail,
        None => path,
    }
}

/// Built-in capability ruleset for `rustc_private` sysroot compiler crates.
///
/// Intended to be consulted ONLY for crates explicitly listed in
/// `PolicyConfig.defaults.allow_rustc_private_crates` (e.g. `clarion-driver`).
/// Ordinary crates must never call this, keeping `rustc_*` calls `Unverified`.
///
/// Panic-free by construction and zero-allocation for read-only compiler queries.
pub fn lookup_rustc_private_effects(def_path: &str) -> Option<Vec<Effect>> {
    let normalized = def_path.trim_start_matches("::");
    let first_byte = *normalized.as_bytes().first()?;

    let owner_root = if first_byte == b'<' {
        let parsed = parse_def_path(normalized);
        let self_ty = parsed.self_ty?;
        let sr = first_segment(self_ty);
        if sr.starts_with("rustc_") && is_known_rustc_private_crate(sr) {
            sr
        } else if let Some(tr) = parsed.trait_path {
            let tr_root = first_segment(tr);
            if tr_root.starts_with("rustc_") && is_known_rustc_private_crate(tr_root) {
                tr_root
            } else {
                return None;
            }
        } else {
            return None;
        }
    } else {
        if first_byte != b'r' || !normalized.starts_with("rustc_") {
            return None;
        }
        let root = first_segment(normalized);
        if !is_known_rustc_private_crate(root) {
            return None;
        }
        root
    };

    let mut mask = EffectMask::EMPTY;

    // Dispatch strictly by owning sysroot crate so routine read-only `rustc_middle`/
    // `rustc_hir`/`rustc_index` queries never scan for unrelated crate-specific symbols.
    match owner_root {
        "rustc_driver" => {
            let method = last_segment(normalized);
            if matches!(
                method,
                "run_compiler" | "compiler_entrypoint" | "main" | "run"
            ) || normalized.starts_with("rustc_driver::RunCompiler::")
            {
                mask.insert(EffectMask::FS | EffectMask::ENV | EffectMask::PROCESS);
            }
        }
        "rustc_interface" => {
            let method = last_segment(normalized);
            if matches!(method, "run_compiler" | "create_and_enter_global_ctxt") {
                mask.insert(EffectMask::FS | EffectMask::ENV | EffectMask::PROCESS);
            }
        }
        "rustc_span" => {
            let last_b = normalized.as_bytes().last().copied().unwrap_or(0);
            if matches!(last_b, b'e' | b'g') {
                let method = last_segment(normalized);
                if matches!(method, "load_file" | "read_file" | "read_binary_file") {
                    mask.insert(EffectMask::FS);
                } else if method == "span_bug" {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
            if !mask.contains(EffectMask::FS)
                && normalized.starts_with("rustc_span::source_map::RealFileLoader::")
            {
                mask.insert(EffectMask::FS);
            }
        }
        "rustc_session" => {
            if normalized.starts_with("rustc_session::filesearch::") {
                mask.insert(EffectMask::FS);
            }
        }
        "rustc_middle" | "rustc_errors" => {
            let last_b = normalized.as_bytes().last().copied().unwrap_or(0);
            if matches!(last_b, b'g' | b't' | b'l') {
                let method = last_segment(normalized);
                if matches!(method, "bug" | "bug_fmt" | "span_bug" | "fatal") {
                    mask.insert(EffectMask::PANIC_RISK);
                }
            }
        }
        _ => {}
    }

    Some(mask.to_vec())
}
