use crate::{EffectMask, parse_def_path, strip_generics, strip_type_qualifiers};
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

/// Built-in capability ruleset for `rustc_private` sysroot compiler crates, preferring the
/// compiler-supplied `callee_crate` (from `tcx.crate_name(resolved_did.krate)`).
///
/// Intended to be consulted ONLY for crates explicitly listed in
/// `PolicyConfig.defaults.allow_rustc_private_crates` (e.g. `clarion-driver`).
/// Never grants `rustc_private` privilege based solely on `Trait` in `<SelfTy as Trait>`
/// so `<evil::X as rustc_driver::Callbacks>` can never spoof compiler privileges.
///
/// Panic-free by construction and zero-allocation for read-only compiler queries.
pub fn lookup_rustc_private_effects_for_crate(
    callee_crate: Option<&str>,
    def_path: &str,
) -> Option<Vec<Effect>> {
    let normalized = def_path.trim_start_matches("::");
    let first_byte = *normalized.as_bytes().first()?;

    let owner_root = if let Some(krate) = callee_crate {
        if !is_known_rustc_private_crate(krate) {
            return None;
        }
        krate
    } else if first_byte == b'<' {
        let parsed = parse_def_path(normalized);
        let self_ty = parsed.self_ty?;
        let clean_self = strip_type_qualifiers(self_ty);
        let sr = strip_generics(first_segment(clean_self));
        if is_known_rustc_private_crate(sr) {
            sr
        } else {
            // Never fall back to `parsed.trait_path`: a third-party type implementing a
            // rustc trait (e.g. `<evil::X as rustc_driver::Callbacks>`) belongs to `evil`.
            return None;
        }
    } else {
        let root = strip_generics(first_segment(normalized));
        if !is_known_rustc_private_crate(root) {
            return None;
        }
        root
    };

    let mut mask = EffectMask::EMPTY;
    let method = last_segment(normalized);

    match owner_root {
        "rustc_driver" => {
            if matches!(
                method,
                "run_compiler" | "compiler_entrypoint" | "main" | "run"
            ) || normalized.starts_with("rustc_driver::RunCompiler::")
            {
                mask.insert(EffectMask::FS | EffectMask::ENV | EffectMask::PROCESS);
            }
        }
        "rustc_interface" => {
            if matches!(method, "run_compiler" | "create_and_enter_global_ctxt") {
                mask.insert(EffectMask::FS | EffectMask::ENV | EffectMask::PROCESS);
            }
        }
        "rustc_span" => {
            if matches!(
                method,
                "load_file" | "read_file" | "read_binary_file" | "file_exists"
            ) || normalized.contains("rustc_span::source_map::RealFileLoader")
                || normalized.contains("rustc_span::source_map::FileLoader")
            {
                mask.insert(EffectMask::FS);
            }
            if method == "span_bug" {
                mask.insert(EffectMask::PANIC_RISK);
            }
        }
        "rustc_session" => {
            if normalized.starts_with("rustc_session::filesearch::") {
                mask.insert(EffectMask::FS);
            }
        }
        "rustc_middle" | "rustc_errors" => {
            if matches!(method, "bug" | "bug_fmt" | "span_bug" | "fatal") {
                mask.insert(EffectMask::PANIC_RISK);
            }
        }
        _ => {}
    }

    Some(mask.to_vec())
}

/// String-only convenience wrapper around [`lookup_rustc_private_effects_for_crate`].
pub fn lookup_rustc_private_effects(def_path: &str) -> Option<Vec<Effect>> {
    lookup_rustc_private_effects_for_crate(None, def_path)
}
