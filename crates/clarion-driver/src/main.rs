#![feature(rustc_private)]

extern crate rustc_abi;
extern crate rustc_attr_ir;
extern crate rustc_data_structures;
extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;

use clarion_caps::{
    CapLookup, load_caps_lock, lookup_builtin_std_effects_for_crate,
    lookup_callee_effects_for_crate,
};
use clarion_schema::{
    CapsLock, Diagnostic, DropSite, Effect, FieldOverlay, FunctionOverlay, LocksManifest,
    MacroAudit, OwnershipKind, PanicSite, ParamOverlay, SemanticOverlay, Severity, SpanRange,
    StructOverlay, VerificationStatus,
};
use rustc_abi::ExternAbi;
use rustc_attr_ir::Attribute;
use rustc_attr_ir::AttributeKind;
use rustc_attr_ir::lang_items::LangItem;
use rustc_data_structures::steal::Steal;
use rustc_driver::{Callbacks, Compilation};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{BlockCheckMode, ConstContext, ImplItemKind, ItemKind, UnsafeSource};
use rustc_interface::interface::Compiler;
use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrFlags;
use rustc_middle::mir::{AssertKind, Body, Local, TerminatorKind, VarDebugInfoContents};
use rustc_middle::traits::{BuiltinImplSource, ImplSource};
use rustc_middle::ty::{
    self, GenericArgs, Instance, InstanceKind, ShimKind, Ty, TyCtxt, TypeVisitableExt, TypingEnv,
    Unnormalized,
};
use rustc_middle::util::Providers;
use rustc_session::Session;
use rustc_span::hygiene::ExpnKind;
use rustc_span::{FileName, Span};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

struct DefaultCallbacks;
impl Callbacks for DefaultCallbacks {}

struct ClarionCallbacks {
    project_root: PathBuf,
    overlay_out: PathBuf,
    agent_mode: bool,
    init_locks: bool,
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();

    // Cargo invokes RUSTC_WORKSPACE_WRAPPER as:
    //   clarion-driver <rustc_path> <rustc_args...>
    // Strip the wrapped rustc path when present.
    let (wrapped_rustc, mut rustc_args) = if raw_args.len() >= 2
        && (raw_args[1].ends_with("rustc") || raw_args[1].contains("rustc"))
    {
        let mut a = Vec::with_capacity(raw_args.len() - 1);
        a.push(raw_args[0].clone());
        a.extend_from_slice(&raw_args[2..]);
        (Some(raw_args[1].clone()), a)
    } else {
        (None, raw_args)
    };

    // Pass through metadata probes, build scripts, and proc-macros untouched
    // (pattern learned from rust-lang/rust-clippy & trailofbits/dylint).
    let is_probe = rustc_args.iter().any(|a| {
        a == "--version" || a == "-vV" || a == "-V" || a.starts_with("--print")
    });
    let is_proc_macro = rustc_args
        .windows(2)
        .any(|w| w[0] == "--crate-type" && w[1] == "proc-macro")
        || rustc_args.iter().any(|a| a == "--crate-type=proc-macro");
    let is_build_script = rustc_args
        .windows(2)
        .any(|w| w[0] == "--crate-name" && w[1] == "build_script_build");

    let overlay_out = env::var("CLARION_OVERLAY_OUT").ok().map(PathBuf::from);
    if is_probe || is_proc_macro || is_build_script || overlay_out.is_none() {
        if let Some(rustc_bin) = wrapped_rustc {
            let status = Command::new(&rustc_bin)
                .args(&rustc_args[1..])
                .status()
                .expect("failed to invoke wrapped rustc");
            std::process::exit(status.code().unwrap_or(1));
        } else {
            let _ = rustc_driver::catch_with_exit_code(|| {
                rustc_driver::compiler_entrypoint(&rustc_args, &mut DefaultCallbacks)
            });
            return;
        }
    }

    // Ensure --sysroot is set if Cargo didn't pass one
    if !rustc_args.iter().any(|a| a == "--sysroot") {
        if let Ok(out) = Command::new("rustc")
            .args(["+nightly", "--print", "sysroot"])
            .output()
        {
            if out.status.success() {
                let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !sysroot.is_empty() {
                    rustc_args.push("--sysroot".to_string());
                    rustc_args.push(sysroot);
                }
            }
        }
    }

    let project_root = env::var("CLARION_PROJECT_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let agent_mode = env::var("CLARION_AGENT_MODE").as_deref() == Ok("1");
    let init_locks = env::var("CLARION_INIT_LOCKS").as_deref() == Ok("1");

    let mut cb = ClarionCallbacks {
        project_root,
        overlay_out: overlay_out.unwrap(),
        agent_mode,
        init_locks,
    };

    let code = rustc_driver::catch_with_exit_code(|| {
        rustc_driver::compiler_entrypoint(&rustc_args, &mut cb)
    });
    if code != std::process::ExitCode::SUCCESS {
        std::process::exit(1);
    }
}

#[derive(Debug, Clone)]
struct DropEdge {
    caller: LocalDefId,
    dtor_local: LocalDefId,
    var_name: Option<String>,
    type_name: String,
    drop_def_path: String,
    span: Span,
}

#[derive(Debug, Clone)]
struct ExternalDropSite {
    var_name: Option<String>,
    type_name: String,
    drop_def_path: String,
    span: Span,
    effects: Vec<Effect>,
}

/// Transitional: `clarion-marks` doc-attribute protocol, owned here until the driver switches to
/// `clarion.policy.toml` (plan Task 4) and `clarion-marks` is retired (plan Task 5).
const CLARION_DOC_PREFIX: &str = "__clarion_attr__:";

#[derive(Debug, Default, serde::Deserialize)]
struct ClarionAttrPayload {
    kind: String,
    #[serde(default)]
    with: Vec<String>,
    #[serde(default)]
    lock: Option<String>,
}

#[derive(Debug, Default)]
struct ParsedClarionAttrs {
    is_guarded: bool,
    is_verified_core: bool,
    declared_effects: Option<Vec<Effect>>,
    lock_id: Option<String>,
}

/// Original `mir_drops_elaborated_and_const_checked` query provider saved before we
/// wrap it via `Config::override_queries`.
type MirDropsProvider = for<'tcx> fn(TyCtxt<'tcx>, LocalDefId) -> &'tcx Steal<Body<'tcx>>;
static ORIG_MIR_DROPS_PROVIDER: OnceLock<MirDropsProvider> = OnceLock::new();

/// Owned, `'tcx`-free MIR snapshot captured inside `override_queries` BEFORE any downstream
/// query (such as `optimized_mir`) can steal `mir_drops_elaborated_and_const_checked`.
/// Requires zero `unsafe` lifetime transmutation.
#[derive(Debug, Default)]
struct PreStealMirSnapshot {
    inline_asm_spans: Vec<Span>,
    assert_panics: Vec<(Span, &'static str, &'static str)>,
    call_defs: Vec<(Span, DefId)>,
    closure_calls: Vec<LocalDefId>,
    has_fn_ptr_call: bool,
    drop_dtors: Vec<(Span, Option<String>, String, DefId)>,
}

thread_local! {
    static PRE_STEAL_MIR: RefCell<HashMap<LocalDefId, PreStealMirSnapshot>> =
        RefCell::new(HashMap::new());
}

fn override_queries(_sess: &Session, providers: &mut Providers) {
    let orig = providers.queries.mir_drops_elaborated_and_const_checked;
    let _ = ORIG_MIR_DROPS_PROVIDER.set(orig);
    providers.queries.mir_drops_elaborated_and_const_checked =
        clarion_mir_drops_elaborated_and_const_checked;
}

fn clarion_mir_drops_elaborated_and_const_checked<'tcx>(
    tcx: TyCtxt<'tcx>,
    ldid: LocalDefId,
) -> &'tcx Steal<Body<'tcx>> {
    let orig = ORIG_MIR_DROPS_PROVIDER
        .get()
        .expect("original mir_drops_elaborated_and_const_checked provider not initialized");
    let steal = orig(tcx, ldid);

    // Const / static / const-fn bodies keep their unoptimized drop-elaborated MIR intact in
    // `tcx.mir_for_ctfe(ldid)` even after stealing. For non-const bodies, capture a lightweight
    // owned snapshot right here in case anything steals the body before `after_analysis`.
    if !steal.is_stolen() && tcx.hir_body_const_context(ldid).is_none() {
        let body = steal.borrow();
        if body.tainted_by_errors.is_none() {
            let mut snap = PreStealMirSnapshot::default();
            let local_names = build_local_name_map(tcx, ldid, &body);
            for bb_data in body.basic_blocks.iter() {
                let term = &bb_data.terminator;
                let term_span = term.source_info.span;
                match &term.kind {
                    TerminatorKind::InlineAsm { .. } => snap.inline_asm_spans.push(term_span),
                    TerminatorKind::Assert { msg, .. } => {
                        let (kind, detail) = classify_assert(msg.as_ref());
                        snap.assert_panics.push((term_span, kind, detail));
                    }
                    TerminatorKind::Call { func, args, .. } => {
                        let func_ty = func.ty(&body.local_decls, tcx);
                        match func_ty.kind() {
                            ty::FnDef(callee_did, bound_args) => {
                                snap.call_defs.push((term_span, callee_did));
                                for garg in bound_args.skip_binder().iter() {
                                    if let Some(gty) = garg.as_type() {
                                        collect_closure_locals(gty, &mut snap.closure_calls);
                                    }
                                }
                                for arg in args {
                                    let aty = arg.node.ty(&body.local_decls, tcx);
                                    collect_closure_locals(aty, &mut snap.closure_calls);
                                }
                            }
                            ty::Closure(cl_did, _) => {
                                if let Some(cl_local) = cl_did.as_local() {
                                    snap.closure_calls.push(cl_local);
                                }
                            }
                            ty::FnPtr(..) => snap.has_fn_ptr_call = true,
                            _ => {}
                        }
                    }
                    TerminatorKind::Drop { place, .. } => {
                        let drop_ty = place.ty(&body.local_decls, tcx).ty;
                        let var_name = local_names.get(&place.local).cloned();
                        let mut dtors = Vec::new();
                        collect_destructors(tcx, drop_ty, &mut dtors, 0);
                        for (type_name, dtor_did) in dtors {
                            snap.drop_dtors
                                .push((term_span, var_name.clone(), type_name, dtor_did));
                        }
                    }
                    _ => {}
                }
            }
            PRE_STEAL_MIR.with(|cell| {
                cell.borrow_mut().insert(ldid, snap);
            });
        }
    }

    steal
}

fn collect_closure_locals<'tcx>(ty: Ty<'tcx>, out: &mut Vec<LocalDefId>) {
    match ty.kind() {
        ty::Closure(did, _) => {
            if let Some(cl_local) = did.as_local() {
                out.push(cl_local);
            }
        }
        ty::Ref(_, inner, _) => collect_closure_locals(inner, out),
        _ => {}
    }
}

struct UnsafeBlockFinder {
    found_unsafe: bool,
}

impl<'tcx> Visitor<'tcx> for UnsafeBlockFinder {
    fn visit_block(&mut self, b: &'tcx rustc_hir::Block<'tcx>) {
        // N4: Only flag `UnsafeSource::UserProvided` (covers both user source and proc-macro /
        // macro_rules! expanded `unsafe {}` blocks while avoiding `CompilerGenerated` false
        // positives such as `format_args!` lowering).
        if matches!(
            b.rules,
            BlockCheckMode::UnsafeBlock(UnsafeSource::UserProvided)
        ) {
            self.found_unsafe = true;
        }
        intravisit::walk_block(self, b);
    }
}

fn body_contains_unsafe_block(tcx: TyCtxt<'_>, ldid: LocalDefId) -> bool {
    if let Some(body_id) = tcx.hir_node_by_def_id(ldid).body_id() {
        let hir_body = tcx.hir_body(body_id);
        let mut finder = UnsafeBlockFinder {
            found_unsafe: false,
        };
        finder.visit_body(hir_body);
        finder.found_unsafe
    } else {
        false
    }
}

impl Callbacks for ClarionCallbacks {
    fn config(&mut self, config: &mut rustc_interface::interface::Config) {
        config.override_queries = Some(override_queries);
    }

    fn after_analysis<'tcx>(&mut self, _compiler: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
        let crate_name = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE).to_string();
        let crate_type = tcx
            .crate_types()
            .first()
            .map(|t| t.to_string())
            .unwrap_or_else(|| "lib".to_string());
        let mut overlay = SemanticOverlay::new(crate_name.clone(), crate_type);

        let caps: CapsLock =
            load_caps_lock(&self.project_root.join("clarion.caps.lock")).unwrap_or_default();
        let locks_manifest: LocksManifest =
            fs::read_to_string(self.project_root.join("clarion.locks.toml"))
                .ok()
                .and_then(|s| toml::from_str(&s).ok())
                .unwrap_or_default();

        // Collect all local body-bearing DefIds (free functions, impl methods, closures)
        let mut body_def_ids: Vec<LocalDefId> = Vec::new();
        let mut user_fn_ids: Vec<LocalDefId> = Vec::new();
        let mut struct_ids: Vec<LocalDefId> = Vec::new();

        let crate_items = tcx.hir_crate_items(());

        // Pass 1a: Scan top-level items for escape hatches (`ForeignMod`, `GlobalAsm`), structs, free fns
        for item_id in crate_items.free_items() {
            let item = tcx.hir_item(item_id);
            let ldid = item.owner_id.def_id;
            match item.kind {
                ItemKind::Struct(..) => {
                    struct_ids.push(ldid);
                }
                ItemKind::Fn { .. } => {
                    check_item_escape_hatches(tcx, ldid, &self.project_root, &mut overlay.diagnostics);
                    body_def_ids.push(ldid);
                    if !tcx.def_span(ldid).from_expansion() {
                        user_fn_ids.push(ldid);
                    }
                }
                ItemKind::ForeignMod { .. } => {
                    overlay.diagnostics.push(Diagnostic {
                        severity: Severity::Error,
                        code: "CL010_ESCAPE_HATCH".to_string(),
                        message: "unapproved `extern` FFI block detected (blocked by Clarion Stage 0)"
                            .to_string(),
                        span: span_to_range(tcx, item.span, &self.project_root),
                    });
                }
                ItemKind::GlobalAsm { .. } => {
                    overlay.diagnostics.push(Diagnostic {
                        severity: Severity::Error,
                        code: "CL010_ESCAPE_HATCH".to_string(),
                        message: "unapproved `global_asm!` detected (blocked by Clarion Stage 0)"
                            .to_string(),
                        span: span_to_range(tcx, item.span, &self.project_root),
                    });
                }
                _ => {}
            }
        }

        // Scan impl items (methods, Drop impls, AND macro-expanded hidden impl methods!)
        for impl_item_id in crate_items.impl_items() {
            let impl_item = tcx.hir_impl_item(impl_item_id);
            let ldid = impl_item.owner_id.def_id;
            if let ImplItemKind::Fn(..) = impl_item.kind {
                check_item_escape_hatches(tcx, ldid, &self.project_root, &mut overlay.diagnostics);
                body_def_ids.push(ldid);
                if !tcx.def_span(ldid).from_expansion() {
                    user_fn_ids.push(ldid);
                }
            }
        }

        // Also include closures/coroutines that have MIR bodies so closure effect polymorphism works
        for ldid in tcx.hir_body_owners() {
            if !body_def_ids.contains(&ldid) && tcx.is_mir_available(ldid.to_def_id()) {
                body_def_ids.push(ldid);
            }
        }

        // Pass 3 & 4a: Per-body MIR scan (PanicRisk, Unsafe, InlineAsm, direct calls, closures, Drop edges)
        let mut effects_map: HashMap<LocalDefId, BTreeSet<Effect>> = HashMap::new();
        let mut panic_sites_map: HashMap<LocalDefId, Vec<PanicSite>> = HashMap::new();
        let mut call_edges: Vec<(LocalDefId, LocalDefId)> = Vec::new();
        let mut drop_edges: Vec<DropEdge> = Vec::new();
        let mut ext_drop_sites: HashMap<LocalDefId, Vec<ExternalDropSite>> = HashMap::new();

        for &ldid in &body_def_ids {
            if !tcx.is_mir_available(ldid.to_def_id()) {
                continue;
            }
            if tcx.is_trivial_const(ldid.to_def_id()) {
                effects_map.insert(ldid, BTreeSet::new());
                panic_sites_map.insert(ldid, Vec::new());
                continue;
            }

            let mut local_effects: BTreeSet<Effect> = BTreeSet::new();
            let mut local_panics: Vec<PanicSite> = Vec::new();

            // Check unsafe fn header
            if let DefKind::Fn | DefKind::AssocFn = tcx.def_kind(ldid) {
                let sig = tcx.fn_sig(ldid).skip_binder();
                if sig.safety() == rustc_hir::Safety::Unsafe {
                    local_effects.insert(Effect::Unsafe);
                }
            }

            // Check explicit `unsafe { ... }` blocks via HIR body visitor
            if body_contains_unsafe_block(tcx, ldid) {
                local_effects.insert(Effect::Unsafe);
            }

            // N1: Never call `.borrow()` on an already-stolen `mir_drops_elaborated_and_const_checked`.
            // 1. Prefer un-stolen `mir_drops_elaborated_and_const_checked` directly.
            // 2. For const/static/const_fn whose MIR was stolen into CTFE, read the unoptimized
            //    `tcx.mir_for_ctfe(ldid)` body.
            // 3. Otherwise use the owned `PRE_STEAL_MIR` snapshot captured by `override_queries`.
            // 4. Final fallback: `tcx.optimized_mir(ldid)` (never ICEs).
            let steal = tcx.mir_drops_elaborated_and_const_checked(ldid);
            let typing_env = TypingEnv::post_analysis_no_rigid_aliases(tcx, ldid);
            if !steal.is_stolen() {
                let body = steal.borrow();
                if body.tainted_by_errors.is_none() {
                    scan_mir_body(
                        tcx,
                        ldid,
                        &body,
                        typing_env,
                        &caps,
                        &self.project_root,
                        &mut overlay.diagnostics,
                        &mut local_effects,
                        &mut local_panics,
                        &mut call_edges,
                        &mut drop_edges,
                        &mut ext_drop_sites,
                    );
                }
            } else if matches!(
                tcx.hir_body_const_context(ldid),
                Some(ConstContext::Const { .. } | ConstContext::Static(_) | ConstContext::ConstFn)
            ) {
                let body = tcx.mir_for_ctfe(ldid);
                if body.tainted_by_errors.is_none() {
                    scan_mir_body(
                        tcx,
                        ldid,
                        body,
                        typing_env,
                        &caps,
                        &self.project_root,
                        &mut overlay.diagnostics,
                        &mut local_effects,
                        &mut local_panics,
                        &mut call_edges,
                        &mut drop_edges,
                        &mut ext_drop_sites,
                    );
                }
            } else if let Some(snap) =
                PRE_STEAL_MIR.with(|cell| cell.borrow_mut().remove(&ldid))
            {
                scan_pre_steal_snapshot(
                    tcx,
                    ldid,
                    snap,
                    &caps,
                    &self.project_root,
                    &mut overlay.diagnostics,
                    &mut local_effects,
                    &mut local_panics,
                    &mut call_edges,
                    &mut drop_edges,
                    &mut ext_drop_sites,
                );
            } else {
                let body = tcx.optimized_mir(ldid);
                if body.tainted_by_errors.is_none() {
                    scan_mir_body(
                        tcx,
                        ldid,
                        body,
                        typing_env,
                        &caps,
                        &self.project_root,
                        &mut overlay.diagnostics,
                        &mut local_effects,
                        &mut local_panics,
                        &mut call_edges,
                        &mut drop_edges,
                        &mut ext_drop_sites,
                    );
                }
            }

            effects_map.insert(ldid, local_effects);
            panic_sites_map.insert(ldid, local_panics);
        }

        // Clear any leftover snapshots before returning control to rustc.
        PRE_STEAL_MIR.with(|cell| cell.borrow_mut().clear());

        // Pass 4b: Fixed-point effect propagation across call edges and Drop edges
        loop {
            let mut changed = false;
            for &(caller, callee) in &call_edges {
                if let Some(callee_effs) = effects_map.get(&callee).cloned() {
                    let entry = effects_map.entry(caller).or_default();
                    for e in callee_effs {
                        if entry.insert(e) {
                            changed = true;
                        }
                    }
                }
            }
            for de in &drop_edges {
                if let Some(dtor_effs) = effects_map.get(&de.dtor_local).cloned() {
                    let entry = effects_map.entry(de.caller).or_default();
                    for e in dtor_effs {
                        if entry.insert(e) {
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // Pass 5: Macro expansion side-effect attribution (`Span::ctxt()` backtracking)
        let mut file_macro_audits: BTreeMap<String, Vec<MacroAudit>> = BTreeMap::new();
        for &ldid in &body_def_ids {
            let def_span = tcx.def_span(ldid);
            if !def_span.from_expansion() {
                continue;
            }
            let effs: Vec<Effect> = effects_map
                .get(&ldid)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let dangerous: Vec<Effect> = effs
                .into_iter()
                .filter(|e| {
                    matches!(
                        e,
                        Effect::Unsafe
                            | Effect::Net
                            | Effect::Fs
                            | Effect::Env
                            | Effect::Clock
                            | Effect::SharedState
                            | Effect::PanicRisk
                            | Effect::Unverified(_)
                    )
                })
                .collect();
            if dangerous.is_empty() {
                continue;
            }
            let Some(macro_name) = extract_outermost_macro_name(def_span) else {
                continue;
            };
            // Skip standard built-in Debug/Clone/Copy/PartialEq derives unless truly unsafe/IO
            if matches!(
                macro_name.as_str(),
                "Debug" | "Clone" | "Copy" | "Default" | "PartialEq" | "Eq"
            ) && !dangerous
                .iter()
                .any(|e| matches!(e, Effect::Unsafe | Effect::Net | Effect::Fs | Effect::Env))
            {
                continue;
            }
            let call_site = def_span.source_callsite();
            if let Some(sr) = span_to_range(tcx, call_site, &self.project_root) {
                let eff_names = dangerous
                    .iter()
                    .map(|e| format!("+{}", e.display_name()))
                    .collect::<Vec<_>>()
                    .join(", ");
                let detail = format!("expands to {eff_names}");
                let audit = MacroAudit {
                    call_site_span: sr.clone(),
                    macro_name: macro_name.clone(),
                    expanded_effects: dangerous.clone(),
                    detail: detail.clone(),
                    expanded_lines: 0,
                    triggered_callees: Vec::new(),
                };
                file_macro_audits
                    .entry(sr.file.clone())
                    .or_default()
                    .push(audit);

                let sev = if self.agent_mode
                    && dangerous
                        .iter()
                        .any(|e| matches!(e, Effect::Unsafe | Effect::Net | Effect::Fs))
                {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                overlay.diagnostics.push(Diagnostic {
                    severity: sev,
                    code: "CL060_MACRO_SIDE_EFFECT".to_string(),
                    message: format!("macro `{macro_name}` expands hidden effects: {eff_names}"),
                    span: Some(sr),
                });
            }
        }

        // Pass 2a: Build StructOverlays (with Freeze + field ownership + matched MacroAudits)
        for &ldid in &struct_ids {
            let def_span = tcx.def_span(ldid);
            if def_span.from_expansion() {
                continue;
            }
            let Some(sr) = span_to_range(tcx, def_span, &self.project_root) else {
                continue;
            };
            let adt_def = tcx.adt_def(ldid);
            let typing_env = TypingEnv::non_body_analysis(tcx, ldid);
            let struct_ty = tcx
                .type_of(ldid)
                .instantiate_identity()
                .skip_normalization();
            let struct_is_freeze = !has_transitive_interior_mutability(tcx, struct_ty, typing_env, 0);

            let mut fields = Vec::new();
            for field in adt_def.all_fields() {
                let fty = tcx
                    .type_of(field.did)
                    .instantiate_identity()
                    .skip_normalization();
                let (ownership, is_freeze, note) = classify_type_ownership(tcx, fty, typing_env);
                let fspan = span_to_range(tcx, tcx.def_span(field.did), &self.project_root)
                    .unwrap_or_else(|| sr.clone());
                fields.push(FieldOverlay {
                    name: field.name.to_string(),
                    span: fspan,
                    ty_display: fty.to_string(),
                    ownership,
                    is_freeze,
                    note,
                });
            }

            // Match macro audits whose call-site sits on or right before this struct
            let item_span = tcx.hir_span_with_body(tcx.local_def_id_to_hir_id(ldid));
            let item_sr =
                span_to_range(tcx, item_span, &self.project_root).unwrap_or_else(|| sr.clone());
            let mut st_audits = Vec::new();
            if let Some(audits) = file_macro_audits.get(&sr.file) {
                for a in audits {
                    if a.call_site_span.line_start + 3 >= item_sr.line_start
                        && a.call_site_span.line_start <= item_sr.line_end
                    {
                        st_audits.push(a.clone());
                    }
                }
            }

            let file_ov = overlay.files.entry(sr.file.clone()).or_default();
            file_ov.structs.push(StructOverlay {
                def_path: normalize_def_path(tcx, ldid.to_def_id()),
                name: tcx.item_name(ldid.to_def_id()).to_string(),
                span: sr,
                is_freeze: struct_is_freeze,
                fields,
                macro_audits: st_audits,
            });
        }

        // Attach remaining file-level macro audits
        for (file, audits) in file_macro_audits {
            overlay.files.entry(file).or_default().macro_audits = audits;
        }

        // Pass 1b + 2b + 4c: Build FunctionOverlays, check `@lock` and `#[clarion::guarded]`
        let mut seen_lock_ids: BTreeSet<String> = BTreeSet::new();

        for &ldid in &user_fn_ids {
            let def_span = tcx.def_span(ldid);
            let Some(sr) = span_to_range(tcx, def_span, &self.project_root) else {
                continue;
            };
            let def_path = normalize_def_path(tcx, ldid.to_def_id());
            let name = tcx.item_name(ldid.to_def_id()).to_string();
            let attrs = parse_clarion_attrs(tcx, ldid.to_def_id());

            let fn_sig = tcx.fn_sig(ldid).skip_binder();
            let typing_env = TypingEnv::non_body_analysis(tcx, ldid);
            let arg_idents = tcx.fn_arg_idents(ldid);

            // Compute canonical HIR signature + contract SHA-256
            let sig_str = fn_sig.skip_binder().to_string();
            let sig_preview = format!("fn {name}{}", sig_str.trim_start_matches("fn"));
            let declared_tags: Vec<String> = attrs
                .declared_effects
                .as_ref()
                .map(|es| es.iter().map(Effect::display_name).collect())
                .unwrap_or_default();
            let canonical_input = format!(
                "def_path={def_path}|sig={}|guarded={}|verified={}|with={:?}",
                fn_sig.skip_binder(),
                attrs.is_guarded,
                attrs.is_verified_core,
                declared_tags
            );
            let canonical_hash = sha256_hex(canonical_input.as_bytes());

            // Collect effective drop sites for this function
            let mut drop_sites = Vec::new();
            let mut param_drop_effects: BTreeMap<String, BTreeSet<Effect>> = BTreeMap::new();
            for de in drop_edges.iter().filter(|d| d.caller == ldid) {
                let dtor_effs: Vec<Effect> = effects_map
                    .get(&de.dtor_local)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default();
                if !dtor_effs.is_empty() {
                    if let Some(vname) = &de.var_name {
                        param_drop_effects
                            .entry(vname.clone())
                            .or_default()
                            .extend(dtor_effs.iter().cloned());
                    }
                    let dspan =
                        span_to_range(tcx, de.span.source_callsite(), &self.project_root)
                            .unwrap_or_else(|| sr.clone());
                    drop_sites.push(DropSite {
                        span: dspan,
                        var_name: de.var_name.clone(),
                        type_name: de.type_name.clone(),
                        drop_def_path: de.drop_def_path.clone(),
                        effects: dtor_effs,
                    });
                }
            }
            if let Some(exts) = ext_drop_sites.get(&ldid) {
                for ex in exts {
                    if let Some(vname) = &ex.var_name {
                        param_drop_effects
                            .entry(vname.clone())
                            .or_default()
                            .extend(ex.effects.iter().cloned());
                    }
                    let dspan =
                        span_to_range(tcx, ex.span.source_callsite(), &self.project_root)
                            .unwrap_or_else(|| sr.clone());
                    drop_sites.push(DropSite {
                        span: dspan,
                        var_name: ex.var_name.clone(),
                        type_name: ex.type_name.clone(),
                        drop_def_path: ex.drop_def_path.clone(),
                        effects: ex.effects.clone(),
                    });
                }
            }

            // Build ParamOverlays with 5-state ownership + Freeze + Drop effects
            let erased_sig = tcx.instantiate_bound_regions_with_erased(fn_sig);
            let inputs = erased_sig.inputs();
            let mut params = Vec::new();
            for (idx, &pty) in inputs.iter().enumerate() {
                let pname = arg_idents
                    .get(idx)
                    .and_then(|opt| opt.map(|id| id.name.to_string()))
                    .unwrap_or_else(|| format!("arg{idx}"));
                let pspan = arg_idents
                    .get(idx)
                    .and_then(|opt| opt.and_then(|id| span_to_range(tcx, id.span, &self.project_root)))
                    .unwrap_or_else(|| sr.clone());
                let (ownership, is_freeze, note) = classify_type_ownership(tcx, pty, typing_env);
                let p_drops: Vec<Effect> = param_drop_effects
                    .get(&pname)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default();
                params.push(ParamOverlay {
                    name: pname,
                    span: pspan,
                    ty_display: pty.to_string(),
                    ownership,
                    is_freeze,
                    note,
                    drop_effects: p_drops,
                });
            }

            let inferred: Vec<Effect> = effects_map
                .get(&ldid)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let panics = panic_sites_map.remove(&ldid).unwrap_or_default();

            // Check effect contract if `#[clarion::guarded]`
            let mut effect_mismatch = false;
            if attrs.is_guarded {
                let allowed: BTreeSet<Effect> = attrs
                    .declared_effects
                    .clone()
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                for eff in &inferred {
                    if !allowed.contains(eff) {
                        effect_mismatch = true;
                        let code = if *eff == Effect::PanicRisk && !attrs.is_verified_core {
                            "CL030_PANIC_RISK"
                        } else if matches!(eff, Effect::Unverified(_)) {
                            "CL050_UNVERIFIED_CAP"
                        } else {
                            "CL040_EFFECT_MISMATCH"
                        };
                        overlay.diagnostics.push(Diagnostic {
                            severity: Severity::Error,
                            code: code.to_string(),
                            message: format!(
                                "guarded function `{def_path}` has undeclared effect `{}` (declared: {:?})",
                                eff.display_name(),
                                declared_tags
                            ),
                            span: Some(sr.clone()),
                        });
                    }
                }
            }

            // Check `@lock` against `clarion.locks.toml` (unless initializing locks)
            if let Some(lock_id) = &attrs.lock_id {
                seen_lock_ids.insert(lock_id.clone());
                if !self.init_locks {
                    match locks_manifest.locks.get(lock_id) {
                        Some(entry) => {
                            if entry.canonical_hir_sha256 != canonical_hash {
                                overlay.diagnostics.push(Diagnostic {
                                    severity: Severity::Error,
                                    code: "CL020_LOCK_MISMATCH".to_string(),
                                    message: format!(
                                        "@lock(\"{lock_id}\") on `{def_path}` modified without human re-sign (expected {}, got {canonical_hash})",
                                        entry.canonical_hir_sha256
                                    ),
                                    span: Some(sr.clone()),
                                });
                            }
                        }
                        None if self.agent_mode => {
                            overlay.diagnostics.push(Diagnostic {
                                severity: Severity::Error,
                                code: "CL020_LOCK_MISMATCH".to_string(),
                                message: format!(
                                    "unapproved new @lock(\"{lock_id}\") on `{def_path}` in --agent mode"
                                ),
                                span: Some(sr.clone()),
                            });
                        }
                        None => {}
                    }
                }
            }

            let file_ov = overlay.files.entry(sr.file.clone()).or_default();
            file_ov.functions.push(FunctionOverlay {
                def_path,
                name,
                span: sr,
                lock_id: attrs.lock_id,
                canonical_hir_sha256: canonical_hash,
                signature_preview: sig_preview,
                inferred_effects: inferred,
                policy_violation: effect_mismatch,
                cap_overrides_used: Vec::new(),
                effect_mismatch,
                params,
                panic_sites: panics,
                drop_sites,
                macro_audits: vec![],
            });
        }

        // Reverse `@lock` check: catch adversarial deletion of `#[clarion::lock]` or locked function!
        if !self.init_locks {
            let crate_prefix = format!("{crate_name}::");
            for (lock_id, entry) in &locks_manifest.locks {
                if entry.def_path.starts_with(&crate_prefix) && !seen_lock_ids.contains(lock_id) {
                    overlay.diagnostics.push(Diagnostic {
                        severity: Severity::Error,
                        code: "CL021_LOCK_MISSING".to_string(),
                        message: format!(
                            "locked contract @lock(\"{lock_id}\") for `{}` was deleted or stripped of its lock attribute",
                            entry.def_path
                        ),
                        span: None,
                    });
                }
            }
        }

        // Persist SemanticOverlay.json
        if let Some(parent) = self.overlay_out.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&overlay) {
            let _ = fs::write(&self.overlay_out, json);
        }

        Compilation::Continue
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_mir_body<'tcx>(
    tcx: TyCtxt<'tcx>,
    ldid: LocalDefId,
    body: &Body<'tcx>,
    typing_env: TypingEnv<'tcx>,
    caps: &CapsLock,
    project_root: &Path,
    diagnostics: &mut Vec<Diagnostic>,
    local_effects: &mut BTreeSet<Effect>,
    local_panics: &mut Vec<PanicSite>,
    call_edges: &mut Vec<(LocalDefId, LocalDefId)>,
    drop_edges: &mut Vec<DropEdge>,
    ext_drop_sites: &mut HashMap<LocalDefId, Vec<ExternalDropSite>>,
) {
    let local_names = build_local_name_map(tcx, ldid, body);

    for bb_data in body.basic_blocks.iter() {
        let term = &bb_data.terminator;
        let term_span = term.source_info.span;

        match &term.kind {
            TerminatorKind::InlineAsm { .. } => {
                local_effects.insert(Effect::Unsafe);
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "CL010_ESCAPE_HATCH".to_string(),
                    message: "unapproved `asm!` inline assembly detected".to_string(),
                    span: span_to_range(tcx, term_span, project_root),
                });
            }
            TerminatorKind::Assert { msg, .. } => {
                let (kind, detail) = classify_assert(msg.as_ref());
                local_effects.insert(Effect::PanicRisk);
                let src_span = term_span.source_callsite();
                if let Some(sr) = span_to_range(tcx, src_span, project_root) {
                    let from_macro = extract_outermost_macro_name(term_span);
                    local_panics.push(PanicSite {
                        span: sr,
                        kind: kind.to_string(),
                        detail: detail.to_string(),
                        from_macro,
                        verification: VerificationStatus::Potential,
                        range_hint: None,
                    });
                }
            }
            TerminatorKind::Call { func, args, .. } => {
                let func_ty = func.ty(&body.local_decls, tcx);
                match func_ty.kind() {
                    ty::FnDef(callee_did, bound_args) => {
                        let generic_args = tcx.instantiate_bound_regions_with_erased(bound_args);

                        // Check for closure / dyn Trait arguments
                        for garg in generic_args.iter() {
                            if let Some(gty) = garg.as_type() {
                                collect_closure_edges(gty, ldid, call_edges);
                            }
                        }
                        for arg in args {
                            let aty = arg.node.ty(&body.local_decls, tcx);
                            collect_closure_edges(aty, ldid, call_edges);
                            if let Some(dyn_trait) = find_dynamic_trait(tcx, aty) {
                                local_effects.insert(Effect::DynamicEffect(dyn_trait));
                            }
                        }

                        // N2: Resolve trait methods & shims through rustc's own Instance solver
                        let resolved = if generic_args.has_infer()
                            || generic_args.has_escaping_bound_vars()
                        {
                            Ok(None)
                        } else {
                            Instance::try_resolve(tcx, typing_env, callee_did, generic_args)
                        };

                        match resolved {
                            Ok(Some(instance)) => match instance.def {
                                InstanceKind::Item(resolved_did) => {
                                    if let Some(callee_local) = resolved_did.as_local() {
                                        call_edges.push((ldid, callee_local));
                                    } else {
                                        record_external_call(
                                            tcx,
                                            typing_env,
                                            caps,
                                            resolved_did,
                                            Some(instance.args),
                                            term_span,
                                            project_root,
                                            local_effects,
                                            local_panics,
                                        );
                                        resolve_trait_obligations_for_call(
                                            tcx,
                                            typing_env,
                                            caps,
                                            ldid,
                                            resolved_did,
                                            instance.args,
                                            term_span,
                                            project_root,
                                            local_effects,
                                            local_panics,
                                            call_edges,
                                        );
                                    }
                                }
                                InstanceKind::Intrinsic(did)
                                | InstanceKind::LlvmIntrinsic(did) => {
                                    record_external_call(
                                        tcx,
                                        typing_env,
                                        caps,
                                        did,
                                        None,
                                        term_span,
                                        project_root,
                                        local_effects,
                                        local_panics,
                                    );
                                }
                                InstanceKind::Virtual(did, _) => {
                                    let trait_path = tcx
                                        .trait_of_assoc(did)
                                        .map(|tid| normalize_def_path(tcx, tid))
                                        .unwrap_or_else(|| normalize_def_path(tcx, did));
                                    local_effects.insert(Effect::DynamicEffect(trait_path));
                                }
                                InstanceKind::Shim(shim) => match shim {
                                    ShimKind::ClosureOnce { closure, .. } => {
                                        if let Some(cl_local) = closure.as_local() {
                                            call_edges.push((ldid, cl_local));
                                        } else {
                                            record_external_call(
                                                tcx,
                                                typing_env,
                                                caps,
                                                closure,
                                                None,
                                                term_span,
                                                project_root,
                                                local_effects,
                                                local_panics,
                                            );
                                        }
                                    }
                                    ShimKind::FnPtr(..) => {
                                        local_effects
                                            .insert(Effect::DynamicEffect("fn_ptr".to_string()));
                                    }
                                    ShimKind::VTable(did) | ShimKind::Reify(did, _) => {
                                        let label = tcx
                                            .trait_of_assoc(did)
                                            .map(|tid| normalize_def_path(tcx, tid))
                                            .unwrap_or_else(|| normalize_def_path(tcx, did));
                                        local_effects.insert(Effect::DynamicEffect(label));
                                    }
                                    ShimKind::ThreadLocal(_) => {
                                        local_effects.insert(Effect::SharedState);
                                    }
                                    ShimKind::DropGlue(_, Some(drop_ty)) => {
                                        record_drop_effects(
                                            tcx,
                                            ldid,
                                            drop_ty,
                                            None,
                                            term_span,
                                            caps,
                                            local_effects,
                                            drop_edges,
                                            ext_drop_sites,
                                        );
                                    }
                                    ShimKind::ConstructCoroutineInClosure {
                                        coroutine_closure_def_id,
                                        ..
                                    } => {
                                        if let Some(cl_local) = coroutine_closure_def_id.as_local()
                                        {
                                            call_edges.push((ldid, cl_local));
                                        }
                                    }
                                    _ => {}
                                },
                            },
                            Ok(None) | Err(_) => {
                                // Unmonomorphized generic `T: Trait` call (e.g. `t.fmt(...)` or `f()`):
                                // NEVER silently treat as pure!
                                let label = tcx
                                    .trait_of_assoc(callee_did)
                                    .map(|tid| normalize_def_path(tcx, tid))
                                    .unwrap_or_else(|| normalize_def_path(tcx, callee_did));
                                local_effects.insert(Effect::DynamicEffect(label));
                            }
                        }
                    }
                    ty::Closure(closure_did, _) => {
                        if let Some(cl_local) = closure_did.as_local() {
                            call_edges.push((ldid, cl_local));
                        }
                    }
                    ty::FnPtr(..) => {
                        local_effects.insert(Effect::DynamicEffect("fn_ptr".to_string()));
                    }
                    _ => {}
                }
            }
            TerminatorKind::Drop { place, .. } => {
                let drop_ty = place.ty(&body.local_decls, tcx).ty;
                let var_name = local_names.get(&place.local).cloned();
                record_drop_effects(
                    tcx,
                    ldid,
                    drop_ty,
                    var_name,
                    term_span,
                    caps,
                    local_effects,
                    drop_edges,
                    ext_drop_sites,
                );
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_pre_steal_snapshot<'tcx>(
    tcx: TyCtxt<'tcx>,
    ldid: LocalDefId,
    snap: PreStealMirSnapshot,
    caps: &CapsLock,
    project_root: &Path,
    diagnostics: &mut Vec<Diagnostic>,
    local_effects: &mut BTreeSet<Effect>,
    local_panics: &mut Vec<PanicSite>,
    call_edges: &mut Vec<(LocalDefId, LocalDefId)>,
    drop_edges: &mut Vec<DropEdge>,
    ext_drop_sites: &mut HashMap<LocalDefId, Vec<ExternalDropSite>>,
) {
    let typing_env = TypingEnv::post_analysis_no_rigid_aliases(tcx, ldid);
    for span in snap.inline_asm_spans {
        local_effects.insert(Effect::Unsafe);
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            code: "CL010_ESCAPE_HATCH".to_string(),
            message: "unapproved `asm!` inline assembly detected".to_string(),
            span: span_to_range(tcx, span, project_root),
        });
    }
    for (span, kind, detail) in snap.assert_panics {
        local_effects.insert(Effect::PanicRisk);
        if let Some(sr) = span_to_range(tcx, span.source_callsite(), project_root) {
            local_panics.push(PanicSite {
                span: sr,
                kind: kind.to_string(),
                detail: detail.to_string(),
                from_macro: extract_outermost_macro_name(span),
                verification: VerificationStatus::Potential,
                range_hint: None,
            });
        }
    }
    for cl_local in snap.closure_calls {
        call_edges.push((ldid, cl_local));
    }
    if snap.has_fn_ptr_call {
        local_effects.insert(Effect::DynamicEffect("fn_ptr".to_string()));
    }
    for (span, callee_did) in snap.call_defs {
        if let Some(callee_local) = callee_did.as_local() {
            call_edges.push((ldid, callee_local));
        } else {
            record_external_call(
                tcx,
                typing_env,
                caps,
                callee_did,
                None,
                span,
                project_root,
                local_effects,
                local_panics,
            );
        }
    }
    for (span, var_name, type_name, dtor_did) in snap.drop_dtors {
        let drop_path = normalize_def_path(tcx, dtor_did);
        if let Some(dtor_local) = dtor_did.as_local() {
            drop_edges.push(DropEdge {
                caller: ldid,
                dtor_local,
                var_name,
                type_name,
                drop_def_path: drop_path,
                span,
            });
        } else {
            let dtor_crate = tcx.crate_name(dtor_did.krate);
            if let CapLookup::Known(effs) =
                lookup_callee_effects_for_crate(caps, Some(dtor_crate.as_str()), &drop_path)
            {
                if !effs.is_empty() {
                    for e in &effs {
                        local_effects.insert(e.clone());
                    }
                    ext_drop_sites
                        .entry(ldid)
                        .or_default()
                        .push(ExternalDropSite {
                            var_name,
                            type_name,
                            drop_def_path: drop_path,
                            span,
                            effects: effs,
                        });
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_drop_effects<'tcx>(
    tcx: TyCtxt<'tcx>,
    caller: LocalDefId,
    drop_ty: Ty<'tcx>,
    var_name: Option<String>,
    term_span: Span,
    caps: &CapsLock,
    local_effects: &mut BTreeSet<Effect>,
    drop_edges: &mut Vec<DropEdge>,
    ext_drop_sites: &mut HashMap<LocalDefId, Vec<ExternalDropSite>>,
) {
    let mut dtors = Vec::new();
    collect_destructors(tcx, drop_ty, &mut dtors, 0);
    for (type_name, dtor_did) in dtors {
        let drop_path = normalize_def_path(tcx, dtor_did);
        if let Some(dtor_local) = dtor_did.as_local() {
            drop_edges.push(DropEdge {
                caller,
                dtor_local,
                var_name: var_name.clone(),
                type_name,
                drop_def_path: drop_path,
                span: term_span,
            });
        } else {
            let dtor_crate = tcx.crate_name(dtor_did.krate);
            if let CapLookup::Known(effs) =
                lookup_callee_effects_for_crate(caps, Some(dtor_crate.as_str()), &drop_path)
            {
                if !effs.is_empty() {
                    for e in &effs {
                        local_effects.insert(e.clone());
                    }
                    ext_drop_sites
                        .entry(caller)
                        .or_default()
                        .push(ExternalDropSite {
                            var_name: var_name.clone(),
                            type_name,
                            drop_def_path: drop_path,
                            span: term_span,
                            effects: effs,
                        });
                }
            }
        }
    }
}

#[inline]
fn is_std_family_crate(krate: &str) -> bool {
    matches!(krate, "core" | "alloc" | "std" | "libc")
}

fn peel_adt_did<'tcx>(mut ty: Ty<'tcx>) -> Option<DefId> {
    for _ in 0..8 {
        match ty.kind() {
            ty::Ref(_, inner, _) => ty = inner,
            ty::RawPtr(inner, _) => ty = inner,
            ty::Adt(adt_def, args) if adt_def.is_box() => {
                if let Some(inner) = args.types().next() {
                    ty = inner;
                } else {
                    return None;
                }
            }
            ty::Adt(adt_def, _) => return Some(adt_def.did()),
            _ => return None,
        }
    }
    None
}

fn record_std_adt_semantic_effects<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    local_effects: &mut BTreeSet<Effect>,
) {
    let Some(adt_did) = peel_adt_did(ty) else {
        return;
    };
    let adt_crate = tcx.crate_name(adt_did.krate);
    if !is_std_family_crate(adt_crate.as_str()) {
        return;
    }
    let adt_path = normalize_def_path(tcx, adt_did);
    if let Some(effs) = lookup_builtin_std_effects_for_crate(Some(adt_crate.as_str()), &adt_path) {
        for e in effs {
            if e != Effect::PanicRisk {
                local_effects.insert(e);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_external_call<'tcx>(
    tcx: TyCtxt<'tcx>,
    typing_env: TypingEnv<'tcx>,
    caps: &CapsLock,
    resolved_did: DefId,
    instance_args: Option<GenericArgs<'tcx>>,
    term_span: Span,
    project_root: &Path,
    local_effects: &mut BTreeSet<Effect>,
    local_panics: &mut Vec<PanicSite>,
) {
    let callee_crate = tcx.crate_name(resolved_did.krate);
    let def_path = normalize_def_path(tcx, resolved_did);

    let mut has_panic = false;
    match lookup_callee_effects_for_crate(caps, Some(callee_crate.as_str()), &def_path) {
        CapLookup::Known(effs) => {
            has_panic = effs.contains(&Effect::PanicRisk);
            for e in effs {
                local_effects.insert(e);
            }
        }
        CapLookup::Unverified(p) => {
            local_effects.insert(Effect::Unverified(p));
        }
    }

    // N2: Use compiler's `impl_of_assoc` + `type_of(impl_did)` directly to classify concrete
    // std/core/alloc trait impls (e.g. `<std::fs::File as Read>::read` -> Fs,
    // `<std::net::TcpStream as Write>::write` -> Net, `<std::sync::LazyLock as Deref>::deref` -> SharedState).
    if is_std_family_crate(callee_crate.as_str()) {
        if let Some(impl_did) = tcx.impl_of_assoc(resolved_did) {
            let impl_ty = if let Some(args) = instance_args {
                let raw = tcx.type_of(impl_did).instantiate(tcx, args);
                if raw.has_infer() || raw.has_escaping_bound_vars() {
                    tcx.type_of(impl_did).skip_binder()
                } else {
                    tcx.normalize_erasing_regions(typing_env, raw)
                }
            } else {
                tcx.type_of(impl_did).skip_binder()
            };
            record_std_adt_semantic_effects(tcx, impl_ty, local_effects);
        }
    }

    // N5: Universal compiler-derived PanicRisk signals on external calls:
    // - `#[track_caller]` (excluding `core::panic::Location::caller`)
    // - diverging `!` return type (excluding `std::process::exit`)
    if matches!(tcx.def_kind(resolved_did), DefKind::Fn | DefKind::AssocFn) {
        let is_track_caller = tcx
            .codegen_fn_attrs(resolved_did)
            .flags
            .contains(CodegenFnAttrFlags::TRACK_CALLER)
            && def_path != "core::panic::Location::caller";
        let is_never = tcx
            .fn_sig(resolved_did)
            .skip_binder()
            .skip_binder()
            .output()
            .is_never()
            && def_path != "std::process::exit";
        if is_track_caller || is_never {
            has_panic = true;
            local_effects.insert(Effect::PanicRisk);
        }
    }

    if has_panic {
        if let Some(sr) = span_to_range(tcx, term_span.source_callsite(), project_root) {
            let pkind = if def_path.contains("Index::index")
                || def_path.contains("IndexMut::index_mut")
                || def_path.ends_with(">::index")
                || def_path.ends_with(">::index_mut")
            {
                "bounds_check"
            } else {
                "panicking_call"
            };
            local_panics.push(PanicSite {
                span: sr,
                kind: pkind.to_string(),
                detail: format!("calls panicking `{def_path}`"),
                from_macro: extract_outermost_macro_name(term_span),
                verification: VerificationStatus::Potential,
                range_hint: None,
            });
        }
    }
}

fn trait_has_callable_methods(tcx: TyCtxt<'_>, trait_did: DefId) -> bool {
    tcx.associated_items(trait_did)
        .in_definition_order()
        .any(|item| item.is_fn())
}

/// Resolve trait obligations on an external generic / default-method call (such as
/// `ToString::to_string::<Foo>`, `Iterator::count::<&Foo>`, `Write::write_all::<TcpStream>`,
/// `Argument::new_display::<T>`) via rustc's own `codegen_select_candidate`.
#[allow(clippy::too_many_arguments)]
fn resolve_trait_obligations_for_call<'tcx>(
    tcx: TyCtxt<'tcx>,
    typing_env: TypingEnv<'tcx>,
    caps: &CapsLock,
    caller_ldid: LocalDefId,
    resolved_did: DefId,
    instance_args: GenericArgs<'tcx>,
    term_span: Span,
    project_root: &Path,
    local_effects: &mut BTreeSet<Effect>,
    local_panics: &mut Vec<PanicSite>,
    call_edges: &mut Vec<(LocalDefId, LocalDefId)>,
) {
    if instance_args.is_empty()
        || instance_args.has_infer()
        || instance_args.has_escaping_bound_vars()
    {
        return;
    }

    let mut visited: HashSet<ty::TraitRef<'tcx>> = HashSet::new();

    // 1. If `resolved_did` is a default method on a trait (e.g. `std::io::Write::write_all`,
    //    `core::iter::Iterator::count`), resolve `Self: Trait` directly!
    if let Some(trait_did) = tcx.trait_of_assoc(resolved_did) {
        let trait_ref = ty::TraitRef::from_assoc(tcx, trait_did, instance_args);
        resolve_single_trait_obligation(
            tcx,
            typing_env,
            caps,
            caller_ldid,
            trait_ref,
            term_span,
            project_root,
            local_effects,
            local_panics,
            call_edges,
            &mut visited,
            0,
        );
    }

    // 2. Resolve trait clauses declared on `resolved_did` (and its parent impl/trait,
    //    e.g. `impl<T: Display + ?Sized> ToString for T` or `Argument::new_display<T: Display>`).
    let predicates = tcx.clauses_of(resolved_did).instantiate(tcx, instance_args);
    for (clause, _) in predicates {
        let kind = clause.kind().skip_normalization();
        if let ty::ClauseKind::Trait(trait_pred) = kind.skip_binder() {
            let trait_ref = tcx.instantiate_bound_regions_with_erased(kind.rebind(trait_pred.trait_ref));
            resolve_single_trait_obligation(
                tcx,
                typing_env,
                caps,
                caller_ldid,
                trait_ref,
                term_span,
                project_root,
                local_effects,
                local_panics,
                call_edges,
                &mut visited,
                0,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_single_trait_obligation<'tcx>(
    tcx: TyCtxt<'tcx>,
    typing_env: TypingEnv<'tcx>,
    caps: &CapsLock,
    caller_ldid: LocalDefId,
    raw_trait_ref: ty::TraitRef<'tcx>,
    term_span: Span,
    project_root: &Path,
    local_effects: &mut BTreeSet<Effect>,
    local_panics: &mut Vec<PanicSite>,
    call_edges: &mut Vec<(LocalDefId, LocalDefId)>,
    visited: &mut HashSet<ty::TraitRef<'tcx>>,
    depth: usize,
) {
    if depth > 4 {
        return;
    }
    let trait_ref = tcx.erase_and_anonymize_regions(raw_trait_ref);
    if trait_ref.has_infer() || trait_ref.has_escaping_bound_vars() {
        return;
    }
    let trait_did = trait_ref.def_id;
    // Skip `Drop` (handled by `TerminatorKind::Drop`) and marker traits with zero methods
    // (`Sized`, `Copy`, `Send`, `Sync`, `Unpin`, `Freeze`, `CoerceUnsized`, etc.).
    if tcx.is_lang_item(trait_did, LangItem::Drop) || !trait_has_callable_methods(tcx, trait_did) {
        return;
    }
    if !visited.insert(trait_ref) {
        return;
    }

    let normalized_ref = tcx.normalize_erasing_regions(typing_env, Unnormalized::new_wip(trait_ref));
    if normalized_ref.has_infer() || normalized_ref.has_escaping_bound_vars() {
        return;
    }

    match tcx.codegen_select_candidate(typing_env.as_query_input(normalized_ref)) {
        Ok(ImplSource::UserDefined(impl_data)) => {
            let impl_did = impl_data.impl_def_id;
            if impl_did.is_local() {
                for item in tcx.associated_items(impl_did).in_definition_order() {
                    if item.is_fn() {
                        if let Some(local_fn) = item.def_id.as_local() {
                            call_edges.push((caller_ldid, local_fn));
                        }
                    }
                }
            } else {
                let impl_crate = tcx.crate_name(impl_did.krate);
                let impl_self_raw = tcx.type_of(impl_did).instantiate(tcx, impl_data.args);
                if !impl_self_raw.has_infer() && !impl_self_raw.has_escaping_bound_vars() {
                    let impl_self_ty = tcx.normalize_erasing_regions(typing_env, impl_self_raw);
                    record_std_adt_semantic_effects(tcx, impl_self_ty, local_effects);
                }

                // For external third-party trait impls (outside std/core/alloc/libc), audit
                // their implemented methods via `caps.lock` so unverified impls cannot hide.
                if !is_std_family_crate(impl_crate.as_str()) {
                    for item in tcx.associated_items(impl_did).in_definition_order() {
                        if item.is_fn() {
                            record_external_call(
                                tcx,
                                typing_env,
                                caps,
                                item.def_id,
                                None,
                                term_span,
                                project_root,
                                local_effects,
                                local_panics,
                            );
                        }
                    }
                }

                // Recurse into blanket impl predicates (e.g. `impl<W: Write> Write for &mut W`
                // or `impl<T: Display> Display for &T` or `impl<I: Iterator> Iterator for Map<I, F>`).
                if !impl_data.args.has_infer() && !impl_data.args.has_escaping_bound_vars() {
                    let nested_preds = tcx.clauses_of(impl_did).instantiate(tcx, impl_data.args);
                    for (clause, _) in nested_preds {
                        let kind = clause.kind().skip_normalization();
                        if let ty::ClauseKind::Trait(nested_pred) = kind.skip_binder() {
                            let nested_ref = tcx.instantiate_bound_regions_with_erased(
                                kind.rebind(nested_pred.trait_ref),
                            );
                            resolve_single_trait_obligation(
                                tcx,
                                typing_env,
                                caps,
                                caller_ldid,
                                nested_ref,
                                term_span,
                                project_root,
                                local_effects,
                                local_panics,
                                call_edges,
                                visited,
                                depth + 1,
                            );
                        }
                    }
                }
            }
        }
        Ok(ImplSource::Param(_)) => {
            // Unmonomorphized generic `T: Trait` -> mark DynamicEffect(Trait), never pure!
            local_effects.insert(Effect::DynamicEffect(normalize_def_path(tcx, trait_did)));
        }
        Ok(ImplSource::Builtin(BuiltinImplSource::Object(_), _)) => {
            local_effects.insert(Effect::DynamicEffect(normalize_def_path(tcx, trait_did)));
        }
        Ok(ImplSource::Builtin(_, _)) => {
            let self_ty = normalized_ref.self_ty();
            match self_ty.kind() {
                ty::Closure(cl_did, _) => {
                    if let Some(cl_local) = cl_did.as_local() {
                        call_edges.push((caller_ldid, cl_local));
                    }
                }
                ty::FnPtr(..) => {
                    local_effects.insert(Effect::DynamicEffect("fn_ptr".to_string()));
                }
                _ => {}
            }
        }
        Err(_) => {
            if normalized_ref.has_param() {
                local_effects.insert(Effect::DynamicEffect(normalize_def_path(tcx, trait_did)));
            }
        }
    }
}

fn check_item_escape_hatches(
    tcx: TyCtxt<'_>,
    ldid: LocalDefId,
    project_root: &Path,
    diags: &mut Vec<Diagnostic>,
) {
    let span = tcx.def_span(ldid);
    if span.from_expansion() {
        return;
    }

    let cg = tcx.codegen_fn_attrs(ldid);
    if cg.symbol_name.is_some() {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "CL010_ESCAPE_HATCH".to_string(),
            message: format!(
                "unapproved `#[no_mangle]` / `#[export_name]` on `{}`",
                normalize_def_path(tcx, ldid.to_def_id())
            ),
            span: span_to_range(tcx, span, project_root),
        });
    }
    if cg.link_section.is_some() {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "CL010_ESCAPE_HATCH".to_string(),
            message: format!(
                "unapproved `#[link_section]` (init_array risk) on `{}`",
                normalize_def_path(tcx, ldid.to_def_id())
            ),
            span: span_to_range(tcx, span, project_root),
        });
    }

    if matches!(
        tcx.def_kind(ldid),
        rustc_hir::def::DefKind::Fn | rustc_hir::def::DefKind::AssocFn
    ) {
        let abi = tcx.fn_sig(ldid).skip_binder().abi();
        if abi != ExternAbi::Rust {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "CL010_ESCAPE_HATCH".to_string(),
                message: format!(
                    "unapproved non-Rust FFI ABI `{abi}` on `{}`",
                    normalize_def_path(tcx, ldid.to_def_id())
                ),
                span: span_to_range(tcx, span, project_root),
            });
        }
    }
}

#[allow(deprecated)]
fn parse_clarion_attrs(tcx: TyCtxt<'_>, def_id: DefId) -> ParsedClarionAttrs {
    let mut parsed = ParsedClarionAttrs::default();
    for attr in tcx.get_all_attrs(def_id) {
        if let Attribute::Parsed(AttributeKind::DocComment { comment, .. }) = attr {
            let doc_str = comment.as_str();
            if let Some(json_str) = doc_str.strip_prefix(CLARION_DOC_PREFIX) {
                if let Ok(payload) = serde_json::from_str::<ClarionAttrPayload>(json_str) {
                    match payload.kind.as_str() {
                        "guarded" => {
                            parsed.is_guarded = true;
                            let effs: Vec<Effect> = payload
                                .with
                                .iter()
                                .filter_map(|t| Effect::from_tag(t))
                                .collect();
                            parsed.declared_effects = Some(effs);
                            if payload.lock.is_some() {
                                parsed.lock_id = payload.lock;
                            }
                        }
                        "lock" => {
                            if payload.lock.is_some() {
                                parsed.lock_id = payload.lock;
                            }
                        }
                        "verified_core" => {
                            parsed.is_verified_core = true;
                            if payload.lock.is_some() {
                                parsed.lock_id = payload.lock;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    parsed
}

fn has_transitive_interior_mutability<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    typing_env: TypingEnv<'tcx>,
    depth: usize,
) -> bool {
    if depth > 6 {
        return false;
    }
    if !ty.is_freeze(tcx, typing_env) {
        return true;
    }
    match ty.kind() {
        ty::Ref(_, inner, mutbl) if !mutbl.is_mut() => {
            has_transitive_interior_mutability(tcx, inner, typing_env, depth + 1)
        }
        ty::Adt(adt_def, args) => {
            let def_path = normalize_def_path(tcx, adt_def.did());
            // Check smart pointers like Arc<T>, Rc<T>, Box<T> for inner !Freeze
            if adt_def.is_box()
                || def_path.starts_with("alloc::sync::Arc")
                || def_path.starts_with("alloc::rc::Rc")
            {
                return args.types().any(|inner| {
                    has_transitive_interior_mutability(tcx, inner, typing_env, depth + 1)
                });
            }
            if adt_def.did().is_local() {
                for field in adt_def.all_fields() {
                    let fty = field.ty(tcx, args).skip_normalization();
                    if has_transitive_interior_mutability(tcx, fty, typing_env, depth + 1) {
                        return true;
                    }
                }
            }
            false
        }
        ty::Tuple(elems) => elems
            .iter()
            .any(|t| has_transitive_interior_mutability(tcx, t, typing_env, depth + 1)),
        ty::Array(elem, _) | ty::Slice(elem) => {
            has_transitive_interior_mutability(tcx, elem, typing_env, depth + 1)
        }
        _ => false,
    }
}

fn classify_type_ownership<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    typing_env: TypingEnv<'tcx>,
) -> (OwnershipKind, bool, Option<String>) {
    match ty.kind() {
        ty::Ref(_, inner, mutbl) => {
            let inner_freeze = !has_transitive_interior_mutability(tcx, inner, typing_env, 0);
            if mutbl.is_mut() {
                (OwnershipKind::Mutate, inner_freeze, None)
            } else if inner_freeze {
                (OwnershipKind::Read, true, None)
            } else {
                (
                    OwnershipKind::SharedMut,
                    false,
                    Some("interior mutability (!Freeze)".to_string()),
                )
            }
        }
        _ => {
            let is_copy = tcx.type_is_copy_modulo_regions(typing_env, ty);
            let is_freeze = !has_transitive_interior_mutability(tcx, ty, typing_env, 0);
            if is_copy {
                (OwnershipKind::Copy, is_freeze, Some("Copy".to_string()))
            } else {
                (OwnershipKind::Take, is_freeze, None)
            }
        }
    }
}

fn classify_assert<O>(msg: &AssertKind<O>) -> (&'static str, &'static str) {
    match msg {
        AssertKind::BoundsCheck { .. } => ("bounds_check", "slice/array index out of bounds"),
        AssertKind::DivisionByZero(..) => ("div_by_zero", "division by zero"),
        AssertKind::RemainderByZero(..) => ("rem_by_zero", "remainder by zero"),
        AssertKind::Overflow(..) | AssertKind::OverflowNeg(..) => {
            ("overflow", "arithmetic overflow")
        }
        AssertKind::MisalignedPointerDereference { .. } => {
            ("misaligned_ptr", "misaligned pointer dereference")
        }
        _ => ("assert_panic", "runtime assertion panic"),
    }
}

fn build_local_name_map<'tcx>(
    tcx: TyCtxt<'tcx>,
    ldid: LocalDefId,
    body: &Body<'tcx>,
) -> BTreeMap<Local, String> {
    let mut map = BTreeMap::new();
    // Map function argument locals (_1, _2, ...) first
    if matches!(
        tcx.def_kind(ldid),
        rustc_hir::def::DefKind::Fn | rustc_hir::def::DefKind::AssocFn
    ) {
        let idents = tcx.fn_arg_idents(ldid);
        for (i, ident_opt) in idents.iter().enumerate() {
            if let Some(id) = ident_opt {
                map.insert(Local::from_usize(i + 1), id.name.to_string());
            }
        }
    }
    // Map debug info locals
    for vdi in &body.var_debug_info {
        if let VarDebugInfoContents::Place(p) = vdi.value {
            if p.projection.is_empty() {
                map.entry(p.local).or_insert_with(|| vdi.name.to_string());
            }
        }
    }
    map
}

fn collect_closure_edges<'tcx>(
    ty: Ty<'tcx>,
    caller: LocalDefId,
    edges: &mut Vec<(LocalDefId, LocalDefId)>,
) {
    match ty.kind() {
        ty::Closure(did, _) => {
            if let Some(cl_local) = did.as_local() {
                edges.push((caller, cl_local));
            }
        }
        ty::Ref(_, inner, _) => collect_closure_edges(inner, caller, edges),
        _ => {}
    }
}

fn find_dynamic_trait<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<String> {
    match ty.kind() {
        ty::Dynamic(preds, ..) => preds
            .principal_def_id()
            .map(|did| normalize_def_path(tcx, did))
            .or_else(|| Some("dyn Trait".to_string())),
        ty::Ref(_, inner, _) => find_dynamic_trait(tcx, inner),
        ty::Adt(adt, args) if adt.is_box() => args
            .types()
            .next()
            .and_then(|t| find_dynamic_trait(tcx, t)),
        _ => None,
    }
}

fn collect_destructors<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    out: &mut Vec<(String, DefId)>,
    depth: usize,
) {
    if depth > 4 {
        return;
    }
    if let ty::Adt(adt_def, args) = ty.kind() {
        if let Some(dtor) = adt_def.destructor(tcx) {
            out.push((tcx.item_name(adt_def.did()).to_string(), dtor.did));
        }
        // Only recurse into local structs/enums so we don't descend into std internals
        if adt_def.did().is_local() {
            for field in adt_def.all_fields() {
                let fty = field.ty(tcx, args).skip_normalization();
                collect_destructors(tcx, fty, out, depth + 1);
            }
        }
    }
}

fn extract_outermost_macro_name(span: Span) -> Option<String> {
    let mut cur = span;
    let mut outermost = None;
    while cur.from_expansion() {
        let expn = cur.ctxt().outer_expn_data();
        if let ExpnKind::Macro(_, sym) = expn.kind {
            outermost = Some(sym.to_string());
        }
        if expn.call_site == cur {
            break;
        }
        cur = expn.call_site;
    }
    outermost
}

fn normalize_def_path(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    let krate = tcx.crate_name(def_id.krate).to_string();
    let path = tcx.def_path_str(def_id);
    if path.starts_with(&format!("{krate}::"))
        || path == krate
        || path.starts_with("std::")
        || path.starts_with("core::")
        || path.starts_with("alloc::")
        || path.starts_with('<')
    {
        path
    } else {
        format!("{krate}::{path}")
    }
}

fn span_to_range(tcx: TyCtxt<'_>, span: Span, project_root: &Path) -> Option<SpanRange> {
    if span.is_dummy() {
        return None;
    }
    let sm = tcx.sess.source_map();
    let lo = sm.lookup_char_pos(span.lo());
    let hi = sm.lookup_char_pos(span.hi());
    let file_path = match &lo.file.name {
        FileName::Real(real) => real
            .local_path()
            .map(|p| {
                let full = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    project_root.join(p)
                };
                full.strip_prefix(project_root)
                    .unwrap_or(p)
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .unwrap_or_else(|| format!("{real:?}")),
        other => format!("{other:?}"),
    };

    let file_start = lo.file.start_pos;
    let byte_start = span.lo().0.saturating_sub(file_start.0);
    let byte_end = span.hi().0.saturating_sub(file_start.0);

    Some(SpanRange {
        file: file_path,
        byte_start,
        byte_end,
        line_start: lo.line,
        col_start: lo.col_display + 1,
        line_end: hi.line,
        col_end: hi.col_display + 1,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}
