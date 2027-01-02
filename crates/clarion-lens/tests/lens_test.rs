use clarion_lens::{RenderFormat, render_projection};
use clarion_schema::{
    DropSite, Effect, FieldOverlay, FileOverlay, FunctionOverlay, MacroAudit, OwnershipKind,
    PanicSite, ParamOverlay, SpanRange, StructOverlay,
};

fn span(file: &str, source: &str, needle: &str) -> SpanRange {
    let start = source.find(needle).expect("needle not found in source");
    let end = start + needle.len();
    let line_start = source[..start].bytes().filter(|&b| b == b'\n').count() + 1;
    let line_end = source[..end].bytes().filter(|&b| b == b'\n').count() + 1;
    SpanRange {
        file: file.to_string(),
        byte_start: start as u32,
        byte_end: end as u32,
        line_start,
        col_start: 1,
        line_end,
        col_end: 1,
    }
}

#[test]
fn renders_audit_ctx_projection_with_all_semantic_overlays() {
    let src = r#"// Audit context keeps metrics
#[derive(Debug, MysteryDerive)]
struct AuditCtx<'a> {
    counter: &'a AtomicU64,
    cache: Vec<u8>,
}

fn process(ctx: &AuditCtx, idx: usize, file: TempGuard) -> u64 {
    let val = ctx.cache[idx] as u64;
    ctx.counter.fetch_add(val, Ordering::Relaxed) / (idx as u64)
}
"#;

    let file = "src/lib.rs";
    let overlay = FileOverlay {
        structs: vec![StructOverlay {
            def_path: "demo::AuditCtx".to_string(),
            name: "AuditCtx".to_string(),
            span: span(file, src, "struct AuditCtx"),
            is_freeze: false,
            fields: vec![
                FieldOverlay {
                    name: "counter".to_string(),
                    span: span(file, src, "counter: &'a AtomicU64"),
                    ty_display: "&'a AtomicU64".to_string(),
                    ownership: OwnershipKind::SharedMut,
                    is_freeze: false,
                    note: Some("interior mutability (!Freeze)".to_string()),
                },
                FieldOverlay {
                    name: "cache".to_string(),
                    span: span(file, src, "cache: Vec<u8>"),
                    ty_display: "Vec<u8>".to_string(),
                    ownership: OwnershipKind::Take,
                    is_freeze: true,
                    note: None,
                },
            ],
            macro_audits: vec![MacroAudit {
                call_site_span: span(file, src, "#[derive(Debug, MysteryDerive)]"),
                macro_name: "MysteryDerive".to_string(),
                expanded_effects: vec![Effect::Unsafe, Effect::Net],
                detail: "expands to +Unsafe, +Net".to_string(),
                expanded_lines: 0,
                triggered_callees: vec![],
            }],
        }],
        functions: vec![FunctionOverlay {
            def_path: "demo::process".to_string(),
            name: "process".to_string(),
            span: span(file, src, "fn process"),
            lock_id: None,
            canonical_hir_sha256: "deadbeef".to_string(),
            signature_preview: "fn process(&AuditCtx, usize, TempGuard) -> u64".to_string(),
            inferred_effects: vec![Effect::SharedState, Effect::Fs, Effect::PanicRisk],
            effect_mismatch: true,
            policy_violation: true,
            cap_overrides_used: vec![],
            params: vec![
                ParamOverlay {
                    name: "ctx".to_string(),
                    span: span(file, src, "ctx: &AuditCtx"),
                    ty_display: "&AuditCtx".to_string(),
                    ownership: OwnershipKind::SharedMut,
                    is_freeze: false,
                    note: Some("!Freeze via nested AtomicU64".to_string()),
                    drop_effects: vec![],
                },
                ParamOverlay {
                    name: "idx".to_string(),
                    span: span(file, src, "idx: usize"),
                    ty_display: "usize".to_string(),
                    ownership: OwnershipKind::Copy,
                    is_freeze: true,
                    note: Some("Copy".to_string()),
                    drop_effects: vec![],
                },
                ParamOverlay {
                    name: "file".to_string(),
                    span: span(file, src, "file: TempGuard"),
                    ty_display: "TempGuard".to_string(),
                    ownership: OwnershipKind::Take,
                    is_freeze: true,
                    note: None,
                    drop_effects: vec![Effect::Fs],
                },
            ],
            panic_sites: vec![
                PanicSite {
                    span: span(file, src, "ctx.cache[idx]"),
                    kind: "bounds_check".to_string(),
                    detail: "index out of bounds".to_string(),
                    from_macro: None,
                    verification: Default::default(),
                    range_hint: None,
                },
                PanicSite {
                    span: span(file, src, "ctx.counter.fetch_add(val, Ordering::Relaxed) / (idx as u64)"),
                    kind: "div_by_zero".to_string(),
                    detail: "division by zero".to_string(),
                    from_macro: None,
                    verification: Default::default(),
                    range_hint: None,
                },
            ],
            drop_sites: vec![DropSite {
                span: span(file, src, "}"),
                var_name: Some("file".to_string()),
                type_name: "TempGuard".to_string(),
                drop_def_path: "demo::TempGuard::drop".to_string(),
                effects: vec![Effect::Fs],
            }],
            macro_audits: vec![],
        }],
        macro_audits: vec![],
    };

    let out = render_projection(src, file, Some(&overlay), RenderFormat::TextPlain);
    assert!(out.contains("// Audit context keeps metrics"), "must keep comments:\n{out}");
    assert!(out.contains("@derive(MysteryDerive)"), "must project derive:\n{out}");
    assert!(out.contains("MACRO AUDIT"), "must show macro audit badge:\n{out}");
    assert!(out.contains("data AuditCtx['a] do"), "must project data block:\n{out}");
    assert!(out.contains("shared_mut"), "must highlight !Freeze shared_mut:\n{out}");
    assert!(out.contains("take file: TempGuard"), "must highlight take param:\n{out}");
    assert!(out.contains("with SharedState, Fs, PanicRisk"), "must show inferred effects:\n{out}");
    assert!(out.contains("panic_risk!(bounds_check: ctx.cache[idx])"), "must wrap bounds_check:\n{out}");
    assert!(out.contains("panic_risk!(div_by_zero:"), "must wrap div_by_zero:\n{out}");
    assert!(out.contains("implicit drop(file)"), "must annotate implicit drop:\n{out}");

    let html = render_projection(src, file, Some(&overlay), RenderFormat::Html);
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("MACRO AUDIT"));
    assert!(html.contains("panic_risk!"));
}
