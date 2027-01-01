use clarion_schema::{
    Effect, FieldOverlay, FileOverlay, FunctionOverlay, MacroAudit, OwnershipKind, PanicSite,
    ParamOverlay, StructOverlay,
};
use ra_ap_syntax::ast::{self, HasAttrs, HasGenericParams, HasName, HasVisibility};
use ra_ap_syntax::{AstNode, Edition, SourceFile, SyntaxKind, SyntaxNode, TextRange};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderFormat {
    TextPlain,
    TextAnsi,
    Html,
}

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_CYAN: &str = "\x1b[36;1m";
const ANSI_RED: &str = "\x1b[31;1m";
const ANSI_YELLOW: &str = "\x1b[33;1m";
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_GREEN: &str = "\x1b[32m";

pub fn render_projection(
    source: &str,
    file_name: &str,
    overlay: Option<&FileOverlay>,
    format: RenderFormat,
) -> String {
    let parse = SourceFile::parse(source, Edition::Edition2024);
    let root = parse.tree();
    let plain = render_plain_clarion(source, &root, overlay);

    match format {
        RenderFormat::TextPlain => plain,
        RenderFormat::TextAnsi => colorize_ansi(&plain),
        RenderFormat::Html => wrap_standalone_html(file_name, &plain, overlay),
    }
}

fn render_plain_clarion(source: &str, root: &SourceFile, overlay: Option<&FileOverlay>) -> String {
    let mut out = String::new();
    let mut emitted_any = false;

    for child in root.syntax().children_with_tokens() {
        match child {
            ra_ap_syntax::NodeOrToken::Token(tok) => {
                if tok.kind() == SyntaxKind::COMMENT {
                    out.push_str(tok.text());
                    out.push('\n');
                    emitted_any = true;
                }
            }
            ra_ap_syntax::NodeOrToken::Node(node) => {
                if let Some(st) = ast::Struct::cast(node.clone()) {
                    if emitted_any && !out.ends_with("\n\n") && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    render_struct(source, &st, overlay, &mut out);
                    out.push('\n');
                    emitted_any = true;
                } else if let Some(func) = ast::Fn::cast(node.clone()) {
                    render_fn(source, &func, overlay, "", &mut out);
                    out.push('\n');
                    emitted_any = true;
                } else if let Some(imp) = ast::Impl::cast(node.clone()) {
                    render_impl(source, &imp, overlay, &mut out);
                    out.push('\n');
                    emitted_any = true;
                } else if let Some(use_item) = ast::Use::cast(node.clone()) {
                    let raw = use_item.syntax().text().to_string();
                    out.push_str(&raw);
                    out.push('\n');
                    emitted_any = true;
                } else {
                    // Fallback: keep other top-level items intact
                    let raw = node.text().to_string();
                    if !raw.trim().is_empty() {
                        out.push_str(raw.trim());
                        out.push_str("\n\n");
                        emitted_any = true;
                    }
                }
            }
        }
    }

    out
}

fn find_struct_overlay<'a>(
    overlay: Option<&'a FileOverlay>,
    name: &str,
    range: TextRange,
) -> Option<&'a StructOverlay> {
    let ov = overlay?;
    let start: u32 = range.start().into();
    let end: u32 = range.end().into();
    ov.structs
        .iter()
        .find(|s| s.name == name && s.span.byte_start >= start && s.span.byte_start <= end)
        .or_else(|| ov.structs.iter().find(|s| s.name == name))
}

fn find_fn_overlay<'a>(
    overlay: Option<&'a FileOverlay>,
    name: &str,
    range: TextRange,
) -> Option<&'a FunctionOverlay> {
    let ov = overlay?;
    let start: u32 = range.start().into();
    let end: u32 = range.end().into();
    ov.functions
        .iter()
        .find(|f| f.name == name && f.span.byte_start >= start && f.span.byte_start <= end)
        .or_else(|| ov.functions.iter().find(|f| f.name == name))
}

fn render_leading_comments(node: &SyntaxNode, indent: &str, out: &mut String) {
    for elem in node.children_with_tokens() {
        match elem {
            ra_ap_syntax::NodeOrToken::Token(tok) => {
                if tok.kind() == SyntaxKind::COMMENT {
                    out.push_str(indent);
                    out.push_str(tok.text());
                    out.push('\n');
                } else if tok.kind() != SyntaxKind::WHITESPACE {
                    break;
                }
            }
            ra_ap_syntax::NodeOrToken::Node(_) => break,
        }
    }
}

fn render_attrs(
    attrs: impl Iterator<Item = ast::Attr>,
    macro_audits: &[MacroAudit],
    file_audits: &[MacroAudit],
    indent: &str,
    out: &mut String,
) {
    for attr in attrs {
        let text = attr.syntax().text().to_string();
        let trimmed = text.trim();
        let attr_range = attr.syntax().text_range();
        let attr_start: u32 = attr_range.start().into();
        let attr_end: u32 = attr_range.end().into();

        // Project `#[derive(A, B)]` into individual `@derive(A)` lines with macro audit badges
        if let Some(inner) = trimmed
            .strip_prefix("#[derive(")
            .and_then(|s| s.strip_suffix(")]"))
        {
            for d in inner.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let matched_audit = macro_audits
                    .iter()
                    .chain(file_audits.iter())
                    .find(|a| {
                        a.macro_name == d
                            || (a.call_site_span.byte_start >= attr_start
                                && a.call_site_span.byte_start <= attr_end
                                && a.macro_name.contains(d))
                    });
                if let Some(audit) = matched_audit {
                    let effs = audit
                        .expanded_effects
                        .iter()
                        .map(|e| format!("+{}", e.display_name()))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let detail = if effs.is_empty() {
                        audit.detail.clone()
                    } else {
                        format!("expands to {effs}")
                    };
                    out.push_str(&format!(
                        "{indent}@derive({d})   // [!] MACRO AUDIT: {detail}\n"
                    ));
                } else {
                    out.push_str(&format!("{indent}@derive({d})\n"));
                }
            }
            continue;
        }

        // Project `#[clarion::...]` cleanly as `@...`
        if let Some(inner) = trimmed
            .strip_prefix("#[clarion::")
            .or_else(|| trimmed.strip_prefix("#[clarion_marks::"))
            .and_then(|s| s.strip_suffix(']'))
        {
            out.push_str(&format!("{indent}@{inner}\n"));
            continue;
        }

        out.push_str(&format!("{indent}{trimmed}\n"));
    }
}

fn convert_generics(raw: &str) -> String {
    // Convert generic angle brackets `<...>` to `[...]` without corrupting `->` or `=>` arrows.
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '<' {
            out.push('[');
        } else if c == '>' {
            let prev = if i > 0 { Some(chars[i - 1]) } else { None };
            if matches!(prev, Some('-') | Some('=')) {
                out.push('>');
            } else {
                out.push(']');
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn render_struct(
    _source: &str,
    st: &ast::Struct,
    overlay: Option<&FileOverlay>,
    out: &mut String,
) {
    render_leading_comments(st.syntax(), "", out);
    let name = st
        .name()
        .map(|n| n.text().to_string())
        .unwrap_or_else(|| "Anon".to_string());
    let st_ov = find_struct_overlay(overlay, &name, st.syntax().text_range());
    let st_audits = st_ov.map(|s| s.macro_audits.as_slice()).unwrap_or(&[]);
    let file_audits = overlay.map(|o| o.macro_audits.as_slice()).unwrap_or(&[]);
    render_attrs(st.attrs(), st_audits, file_audits, "", out);

    let vis = st
        .visibility()
        .map(|v| format!("{} ", v.syntax().text()))
        .unwrap_or_default();
    let generics = st
        .generic_param_list()
        .map(|g| convert_generics(&g.syntax().text().to_string()))
        .unwrap_or_default();
    let freeze_badge = match st_ov {
        Some(ov) if !ov.is_freeze => "   // [!] !Freeze (contains interior mutability)",
        _ => "",
    };
    out.push_str(&format!("{vis}data {name}{generics} do{freeze_badge}\n"));

    if let Some(ast::FieldList::RecordFieldList(fields)) = st.field_list() {
        for field in fields.fields() {
            let fname = field
                .name()
                .map(|n| n.text().to_string())
                .unwrap_or_else(|| "_".to_string());
            let raw_ty = field
                .ty()
                .map(|t| t.syntax().text().to_string())
                .unwrap_or_default();
            let field_ov: Option<&FieldOverlay> =
                st_ov.and_then(|s| s.fields.iter().find(|f| f.name == fname));

            let projected_ty = project_type(&raw_ty, field_ov.map(|f| f.ownership));
            let note = field_ov
                .and_then(|f| f.note.as_ref())
                .map(|n| format!("   // [!] {n}"))
                .unwrap_or_default();
            out.push_str(&format!("    {fname}: {projected_ty}{note}\n"));
        }
    }

    out.push_str("end\n");
}

fn render_impl(
    source: &str,
    imp: &ast::Impl,
    overlay: Option<&FileOverlay>,
    out: &mut String,
) {
    render_leading_comments(imp.syntax(), "", out);
    let self_ty = imp
        .self_ty()
        .map(|t| convert_generics(&t.syntax().text().to_string()))
        .unwrap_or_default();
    let trait_prefix = imp
        .trait_()
        .map(|t| format!("{} for ", convert_generics(&t.syntax().text().to_string())))
        .unwrap_or_default();
    out.push_str(&format!("impl {trait_prefix}{self_ty} do\n"));
    if let Some(items) = imp.assoc_item_list() {
        for item in items.assoc_items() {
            if let ast::AssocItem::Fn(func) = item {
                render_fn(source, &func, overlay, "    ", out);
            }
        }
    }
    out.push_str("end\n");
}

fn project_type(raw_ty: &str, ownership: Option<OwnershipKind>) -> String {
    let trimmed = raw_ty.trim();
    let converted = convert_generics(trimmed);
    match ownership {
        Some(OwnershipKind::SharedMut) => {
            if let Some(rest) = converted.strip_prefix("&mut ") {
                format!("shared_mut {rest}")
            } else if let Some(rest) = converted.strip_prefix('&') {
                // Handle `&'a T` -> `shared_mut['a] T`
                if let Some((lt, inner)) = split_lifetime_ref(rest) {
                    format!("shared_mut[{lt}] {inner}")
                } else {
                    format!("shared_mut {}", rest.trim())
                }
            } else {
                format!("shared_mut {converted}")
            }
        }
        Some(OwnershipKind::Read) => {
            if let Some(rest) = converted.strip_prefix('&') {
                if let Some((lt, inner)) = split_lifetime_ref(rest) {
                    format!("read[{lt}] {inner}")
                } else {
                    format!("read {}", rest.trim())
                }
            } else {
                format!("read {converted}")
            }
        }
        Some(OwnershipKind::Mutate) => {
            if let Some(rest) = converted.strip_prefix("&mut ") {
                format!("mutate {rest}")
            } else if let Some(rest) = converted.strip_prefix('&') {
                if let Some((lt, inner)) = split_lifetime_ref(rest) {
                    let inner = inner.strip_prefix("mut ").unwrap_or(inner);
                    format!("mutate[{lt}] {inner}")
                } else {
                    format!("mutate {}", rest.trim())
                }
            } else {
                format!("mutate {converted}")
            }
        }
        _ => converted,
    }
}

fn split_lifetime_ref(rest: &str) -> Option<(&str, &str)> {
    let trimmed = rest.trim_start();
    if !trimmed.starts_with('\'') {
        return None;
    }
    let idx = trimmed.find(char::is_whitespace)?;
    Some((&trimmed[..idx], trimmed[idx..].trim_start()))
}

fn render_fn(
    source: &str,
    func: &ast::Fn,
    overlay: Option<&FileOverlay>,
    indent: &str,
    out: &mut String,
) {
    render_leading_comments(func.syntax(), indent, out);
    let name = func
        .name()
        .map(|n| n.text().to_string())
        .unwrap_or_else(|| "anon".to_string());
    let fn_ov = find_fn_overlay(overlay, &name, func.syntax().text_range());
    let fn_audits = fn_ov.map(|f| f.macro_audits.as_slice()).unwrap_or(&[]);
    let file_audits = overlay.map(|o| o.macro_audits.as_slice()).unwrap_or(&[]);
    render_attrs(func.attrs(), fn_audits, file_audits, indent, out);

    let vis = func
        .visibility()
        .map(|v| format!("{} ", v.syntax().text()))
        .unwrap_or_default();
    let async_kw = if func.async_token().is_some() {
        "async "
    } else {
        ""
    };
    let generics = func
        .generic_param_list()
        .map(|g| convert_generics(&g.syntax().text().to_string()))
        .unwrap_or_default();
    let ret = func
        .ret_type()
        .map(|r| format!(" {}", convert_generics(&r.syntax().text().to_string())))
        .unwrap_or_default();

    let params: Vec<ast::Param> = func
        .param_list()
        .map(|pl| pl.params().collect())
        .unwrap_or_default();
    let self_param = func.param_list().and_then(|pl| pl.self_param());

    if params.is_empty() && self_param.is_none() {
        out.push_str(&format!("{indent}{vis}{async_kw}fn {name}{generics}(){ret}\n"));
    } else {
        out.push_str(&format!("{indent}{vis}{async_kw}fn {name}{generics}(\n"));
        if let Some(sp) = self_param {
            let sp_ov = fn_ov.and_then(|f| f.params.iter().find(|p| p.name == "self"));
            let sp_text = sp.syntax().text().to_string();
            let note = format_param_note(sp_ov);
            let comma = if params.is_empty() { "" } else { "," };
            out.push_str(&format!("{indent}    {sp_text}{comma}{note}\n"));
        }
        for (idx, param) in params.iter().enumerate() {
            let pname = param
                .pat()
                .map(|p| p.syntax().text().to_string())
                .unwrap_or_else(|| format!("arg{idx}"));
            let raw_ty = param
                .ty()
                .map(|t| t.syntax().text().to_string())
                .unwrap_or_default();
            let p_ov = fn_ov.and_then(|f| {
                f.params
                    .iter()
                    .find(|p| p.name == pname)
                    .or_else(|| f.params.get(idx))
            });
            let ownership = p_ov.map(|p| p.ownership);
            let binding_prefix = match ownership {
                Some(OwnershipKind::Take) => "take ",
                _ => "",
            };
            let proj_ty = project_type(&raw_ty, ownership);
            let comma = if idx + 1 < params.len() { "," } else { "" };
            let note = format_param_note(p_ov);
            out.push_str(&format!(
                "{indent}    {binding_prefix}{pname}: {proj_ty}{comma}{note}\n"
            ));
        }
        out.push_str(&format!("{indent}){ret}\n"));
    }

    // Inferred effect signature header
    if let Some(ov) = fn_ov {
        if !ov.inferred_effects.is_empty() || ov.effect_mismatch {
            let eff_list = if ov.inferred_effects.is_empty() {
                "Pure".to_string()
            } else {
                ov.inferred_effects
                    .iter()
                    .map(Effect::display_name)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let mismatch_tag = if ov.effect_mismatch {
                "   // [!] EFFECT MISMATCH with declared contract!"
            } else {
                ""
            };
            out.push_str(&format!("{indent}    with {eff_list}{mismatch_tag}\n"));
        } else {
            out.push_str(&format!("{indent}    with Pure\n"));
        }
    }

    out.push_str(&format!("{indent}do\n"));

    if let Some(body) = func.body() {
        let body_range = body.syntax().text_range();
        let start: usize = body_range.start().into();
        let end: usize = body_range.end().into();
        let mut inner_start = start;
        let mut inner_end = end;
        if source.as_bytes().get(inner_start) == Some(&b'{') {
            inner_start += 1;
        }
        if inner_end > inner_start && source.as_bytes().get(inner_end - 1) == Some(&b'}') {
            inner_end -= 1;
        }

        let panic_sites: &[PanicSite] = fn_ov.map(|f| f.panic_sites.as_slice()).unwrap_or(&[]);
        let body_projected = project_body_with_panics(source, inner_start, inner_end, panic_sites);
        for line in body_projected.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let clean = trimmed.trim_end_matches(';');
            out.push_str(&format!("{indent}    {clean}\n"));
        }

        // Annotate implicit drops at scope exit
        if let Some(ov) = fn_ov {
            let mut seen = BTreeSet::new();
            for drop_site in &ov.drop_sites {
                let var = drop_site.var_name.as_deref().unwrap_or("_");
                let effs = drop_site
                    .effects
                    .iter()
                    .map(Effect::display_name)
                    .collect::<Vec<_>>()
                    .join(", ");
                let key = format!("{var}|{}|{effs}", drop_site.drop_def_path);
                if seen.insert(key) {
                    out.push_str(&format!(
                        "{indent}    // <-- [!] implicit drop({var}) triggers {} with {effs}\n",
                        drop_site.drop_def_path
                    ));
                }
            }
        }
    }

    out.push_str(&format!("{indent}end\n"));
}

fn format_param_note(p_ov: Option<&ParamOverlay>) -> String {
    let Some(p) = p_ov else {
        return String::new();
    };
    let mut parts = Vec::new();
    if let Some(n) = &p.note {
        parts.push(n.clone());
    }
    if !p.drop_effects.is_empty() {
        let effs = p
            .drop_effects
            .iter()
            .map(Effect::display_name)
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("[!] implicit drop_effect!({effs}) on scope exit"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("   // {}", parts.join("; "))
    }
}

/// Applies non-overlapping inline `panic_risk!(kind: expr)` wrappers to body slice using exact byte spans.
fn project_body_with_panics(
    source: &str,
    inner_start: usize,
    inner_end: usize,
    panic_sites: &[PanicSite],
) -> String {
    let mut sites: Vec<(usize, usize, &PanicSite)> = panic_sites
        .iter()
        .filter_map(|p| {
            let mut s = p.span.byte_start as usize;
            let e = p.span.byte_end as usize;
            if s < inner_start || e > inner_end || s >= e {
                return None;
            }
            // rustc's `Index::index` MIR call span covers `[idx]`; expand left to include
            // the contiguous receiver expression (e.g., `ctx.cache[idx]`).
            if p.kind == "bounds_check" && source.as_bytes().get(s) == Some(&b'[') {
                while s > inner_start {
                    let prev = source.as_bytes()[s - 1];
                    if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.' {
                        s -= 1;
                    } else {
                        break;
                    }
                }
            }
            Some((s, e, p))
        })
        .collect();
    // Sort by start asc, then larger span first
    sites.sort_by_key(|(s, e, _)| (*s, std::cmp::Reverse(*e)));

    // Keep non-overlapping spans
    let mut selected: Vec<(usize, usize, &PanicSite)> = Vec::new();
    let mut cursor = inner_start;
    for (s, e, site) in sites {
        if s >= cursor {
            selected.push((s, e, site));
            cursor = e;
        }
    }

    let mut out = String::new();
    let mut pos = inner_start;
    for (s, e, site) in selected {
        if s > pos {
            out.push_str(&source[pos..s]);
        }
        let expr = source[s..e].trim();
        out.push_str(&format!("panic_risk!({}: {expr})", site.kind));
        pos = e;
    }
    if pos < inner_end {
        out.push_str(&source[pos..inner_end]);
    }
    out
}

fn colorize_ansi(plain: &str) -> String {
    let mut out = String::with_capacity(plain.len() + 256);
    for line in plain.lines() {
        if line.contains("[!]") || line.contains("panic_risk!") || line.contains("EFFECT MISMATCH") {
            let colored = line
                .replace("panic_risk!", &format!("{ANSI_RED}panic_risk!{ANSI_RESET}"))
                .replace("shared_mut", &format!("{ANSI_RED}shared_mut{ANSI_RESET}"))
                .replace("[!]", &format!("{ANSI_RED}[!]{ANSI_RESET}"));
            out.push_str(&colored);
        } else if line.trim_start().starts_with("//") {
            out.push_str(&format!("{ANSI_DIM}{line}{ANSI_RESET}"));
        } else if line.trim_start().starts_with("with Pure") {
            out.push_str(&format!("{ANSI_GREEN}{line}{ANSI_RESET}"));
        } else if line.trim_start().starts_with("data ")
            || line.trim_start().starts_with("pub data ")
            || line.trim_start().starts_with("fn ")
            || line.trim_start().starts_with("pub fn ")
            || line.trim_start().starts_with("impl ")
            || line.trim() == "do"
            || line.trim() == "end"
        {
            out.push_str(&format!("{ANSI_CYAN}{line}{ANSI_RESET}"));
        } else if line.contains("take ") || line.contains("shared_mut") {
            let colored = line
                .replace("take ", &format!("{ANSI_YELLOW}take {ANSI_RESET}"))
                .replace("shared_mut", &format!("{ANSI_RED}shared_mut{ANSI_RESET}"));
            out.push_str(&colored);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn wrap_standalone_html(file_name: &str, plain: &str, overlay: Option<&FileOverlay>) -> String {
    let fn_count = overlay.map(|o| o.functions.len()).unwrap_or(0);
    let panic_count: usize = overlay
        .map(|o| o.functions.iter().map(|f| f.panic_sites.len()).sum())
        .unwrap_or(0);
    let drop_count: usize = overlay
        .map(|o| o.functions.iter().map(|f| f.drop_sites.len()).sum())
        .unwrap_or(0);
    let macro_count: usize = overlay
        .map(|o| {
            o.macro_audits.len()
                + o.structs.iter().map(|s| s.macro_audits.len()).sum::<usize>()
                + o.functions.iter().map(|f| f.macro_audits.len()).sum::<usize>()
        })
        .unwrap_or(0);

    let mut body_lines = String::new();
    for (idx, line) in plain.lines().enumerate() {
        let escaped = escape_html(line);
        let cls = if line.contains("[!]") || line.contains("panic_risk!") {
            "line risk"
        } else if line.trim_start().starts_with("with Pure") {
            "line pure"
        } else if line.trim_start().starts_with("//") {
            "line comment"
        } else {
            "line"
        };
        body_lines.push_str(&format!(
            "<div class=\"{cls}\"><span class=\"ln\">{:>4}</span><span class=\"code\">{escaped}</span></div>\n",
            idx + 1
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Clarion Audit Lens — {title}</title>
<style>
  body {{ background: #0f172a; color: #e2e8f0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; margin: 0; padding: 24px; }}
  .header {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px 20px; margin-bottom: 18px; }}
  .header h1 {{ margin: 0 0 8px 0; font-size: 18px; color: #38bdf8; }}
  .badges {{ display: flex; gap: 10px; flex-wrap: wrap; font-size: 13px; }}
  .badge {{ background: #0f172a; border: 1px solid #475569; border-radius: 6px; padding: 4px 10px; }}
  .badge.warn {{ border-color: #ef4444; color: #fca5a5; }}
  .code-box {{ background: #020617; border: 1px solid #1e293b; border-radius: 10px; padding: 14px 0; overflow-x: auto; }}
  .line {{ display: flex; padding: 1px 16px; white-space: pre; line-height: 1.55; font-size: 13.5px; }}
  .line.risk {{ background: rgba(239, 68, 68, 0.14); border-left: 3px solid #ef4444; }}
  .line.pure {{ background: rgba(34, 197, 94, 0.10); color: #86efac; }}
  .line.comment {{ color: #94a3b8; }}
  .ln {{ color: #475569; user-select: none; margin-right: 16px; min-width: 36px; text-align: right; }}
</style>
</head>
<body>
  <div class="header">
    <h1>Clarion Read-Only Audit Lens: {title}</h1>
    <div class="badges">
      <span class="badge">Functions: {fn_count}</span>
      <span class="badge warn">Panic Risks: {panic_count}</span>
      <span class="badge warn">Implicit Drop Effects: {drop_count}</span>
      <span class="badge warn">Macro Audits: {macro_count}</span>
    </div>
  </div>
  <div class="code-box">
{body_lines}  </div>
</body>
</html>
"#,
        title = escape_html(file_name)
    )
}
