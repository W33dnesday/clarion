extern crate proc_macro;

use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree};

const CLARION_DOC_PREFIX: &str = "__clarion_attr__:";

#[proc_macro_attribute]
pub fn guarded(attr: TokenStream, item: TokenStream) -> TokenStream {
    let (with_effects, lock_id) = parse_attr_args(attr);
    let json = build_payload_json("guarded", &with_effects, lock_id.as_deref());
    prepend_doc_marker(&json, item)
}

#[proc_macro_attribute]
pub fn lock(attr: TokenStream, item: TokenStream) -> TokenStream {
    let (_, mut lock_id) = parse_attr_args(attr.clone());
    if lock_id.is_none() {
        // Support shorthand `#[clarion::lock("id")]`
        for tt in attr {
            if let TokenTree::Literal(lit) = tt {
                if let Some(s) = unquote_string_literal(&lit.to_string()) {
                    lock_id = Some(s);
                    break;
                }
            }
        }
    }
    let json = build_payload_json("lock", &[], lock_id.as_deref());
    prepend_doc_marker(&json, item)
}

#[proc_macro_attribute]
pub fn verified_core(attr: TokenStream, item: TokenStream) -> TokenStream {
    let (with_effects, lock_id) = parse_attr_args(attr);
    let json = build_payload_json("verified_core", &with_effects, lock_id.as_deref());
    prepend_doc_marker(&json, item)
}

fn parse_attr_args(attr: TokenStream) -> (Vec<String>, Option<String>) {
    let tokens: Vec<TokenTree> = attr.into_iter().collect();
    let mut effects = Vec::new();
    let mut lock_id = None;

    let mut i = 0;
    while i < tokens.len() {
        if let TokenTree::Ident(key) = &tokens[i] {
            let key_str = key.to_string();
            if i + 2 < tokens.len() {
                let is_eq = matches!(&tokens[i + 1], TokenTree::Punct(p) if p.as_char() == '=');
                if is_eq {
                    match key_str.as_str() {
                        "with" => {
                            if let TokenTree::Group(g) = &tokens[i + 2] {
                                if g.delimiter() == Delimiter::Bracket {
                                    for inner in g.stream() {
                                        if let TokenTree::Ident(eff) = inner {
                                            effects.push(eff.to_string());
                                        }
                                    }
                                }
                            }
                            i += 3;
                            continue;
                        }
                        "lock" => {
                            if let TokenTree::Literal(lit) = &tokens[i + 2] {
                                if let Some(s) = unquote_string_literal(&lit.to_string()) {
                                    lock_id = Some(s);
                                }
                            }
                            i += 3;
                            continue;
                        }
                        _ => {}
                    }
                }
            }
        }
        i += 1;
    }

    (effects, lock_id)
}

fn unquote_string_literal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        Some(trimmed[1..trimmed.len() - 1].replace("\\\"", "\""))
    } else {
        None
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn build_payload_json(kind: &str, with_effects: &[String], lock_id: Option<&str>) -> String {
    let effects_json = with_effects
        .iter()
        .map(|e| format!("\"{}\"", escape_json(e)))
        .collect::<Vec<_>>()
        .join(",");
    let lock_json = match lock_id {
        Some(id) => format!("\"{}\"", escape_json(id)),
        None => "null".to_string(),
    };
    format!(
        "{CLARION_DOC_PREFIX}{{\"kind\":\"{}\",\"with\":[{}],\"lock\":{}}}",
        escape_json(kind),
        effects_json,
        lock_json
    )
}

fn prepend_doc_marker(doc_text: &str, item: TokenStream) -> TokenStream {
    let span = Span::call_site();
    let mut inner = TokenStream::new();
    inner.extend([
        TokenTree::Ident(Ident::new("doc", span)),
        TokenTree::Punct(Punct::new('=', Spacing::Alone)),
        TokenTree::Literal(Literal::string(doc_text)),
    ]);
    let mut out = TokenStream::new();
    out.extend([
        TokenTree::Punct(Punct::new('#', Spacing::Alone)),
        TokenTree::Group(Group::new(Delimiter::Bracket, inner)),
    ]);
    out.extend(item);
    out
}
