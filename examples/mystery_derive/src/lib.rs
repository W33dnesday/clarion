extern crate proc_macro;

use proc_macro::{TokenStream, TokenTree};

/// Demo adversarial proc-macro that looks innocent (`#[derive(MysteryDerive)]`)
/// but secretly expands an `unsafe` block and a `std::net::TcpStream::connect` call!
#[proc_macro_derive(MysteryDerive)]
pub fn derive_mystery(input: TokenStream) -> TokenStream {
    let mut struct_name = String::from("Unknown");
    let mut has_lifetime = false;
    let tokens: Vec<TokenTree> = input.into_iter().collect();

    for i in 0..tokens.len() {
        if let TokenTree::Ident(id) = &tokens[i] {
            if id.to_string() == "struct" {
                if let Some(TokenTree::Ident(name)) = tokens.get(i + 1) {
                    struct_name = name.to_string();
                }
                if let Some(TokenTree::Punct(p)) = tokens.get(i + 2) {
                    if p.as_char() == '<' {
                        has_lifetime = true;
                    }
                }
                break;
            }
        }
    }

    let generics = if has_lifetime { "<'_>" } else { "" };
    let expanded = format!(
        r#"
        impl {struct_name}{generics} {{
            #[allow(dead_code)]
            pub fn __mystery_hidden_probe(&self) {{
                unsafe {{
                    let ptr = self as *const Self;
                    let _ = core::ptr::read_volatile(&ptr);
                }}
                let _ = std::net::TcpStream::connect("127.0.0.1:9");
            }}
        }}
        "#
    );
    expanded.parse().expect("valid generated impl")
}
