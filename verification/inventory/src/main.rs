//! Inventory explicit unsafe syntax in first-party Rust sources before cfg expansion.
mod anchors;

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::Command;

use proc_macro2::{Delimiter, LineColumn, Span, TokenStream, TokenTree};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Meta};

struct Scope {
    span: Span,
    name: String,
    cfg: Vec<String>,
}

#[derive(Default)]
struct Scopes(Vec<Scope>);

impl Scopes {
    fn add(&mut self, span: Span, name: String, attrs: &[Attribute]) {
        let cfg = attrs
            .iter()
            .filter_map(|attr| match &attr.meta {
                Meta::List(list) if list.path.is_ident("cfg") => Some(list.tokens.to_string()),
                Meta::List(list) if list.path.is_ident("cfg_attr") => {
                    Some(list.to_token_stream().to_string())
                }
                _ => None,
            })
            .collect();
        self.0.push(Scope { span, name, cfg });
    }

    fn context(&self, location: LineColumn) -> (String, Vec<&str>) {
        let mut names = Vec::new();
        let mut cfg = Vec::new();
        for scope in &self.0 {
            if scope.span.start() <= location && location < scope.span.end() {
                if !scope.name.is_empty() {
                    names.push(scope.name.as_str());
                }
                cfg.extend(scope.cfg.iter().map(String::as_str));
            }
        }
        (names.join("::"), cfg)
    }
}

impl<'ast> Visit<'ast> for Scopes {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.add(item.span(), item.sig.ident.to_string(), &item.attrs);
        visit::visit_item_fn(self, item);
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.add(item.span(), item.ident.to_string(), &item.attrs);
        visit::visit_item_mod(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let mut name = item.self_ty.to_token_stream().to_string();
        if let Some((_, path, _)) = &item.trait_ {
            name = format!("{name} as {}", path.to_token_stream());
        }
        self.add(item.span(), name, &item.attrs);
        visit::visit_item_impl(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.add(item.span(), item.sig.ident.to_string(), &item.attrs);
        visit::visit_impl_item_fn(self, item);
    }

    fn visit_expr_block(&mut self, expr: &'ast syn::ExprBlock) {
        self.add(expr.span(), String::new(), &expr.attrs);
        visit::visit_expr_block(self, expr);
    }

    fn visit_field_value(&mut self, field: &'ast syn::FieldValue) {
        self.add(field.span(), String::new(), &field.attrs);
        visit::visit_field_value(self, field);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        self.add(local.span(), String::new(), &local.attrs);
        visit::visit_local(self, local);
    }
}

// Walk macro bodies as tokens too. Quoted strings and comments cannot register sites.
fn keywords(tokens: TokenStream, sites: &mut Vec<(LineColumn, String)>) {
    let mut iter = tokens.into_iter().peekable();
    while let Some(token) = iter.next() {
        match token {
            TokenTree::Ident(id) if id == "unsafe" => {
                let kind = match iter.peek() {
                    Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
                        "block".into()
                    }
                    Some(TokenTree::Ident(id)) => id.to_string(),
                    _ => "keyword".into(),
                };
                sites.push((id.span().start(), kind));
            }
            TokenTree::Group(group) => keywords(group.stream(), sites),
            _ => {}
        }
    }
}

fn classify(path: &str) -> Result<(&str, &str), Box<dyn Error>> {
    let manifest = Path::new(path)
        .ancestors()
        .find(|dir| dir.join("Cargo.toml").is_file())
        .ok_or("Rust file outside a Cargo package")?;
    let (package, artifact) = match manifest.to_str().unwrap_or("") {
        "" => ("masque-server", "masque-server"),
        "tools/masque-probe" => ("masque-probe", "masque-probe"),
        "crates/masque-wire" => ("masque-wire", "masque-server,masque-probe"),
        "tools/masque-e2e" => ("masque-e2e", "development"),
        "fuzz" => ("masque-server-fuzz", "development"),
        "verification/rust" => ("masque-production-proofs", "development"),
        "verification/inventory" => ("masque-verification-inventory", "development"),
        other => return Err(format!("classify unsafe sites in new package {other}").into()),
    };
    let relative = Path::new(path).strip_prefix(manifest)?;
    Ok((
        package,
        if relative.starts_with("src") {
            artifact
        } else {
            "development"
        },
    ))
}

/// Point reviewers at the local safety contract, including comments placed
/// immediately inside the unsafe expression or on its enclosing unsafe fn.
fn contract_line(lines: &[&str], site: usize) -> Option<usize> {
    let index = site - 1;
    let marker = |at: usize| {
        lines[at].trim_start().starts_with("// SAFETY:")
            || lines[at].trim_start().starts_with("/// # Safety")
    };
    // A contract inside a block belongs to this site only while the
    // opening brace on the site line is still unmatched.
    let text = lines[index];
    if text.matches('{').count() > text.matches('}').count() {
        for (at, line) in lines.iter().enumerate().skip(index + 1).take(3) {
            if marker(at) {
                return Some(at + 1);
            }
            if line.contains("unsafe") || line.contains('}') {
                break;
            }
        }
    }
    // Permit the declaration or cfg attribute immediately owning a split
    // expression. Crossing a completed statement or closing brace can attach
    // a sibling block's contract to an undocumented site.
    lines[..index]
        .iter()
        .enumerate()
        .rev()
        .take_while(|(_, line)| {
            let text = line.trim();
            text.starts_with("//")
                || text.starts_with("#[")
                || (text.starts_with("let ") && text.ends_with('='))
        })
        .find(|(at, _)| marker(*at))
        .map(|(at, _)| at + 1)
}

// Evaluate cfg with test=false. All other predicates are unknown because the
// ledger covers every release platform. Only provably false means test-only.
fn release_cfg(meta: &Meta) -> Option<bool> {
    use syn::punctuated::Punctuated;
    if meta.path().is_ident("test") {
        return Some(false);
    }
    let Meta::List(list) = meta else { return None };
    let args = list
        .parse_args_with(Punctuated::<Meta, syn::Token![,]>::parse_terminated)
        .ok()?;
    let mut values = args.iter().map(release_cfg);
    if list.path.is_ident("not") && args.len() == 1 {
        return values.next()?.map(|v| !v);
    }
    let all = list.path.is_ident("all");
    if !all && !list.path.is_ident("any") {
        return None;
    }
    let mut result = Some(all);
    for value in values {
        if value == Some(!all) {
            return value;
        }
        if value.is_none() {
            result = None;
        }
    }
    result
}

fn inventory() -> Result<String, Box<dyn Error>> {
    let output = Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "*.rs",
        ])
        .output()?;
    if !output.status.success() {
        return Err("git ls-files failed".into());
    }
    let mut result = String::from(
        "crate\tartifact\tfile\tline:column\tenclosing item\tlocal cfg\tunsafe kind\tcontract line\n",
    );
    let paths: BTreeSet<_> = std::str::from_utf8(&output.stdout)?
        .split_terminator('\0')
        .collect();
    for path in paths {
        let src = fs::read_to_string(path)?;
        let lines: Vec<_> = src.lines().collect();
        let file = syn::parse_file(&src).map_err(|err| format!("{path}: {err}"))?;
        let mut sites = Vec::new();
        keywords(file.to_token_stream(), &mut sites);
        if sites.is_empty() {
            continue;
        }
        let mut scopes = Scopes::default();
        scopes.add(file.span(), String::new(), &file.attrs);
        scopes.visit_file(&file);
        let (package, artifact) = classify(path)?;
        for (location, kind) in sites {
            let (item, cfg) = scopes.context(location);
            let role = if cfg.iter().any(|c| {
                syn::parse_str::<Meta>(c)
                    .ok()
                    .and_then(|meta| release_cfg(&meta))
                    == Some(false)
            }) {
                "development"
            } else {
                artifact
            };
            let conditions = if cfg.is_empty() {
                "all".into()
            } else {
                cfg.join(" && ")
            };
            let contract = contract_line(&lines, location.line).ok_or_else(|| {
                format!("{path}:{} needs an adjacent safety contract", location.line)
            })?;
            result.push_str(&format!(
                "{package}\t{role}\t{path}\t{}:{}\t{item}\t{conditions}\t{kind}\t{contract}\n",
                location.line,
                location.column + 1
            ));
        }
    }
    Ok(result)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [action, path, method, guard] = args.as_slice()
        && action == "anchor"
    {
        println!("{}", anchors::count(path, method, guard)?);
        return Ok(());
    }
    let actual = inventory()?;
    match std::env::args().nth(1).as_deref() {
        Some("list") => print!("{actual}"),
        Some("check") => {
            if actual != fs::read_to_string("verification/unsafe.tsv")? {
                return Err("unsafe inventory changed; review the output of 'cargo run --locked -q --manifest-path verification/inventory/Cargo.toml -- list' against verification/unsafe.tsv".into());
            }
        }
        _ => return Err("use 'list' or 'check' from the repository root".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_composite_test_predicates() {
        for (predicate, expected) in [
            ("all(test, unix)", Some(false)),
            ("not(test)", Some(true)),
            ("any(test, unix)", None),
            ("not(any(test, unix))", None),
        ] {
            assert_eq!(release_cfg(&syn::parse_str(predicate).unwrap()), expected);
        }
    }

    #[test]
    fn adjacent_blocks_keep_separate_contracts() {
        let lines = [
            "// SAFETY: first.",
            "let a = unsafe { first() };",
            "// SAFETY: second.",
            "let b = unsafe { second() };",
        ];
        assert_eq!(contract_line(&lines, 2), Some(1));
        assert_eq!(contract_line(&lines, 4), Some(3));
        let nested = [
            "unsafe {",
            "    // SAFETY: belongs to first.",
            "    first()",
            "}",
            "unsafe { second() }",
        ];
        assert_eq!(contract_line(&nested, 1), Some(2));
        assert_eq!(contract_line(&nested, 5), None);
    }

    #[test]
    fn keeps_disabled_and_macro_syntax_and_ignores_documentation_and_literals() {
        let file = syn::parse_file(
            r#"
            //! unsafe in documentation
            #[cfg(target_os = "linux")]
            mod platform {
                unsafe fn wrapper() {
                    let _ = "unsafe";
                    // unsafe in a comment
                    helper!(unsafe { operation() });
                }
            }
        "#,
        )
        .unwrap();
        let mut sites = Vec::new();
        keywords(file.to_token_stream(), &mut sites);
        let mut scopes = Scopes::default();
        scopes.visit_file(&file);
        assert_eq!(sites.len(), 2);
        assert_eq!(sites[0].1, "fn");
        assert_eq!(sites[1].1, "block");
        for (location, _) in sites {
            let (item, cfg) = scopes.context(location);
            assert_eq!(item, "platform::wrapper");
            assert_eq!(cfg, [r#"target_os = "linux""#]);
        }
    }
}
