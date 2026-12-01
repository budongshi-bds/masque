//! Extract guards from their syntactic role within a named method.
use quote::ToTokens;
use std::{error::Error, fs};
use syn::visit::{self, Visit};

#[derive(Default)]
struct Candidates(Vec<String>);

impl Candidates {
    fn add(&mut self, node: impl ToTokens) {
        self.0.push(node.to_token_stream().to_string());
    }
}

impl<'ast> Visit<'ast> for Candidates {
    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init
            && init.diverge.is_some()
        {
            let pat = &node.pat;
            let value = &init.expr;
            self.add(quote::quote!(let #pat = #value));
        }
        visit::visit_local(self, node);
    }
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.add(&node.cond);
        visit::visit_expr_if(self, node);
    }
    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.add(&node.expr);
        visit::visit_expr_for_loop(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.add(node);
        visit::visit_expr_call(self, node);
    }
}

pub fn count(source: &str, method: &str, guard: &str) -> Result<usize, Box<dyn Error>> {
    let file = syn::parse_file(&fs::read_to_string(source)?)?;
    let expected = guard.parse::<proc_macro2::TokenStream>()?.to_string();
    let mut candidates = Candidates::default();
    for item in file.items {
        if let syn::Item::Impl(item) = item {
            for member in item.items {
                if let syn::ImplItem::Fn(f) = member
                    && f.sig.ident == method
                {
                    candidates.visit_block(&f.block);
                }
            }
        }
    }
    Ok(candidates.0.iter().filter(|s| **s == expected).count())
}
