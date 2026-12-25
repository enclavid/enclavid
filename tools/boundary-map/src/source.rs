//! What the crates say, read by syn: each end's `boundary!`, each `#[protocol]`
//! and the doors that call it, each closing in code, each log line, and the
//! types they name.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use quote::ToTokens;
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, FnArg, GenericArgument, Ident, ImplItem, ItemImpl, ItemTrait, Lit, LitStr,
    Meta, Pat, PathArguments, ReturnType, Token, TraitItem, Type, TypeParamBound, WherePredicate,
    braced, bracketed, parenthesized,
};

use crate::covert;
use crate::model::{
    Answer, Arg, Concern, Crossing, Door, End, Kind, LogArg, LogLine, Method, Protocol, Width,
};

/// A closing in code, as the source writes it.
pub struct Closing {
    pub file: String,
    pub line: usize,
    pub role: &'static str,
    pub function: String,
    pub direction: &'static str,
    pub peel: String,
    pub concern: String,
    pub kind: String,
    pub class: String,
    pub reason: String,
    pub work: Option<String>,
    pub width: Option<Width>,
}

/// A type the crates define.
pub struct Defined {
    pub name: String,
    pub krate: String,
    pub file: String,
    pub line: usize,
    pub doc: String,
}

pub struct Source {
    pub concerns: Vec<Concern>,
    pub crates_of: BTreeMap<&'static str, Vec<String>>,
    pub protocols: Vec<Protocol>,
    pub ends: Vec<End>,
    pub closings: Vec<Closing>,
    /// The answers to the covert-channel concern, in the order they are
    /// written: the declared ones and those given in code.
    pub covert: Vec<covert::Answer>,
    pub logs: Vec<LogLine>,
    pub defined: Vec<Defined>,
    /// What each type the crates define holds: the types its fields and
    /// variants name, and those its own methods take wrapped.
    pub contains: BTreeMap<String, BTreeSet<String>>,
}

/// The fleet's roles, in the order the map lists them; `shared` is what more
/// than one of them links.
pub const ROLES: &[&str] = &[
    "api",
    "execution-worker",
    "compile-worker",
    "storage",
    "hatch",
    "gateway",
    "timesync",
    "shared",
];

/// The role a file is built into; none for what runs outside the fleet.
pub fn role_of(file: &str) -> Option<&'static str> {
    let krate = file.strip_prefix("crates/")?.split('/').next()?;
    Some(match krate {
        "api" | "storage-client" | "hatch-client" => "api",
        "engine-executor"
        | "engine-executor-child"
        | "engine-executor-inference"
        | "engine-executor-media" => "execution-worker",
        "engine-compiler" | "engine-compiler-child" => "compile-worker",
        "storage" => "storage",
        "hatch" => "hatch",
        "gateway" => "gateway",
        "timesync" => "timesync",
        "cli" | "host-relay" => return None,
        _ => "shared",
    })
}

/// The first sentence of a doc's first paragraph. A sentence ends at a stop
/// before a space or the end, whatever the next one starts with — `api` starts
/// one in lower case — but not inside backticks, and not after an
/// abbreviation.
pub fn summary(doc: &str) -> String {
    const ABBREVIATIONS: &[&str] = &["e.g", "i.e", "etc", "vs", "cf"];
    let para = doc
        .split("\n\n")
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let chars: Vec<char> = para.chars().collect();
    let mut code = false;
    let mut word = 0;
    for (i, &c) in chars.iter().enumerate() {
        match c {
            ' ' => word = i + 1,
            '`' => code = !code,
            '.' | '!' | '?' if !code && chars.get(i + 1).is_none_or(|n| *n == ' ') => {
                let before: String = chars[word..i].iter().collect();
                let before = before.trim_start_matches(|c: char| !c.is_alphanumeric());
                if !ABBREVIATIONS.contains(&before.to_lowercase().as_str()) {
                    return chars[..=i].iter().collect();
                }
            }
            _ => {}
        }
    }
    para
}

/// A string literal's text as it reads: its lines' words joined by one space,
/// a blank line kept as a paragraph break.
fn tidy(text: &str) -> String {
    let mut paragraphs: Vec<String> = Vec::new();
    let mut words: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            if !words.is_empty() {
                paragraphs.push(words.join(" "));
                words.clear();
            }
        } else {
            words.extend(line.split_whitespace());
        }
    }
    if !words.is_empty() {
        paragraphs.push(words.join(" "));
    }
    paragraphs.join("\n\n")
}

pub fn read(root: &Path) -> Result<Source> {
    let concerns = markers(root)?;
    let classes: BTreeMap<(String, String), String> = concerns
        .iter()
        .flat_map(|c| {
            c.kinds
                .iter()
                .map(move |k| ((c.name.clone(), k.name.clone()), k.class.clone()))
        })
        .collect();

    let mut files = Vec::new();
    collect(&root.join("crates"), &mut files)?;
    files.sort();
    let mut scan = Scan::default();
    let mut crates_of: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for path in files {
        let file = path
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");
        if passed_over(&file) {
            continue;
        }
        let Some(role) = role_of(&file) else { continue };
        let krate = file.split('/').nth(1).unwrap_or_default().to_string();
        let list = crates_of.entry(role).or_default();
        if !list.contains(&krate) {
            list.push(krate);
        }
        let text = std::fs::read_to_string(&path)?;
        let parsed = syn::parse_file(&text).with_context(|| format!("parsing {file}"))?;
        let mut reader = Reader {
            file: &file,
            role,
            scan: &mut scan,
            functions: Vec::new(),
            impls: Vec::new(),
            classes: &classes,
            error: None,
        };
        reader.visit_file(&parsed);
        if let Some(e) = reader.error {
            return Err(e);
        }
    }

    let mut protocols = std::mem::take(&mut scan.protocols);
    for (contract, doors) in &scan.doors {
        let Some(p) = protocols.iter_mut().find(|p| &p.name == contract) else {
            bail!("doors call {contract}, which no #[protocol] declares");
        };
        for m in &mut p.methods {
            m.door = doors.get(&m.name).cloned();
        }
    }

    let ends = scan
        .decls
        .iter()
        .map(|(file, role, at, decl)| End {
            id: format!("{role}/{}", decl.name),
            name: decl.name.to_string(),
            role,
            file: file.clone(),
            line: *at,
            doc: decl.doc.clone(),
            observer: decl.observer.clone(),
            calls: decl.calls.iter().map(last_ident).collect(),
            serves: decl.serves.iter().map(last_ident).collect(),
            crossings: crossings(decl, &classes),
        })
        .collect();

    Ok(Source {
        concerns,
        crates_of,
        protocols,
        ends,
        closings: scan.closings,
        covert: scan.covert,
        logs: scan.logs,
        defined: scan.defined,
        contains: scan.contains,
    })
}

// ---------------------------------------------------------------- helpers

/// A type or path as one comparable string, as the boundary macros write it.
fn key(t: &impl ToTokens) -> String {
    fn write(tokens: TokenStream, out: &mut String) {
        let mut word = false;
        for token in tokens {
            match token {
                TokenTree::Group(g) => {
                    let (open, close) = match g.delimiter() {
                        Delimiter::Parenthesis => ("(", ")"),
                        Delimiter::Bracket => ("[", "]"),
                        Delimiter::Brace => ("{", "}"),
                        Delimiter::None => ("", ""),
                    };
                    out.push_str(open);
                    write(g.stream(), out);
                    out.push_str(close);
                    word = false;
                }
                TokenTree::Punct(p) => {
                    out.push(p.as_char());
                    if p.as_char() == ',' {
                        out.push(' ');
                    }
                    word = false;
                }
                TokenTree::Ident(_) | TokenTree::Literal(_) => {
                    if word {
                        out.push(' ');
                    }
                    out.push_str(&token.to_string());
                    word = true;
                }
            }
        }
    }
    let mut out = String::new();
    write(t.to_token_stream(), &mut out);
    out.trim().to_string()
}

fn line(span: Span) -> usize {
    span.start().line
}

/// The `///` lines, one per line, a blank line kept as a paragraph break.
fn doc_text(attrs: &[Attribute]) -> String {
    attrs
        .iter()
        .filter_map(|attr| match &attr.meta {
            Meta::NameValue(nv) if attr.path().is_ident("doc") => match &nv.value {
                Expr::Lit(syn::ExprLit {
                    lit: Lit::Str(s), ..
                }) => Some(s.value().trim().to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

/// The `///` lines joined into one, as a declaration's reason reads.
fn reason_text(attrs: &[Attribute]) -> String {
    doc_text(attrs)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn last_ident(path: &syn::Path) -> String {
    path.segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default()
}

fn type_args(path: &syn::Path) -> Vec<&Type> {
    match path.segments.last().map(|s| &s.arguments) {
        Some(PathArguments::AngleBracketed(a)) => a
            .args
            .iter()
            .filter_map(|g| match g {
                GenericArgument::Type(t) => Some(t),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

const MARKERS: &[&str] = &["AuthN", "AuthZ", "Replay", "Asserted", "Covert"];

/// `Marker::Kind`: the last two words of a path.
fn marker_kind(path: &syn::Path) -> Option<(String, String)> {
    let words: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    match words.as_slice() {
        [.., marker, kind] if MARKERS.contains(&marker.as_str()) => {
            Some((marker.clone(), kind.clone()))
        }
        _ => None,
    }
}

fn is_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
            || (attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Path>()
                    .is_ok_and(|p| p.is_ident("test")))
    })
}

fn has_attr(attrs: &[Attribute], name: &str) -> Option<Attribute> {
    attrs
        .iter()
        .find(|a| a.path().segments.last().is_some_and(|s| s.ident == name))
        .cloned()
}

fn result_types(output: &ReturnType) -> Option<(Type, Type)> {
    let ReturnType::Type(_, ty) = output else {
        return None;
    };
    if let Type::Path(p) = &**ty
        && last_ident(&p.path) == "Result"
        && let [ok, err] = type_args(&p.path).as_slice()
    {
        return Some(((*ok).clone(), (*err).clone()));
    }
    None
}

fn shorten(text: &str, max: usize) -> String {
    let one: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= max {
        one
    } else {
        let cut: String = one.chars().take(max).collect();
        format!("{cut}…")
    }
}

/// The type names a type mentions: `Option<Vec<MediaHash>>` names `Option`,
/// `Vec` and `MediaHash`.
fn type_words(ty: &Type, into: &mut BTreeSet<String>) {
    struct Words<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for Words<'_> {
        fn visit_path_segment(&mut self, seg: &'ast syn::PathSegment) {
            let w = seg.ident.to_string();
            if w.starts_with(char::is_uppercase) {
                self.0.insert(w);
            }
            visit::visit_path_segment(self, seg);
        }
    }
    Words(into).visit_type(ty);
}

/// The end and the held type a written type names, when it is one of the
/// boundary's wrappers: `Untrusted<T, S, B>`, `Exposed<T, S, B>`, or
/// `ExposedBuilder<T, W, S, B>`, which holds a `W` once built.
fn wrapped(ty: &Type) -> Option<String> {
    let Type::Path(p) = ty else { return None };
    match (last_ident(&p.path).as_str(), type_args(&p.path).as_slice()) {
        ("Untrusted" | "Exposed", [t, _, _]) => Some(key(*t)),
        ("ExposedBuilder", [_, w, _, _]) => Some(key(*w)),
        _ => None,
    }
}

// ---------------------------------------------------------------- reason!

/// What a `reason!` gives: a kind, a width, and its text.
struct Given {
    kind: Option<syn::Path>,
    width: Option<Width>,
    text: String,
}

/// `N per unit`, and `, by policy|consumer|host` where the width is not zero.
fn parse_width(input: ParseStream) -> syn::Result<Width> {
    let bits = match input.parse::<Lit>()? {
        Lit::Int(n) => n.base10_parse::<f64>()?,
        Lit::Float(n) => n.base10_parse::<f64>()?,
        other => return Err(syn::Error::new_spanned(other, "a width is a number")),
    };
    let per: Ident = input.parse()?;
    if per != "per" {
        return Err(syn::Error::new(per.span(), "expected `per`"));
    }
    let unit: Ident = input.parse()?;
    let by = if input.peek(Token![,]) {
        input.parse::<Token![,]>()?;
        let word: Ident = input.parse()?;
        if word != "by" {
            return Err(syn::Error::new(word.span(), "expected `by`"));
        }
        Some(input.parse::<Ident>()?.to_string())
    } else {
        None
    };
    Ok(Width {
        bits,
        per: unit.to_string(),
        by,
    })
}

impl Parse for Given {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        if input.peek(LitStr) {
            return Ok(Given {
                kind: None,
                width: None,
                text: tidy(&input.parse::<LitStr>()?.value()),
            });
        }
        let kind: syn::Path = input.parse()?;
        input.parse::<Token![,]>()?;
        let width = if input.peek(Ident) && input.fork().parse::<Ident>()? == "bits" {
            input.parse::<Ident>()?;
            let inner;
            parenthesized!(inner in input);
            let width = parse_width(&inner)?;
            input.parse::<Token![,]>()?;
            Some(width)
        } else {
            None
        };
        let text = tidy(&input.parse::<LitStr>()?.value());
        input.parse::<Option<Token![,]>>()?;
        Ok(Given {
            kind: Some(kind),
            width,
            text,
        })
    }
}

// ---------------------------------------------------------------- boundary!

struct Decl {
    doc: String,
    name: Ident,
    calls: Vec<syn::Path>,
    serves: Vec<syn::Path>,
    observer: String,
    blocks: Vec<Block>,
}

struct Block {
    direction: &'static str,
    scope: Vec<String>,
    entries: Vec<Entry>,
}

struct Entry {
    reason: String,
    ty: Option<String>,
    line: usize,
    kind: Option<(String, String)>,
    width: Option<Width>,
}

impl Parse for Decl {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let attrs = input.call(Attribute::parse_outer)?;
        input.parse::<syn::Visibility>()?;
        let name: Ident = input.parse()?;
        let header;
        braced!(header in input);
        let (mut calls, mut serves, mut observer) = (Vec::new(), Vec::new(), String::new());
        while !header.is_empty() {
            let field: Ident = header.parse()?;
            header.parse::<Token![:]>()?;
            match field.to_string().as_str() {
                "calls" | "serves" => {
                    let list;
                    bracketed!(list in header);
                    let paths = list.parse_terminated(syn::Path::parse_mod_style, Token![,])?;
                    if field == "calls" {
                        calls.extend(paths);
                    } else {
                        serves.extend(paths);
                    }
                }
                "observer" => observer = header.parse::<Ident>()?.to_string(),
                other => return Err(syn::Error::new(field.span(), format!("field {other}"))),
            }
            if header.is_empty() {
                break;
            }
            header.parse::<Token![,]>()?;
        }
        let mut blocks = Vec::new();
        while !input.is_empty() {
            let word = input.call(Ident::parse_any)?;
            let direction = match word.to_string().as_str() {
                "in" => "in",
                "out" => "out",
                other => return Err(syn::Error::new(word.span(), format!("block {other}"))),
            };
            let scope;
            parenthesized!(scope in input);
            let scope: Vec<String> = scope
                .parse_terminated(Type::parse, Token![,])?
                .into_iter()
                .map(|t| match &t {
                    Type::Path(p) => last_ident(&p.path),
                    other => key(other),
                })
                .collect();
            let body;
            braced!(body in input);
            let entries = body.parse_terminated(Entry::parse, Token![,])?;
            blocks.push(Block {
                direction,
                scope,
                entries: entries.into_iter().collect(),
            });
        }
        Ok(Decl {
            doc: doc_text(&attrs),
            name,
            calls,
            serves,
            observer,
            blocks,
        })
    }
}

impl Parse for Entry {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let attrs = input.call(Attribute::parse_outer)?;
        let (widths, attrs): (Vec<_>, Vec<_>) =
            attrs.into_iter().partition(|a| a.path().is_ident("bits"));
        let (ty, at) = if input.peek(Token![_]) {
            let us: Token![_] = input.parse()?;
            (None, line(us.span))
        } else {
            let ty: Type = input.parse()?;
            let at = ty
                .to_token_stream()
                .into_iter()
                .next()
                .map_or(0, |t| line(t.span()));
            (Some(key(&ty)), at)
        };
        let kind = if input.peek(Token![:]) && !input.peek(Token![::]) {
            input.parse::<Token![:]>()?;
            let path: syn::Path = input.parse()?;
            Some(
                marker_kind(&path)
                    .ok_or_else(|| syn::Error::new_spanned(&path, "an answer is Marker::Kind"))?,
            )
        } else {
            None
        };
        let width = widths
            .first()
            .map(|a| a.parse_args_with(parse_width))
            .transpose()?;
        Ok(Entry {
            reason: reason_text(&attrs),
            ty,
            line: at,
            kind,
            width,
        })
    }
}

/// Each type a declaration names, once a block: the answers given for it and
/// for every type in its block, and what is left to the code.
fn crossings(decl: &Decl, classes: &BTreeMap<(String, String), String>) -> Vec<Crossing> {
    let class = |c: &str, k: &str| {
        classes
            .get(&(c.to_string(), k.to_string()))
            .cloned()
            .unwrap_or_default()
    };
    let mut out: Vec<Crossing> = Vec::new();
    for block in &decl.blocks {
        let every: Vec<Answer> = block
            .entries
            .iter()
            .filter(|e| e.ty.is_none())
            .filter_map(|e| {
                let (c, k) = e.kind.clone()?;
                Some(Answer {
                    class: class(&c, &k),
                    concern: c,
                    kind: k,
                    reason: e.reason.clone(),
                    every_type: true,
                    line: e.line,
                    width: e.width.clone(),
                })
            })
            .collect();
        let start = out.len();
        for entry in &block.entries {
            let Some(ty) = &entry.ty else { continue };
            let at = match out[start..].iter().position(|c| &c.ty == ty) {
                Some(i) => start + i,
                None => {
                    out.push(Crossing {
                        direction: block.direction,
                        ty: ty.clone(),
                        line: entry.line,
                        opens: block.scope.clone(),
                        answers: every.clone(),
                        left: Vec::new(),
                    });
                    out.len() - 1
                }
            };
            if let Some((c, k)) = &entry.kind {
                out[at].answers.push(Answer {
                    class: class(c, k),
                    concern: c.clone(),
                    kind: k.clone(),
                    reason: entry.reason.clone(),
                    every_type: false,
                    line: entry.line,
                    width: entry.width.clone(),
                });
            }
        }
    }
    for c in &mut out {
        c.left = c
            .opens
            .iter()
            .filter(|o| !c.answers.iter().any(|a| &a.concern == *o))
            .cloned()
            .collect();
    }
    out
}

// ---------------------------------------------------------------- scan

#[derive(Default)]
struct Scan {
    decls: Vec<(String, &'static str, usize, Decl)>,
    protocols: Vec<Protocol>,
    doors: Vec<(String, BTreeMap<String, Door>)>,
    closings: Vec<Closing>,
    covert: Vec<covert::Answer>,
    logs: Vec<LogLine>,
    defined: Vec<Defined>,
    contains: BTreeMap<String, BTreeSet<String>>,
}

struct Reader<'a> {
    file: &'a str,
    role: &'static str,
    scan: &'a mut Scan,
    functions: Vec<String>,
    impls: Vec<String>,
    classes: &'a BTreeMap<(String, String), String>,
    error: Option<anyhow::Error>,
}

impl Reader<'_> {
    fn function(&self) -> String {
        self.functions.last().cloned().unwrap_or_default()
    }

    fn fail(&mut self, what: &str, e: impl std::fmt::Display) {
        let at = self.file.to_string();
        self.error
            .get_or_insert_with(|| anyhow!("{at}: reading {what}: {e}"));
    }

    fn protocol(&mut self, item: &ItemTrait) {
        let mut methods = Vec::new();
        for it in &item.items {
            let TraitItem::Fn(f) = it else { continue };
            let mut args = Vec::new();
            for input in &f.sig.inputs {
                let FnArg::Typed(pt) = input else { continue };
                let name = match &*pt.pat {
                    Pat::Ident(p) => p.ident.to_string(),
                    other => key(other),
                };
                let capability = has_attr(&pt.attrs, "capability")
                    .and_then(|a| a.parse_args::<syn::Path>().ok())
                    .map(|p| key(&p));
                args.push(Arg {
                    name,
                    ty: key(&*pt.ty),
                    capability,
                });
            }
            let (response, error) = result_types(&f.sig.output)
                .map(|(o, e)| (key(&o), key(&e)))
                .unwrap_or_default();
            let doc = doc_text(&f.attrs);
            methods.push(Method {
                name: f.sig.ident.to_string(),
                line: line(f.sig.ident.span()),
                summary: summary(&doc),
                doc,
                args,
                response,
                error,
                door: None,
            });
        }
        let doc = doc_text(&item.attrs);
        self.scan.protocols.push(Protocol {
            name: item.ident.to_string(),
            file: self.file.to_string(),
            line: line(item.ident.span()),
            summary: summary(&doc),
            doc,
            methods,
        });
    }

    fn doors(&mut self, item: &ItemImpl, contract: syn::Path) {
        let Some(end) = item.generics.type_params().next().map(|p| p.ident.clone()) else {
            return;
        };
        let mut doors = BTreeMap::new();
        for it in &item.items {
            let ImplItem::Fn(f) = it else { continue };
            if f.sig.asyncness.is_none() || !matches!(f.vis, syn::Visibility::Public(_)) {
                continue;
            }
            let mut sends = Vec::new();
            for input in &f.sig.inputs {
                let FnArg::Typed(pt) = input else { continue };
                if let Type::Path(p) = &*pt.ty
                    && last_ident(&p.path) == "Exposed"
                    && let [x, _, _] = type_args(&p.path).as_slice()
                {
                    sends.push(key(*x));
                }
            }
            let mut built = Vec::new();
            for pred in f
                .sig
                .generics
                .where_clause
                .iter()
                .flat_map(|w| &w.predicates)
            {
                let WherePredicate::Type(p) = pred else {
                    continue;
                };
                if !matches!(&p.bounded_ty, Type::Path(tp) if tp.path.is_ident(&end)) {
                    continue;
                }
                for bound in &p.bounds {
                    if let TypeParamBound::Trait(t) = bound
                        && last_ident(&t.path) == "Sends"
                        && let Some(x) = type_args(&t.path).first()
                    {
                        built.push(key(*x));
                    }
                }
            }
            let (ok, err) = result_types(&f.sig.output).unzip();
            let mut handed = Handed {
                end: &end,
                found: Vec::new(),
            };
            if let Some(ok) = &ok {
                handed.visit_type(ok);
            }
            doors.insert(
                f.sig.ident.to_string(),
                Door {
                    file: self.file.to_string(),
                    line: line(f.sig.ident.span()),
                    doc: doc_text(&f.attrs),
                    sends,
                    built,
                    receives: handed.found,
                    error: err.map(|e| key(&e)).unwrap_or_default(),
                },
            );
        }
        self.scan.doors.push((last_ident(&contract), doors));
    }

    fn closing(
        &mut self,
        call: &syn::ExprMethodCall,
        (concern, kind): (String, String),
        width: Option<Width>,
        reason: String,
        work: Option<String>,
    ) {
        let peel = call.method.to_string();
        let class = self
            .classes
            .get(&(concern.clone(), kind.clone()))
            .cloned()
            .unwrap_or_default();
        if concern == "Covert" {
            self.scan.covert.push(covert::Answer {
                file: self.file.to_string(),
                place: covert::Place::Site {
                    function: self.function(),
                },
                kind: kind.clone(),
                width: width.clone(),
            });
        }
        self.scan.closings.push(Closing {
            file: self.file.to_string(),
            line: line(call.method.span()),
            role: self.role,
            function: self.function(),
            direction: if peel.starts_with("trust") {
                "in"
            } else {
                "out"
            },
            peel,
            concern,
            kind,
            class,
            reason,
            work,
            width,
        });
    }

    fn defined(&mut self, ident: &Ident, attrs: &[Attribute]) {
        self.scan.defined.push(Defined {
            name: ident.to_string(),
            krate: self.file.split('/').nth(1).unwrap_or_default().to_string(),
            file: self.file.to_string(),
            line: line(ident.span()),
            doc: doc_text(attrs),
        });
    }

    fn log(&mut self, mac: &syn::Macro, level: &str) {
        let Ok(args) = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(mac.tokens.clone())
        else {
            return;
        };
        let args: Vec<&Expr> = args.iter().collect();
        let (Some(Expr::Lit(first)), Some(Expr::Macro(last))) = (args.first(), args.last()) else {
            return;
        };
        let Lit::Str(text) = &first.lit else { return };
        if last_ident(&last.mac.path) != "reason" {
            return;
        }
        let why = match syn::parse2::<Given>(last.mac.tokens.clone()) {
            Ok(why) => why,
            Err(e) => return self.fail("a log line's reason!", e),
        };
        let mut logged = Vec::new();
        for arg in &args[1..args.len() - 1] {
            let mut entry = LogArg {
                expr: shorten(&key(*arg), 90),
                reason: None,
            };
            if let Expr::Call(c) = arg
                && let Expr::Path(p) = &*c.func
                && last_ident(&p.path) == "safe"
                && c.args.len() == 2
            {
                entry.expr = shorten(&key(&c.args[0]), 90);
                if let Expr::Macro(m) = &c.args[1]
                    && let Ok(g) = syn::parse2::<Given>(m.mac.tokens.clone())
                {
                    entry.reason = Some(g.text);
                }
            }
            logged.push(entry);
        }
        let at = mac
            .path
            .segments
            .last()
            .map_or_else(Span::call_site, |s| s.ident.span());
        self.scan.logs.push(LogLine {
            file: self.file.to_string(),
            line: line(at),
            role: self.role,
            function: self.function(),
            level: level.to_string(),
            text: text.value(),
            args: logged,
            reason: why.text,
        });
    }

    fn enter(&mut self, name: String) {
        self.functions.push(name);
    }

    fn leave(&mut self) {
        self.functions.pop();
    }
}

/// Every `<end as Receives<Y>>` in what a door hands back.
struct Handed<'a> {
    end: &'a Ident,
    found: Vec<String>,
}

impl<'ast> Visit<'ast> for Handed<'_> {
    fn visit_type_path(&mut self, tp: &'ast syn::TypePath) {
        if let Some(q) = &tp.qself
            && matches!(&*q.ty, Type::Path(p) if p.path.is_ident(self.end))
            && let Some(relation) = tp.path.segments.iter().take(q.position).next_back()
            && relation.ident == "Receives"
            && let PathArguments::AngleBracketed(a) = &relation.arguments
            && let Some(GenericArgument::Type(y)) = a.args.first()
        {
            self.found.push(key(y));
        }
        visit::visit_type_path(self, tp);
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !is_test(&item.attrs) {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_trait(&mut self, item: &'ast ItemTrait) {
        if is_test(&item.attrs) {
            return;
        }
        if has_attr(&item.attrs, "protocol").is_some() {
            self.protocol(item);
        }
        visit::visit_item_trait(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        if is_test(&item.attrs) {
            return;
        }
        if let Some(attr) = has_attr(&item.attrs, "calls") {
            match attr.parse_args::<syn::Path>() {
                Ok(contract) => self.doors(item, contract),
                Err(e) => self.fail("#[calls]", e),
            }
        }
        let name = match &*item.self_ty {
            Type::Path(p) => last_ident(&p.path),
            other => key(other),
        };
        // A container's own methods say what it is built from: `Ops::metadata`
        // takes an `Exposed<MetadataOp, …>`, so an `Ops` carries a `MetadataOp`.
        if item.trait_.is_none() {
            for it in &item.items {
                let ImplItem::Fn(f) = it else { continue };
                for input in &f.sig.inputs {
                    let FnArg::Typed(pt) = input else { continue };
                    if let Some(held) = wrapped(&pt.ty) {
                        let parts = self.scan.contains.entry(name.clone()).or_default();
                        for w in held.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
                            if w.starts_with(char::is_uppercase) {
                                parts.insert(w.to_string());
                            }
                        }
                    }
                }
            }
        }
        self.impls.push(name);
        visit::visit_item_impl(self, item);
        self.impls.pop();
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if is_test(&item.attrs) {
            return;
        }
        self.enter(item.sig.ident.to_string());
        visit::visit_item_fn(self, item);
        self.leave();
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if is_test(&item.attrs) {
            return;
        }
        let name = match self.impls.last() {
            Some(ty) => format!("{ty}::{}", item.sig.ident),
            None => item.sig.ident.to_string(),
        };
        self.enter(name);
        visit::visit_impl_item_fn(self, item);
        self.leave();
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if is_test(&item.attrs) {
            return;
        }
        self.enter(item.sig.ident.to_string());
        visit::visit_trait_item_fn(self, item);
        self.leave();
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if is_test(&item.attrs) {
            return;
        }
        self.defined(&item.ident, &item.attrs);
        let held = self
            .scan
            .contains
            .entry(item.ident.to_string())
            .or_default();
        for f in &item.fields {
            type_words(&f.ty, held);
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if is_test(&item.attrs) {
            return;
        }
        self.defined(&item.ident, &item.attrs);
        let held = self
            .scan
            .contains
            .entry(item.ident.to_string())
            .or_default();
        for f in item.variants.iter().flat_map(|v| &v.fields) {
            type_words(&f.ty, held);
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if is_test(&item.attrs) {
            return;
        }
        self.defined(&item.ident, &item.attrs);
        visit::visit_item_type(self, item);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let name = last_ident(&mac.path);
        match name.as_str() {
            "boundary" => match syn::parse2::<Decl>(mac.tokens.clone()) {
                Ok(decl) => {
                    if decl.observer != "Test" {
                        for block in decl.blocks.iter().filter(|b| b.direction == "out") {
                            for entry in &block.entries {
                                if let Some((concern, kind)) = &entry.kind
                                    && concern == "Covert"
                                {
                                    self.scan.covert.push(covert::Answer {
                                        file: self.file.to_string(),
                                        place: covert::Place::End {
                                            end: decl.name.to_string(),
                                            ty: entry.ty.clone().unwrap_or_else(|| "_".into()),
                                        },
                                        kind: kind.clone(),
                                        width: entry.width.clone(),
                                    });
                                }
                            }
                        }
                        let at = line(decl.name.span());
                        self.scan
                            .decls
                            .push((self.file.to_string(), self.role, at, decl));
                    }
                }
                Err(e) => self.fail("boundary!", e),
            },
            "info" | "warn" | "error" | "debug" | "trace" | "error_and_panic" => {
                self.log(mac, &name)
            }
            _ => {}
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        match call.method.to_string().as_str() {
            "trust" | "vouch" | "trust_accept_risk" | "vouch_accept_risk" => {
                if let Some(Expr::Macro(m)) = call.args.first()
                    && last_ident(&m.mac.path) == "reason"
                {
                    match syn::parse2::<Given>(m.mac.tokens.clone()) {
                        Ok(given) => match given.kind.as_ref().and_then(marker_kind) {
                            Some(mk) => self.closing(call, mk, given.width, given.text, None),
                            None => self.fail("a closing's reason!", "no Marker::Kind"),
                        },
                        Err(e) => self.fail("a closing's reason!", e),
                    }
                }
            }
            "trust_with" | "vouch_with" => {
                if let Some(Expr::Path(p)) = call.args.first()
                    && let Some(mk) = marker_kind(&p.path)
                {
                    let work = call.args.iter().nth(1).map(|w| shorten(&key(w), 160));
                    self.closing(call, mk, None, String::new(), work);
                }
            }
            _ => {}
        }
        visit::visit_expr_method_call(self, call);
    }
}

// ---------------------------------------------------------------- files

fn collect(dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            if !path
                .file_name()
                .is_some_and(|n| n == "target" || n == "node_modules")
            {
                collect(&path, files)?;
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    Ok(())
}

/// The boundary's own crates, and the tests.
fn passed_over(file: &str) -> bool {
    file.starts_with("crates/boundary/")
        || file.starts_with("crates/boundary-macros/")
        || file.contains("/tests/")
        || file.ends_with("/tests.rs")
        || file.ends_with("_tests.rs")
}

/// The concerns and their kinds, from the boundary crate's markers.
fn markers(root: &Path) -> Result<Vec<Concern>> {
    let text = std::fs::read_to_string(root.join("crates/boundary/src/markers.rs"))?;
    let file = syn::parse_file(&text)?;
    let mut concerns: Vec<Concern> = Vec::new();
    for item in &file.items {
        match item {
            syn::Item::Struct(s) => concerns.push(Concern {
                name: s.ident.to_string(),
                doc: doc_text(&s.attrs),
                inbound: false,
                outbound: false,
                kinds: Vec::new(),
            }),
            syn::Item::Impl(i) => {
                let Type::Path(tp) = &*i.self_ty else {
                    continue;
                };
                let name = last_ident(&tp.path);
                let Some(c) = concerns.iter_mut().find(|c| c.name == name) else {
                    continue;
                };
                match &i.trait_ {
                    Some((_, path, _)) => match last_ident(path).as_str() {
                        "InboundConcern" => c.inbound = true,
                        "OutboundConcern" => c.outbound = true,
                        _ => {}
                    },
                    None => {
                        for it in &i.items {
                            if let ImplItem::Const(k) = it {
                                let class = match &k.ty {
                                    Type::Path(p) => type_args(&p.path).get(1).map(|t| key(*t)),
                                    _ => None,
                                };
                                c.kinds.push(Kind {
                                    name: k.ident.to_string(),
                                    class: class.unwrap_or_default(),
                                    doc: doc_text(&k.attrs),
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if concerns.is_empty() {
        bail!("crates/boundary/src/markers.rs declares no concern");
    }
    Ok(concerns)
}

#[cfg(test)]
mod tests {
    use super::{summary, tidy};

    #[test]
    fn a_summary_is_the_first_sentence() {
        assert_eq!(
            summary("Run one round. Then more.\n\nAnother paragraph."),
            "Run one round."
        );
        assert_eq!(summary("No period at all"), "No period at all");
    }

    #[test]
    fn a_period_in_code_mid_word_or_after_an_abbreviation_ends_no_sentence() {
        assert_eq!(
            summary("Up to `offset..offset+size` bytes of it. More."),
            "Up to `offset..offset+size` bytes of it."
        );
        assert_eq!(
            summary("A v1.2 thing, e.g. this one. Next."),
            "A v1.2 thing, e.g. this one."
        );
        assert_eq!(summary("It runs once. api serves it."), "It runs once.");
    }

    #[test]
    fn a_literal_reads_as_its_words() {
        assert_eq!(
            tidy("\nOne line\n    and the next.\n   \nA second paragraph.\n   "),
            "One line and the next.\n\nA second paragraph."
        );
    }
}
