//! The register of covert channels: what the host can learn from what it
//! measures, read off the code's own answers to the covert-channel concern —
//! `Covert` in `enclavid-boundary` — beside the channels no single crossing
//! carries. Rendered into [`FILE`] at the repository's root, and as data into
//! [`DATA`] beside it.
//!
//! An answer is read where it is written: a line of a `boundary!` declaration,
//! its reason the `///` above it and its width a `#[bits(N per unit, by who)]`;
//! or a `reason!` given at a call site, its width a `bits(N per unit, by who)`
//! beside its text; or a `vouch_with` whose work is the answer. Test code
//! answers nothing for the fleet and is passed over, as are the boundary crates
//! themselves.
//!
//! A width wider than nothing names who chooses what its channel carries, and
//! that is the class it is counted in: the totals add each class's widths per
//! unit, and over each session of [`examples`].

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use quote::ToTokens;
use serde_json::{Map, Value, json};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream};
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, Ident, Lit, LitStr, Meta, Token, Type, Visibility, braced, bracketed,
    parenthesized,
};

mod channels;
mod examples;

use channels::{About, CHANNELS, Channel};
use examples::{EXAMPLES, Example};

/// The register, from the repository's root.
pub const FILE: &str = "covert-channels.md";

/// The register as data, beside it.
pub const DATA: &str = "covert-channels.json";

/// What a width may be counted by.
const UNITS: &[&str] = &[
    "call", "round", "read", "write", "session", "compile", "pull", "key", "webhook", "message",
    "capture", "screen", "send",
];

/// Who may choose what a channel carries.
const BY: &[&str] = &["policy", "consumer", "host"];

/// A class a counted width falls in.
struct Class {
    key: &'static str,
    title: &'static str,
    text: &'static str,
    inside_threat_model: bool,
}

/// The classes, the threat model's first.
const CLASSES: &[Class] = &[
    Class {
        key: "alone",
        title: "The host alone",
        text: "crumbs about the applicant, read from an honest policy's patterns and the applicant's own browser, never the applicant's data itself",
        inside_threat_model: true,
    },
    Class {
        key: "consumer",
        title: "The consumer's own data",
        text: "what its composition, artifacts and settings show, never the applicant's",
        inside_threat_model: true,
    },
    Class {
        key: "host",
        title: "Nothing new to the host",
        text: "an outcome the host decides itself",
        inside_threat_model: true,
    },
    Class {
        key: "policy",
        title: "A colluding policy",
        text: "bits of what a policy colluding with the operator knows of the applicant",
        inside_threat_model: false,
    },
];

/// Why a colluding policy is outside the threat model.
const OUTSIDE: &str = "enclavid's guarantees hold against the operator acting alone. A consumer \
whose policy signals data to the operator works against its own applicants: it can ask them for \
any data on the consent screen, and the policy that leaks is its own, pinned by digest in every \
session's attestation. What such a policy could send is still bounded, and counted here for \
reference.";

/// How far the totals are to be trusted.
const BOUND: &str = "upper bounds: a class's widths are added, and where two channels say the same, both are counted";

/// The register as the code declares it: the page, then its data.
pub fn render(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let answers = scan(root)?;
    check(&answers)?;
    let tally = tally(&answers);
    Ok(vec![
        (FILE, format(&answers, &tally)),
        (DATA, data(&answers, &tally)?),
    ])
}

/// One answer to the covert-channel concern.
struct Answer {
    /// The file it is written in, from the repository's root.
    file: String,
    place: Place,
    /// The kind it answers with: `Transformed`, `Bounded`, `NotChosen`,
    /// `AlreadyHeld` or `AcceptedRisk`.
    kind: String,
    width: Option<Width>,
    /// Its reason as written; none for a `vouch_with`, whose reason is its work.
    reason: String,
}

/// Where an answer is given.
enum Place {
    /// A line of a declared end: the end's name, its observer, the type.
    End {
        end: String,
        observer: String,
        ty: String,
    },
    /// A call site, in the function it is given in.
    Site { function: String },
}

/// `bits(N per unit)`, or `bits(N per unit, by who)`.
struct Width {
    bits: String,
    unit: String,
    by: Option<String>,
}

impl Width {
    fn value(&self) -> f64 {
        self.bits.parse().unwrap_or(f64::NAN)
    }
}

impl Parse for Width {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let bits = match input.parse::<Lit>()? {
            Lit::Int(n) => n.base10_digits().to_string(),
            Lit::Float(n) => n.base10_digits().to_string(),
            other => {
                return Err(syn::Error::new_spanned(
                    other,
                    "a width is a number of bits",
                ));
            }
        };
        let per: Ident = input.parse()?;
        if per != "per" {
            return Err(syn::Error::new(per.span(), "expected `per`"));
        }
        let unit: Ident = input.parse()?;
        let by = if input.parse::<Option<Token![,]>>()?.is_some() {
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
            unit: unit.to_string(),
            by,
        })
    }
}

/// Every answer in the crates, in the order of their files.
fn scan(root: &Path) -> Result<Vec<Answer>> {
    let mut files = Vec::new();
    collect(&root.join("crates"), &mut files)?;
    files.sort();
    let mut answers = Vec::new();
    for path in files {
        let file = path
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");
        if passed_over(&file) {
            continue;
        }
        let source = std::fs::read_to_string(&path).with_context(|| format!("reading {file}"))?;
        answers.extend(read(&file, &source)?);
    }
    Ok(answers)
}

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

/// Test code, and the boundary crates', which answer nothing for the fleet.
fn passed_over(file: &str) -> bool {
    file.starts_with("crates/boundary/")
        || file.starts_with("crates/boundary-macros/")
        || file.contains("/tests/")
        || file.ends_with("/tests.rs")
        || file.ends_with("_tests.rs")
}

/// The answers one file gives.
fn read(file: &str, source: &str) -> Result<Vec<Answer>> {
    let parsed = syn::parse_file(source).with_context(|| format!("parsing {file}"))?;
    let mut reader = Reader {
        file,
        functions: Vec::new(),
        answers: Vec::new(),
        error: None,
    };
    reader.visit_file(&parsed);
    match reader.error {
        Some(e) => Err(e),
        None => Ok(reader.answers),
    }
}

struct Reader<'a> {
    file: &'a str,
    functions: Vec<String>,
    answers: Vec<Answer>,
    error: Option<anyhow::Error>,
}

impl Reader<'_> {
    fn site(&mut self, kind: String, width: Option<Width>, reason: String) {
        self.answers.push(Answer {
            file: self.file.to_string(),
            place: Place::Site {
                function: self.functions.last().cloned().unwrap_or_default(),
            },
            kind,
            width,
            reason,
        });
    }

    fn reason(&mut self, tokens: proc_macro2::TokenStream) -> syn::Result<()> {
        let given: Given = syn::parse2(tokens)?;
        if let Some(kind) = given.kind.as_ref().and_then(covert_kind) {
            self.site(kind, given.width, given.text);
        }
        Ok(())
    }

    fn boundary(&mut self, tokens: proc_macro2::TokenStream) -> syn::Result<()> {
        let end: End = syn::parse2(tokens)?;
        for line in end.lines {
            self.answers.push(Answer {
                file: self.file.to_string(),
                place: Place::End {
                    end: end.name.clone(),
                    observer: end.observer.clone(),
                    ty: line.ty,
                },
                kind: line.kind,
                width: line.width,
                reason: line.reason,
            });
        }
        Ok(())
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !is_test(&item.attrs) {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if !is_test(&item.attrs) {
            visit::visit_item_impl(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if is_test(&item.attrs) {
            return;
        }
        self.functions.push(item.sig.ident.to_string());
        visit::visit_item_fn(self, item);
        self.functions.pop();
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if is_test(&item.attrs) {
            return;
        }
        self.functions.push(item.sig.ident.to_string());
        visit::visit_impl_item_fn(self, item);
        self.functions.pop();
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let Some(name) = mac.path.segments.last().map(|s| s.ident.to_string()) else {
            return;
        };
        let read = match name.as_str() {
            "reason" => self.reason(mac.tokens.clone()),
            "boundary" => self.boundary(mac.tokens.clone()),
            _ => Ok(()),
        };
        if let Err(e) = read {
            let at = self.file;
            self.error
                .get_or_insert_with(|| anyhow!("{at}: reading `{name}!`: {e}"));
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "vouch_with"
            && let Some(Expr::Path(path)) = call.args.first()
            && let Some(kind) = covert_kind(&path.path)
        {
            self.site(kind, None, String::new());
        }
        visit::visit_expr_method_call(self, call);
    }
}

/// Test code: `#[test]`, `#[tokio::test]`, `#[cfg(test)]`.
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

/// The kind `path` names, if it is one of `Covert`'s.
fn covert_kind(path: &syn::Path) -> Option<String> {
    let words: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    match words.as_slice() {
        [.., marker, kind] if marker == "Covert" => Some(kind.clone()),
        _ => None,
    }
}

/// What a `reason!` is given: a kind, a width and a text, or the text alone.
struct Given {
    kind: Option<syn::Path>,
    width: Option<Width>,
    text: String,
}

impl Parse for Given {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        if input.peek(LitStr) {
            return Ok(Given {
                kind: None,
                width: None,
                text: input.parse::<LitStr>()?.value(),
            });
        }
        let kind: syn::Path = input.parse()?;
        input.parse::<Token![,]>()?;
        let width = if input.peek(Ident) && input.fork().parse::<Ident>()? == "bits" {
            input.parse::<Ident>()?;
            let inner;
            parenthesized!(inner in input);
            let width = inner.parse::<Width>()?;
            input.parse::<Token![,]>()?;
            Some(width)
        } else {
            None
        };
        Ok(Given {
            kind: Some(kind),
            width,
            text: input.parse::<LitStr>()?.value(),
        })
    }
}

/// A `boundary!` declaration, as far as the register reads it: the end, its
/// observer, and the lines of its outbound blocks that answer `Covert`.
struct End {
    name: String,
    observer: String,
    lines: Vec<Line>,
}

struct Line {
    ty: String,
    kind: String,
    width: Option<Width>,
    reason: String,
}

impl Parse for End {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        input.call(Attribute::parse_outer)?;
        input.parse::<Visibility>()?;
        let name: Ident = input.parse()?;
        let header;
        braced!(header in input);
        let mut observer = String::new();
        while !header.is_empty() {
            let field: Ident = header.parse()?;
            header.parse::<Token![:]>()?;
            if field == "observer" {
                observer = header.parse::<Ident>()?.to_string();
            } else {
                let list;
                bracketed!(list in header);
                list.parse::<proc_macro2::TokenStream>()?;
            }
            if header.is_empty() {
                break;
            }
            header.parse::<Token![,]>()?;
        }
        let mut lines = Vec::new();
        while !input.is_empty() {
            let direction = input.call(Ident::parse_any)?;
            let scope;
            parenthesized!(scope in input);
            scope.parse::<proc_macro2::TokenStream>()?;
            let body;
            braced!(body in input);
            let rows = body.parse_terminated(Row::parse, Token![,])?;
            if direction == "out" {
                lines.extend(rows.into_iter().filter_map(|row| row.0));
            }
        }
        Ok(End {
            name: name.to_string(),
            observer,
            lines,
        })
    }
}

/// One line of a block: a `Covert` answer, or anything else.
struct Row(Option<Line>);

impl Parse for Row {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let attrs = input.call(Attribute::parse_outer)?;
        let ty = if input.peek(Token![_]) {
            input.parse::<Token![_]>()?;
            "_".to_string()
        } else {
            input
                .parse::<Type>()?
                .to_token_stream()
                .to_string()
                .replace(' ', "")
        };
        let kind = if input.peek(Token![:]) && !input.peek(Token![::]) {
            input.parse::<Token![:]>()?;
            Some(input.parse::<syn::Path>()?)
        } else {
            None
        };
        let Some(kind) = kind.as_ref().and_then(covert_kind) else {
            return Ok(Row(None));
        };
        let width = attrs
            .iter()
            .find(|a| a.path().is_ident("bits"))
            .map(|a| a.parse_args::<Width>())
            .transpose()?;
        Ok(Row(Some(Line {
            ty,
            kind,
            width,
            reason: docs(&attrs),
        })))
    }
}

/// The `///` lines of `attrs`, joined as the declaration joins them.
fn docs(attrs: &[Attribute]) -> String {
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
        .join(" ")
        .trim()
        .to_string()
}

/// Every bound and every risk says how wide its channel is, in a unit the
/// register counts by; one wider than nothing says who chooses what it
/// carries; and nothing else carries a width.
fn check(answers: &[Answer]) -> Result<()> {
    let mut wrong = Vec::new();
    for answer in answers {
        let widened = matches!(answer.kind.as_str(), "Bounded" | "AcceptedRisk");
        let at = match &answer.place {
            Place::End { end, ty, .. } => format!("{} ({end}: {ty})", answer.file),
            Place::Site { function } => format!("{} ({function})", answer.file),
        };
        match (&answer.width, widened) {
            (None, true) => wrong.push(format!("{at}: a {} says how wide it is", answer.kind)),
            (Some(_), false) => wrong.push(format!(
                "{at}: {} carries no width; only a bound or a risk does",
                answer.kind
            )),
            (Some(width), true) => {
                if !UNITS.contains(&width.unit.as_str()) {
                    wrong.push(format!(
                        "{at}: `per {}` is not a unit the register counts by: {}",
                        width.unit,
                        UNITS.join(", ")
                    ));
                }
                match (&width.by, width.value() > 0.0) {
                    (None, true) => wrong.push(format!(
                        "{at}: a width wider than nothing says who chooses what it carries: `by policy`, `by consumer` or `by host`"
                    )),
                    (Some(_), false) => wrong.push(format!(
                        "{at}: a width of nothing is chosen by no one: drop its `by`"
                    )),
                    (Some(by), true) if !BY.contains(&by.as_str()) => wrong.push(format!(
                        "{at}: `by {by}` is not `by policy`, `by consumer` or `by host`"
                    )),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if !wrong.is_empty() {
        bail!("{}", wrong.join("\n"));
    }
    Ok(())
}

/// How an answer's width reads in the register.
fn width(answer: &Answer) -> String {
    match (&answer.width, answer.kind.as_str()) {
        (Some(w), _) => {
            let n = bits_per(w.value(), &w.unit);
            match &w.by {
                Some(by) => format!("{n}, by {by}"),
                None => n,
            }
        }
        (None, "Transformed") => "0, transformed".into(),
        (None, "NotChosen") => "0, not chosen".into(),
        (None, "AlreadyHeld") => "0, already held".into(),
        (None, kind) => format!("? ({kind})"),
    }
}

// ---------------------------------------------------------------------------
// The totals

/// One width counted in a class.
struct Counted {
    class: &'static str,
    bits: f64,
    per: String,
    name: String,
    place: String,
    source: &'static str,
    about: Option<About>,
}

/// Bits per unit, the units in the order they were first counted.
type PerUnit = Vec<(String, f64)>;

struct Tally {
    counted: Vec<Counted>,
    totals: Vec<(&'static str, PerUnit)>,
    /// What the host alone reads, by what it is about.
    about: Vec<(About, PerUnit)>,
    worked: Vec<Worked>,
}

/// One session of [`examples`], worked out.
struct Worked {
    example: &'static Example,
    /// Each width the session has: its place in the counted, how many of its
    /// unit the session has, and the bits that come to.
    terms: Vec<(usize, u32, f64)>,
    totals: Vec<(&'static str, f64)>,
    about: Vec<(About, f64)>,
}

/// Every width wider than nothing, in its class, added up.
fn tally(answers: &[Answer]) -> Tally {
    let mut counted = Vec::new();
    for answer in answers {
        let Some(width) = &answer.width else { continue };
        let Some(class) = width
            .by
            .as_ref()
            .and_then(|by| BY.iter().find(|b| *b == by))
        else {
            continue;
        };
        let (name, place, source) = match &answer.place {
            Place::End { end, ty, .. } => (
                ty.clone(),
                format!("{end} in {}", answer.file),
                "declaration",
            ),
            Place::Site { function } => (function.clone(), answer.file.clone(), "code"),
        };
        counted.push(Counted {
            class,
            bits: width.value(),
            per: width.unit.clone(),
            name,
            place,
            source,
            about: None,
        });
    }
    for channel in CHANNELS {
        for (class, count) in [("alone", &channel.alone), ("policy", &channel.colluding)] {
            if let Some(count) = count {
                counted.push(Counted {
                    class,
                    bits: count.bits,
                    per: count.per.to_string(),
                    name: channel.name.to_string(),
                    place: "a channel no single crossing carries".to_string(),
                    source: "channel",
                    about: count.about,
                });
            }
        }
    }

    let mut totals: Vec<(&'static str, PerUnit)> =
        CLASSES.iter().map(|c| (c.key, PerUnit::new())).collect();
    let mut about: Vec<(About, PerUnit)> = Vec::new();
    for c in &counted {
        if let Some((_, list)) = totals.iter_mut().find(|(k, _)| *k == c.class) {
            add(list, &c.per, c.bits);
        }
        if let Some(a) = c.about {
            if let Some((_, list)) = about.iter_mut().find(|(k, _)| *k == a) {
                add(list, &c.per, c.bits);
            } else {
                let mut list = PerUnit::new();
                add(&mut list, &c.per, c.bits);
                about.push((a, list));
            }
        }
    }
    about.sort_by_key(|(a, _)| *a);

    let worked = EXAMPLES
        .iter()
        .map(|example| {
            let mut terms = Vec::new();
            let mut totals: Vec<(&'static str, f64)> =
                CLASSES.iter().map(|c| (c.key, 0.0)).collect();
            let mut about: Vec<(About, f64)> = Vec::new();
            for (i, c) in counted.iter().enumerate() {
                let times = example
                    .counts
                    .iter()
                    .find(|(unit, _)| *unit == c.per)
                    .map_or(0, |(_, n)| *n);
                if times == 0 {
                    continue;
                }
                let bits = round(c.bits * f64::from(times));
                terms.push((i, times, bits));
                if let Some((_, sum)) = totals.iter_mut().find(|(k, _)| *k == c.class) {
                    *sum = round(*sum + bits);
                }
                if let Some(a) = c.about {
                    if let Some((_, sum)) = about.iter_mut().find(|(k, _)| *k == a) {
                        *sum = round(*sum + bits);
                    } else {
                        about.push((a, bits));
                    }
                }
            }
            about.sort_by_key(|(a, _)| *a);
            Worked {
                example,
                terms,
                totals,
                about,
            }
        })
        .collect();

    Tally {
        counted,
        totals,
        about,
        worked,
    }
}

fn add(list: &mut PerUnit, per: &str, bits: f64) {
    match list.iter_mut().find(|(unit, _)| unit == per) {
        Some((_, sum)) => *sum = round(*sum + bits),
        None => list.push((per.to_string(), round(bits))),
    }
}

/// To two places, so that a sum reads as the widths it adds.
fn round(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

/// A number as the register writes it, without a trailing `.0`.
fn num(x: f64) -> String {
    if x.fract() == 0.0 {
        format!("{x:.0}")
    } else {
        format!("{x}")
    }
}

fn bits_per(bits: f64, unit: &str) -> String {
    if bits == 1.0 {
        format!("1 bit per {unit}")
    } else {
        format!("{} bits per {unit}", num(bits))
    }
}

fn per_unit(list: &PerUnit) -> String {
    if list.is_empty() {
        return "—".to_string();
    }
    list.iter()
        .map(|(unit, bits)| bits_per(*bits, unit))
        .collect::<Vec<_>>()
        .join(" · ")
}

fn class(key: &str) -> &'static Class {
    CLASSES.iter().find(|c| c.key == key).unwrap_or(&CLASSES[0])
}

// ---------------------------------------------------------------------------
// The page

/// A table cell: one line, its pipes escaped.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

/// What a channel no single crossing carries is counted as, if anything.
fn counted_cell(channel: &Channel) -> String {
    if let Some(why) = channel.uncounted {
        return format!("not counted: {why}");
    }
    let mut parts = Vec::new();
    if let Some(n) = &channel.alone {
        parts.push(format!("the host alone, {}", bits_per(n.bits, n.per)));
    }
    if let Some(n) = &channel.colluding {
        parts.push(format!("colluding, {}", bits_per(n.bits, n.per)));
    }
    parts.join("; ")
}

fn format(answers: &[Answer], tally: &Tally) -> String {
    let mut out = String::new();
    out.push_str(INTRO);

    out.push_str("\n## Channels no single crossing carries\n\n");
    out.push_str(
        "| Channel | Indirect: the host alone | Direct: a colluding policy | Counted | Note |\n",
    );
    out.push_str("|---|---|---|---|---|\n");
    for c in CHANNELS {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            cell(c.name),
            cell(c.indirect),
            cell(c.direct),
            cell(&counted_cell(c)),
            cell(c.note)
        );
    }

    totals(&mut out, tally);

    out.push_str(CROSSINGS);
    let mut ends: Vec<(&str, &str, &str)> = Vec::new();
    for answer in answers {
        if let Place::End { end, observer, .. } = &answer.place
            && !ends.contains(&(answer.file.as_str(), end, observer))
        {
            ends.push((&answer.file, end, observer));
        }
    }
    for (file, end, observer) in ends {
        let _ = writeln!(
            out,
            "\n### `{end}` in `{file}`\n\nObserved by `{observer}`.\n\n| Type | Answer | Width | Reason |\n|---|---|---|---|"
        );
        for answer in answers.iter().filter(|a| a.file == file) {
            if let Place::End { end: e, ty, .. } = &answer.place
                && e == end
            {
                let _ = writeln!(
                    out,
                    "| `{}` | {} | {} | {} |",
                    ty,
                    answer.kind,
                    width(answer),
                    cell(&answer.reason)
                );
            }
        }
    }

    let mut files: Vec<&str> = Vec::new();
    for answer in answers {
        if matches!(answer.place, Place::Site { .. }) && !files.contains(&answer.file.as_str()) {
            files.push(&answer.file);
        }
    }
    for file in files {
        let _ = writeln!(
            out,
            "\n### Given at `{file}`\n\n| Function | Answer | Width | Reason |\n|---|---|---|---|"
        );
        for answer in answers.iter().filter(|a| a.file == file) {
            if let Place::Site { function } = &answer.place {
                let reason = if answer.reason.is_empty() {
                    "the work the call does".to_string()
                } else {
                    cell(&answer.reason)
                };
                let _ = writeln!(
                    out,
                    "| `{function}` | {} | {} | {reason} |",
                    answer.kind,
                    width(answer)
                );
            }
        }
    }
    out
}

/// The totals per class, what the host alone reads by what it is about, and
/// each session of [`examples`] worked out.
fn totals(out: &mut String, tally: &Tally) {
    let _ = write!(
        out,
        "\n## What can reach the host, in total\n\n\
         Each class's widths added, per what they are counted by: those the code \
         declares, and those of the channels above. These are {BOUND}.\n\n\
         | Class | In total |\n|---|---|\n"
    );
    let row = |out: &mut String, key: &str, list: &PerUnit| {
        let c = class(key);
        let _ = writeln!(out, "| **{}**: {} | {} |", c.title, c.text, per_unit(list));
    };
    for (key, list) in &tally.totals {
        if class(key).inside_threat_model {
            row(out, key, list);
        }
    }
    out.push_str(
        "\nWhat the host alone reads, by what it is about:\n\n| About | In total |\n|---|---|\n",
    );
    for (about, list) in &tally.about {
        let _ = writeln!(out, "| {} | {} |", about.text(), per_unit(list));
    }
    let _ = write!(
        out,
        "\n### Outside the threat model\n\n{OUTSIDE}\n\n| Class | In total |\n|---|---|\n"
    );
    for (key, list) in &tally.totals {
        if !class(key).inside_threat_model {
            row(out, key, list);
        }
    }

    for worked in &tally.worked {
        let example = worked.example;
        let _ = write!(
            out,
            "\n### {}\n\nIts steps: {}. Assumed:\n\n",
            example.name,
            example.steps.join("; ")
        );
        for a in example.assumptions {
            let _ = writeln!(out, "- {a}");
        }
        out.push_str("\n| Class | Bits a session |\n|---|---|\n");
        for (key, sum) in &worked.totals {
            let c = class(key);
            let title = if c.inside_threat_model {
                c.title.to_string()
            } else {
                format!("{}, outside the threat model", c.title)
            };
            let detail = if *key == "alone" && !worked.about.is_empty() {
                let parts: Vec<String> = worked
                    .about
                    .iter()
                    .map(|(a, b)| format!("{} {}", a.text(), num(*b)))
                    .collect();
                format!(": {}", parts.join("; "))
            } else {
                String::new()
            };
            let _ = writeln!(out, "| {title} | {}{} |", num(*sum), cell(&detail));
        }
        out.push_str("\n| Class | Width | Of | Times | Bits |\n|---|---|---|---|---|\n");
        for (i, times, bits) in &worked.terms {
            let c = &tally.counted[*i];
            let _ = writeln!(
                out,
                "| {} | {} | {} | {times} | {} |",
                class(c.class).title,
                cell(&c.name),
                bits_per(c.bits, &c.per),
                num(*bits)
            );
        }
    }

    out.push_str("\n### Not counted\n\n");
    for c in CHANNELS {
        if let Some(why) = c.uncounted {
            let _ = writeln!(out, "- **{}**: {why}.", c.name);
        }
    }
}

const INTRO: &str = "\
# Covert channels

<!-- Rendered by `cargo xtask covert-register` from the code, beside its data in
`covert-channels.json`. Edit the code, then render it again: a pull request
whose register is stale does not pass. -->

What the host can learn from what it measures. The host — the operator, who
carries every byte between the applicant's browser, the fleet's guests and the
outside, and reads none of them — sees how long each message is, when it goes,
and which messages there are.

A channel wider than nothing says who chooses what it carries, and that is the
class it is counted in:

- **The host alone**, with an honest policy, reads crumbs. No channel carries
  the applicant's data itself, so nothing concrete — a document number, a name,
  a date of birth — can be read off: only such as \"over 18\" or \"a passport
  rather than an ID card\", and only where the host has learned the policy's own
  patterns well enough to read them back over many sessions. This is the threat
  model.
- **The consumer** chooses what its own composition, artifacts and settings
  show: never the applicant's data.
- **The host** chooses some: outcomes it decides itself, nothing new to it.
- **A policy colluding with the operator** could choose the rest. That is
  outside the threat model, and counted for reference.
";

const CROSSINGS: &str = "
## Crossings

Every value that crosses a leg the host splices, or lands on a disk it reads,
answers the covert-channel concern where it leaves: at the end that declares it,
or where it is given. A width is per occurrence, in bits per what it is counted
by, and names who chooses what it carries. It is 0 where the encoding was made
independent of its content (transformed), where no party with something to leak
chose it (not chosen), or where the host held it already (already held).
";

// ---------------------------------------------------------------------------
// The data

fn per_unit_data(list: &PerUnit) -> Value {
    Value::Array(
        list.iter()
            .map(|(unit, bits)| json!({ "per": unit, "bits": bits }))
            .collect(),
    )
}

fn data(answers: &[Answer], tally: &Tally) -> Result<String> {
    let classes: Map<String, Value> = CLASSES
        .iter()
        .map(|c| {
            (
                c.key.to_string(),
                json!({
                    "title": c.title,
                    "text": c.text,
                    "inside_threat_model": c.inside_threat_model,
                }),
            )
        })
        .collect();
    let totals: Map<String, Value> = tally
        .totals
        .iter()
        .map(|(key, list)| ((*key).to_string(), per_unit_data(list)))
        .collect();
    let about: Map<String, Value> = tally
        .about
        .iter()
        .map(|(a, list)| {
            (
                a.key().to_string(),
                json!({ "text": a.text(), "in_total": per_unit_data(list) }),
            )
        })
        .collect();
    let examples: Vec<Value> = tally
        .worked
        .iter()
        .map(|w| {
            let counts: Map<String, Value> = w
                .example
                .counts
                .iter()
                .map(|(unit, n)| ((*unit).to_string(), json!(n)))
                .collect();
            let terms: Vec<Value> = w
                .terms
                .iter()
                .map(|(i, times, bits)| {
                    let c = &tally.counted[*i];
                    json!({
                        "class": c.class,
                        "name": c.name,
                        "bits": c.bits,
                        "per": c.per,
                        "times": times,
                        "total": bits,
                    })
                })
                .collect();
            let totals: Map<String, Value> = w
                .totals
                .iter()
                .map(|(key, sum)| ((*key).to_string(), json!(sum)))
                .collect();
            let about: Map<String, Value> = w
                .about
                .iter()
                .map(|(a, sum)| (a.key().to_string(), json!(sum)))
                .collect();
            json!({
                "name": w.example.name,
                "steps": w.example.steps,
                "assumptions": w.example.assumptions,
                "counts": counts,
                "terms": terms,
                "totals": totals,
                "host_alone_about": about,
            })
        })
        .collect();
    let counted: Vec<Value> = tally
        .counted
        .iter()
        .map(|c| {
            json!({
                "class": c.class,
                "bits": c.bits,
                "per": c.per,
                "name": c.name,
                "place": c.place,
                "source": c.source,
                "about": c.about.map(About::key),
            })
        })
        .collect();
    let not_counted: Vec<Value> = CHANNELS
        .iter()
        .filter_map(|c| c.uncounted.map(|why| json!({ "name": c.name, "why": why })))
        .collect();
    let answers: Vec<Value> = answers
        .iter()
        .map(|a| {
            let mut v = json!({ "file": a.file, "kind": a.kind, "reason": a.reason });
            match &a.place {
                Place::End { end, observer, ty } => {
                    v["end"] = json!(end);
                    v["observer"] = json!(observer);
                    v["type"] = json!(ty);
                }
                Place::Site { function } => v["function"] = json!(function),
            }
            if let Some(w) = &a.width {
                v["width"] = json!({ "bits": w.value(), "per": w.unit, "by": w.by });
            }
            v
        })
        .collect();
    let all = json!({
        "rendered_by": "cargo xtask covert-register",
        "bound": BOUND,
        "classes": classes,
        "outside_threat_model": OUTSIDE,
        "totals": totals,
        "host_alone_about": about,
        "examples": examples,
        "counted": counted,
        "not_counted": not_counted,
        "answers": answers,
    });
    let mut text = serde_json::to_string_pretty(&all)?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A call site's answer is read with its width and its text, in the
    /// function it is given in; a log line's reason is not an answer.
    #[test]
    fn a_reason_given_at_a_call_is_read() {
        let answers = read(
            "crates/x/src/lib.rs",
            r#"
            fn persist() {
                ops.vouch(reason!(Covert::Bounded, bits(1.6 per round, by policy), "three values"));
                debug!(reason!("a log line"));
                state.vouch_with(Covert::Transformed, |s| seal(s));
            }
            "#,
        )
        .expect("reads");
        assert_eq!(answers.len(), 2);
        assert_eq!(width(&answers[0]), "1.6 bits per round, by policy");
        assert_eq!(answers[0].reason, "three values");
        assert!(matches!(&answers[0].place, Place::Site { function } if function == "persist"));
        assert_eq!(width(&answers[1]), "0, transformed");
        check(&answers).expect("each says what it should");
    }

    /// A declaration's `Covert` lines are read with their reasons and widths;
    /// its other lines, and its inbound blocks, are not.
    #[test]
    fn a_declared_end_s_answers_are_read() {
        let answers = read(
            "crates/x/src/boundary.rs",
            r#"
            boundary! {
                /// An end.
                pub(crate) Worker {
                    calls: [x::Remote],
                    observer: HostSplices,
                }
                in (AuthN,) {
                    /// In.
                    Req: AuthN::Indifferent,
                }
                out (AuthZ, Covert) {
                    /// Not covert.
                    Rep: AuthZ::NoSecret,
                    /// Three fixed values
                    /// and no detail.
                    #[bits(1.6 per round, by policy)]
                    Rep: Covert::Bounded,
                    /// Minted at random.
                    Padded<Option<Name>>: Covert::NotChosen,
                    Open,
                }
            }
            "#,
        )
        .expect("reads");
        assert_eq!(answers.len(), 2);
        assert!(matches!(
            &answers[0].place,
            Place::End { end, observer, ty } if end == "Worker" && observer == "HostSplices" && ty == "Rep"
        ));
        assert_eq!(answers[0].reason, "Three fixed values and no detail.");
        assert_eq!(width(&answers[0]), "1.6 bits per round, by policy");
        assert!(matches!(&answers[1].place, Place::End { ty, .. } if ty == "Padded<Option<Name>>"));
        assert_eq!(width(&answers[1]), "0, not chosen");
    }

    /// Test code answers nothing for the fleet.
    #[test]
    fn test_code_is_passed_over() {
        let answers = read(
            "crates/x/src/lib.rs",
            r#"
            #[cfg(test)]
            mod tests {
                fn f() { x.vouch(reason!(Covert::Bounded, bits(0 per call), "fixture")); }
            }
            #[test]
            fn g() { x.vouch(reason!(Covert::Bounded, bits(0 per call), "fixture")); }
            "#,
        )
        .expect("reads");
        assert!(answers.is_empty());
    }

    /// A bound with no width, a width where no bound is, a unit the register
    /// does not count by, a width wider than nothing that names no one, and a
    /// width of nothing that names someone are each refused.
    #[test]
    fn a_width_where_it_does_not_belong_is_refused() {
        for source in [
            r#"fn f() { x.vouch(enclavid_boundary::reason!(Covert::Bounded, "no width")); }"#,
            r#"fn f() { x.vouch(reason!(Covert::NotChosen, bits(1 per call, by host), "random")); }"#,
            r#"fn f() { x.vouch(reason!(Covert::Bounded, bits(1 per fortnight, by host), "odd")); }"#,
            r#"fn f() { x.vouch(reason!(Covert::Bounded, bits(1 per round), "chosen by whom")); }"#,
            r#"fn f() { x.vouch(reason!(Covert::Bounded, bits(0 per call, by host), "nothing")); }"#,
        ] {
            let answers = read("crates/x/src/lib.rs", source).expect("reads");
            assert!(check(&answers).is_err(), "{source}");
        }
    }

    /// A class's widths are added per unit, and a session counts each width
    /// as many times as it has of its unit.
    #[test]
    fn a_class_adds_its_widths_and_a_session_counts_them() {
        let answers = read(
            "crates/x/src/lib.rs",
            r#"
            fn round() {
                a.vouch(reason!(Covert::Bounded, bits(1.5 per round, by consumer), "one"));
                b.vouch(reason!(Covert::Bounded, bits(2 per round, by consumer), "two"));
                c.vouch(reason!(Covert::Bounded, bits(0 per round), "nothing"));
            }
            "#,
        )
        .expect("reads");
        let tally = tally(&answers);
        let consumer = &tally
            .totals
            .iter()
            .find(|(k, _)| *k == "consumer")
            .expect("a class")
            .1;
        assert_eq!(consumer, &vec![("round".to_string(), 3.5)]);
        let rounds = EXAMPLES[0]
            .counts
            .iter()
            .find(|(unit, _)| *unit == "round")
            .expect("a session has rounds")
            .1;
        let worked = &tally.worked[0];
        let sum = worked
            .totals
            .iter()
            .find(|(k, _)| *k == "consumer")
            .expect("a class")
            .1;
        assert_eq!(sum, round(3.5 * f64::from(rounds)));
    }

    /// Every count of a channel no single crossing carries is in a unit the
    /// register counts by, and every session counts only such units.
    #[test]
    fn the_channels_and_sessions_count_by_known_units() {
        for c in CHANNELS {
            for count in [&c.alone, &c.colluding].into_iter().flatten() {
                assert!(UNITS.contains(&count.per), "{}: per {}", c.name, count.per);
            }
            assert!(
                c.uncounted.is_some() != (c.alone.is_some() || c.colluding.is_some()),
                "{}: counted, or said why not, and not both",
                c.name
            );
        }
        for e in EXAMPLES {
            for (unit, _) in e.counts {
                assert!(UNITS.contains(unit), "{}: per {unit}", e.name);
            }
        }
    }

    /// The register committed is the one the code declares, page and data.
    #[test]
    fn the_register_is_current() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        for (file, rendered) in render(&root).expect("renders") {
            let committed = std::fs::read_to_string(root.join(file)).unwrap_or_default();
            assert!(
                committed == rendered,
                "{file} is stale: run `cargo xtask covert-register`"
            );
        }
    }
}
