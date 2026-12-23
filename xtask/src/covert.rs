//! The register of covert channels: what the host can learn from what it
//! measures, read off the code's own answers to the covert-channel concern —
//! `Covert` in `enclavid-boundary` — beside the channels no single crossing
//! carries, and rendered into [`FILE`] at the repository's root.
//!
//! An answer is read where it is written: a line of a `boundary!` declaration,
//! its reason the `///` above it and its width a `#[bits(N per unit)]`; or a
//! `reason!` given at a call site, its width a `bits(N per unit)` beside its
//! text; or a `vouch_with` whose work is the answer. Test code answers nothing
//! for the fleet and is passed over, as are the boundary crates themselves.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use quote::ToTokens;
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream};
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, Ident, Lit, LitStr, Meta, Token, Type, Visibility, braced, bracketed,
    parenthesized,
};

mod channels;

/// The register, from the repository's root.
pub const FILE: &str = "covert-channels.md";

/// What a width may be counted by.
const UNITS: &[&str] = &[
    "call", "round", "read", "write", "session", "compile", "pull", "key", "webhook",
];

/// The register as the code declares it, rendered.
pub fn render(root: &Path) -> Result<String> {
    let answers = scan(root)?;
    check(&answers)?;
    Ok(format(&answers))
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

/// `bits(N per unit)`.
struct Width {
    bits: String,
    unit: String,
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
        Ok(Width {
            bits,
            unit: unit.to_string(),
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
/// register counts by, and nothing else carries a width.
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
            (Some(width), true) if !UNITS.contains(&width.unit.as_str()) => wrong.push(format!(
                "{at}: `per {}` is not a unit the register counts by: {}",
                width.unit,
                UNITS.join(", ")
            )),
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
        (Some(w), _) if w.bits == "1" => format!("1 bit per {}", w.unit),
        (Some(w), _) => format!("{} bits per {}", w.bits, w.unit),
        (None, "Transformed") => "0, transformed".into(),
        (None, "NotChosen") => "0, not chosen".into(),
        (None, "AlreadyHeld") => "0, already held".into(),
        (None, kind) => format!("? ({kind})"),
    }
}

/// A table cell: one line, its pipes escaped.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn format(answers: &[Answer]) -> String {
    let mut out = String::new();
    out.push_str(INTRO);

    out.push_str("\n## Channels no single crossing carries\n\n");
    out.push_str("| Channel | Indirect: the host alone | Direct: with the policy | Note |\n");
    out.push_str("|---|---|---|---|\n");
    for c in channels::CHANNELS {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            cell(c.name),
            cell(c.indirect),
            cell(c.direct),
            cell(c.note)
        );
    }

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

const INTRO: &str = "\
# Covert channels

<!-- Rendered by `cargo xtask covert-register` from the code. Edit the code, then
render it again: a pull request whose register is stale does not pass. -->

What the host can learn from what it measures. The host — the operator, who
carries every byte between the applicant's browser, the fleet's guests and the
outside, and reads none of them — sees how long each message is, when it goes,
and which messages there are.

Two observers, and two kinds of bits:

- **Direct**: a consumer's policy working with the host chooses what a channel
  carries. A width is how many bits it can send.
- **Indirect**: the host alone, with an honest policy. No channel carries the
  applicant's data itself, so nothing concrete — a document number, a name, a
  date of birth — can be read off. What can leak are crumbs, such as \"over 18\"
  or \"a passport rather than an ID card\", and only where the host has learned
  the policy's own patterns well enough to read them back over many sessions.
";

const CROSSINGS: &str = "
## Crossings

Every value that crosses a leg the host splices, or lands on a disk it reads,
answers the covert-channel concern where it leaves: at the end that declares it,
or where it is given. A width is per occurrence, in bits per what it is counted
by. It is 0 where the encoding was made independent of its content
(transformed), where no party with something to leak chose it (not chosen), or
where the host held it already (already held).
";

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
                ops.vouch(reason!(Covert::Bounded, bits(1.6 per round), "three values"));
                debug!(reason!("a log line"));
                state.vouch_with(Covert::Transformed, |s| seal(s));
            }
            "#,
        )
        .expect("reads");
        assert_eq!(answers.len(), 2);
        assert_eq!(width(&answers[0]), "1.6 bits per round");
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
                    #[bits(1.6 per round)]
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
        assert_eq!(width(&answers[0]), "1.6 bits per round");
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

    /// A bound with no width, a width where no bound is, and a unit the
    /// register does not count by are each refused.
    #[test]
    fn a_width_where_it_does_not_belong_is_refused() {
        for source in [
            r#"fn f() { x.vouch(enclavid_boundary::reason!(Covert::Bounded, "no width")); }"#,
            r#"fn f() { x.vouch(reason!(Covert::NotChosen, bits(1 per call), "random")); }"#,
            r#"fn f() { x.vouch(reason!(Covert::Bounded, bits(1 per fortnight), "odd")); }"#,
        ] {
            let answers = read("crates/x/src/lib.rs", source).expect("reads");
            assert!(check(&answers).is_err(), "{source}");
        }
    }

    /// The register committed is the one the code declares.
    #[test]
    fn the_register_is_current() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        let rendered = render(&root).expect("renders");
        let committed = std::fs::read_to_string(root.join(FILE)).unwrap_or_default();
        assert!(
            committed == rendered,
            "{FILE} is stale: run `cargo xtask covert-register`"
        );
    }
}
