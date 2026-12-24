//! `boundary!` — one end of a boundary, declared.

use std::collections::BTreeMap;

use proc_macro2::TokenStream;
use quote::{format_ident, quote, quote_spanned};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::{
    Attribute, Error, Expr, ExprLit, Ident, Lit, Meta, Path, Result, Token, Type, Visibility,
    braced, bracketed, parenthesized,
};

use crate::{key, with_suffix};

pub(crate) fn expand(input: TokenStream) -> Result<TokenStream> {
    let decl: Decl = syn::parse2(input)?;
    decl.generate()
}

struct Decl {
    attrs: Vec<Attribute>,
    vis: Visibility,
    name: Ident,
    calls: Vec<Path>,
    serves: Vec<Path>,
    observer: Option<Ident>,
    blocks: Vec<Block>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Dir {
    Out,
    In,
}

struct Block {
    dir: Dir,
    scope: Vec<Type>,
    entries: Vec<Entry>,
}

struct Entry {
    docs: String,
    target: Target,
    kind: Option<Path>,
}

enum Target {
    Every(Token![_]),
    One(Box<Type>),
}

/// The `///` lines above an item, joined; anything else is refused, so a reason
/// is written out where it is read and never dropped on the way.
fn docs_of(attrs: &[Attribute]) -> Result<String> {
    let mut lines = Vec::new();
    for attr in attrs {
        let text = match &attr.meta {
            Meta::NameValue(nv) if attr.path().is_ident("doc") => match &nv.value {
                Expr::Lit(ExprLit {
                    lit: Lit::Str(s), ..
                }) => Some(s.value()),
                _ => None,
            },
            _ => None,
        };
        let Some(text) = text else {
            return Err(Error::new_spanned(
                attr,
                "only `///` comments go here, written out: they are this line's reason",
            ));
        };
        lines.push(text.trim().to_string());
    }
    Ok(lines.join(" ").trim().to_string())
}

impl Parse for Decl {
    fn parse(input: ParseStream) -> Result<Self> {
        let attrs = input.call(Attribute::parse_outer)?;
        let vis: Visibility = input.parse()?;
        let name: Ident = input.parse()?;

        let header;
        braced!(header in input);
        let mut calls = Vec::new();
        let mut serves = Vec::new();
        let mut observer = None;
        while !header.is_empty() {
            let field: Ident = header.parse()?;
            header.parse::<Token![:]>()?;
            match field.to_string().as_str() {
                "calls" | "serves" => {
                    let list;
                    bracketed!(list in header);
                    let paths = list.parse_terminated(Path::parse_mod_style, Token![,])?;
                    let target = if field == "calls" {
                        &mut calls
                    } else {
                        &mut serves
                    };
                    target.extend(paths);
                }
                "observer" => observer = Some(header.parse()?),
                _ => {
                    return Err(Error::new(
                        field.span(),
                        "expected `calls`, `serves` or `observer`",
                    ));
                }
            }
            if header.is_empty() {
                break;
            }
            header.parse::<Token![,]>()?;
        }

        let mut blocks = Vec::new();
        while !input.is_empty() {
            let word = input.call(Ident::parse_any)?;
            let dir = match word.to_string().as_str() {
                "out" => Dir::Out,
                "in" => Dir::In,
                _ => return Err(Error::new(word.span(), "expected `out` or `in`")),
            };
            let scope;
            let parens = parenthesized!(scope in input);
            let scope: Vec<Type> = scope
                .parse_terminated(Type::parse, Token![,])?
                .into_iter()
                .collect();
            if scope.is_empty() {
                return Err(Error::new(
                    parens.span.join(),
                    "a block opens at least one concern: naming what is open is the whole \
                     undertaking, and a block that opens nothing answers everything unwritten",
                ));
            }
            let mut seen = Vec::new();
            for marker in &scope {
                let k = key(marker);
                if seen.contains(&k) {
                    return Err(Error::new_spanned(
                        marker,
                        format!("`{k}` is already open in this block"),
                    ));
                }
                seen.push(k);
            }
            let body;
            braced!(body in input);
            let entries = body.parse_terminated(Entry::parse, Token![,])?;
            blocks.push(Block {
                dir,
                scope,
                entries: entries.into_iter().collect(),
            });
        }

        Ok(Decl {
            attrs,
            vis,
            name,
            calls,
            serves,
            observer,
            blocks,
        })
    }
}

impl Parse for Entry {
    fn parse(input: ParseStream) -> Result<Self> {
        let attrs = input.call(Attribute::parse_outer)?;
        let (widths, attrs): (Vec<_>, Vec<_>) =
            attrs.into_iter().partition(|a| a.path().is_ident("bits"));
        let docs = docs_of(&attrs)?;
        let target = if input.peek(Token![_]) {
            Target::Every(input.parse()?)
        } else {
            Target::One(Box::new(input.parse()?))
        };
        let kind = if input.peek(Token![:]) && !input.peek(Token![::]) {
            input.parse::<Token![:]>()?;
            Some(input.parse::<Path>()?)
        } else {
            None
        };
        match (&kind, docs.is_empty()) {
            (Some(kind), true) => {
                return Err(Error::new_spanned(
                    kind,
                    "an answer needs its reason: the `///` lines above it",
                ));
            }
            (None, false) => {
                return Err(Error::new_spanned(
                    &attrs[0],
                    "a `///` here is a reason, and this line answers nothing",
                ));
            }
            _ => {}
        }
        let bounds = kind.as_ref().is_some_and(bounds_a_channel);
        match (bounds, widths.as_slice()) {
            (true, []) => {
                return Err(Error::new_spanned(
                    &kind,
                    "a bound says how wide the channel is: `#[bits(N per unit)]` above this line",
                ));
            }
            (true, [width]) => {
                width.parse_args::<Width>()?;
            }
            (false, []) => {}
            (_, [width, ..]) => {
                return Err(Error::new_spanned(
                    width,
                    "one `#[bits]` a line, on a line that bounds a covert channel",
                ));
            }
        }
        Ok(Entry { docs, target, kind })
    }
}

/// Whether `kind` answers the covert-channel concern by bounding the channel —
/// the one answer that says how wide it is.
fn bounds_a_channel(kind: &Path) -> bool {
    let words: Vec<String> = kind.segments.iter().map(|s| s.ident.to_string()).collect();
    matches!(words.as_slice(), [.., marker, kind] if marker == "Covert" && kind == "Bounded")
}

/// `bits(N per unit)`, or `bits(N per unit, by who)`: a covert channel's width,
/// in bits per what it is counted by — a round, a call, a write — and who
/// chooses what it carries: the policy, the consumer or the host. Read here
/// only to be refused when it is not one; the register of covert channels reads
/// it off the source.
struct Width;

impl Parse for Width {
    fn parse(input: ParseStream) -> Result<Self> {
        let bits: Lit = input.parse()?;
        if !matches!(bits, Lit::Int(_) | Lit::Float(_)) {
            return Err(Error::new_spanned(bits, "a width is a number of bits"));
        }
        let per: Ident = input.parse()?;
        if per != "per" {
            return Err(Error::new(
                per.span(),
                "expected `per`: bits per what the channel is counted by",
            ));
        }
        input.parse::<Ident>()?;
        if input.parse::<Option<Token![,]>>()?.is_some() {
            let by: Ident = input.parse()?;
            if by != "by" {
                return Err(Error::new(
                    by.span(),
                    "expected `by`: who chooses what the channel carries",
                ));
            }
            let who: Ident = input.parse()?;
            if !["policy", "consumer", "host"].iter().any(|w| who == w) {
                return Err(Error::new(
                    who.span(),
                    "a channel carries what is chosen `by policy`, `by consumer` or `by host`",
                ));
            }
        }
        Ok(Width)
    }
}

/// A marker as the data names it: the last word of its path, however the
/// declaration spelled it, so a test that asks for `AuthN` finds it either way.
fn path_name(path: &Path) -> String {
    path.segments
        .last()
        .map_or_else(|| key(path), |s| s.ident.to_string())
}

/// A scope's marker as the data names it ([`path_name`]).
fn marker_name(marker: &Type) -> String {
    match marker {
        Type::Path(p) if p.qself.is_none() => path_name(&p.path),
        other => key(other),
    }
}

/// One answer: the marker it answers, the kind, its reason, and whether `_`
/// gave it for every type in its block.
#[derive(Clone)]
struct Answer {
    marker: Path,
    marker_key: String,
    kind: Path,
    docs: String,
    every_type: bool,
}

/// One type crossing this end, in one direction.
struct Crossing {
    dir: Dir,
    ty: Type,
    opens: Vec<Type>,
    answers: Vec<Answer>,
}

fn answer(kind: &Path, docs: &str, scope_keys: &[String], every_type: bool) -> Result<Answer> {
    if kind.segments.len() < 2 {
        return Err(Error::new_spanned(
            kind,
            "an answer is `Marker::Kind`, e.g. `AuthN::Identified`",
        ));
    }
    let marker = Path {
        leading_colon: kind.leading_colon,
        segments: kind
            .segments
            .iter()
            .take(kind.segments.len() - 1)
            .cloned()
            .collect(),
    };
    let marker_key = key(&marker);
    if !scope_keys.contains(&marker_key) {
        return Err(Error::new_spanned(
            kind,
            format!("this block does not open `{marker_key}`, so there is nothing to answer"),
        ));
    }
    Ok(Answer {
        marker,
        marker_key,
        kind: kind.clone(),
        docs: docs.to_string(),
        every_type,
    })
}

impl Decl {
    fn generate(&self) -> Result<TokenStream> {
        let name = &self.name;
        let vis = &self.vis;

        let mut crossings: Vec<Crossing> = Vec::new();
        let mut index: BTreeMap<(Dir, String), (usize, usize)> = BTreeMap::new();
        let mut checks = Vec::new();
        let mut directions = Vec::new();

        for (b, block) in self.blocks.iter().enumerate() {
            let scope_keys: Vec<String> = block.scope.iter().map(key).collect();
            let mut every: Vec<Answer> = Vec::new();
            for entry in &block.entries {
                if let Target::Every(us) = &entry.target {
                    let kind = entry.kind.as_ref().ok_or_else(|| {
                        Error::new(
                            us.span(),
                            "`_` stands for every type in this block, so it needs an answer: `_: Marker::Kind`",
                        )
                    })?;
                    let a = answer(kind, &entry.docs, &scope_keys, true)?;
                    if every.iter().any(|x| x.marker_key == a.marker_key) {
                        return Err(Error::new_spanned(
                            kind,
                            format!(
                                "`{}` is already answered for every type in this block",
                                a.marker_key
                            ),
                        ));
                    }
                    every.push(a);
                }
            }
            checks.extend(every.iter().cloned());
            let concern = match block.dir {
                Dir::In => quote!(::enclavid_boundary::InboundConcern),
                Dir::Out => quote!(::enclavid_boundary::OutboundConcern),
            };
            directions.extend(block.scope.iter().map(|marker| {
                quote_spanned! {marker.span()=>
                    const _: () = {
                        const fn opens<M: #concern>() {}
                        opens::<#marker>()
                    };
                }
            }));

            let mut listed = false;
            for entry in &block.entries {
                let Target::One(ty) = &entry.target else {
                    continue;
                };
                listed = true;
                let k = (block.dir, key(ty));
                let at = match index.get(&k) {
                    Some(&(at, in_block)) if in_block == b => at,
                    Some(_) => {
                        return Err(Error::new_spanned(
                            ty,
                            "this type already crosses this end in this direction, in another block",
                        ));
                    }
                    None => {
                        crossings.push(Crossing {
                            dir: block.dir,
                            ty: (**ty).clone(),
                            opens: block.scope.clone(),
                            answers: every.clone(),
                        });
                        index.insert(k, (crossings.len() - 1, b));
                        crossings.len() - 1
                    }
                };
                if let Some(kind) = &entry.kind {
                    let a = answer(kind, &entry.docs, &scope_keys, false)?;
                    if crossings[at]
                        .answers
                        .iter()
                        .any(|x| x.marker_key == a.marker_key)
                    {
                        return Err(Error::new_spanned(
                            kind,
                            format!("`{}` is already answered for this type here", a.marker_key),
                        ));
                    }
                    checks.push(a.clone());
                    crossings[at].answers.push(a);
                }
            }
            if !listed {
                return Err(Error::new(
                    name.span(),
                    "a block lists at least one type that crosses",
                ));
            }
        }

        let impls = crossings.iter().map(|c| {
            let ty = &c.ty;
            let left = c
                .opens
                .iter()
                .filter(|o| !c.answers.iter().any(|a| a.marker_key == key(*o)));
            let relation = match c.dir {
                Dir::Out => quote!(::enclavid_boundary::Sends),
                Dir::In => quote!(::enclavid_boundary::Receives),
            };
            quote! {
                impl #relation<#ty> for #name {
                    type Open = ( #( #left, )* );
                }
            }
        });

        let kind_checks = checks.iter().map(|a| {
            let marker = &a.marker;
            let kind = &a.kind;
            quote_spanned! {kind.span()=>
                const _: ::enclavid_boundary::Kind<#marker, ::enclavid_boundary::Argued> = #kind;
            }
        });

        let protocols = self
            .calls
            .iter()
            .map(|p| with_suffix(p, "Calls"))
            .chain(self.serves.iter().map(|p| with_suffix(p, "Serves")))
            .map(|t| quote!(impl #t for #name {}));

        let data = self.data(&crossings)?;
        let attrs = &self.attrs;

        Ok(quote! {
            #( #attrs )*
            #vis struct #name;

            impl ::enclavid_boundary::Boundary for #name {}

            impl #name {
                /// Open `value` to leave this end, with what this declaration
                /// answers for its type already answered.
                #[allow(dead_code)]
                #vis fn expose<T>(
                    value: T,
                ) -> ::enclavid_boundary::Exposed<T, <Self as ::enclavid_boundary::Sends<T>>::Open, Self>
                where
                    Self: ::enclavid_boundary::Sends<T>,
                {
                    ::enclavid_boundary::outbound::<Self, T>(value)
                }

                /// Start building a `W` to leave this end from `value`, open on
                /// what this declaration leaves open on a `W`: the one way out
                /// is `build`, once the builder holds a `W` with nothing open.
                #[allow(dead_code)]
                #vis fn expose_builder<W, T>(
                    value: T,
                ) -> ::enclavid_boundary::ExposedBuilder<T, W, <Self as ::enclavid_boundary::Sends<W>>::Open, Self>
                where
                    Self: ::enclavid_boundary::Sends<W>,
                    <Self as ::enclavid_boundary::Sends<W>>::Open: ::enclavid_boundary::Open,
                {
                    ::enclavid_boundary::outbound_builder::<Self, W, T>(value)
                }
            }

            #( #impls )*
            #( #directions )*
            #( #kind_checks )*
            #( #protocols )*
            #data
        })
    }

    /// The declaration as data, for the crate's own test build.
    fn data(&self, crossings: &[Crossing]) -> Result<TokenStream> {
        let name = &self.name;
        let name_str = name.to_string();
        let doc = docs_of(
            &self
                .attrs
                .iter()
                .filter(|a| a.path().is_ident("doc"))
                .cloned()
                .collect::<Vec<_>>(),
        )?;
        let observer = self
            .observer
            .as_ref()
            .map(|o| o.to_string())
            .unwrap_or_default();
        // Each protocol as `#[protocol]` wrote it down, which every end of it
        // carries alike.
        let calls = self.calls.iter().map(|p| {
            let calls = with_suffix(p, "Calls");
            quote!(<#name as #calls>::PROTOCOL)
        });
        let serves = self.serves.iter().map(|p| {
            let serves = with_suffix(p, "Serves");
            quote!(<#name as #serves>::PROTOCOL)
        });
        let rows = crossings.iter().map(|c| {
            let direction = match c.dir {
                Dir::Out => quote!(::enclavid_boundary::declaration::Direction::Out),
                Dir::In => quote!(::enclavid_boundary::declaration::Direction::In),
            };
            let ty = key(&c.ty);
            let opens = c.opens.iter().map(marker_name);
            let left = c
                .opens
                .iter()
                .filter(|o| !c.answers.iter().any(|a| a.marker_key == key(*o)))
                .map(marker_name);
            let answers = c.answers.iter().map(|a| {
                let marker = path_name(&a.marker);
                let kind = a
                    .kind
                    .segments
                    .last()
                    .map(|s| s.ident.to_string())
                    .unwrap_or_default();
                let doc = &a.docs;
                let every_type = a.every_type;
                quote! {
                    ::enclavid_boundary::declaration::Answer {
                        marker: #marker,
                        kind: #kind,
                        doc: #doc,
                        every_type: #every_type,
                    }
                }
            });
            quote! {
                ::enclavid_boundary::declaration::Crossing {
                    direction: #direction,
                    ty: #ty,
                    opens: &[ #( #opens ),* ],
                    answers: &[ #( #answers ),* ],
                    left: &[ #( #left ),* ],
                }
            }
        });
        // Every end is held to declaring nothing it never holds, by a test of its
        // own: one an end has to remember is one a new end goes without.
        let unheld = format_ident!("{}_declares_nothing_it_never_holds", snake(&name_str));
        Ok(quote! {
            #[cfg(test)]
            impl #name {
                /// This declaration, as data.
                #[allow(dead_code)]
                pub const DECLARATION: ::enclavid_boundary::declaration::End = ::enclavid_boundary::declaration::End {
                    name: #name_str,
                    doc: #doc,
                    observer: #observer,
                    calls: &[ #( #calls ),* ],
                    serves: &[ #( #serves ),* ],
                    crossings: &[ #( #rows ),* ],
                };
            }

            /// A line about a type this end never holds governs nothing.
            #[cfg(test)]
            #[test]
            fn #unheld() {
                let unheld = #name::DECLARATION.unheld();
                assert!(
                    unheld.is_empty(),
                    "{} declares what it never holds: {:?}",
                    #name_str,
                    unheld
                );
            }
        })
    }
}

/// `name` as a function's name: `ExecutionWorker` is `execution_worker`.
fn snake(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// What `boundary!` refuses as it reads a declaration. Each case is the
/// well-formed declaration with one thing wrong; what the compiler refuses in
/// the code it writes — a marker of the other direction, a kind that is work or
/// a risk — is held by `enclavid-boundary`'s doctests.
#[cfg(test)]
mod tests {
    use proc_macro2::TokenStream;
    use quote::quote;

    fn reads(input: TokenStream) -> bool {
        super::expand(input).is_ok()
    }

    #[test]
    fn a_well_formed_declaration_is_read() {
        assert!(reads(quote! {
            End { observer: Test }
            in (AuthN, Asserted) {
                #[doc = "fixture"] Req: AuthN::Indifferent,
                Other,
            }
            out (AuthZ, Covert) {
                #[doc = "fixture"] _: AuthZ::NoSecret,
                #[doc = "fixture"] #[bits(1.6 per round)] Rep: Covert::Bounded,
            }
        }));
    }

    /// A bound says how wide the channel is, and only a bound carries a
    /// width.
    #[test]
    fn a_bound_carries_its_width_and_nothing_else_does() {
        assert!(!reads(quote! {
            End { observer: Test }
            out (Covert,) { #[doc = "fixture"] Rep: Covert::Bounded }
        }));
        assert!(!reads(quote! {
            End { observer: Test }
            out (Covert,) { #[doc = "fixture"] #[bits(1 per round)] Rep: Covert::NotChosen }
        }));
        assert!(!reads(quote! {
            End { observer: Test }
            out (Covert,) { #[doc = "fixture"] #[bits(many per round)] Rep: Covert::Bounded }
        }));
        assert!(reads(quote! {
            End { observer: Test }
            out (Covert,) { #[doc = "fixture"] #[bits(0 per call)] Rep: Covert::Bounded }
        }));
    }

    /// A width may say who chooses what the channel carries, and only the
    /// policy, the consumer or the host does.
    #[test]
    fn a_width_names_who_chooses_it_among_three() {
        for who in ["policy", "consumer", "host"] {
            let who = syn::Ident::new(who, proc_macro2::Span::call_site());
            assert!(reads(quote! {
                End { observer: Test }
                out (Covert,) { #[doc = "fixture"] #[bits(1.6 per round, by #who)] Rep: Covert::Bounded }
            }));
        }
        assert!(!reads(quote! {
            End { observer: Test }
            out (Covert,) { #[doc = "fixture"] #[bits(1 per round, by nobody)] Rep: Covert::Bounded }
        }));
        assert!(!reads(quote! {
            End { observer: Test }
            out (Covert,) { #[doc = "fixture"] #[bits(1 per round, from policy)] Rep: Covert::Bounded }
        }));
    }

    #[test]
    fn a_block_that_opens_nothing_is_refused() {
        assert!(!reads(quote! { End { observer: Test } in () { Req } }));
    }

    #[test]
    fn a_concern_opened_twice_is_refused() {
        assert!(!reads(
            quote! { End { observer: Test } in (AuthN, AuthN) { Req } }
        ));
    }

    #[test]
    fn an_answer_without_its_reason_is_refused() {
        assert!(!reads(quote! {
            End { observer: Test } in (AuthN,) { Req: AuthN::Indifferent }
        }));
    }

    #[test]
    fn a_reason_on_a_line_that_answers_nothing_is_refused() {
        assert!(!reads(quote! {
            End { observer: Test } in (AuthN,) { #[doc = "fixture"] Req }
        }));
    }

    #[test]
    fn a_reason_not_written_out_is_refused() {
        assert!(!reads(quote! {
            End { observer: Test }
            in (AuthN,) { #[doc = concat!("fix", "ture")] Req: AuthN::Indifferent }
        }));
    }

    #[test]
    fn an_answer_given_twice_for_every_type_is_refused() {
        assert!(!reads(quote! {
            End { observer: Test }
            out (AuthZ,) {
                #[doc = "fixture"] _: AuthZ::NoSecret,
                #[doc = "fixture"] _: AuthZ::Scoped,
                Rep,
            }
        }));
    }

    #[test]
    fn an_answer_given_twice_for_one_type_is_refused() {
        assert!(!reads(quote! {
            End { observer: Test }
            in (AuthN,) {
                #[doc = "fixture"] Req: AuthN::Indifferent,
                #[doc = "fixture"] Req: AuthN::Identified,
            }
        }));
    }

    #[test]
    fn an_answer_to_a_concern_the_block_does_not_open_is_refused() {
        assert!(!reads(quote! {
            End { observer: Test } in (AuthN,) { #[doc = "fixture"] Req: AuthZ::Matched }
        }));
    }

    #[test]
    fn a_type_in_two_blocks_of_one_direction_is_refused() {
        assert!(!reads(quote! {
            End { observer: Test } in (AuthN,) { Req } in (Asserted,) { Req }
        }));
    }

    #[test]
    fn a_block_that_lists_no_type_is_refused() {
        assert!(!reads(quote! {
            End { observer: Test } out (AuthZ,) { #[doc = "fixture"] _: AuthZ::NoSecret }
        }));
    }

    /// A marker spelled with its path is named in the data by its last word, so a
    /// test asking whether `AuthN` is open finds it however it was written.
    #[test]
    fn a_marker_is_named_in_the_data_by_its_last_word() {
        let written = super::expand(quote! {
            End { observer: Test }
            out (enclavid_boundary::AuthN,) {
                #[doc = "fixture"] Rep: enclavid_boundary::AuthN::Identified,
                Other,
            }
        })
        .unwrap()
        .to_string()
        .replace(' ', "");
        assert!(written.contains(r#"opens:&["AuthN"]"#), "{written}");
        assert!(written.contains(r#"marker:"AuthN""#), "{written}");
        assert!(written.contains(r#"left:&["AuthN"]"#), "{written}");
    }

    #[test]
    fn every_type_without_an_answer_is_refused() {
        assert!(!reads(
            quote! { End { observer: Test } in (AuthN,) { _, Req } }
        ));
    }
}
