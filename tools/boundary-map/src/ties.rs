//! The map put together: each leg's methods with what each carries each way,
//! and each closing in code on its end and on the methods it closes a question
//! on.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use crate::analysis::{FEATURES, Place, Typed};
use crate::model::{Arrow, End, Leg, LegMethod, Method, Model, On, Protocol, Role, Site, TypeDoc};
use crate::source::{ROLES, Source, role_of, summary};

/// Names a type is wrapped in without being what it carries.
const WRAPPERS: &[&str] = &[
    "Option",
    "Vec",
    "Box",
    "Arc",
    "Result",
    "B",
    "Padded",
    "PhantomData",
];

/// Where two crates define a type of one name, the doc of the first of these
/// is the one the map shows: the crates of the protocols come first.
const PREFERRED: &[&str] = &[
    "engine-rpc",
    "storage-rpc",
    "hatch-rpc",
    "fleet-stream",
    "session-types",
    "engine-types",
    "storage-client",
    "hatch-client",
];

/// A type's names and the paths before them, one word at a time.
fn tokens(ty: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = ty;
    while let Some(c) = rest.chars().next() {
        let len = if c.is_alphanumeric() || c == '_' {
            rest.find(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
                .unwrap_or(rest.len())
        } else {
            c.len_utf8()
        };
        out.push(&rest[..len]);
        rest = &rest[len..];
    }
    out
}

/// A type without the module paths in it: `hatch_rpc::Verdict` is `Verdict`.
fn bare(ty: &str) -> String {
    let words = tokens(ty);
    let mut out = String::new();
    let mut i = 0;
    while i < words.len() {
        let w = words[i];
        let module = w.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
            && w.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            && words.get(i + 1) == Some(&":")
            && words.get(i + 2) == Some(&":");
        if module {
            i += 3;
        } else {
            out.push_str(w);
            i += 1;
        }
    }
    out
}

/// A door's type with its end written as the end it is: `B` is the caller.
fn as_end(ty: &str, end: &str) -> String {
    tokens(ty)
        .into_iter()
        .map(|w| if w == "B" { end } else { w })
        .collect()
}

/// The type names a type mentions.
fn words(ty: &str) -> impl Iterator<Item = &str> {
    tokens(ty)
        .into_iter()
        .filter(|w| w.starts_with(char::is_uppercase))
}

/// The name a type is about: the first that is no wrapper.
fn core(ty: &str) -> Option<&str> {
    words(ty).find(|w| !WRAPPERS.contains(w))
}

/// What a set of types carries: they themselves, and inside them, the types
/// their fields and variants hold, all the way down.
struct Carried {
    direct: BTreeSet<String>,
    deep: BTreeSet<String>,
}

impl Carried {
    fn new(direct: BTreeSet<String>, contains: &BTreeMap<String, BTreeSet<String>>) -> Self {
        let mut deep = BTreeSet::new();
        let mut todo = Vec::new();
        for w in direct.iter().flat_map(|t| words(t)) {
            if !WRAPPERS.contains(&w) && deep.insert(w.to_string()) {
                todo.push(w.to_string());
            }
        }
        while let Some(name) = todo.pop() {
            for held in contains.get(&name).into_iter().flatten() {
                if !WRAPPERS.contains(&held.as_str()) && deep.insert(held.clone()) {
                    todo.push(held.clone());
                }
            }
        }
        Carried { direct, deep }
    }

    fn carries(&self, ty: &str) -> bool {
        let key = bare(ty);
        self.direct.contains(&key) || core(&key).is_some_and(|name| self.deep.contains(name))
    }
}

/// One way of one method of a leg.
struct Way<'a> {
    protocol: &'a str,
    method: &'a str,
    arrow: &'static str,
    sender: &'a End,
    receiver: &'a End,
    carried: Carried,
}

impl Way<'_> {
    /// The crossings of `end` the way carries in `direction`.
    fn crossings<'e>(
        &self,
        end: &'e End,
        direction: &str,
    ) -> impl Iterator<Item = &'e crate::model::Crossing> {
        end.crossings
            .iter()
            .filter(move |c| c.direction == direction && self.carried.carries(&c.ty))
    }

    fn arrow(&self) -> Arrow {
        Arrow {
            types: self.carried.direct.iter().cloned().collect(),
            sender: self
                .crossings(self.sender, "out")
                .map(|c| c.ty.clone())
                .collect(),
            receiver: self
                .crossings(self.receiver, "in")
                .map(|c| c.ty.clone())
                .collect(),
        }
    }

    fn on(&self) -> On {
        On {
            protocol: self.protocol.to_string(),
            method: self.method.to_string(),
            arrow: self.arrow,
        }
    }
}

/// What each way of a method carries: the request, its arguments but the
/// capabilities and what its door sends and builds; the response, what it
/// answers or fails with and what its door hands back.
fn ways<'a>(
    protocol: &'a Protocol,
    method: &'a Method,
    caller: &'a End,
    server: &'a End,
    contains: &BTreeMap<String, BTreeSet<String>>,
) -> [Way<'a>; 2] {
    let mut request: BTreeSet<String> = method
        .args
        .iter()
        .filter(|a| a.capability.is_none())
        .map(|a| bare(&a.ty))
        .collect();
    let mut response: BTreeSet<String> = [&method.response, &method.error]
        .into_iter()
        .filter(|t| !t.is_empty())
        .map(|t| bare(t))
        .collect();
    if let Some(door) = &method.door {
        for t in door.sends.iter().chain(&door.built) {
            request.insert(bare(&as_end(t, &caller.name)));
        }
        for t in &door.receives {
            response.insert(bare(&as_end(t, &caller.name)));
        }
    }
    [
        Way {
            protocol: &protocol.name,
            method: &method.name,
            arrow: "request",
            sender: caller,
            receiver: server,
            carried: Carried::new(request, contains),
        },
        Way {
            protocol: &protocol.name,
            method: &method.name,
            arrow: "response",
            sender: server,
            receiver: caller,
            carried: Carried::new(response, contains),
        },
    ]
}

pub fn assemble(source: Source, typed: BTreeMap<Place, Typed>) -> Result<Model> {
    let Source {
        concerns,
        crates_of,
        protocols,
        ends,
        closings,
        covert,
        logs,
        defined,
        contains,
    } = source;
    crate::covert::check(&covert)?;

    let mut legs = Vec::new();
    let mut all_ways = Vec::new();
    for p in &protocols {
        let callers: Vec<&End> = ends.iter().filter(|e| e.calls.contains(&p.name)).collect();
        let servers: Vec<&End> = ends.iter().filter(|e| e.serves.contains(&p.name)).collect();
        if callers.is_empty() || servers.is_empty() {
            bail!(
                "{} has {} end(s) that call it and {} that serve it",
                p.name,
                callers.len(),
                servers.len()
            );
        }
        for caller in &callers {
            for server in &servers {
                let mut methods = Vec::new();
                for m in &p.methods {
                    let [request, response] = ways(p, m, caller, server, &contains);
                    methods.push(LegMethod {
                        name: m.name.clone(),
                        request: request.arrow(),
                        response: response.arrow(),
                    });
                    all_ways.push(request);
                    all_ways.push(response);
                }
                legs.push(Leg {
                    protocol: p.name.clone(),
                    caller: caller.id.clone(),
                    server: server.id.clone(),
                    methods,
                });
            }
        }
    }

    let mut sites = Vec::new();
    for c in closings {
        let place: Place = (c.file.clone(), c.line, c.peel.clone());
        let Some(t) = typed.get(&place) else {
            bail!("{}:{}: no type for the closing", c.file, c.line);
        };
        let (end_name, end_file) = &t.end;
        let end = ends
            .iter()
            .find(|e| &e.name == end_name && &e.file == end_file);
        let undeclared = end.is_none() && end_name == "Undeclared";
        if end.is_none() && !undeclared {
            bail!(
                "{}:{}: the value is at {end_name}, declared in {end_file}, which is no end",
                c.file,
                c.line
            );
        }
        let (on, tied) = match end {
            Some(end) => tie(c.direction, &c.concern, end, t, &all_ways),
            None => (Vec::new(), None),
        };
        sites.push(Site {
            role: end.map_or(c.role, |e| e.role),
            end: end.map(|e| e.id.clone()),
            undeclared,
            holds: t.holds.clone(),
            open: t.open.clone(),
            on,
            tied,
            file: c.file,
            line: c.line,
            function: c.function,
            direction: c.direction,
            peel: c.peel,
            concern: c.concern,
            kind: c.kind,
            class: c.class,
            reason: c.reason,
            work: c.work,
            width: c.width,
        });
    }

    let types = type_docs(&protocols, &ends, &legs, defined);
    let roles = ROLES
        .iter()
        .map(|r| Role {
            id: r,
            crates: crates_of.get(r).cloned().unwrap_or_default(),
        })
        .collect();
    Ok(Model {
        rendered_by: "cargo boundary-map",
        features: FEATURES,
        concerns,
        roles,
        protocols,
        ends,
        legs,
        sites,
        logs,
        types,
        covert: crate::covert::section(&covert),
    })
}

/// The methods a closing in code closes its question on, at its end: those
/// that carry the type of the value it holds; failing that, among those that
/// leave its question open there, the ones its function reaches the doors of,
/// or where it reaches none, the ones the functions calling it reach.
fn tie(
    direction: &str,
    concern: &str,
    end: &End,
    typed: &Typed,
    ways: &[Way<'_>],
) -> (Vec<On>, Option<&'static str>) {
    let at_end: Vec<&Way<'_>> = ways
        .iter()
        .filter(|w| {
            let side = if direction == "out" {
                w.sender
            } else {
                w.receiver
            };
            side.id == end.id
        })
        .collect();
    let picked = |pick: &dyn Fn(&Way<'_>) -> bool| -> Vec<On> {
        let mut on: Vec<On> = at_end.iter().filter(|w| pick(w)).map(|w| w.on()).collect();
        on.sort();
        on.dedup();
        on
    };
    if let Some(holds) = &typed.holds {
        let on = picked(&|w| w.carried.carries(holds));
        if !on.is_empty() {
            return (on, Some("type"));
        }
    }
    let open = |w: &Way<'_>| {
        w.crossings(end, direction)
            .any(|c| c.left.iter().any(|l| l == concern))
    };
    let name = |w: &Way<'_>| format!("{}.{}", w.protocol, w.method);
    let on = picked(&|w| open(w) && typed.reached.contains(&name(w)));
    if !on.is_empty() {
        return (on, Some("calls"));
    }
    if typed.reached.is_empty() {
        let on = picked(&|w| open(w) && typed.by_callers.contains(&name(w)));
        if !on.is_empty() {
            return (on, Some("callers"));
        }
    }
    (Vec::new(), None)
}

/// The doc of every type a leg names, where the crates give it one.
fn type_docs(
    protocols: &[Protocol],
    ends: &[End],
    legs: &[Leg],
    defined: Vec<crate::source::Defined>,
) -> BTreeMap<String, TypeDoc> {
    let mut named = BTreeSet::new();
    let mut add = |ty: &str| named.extend(words(ty).map(str::to_string));
    for e in ends {
        e.crossings.iter().for_each(|c| add(&c.ty));
    }
    for p in protocols {
        for m in &p.methods {
            m.args.iter().for_each(|a| add(&a.ty));
            add(&m.response);
            add(&m.error);
        }
    }
    for l in legs {
        for m in &l.methods {
            m.request.types.iter().for_each(|t| add(t));
            m.response.types.iter().for_each(|t| add(t));
        }
    }
    let mut types: BTreeMap<String, (usize, TypeDoc)> = BTreeMap::new();
    for d in defined {
        if !named.contains(&d.name) || d.doc.is_empty() || role_of(&d.file).is_none() {
            continue;
        }
        let rank = PREFERRED
            .iter()
            .position(|k| *k == d.krate)
            .unwrap_or(PREFERRED.len());
        if types.get(&d.name).is_some_and(|(r, _)| *r <= rank) {
            continue;
        }
        types.insert(
            d.name,
            (
                rank,
                TypeDoc {
                    file: d.file,
                    line: d.line,
                    summary: summary(&d.doc),
                },
            ),
        );
    }
    types.into_iter().map(|(k, (_, d))| (k, d)).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{Carried, as_end, bare, core};

    #[test]
    fn a_type_is_read_without_its_paths() {
        assert_eq!(bare("hatch_rpc::Verdict"), "Verdict");
        assert_eq!(
            bare("Exposed<fleet_stream::bin::Receiver, (Covert,), B>"),
            "Exposed<Receiver, (Covert,), B>"
        );
        assert_eq!(bare("Vec<u8>"), "Vec<u8>");
        assert_eq!(
            as_end("Exposed<RunRequest, S, B>", "Hatch"),
            "Exposed<RunRequest, S, Hatch>"
        );
        assert_eq!(core("Option<Vec<MediaHash>>"), Some("MediaHash"));
    }

    #[test]
    fn a_type_is_carried_inside_another() {
        let contains = BTreeMap::from([
            (
                "Ops".to_string(),
                BTreeSet::from(["MetadataOp".to_string()]),
            ),
            (
                "MetadataOp".to_string(),
                BTreeSet::from(["SessionMetadata".to_string()]),
            ),
        ]);
        let carried = Carried::new(BTreeSet::from(["Ops<Storage>".to_string()]), &contains);
        assert!(carried.carries("Ops<Storage>"));
        assert!(carried.carries("Option<SessionMetadata>"));
        assert!(!carried.carries("RunRequest"));
    }
}
