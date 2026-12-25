//! The map, as `boundary.json` holds it.

use std::collections::BTreeMap;

use serde::Serialize;

#[derive(Serialize)]
pub struct Model {
    pub rendered_by: &'static str,
    /// The features rust-analyzer reads the crates with, beside their defaults.
    pub features: &'static [&'static str],
    pub concerns: Vec<Concern>,
    pub roles: Vec<Role>,
    pub protocols: Vec<Protocol>,
    pub ends: Vec<End>,
    pub legs: Vec<Leg>,
    pub sites: Vec<Site>,
    pub logs: Vec<LogLine>,
    /// The types the legs carry, by name: where each is defined, and the first
    /// sentence of its doc.
    pub types: BTreeMap<String, TypeDoc>,
    /// What the covert channels can carry to the host, counted by who chooses
    /// it, beside the channels no single crossing carries.
    pub covert: serde_json::Value,
}

#[derive(Serialize)]
pub struct Concern {
    pub name: String,
    pub doc: String,
    pub inbound: bool,
    pub outbound: bool,
    pub kinds: Vec<Kind>,
}

#[derive(Serialize)]
pub struct Kind {
    pub name: String,
    /// `Work`, `Argued` or `Risk`.
    pub class: String,
    pub doc: String,
}

#[derive(Serialize)]
pub struct Role {
    pub id: &'static str,
    pub crates: Vec<String>,
}

#[derive(Serialize)]
pub struct Protocol {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub doc: String,
    pub summary: String,
    pub methods: Vec<Method>,
}

#[derive(Serialize)]
pub struct Method {
    pub name: String,
    pub line: usize,
    pub doc: String,
    pub summary: String,
    pub args: Vec<Arg>,
    pub response: String,
    pub error: String,
    /// The caller's implementation, which says what it sends and what it is
    /// handed back.
    pub door: Option<Door>,
}

#[derive(Serialize)]
pub struct Arg {
    pub name: String,
    pub ty: String,
    /// The capability this argument hands the server, which carries no value.
    pub capability: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct Door {
    pub file: String,
    pub line: usize,
    pub doc: String,
    /// The types it takes as `Exposed` values.
    pub sends: Vec<String>,
    /// The types its end must be able to send for it to build its request.
    pub built: Vec<String>,
    /// The types it hands back as its end receives them.
    pub receives: Vec<String>,
    pub error: String,
}

#[derive(Serialize)]
pub struct End {
    /// `<role>/<name>`.
    pub id: String,
    pub name: String,
    pub role: &'static str,
    pub file: String,
    pub line: usize,
    pub doc: String,
    pub observer: String,
    pub calls: Vec<String>,
    pub serves: Vec<String>,
    pub crossings: Vec<Crossing>,
}

#[derive(Serialize, Clone)]
pub struct Crossing {
    /// `in` or `out`.
    pub direction: &'static str,
    pub ty: String,
    pub line: usize,
    /// The concerns its block opens on it.
    pub opens: Vec<String>,
    pub answers: Vec<Answer>,
    /// The concerns it opens that the declaration does not answer, which the
    /// code closes.
    pub left: Vec<String>,
}

#[derive(Serialize, Clone)]
pub struct Answer {
    pub concern: String,
    pub kind: String,
    pub class: String,
    pub reason: String,
    /// Whether it is given once for every type in its block.
    pub every_type: bool,
    pub line: usize,
    pub width: Option<Width>,
}

#[derive(Serialize, Clone)]
pub struct Width {
    pub bits: f64,
    pub per: String,
    /// Who chooses what the channel carries: `policy`, `consumer` or `host`.
    pub by: Option<String>,
}

#[derive(Serialize)]
pub struct Leg {
    pub protocol: String,
    pub caller: String,
    pub server: String,
    pub methods: Vec<LegMethod>,
}

#[derive(Serialize)]
pub struct LegMethod {
    pub name: String,
    pub request: Arrow,
    pub response: Arrow,
}

/// One way of a method.
#[derive(Serialize)]
pub struct Arrow {
    /// What the method and its door name on it.
    pub types: Vec<String>,
    /// The crossings out of the sender it carries, by type.
    pub sender: Vec<String>,
    /// The crossings into the receiver it carries, by type.
    pub receiver: Vec<String>,
}

#[derive(Serialize)]
pub struct Site {
    pub file: String,
    pub line: usize,
    pub role: &'static str,
    pub function: String,
    /// `in` for a `trust` closing, `out` for a `vouch` one.
    pub direction: &'static str,
    pub peel: String,
    pub concern: String,
    pub kind: String,
    pub class: String,
    pub reason: String,
    /// The work a `*_with` closing does on the value.
    pub work: Option<String>,
    pub width: Option<Width>,
    /// The end the value crossed; none for one minted at no end.
    pub end: Option<String>,
    pub undeclared: bool,
    /// The type of the value it closes on.
    pub holds: Option<String>,
    /// The concerns still open on the value before this closing.
    pub open: Vec<String>,
    /// The methods whose crossings it closes a question on.
    pub on: Vec<On>,
    /// How it was placed on them: `type`, by the type of the value it holds;
    /// `calls`, by the doors its function calls; `callers`, by those the code
    /// calling its function calls, a few calls up where the nearest calls none.
    pub tied: Option<&'static str>,
}

#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct On {
    pub protocol: String,
    pub method: String,
    /// `request` or `response`.
    pub arrow: &'static str,
}

#[derive(Serialize)]
pub struct LogLine {
    pub file: String,
    pub line: usize,
    pub role: &'static str,
    pub function: String,
    pub level: String,
    pub text: String,
    pub args: Vec<LogArg>,
    pub reason: String,
}

#[derive(Serialize)]
pub struct LogArg {
    pub expr: String,
    pub reason: Option<String>,
}

#[derive(Serialize)]
pub struct TypeDoc {
    pub file: String,
    pub line: usize,
    pub summary: String,
}
