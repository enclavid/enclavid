//! What a covert channel can carry to the host, counted: each width the code
//! gives its answers to the covert-channel concern — `Covert` in
//! `enclavid-boundary` — beside the channels no single crossing carries.
//!
//! A width wider than nothing names who chooses what its channel carries, and
//! that is the class it is counted in: the totals add each class's widths per
//! unit, and over each session of [`examples`].

mod channels;
mod examples;

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

use crate::model::Width;
use channels::{About, CHANNELS};
use examples::{EXAMPLES, Example};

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

/// One answer to the covert-channel concern, where it is written.
pub struct Answer {
    pub file: String,
    pub place: Place,
    /// `Transformed`, `Bounded`, `NotChosen`, `AlreadyHeld` or `AcceptedRisk`.
    pub kind: String,
    pub width: Option<Width>,
}

pub enum Place {
    /// A line of a declared end: the end's name, and the type, `_` for every
    /// type of its block.
    End { end: String, ty: String },
    /// A call site, in the function it is given in.
    Site { function: String },
}

/// Every bound and every risk says how wide its channel is, in a unit the
/// totals count by; one wider than nothing says who chooses what it carries;
/// and nothing else carries a width.
pub fn check(answers: &[Answer]) -> Result<()> {
    let mut wrong = Vec::new();
    for answer in answers {
        let widened = matches!(answer.kind.as_str(), "Bounded" | "AcceptedRisk");
        let at = match &answer.place {
            Place::End { end, ty } => format!("{} ({end}: {ty})", answer.file),
            Place::Site { function } => format!("{} ({function})", answer.file),
        };
        match (&answer.width, widened) {
            (None, true) => wrong.push(format!("{at}: a {} says how wide it is", answer.kind)),
            (Some(_), false) => wrong.push(format!(
                "{at}: {} carries no width; only a bound or a risk does",
                answer.kind
            )),
            (Some(width), true) => {
                if !UNITS.contains(&width.per.as_str()) {
                    wrong.push(format!(
                        "{at}: `per {}` is not a unit the totals count by: {}",
                        width.per,
                        UNITS.join(", ")
                    ));
                }
                match (&width.by, width.bits > 0.0) {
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
            Place::End { end, ty } => (
                ty.clone(),
                format!("{end} in {}", answer.file),
                "declaration",
            ),
            Place::Site { function } => (function.clone(), answer.file.clone(), "code"),
        };
        counted.push(Counted {
            class,
            bits: width.bits,
            per: width.per.clone(),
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

fn per_unit(list: &PerUnit) -> Value {
    Value::Array(
        list.iter()
            .map(|(unit, bits)| json!({ "per": unit, "bits": bits }))
            .collect(),
    )
}

/// The map's account of covert channels: the classes, the totals, the
/// sessions worked out, every width counted, and the channels no single
/// crossing carries.
pub fn section(answers: &[Answer]) -> Value {
    let tally = tally(answers);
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
        .map(|(key, list)| ((*key).to_string(), per_unit(list)))
        .collect();
    let about: Map<String, Value> = tally
        .about
        .iter()
        .map(|(a, list)| {
            (
                a.key().to_string(),
                json!({ "text": a.text(), "in_total": per_unit(list) }),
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
    let channels: Vec<Value> = CHANNELS
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "indirect": c.indirect,
                "direct": c.direct,
                "note": c.note,
            })
        })
        .collect();
    json!({
        "bound": BOUND,
        "classes": classes,
        "outside_threat_model": OUTSIDE,
        "totals": totals,
        "host_alone_about": about,
        "examples": examples,
        "counted": counted,
        "not_counted": not_counted,
        "channels": channels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(kind: &str, width: Option<(f64, &str, Option<&str>)>) -> Answer {
        Answer {
            file: "crates/x/src/lib.rs".into(),
            place: Place::Site {
                function: "f".into(),
            },
            kind: kind.into(),
            width: width.map(|(bits, per, by)| Width {
                bits,
                per: per.into(),
                by: by.map(str::to_string),
            }),
        }
    }

    /// A bound with no width, a width where no bound is, a unit the totals do
    /// not count by, a width wider than nothing that names no one, and a width
    /// of nothing that names someone are each refused.
    #[test]
    fn a_width_where_it_does_not_belong_is_refused() {
        for answer in [
            site("Bounded", None),
            site("NotChosen", Some((1.0, "call", Some("host")))),
            site("Bounded", Some((1.0, "fortnight", Some("host")))),
            site("Bounded", Some((1.0, "round", None))),
            site("Bounded", Some((0.0, "call", Some("host")))),
            site("Bounded", Some((1.0, "round", Some("nobody")))),
        ] {
            assert!(check(&[answer]).is_err());
        }
        check(&[
            site("Bounded", Some((1.6, "round", Some("policy")))),
            site("Bounded", Some((0.0, "call", None))),
            site("Transformed", None),
        ])
        .expect("each says what it should");
    }

    /// A class's widths are added per unit, and a session counts each width
    /// as many times as it has of its unit.
    #[test]
    fn a_class_adds_its_widths_and_a_session_counts_them() {
        let tally = tally(&[
            site("Bounded", Some((1.5, "round", Some("consumer")))),
            site("Bounded", Some((2.0, "round", Some("consumer")))),
            site("Bounded", Some((0.0, "round", None))),
        ]);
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
        let sum = tally.worked[0]
            .totals
            .iter()
            .find(|(k, _)| *k == "consumer")
            .expect("a class")
            .1;
        assert_eq!(sum, round(3.5 * f64::from(rounds)));
    }

    /// Every count of a channel no single crossing carries is in a unit the
    /// totals count by, and every session counts only such units.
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
}
