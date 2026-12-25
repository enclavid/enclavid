//! The boundary map, read off the crates: the fleet's ends, the methods
//! between them, where each question on a value crossing one is closed, and
//! what the covert channels can carry to the host, counted.
//!
//! `cargo boundary-map` writes `boundary.json`; with `--view`, also
//! `target/boundary-map.html`, a page to read it by. The declarations, the
//! closings in code and the log lines are read by syn; rust-analyzer types the
//! value each closing in code is on, and follows the calls from it to the
//! doors.

mod analysis;
mod covert;
mod model;
mod source;
mod ties;
mod view;

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use anyhow::{Result, bail};
use serde_json::Value;

/// The map's file, at the repository's root.
const FILE: &str = "boundary.json";

fn main() -> Result<()> {
    let mut view = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--view" => view = true,
            other => bail!("{other}: the one option is --view"),
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;

    let source = source::read(&root)?;
    let wanted: BTreeSet<analysis::Place> = source
        .closings
        .iter()
        .map(|c| (c.file.clone(), c.line, c.peel.clone()))
        .collect();
    let doors: HashMap<(String, usize), String> = source
        .protocols
        .iter()
        .flat_map(|p| {
            p.methods.iter().filter_map(move |m| {
                let door = m.door.as_ref()?;
                Some((
                    (door.file.clone(), door.line),
                    format!("{}.{}", p.name, m.name),
                ))
            })
        })
        .collect();
    let typed = analysis::analyze(&root, &wanted, &doors)?;
    let model = ties::assemble(source, typed)?;

    let placed = model.sites.iter().filter(|s| !s.on.is_empty()).count();
    let unplaced = model.sites.iter().filter(|s| s.end.is_none()).count();
    eprintln!(
        "{} ends, {} legs, {} methods; {} closings in code: {placed} on a method, {} on none, {unplaced} at no end",
        model.ends.len(),
        model.legs.len(),
        model
            .protocols
            .iter()
            .map(|p| p.methods.len())
            .sum::<usize>(),
        model.sites.len(),
        model.sites.len() - placed - unplaced,
    );

    let mut value = serde_json::to_value(&model)?;
    if view {
        let page = view::write(&root, &value)?;
        eprintln!("the page: {}", page.display());
    }
    without_lines(&mut value);
    let mut json = serde_json::to_string_pretty(&value)?;
    json.push('\n');
    std::fs::write(root.join(FILE), json)?;
    Ok(())
}

/// The map as `boundary.json` holds it: without line numbers, which an edit
/// above a place moves without changing the map.
fn without_lines(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.remove("line");
            fields.values_mut().for_each(without_lines);
        }
        Value::Array(items) => items.iter_mut().for_each(without_lines),
        _ => {}
    }
}
