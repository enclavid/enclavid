//! The page to read the map by: one file holding the map, which links each
//! place to the code at the commit checked out.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use serde_json::{Value, json};

const PAGE: &str = include_str!("view.html");

/// Where in the page the data goes.
const DATA: &str = "\"__DATA__\"";

/// Where the page's links to the code go.
const REPOSITORY: &str = "https://github.com/enclavid/enclavid";

pub fn write(root: &Path, model: &Value) -> Result<PathBuf> {
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let commit = git(&["rev-parse", "HEAD"]);
    // Read from a tree that differs from the commit, a place's line may not be
    // the line the link opens.
    let changed = git(&["status", "--porcelain"]).is_some_and(|s| !s.is_empty());
    let data = json!({
        "model": model,
        "repository": REPOSITORY,
        "commit": commit,
        "changed": changed,
    });
    // Written `<\/`, no `</` in the data can close the script it is in.
    let data = serde_json::to_string(&data)?.replace("</", "<\\/");
    let path = root.join("target/boundary-map.html");
    std::fs::create_dir_all(root.join("target"))?;
    std::fs::write(&path, PAGE.replacen(DATA, &data, 1))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::{DATA, PAGE};

    #[test]
    fn the_page_has_one_place_for_the_data() {
        assert_eq!(PAGE.matches(DATA).count(), 1);
    }
}
