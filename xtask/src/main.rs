//! `cargo xtask` — repo dev tasks.
//!
//! `build-plugins <dir>`: every plugin as it is published — componentized,
//! its texts embedded — into `<dir>`, one `<name>.wasm` each, through the same
//! pipeline the engine tests build them with ([`xtask::fixtures`]). Pushing is
//! the CLI's, each face plugin with its model files beside it:
//!   cargo xtask build-plugins target/plugins
//!   enclavid oci push target/plugins/face-age.wasm <ref> --models <dir>
//!
//! `publish-wit --registry <registry>`: every WIT package of the repository,
//! published with wkg, which must be on the path:
//!   cargo xtask publish-wit --registry enclavid.com
//!
//! `check-wit --registry <registry>`: every WIT package of the repository, at
//! the version it names, fetched from the registry as anyone fetches it, with
//! the WIT it holds here; a pull request passes a version not published yet:
//!   cargo xtask check-wit --registry enclavid.com
//!   cargo xtask check-wit --registry enclavid.com --allow-unpublished

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use wit_component::{DecodedWasm, WitPrinter};

use xtask::fixtures;

#[derive(Parser)]
#[command(about = "Enclavid repo dev tasks")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Build every plugin as it is published into a directory, one
    /// `<name>.wasm` each.
    BuildPlugins {
        /// Where the plugins are written.
        dir: PathBuf,
    },
    /// Publish every WIT package of the repository that the registry does
    /// not hold yet, each after the packages it depends on.
    PublishWit {
        /// The registry, as wkg names it.
        #[arg(long)]
        registry: String,
    },
    /// Fetch every WIT package of the repository, at the version it names,
    /// from the registry with no credentials, as anyone fetches it, and
    /// compare it with the WIT here.
    CheckWit {
        /// The registry, as wkg names it.
        #[arg(long)]
        registry: String,
        /// Pass a version no one can fetch yet: a merge publishes it.
        #[arg(long)]
        allow_unpublished: bool,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::BuildPlugins { dir } => build_plugins(&dir),
        Cmd::PublishWit { registry } => publish_wit(&registry),
        Cmd::CheckWit {
            registry,
            allow_unpublished,
        } => check_wit(&registry, allow_unpublished),
    }
}

/// The plugins as published: well-known; face-detect, face-age and
/// face-liveness, whose models — BlazeFace, MiVOLO and MiniFASNet — the host
/// runs from the files pushed beside them.
fn build_plugins(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    for (name, wasm) in [
        ("well-known", fixtures::well_known()),
        ("face-detect", fixtures::face_detect()),
        ("face-age", fixtures::face_age()),
        ("face-liveness", fixtures::face_liveness()),
    ] {
        let file = dir.join(format!("{name}.wasm"));
        std::fs::write(&file, wasm).with_context(|| format!("writing {}", file.display()))?;
        println!("{} ({} bytes)", file.display(), wasm.len());
    }
    Ok(())
}

/// The WIT packages published, by directory and name, each after those it
/// depends on: the platform's and each plugin's contract. A plugin's slot is
/// its own and is not published: its keys change with the plugin's texts, and
/// a policy takes those through the plugin's functions.
const WIT_PACKAGES: [(&str, &str); 12] = [
    ("wit/host", "enclavid:host"),
    ("wit/host-session", "enclavid:host-session"),
    ("wit/host-icons", "enclavid:host-icons"),
    ("wit/host-prompt", "enclavid:host-prompt"),
    ("wit/host-capture", "enclavid:host-capture"),
    ("wit/host-disclosure", "enclavid:host-disclosure"),
    ("wit/host-form", "enclavid:host-form"),
    ("wit/policy", "enclavid:policy"),
    ("plugins/face-age/wit-public", "enclavid:face-age"),
    ("plugins/face-liveness/wit-public", "enclavid:face-liveness"),
    ("plugins/face-detect/wit-public", "enclavid:face-detect"),
    ("plugins/well-known/wit-public", "enclavid:well-known"),
];

/// What every published package says of itself. wkg writes a manifest's
/// metadata into the package outside a workspace only, so each package is
/// published from a project of its own.
const METADATA: &str = r#"[metadata]
licenses = "Apache-2.0"
source = "https://github.com/enclavid/enclavid"
homepage = "https://enclavid.com"
"#;

/// Publish each package from a project of its own. A version the registry
/// holds already is left as it is; wkg has a cache of its own for the run, so
/// what an earlier run left cached is never taken for what the registry holds.
fn publish_wit(registry: &str) -> Result<()> {
    let repo = repository()?;
    let cache = tempfile::tempdir().context("making wkg a cache of its own")?;
    for index in 0..WIT_PACKAGES.len() {
        let project = project(repo, index)?;
        for args in [
            &["fetch"][..],
            &["publish", "wit", "--registry", registry, "--skip-dupes"],
        ] {
            wkg(Command::new("wkg")
                .args(args)
                .current_dir(project.path())
                .env("WKG_CACHE_DIR", cache.path()))?;
        }
    }
    Ok(())
}

/// Build each package as `publish-wit` would, and fetch it at the version its
/// WIT names as anyone would: wkg with no credentials, no configuration and no
/// cache of its own. A version that comes must hold the WIT built here, since
/// `publish-wit` leaves a version the registry holds as it is. One that does
/// not come is refused, unless `allow_unpublished`.
fn check_wit(registry: &str, allow_unpublished: bool) -> Result<()> {
    let repo = repository()?;
    let nobody = tempfile::tempdir().context("making a place with no credentials")?;
    let config = nobody.path().join("config.toml");
    std::fs::write(&config, "").context("writing wkg's empty configuration")?;
    let anyone = |args: &[&str]| {
        let mut command = Command::new("wkg");
        command
            .args(args)
            .env("DOCKER_CONFIG", nobody.path())
            .env("WKG_CONFIG_FILE", &config)
            .env("WKG_CACHE_DIR", nobody.path().join("cache"));
        command
    };
    let mut unpublished = Vec::new();
    let mut changed = Vec::new();
    for (index, (dir, name)) in WIT_PACKAGES.iter().enumerate() {
        let group = wit_parser::UnresolvedPackageGroup::parse_dir(repo.join(dir))
            .with_context(|| format!("reading the WIT in {dir}"))?;
        let package = &group.main.name;
        ensure!(
            format!("{}:{}", package.namespace, package.name) == *name,
            "{dir} holds {package}, not {name}"
        );
        let file = |side: &str| {
            nobody.path().join(format!(
                "{}-{}.{side}.wasm",
                package.namespace, package.name
            ))
        };
        let project = project(repo, index)?;
        let (here, there) = (file("here"), file("there"));
        wkg(anyone(&["build", "-o"])
            .arg(&here)
            .current_dir(project.path()))?;
        let fetched = anyone(&["get", &package.to_string(), "--registry", registry, "-o"])
            .arg(&there)
            .status()
            .context("running wkg")?;
        if !fetched.success() {
            unpublished.push(package.to_string());
        } else if let Some(difference) = first_difference(&printed(&here)?, &printed(&there)?) {
            changed.push(format!("{package}: {difference}"));
        }
    }
    if !unpublished.is_empty() {
        let names = unpublished.join(", ");
        ensure!(allow_unpublished, "{registry} does not give {names}");
        println!("{registry} does not give {names} yet: a merge publishes them");
    }
    ensure!(
        changed.is_empty(),
        "{registry} holds other WIT at the version named here, which a merge would \
         not publish; raise the version of each:\n{}",
        changed.join("\n")
    );
    Ok(())
}

/// The repository's root.
fn repository() -> Result<&'static Path> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("xtask sits in the repository root")
}

/// A project of its own for the package at `index` of [`WIT_PACKAGES`]: its
/// WIT, and a manifest with the metadata and the packages before it from
/// their directories here, so its build needs no registry.
fn project(repo: &Path, index: usize) -> Result<tempfile::TempDir> {
    let project = tempfile::tempdir().context("making a project for a package")?;
    let wit = project.path().join("wit");
    std::fs::create_dir(&wit)?;
    let source = repo.join(WIT_PACKAGES[index].0);
    for entry in
        std::fs::read_dir(&source).with_context(|| format!("reading {}", source.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "wit") {
            std::fs::copy(&path, wit.join(path.file_name().context("a file name")?))?;
        }
    }
    let overrides: String = WIT_PACKAGES[..index]
        .iter()
        .map(|(dir, other)| {
            format!(
                "{other:?} = {{ path = {:?} }}\n",
                repo.join(dir).display().to_string()
            )
        })
        .collect();
    std::fs::write(
        project.path().join("wkg.toml"),
        format!("{METADATA}\n[overrides]\n{overrides}"),
    )?;
    Ok(project)
}

/// The WIT of the package encoded in the file at `path`, as printed from what
/// it decodes to — the same for the same WIT, whichever wkg encoded it.
fn printed(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let DecodedWasm::WitPackage(resolve, package) =
        wit_component::decode(&bytes).with_context(|| format!("decoding {}", path.display()))?
    else {
        bail!("{} is a component, not a WIT package", path.display());
    };
    let mut printer = WitPrinter::default();
    printer.print(&resolve, package, &[])?;
    Ok(printer.output.to_string())
}

/// Where `here` and `there` first differ, line by line, if they do.
fn first_difference(here: &str, there: &str) -> Option<String> {
    let mut theirs = there.lines();
    for (number, line) in here.lines().enumerate() {
        match theirs.next() {
            Some(other) if other == line => {}
            other => {
                return Some(format!(
                    "line {}: `{line}` here, `{}` there",
                    number + 1,
                    other.unwrap_or("")
                ));
            }
        }
    }
    theirs
        .next()
        .map(|extra| format!("`{extra}` there, after the end here"))
}

/// Run `wkg`, refused unless it succeeds.
fn wkg(command: &mut Command) -> Result<()> {
    let status = command.status().context("running wkg")?;
    ensure!(
        status.success(),
        "wkg {:?} failed",
        command.get_args().collect::<Vec<_>>()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `source` encoded as a WIT package into a file in `dir`.
    fn encoded(dir: &Path, name: &str, source: &str) -> PathBuf {
        let mut resolve = wit_parser::Resolve::default();
        let package = resolve.push_str("package.wit", source).unwrap();
        let file = dir.join(name);
        std::fs::write(&file, wit_component::encode(&resolve, package).unwrap()).unwrap();
        file
    }

    #[test]
    fn the_same_wit_prints_the_same_and_another_doc_differs() {
        let dir = tempfile::tempdir().unwrap();
        let wit = |doc: &str| {
            format!("package a:b@0.1.0;\n\n/// {doc}\ninterface i {{\n  f: func();\n}}\n")
        };
        let one = printed(&encoded(dir.path(), "one.wasm", &wit("One."))).unwrap();
        let again = printed(&encoded(dir.path(), "again.wasm", &wit("One."))).unwrap();
        let other = printed(&encoded(dir.path(), "other.wasm", &wit("Two."))).unwrap();
        assert_eq!(first_difference(&one, &again), None);
        assert!(
            first_difference(&one, &other).is_some_and(|difference| difference.contains("Two."))
        );
    }
}
