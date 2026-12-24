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
//! the WIT it holds here; a pull request passes a version not published yet
//! that may follow the one before it in its series, as `wkg publish` checks:
//!   cargo xtask check-wit --registry enclavid.com
//!   cargo xtask check-wit --registry enclavid.com --allow-unpublished

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
    /// Render the register of covert channels from the crates' answers to
    /// the covert-channel concern into `covert-channels.md`, and its data into
    /// `covert-channels.json`.
    CovertRegister {
        /// Write nothing: fail if the files are not what the code declares.
        #[arg(long)]
        check: bool,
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
        Cmd::CovertRegister { check } => covert_register(check),
    }
}

/// The register as the code declares it, written to its files — or, with
/// `check`, held against the files and refused where one differs.
fn covert_register(check: bool) -> Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    for (name, rendered) in xtask::covert::render(&root)? {
        let file = root.join(name);
        if check {
            let committed = std::fs::read_to_string(&file).unwrap_or_default();
            if committed != rendered {
                bail!(
                    "{name} is not what the code declares: run `cargo xtask covert-register` and commit it"
                );
            }
            println!("{name} is what the code declares");
        } else {
            std::fs::write(&file, rendered)
                .with_context(|| format!("writing {}", file.display()))?;
            println!("wrote {name}");
        }
    }
    Ok(())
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
/// not come is refused, unless `allow_unpublished`; either way, it must follow
/// the version published before it in its series, or `wkg publish` refuses it.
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
    let mut unfollowing = Vec::new();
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
            let before = file("before");
            if let Some(earlier) = published_before(&anyone, registry, package, &before)?
                && let Err(fault) = follows(&before, &here)
            {
                unfollowing.push(format!("{package} after {earlier}: {fault:#}"));
            }
        } else if let Some(difference) = first_difference(&printed(&here)?, &printed(&there)?) {
            changed.push(format!("{package}: {difference}"));
        }
    }
    ensure!(
        unfollowing.is_empty(),
        "wkg would not publish these after the version before each in its series, whose \
         worlds each must keep:\n{}",
        unfollowing.join("\n")
    );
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

/// The version of `package` published before its own in its series, fetched
/// into `file`: the nearest one below it that the registry gives. For 0.x the
/// series `wkg publish` checks a version against is its minor's patches, and
/// 0.0.x is a series of its own.
fn published_before(
    anyone: &dyn Fn(&[&str]) -> Command,
    registry: &str,
    package: &wit_parser::PackageName,
    file: &Path,
) -> Result<Option<String>> {
    let Some(version) = &package.version else {
        return Ok(None);
    };
    ensure!(
        version.major == 0,
        "{package}: past 0.x a series is a major's every version, and this reads none but \
         patches"
    );
    if version.minor == 0 {
        return Ok(None);
    }
    for patch in (0..version.patch).rev() {
        let earlier = format!(
            "{}:{}@0.{}.{patch}",
            package.namespace, package.name, version.minor
        );
        let fetched = anyone(&["get", &earlier, "--registry", registry, "--overwrite", "-o"])
            .arg(file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("running wkg")?;
        if fetched.success() {
            return Ok(Some(earlier));
        }
    }
    Ok(None)
}

/// Whether the package in the file at `newer` may follow the one at `older` in
/// their series, as `wkg publish` judges it (wasm-pkg-client's
/// `DecodedComponent::semver_check`): it has each world `older` has, and each
/// takes what `older`'s took. Worlds alone are compared.
fn follows(older: &Path, newer: &Path) -> Result<()> {
    let (older, older_package) = wit_package(older)?;
    let (newer, newer_package) = wit_package(newer)?;
    for (name, &world) in &older.packages[older_package].worlds {
        let Some(&newer_world) = newer.packages[newer_package].worlds.get(name) else {
            bail!("world `{name}` was removed");
        };
        let mut merged = newer.clone();
        let world = merged
            .merge(older.clone())?
            .map_world(world, wit_parser::Span::default())?;
        wit_component::semver_check(merged, newer_world, world)
            .with_context(|| format!("world `{name}`"))?;
    }
    Ok(())
}

/// The WIT package encoded in the file at `path`, and the resolve it is in.
fn wit_package(path: &Path) -> Result<(wit_parser::Resolve, wit_parser::PackageId)> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let DecodedWasm::WitPackage(resolve, package) =
        wit_component::decode(&bytes).with_context(|| format!("decoding {}", path.display()))?
    else {
        bail!("{} is a component, not a WIT package", path.display());
    };
    Ok((resolve, package))
}

/// The WIT of the package encoded in the file at `path`, as printed from what
/// it decodes to — the same for the same WIT, whichever wkg encoded it.
fn printed(path: &Path) -> Result<String> {
    let (resolve, package) = wit_package(path)?;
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

    /// A package's texts: their keys, and what a component asks for them by.
    const TEXTS: &str = "interface i18n {\n  enum key { a }\n  localized: func(key: key);\n}\n";

    /// A world of the package that takes its texts.
    const WORLD: &str = "world with-texts {\n  import i18n;\n}\n";

    #[test]
    fn a_version_follows_one_whose_worlds_it_keeps() {
        let dir = tempfile::tempdir().unwrap();
        let older = format!("package a:b@0.1.0;\n{TEXTS}{WORLD}");
        let newer =
            format!("package a:b@0.1.1;\n{TEXTS}{WORLD}interface more {{\n  f: func();\n}}\n");
        let older = encoded(dir.path(), "older.wasm", &older);
        let newer = encoded(dir.path(), "newer.wasm", &newer);
        follows(&older, &newer).unwrap();
    }

    #[test]
    fn a_version_does_not_follow_one_whose_world_it_drops() {
        let dir = tempfile::tempdir().unwrap();
        let older = encoded(
            dir.path(),
            "older.wasm",
            &format!("package a:b@0.1.0;\n{TEXTS}{WORLD}"),
        );
        let newer = encoded(
            dir.path(),
            "newer.wasm",
            &format!("package a:b@0.1.1;\n{TEXTS}"),
        );
        assert!(follows(&older, &newer).is_err());
    }

    #[test]
    fn a_version_does_not_follow_one_whose_world_takes_other_keys() {
        let dir = tempfile::tempdir().unwrap();
        let wider = TEXTS.replace("{ a }", "{ a, b }");
        let older = encoded(
            dir.path(),
            "older.wasm",
            &format!("package a:b@0.1.0;\n{TEXTS}{WORLD}"),
        );
        let newer = encoded(
            dir.path(),
            "newer.wasm",
            &format!("package a:b@0.1.1;\n{wider}{WORLD}"),
        );
        assert!(follows(&older, &newer).is_err());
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
