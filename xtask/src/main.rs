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
//! the version it names, fetched from the registry as anyone fetches it:
//!   cargo xtask check-wit --registry enclavid.com

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};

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
    /// from the registry with no credentials, as anyone fetches it.
    CheckWit {
        /// The registry, as wkg names it.
        #[arg(long)]
        registry: String,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::BuildPlugins { dir } => build_plugins(&dir),
        Cmd::PublishWit { registry } => publish_wit(&registry),
        Cmd::CheckWit { registry } => check_wit(&registry),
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
/// depends on: the platform's, each plugin's contract, and well-known's texts,
/// which a policy may show.
const WIT_PACKAGES: [(&str, &str); 10] = [
    ("wit/host", "enclavid:host"),
    ("wit/host-icons", "enclavid:host-icons"),
    ("wit/host-capture", "enclavid:host-capture"),
    ("wit/host-disclosure", "enclavid:host-disclosure"),
    ("wit/policy", "enclavid:policy"),
    ("plugins/face-age/wit-public", "enclavid:face-age"),
    ("plugins/face-liveness/wit-public", "enclavid:face-liveness"),
    ("plugins/face-detect/wit-public", "enclavid:face-detect"),
    ("plugins/well-known/wit-public", "enclavid:well-known"),
    ("plugins/well-known/wit", "enclavid-ext:well-known"),
];

/// What every published package says of itself. wkg writes a manifest's
/// metadata into the package outside a workspace only, so each package is
/// published from a project of its own.
const METADATA: &str = r#"[metadata]
licenses = "Apache-2.0"
source = "https://github.com/enclavid/enclavid"
homepage = "https://enclavid.com"
"#;

/// Publish each package from a project of its own: its WIT, and a manifest
/// with the metadata and the packages before it from their directories here,
/// so its build needs no registry. A version the registry holds already is
/// left as it is; wkg has a cache of its own for the run, so what an earlier
/// run left cached is never taken for what the registry holds.
fn publish_wit(registry: &str) -> Result<()> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("xtask sits in the repository root")?;
    let cache = tempfile::tempdir().context("making wkg a cache of its own")?;
    for (index, (dir, _)) in WIT_PACKAGES.iter().enumerate() {
        let project = tempfile::tempdir().context("making a project to publish from")?;
        let wit = project.path().join("wit");
        std::fs::create_dir(&wit)?;
        let source = repo.join(dir);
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
        wkg(project.path(), cache.path(), &["fetch"])?;
        wkg(
            project.path(),
            cache.path(),
            &["publish", "wit", "--registry", registry, "--skip-dupes"],
        )?;
    }
    Ok(())
}

/// Fetch each package at the version its WIT names as anyone would: wkg with
/// no credentials, no configuration and no cache of its own. Each that does
/// not come is named.
fn check_wit(registry: &str) -> Result<()> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("xtask sits in the repository root")?;
    let nobody = tempfile::tempdir().context("making a place with no credentials")?;
    let config = nobody.path().join("config.toml");
    std::fs::write(&config, "").context("writing wkg's empty configuration")?;
    let mut missing = Vec::new();
    for (dir, name) in WIT_PACKAGES {
        let group = wit_parser::UnresolvedPackageGroup::parse_dir(repo.join(dir))
            .with_context(|| format!("reading the WIT in {dir}"))?;
        let package = &group.main.name;
        ensure!(
            format!("{}:{}", package.namespace, package.name) == name,
            "{dir} holds {package}, not {name}"
        );
        let status = Command::new("wkg")
            .args(["get", &package.to_string(), "--registry", registry, "-o"])
            .arg(
                nobody
                    .path()
                    .join(format!("{}-{}.wasm", package.namespace, package.name)),
            )
            .env("DOCKER_CONFIG", nobody.path())
            .env("WKG_CONFIG_FILE", &config)
            .env("WKG_CACHE_DIR", nobody.path().join("cache"))
            .status()
            .context("running wkg")?;
        if !status.success() {
            missing.push(package.to_string());
        }
    }
    ensure!(
        missing.is_empty(),
        "{registry} does not give {}",
        missing.join(", ")
    );
    Ok(())
}

/// Run wkg with `args` in `dir`, with `cache` for its cache.
fn wkg(dir: &Path, cache: &Path, args: &[&str]) -> Result<()> {
    let status = Command::new("wkg")
        .args(args)
        .current_dir(dir)
        .env("WKG_CACHE_DIR", cache)
        .status()
        .context("running wkg")?;
    ensure!(status.success(), "wkg {} failed", args.join(" "));
    Ok(())
}
