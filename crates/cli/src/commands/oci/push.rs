//! `enclavid oci push` — uploads an Enclavid artifact (a policy OR a
//! plugin wasm component) to an OCI registry as an `application/wasm`
//! layer, and beside it the files of its models, each a layer of its own.
//!
//! Role-agnostic: a policy and a plugin are the same kind of thing on
//! the wire. The artifact is self-contained (the `policy` / `plugin`
//! `embed` step welded the embedded declarations into the wasm
//! component as custom sections); push just ships the bytes. Integrity
//! is enforced TEE-side by re-verifying the layer digest on pull.

use anyhow::{Context, Result, anyhow, bail};
use engine_types::limits::MAX_MODEL_FILE_BYTES;
use oci_client::Reference;
use oci_client::annotations::ORG_OPENCONTAINERS_IMAGE_TITLE;
use oci_client::client::{Client, ClientConfig, ClientProtocol, Config, ImageLayer};
use oci_client::errors::OciDistributionError;
use oci_client::manifest::{OCI_IMAGE_MEDIA_TYPE, OciImageManifest};
use oci_client::secrets::RegistryAuth;
use reqwest::header::HeaderValue;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use enclavid_crypto::{jwe, ocicrypt};

use super::keygen;
use crate::plain_http;
use crate::registry_auth;

#[cfg(test)]
mod tests;

/// Wasm layer media type — unified for policies and plugins. Matches
/// the TEE-side constant in `crates/api/src/policy_pull.rs::WASM_LAYER`
/// and `wkg`'s pull whitelist (see `[[project-wkg-wac-poc-findings]]`).
const WASM_LAYER_MEDIA_TYPE: &str = "application/wasm";
/// A model file's layer media type: a weight layer neither archived nor
/// compressed, as the CNCF ModelPack specification names one, a graph and
/// its data file alike. Matches `crates/api/src/policy_pull.rs::MODEL_LAYER`.
const MODEL_LAYER_MEDIA_TYPE: &str = "application/vnd.cncf.model.weight.v1.raw";
const POLICY_CONFIG_MEDIA_TYPE: &str = "application/vnd.enclavid.policy.config.v1+json";

/// What `oci push` was asked.
pub struct Asked {
    pub artifact: PathBuf,
    /// `<registry>/<repository>[:tag]`.
    pub reference: String,
    pub auth: Option<String>,
    /// The public keys the component's key is sealed to, each a file `oci
    /// keygen` wrote; none for a component pushed in the clear.
    pub recipients: Vec<PathBuf>,
    pub models: Option<PathBuf>,
    /// Print the pinned reference alone, for another command to read.
    pub quiet: bool,
    /// Push nothing, and say the digest a push would pin the artifact by.
    pub dry_run: bool,
}

/// Push what `asked` names.
pub async fn run(asked: Asked) -> Result<()> {
    let Asked {
        artifact,
        reference,
        auth: auth_override,
        recipients,
        models,
        quiet,
        dry_run,
    } = asked;
    if dry_run && !recipients.is_empty() {
        bail!("a dry run cannot say an encrypted artifact's digest: its key is new on every push");
    }
    let parsed_ref = Reference::from_str(&reference)
        .with_context(|| format!("invalid OCI reference: {reference}"))?;
    let registry = parsed_ref.registry().to_string();
    let repository = parsed_ref.repository().to_string();
    let tag = parsed_ref
        .tag()
        .map(str::to_string)
        .unwrap_or_else(default_tag);
    let reference = Reference::with_tag(registry.clone(), repository.clone(), tag.clone());

    let recipients = recipients
        .iter()
        .map(|path| keygen::read_public(path))
        .collect::<Result<Vec<_>>>()?;
    // The models' files are encrypted as the component is, each under a key
    // of its own sealed to the same recipients.
    let model_layers = match &models {
        Some(dir) => model_layers(dir, &recipients)?,
        None => Vec::new(),
    };

    let bytes =
        std::fs::read(&artifact).with_context(|| format!("reading {}", artifact.display()))?;

    // Plaintext, or encrypted with its key sealed to each recipient.
    let layer = build_layer(bytes, &recipients)?;
    let wasm_layer = ImageLayer::new(layer.bytes, layer.media_type, layer.annotations);
    let mut layers: Vec<ImageLayer> = vec![wasm_layer];
    layers.extend(model_layers);

    // Empty config blob — manifest digest depends only on layer content, not on
    // mutable metadata like name/tag. Discrimination of artifact kind is done
    // via the config descriptor's media type. Future metadata (signatures,
    // SBOMs, attestations) attaches via OCI Referrers, not this blob.
    let config_blob = Config::new(b"{}".to_vec(), POLICY_CONFIG_MEDIA_TYPE.to_string(), None);

    // The manifest as the bytes pushed: what is pinned is their digest, never
    // what the tag names when read back, which another push to it may have
    // moved by then.
    let manifest = serde_json::to_vec(&OciImageManifest::build(&layers, &config_blob, None))
        .context("writing the manifest")?;
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest)));
    let pinned = format!("{registry}/{repository}@{digest}");

    if dry_run {
        if quiet {
            println!("{pinned}");
        } else {
            println!(
                "Not pushed (dry run): {} → {registry}/{repository}:{tag}",
                artifact.display()
            );
            say_artifact(&layers, &digest, &pinned);
        }
        return Ok(());
    }

    // Resolve registry credentials via the standard chain:
    //   --auth flag → ENCLAVID_REGISTRY_AUTH → ~/.docker/config.json → none
    let auth_creds = registry_auth::resolve(&registry, auth_override.as_deref()).await?;
    let anonymous = matches!(auth_creds, RegistryAuth::Anonymous);
    // A refusal of a push made with no credentials says how to give some.
    let failed = |e: OciDistributionError, what: &'static str| {
        let wants_credentials = anonymous && registry_auth::needs_credentials(&e);
        let failed = anyhow::Error::from(e);
        if wants_credentials {
            failed.context(registry_auth::no_credentials_message(&registry))
        } else {
            failed.context(what)
        }
    };

    let client = Client::new(registry_client_config(&registry));

    let pushed = push_artifact(
        &client,
        &reference,
        &auth_creds,
        &layers,
        &config_blob,
        &manifest,
    )
    .await;
    if let Err(e) = pushed {
        return Err(failed(e, "pushing OCI artifact"));
    }

    if !quiet {
        println!(
            "Pushed: {} → {}/{}:{}",
            artifact.display(),
            registry,
            repository,
            tag
        );
        say_artifact(&layers, &digest, &pinned);
        println!();
        println!("Use the pinned ref above as `--policy` of `enclavid session create`.");
        if !recipients.is_empty() {
            println!();
            say_sealed(&recipients);
        }
    }

    if tag != LATEST_TAG {
        let latest_ref =
            Reference::with_tag(registry.clone(), repository.clone(), LATEST_TAG.to_string());
        push_artifact(
            &client,
            &latest_ref,
            &auth_creds,
            &layers,
            &config_blob,
            &manifest,
        )
        .await
        .map_err(|e| failed(e, "retagging as :latest"))?;
        if !quiet {
            println!("Also tagged: {}/{}:{}", registry, repository, LATEST_TAG);
        }
    }

    if quiet {
        println!("{pinned}");
    }
    Ok(())
}

/// The model files beside the component, then the digest the artifact is
/// pinned by.
fn say_artifact(layers: &[ImageLayer], digest: &str, pinned: &str) {
    for layer in &layers[1..] {
        let name = layer
            .annotations
            .as_ref()
            .and_then(|a| a.get(ORG_OPENCONTAINERS_IMAGE_TITLE))
            .map_or("", String::as_str);
        println!("  with {name} ({} bytes)", layer.data.len());
    }
    println!("Digest:     {digest}");
    println!("Pinned ref: {pinned}");
}

/// `layers` and `config`, then `manifest`, the bytes that name them, pushed
/// to `reference` with `auth`. The blobs go with each tag's push: a
/// registry may take a manifest only with the blobs pushed for it.
async fn push_artifact(
    client: &Client,
    reference: &Reference,
    auth: &RegistryAuth,
    layers: &[ImageLayer],
    config: &Config,
    manifest: &[u8],
) -> std::result::Result<(), OciDistributionError> {
    client
        .store_auth_if_needed(reference.resolve_registry(), auth)
        .await;
    for layer in layers {
        client
            .push_blob(reference, layer.data.clone(), &layer.sha256_digest())
            .await?;
    }
    client
        .push_blob(reference, config.data.clone(), &config.sha256_digest())
        .await?;
    client
        .push_manifest_raw(
            reference,
            manifest.to_vec(),
            HeaderValue::from_static(OCI_IMAGE_MEDIA_TYPE),
        )
        .await?;
    Ok(())
}

const LATEST_TAG: &str = "latest";

fn default_tag() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("ts-{secs}")
}

/// The model files in `dir` — every `<function>.onnx` and
/// `<function>.onnx.data` — each a layer of its own named for its file, in
/// the order of their names, and encrypted as the component is where there are
/// `recipients` ([`sealed`]). None there is an error: `--models` names files
/// to push.
fn model_layers(dir: &Path, recipients: &[Vec<u8>]) -> Result<Vec<ImageLayer>> {
    let files = crate::models::files(dir)?;
    if files.is_empty() {
        bail!(
            "no model files (`<function>.onnx`, `<function>.onnx.data`) in {}",
            dir.display()
        );
    }
    files
        .into_iter()
        .map(|(name, path)| {
            let len = std::fs::metadata(&path)
                .with_context(|| format!("reading {}", path.display()))?
                .len();
            if len > MAX_MODEL_FILE_BYTES {
                bail!(
                    "{}: past the {MAX_MODEL_FILE_BYTES} bytes a model file may hold",
                    path.display()
                );
            }
            let bytes =
                std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            let mut annotations =
                BTreeMap::from([(ORG_OPENCONTAINERS_IMAGE_TITLE.to_string(), name)]);
            if recipients.is_empty() {
                return Ok(ImageLayer::new(
                    bytes,
                    MODEL_LAYER_MEDIA_TYPE.to_string(),
                    Some(annotations),
                ));
            }
            let (ciphertext, keys) = sealed(&bytes, recipients)?;
            annotations.extend(keys);
            Ok(ImageLayer::new(
                ciphertext,
                format!(
                    "{MODEL_LAYER_MEDIA_TYPE}{}",
                    ocicrypt::ENCRYPTED_MEDIA_SUFFIX
                ),
                Some(annotations),
            ))
        })
        .collect()
}

/// The proxy a push to this machine names: nothing listens there, so a
/// request it is not exempt from fails instead of leaving in the clear.
const NO_PROXY_ADDRESS: &str = "http://127.0.0.1:0";

/// Every destination on this machine, as a proxy's exemption list.
const THIS_MACHINE: &str = "localhost,127.0.0.0/8,::1";

/// How `registry` is reached. One on this machine takes plain http and no
/// proxy, since a proxy from the environment would see its credentials and
/// the artifact in the clear. oci-client has no setting for no proxy at all,
/// but a client that names a proxy stops using the environment's, so it names
/// [`NO_PROXY_ADDRESS`] with this machine exempt.
fn registry_client_config(registry: &str) -> ClientConfig {
    let here = url::Url::parse(&format!("http://{registry}"))
        .ok()
        .and_then(|url| url.host().map(|host| plain_http::is_this_machine(&host)))
        .unwrap_or(false);
    if here {
        ClientConfig {
            protocol: ClientProtocol::Http,
            http_proxy: Some(NO_PROXY_ADDRESS.to_string()),
            no_proxy: Some(THIS_MACHINE.to_string()),
            ..Default::default()
        }
    } else {
        ClientConfig {
            protocol: ClientProtocol::Https,
            ..Default::default()
        }
    }
}

/// The wasm layer as pushed.
struct Layer {
    bytes: Vec<u8>,
    media_type: String,
    annotations: Option<BTreeMap<String, String>>,
}

/// The wasm layer: plaintext `application/wasm` with no annotations when there
/// are no `recipients`; else encrypted ([`sealed`]).
fn build_layer(bytes: Vec<u8>, recipients: &[Vec<u8>]) -> Result<Layer> {
    if recipients.is_empty() {
        return Ok(Layer {
            bytes,
            media_type: WASM_LAYER_MEDIA_TYPE.to_string(),
            annotations: None,
        });
    }
    let (ciphertext, annotations) = sealed(&bytes, recipients)?;
    Ok(Layer {
        bytes: ciphertext,
        media_type: format!(
            "{WASM_LAYER_MEDIA_TYPE}{}",
            ocicrypt::ENCRYPTED_MEDIA_SUFFIX
        ),
        annotations: Some(annotations),
    })
}

/// `bytes` ocicrypt-encrypted under a new key, and the annotations their layer
/// carries: the public cipher options in `enc.pubopts`, and the key sealed to
/// each of `recipients`, ML-KEM-768 encapsulation keys, in `enc.keys.jwe` —
/// both covered by the manifest digest a session pins. The key itself goes
/// nowhere else: a session opens it with the seed of a recipient's key.
fn sealed(bytes: &[u8], recipients: &[Vec<u8>]) -> Result<(Vec<u8>, BTreeMap<String, String>)> {
    let (ciphertext, public, private) = ocicrypt::encrypt(bytes);
    let annotations = BTreeMap::from([
        (
            ocicrypt::ANNOTATION_PUBOPTS.to_string(),
            ocicrypt::pubopts_to_annotation(&public).map_err(|e| anyhow!("pubopts: {e}"))?,
        ),
        (
            ocicrypt::ANNOTATION_JWE.to_string(),
            ocicrypt::jwe_annotation(&private, recipients)
                .map_err(|e| anyhow!("sealing the layer key: {e}"))?,
        ),
    ]);
    Ok((ciphertext, annotations))
}

/// Which keys the layers' keys are sealed to, by the `kid` each layer names
/// them by, and what a session takes to open them.
fn say_sealed(recipients: &[Vec<u8>]) {
    println!(
        "Encrypted (ocicrypt {}), each layer's key sealed to:",
        ocicrypt::CIPHER_AES256CTR_HMAC_SHA256
    );
    for public in recipients {
        println!("  kid {}", jwe::kid_of(public));
    }
    println!("A session pinning it gives the key of one of them — the file `enclavid oci keygen`");
    println!("wrote beside the public key — in the pin's `keys`.");
}
