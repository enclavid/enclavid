//! `enclavid oci open` — an artifact opened as a session opens it: its manifest
//! pulled by the digest it is pinned by, and each layer a session takes — its
//! component and each model file — fetched, opened with a key it is sealed to
//! and held to its plaintext's digest; then written into a directory and named
//! by that digest, to compare with what one builds oneself.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use oci_client::Reference;
use oci_client::annotations::ORG_OPENCONTAINERS_IMAGE_TITLE;
use oci_client::client::Client;
use oci_client::manifest::{OCI_IMAGE_MEDIA_TYPE, OciImageManifest};
use sha2::{Digest, Sha256};

use enclavid_crypto::{jwe, ocicrypt};
use engine_types::compile::{MODEL_DATA_SUFFIX, MODEL_GRAPH_SUFFIX};

use super::{keygen, push};
use crate::registry_auth;

#[cfg(test)]
mod tests;

/// What the component is written as.
const COMPONENT: &str = "component.wasm";

/// What `oci open` was asked.
pub struct Asked {
    /// `<registry>/<repository>@sha256:<hex>`.
    pub reference: String,
    pub auth: Option<String>,
    /// The file holding the key the layers are sealed to, as `oci keygen`
    /// wrote it.
    pub key: Option<PathBuf>,
    /// Open the layers with the open key ([`jwe::open_seed`]).
    pub open: bool,
    /// The directory the opened files go to.
    pub out: PathBuf,
}

/// Open what `asked` names.
pub async fn run(asked: Asked) -> Result<()> {
    let Asked {
        reference,
        auth,
        key,
        open,
        out,
    } = asked;
    let seed = match (key, open) {
        (Some(path), false) => seed_of(&keygen::read_seed(&path)?)?,
        (None, true) => jwe::open_seed(),
        _ => bail!("name the key the artifact is sealed to: `--key <key>`, or `--open`"),
    };
    let recipient = jwe::Recipient::from_seed(&seed);
    let pinned = Reference::from_str(&reference)
        .with_context(|| format!("invalid OCI reference: {reference}"))?;
    let Some(digest) = pinned.digest().map(str::to_owned) else {
        bail!("{reference} is not pinned by a digest: `<registry>/<repository>@sha256:<hex>`");
    };
    let registry = pinned.registry().to_string();
    let credentials = registry_auth::resolve(&registry, auth.as_deref()).await?;
    let client = Client::new(push::registry_client_config(&registry));
    let (manifest, _) = client
        .pull_manifest_raw(&pinned, &credentials, &[OCI_IMAGE_MEDIA_TYPE])
        .await
        .context("pulling the manifest")?;
    if format!("sha256:{}", hex::encode(Sha256::digest(&manifest))) != digest {
        bail!("the registry served another manifest than {digest}");
    }
    let manifest: OciImageManifest =
        serde_json::from_slice(&manifest).context("reading the manifest")?;
    std::fs::create_dir_all(&out).with_context(|| format!("creating {}", out.display()))?;
    let mut component = false;
    let mut opened = 0;
    for layer in &manifest.layers {
        let Some(name) = taken(
            &layer.media_type,
            layer.annotations.as_ref(),
            &mut component,
        )?
        else {
            continue;
        };
        let mut ciphertext = Vec::new();
        client
            .pull_blob(&pinned, layer, &mut ciphertext)
            .await
            .with_context(|| format!("pulling {name}"))?;
        let plaintext = opened_layer(&ciphertext, layer.annotations.as_ref(), &recipient)
            .with_context(|| format!("opening {name}"))?;
        write_new(&out.join(&name), &plaintext)?;
        println!("sha256:{}  {name}", hex::encode(Sha256::digest(&plaintext)));
        opened += 1;
    }
    if opened == 0 {
        bail!("{reference} holds no layer a session takes");
    }
    Ok(())
}

/// The 64 bytes of the seed `text`, the base64 `oci keygen` writes.
fn seed_of(text: &str) -> Result<[u8; jwe::SEED_LEN]> {
    BASE64
        .decode(text)
        .ok()
        .and_then(|seed| seed.try_into().ok())
        .ok_or_else(|| anyhow!("not the base64 of a {}-byte seed", jwe::SEED_LEN))
}

/// What a layer of `media_type` is written as, where a session takes it: the
/// first component, as [`COMPONENT`], and each model file under its title,
/// held to a model file's name. `component` says whether a component was taken
/// already: a session takes the first. A layer in the clear a session would
/// take is refused, as a session refuses it.
fn taken(
    media_type: &str,
    annotations: Option<&BTreeMap<String, String>>,
    component: &mut bool,
) -> Result<Option<String>> {
    let encrypted =
        |of: &str| media_type.strip_suffix(ocicrypt::ENCRYPTED_MEDIA_SUFFIX) == Some(of);
    if media_type == push::WASM_LAYER_MEDIA_TYPE || media_type == push::MODEL_LAYER_MEDIA_TYPE {
        bail!("a layer of {media_type} is in the clear: every layer a session takes is encrypted");
    }
    if encrypted(push::WASM_LAYER_MEDIA_TYPE) {
        if *component {
            return Ok(None);
        }
        *component = true;
        return Ok(Some(COMPONENT.to_string()));
    }
    if encrypted(push::MODEL_LAYER_MEDIA_TYPE) {
        let title = annotations
            .and_then(|annotations| annotations.get(ORG_OPENCONTAINERS_IMAGE_TITLE))
            .filter(|title| is_model_file_name(title))
            .ok_or_else(|| anyhow!("a model layer is not named `<function>.onnx[.data]`"))?;
        return Ok(Some(title.clone()));
    }
    Ok(None)
}

/// Whether `name` is a model file's, `<function>.onnx` or
/// `<function>.onnx.data`, and one name alone, never a path elsewhere.
fn is_model_file_name(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    matches!(parts.next(), Some(Component::Normal(_)))
        && parts.next().is_none()
        && [MODEL_GRAPH_SUFFIX, MODEL_DATA_SUFFIX]
            .iter()
            .any(|suffix| name.strip_suffix(suffix).is_some_and(|f| !f.is_empty()))
}

/// `ciphertext`, the layer `annotations` describe, opened with `recipient`:
/// the JWE naming its key gives the layer's private opts, which decrypt it,
/// and its HMAC and its plaintext's digest are held to them.
fn opened_layer(
    ciphertext: &[u8],
    annotations: Option<&BTreeMap<String, String>>,
    recipient: &jwe::Recipient,
) -> Result<Vec<u8>> {
    let annotation = |name: &str| {
        annotations
            .and_then(|annotations| annotations.get(name))
            .ok_or_else(|| anyhow!("no `{name}` annotation"))
    };
    let public = ocicrypt::pubopts_from_annotation(annotation(ocicrypt::ANNOTATION_PUBOPTS)?)
        .map_err(|e| anyhow!("pubopts: {e}"))?;
    let kid = recipient.kid();
    let sealed = ocicrypt::jwes_in(annotation(ocicrypt::ANNOTATION_JWE)?)
        .map_err(|e| anyhow!("the sealed keys: {e}"))?
        .into_iter()
        .find(|sealed| jwe::kid_in(sealed).is_ok_and(|named| named == kid))
        .ok_or_else(|| anyhow!("sealed to no key named: not to kid {kid}"))?;
    let private = ocicrypt::privopts_from_json(
        &recipient
            .open(&sealed)
            .map_err(|e| anyhow!("the key does not open: {e}"))?,
    )
    .map_err(|e| anyhow!("the private opts: {e}"))?;
    ocicrypt::decrypt(ciphertext, &public, &private).map_err(|e| anyhow!("{e}"))
}

/// Write `bytes` to `path`, a new file: one already there is never written
/// over.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {} — it must not exist yet", path.display()))?
        .write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))
}
