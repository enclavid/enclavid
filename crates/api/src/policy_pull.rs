//! Policy + plugin artifact resolution, in two steps. [`wasm_layer`] fetches an
//! artifact's manifest, checks it against the pinned reference in the TEE,
//! picks its wasm layer and, for an encrypted one, obtains its key — everything
//! that can be refused before a byte of wasm moves. [`WasmLayer::pieces`] then
//! fetches that one layer as a stream, held to the size and digest the verified
//! manifest declares and decrypted on the way, for the compile to read as it
//! comes. The policy and plugin paths share this one trust gate. [`manifest`]
//! alone is how a session shows, before its first round runs, that it may pull
//! what it pins — whether its compile then turns out to be cached or not.
//!
//! An artifact's model files — its models' graphs and data files — are layers
//! of their own beside its component ([`layers`]), each fetched the same way
//! ([`model_file_pieces`]) — never by the compile, which takes only their names
//! and digests, but into L2 for the execution-worker (`crate::model_files`).
//! No other layer is fetched: the manifest's digest pins the whole artifact,
//! every layer's digest is inside it, and the rest are not used.

use std::collections::HashMap;
use std::time::Duration;

use bytes::Bytes;
use futures::stream::BoxStream;
use futures::{StreamExt, TryStreamExt};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::OwnedSemaphorePermit;

use enclavid_boundary::{AuthN, AuthZ, Exposed, Sends, reason};
use enclavid_crypto::ocicrypt::{self, LayerDecryptor};
use engine_types::compile::{MODEL_DATA_SUFFIX, MODEL_GRAPH_SUFFIX};
use engine_types::composition::ModelLayer;
use hatch_client::{BlobPieces, BlobRequest, ManifestRequest, RegistryClient};
use session_types::{Key, PullProblem};

use crate::boundary::Hatch;
use crate::keyprovider::{self, KbsContext, KeyFailure};
use crate::turns::Turns;

/// OCI layer media type for wasm component layers (policies and
/// plugins both). Per `[[project-wkg-wac-poc-findings]]`, wkg's pull
/// whitelist accepts only `application/wasm` — unified across all
/// artifact kinds.
const WASM_LAYER: &str = "application/wasm";

/// OCI layer media type for a model file: a weight layer neither archived nor
/// compressed, as the CNCF ModelPack specification names one — an ONNX graph
/// and the data file it points into alike. Which of the two it is, and whose,
/// its file name says.
const MODEL_LAYER: &str = "application/vnd.cncf.model.weight.v1.raw";

/// The annotation holding a layer's file name: `<function>.onnx` for a model's
/// graph, `<function>.onnx.data` for its data file.
const TITLE: &str = "org.opencontainers.image.title";

#[derive(Debug, thiserror::Error)]
pub enum PullError {
    /// Registry told us "this manifest doesn't exist" (HTTP 404
    /// `MANIFEST_UNKNOWN`). Distinct from `Transport` so callers can
    /// surface 404 to the API consumer rather than swallowing it as
    /// a generic transport / processing error.
    #[error("manifest not found in registry")]
    NotFound,
    #[error("registry transport: {0}")]
    Transport(String),
    #[error("policy_ref must be `<registry>/<repository>@sha256:<hex>`: {0}")]
    InvalidRef(String),
    #[error("manifest JSON malformed: {0}")]
    ManifestParse(String),
    #[error("manifest digest mismatch: expected {expected}, got {actual}")]
    ManifestDigest { expected: String, actual: String },
    #[error("layer digest mismatch: expected {expected}, got {actual}")]
    LayerDigest { expected: String, actual: String },
    #[error("the layer is not the size its manifest declares")]
    LayerSize,
    #[error("manifest declares no layer with the wasm media type")]
    NoWasmLayer,
    #[error("a layer is encrypted, and sealed to none of the keys supplied")]
    KeyMissing,
    #[error("a model layer is not named `<function>.onnx` or `<function>.onnx.data`")]
    ModelUnnamed,
    #[error("a model layer is encrypted")]
    ModelEncrypted,
    /// The encrypted layer's annotations do not say how it was encrypted.
    #[error("encryption annotations: {0}")]
    Encryption(String),
    #[error("artifact key: {0}")]
    Key(keyprovider::KeyError),
    /// The key in hand does not decrypt the layer.
    #[error("artifact decryption failed: {0}")]
    Decrypt(String),
    /// The hatch will not make the pull as asked — the registry refused the
    /// bearer, most often.
    #[error("the registry refused the pull")]
    Refused,
    /// What the registry serves for the pin is past what the hatch reads: a
    /// manifest past its bound, the same every time the pin is asked for.
    #[error("the manifest is past what the hatch reads")]
    TooLarge,
    /// The consumer's other pulls held every turn it has for as long as this
    /// one could wait ([`crate::turns`]).
    #[error("no turn for this consumer's pull in time")]
    Busy,
}

impl PullError {
    /// What the failure says about the session's pins, when asking again will
    /// not change it: a refusal, an artifact absent, not what its pin names, or
    /// not one its keys open. `None` when the same pull may succeed later — the
    /// registry, the KBS, the hatch or the consumer's turn did not answer this
    /// time.
    pub fn problem(&self) -> Option<PullProblem> {
        Some(match self {
            Self::Transport(_) | Self::Busy => return None,
            Self::Key(e) => match e.kind {
                KeyFailure::Unanswered => return None,
                KeyFailure::NotReleased => PullProblem::KeyNotReleased,
                KeyFailure::DoesNotOpen => PullProblem::KeyDoesNotOpen,
                KeyFailure::Malformed => PullProblem::Malformed,
            },
            Self::NotFound => PullProblem::NotFound,
            Self::Refused => PullProblem::Refused,
            // A pin without a digest: creation refuses one, so it is the pin
            // that is not as a pin must be.
            Self::InvalidRef(_)
            | Self::ManifestDigest { .. }
            | Self::LayerDigest { .. }
            | Self::LayerSize => PullProblem::NotAsPinned,
            Self::ManifestParse(_) | Self::Encryption(_) | Self::TooLarge => PullProblem::Malformed,
            Self::NoWasmLayer => PullProblem::NoWasmLayer,
            Self::KeyMissing => PullProblem::KeyMissing,
            Self::Decrypt(_) => PullProblem::KeyDoesNotOpen,
            Self::ModelUnnamed => PullProblem::ModelUnnamed,
            Self::ModelEncrypted => PullProblem::ModelEncrypted,
        })
    }
}

/// Map a bridge transport error to a `PullError`. The hatch classifies
/// OCI 404 / `MANIFEST_UNKNOWN` natively (it's the one talking OCI) and
/// returns the typed `BridgeError::NotFound`, so we match on the variant
/// instead of grepping a Debug string.
fn classify_transport_error(e: hatch_client::BridgeError) -> PullError {
    match e {
        hatch_client::BridgeError::NotFound => PullError::NotFound,
        hatch_client::BridgeError::Refused => PullError::Refused,
        hatch_client::BridgeError::TooLarge => PullError::TooLarge,
        other => PullError::Transport(format!("{other:?}")),
    }
}

#[derive(Deserialize)]
struct OciManifest {
    layers: Vec<OciDescriptor>,
    #[serde(default)]
    #[allow(dead_code)]
    annotations: HashMap<String, String>,
}

#[derive(Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    /// The layer's length in bytes, which OCI requires every descriptor to
    /// declare.
    size: u64,
    /// ocicrypt stores the wrapped key + public cipher opts here (on the
    /// layer descriptor). Empty for plaintext layers.
    #[serde(default)]
    annotations: HashMap<String, String>,
}

/// One artifact's wasm layer, known from its verified manifest and not fetched
/// yet: how long it is, and what fetching it takes.
///
/// Any embedded text-ref declarations (`enclavid:embedded.disclosure-fields.v1`,
/// `enclavid:embedded.i18n.v1`) live inside the wasm as component-level custom
/// sections, which the compiler extracts. No sidecar layer.
pub struct WasmLayer {
    registry: RegistryClient<Hatch>,
    turns: Turns,
    reference: String,
    registry_auth: Vec<u8>,
    digest: String,
    size: u64,
    decrypt: Option<LayerDecryptor>,
    within: Option<Duration>,
}

/// Fetch and check an artifact's manifest, and pick its wasm layer: a
/// plaintext `application/wasm` one, or an ocicrypt-encrypted one, whose key
/// is obtained here from `keys`, the session's ([`wasm_descriptor`]). The
/// manifest, and later the layer, each take one of `turns` for as long as they
/// are fetched, and each pull `within` where the session's terms name a
/// deadline. Beside the layer, the model files the artifact carries
/// ([`layers`]), and the place in `keys` of the key that opened the layer, for
/// the composition to hold every key to opening one.
pub async fn wasm_layer(
    registry: &RegistryClient<Hatch>,
    turns: &Turns,
    artifact_ref: &str,
    registry_auth: &[u8],
    keys: &[Key],
    kbs_ctx: Option<&KbsContext<'_>>,
    within: Option<Duration>,
) -> Result<(WasmLayer, Vec<ModelLayer>, Option<usize>), PullError> {
    let manifest = manifest(registry, turns, artifact_ref, registry_auth, within).await?;
    let manifest: OciManifest =
        serde_json::from_slice(&manifest).map_err(|e| PullError::ManifestParse(e.to_string()))?;
    let model_layers = model_layers_of(&manifest)?;
    let (descriptor, opened) = wasm_descriptor(manifest.layers, keys, kbs_ctx).await?;
    let (opened, decrypt) = opened.unzip();
    let layer = WasmLayer {
        registry: registry.clone(),
        turns: turns.clone(),
        reference: artifact_ref.to_string(),
        registry_auth: registry_auth.to_vec(),
        digest: descriptor.digest,
        size: descriptor.size,
        decrypt,
        within,
    };
    Ok((layer, model_layers, opened))
}

/// The first wasm layer of `layers`, and, where it is encrypted, the place in
/// `keys` of the key it is sealed to and its decryptor.
async fn wasm_descriptor(
    layers: Vec<OciDescriptor>,
    keys: &[Key],
    kbs_ctx: Option<&KbsContext<'_>>,
) -> Result<(OciDescriptor, Option<(usize, LayerDecryptor)>), PullError> {
    for descriptor in layers {
        if descriptor.media_type == WASM_LAYER {
            return Ok((descriptor, None));
        }
        if descriptor
            .media_type
            .strip_suffix(ocicrypt::ENCRYPTED_MEDIA_SUFFIX)
            == Some(WASM_LAYER)
        {
            let opened = layer_decryptor(&descriptor.annotations, keys, kbs_ctx).await?;
            return Ok((descriptor, Some(opened)));
        }
    }
    Err(PullError::NoWasmLayer)
}

/// What an artifact's verified manifest says of the layers a composition takes
/// from it.
pub struct Layers {
    /// The length of its wasm layer: the one [`wasm_layer`] would pick,
    /// plaintext or encrypted, whose plaintext an AES-CTR layer shares the
    /// length of.
    pub wasm_size: u64,
    /// The model files it carries, in the manifest's order.
    pub model_layers: Vec<ModelLayer>,
}

/// The [`Layers`] of a verified manifest.
pub fn layers(manifest: &[u8]) -> Result<Layers, PullError> {
    let manifest: OciManifest =
        serde_json::from_slice(manifest).map_err(|e| PullError::ManifestParse(e.to_string()))?;
    let wasm_size = manifest
        .layers
        .iter()
        .find(|d| {
            d.media_type == WASM_LAYER
                || d.media_type.strip_suffix(ocicrypt::ENCRYPTED_MEDIA_SUFFIX) == Some(WASM_LAYER)
        })
        .map(|d| d.size)
        .ok_or(PullError::NoWasmLayer)?;
    Ok(Layers {
        wasm_size,
        model_layers: model_layers_of(&manifest)?,
    })
}

/// The model files a manifest declares, in its order: each named as its title
/// gives — a function's name, then `.onnx` or `.onnx.data` — and known by its
/// digest and its size. One encrypted is refused.
fn model_layers_of(manifest: &OciManifest) -> Result<Vec<ModelLayer>, PullError> {
    let mut layers = Vec::new();
    for d in &manifest.layers {
        if d.media_type.strip_suffix(ocicrypt::ENCRYPTED_MEDIA_SUFFIX) == Some(MODEL_LAYER) {
            return Err(PullError::ModelEncrypted);
        }
        if d.media_type != MODEL_LAYER {
            continue;
        }
        let named = |title: &&String| {
            [MODEL_GRAPH_SUFFIX, MODEL_DATA_SUFFIX]
                .iter()
                .any(|suffix| title.strip_suffix(suffix).is_some_and(|f| !f.is_empty()))
        };
        let name = d
            .annotations
            .get(TITLE)
            .filter(named)
            .ok_or(PullError::ModelUnnamed)?;
        let sha256 = sha256_of(&d.digest).ok_or_else(|| {
            PullError::ManifestParse(format!("a model layer's digest `{}`", d.digest))
        })?;
        layers.push(ModelLayer {
            name: name.clone(),
            sha256,
            length: d.size,
        });
    }
    Ok(layers)
}

/// The 32 bytes a `sha256:<hex>` digest names.
fn sha256_of(digest: &str) -> Option<[u8; 32]> {
    hex::decode(digest.strip_prefix("sha256:")?)
        .ok()?
        .try_into()
        .ok()
}

/// An artifact's manifest, fetched with `registry_auth` and checked to be the
/// one `artifact_ref` pins. Getting it is also the registry's word that this
/// bearer may pull the artifact: the registry grants pull per repository, so
/// the same bearer fetches the manifest and every blob in it. Fetched on one of
/// `turns`, `within` where the session's terms name a deadline.
pub async fn manifest(
    registry: &RegistryClient<Hatch>,
    turns: &Turns,
    artifact_ref: &str,
    registry_auth: &[u8],
    within: Option<Duration>,
) -> Result<Vec<u8>, PullError> {
    let artifact_digest = extract_digest(artifact_ref)
        .ok_or_else(|| PullError::InvalidRef(artifact_ref.to_string()))?;
    let _turn = turns.take().await.ok_or(PullError::Busy)?;
    let req = to_registry(
        artifact_ref,
        ManifestRequest {
            reference: artifact_ref.to_string(),
            registry_auth: registry_auth.to_vec(),
        },
    );
    Ok(registry
        .manifest(req, within)
        .await
        .map_err(classify_transport_error)?
        .trust_with(AuthN::Verified, |manifest| {
            // The manifest's bytes must hash to the pinned digest.
            let actual = sha256_hex(&manifest);
            if digest_matches(artifact_digest, &actual) {
                Ok(manifest)
            } else {
                Err(PullError::ManifestDigest {
                    expected: artifact_digest.to_string(),
                    actual: format!("sha256:{actual}"),
                })
            }
        })?
        .trust_accept_risk(reason!(
            AuthZ::AcceptedRisk,
            "the registry decides with the consumer's bearer, and its refusal binds only \
             as far as the hatch hears it — over TLS that ends in the hatch for an https \
             registry, but a plain-http one is the host's to answer, and a host that \
             answers yes in its place serves only what it could serve on a pull"
        ))
        .into_inner())
}

/// `req` for the registry `reference` names, answered for `AuthN` by the scheme
/// its consumer wrote — as the hatch reaches it.
fn to_registry<T>(reference: &str, req: T) -> Exposed<T, (), Hatch>
where
    Hatch: Sends<T, Open = (AuthN,)>,
{
    let req = Hatch::expose(req);
    if reference.starts_with("http://") {
        req.vouch_accept_risk(reason!(
            AuthN::AcceptedRisk,
            "a registry its consumer wrote `http://` is reached in the clear, so the host \
             reads which artifact the request names, and its bytes; the consumer chose it, \
             and no bearer goes with it — one is refused for it when the session is \
             created, and by the hatch"
        ))
    } else {
        req.vouch(reason!(
            AuthN::Identified,
            "the consumer's reference and bearer, read by the hatch this leg pins and sent \
             on over TLS that ends inside it; the hatch follows no redirect off TLS"
        ))
    }
}

impl WasmLayer {
    /// The wasm's length: the layer's, which an AES-CTR layer's plaintext
    /// shares.
    pub fn length(&self) -> u64 {
        self.size
    }

    /// The wasm, fetched when first read and held to the verified manifest on
    /// the way: to the layer's size as it comes, and to its digest — and, when
    /// encrypted, to its HMAC and plaintext digest — where it ends.
    ///
    /// A layer that fails any of them ends in an error where it would have
    /// ended, never in a quiet end. The pieces before that are not yet checked,
    /// which is why they go only to a compile that starts once every component
    /// has arrived whole. One of the consumer's turns is held from the request
    /// until the stream ends or is dropped.
    pub fn pieces(self) -> BoxStream<'static, Result<Bytes, PullError>> {
        let Self {
            registry,
            turns,
            reference,
            registry_auth,
            digest,
            size,
            decrypt,
            within,
        } = self;
        fetched(
            registry,
            turns,
            reference,
            registry_auth,
            digest,
            size,
            decrypt,
            within,
        )
    }
}

/// The model file of the artifact `reference` pins whose digest is `sha256`
/// and whose length is `length`, as its verified manifest declares them —
/// fetched as [`WasmLayer::pieces`] fetches a wasm layer: when first read, on
/// one of `turns`, `within` where the session's terms name a deadline, and held
/// to that length and digest.
pub fn model_file_pieces(
    registry: &RegistryClient<Hatch>,
    turns: &Turns,
    reference: &str,
    registry_auth: &[u8],
    sha256: &[u8; 32],
    length: u64,
    within: Option<Duration>,
) -> BoxStream<'static, Result<Bytes, PullError>> {
    fetched(
        registry.clone(),
        turns.clone(),
        reference.to_owned(),
        registry_auth.to_vec(),
        format!("sha256:{}", hex::encode(sha256)),
        length,
        None,
        within,
    )
}

/// The layer `digest` of the artifact `reference` pins, `size` bytes long,
/// fetched when first read and held on the way — see [`WasmLayer::pieces`].
#[allow(clippy::too_many_arguments)]
fn fetched(
    registry: RegistryClient<Hatch>,
    turns: Turns,
    reference: String,
    registry_auth: Vec<u8>,
    digest: String,
    size: u64,
    decrypt: Option<LayerDecryptor>,
    within: Option<Duration>,
) -> BoxStream<'static, Result<Bytes, PullError>> {
    let fetch = async move {
        // Past what the hatch streams, the layer is not one a composition
        // carries.
        let length = fleet_stream::StreamLen::new(size).ok_or(PullError::LayerSize)?;
        let turn = turns.take().await.ok_or(PullError::Busy)?;
        let req = to_registry(
            &reference,
            BlobRequest {
                reference: reference.clone(),
                digest: digest.clone(),
                size: length,
                registry_auth,
            },
        );
        let pieces = registry
            .blob(req, within)
            .await
            .map_err(classify_transport_error)?
            // Held to the size and digest the pinned manifest declares, so a blob
            // that is not that layer ends in an error before anything acts on it.
            .trust_with(AuthN::Verified, |pieces| {
                Ok::<_, PullError>(held(pieces, digest, size, decrypt, turn))
            })?
            .trust_accept_risk(reason!(
                AuthZ::AcceptedRisk,
                "the grant `manifest` accepted, carried: the registry decides per \
                 repository with the consumer's bearer, and for a plain-http registry \
                 the host answers in its place — the bytes are held to the pinned digest \
                 either way"
            ))
            .into_inner();
        Ok::<_, PullError>(pieces)
    };
    futures::stream::once(fetch).try_flatten().boxed()
}

/// What [`held`] carries from one piece to the next.
struct Holding {
    pieces: BlobPieces,
    digest: String,
    left: u64,
    sum: Sha256,
    decrypt: Option<LayerDecryptor>,
    /// Given back when the stream ends or is dropped, and not before.
    _turn: OwnedSemaphorePermit,
}

/// `pieces` held to `size` as they come and to `digest` where they end, and
/// decrypted by `decrypt` if given, whose checks are made where they end too.
/// `turn` is held as long as the stream is.
fn held(
    pieces: BlobPieces,
    digest: String,
    size: u64,
    decrypt: Option<LayerDecryptor>,
    turn: OwnedSemaphorePermit,
) -> BoxStream<'static, Result<Bytes, PullError>> {
    let holding = Holding {
        pieces,
        digest,
        left: size,
        sum: Sha256::new(),
        decrypt,
        _turn: turn,
    };
    futures::stream::try_unfold(holding, |mut h| async move {
        let Some(piece) = h.pieces.next().await else {
            if h.left != 0 {
                return Err(PullError::LayerSize);
            }
            let actual = hex::encode(std::mem::take(&mut h.sum).finalize());
            if !digest_matches(&h.digest, &actual) {
                return Err(PullError::LayerDigest {
                    expected: h.digest,
                    actual: format!("sha256:{actual}"),
                });
            }
            if let Some(decrypt) = h.decrypt.take() {
                decrypt
                    .finish()
                    .map_err(|e| PullError::Decrypt(e.to_string()))?;
            }
            return Ok(None);
        };
        let piece = piece.map_err(classify_transport_error)?;
        h.left = h
            .left
            .checked_sub(piece.len() as u64)
            .ok_or(PullError::LayerSize)?;
        h.sum.update(&piece);
        let plain = match h.decrypt.as_mut() {
            Some(decrypt) => Bytes::from(decrypt.decrypt(&piece)),
            None => piece,
        };
        Ok(Some((plain, h)))
    })
    .boxed()
}

/// The decryptor for an ocicrypt-encrypted wasm layer — the public cipher opts
/// from the `enc.pubopts` annotation, and the private opts from the one of
/// `keys` the layer is sealed to — and that key's place in `keys`.
async fn layer_decryptor(
    annotations: &HashMap<String, String>,
    keys: &[Key],
    kbs_ctx: Option<&KbsContext<'_>>,
) -> Result<(usize, LayerDecryptor), PullError> {
    let pubopts = annotations
        .get(ocicrypt::ANNOTATION_PUBOPTS)
        .ok_or_else(|| PullError::Encryption("missing enc.pubopts annotation".to_string()))?;
    let public = ocicrypt::pubopts_from_annotation(pubopts)
        .map_err(|e| PullError::Encryption(e.to_string()))?;
    let (at, private) = keyprovider::obtain_priv_opts(annotations, keys, kbs_ctx)
        .await
        .map_err(PullError::Key)?
        .ok_or(PullError::KeyMissing)?;
    let decrypt =
        LayerDecryptor::new(&public, &private).map_err(|e| PullError::Decrypt(e.to_string()))?;
    Ok((at, decrypt))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Accepts `expected` either as `sha256:<hex>` or just `<hex>`, compares
/// against the bare hex `actual`.
fn digest_matches(expected: &str, actual_hex: &str) -> bool {
    let expected_hex = expected.strip_prefix("sha256:").unwrap_or(expected);
    expected_hex.eq_ignore_ascii_case(actual_hex)
}

/// Split a pinned OCI reference `<repo>@sha256:<hex>` into its parts.
/// `<repo>` may include the registry hostname (e.g.
/// `registry.example.com/path`). Returns None for tag-form refs (no
/// `@`) or non-sha256 digest algorithms — TEE only accepts pinned
/// sha256 refs.
pub fn split_pinned_ref(policy_ref: &str) -> Option<(&str, &str)> {
    let (repo, digest) = policy_ref.rsplit_once('@')?;
    if !digest.starts_with("sha256:") {
        return None;
    }
    Some((repo, digest))
}

/// The registry a pinned OCI ref is pulled from, named as the hatch's
/// registry client names it — the host the bearer looked up under it is
/// sent to. That is the first `/`-separated part of `<repo>` when it reads
/// as a host (has a `.` or a `:`, or is `localhost`), so for
/// `closed.vendor.com/path/foo@sha256:HEX` the answer is
/// `closed.vendor.com`; any other ref, `library/foo` or bare `foo`, is
/// Docker Hub's, `docker.io`, which `index.docker.io` also names. The
/// scheme a ref may be written with, `http://` or `https://` — how the
/// hatch reaches the registry — is not part of it. Returns None for
/// malformed refs (tag-form or non-sha256).
///
/// Used to drive the `Consumer.registry_auth` hostname-keyed bearer
/// lookup at pull time — same hostname rule for policy and plugin
/// refs, so the API consumer only has to populate one entry per
/// registry.
pub fn registry_hostname(oci_ref: &str) -> Option<&str> {
    const DOCKER_HUB: &str = "docker.io";
    let (repo, _) = split_pinned_ref(oci_ref)?;
    let repo = repo
        .strip_prefix("http://")
        .or_else(|| repo.strip_prefix("https://"))
        .unwrap_or(repo);
    Some(match repo.split_once('/') {
        Some(("index.docker.io", _)) => DOCKER_HUB,
        Some((host, _)) if host.contains(['.', ':']) || host == "localhost" => host,
        _ => DOCKER_HUB,
    })
}

/// Look up the bearer for an OCI ref against the hostname-keyed
/// `Consumer.registry_auth` map. Returns an empty slice when the
/// hostname has no entry (anonymous pull) — the existing RegistryClient
/// API treats empty bytes as "no Authorization header".
pub fn bearer_for_ref<'a>(
    registry_auth: &'a std::collections::HashMap<String, Vec<u8>>,
    oci_ref: &str,
) -> &'a [u8] {
    let Some(host) = registry_hostname(oci_ref) else {
        return &[];
    };
    registry_auth
        .get(host)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// Extract just the `sha256:<hex>` digest substring from a pinned ref.
fn extract_digest(policy_ref: &str) -> Option<&str> {
    split_pinned_ref(policy_ref).map(|(_, d)| d)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use session_types::Key;
    use tokio::sync::Semaphore;

    use super::*;

    /// `bytes` as pieces of `piece` bytes, as the hatch's stream would carry
    /// them.
    fn pieces(bytes: &[u8], piece: usize) -> BlobPieces {
        let pieces: Vec<_> = bytes
            .chunks(piece)
            .map(|p| Ok(Bytes::copy_from_slice(p)))
            .collect();
        futures::stream::iter(pieces).boxed()
    }

    async fn read(
        stream: BoxStream<'static, Result<Bytes, PullError>>,
    ) -> Result<Vec<u8>, PullError> {
        stream
            .try_fold(Vec::new(), |mut all, p| async move {
                all.extend_from_slice(&p);
                Ok(all)
            })
            .await
    }

    fn digest_of(bytes: &[u8]) -> String {
        format!("sha256:{}", sha256_hex(bytes))
    }

    /// A turn of a queue nobody else uses.
    fn turn() -> OwnedSemaphorePermit {
        Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()
    }

    /// The seed of the key a layer is sealed to in these tests.
    const SEED: [u8; 64] = [7; 64];

    /// The annotations a manifest carries for a layer of `public` whose
    /// `private` opts are sealed to the key of [`SEED`].
    fn annotations(
        public: &ocicrypt::PublicLayerBlockCipherOptions,
        private: &ocicrypt::PrivateLayerBlockCipherOptions,
    ) -> HashMap<String, String> {
        let key = enclavid_crypto::jwe::Recipient::from_seed(&SEED).public();
        HashMap::from([
            (
                ocicrypt::ANNOTATION_PUBOPTS.to_string(),
                ocicrypt::pubopts_to_annotation(public).unwrap(),
            ),
            (
                ocicrypt::ANNOTATION_JWE.to_string(),
                ocicrypt::jwe_annotation(private, &[key]).unwrap(),
            ),
        ])
    }

    /// The full decrypt seam for a layer sealed to the session's key:
    /// ocicrypt-encrypt some bytes the way `enclavid oci push --recipient`
    /// does, lay the annotations as the manifest would carry them, take the
    /// decryptor through the keyprovider, and read the layer's stream through
    /// it: the plaintext comes out whole.
    #[tokio::test]
    async fn a_sealed_layer_streams_out_decrypted() {
        let plaintext: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        let (ciphertext, public, private) = ocicrypt::encrypt(&plaintext);
        assert_ne!(ciphertext, plaintext, "layer must actually be encrypted");

        let (_, decrypt) =
            layer_decryptor(&annotations(&public, &private), &[Key::Seed(SEED)], None)
                .await
                .expect("the key the layer is sealed to yields a decryptor");
        let out = held(
            pieces(&ciphertext, 7_777),
            digest_of(&ciphertext),
            ciphertext.len() as u64,
            Some(decrypt),
            turn(),
        );
        assert_eq!(read(out).await.unwrap(), plaintext);
    }

    /// Private opts sealed for another layer must fail closed (HMAC over the
    /// ciphertext rejects them) where the layer ends, never end quietly on
    /// garbage plaintext.
    #[tokio::test]
    async fn another_layers_key_ends_the_layer_in_an_error() {
        let (ciphertext, public, _private) = ocicrypt::encrypt(b"sensitive policy bytes");
        // The private opts of an UNRELATED encryption (different key).
        let (_ct2, _pub2, other_private) = ocicrypt::encrypt(b"unrelated");

        let (_, decrypt) = layer_decryptor(
            &annotations(&public, &other_private),
            &[Key::Seed(SEED)],
            None,
        )
        .await
        .unwrap();
        let out = held(
            pieces(&ciphertext, 5),
            digest_of(&ciphertext),
            ciphertext.len() as u64,
            Some(decrypt),
            turn(),
        );
        assert!(matches!(read(out).await, Err(PullError::Decrypt(_))));
    }

    /// A plaintext layer is held to the size and digest its manifest declares:
    /// longer, shorter, or other bytes, and it ends in an error.
    #[tokio::test]
    async fn a_layer_is_held_to_its_size_and_digest() {
        let layer: Vec<u8> = (0..50_000).map(|i| (i % 7) as u8).collect();
        let digest = digest_of(&layer);
        let size = layer.len() as u64;

        let whole = held(pieces(&layer, 4096), digest.clone(), size, None, turn());
        assert_eq!(read(whole).await.unwrap(), layer);

        let longer = held(pieces(&layer, 4096), digest.clone(), size - 1, None, turn());
        assert!(matches!(read(longer).await, Err(PullError::LayerSize)));

        let shorter = held(pieces(&layer, 4096), digest.clone(), size + 1, None, turn());
        assert!(matches!(read(shorter).await, Err(PullError::LayerSize)));

        let mut other = layer.clone();
        other[100] ^= 1;
        let tampered = held(pieces(&other, 4096), digest, size, None, turn());
        assert!(matches!(
            read(tampered).await,
            Err(PullError::LayerDigest { .. })
        ));
    }

    /// A pull that may succeed if asked again says nothing about the pins; one
    /// that will not names what about them stands in the way.
    #[test]
    fn only_a_pull_that_will_not_pass_names_a_problem() {
        use keyprovider::KeyError;
        for unanswered in [
            PullError::Transport("reset".into()),
            PullError::Busy,
            PullError::Key(KeyError::new(KeyFailure::Unanswered, "kbs relay")),
        ] {
            assert_eq!(unanswered.problem(), None, "{unanswered}");
        }
        for (e, problem) in [
            (PullError::NotFound, PullProblem::NotFound),
            (PullError::Refused, PullProblem::Refused),
            (PullError::TooLarge, PullProblem::Malformed),
            (PullError::LayerSize, PullProblem::NotAsPinned),
            (PullError::NoWasmLayer, PullProblem::NoWasmLayer),
            (PullError::KeyMissing, PullProblem::KeyMissing),
            (PullError::ModelUnnamed, PullProblem::ModelUnnamed),
            (PullError::ModelEncrypted, PullProblem::ModelEncrypted),
            (
                PullError::Decrypt("hmac".into()),
                PullProblem::KeyDoesNotOpen,
            ),
            (
                PullError::Key(KeyError::new(KeyFailure::NotReleased, "403")),
                PullProblem::KeyNotReleased,
            ),
            (
                PullError::Key(KeyError::new(KeyFailure::DoesNotOpen, "a256gcm")),
                PullProblem::KeyDoesNotOpen,
            ),
            (
                PullError::Key(KeyError::new(KeyFailure::Malformed, "no enc.keys")),
                PullProblem::Malformed,
            ),
        ] {
            assert_eq!(e.problem(), Some(problem), "{e}");
        }
    }

    /// A layer holds its consumer's turn while it is read and gives it back
    /// once it is done with, whole or in an error, for the next pull to take.
    #[tokio::test]
    async fn a_layer_gives_its_turn_back() {
        let layer = vec![7u8; 10_000];
        let one = Arc::new(Semaphore::new(1));
        for digest in [digest_of(&layer), digest_of(b"other")] {
            let permit = one.clone().try_acquire_owned().unwrap();
            let out = held(
                pieces(&layer, 1000),
                digest,
                layer.len() as u64,
                None,
                permit,
            );
            assert_eq!(one.available_permits(), 0);
            let _ = read(out).await;
            assert_eq!(one.available_permits(), 1);
        }
    }

    /// The wasm layer is picked with the place of the key that opens it, among
    /// the session's keys, wherever it is: a plaintext layer names none, and an
    /// encrypted layer sealed to none of the keys is missing its key.
    #[tokio::test]
    async fn the_wasm_layer_names_the_key_that_opens_it() {
        let (_, public, private) = ocicrypt::encrypt(b"component");
        let descriptor = |media_type: &str, annotations: HashMap<String, String>| OciDescriptor {
            media_type: media_type.to_string(),
            digest: "sha256:00".to_string(),
            size: 9,
            annotations,
        };
        let config = || descriptor("application/vnd.wasm.config.v0+json", HashMap::new());
        let plain = || vec![config(), descriptor(WASM_LAYER, HashMap::new())];
        let encrypted = || {
            let media_type = format!("{WASM_LAYER}{}", ocicrypt::ENCRYPTED_MEDIA_SUFFIX);
            vec![
                config(),
                descriptor(&media_type, annotations(&public, &private)),
            ]
        };
        let pick = |layers, keys: Vec<Key>| async move {
            wasm_descriptor(layers, &keys, None)
                .await
                .map(|(d, opened)| (d.media_type, opened.map(|(at, _)| at)))
        };

        let other = Key::Seed([8; 64]);
        let (picked, opened) = pick(plain(), vec![Key::Seed(SEED)]).await.unwrap();
        assert_eq!((picked.as_str(), opened), (WASM_LAYER, None));
        let (_, opened) = pick(encrypted(), vec![other.clone(), Key::Seed(SEED)])
            .await
            .unwrap();
        assert_eq!(opened, Some(1));

        for (layers, keys, refusal) in [
            (encrypted(), vec![], PullProblem::KeyMissing),
            (encrypted(), vec![other], PullProblem::KeyMissing),
            (vec![config()], vec![], PullProblem::NoWasmLayer),
        ] {
            let e = pick(layers, keys).await.unwrap_err();
            assert_eq!(e.problem(), Some(refusal), "{e}");
        }
    }

    fn manifest_of(layers: &[(&str, u64)]) -> Vec<u8> {
        let layers: Vec<_> = layers
            .iter()
            .map(|(media_type, size)| {
                serde_json::json!({
                    "mediaType": media_type,
                    "digest": "sha256:00",
                    "size": size,
                })
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({ "layers": layers })).unwrap()
    }

    /// The size the terms are held to is the wasm layer's, plaintext or
    /// encrypted, whatever other layers the artifact carries.
    #[test]
    fn the_size_is_the_wasm_layers() {
        let encrypted = format!("{WASM_LAYER}{}", ocicrypt::ENCRYPTED_MEDIA_SUFFIX);
        let config = ("application/vnd.wasm.config.v0+json", 7);
        for wasm in [WASM_LAYER, encrypted.as_str()] {
            let manifest = manifest_of(&[config, (wasm, 4096)]);
            assert_eq!(layers(&manifest).unwrap().wasm_size, 4096, "{wasm}");
        }
        assert!(matches!(
            layers(&manifest_of(&[config])),
            Err(PullError::NoWasmLayer)
        ));
        assert!(matches!(
            layers(b"not json"),
            Err(PullError::ManifestParse(_))
        ));
    }

    /// A manifest of a wasm layer and of `files`, each a layer of that media
    /// type, title and size, its digest the size's byte repeated.
    fn manifest_with_files(files: &[(&str, Option<&str>, u64)]) -> Vec<u8> {
        let mut layers = vec![serde_json::json!({
            "mediaType": WASM_LAYER,
            "digest": format!("sha256:{}", "ab".repeat(32)),
            "size": 100,
        })];
        for (media_type, title, size) in files {
            let mut layer = serde_json::json!({
                "mediaType": media_type,
                "digest": format!("sha256:{}", hex::encode([*size as u8; 32])),
                "size": size,
            });
            if let Some(title) = title {
                layer["annotations"] = serde_json::json!({ TITLE: title });
            }
            layers.push(layer);
        }
        serde_json::to_vec(&serde_json::json!({ "layers": layers })).unwrap()
    }

    /// Each model layer is named as its file is, and known by its digest and
    /// size, in the manifest's order; any other layer is not one.
    #[test]
    fn a_model_layer_is_named_as_its_file() {
        let manifest = manifest_with_files(&[
            (MODEL_LAYER, Some("age.onnx"), 7),
            (
                "application/vnd.cncf.model.config.v1+json",
                Some("config.json"),
                9,
            ),
            (MODEL_LAYER, Some("age.onnx.data"), 3),
        ]);
        let layers = layers(&manifest).unwrap();
        assert_eq!(layers.wasm_size, 100);
        assert_eq!(
            layers.model_layers,
            vec![
                ModelLayer {
                    name: "age.onnx".into(),
                    sha256: [7; 32],
                    length: 7,
                },
                ModelLayer {
                    name: "age.onnx.data".into(),
                    sha256: [3; 32],
                    length: 3,
                },
            ]
        );
    }

    /// A model layer with no file name, or one with another extension or
    /// nothing before it, is no model's file; one encrypted is refused.
    #[test]
    fn a_model_layer_is_refused_unnamed_or_encrypted() {
        for title in [
            None,
            Some("age.safetensors"),
            Some(".onnx"),
            Some(".onnx.data"),
        ] {
            let manifest = manifest_with_files(&[(MODEL_LAYER, title, 7)]);
            assert!(
                matches!(layers(&manifest), Err(PullError::ModelUnnamed)),
                "{title:?}"
            );
        }
        let encrypted = format!("{MODEL_LAYER}{}", ocicrypt::ENCRYPTED_MEDIA_SUFFIX);
        let manifest = manifest_with_files(&[(&encrypted, Some("age.onnx"), 7)]);
        assert!(matches!(layers(&manifest), Err(PullError::ModelEncrypted)));
    }

    /// A ref written with the scheme to reach its registry by finds the
    /// bearer kept under the registry's bare name, as one without does.
    #[test]
    fn the_scheme_is_no_part_of_the_registry_name() {
        let digest = "sha256:00";
        for written in ["", "http://", "https://"] {
            let r = format!("{written}registry.example.com:5000/team/policy@{digest}");
            assert_eq!(registry_hostname(&r), Some("registry.example.com:5000"));
        }
        let auth = HashMap::from([("localhost:5050".to_string(), b"bearer".to_vec())]);
        let r = format!("http://localhost:5050/policy@{digest}");
        assert_eq!(bearer_for_ref(&auth, &r), b"bearer");
    }

    /// A first part that does not read as a host is a Docker Hub path, as
    /// the hatch's registry client takes it, so a bearer kept under that
    /// part is not sent to Docker Hub.
    #[test]
    fn a_registry_is_named_as_the_hatch_reaches_it() {
        let digest = "sha256:00";
        for (repo, registry) in [
            ("localhost/policy", "localhost"),
            ("10.0.0.1/policy", "10.0.0.1"),
            ("registry:5000/policy", "registry:5000"),
            ("http://registry/team/policy", "docker.io"),
            ("registry/team/policy", "docker.io"),
            ("library/policy", "docker.io"),
            ("policy", "docker.io"),
            ("index.docker.io/library/policy", "docker.io"),
        ] {
            let r = format!("{repo}@{digest}");
            assert_eq!(registry_hostname(&r), Some(registry), "{repo}");
        }
        let auth = HashMap::from([("registry".to_string(), b"bearer".to_vec())]);
        assert!(bearer_for_ref(&auth, &format!("registry/team/policy@{digest}")).is_empty());
    }
}
