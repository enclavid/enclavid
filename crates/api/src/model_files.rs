//! A composition's model files in L2 — its models' graphs and data files:
//! kept there while a session is prepared, and served from there to the
//! execution-worker when a round first runs a model of one.
//!
//! An artifact carries its model files as layers beside its component
//! ([`policy_pull::layers`]). The compile takes only their names and digests;
//! the bytes go to the execution-worker alone, when a round runs a model whose
//! files the worker has not filled yet ([`RoundModelFiles::serve`]). Preparing
//! a session pulls every file its composition carries that L2 does not hold —
//! one after another, beside the compile — so no round waits on a registry for
//! one, and a file that does not pull is the session's init error before any
//! round runs ([`keep`]); and it records which files those are ([`carried`]),
//! so a round checks a request for one, and finds it, with no registry asked.
//! A file L2 has let go of since is pulled again when a round asks for it, and
//! kept on the way.
//!
//! An entry is the file, raw, under its artifact's ref and its digest
//! ([`cache_id`]), sealed as every L2 entry is: every composition pinning the
//! artifact shares it, as every session pinning a composition shares its
//! compile. What an entry spares is a pull and nothing else — a session's
//! bearers are asked about every artifact it pins before its first round, hit
//! or miss (`crate::init`). Best-effort, as the rest of L2 is: an entry that
//! does not open, or a store that fails, costs a pull.
//!
//! A file whose layer is encrypted is decrypted as it is pulled, and kept as
//! its plaintext, under the plaintext's digest — which only the keys the
//! session gives its artifact read off its layer, before its first round, hit
//! or miss: a session that holds none of them cannot name the file, and is
//! never served it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use futures::stream::BoxStream;
use futures::{StreamExt, TryStreamExt};

use enclavid_boundary::{Asserted, Covert, Exposed, Untrusted, reason};
use engine_rpc::{CallbackError, ModelFileId, ModelFileStream};
use fleet_stream::{BlobHeader, bin};
use session_types::{Artifact, CarriedModelFile, Key, PullProblem};
use storage_client::{BlobPieces, CacheStore, StoreError};

use crate::boundary::ExecutionWorker;
use crate::compositions::{Composition, Compositions, unavailable};
use crate::init::Unavailable;
use crate::policy_pull::{self, ModelFileLayer, PullError};
use crate::turns::Turns;

/// Bumped whenever what an entry holds changes, so an entry of another layout
/// is never read.
const MODEL_FILE_FORMAT_VERSION: u32 = 1;

/// The L2 id of the model file `sha256` of the artifact `reference`. The
/// digest goes first and is 64 characters, so no two pairs render to one id,
/// and the prefix keeps every id apart from a compile's.
fn cache_id(reference: &str, sha256: &[u8; 32]) -> String {
    format!(
        "model-file.{}.{reference}.v{MODEL_FILE_FORMAT_VERSION}",
        hex::encode(sha256)
    )
}

/// The model files one artifact of a composition carries, as its verified
/// manifest declares them, opened with the keys the session gives it.
pub struct ArtifactModelFiles {
    pub artifact: Artifact,
    pub reference: String,
    pub files: Vec<ModelFileLayer>,
}

/// What a session keeps of the model files `carried` names, each by its
/// artifact's place in the composition ([`Composition::artifacts`]): what
/// preparing it records for its rounds
/// ([`session_types::Prepared::model_files`]).
pub fn carried(carried: &[ArtifactModelFiles]) -> Vec<CarriedModelFile> {
    (0u32..)
        .zip(carried)
        .flat_map(|(artifact, of)| {
            of.files.iter().map(move |file| CarriedModelFile {
                artifact,
                sha256: file.layer.sha256,
                length: file.layer.length,
                sealed: file.sealed.is_some(),
            })
        })
        .collect()
}

/// Keep in L2 every model file `carried` names that it does not hold yet,
/// pulled one after another on `composition`'s turns and within its terms,
/// each held to the size and digest its manifest declares — an encrypted one
/// decrypted on the way, and its plaintext to the digest its key names.
///
/// A file that does not pull is answered as a compile's layer is
/// ([`unavailable`]): the session's init error when asking again will not
/// change that. A file L2 does not keep is let go: a round that runs a model
/// of it pulls it then.
pub async fn keep(
    compositions: &Compositions,
    composition: &Composition,
    carried: &[ArtifactModelFiles],
) -> Result<(), Unavailable> {
    let (turns, within) = composition.pulls(&compositions.consumer_turns);
    let cache = &compositions.cache_store;
    for artifact in carried {
        let bearer = policy_pull::bearer_for_ref(&composition.registry_auth, &artifact.reference);
        let refused = |e: PullError| unavailable(artifact.artifact.clone(), e.problem());
        for file in &artifact.files {
            let id = cache_id(&artifact.reference, &file.layer.sha256);
            if kept(cache, &id).await {
                continue;
            }
            let pieces = file
                .pieces(
                    &compositions.registry,
                    &turns,
                    &artifact.reference,
                    bearer,
                    within,
                )
                .map_err(refused)?;
            store(cache, &id, file.layer.length, pieces)
                .await
                .map_err(|problem| unavailable(artifact.artifact.clone(), problem))?;
        }
    }
    Ok(())
}

/// Whether L2 holds `id`: opened and let go at once, which counts as a use.
async fn kept(cache: &CacheStore, id: &str) -> bool {
    matches!(cache.load(id).await, Ok(Some(_)))
}

/// Keep `pieces`, `length` bytes, in L2 under `id` as they are pulled. A pull
/// that fails is the answer, as what it says of the pins ([`PullError::problem`]);
/// a store that fails while the pull did not is let go.
async fn store(
    cache: &CacheStore,
    id: &str,
    length: u64,
    pieces: BoxStream<'static, Result<Bytes, PullError>>,
) -> Result<(), Option<PullProblem>> {
    let pulled = Arc::new(OnceLock::new());
    let failed = pulled.clone();
    let pieces = pieces
        .map_err(move |e| {
            safe_logger::debug!("model files: a file did not arrive as pinned: {e}");
            let _ = failed.set(e.problem());
            StoreError::Transport("a model file did not arrive as pinned; not stored".into())
        })
        .boxed();
    if let Err(e) = cache.store(id, length, pieces).await {
        if let Some(problem) = pulled.get() {
            return Err(*problem);
        }
        safe_logger::debug!("model files: L2 store failed (non-fatal): {e}");
    }
    Ok(())
}

/// What serving a round's model files takes: the composition it runs, and
/// the model files preparing its session found it carries.
pub struct RoundModelFiles {
    compositions: Arc<Compositions>,
    composition: Composition,
    carried: Vec<CarriedModelFile>,
}

impl RoundModelFiles {
    pub fn new(
        compositions: Arc<Compositions>,
        composition: Composition,
        carried: Vec<CarriedModelFile>,
    ) -> Self {
        Self {
            compositions,
            composition,
            carried,
        }
    }

    /// The model file `id` names, streaming to the worker — when the artifact
    /// it names carries it in the round's composition, and only then.
    ///
    /// The id arrives open, and what answers for it is the fact that makes the
    /// reply's `AuthZ` true: a file is served only where the round's own pins
    /// carry it, as their verified manifests said when the session was
    /// prepared, so the worker names an item of what api chose for the round
    /// and never what to fetch. It is the named artifact's own file, whatever
    /// another artifact carries under the same digest: a model is handed only
    /// bytes its own artifact holds. From L2; where L2 does not hold it, pulled
    /// again with the session's bearers and kept on the way — an encrypted one
    /// found again in its artifact's manifest and opened with the key the
    /// session gives that artifact ([`sealed_pieces`]). The header is the
    /// manifest's, or for an encrypted file its key's, so the worker holds the
    /// bytes to the pins wherever they came from.
    pub async fn serve(
        &self,
        id: Untrusted<ModelFileId, (Asserted,), ExecutionWorker>,
    ) -> Result<Exposed<ModelFileStream, (), ExecutionWorker>, CallbackError> {
        let Ok(file) = id.trust_with(Asserted::Bound, |id| {
            find(&self.carried, id.artifact(), &id.sha256()).ok_or(())
        }) else {
            safe_logger::debug!(
                "model files: a round asked for a file its composition does not carry"
            );
            return Err(CallbackError);
        };
        let file = file.into_inner();
        let artifacts = self.composition.artifacts();
        let (_, reference, bearer, key) = usize::try_from(file.artifact)
            .ok()
            .and_then(|at| artifacts.get(at))
            .ok_or(CallbackError)?;
        let header = BlobHeader::new(file.length, file.sha256).ok_or(CallbackError)?;
        let (tx, body) = bin::channel();
        let id = cache_id(reference, &file.sha256);
        let cache = self.compositions.cache_store.clone();
        match cache.load(&id).await {
            Ok(Some((length, pieces))) if length == file.length => {
                tokio::spawn(send_kept(cache, id, tx, pieces));
            }
            _ => {
                let (turns, within) = self.composition.pulls(&self.compositions.consumer_turns);
                let pieces = if file.sealed {
                    sealed_pieces(
                        self.compositions.clone(),
                        key.cloned(),
                        turns,
                        reference.to_string(),
                        bearer.to_vec(),
                        file.sha256,
                        within,
                    )
                } else {
                    policy_pull::model_file_pieces(
                        &self.compositions.registry,
                        &turns,
                        reference,
                        bearer,
                        &file.sha256,
                        file.length,
                        within,
                    )
                };
                tokio::spawn(send_pulled(cache, id, file.length, tx, pieces));
            }
        }
        Ok(
            ExecutionWorker::expose(ModelFileStream { header, body }).vouch_accept_risk(reason!(
                Covert::AcceptedRisk,
                bits(45.7 per round, by policy),
                "its length is the file's, which the host measured pulling it; but a worker \
                 asks for it the first time a round runs its model, so a host that empties \
                 the worker's cache reads which models a round ran, and in what order: any \
                 sequence of the 16 a composition may hold. That is a policy's branch, which \
                 the round's own duration shows as well"
            )),
        )
    }
}

/// The encrypted model file of the artifact `reference` pins whose plaintext's
/// digest is `sha256`, pulled again: found in the artifact's manifest, fetched
/// with `bearer`, by opening its layers with `key`, then pulled as
/// [`ModelFileLayer::pieces`] pulls one. A manifest that no longer names the
/// file — not one its pin would serve — ends the pieces in an error.
fn sealed_pieces(
    compositions: Arc<Compositions>,
    key: Option<Key>,
    turns: Turns,
    reference: String,
    bearer: Vec<u8>,
    sha256: [u8; 32],
    within: Option<std::time::Duration>,
) -> BoxStream<'static, Result<Bytes, PullError>> {
    let found = async move {
        let manifest =
            policy_pull::manifest(&compositions.registry, &turns, &reference, &bearer, within)
                .await?;
        let kbs_ctx = compositions.kbs_context();
        let file = policy_pull::model_files(&manifest, key.as_ref(), Some(&kbs_ctx))
            .await?
            .into_iter()
            .find(|file| file.sealed.is_some() && file.layer.sha256 == sha256)
            .ok_or_else(|| PullError::ManifestParse("the model file is gone from it".into()))?;
        file.pieces(&compositions.registry, &turns, &reference, &bearer, within)
    };
    futures::stream::once(found).try_flatten().boxed()
}

/// The file of `carried` that the artifact at `artifact` carries under the
/// digest `sha256`: never another artifact's, whatever bytes that one holds.
fn find<'a>(
    carried: &'a [CarriedModelFile],
    artifact: u32,
    sha256: &[u8; 32],
) -> Option<&'a CarriedModelFile> {
    carried
        .iter()
        .find(|file| file.artifact == artifact && file.sha256 == *sha256)
}

/// A kept file's `pieces`, to the worker. An entry found bad on the way — a
/// segment that did not open, bytes off its length — is dropped once the send
/// has ended, so the round that asks for the file next pulls it again.
async fn send_kept(cache: CacheStore, id: String, tx: bin::Sender, pieces: BlobPieces) {
    let bad = Arc::new(AtomicBool::new(false));
    let found = bad.clone();
    let pieces = pieces.inspect_err(move |e| {
        if matches!(e, StoreError::Crypto(_) | StoreError::Codec(_)) {
            found.store(true, Ordering::Relaxed);
        }
    });
    if let Err(e) = fleet_stream::send_from(tx, pieces).await {
        safe_logger::debug!("model files: a kept file did not reach the worker: {e:?}");
    }
    if bad.load(Ordering::Relaxed)
        && let Err(e) = cache.remove(&id).await
    {
        safe_logger::debug!("model files: L2 remove failed (non-fatal): {e}");
    }
}

/// A file pulled again, to the worker and into L2 under `id` at once
/// ([`crate::tee`]): a pull that fails ends both, and neither keeps it.
async fn send_pulled(
    cache: CacheStore,
    id: String,
    length: u64,
    tx: bin::Sender,
    pieces: BoxStream<'static, Result<Bytes, PullError>>,
) {
    let pieces = pieces
        .inspect_err(|e| {
            safe_logger::debug!("model files: a file pulled again did not arrive as pinned: {e}")
        })
        .boxed();
    let (feed, to_worker, to_cache) = crate::tee::tee(pieces);
    let to_cache = to_cache
        .map_err(|()| {
            StoreError::Transport("a model file did not arrive as pinned; not stored".into())
        })
        .boxed();
    let (sent, stored, ()) = tokio::join!(
        fleet_stream::send_from(tx, to_worker),
        cache.store(&id, length, to_cache),
        feed,
    );
    if let Err(e) = sent {
        safe_logger::debug!("model files: a file pulled again did not reach the worker: {e:?}");
    }
    if let Err(e) = stored {
        safe_logger::debug!("model files: L2 store failed (non-fatal): {e}");
    }
}

#[cfg(test)]
mod tests;
