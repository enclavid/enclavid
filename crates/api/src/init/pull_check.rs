//! Whether a session's bearers may pull every artifact it pins.

use engine_rpc::MAX_COMPONENTS_BYTES;
use engine_types::limits::MAX_MODEL_FILE_BYTES;
use session_types::{CompileFault, InitError, MAX_MODEL_FILES, Terms};

use crate::compositions::{Composition, Compositions, pull_failure};
use crate::init::Unavailable;
use crate::model_files::ArtifactModelFiles;
use crate::policy_pull;

/// Ask the registry whether this session's bearers may pull every artifact it
/// pins — as part of preparing the session ([`super::prepare`]). A cached
/// compile is served with no pull behind it and its key holds no bearer (see
/// [`composition_key`](crate::compositions::composition_key)), so this is what
/// keeps a session from running an artifact its consumer could not obtain. Once
/// a round's write records the session prepared, this is not asked again: a
/// later round whose composition has left every cache still pulls, with the
/// bearers the session was created with.
///
/// One manifest per artifact, concurrently as far as the consumer's turns
/// allow, each checked against its pin, each pulled within the session's own
/// deadline where its terms name one. An artifact refused is the session's
/// init error, the first such in pin order; otherwise one that got no answer is
/// 503, the same request later ([`pull_failure`]). The answer depends on the
/// pins, the bearers and the registries, never on what the caches hold. The
/// hatch sees the refs and the bearers, and when the session was prepared.
///
/// Each layer the composition takes is opened here, hit or miss, with the key
/// the session gives its artifact: one that key does not open, or one in the
/// clear in an artifact given a key, is the session's init error
/// ([`policy_pull::layers`]). An encrypted model file is known by its
/// plaintext's digest, which only its key reads, so a session holding none is
/// never served one another session left in L2.
///
/// The manifests also say how large the composition is: its wasm layers
/// together past what the session's terms allow are refused here, hit or miss,
/// as too large — so a composition that some other consumer's session compiled
/// does not run where its consumer's terms would not have compiled it. And what
/// model files each artifact carries, which are returned for preparing the
/// session to keep ([`crate::model_files::keep`]): more of them than the
/// compile pairs with models, or one longer than a model file may be, is
/// refused as too large before a byte of one moves.
pub(super) async fn check_pull(
    compositions: &Compositions,
    session_id: &str,
    composition: &Composition,
) -> Result<Vec<ArtifactModelFiles>, Unavailable> {
    let (turns, within) = composition.pulls(&compositions.consumer_turns);
    let turns = &turns;
    let kbs_ctx = &compositions.kbs_context();
    let manifests = composition.artifacts().into_iter().map(
        |(artifact, artifact_ref, bearer, key)| async move {
            let layers = match policy_pull::manifest(
                &compositions.registry,
                turns,
                artifact_ref,
                bearer,
                within,
            )
            .await
            {
                Ok(manifest) => policy_pull::layers(&manifest, key, Some(kbs_ctx)).await,
                Err(e) => Err(e),
            };
            let layers = layers.map_err(|e| {
                safe_logger::debug!(
                    "check_pull: {artifact_ref} failed for session {session_id}: {e}"
                );
                pull_failure(artifact.clone(), &e)
            })?;
            Ok::<_, Unavailable>((
                layers.wasm_size,
                ArtifactModelFiles {
                    artifact,
                    reference: artifact_ref.to_owned(),
                    files: layers.model_files,
                },
            ))
        },
    );
    let mut failed = None;
    let mut size = 0u64;
    let mut carried = Vec::new();
    for res in futures::future::join_all(manifests).await {
        match res {
            Ok((wasm_size, files)) => {
                size = size.saturating_add(wasm_size);
                carried.push(files);
            }
            // A refusal stands whatever else went unanswered.
            Err(e) => {
                if !matches!(failed, Some(Unavailable::Init(_))) {
                    failed = Some(e);
                }
            }
        }
    }
    if let Some(e) = failed {
        return Err(e);
    }
    if size > Terms::within(composition.terms.components_bytes, MAX_COMPONENTS_BYTES) {
        safe_logger::debug!(
            "check_pull: {size} bytes of components, past the terms of {session_id}"
        );
        return Err(Unavailable::Init(InitError::Compile(
            CompileFault::TooLarge,
        )));
    }
    let mut files = carried.iter().flat_map(|artifact| &artifact.files);
    if files.clone().count() > MAX_MODEL_FILES
        || files.any(|file| file.layer.length > MAX_MODEL_FILE_BYTES)
    {
        safe_logger::debug!("check_pull: model files past the bounds for {session_id}");
        return Err(Unavailable::Init(InitError::Compile(
            CompileFault::TooLarge,
        )));
    }
    Ok(carried)
}
