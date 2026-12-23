//! The start of a media prompt: when the page opened its camera, written into
//! the session's state in one write at the version the request read. No round
//! runs: the session stays in its wait.

use axum::http::StatusCode;

use enclavid_boundary::{Covert, reason};
use session_types::{SessionMetadata, SessionState};
use storage_client::boundary::Storage;
use storage_client::{
    DataKeys, MetadataOp, SessionStore, SetMetadata, SetState, StateBinding, StateOp, StoreError,
    encode_padded,
};

use crate::applicant::views::{SessionProgress, awaiting};

use super::SessionRunCtx;

impl SessionRunCtx {
    /// Start the media prompt the session awaits ([`store_start`]), once: a
    /// prompt started already keeps its time. The session stays in its wait.
    pub(in crate::applicant) async fn keep_start(
        self,
        session_state: SessionState,
    ) -> Result<SessionProgress, StatusCode> {
        let session_state = match session_state.started_at_ms {
            Some(_) => session_state,
            None => {
                store_start(
                    &self.state.session_store,
                    &self.session_id,
                    self.version,
                    &self.metadata,
                    self.new_lock.as_ref(),
                    &self.data_keys,
                    session_state,
                    crate::applicant::now_ms(),
                )
                .await?
            }
        };
        awaiting(&session_state, &self.locale).ok_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

/// Write the start of the media prompt the session `id` awaits, as read at
/// `version`: `now_ms` as its `started_at_ms`, and, as a round's write would,
/// the lock of the data key the state is sealed under, in one write. Gives
/// back the state as written.
///
/// 409 when the session moved since the read — another tab, a second tap that
/// landed first: nothing was written, and the page's next answer is told where
/// the session stands.
#[allow(clippy::too_many_arguments)]
async fn store_start(
    store: &SessionStore,
    id: &str,
    version: u64,
    metadata: &SessionMetadata,
    new_lock: Option<&Vec<u8>>,
    data_keys: &DataKeys,
    mut session_state: SessionState,
    now_ms: u64,
) -> Result<SessionState, StatusCode> {
    let mut metadata = metadata.clone();
    if metadata.data_key_lock.is_none() {
        metadata.data_key_lock = new_lock.cloned();
    }
    session_state.started_at_ms = Some(now_ms);

    let key = data_keys.current();
    let set_metadata = SetMetadata(Storage::expose_builder::<MetadataOp, _>(&metadata).vouch(
        reason!(
            Covert::AlreadyHeld,
            "sealed under tee_seal_key; the metadata as read, the data key's lock added only \
             where a round's write would add it"
        ),
    ));
    let set_state = SetState {
        state: Storage::expose_builder::<StateOp, _>(&session_state)
            .vouch_with(Covert::Transformed, encode_padded)
            .map_err(|e| {
                safe_logger::debug!("store_start: the state does not fit its frame: {e}");
                StatusCode::INTERNAL_SERVER_ERROR
            })?,
        data_key: key,
        binding: StateBinding::of(&metadata),
    };
    let ops = store
        .seal(id, &[&set_state, &set_metadata])
        .map_err(|e| {
            safe_logger::debug!("store_start: sealing failed for {id}: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .vouch(reason!(
            Covert::Bounded,
            bits(0 per write),
            "a fixed two, a state and a metadata op, once for each media prompt the applicant \
             starts: the page starts every one, with a time limit or not, so the write says \
             only that a capture began"
        ));
    match store.write(Some(version), ops).await {
        Ok(_) => Ok(session_state),
        Err(StoreError::VersionMismatch) => Err(StatusCode::CONFLICT),
        Err(e) => {
            safe_logger::debug!("store_start: the write failed for {id}: {e}");
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use enclavid_boundary::{AuthZ, Replay};
    use session_types::{MediaSpec, Prompt};
    use storage_client::{Metadata, SealedState, lock_data_keys, unlock_data_keys};

    use super::*;

    const ID: &str = "ses_start";
    const KEY: [u8; 32] = [9; 32];

    /// A session no applicant holds yet, as created.
    async fn create() -> (std::sync::Arc<storage_client::memory::Disk>, SessionStore) {
        let disk = std::sync::Arc::new(storage_client::memory::Disk::default());
        let store = SessionStore::new(disk.connect().await, [4; 32]);
        let metadata = SessionMetadata::default();
        let set = SetMetadata(
            Storage::expose_builder::<MetadataOp, _>(&metadata)
                .vouch(reason!(Covert::NotChosen, "test fixture")),
        );
        let ops = store
            .seal(ID, &[&set])
            .unwrap()
            .vouch(reason!(Covert::Bounded, bits(0 per write), "test fixture"));
        store.write(None, ops).await.unwrap();
        (disk, store)
    }

    /// The session as a request reads it under the applicant's key: its
    /// metadata, data keys, the lock a first write records, its state, its
    /// version.
    async fn load(
        store: &SessionStore,
    ) -> (
        SessionMetadata,
        DataKeys,
        Option<Vec<u8>>,
        Option<SessionState>,
        u64,
    ) {
        let ((metadata, sealed), version) = store.read(ID, (Metadata, SealedState)).await.unwrap();
        let metadata = metadata
            .trust(reason!(AuthZ::Matched, "test fixture"))
            .trust_accept_risk(reason!(Replay::AcceptedRisk, "test fixture"))
            .into_inner()
            .unwrap();
        let (data_keys, new_lock) = match &metadata.data_key_lock {
            Some(lock) => (unlock_data_keys(ID, lock, &KEY).unwrap(), None),
            None => {
                let data_keys = DataKeys::fresh();
                let lock = lock_data_keys(ID, &data_keys, &KEY).unwrap();
                (data_keys, Some(lock))
            }
        };
        let state = store
            .open_state(ID, sealed, &metadata, data_keys.current())
            .unwrap()
            .trust_accept_risk(reason!(Replay::AcceptedRisk, "test fixture"))
            .into_inner();
        let version = version
            .trust(reason!(Replay::Fresh, "test fixture"))
            .into_inner();
        (metadata, data_keys, new_lock, state, version)
    }

    /// A start writes its time into the state, which opens beside the metadata
    /// the same write left, the wait as it was; a start whose read the session
    /// has moved past since writes nothing.
    #[tokio::test]
    async fn a_start_is_written_where_the_session_stands() {
        let (_disk, store) = create().await;
        let waiting = SessionState {
            current_prompt: Some(Prompt::Media(MediaSpec {
                time_limit_secs: Some(30),
                ..Default::default()
            })),
            awaiting_seq: 4,
            ..Default::default()
        };
        let (metadata, keys, lock, _, version) = load(&store).await;
        store_start(
            &store,
            ID,
            version,
            &metadata,
            lock.as_ref(),
            &keys,
            waiting.clone(),
            12_345,
        )
        .await
        .unwrap();
        let (_, _, lock_after, state, _) = load(&store).await;
        assert_eq!(lock_after, None, "the start's write locked the session");
        let state = state.expect("the state opens beside its metadata");
        assert_eq!(state.started_at_ms, Some(12_345));
        assert_eq!(state.awaiting_seq, 4, "a start does not move the wait");
        assert_eq!(
            store_start(
                &store,
                ID,
                version,
                &metadata,
                lock.as_ref(),
                &keys,
                waiting,
                67_890
            )
            .await,
            Err(StatusCode::CONFLICT)
        );
    }
}
