use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{MethodRouter, delete};

use enclavid_boundary::{AuthZ, Covert, Replay, reason};
use session_types::{Decision, SessionMetadata, SessionStatus};
use storage_client::boundary::Storage;
use storage_client::{
    DropApplicantData, Metadata, MetadataOp, SetMetadata, StoreError, WriteField,
};

use crate::clock;
use crate::state::AppState;

/// Route factory. Public (no auth layer) — see `applicant::router`.
pub(super) fn delete_state() -> MethodRouter<Arc<AppState>> {
    delete(reset)
}

/// DELETE /api/v1/sessions/{id}/state — hand the session back to whoever asks next.
///
/// The state IS the claim (it's sealed under the applicant key), so dropping it
/// puts the session back to "unclaimed" and the next /connect can take it with
/// any key — there is no separate in-memory claim to clear. Media and the
/// disclosure chain go with it, and the disclosure bookkeeping in metadata is
/// wound back to match — all in one write, under the version this read the
/// session at, which also counts the reset. 409 when the session is completed
/// or expired, or moved under the reset — but for a retry: a session its policy
/// ended `rejected-retryable`, with time left and nothing disclosed, starts over
/// the same way and runs again.
///
/// No auth: the legitimate applicant who lost their key cannot prove ownership
/// cryptographically (state is encrypted with the lost key). Knowledge of
/// `session_id` (≥128 bits entropy, distributed only to the applicant + bank)
/// is the trust gate, and it is all that stands in the way: whoever holds the id
/// can reset a session its applicant has already claimed, then `/connect` with a
/// key of their own and run it as themselves. Front-running cannot do that once
/// the session is claimed — a wrong key is refused at `/connect` — so this is the
/// price of giving an applicant who lost their key a way back, and an accepted
/// risk at the peel below.
///
/// What it would add, left alone, is worse than takeover. Front-running yields
/// a chain holding only the attacker's entries; resetting a session that has
/// already disclosed would leave the first applicant's entries in place for the
/// second applicant's to be appended to — and the consumer reads a session's
/// disclosures as one natural person's, because that is what a session is. One
/// record, two people, a set commitment that still verifies. So everything the
/// first applicant left goes, and the one state where an entry could already
/// have been read is refused outright.
async fn reset(
    Path(session_id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<StatusCode, StatusCode> {
    let ((metadata_untrusted,), version) = state
        .session_store
        .read(&session_id, (Metadata,))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let metadata = metadata_untrusted
        .trust_accept_risk(reason!(
            AuthZ::AcceptedRisk,
            "anyone holding the session's link may drop what its applicant brought and \
             claim it anew — the one way back for an applicant who lost their key"
        ))
        .trust_accept_risk(reason!(
            Replay::AcceptedRisk,
            "a session that moved under this read refuses the write below, which names \
             the version read with it. But a whole record put back from before passes that \
             check: a completed session reads as running, and this reset drops what its \
             consumer may have read. It is the rollback a round's load accepts too, and \
             closing it needs a freshness source outside the host"
        ))
        .into_inner();

    // The version this read returned, fed straight back as the write's CAS
    // token below: it can only make the write refuse.
    let version = version
        .trust(reason!(
            Replay::Harmless,
            "a stale value can only make the write refuse"
        ))
        .into_inner();

    // No session, nothing to hand back. Same answer as a successful reset —
    // this route has never distinguished the two, and /status is where session
    // existence is answered.
    let Some(mut metadata) = metadata else {
        return Ok(StatusCode::NO_CONTENT);
    };

    // The one state whose disclosures are readable is the one state a reset may
    // not touch (`consumer::disclosures` serves `Completed` and nothing else) —
    // but for a retry, which `retryable` admits only where nothing was
    // disclosed. Every other state has served nobody, which is what makes
    // deleting the chain below a deletion of data rather than a retraction of
    // data someone already holds. An expired one runs no round again, so nobody
    // claims it anew.
    let now = clock::now();
    let retry = retryable(&metadata, now);
    if (metadata.status == SessionStatus::Completed && !retry) || metadata.expired_at(now) {
        return Err(StatusCode::CONFLICT);
    }
    start_over(&mut metadata);

    let set_metadata = SetMetadata(Storage::expose_builder::<MetadataOp, _>(&metadata).vouch(
        reason!(
            Covert::AlreadyHeld,
            "sealed under tee_seal_key; this write SHRINKS the metadata to its size \
             before any applicant, which tells the host a reset happened — something \
             it already watched arrive as this very request"
        ),
    ));

    // The metadata and everything the applicant brought go in ONE write, under
    // the version the read above returned — which is what makes the status
    // check above sound rather than advisory. A round that committed since,
    // completing the session or not, has moved the version: this refuses
    // whole, and what the round committed stays. There is no moment at which
    // the metadata is reset and the data is not, or the other way round.
    // A retry runs the session again, so the notice its end put in place of the
    // one its time running out sends, delivered or not, gives way to that one
    // again: the consumer hears of the session's next end, whichever it is.
    let timer = if retry {
        crate::webhooks::timer(&session_id, &metadata)
    } else {
        None
    };
    let mut fields: Vec<&dyn WriteField> = vec![&set_metadata, &DropApplicantData];
    fields.extend(timer.as_ref().map(|t| t as &dyn WriteField));
    let ops = state
        .session_store
        .seal(&session_id, &fields)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .vouch(reason!(
            Covert::Bounded,
            bits(1 per write, by consumer),
            "a fixed pair, and a retry's notice of the session's time running out: the \
             count says only that a reset or a retry happened, and a retry of a session \
             the host watched end shows it no more than the rounds that follow would"
        ));
    match state.session_store.write(Some(version), ops).await {
        Ok(_) => Ok(StatusCode::NO_CONTENT),
        // The session moved since the read: a round committed, maybe the one
        // that completed it. Nothing was reset; asking again reads it afresh.
        Err(StoreError::VersionMismatch) => Err(StatusCode::CONFLICT),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Whether `metadata` is a session its policy ended `rejected-retryable` that
/// may be tried again at `now`: before its time ran out, and with nothing
/// disclosed, since its consumer may already have read what was.
fn retryable(metadata: &SessionMetadata, now: u64) -> bool {
    metadata.status == SessionStatus::Completed
        && metadata.decision == Some(Decision::RejectedRetryable)
        && metadata.disclosure_count == 0
        && now < metadata.expires_at
}

/// What a reset does to the metadata: everything the applicant brought goes,
/// a retried session runs again with no decision, and the count of resets
/// goes up by one.
fn start_over(metadata: &mut SessionMetadata) {
    metadata.disclosure_count = 0;
    metadata.disclosure_entry_hashes.clear();
    // The gate set names blobs that are about to stop existing. Left behind, a
    // policy naming an old ref would pass the gate and get `Ok(None)` from the
    // store — a trap in the worker rather than a clean refusal.
    metadata.captured_media.clear();
    // The lock goes with what it opened: the next `/connect` claims the session
    // with a data key of its own.
    metadata.data_key_lock = None;
    metadata.status = SessionStatus::Running;
    metadata.decision = None;
    // Counted in the same write, so the policy's next run sees every reset
    // that dropped what the applicant brought, and no other.
    metadata.resets = metadata.resets.saturating_add(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000;

    fn ended(decision: Decision) -> SessionMetadata {
        SessionMetadata {
            status: SessionStatus::Completed,
            decision: Some(decision),
            expires_at: NOW + 60,
            ..Default::default()
        }
    }

    #[test]
    fn only_a_retryable_rejection_with_nothing_disclosed_and_time_left_is_retried() {
        assert!(retryable(&ended(Decision::RejectedRetryable), NOW));
        for decision in [Decision::Approved, Decision::Rejected, Decision::Review] {
            assert!(!retryable(&ended(decision), NOW), "{decision:?}");
        }
        let disclosed = SessionMetadata {
            disclosure_count: 1,
            ..ended(Decision::RejectedRetryable)
        };
        assert!(!retryable(&disclosed, NOW));
        assert!(!retryable(&ended(Decision::RejectedRetryable), NOW + 60));
        let running = SessionMetadata {
            status: SessionStatus::Running,
            ..ended(Decision::RejectedRetryable)
        };
        assert!(!retryable(&running, NOW));
    }

    #[test]
    fn a_reset_counts_itself_and_leaves_a_running_session_with_nothing_brought() {
        let mut metadata = SessionMetadata {
            disclosure_entry_hashes: vec![[1; 32]],
            captured_media: vec![vec![2; 32]],
            data_key_lock: Some(vec![3]),
            resets: 2,
            ..ended(Decision::RejectedRetryable)
        };
        start_over(&mut metadata);
        assert_eq!(metadata.status, SessionStatus::Running);
        assert_eq!(metadata.decision, None);
        assert!(metadata.disclosure_entry_hashes.is_empty());
        assert!(metadata.captured_media.is_empty());
        assert_eq!(metadata.data_key_lock, None);
        assert_eq!(metadata.resets, 3);
    }
}
