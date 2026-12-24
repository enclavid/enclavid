//! Seals + persists each reducer round's result to the host-side
//! `SessionStore`. The keyless execution-worker calls back once per `handle`
//! round via `RemoteCallbacks::session_change` → [`SessionPersister::persist`];
//! we age-encrypt the disclosure THIS side recorded for the round (present only
//! when a consent-disclosure prompt was accepted) to the consumer's recipient
//! pubkey, then translate state + sealed disclosure into a single atomic Write
//! RPC. The worker reports nothing about consent — see
//! [`SessionPersister::consented`].
//!
//! Atomicity is the whole point: state mutation (consent accepted), the
//! disclosure entry that records what was shared, the round's captures and,
//! on the round that finishes, the session's completion and its decision, all
//! land in one host transaction. A failed write fails the round under
//! version-CAS; the next attempt re-runs from the last persisted state. A
//! reply lost after the write — the child killed, a leg gone — loses nothing
//! the session needs: what the round reached is read back, not re-run.
//!
//! Why encryption lives here, not in the executor: state and metadata are
//! already sealed transparently inside storage-client (`SetState` /
//! `SetMetadata` AEAD with `tee_seal_key`/the session's data key). Disclosures use
//! a different scheme (age to the consumer's `disclosure_pubkey`)
//! but the architectural slot is the same — the orchestrator owns "I/O +
//! encryption keys" and the worker never holds either, staying keyless.
//!
//! `disclosure_pubkey` is the consumer's X25519 public key, for outbound
//! disclosure ciphertexts only — the consumer holds the matching
//! secret. This persister is concerned with the disclosure flow; the
//! policy artifact path is independent.
//!
//! Lifetime: one persister per round, built inside `SessionRunCtx::run` once
//! the round's consent is known. Owns session-id, the session's data key (the
//! inner AEAD layer of state and media), the consumer's disclosure pubkey, a
//! mutable copy of session metadata (so we can
//! update `disclosure_count` atomically with each persist), and the round's
//! consent. How long the PERSISTER survives is partly the WORKER's choice — the
//! callback client it was handed carries an `Arc` — so the consent is tied to
//! the round instead, by a [`RoundConsent`] the round's own frame owns, of which
//! this holds a `Weak` — the same arrangement as the data key beside it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use tokio::sync::Mutex;

use enclavid_boundary::{AuthN, AuthZ, Covert, Replay, reason};
use enclavid_crypto::seal_to_recipient;
use session_types::{
    Answer, AnswersFull, Decision, DisplayField, Event, Prepared, Prompt, Screen, SessionMetadata,
    SessionState, SessionStatus, with_answers,
};
use storage_client::boundary::Storage;
use storage_client::{
    AppendDisclosure, DataKeys, DisclosureOp, MediaOp, MetadataOp, SessionStore, SetMedia,
    SetMetadata, SetState, StateBinding, StateOp, WriteField, encode_padded,
};
// `CallbackError` replaces the old wasmtime `RunError` as the persist error,
// keeping api free of the runtime.
use engine_rpc::CallbackError;

use crate::clock;
use crate::disclosure_commit;
use crate::dto::{self, DisclosureEnvelope, ENVELOPE_VERSION};
use crate::shuffle::ShuffleKey;

pub(super) struct SessionPersister {
    pub session_store: Arc<SessionStore>,
    pub session_id: String,
    /// WEAK handle to the session's data keys — the newest is the inner AEAD
    /// layer's key, needed to SEAL state + media on each write. `Weak` (not
    /// owned): the per-round `SessionRunCtx` is the sole strong owner, so the
    /// persister borrows the keys for the moment of a seal but never PINS the
    /// plaintext. Upgraded once per `persist`; a `None` means the
    /// run outlived its context (a lifetime bug) and fails the round.
    pub data_keys: Weak<DataKeys>,
    /// The data keys locked under the caller's key, when the session had no
    /// lock as the round began: the round's first write records the lock beside
    /// the state, and the session is that caller's from then on.
    new_lock: Option<Vec<u8>>,
    /// Age recipient string (`age1...`) for disclosure entries.
    /// Pulled from session metadata at run start; provided by the
    /// platform consumer when creating the session, so the consumer
    /// holds the matching private key.
    pub disclosure_pubkey: String,
    /// Session version we expect on the host. Initialized from the
    /// read that precedes the run; updated after each successful
    /// `write` so subsequent writes within the same run don't
    /// re-read. A concurrent run pushes the version past us; our
    /// next write fails with `VersionMismatch` and the run aborts
    /// cleanly — replay from the latest persisted state on retry.
    pub current_version: AtomicU64,
    /// Mutable copy of session metadata. We update
    /// `disclosure_count` and the `disclosure_entry_hashes` set-commitment
    /// leaf list whenever a round seals a disclosure, and `prepared` on the
    /// session's first write, and rewrite metadata atomically alongside the
    /// state + append ops. Other metadata fields stay constant across the
    /// session lifetime; this is purely a bookkeeping wrapper.
    pub metadata: Mutex<SessionMetadata>,
    /// What preparing the session settled before this round ran — read from
    /// the session, or settled for this round when the session holds none yet.
    /// The round's first write records it.
    prepared: Prepared,
    /// The number this round's wait is given — one past the session's as the
    /// round began (`SessionState::awaiting_seq`). Every state the round
    /// persists carries it, whatever the worker put there: the count is this
    /// side's, so a runtime that numbered its own waits could not make a stale
    /// answer look current.
    awaiting_seq: u64,
    /// The fields this round may seal, decided by THIS side before the worker
    /// ran — from the pre-round `current_prompt` and the accepted event, the
    /// same pair `/input` already bound the applicant's echoed digest to.
    /// `None` on every round that is not an accepted consent.
    ///
    /// A constructor argument, not something a caller remembers to set: the
    /// value is the whole point of the persister existing, and a field that can
    /// be left unset is a product that silently stops disclosing.
    ///
    /// WEAK handle to what this round may seal — the same shape, and for the
    /// same reason, as `data_keys` above: the round's frame is the
    /// sole strong owner, so these plaintext fields live exactly as long as the
    /// round and this side never pins them. A `None` from `upgrade` means the
    /// round is over and this callback is late.
    ///
    /// Held across a whole `persist` and cleared only once the write commits, so
    /// a second callback in the same round seals nothing, and a write that fails
    /// does not consume an acceptance the applicant already gave.
    consented: Weak<Mutex<Option<Vec<DisplayField>>>>,
    /// WEAK handle to the frames this round captured, on the same terms as
    /// `consented` above: the round's frame owns them, this side never pins
    /// them. No lock, unlike the consent, because nothing consumes it — sealing
    /// the same frame twice writes identical bytes under an identical content
    /// key. The gate-set extend below is the part that is NOT idempotent, and it
    /// dedups for that reason.
    captures: Weak<Vec<([u8; 32], Vec<u8>)>>,
    /// WEAK handle to the answers the session keeps once this round's are
    /// added, counted by THIS side from what the applicant sent, on the terms
    /// `consented` is. Every state the round persists carries them, whatever the
    /// worker put there.
    answers: Weak<Vec<Answer>>,
    /// WEAK handle to the screen the state this round committed awaits, set
    /// once the write lands — what the round's own request answers with when
    /// the worker's reply never comes. Weak on the terms `consented` is: a
    /// consent screen carries the applicant's own fields, and the round's frame
    /// is what owns them.
    awaiting: Weak<Mutex<Option<Screen>>>,
    /// Process-lifetime shuffle key, used to permute `DisplayField`
    /// order inside disclosure envelopes before they're sealed to
    /// the consumer. Lives here (and not in engine) because the
    /// covert-channel target is the consumer-bound envelope only —
    /// the applicant-bound consent screen renders policy order
    /// unchanged for UX consistency. See `crate::shuffle` for the
    /// HKDF derivation chain and threat model.
    pub shuffle_key: Arc<ShuffleKey>,
}

/// The round's sole strong hold on what it may disclose. `run` binds one for the
/// life of the round; the persister keeps only a `Weak`, exactly as it does for
/// the data key.
///
/// Dropping it frees the applicant's plaintext fields on every exit the frame
/// has — the `?` paths and a panic included — with no destructor to write and no
/// call to remember. How long the PERSISTER lives is partly the worker's choice,
/// since the callback client it was handed carries an `Arc`; how long this lives
/// is not.
pub(super) type RoundConsent = Arc<Mutex<Option<Vec<DisplayField>>>>;

/// The round's sole strong hold on the captures it was answered with, held by
/// the round's own frame exactly as [`RoundConsent`] is.
pub(super) type RoundCaptures = Arc<Vec<([u8; 32], Vec<u8>)>>;

/// The round's sole strong hold on the screen its own write left the session
/// awaiting, held by the round's own frame exactly as [`RoundConsent`] is.
/// Empty until that write lands.
pub(super) type RoundAwaiting = Arc<Mutex<Option<Screen>>>;

/// The round's sole strong hold on the answers the session keeps, held by the
/// round's own frame exactly as [`RoundConsent`] is.
pub(super) type RoundAnswers = Arc<Vec<Answer>>;

/// The answers the session keeps once the ones this round was answered with
/// are added to those it kept: the applicant's own, read off `/input` and sent
/// to the worker in this very event, so recomputed here rather than taken back
/// from it.
pub(super) fn round_answers(event: &Event, kept: &[Answer]) -> Result<RoundAnswers, AnswersFull> {
    Ok(Arc::new(match event {
        Event::Form(submission) => with_answers(kept, &submission.values)?,
        _ => kept.to_vec(),
    }))
}

/// Whether every answer a form in `prompt` is filled in with is one of
/// `answers`, in the field of its key: the policy picks the answers it shows
/// back, and the worker that ran it does not get to write one.
fn filled_from(prompt: &Option<Prompt>, answers: &[Answer]) -> bool {
    let Some(Prompt::Form(form)) = prompt else {
        return true;
    };
    form.fields.iter().all(|field| match &field.value {
        None => true,
        Some(value) => answers
            .iter()
            .any(|a| a.key == field.key && &a.value == value),
    })
}

/// The capture this round was answered with, if any, as its blob,
/// content-addressed on THIS side.
///
/// It is the applicant's own bytes, read off `/input` and sent to the worker
/// in this very event; the worker derives the same BLAKE3 over the same bytes
/// (`engine-executor`'s `runner::convert`). So there is nothing here to accept
/// from it — only something to recompute, which is the cheaper of the two and
/// the only one that means anything.
pub(super) fn round_captures(event: &Event) -> RoundCaptures {
    Arc::new(match event {
        Event::Media(result) => {
            let blob = result.blob();
            vec![(blake3::hash(blob).into(), blob.to_vec())]
        }
        _ => Vec::new(),
    })
}

/// What this round may seal, decided from the round's own inputs.
///
/// Derived here rather than accepted ready-made: a caller that can hand over the
/// answer is a caller that can hand over the wrong one, and a `None` passed by
/// mistake is a product that silently stops disclosing — which no type catches
/// and no test short of a full round would either.
pub(super) fn round_consent(event: &Event, current_prompt: &Option<Prompt>) -> RoundConsent {
    Arc::new(Mutex::new(super::consent::for_round(event, current_prompt)))
}

impl SessionPersister {
    /// One persister per round, handed out as a [`RoundPersister`] so the
    /// round's consent cannot outlive the round — which is also why this is not
    /// a `new`: there is deliberately no way to obtain the bare persister.
    ///
    /// Borrows the round's [`RoundConsent`] rather than owning it: the caller's
    /// frame is the lifetime, this side keeps a `Weak`. Taking it by reference is
    /// also what makes the owner impossible to bind to `_` and lose — see the
    /// field.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn for_round(
        session_store: Arc<SessionStore>,
        session_id: String,
        data_keys: Weak<DataKeys>,
        new_lock: Option<Vec<u8>>,
        disclosure_pubkey: String,
        version: u64,
        awaiting_seq: u64,
        metadata: SessionMetadata,
        prepared: Prepared,
        consent: &RoundConsent,
        captures: &RoundCaptures,
        answers: &RoundAnswers,
        awaiting: &RoundAwaiting,
        shuffle_key: Arc<ShuffleKey>,
    ) -> Arc<Self> {
        Arc::new(Self {
            session_store,
            session_id,
            data_keys,
            new_lock,
            disclosure_pubkey,
            current_version: AtomicU64::new(version),
            metadata: Mutex::new(metadata),
            prepared,
            awaiting_seq,
            consented: Arc::downgrade(consent),
            captures: Arc::downgrade(captures),
            answers: Arc::downgrade(answers),
            awaiting: Arc::downgrade(awaiting),
            shuffle_key,
        })
    }

    /// api side of the keyless executor's `RemoteCallbacks::session_change`:
    /// seal + persist one round's post-`state`, together with the consent and the
    /// captures THIS side recorded for the round, in ONE atomic host transaction.
    /// `state` and `decision` arrive over rpc; the other two are `Weak` upgrades
    /// of values the round's own frame owns, because the worker has nothing to
    /// say about either. The seal key stays orchestrator-side. A failed write
    /// fails the round under version-CAS; the next attempt re-runs from the last
    /// persisted state.
    ///
    /// A `decision` is the round finishing, and it is committed in the same
    /// write: status `Completed` and the verdict (TEE-trusted, AEAD-bound in
    /// metadata). So it happens at most once a session — once it is written,
    /// `/connect` answers from the metadata and `/input` refuses, no round
    /// reaches here again, and a second call in the round that wrote it is
    /// refused.
    ///
    /// A reply lost after the write is recovered by reading, not re-running.
    /// The round's own request answers from what the write committed — the
    /// decision kept here, or the screen the committed state awaits, kept in
    /// the round's [`RoundAwaiting`] — and a reload finds the same in the store.
    ///
    /// A round writes no other status. InitFailed is `crate::init`'s, decided
    /// before a round runs. Expiry is no status: it is read off the clock, and
    /// nothing a round brings lands from the session's `expires_at` on.
    /// Engine errors stay as Running (operationally retried).
    ///
    /// What the round consented to is NOT a parameter: see
    /// [`SessionPersister::consented`].
    pub(super) async fn persist(
        &self,
        mut state: SessionState,
        decision: Option<Decision>,
    ) -> Result<(), CallbackError> {
        // The wait this round ends in is numbered here, not by the worker, and
        // is not started yet.
        state.awaiting_seq = self.awaiting_seq;
        state.started_at_ms = None;
        // The answers are this side's too. A form the worker filled in with an
        // answer they do not hold is refused: the round's code wrote it.
        let Some(answers) = self.answers.upgrade() else {
            safe_logger::debug!("persist: the round is over");
            return Err(CallbackError);
        };
        if !filled_from(&state.current_prompt, &answers) {
            safe_logger::debug!(
                "persist: a form is filled in with an answer the session does not keep"
            );
            return Err(CallbackError);
        }
        state.answers = answers.as_ref().clone();
        // Serialize the whole critical section on the metadata guard, taken
        // before the acceptance is claimed: a second callback in the same round
        // waits here rather than interleaving with this one.
        let mut metadata = self.metadata.lock().await;

        // A session completes once. A further commit in the round that completed
        // it would rewrite the decision, which the consumer may already have read.
        if metadata.status == SessionStatus::Completed {
            safe_logger::debug!("persist: the session completed earlier this round");
            return Err(CallbackError);
        }
        // A round still under way at the session's `expires_at` commits nothing:
        // from then on its consumer reads it as expired.
        if metadata.expired_at(clock::now()) {
            safe_logger::debug!("persist: the session expired during the round");
            return Err(CallbackError);
        }

        // What gets sealed is what THIS side derived before the round. The
        // worker is the one process here that executes adversary-supplied code,
        // so a disclosure it asserted would be no evidence that an applicant ever
        // accepted a screen — which is why it no longer carries one. Ours is
        // evidence: `/input` refused the accept unless the applicant's echoed
        // digest matched this same `current_prompt`.
        // Both round-scoped and owned by the same frame, so they expire together:
        // a `None` from either means this callback outlived its round.
        let consent = self.consented.upgrade().ok_or_else(|| {
            safe_logger::debug!("persist: the round's consent outlived its context");
            CallbackError
        })?;
        let media = self.captures.upgrade().ok_or_else(|| {
            safe_logger::debug!("persist: the round's captures outlived their context");
            CallbackError
        })?;
        let mut consented = consent.lock().await;
        let to_seal: &[Vec<DisplayField>] = consented.as_slice();

        // The shuffle is seeded from the disclosure_count BEFORE this batch, so
        // distinct envelopes get independent, replay-stable permutations.
        let starting_index = metadata.disclosure_count;
        let appends = self.seal_disclosures(to_seal, starting_index)?;

        // Borrow the data keys from the per-round owner once for this whole
        // seal: everything is sealed under the newest. The `SessionRunCtx`
        // driving this run holds the sole strong ref (bound across
        // `executor.run().await`), so it is alive here; a `None` means the run
        // outlived its context — a lifetime bug that fails the round. `keys`
        // stays alive for the whole block, so the `&[u8]` the seal builders
        // below borrow from it outlives them.
        let keys = self.data_keys.upgrade().ok_or_else(|| {
            safe_logger::debug!("persist: data keys owner dropped (run outlived its context)");
            CallbackError
        })?;
        let key_bytes = keys.current().as_slice();

        // Everything below advances a WORKING COPY. This side's own metadata is
        // republished only once the host has the write, so a failure leaves us
        // exactly as the host is — nothing counted, no leaf hash for an entry
        // that was never appended. Counting on the way in meant a failed persist
        // and a later successful one in the same round left the chain short of
        // its own count, and the consumer's pull 500s on that mismatch forever.
        let mut working = metadata.clone();
        // A round reaches here only once the session was prepared to run
        // (`SessionRunCtx::run`), so the first write to land records what that
        // settled, and no later round prepares it again.
        if working.prepared.is_none() {
            working.prepared = Some(self.prepared.clone());
        }
        // The round that claims the session records the lock of its data key
        // with the first state sealed under it.
        if working.data_key_lock.is_none() {
            working.data_key_lock = self.new_lock.clone();
        }
        // A round that finished commits its decision in this same write as its
        // state: a reply lost after it — the child killed, a leg gone — leaves a
        // session that reads as completed, not one whose state has finished while
        // its status still says running.
        if let Some(decision) = decision {
            working.status = SessionStatus::Completed;
            working.decision = Some(decision);
        }
        // Record this round's captured blob hashes — the TEE-side authoritative
        // set the NEXT round's `from-blob-ref` gate reads, and now api's own:
        // `round_captures` computed them over the applicant's frames, so a hash
        // that later passes the gate is the hash of a frame of this session.
        //
        // The host does NOT see these hashes: a media write is keyed by
        // `media_field_name`, an HKDF of `tee_seal_key` whose whole purpose is
        // that the raw content hash never leaves the TEE. What carrying them in
        // metadata costs the host is a fixed growth per blob, whatever its hash —
        // the same count it reads off the `SetMedia` ops in this very batch.
        //
        // Deduped: unlike a `SetMedia`, which upserts the same bytes under the
        // same key, extending this set twice would double-count a frame.
        for (hash, _) in media.iter() {
            let hash = hash.to_vec();
            if !working.captured_media.contains(&hash) {
                working.captured_media.push(hash);
            }
        }
        record_disclosures(&mut working, &appends);
        // The state is bound to what the metadata beside it records of the
        // applicant, as this round leaves it. A round that changes neither list
        // writes no metadata, and leaves the lists as the metadata already holds
        // them.
        let binding = StateBinding::of(&working);
        let commit = {
            let set_state = self.build_state_op(&state, key_bytes, binding)?;
            // Seal every captured frame this round into the media store,
            // co-committed with the state (kept in a local so the `&dyn` refs
            // below outlive the write).
            let media_ops = self.build_media_ops(&media, key_bytes);
            let mut ops: Vec<&dyn WriteField> =
                Vec::with_capacity(2 + appends.len() + media_ops.len());
            ops.push(&set_state);

            // Rewrite metadata when this commit finished the session (status and
            // decision), emitted a disclosure (extends the disclosure-hash chain),
            // captured media (appends to the gate set), claims the session (the
            // data key's lock) OR is the session's first to land since it was
            // prepared. Plain rounds stay SetState-only, keeping the payload
            // small.
            let set_metadata_holder;
            if decision.is_some()
                || !appends.is_empty()
                || !media_ops.is_empty()
                || metadata.data_key_lock.is_none()
                || metadata.prepared.is_none()
            {
                set_metadata_holder = self.build_metadata_op(&working);
                ops.push(&set_metadata_holder);
            }
            ops.extend(appends.iter().map(|a| a as &dyn WriteField));
            ops.extend(media_ops.iter().map(|m| m as &dyn WriteField));
            // The round that finishes adds the session's notice, where its
            // consumer gave a webhook, to the same write that records the
            // decision.
            let notice_holder;
            if decision.is_some()
                && let Some(notice) = crate::webhooks::notice(&self.session_id, &working)
            {
                notice_holder = notice;
                ops.push(&notice_holder);
            }

            self.commit_ops(&ops).await
        };
        commit?;

        // The host has it. Now, and only now, spend the acceptance and publish
        // the bookkeeping that describes what was written — and where it left
        // the session, which a round whose frame is gone has no one to tell.
        *metadata = working;
        *consented = None;
        if let Some(awaiting) = self.awaiting.upgrade() {
            *awaiting.lock().await = state.current_prompt.map(|prompt| Screen {
                prompt,
                navigation: state.navigation,
            });
        }
        Ok(())
    }

    /// Seal the round's consented fields into an append op: shuffle the
    /// envelope (Covert), the applicant's own acceptance (AuthZ), age-seal to
    /// the consumer recipient (AuthN). `starting_index` seeds the per-envelope
    /// shuffle so distinct envelopes get independent, replay-stable
    /// permutations. Returns owned, fully-vouched append ops. At most one entry
    /// today — a round accepts at most one consent — but it stays a slice so the
    /// index arithmetic keeps working if that changes.
    fn seal_disclosures(
        &self,
        disclosures: &[Vec<DisplayField>],
        starting_index: u64,
    ) -> Result<Vec<AppendDisclosure>, CallbackError> {
        disclosures
            .iter()
            .enumerate()
            .map(|(i, d)| -> Result<AppendDisclosure, CallbackError> {
                let sealed = Storage::expose_builder::<DisclosureOp, _>(d)
                    .vouch_with(Covert::Transformed, |d| -> Result<Vec<u8>, CallbackError> {
                        shuffle_to_envelope_bytes(
                            d,
                            &self.session_id,
                            starting_index + i as u64,
                            &self.shuffle_key,
                        )
                    })?
                    .vouch(reason!(
                        AuthZ::Matched,
                        "this side derived the envelope from the pre-round current_prompt on an \
                         accepted consent event, and /input had already refused that accept \
                         unless the applicant's echoed digest matched the same prompt — so this \
                         is the SET of fields the applicant was shown and accepted. Their \
                         CONTENTS are only as audited as they are legible: sanitize_string runs \
                         in the execution-worker, so a value can still carry what the screen did \
                         not render"
                    ))
                    .vouch_with(AuthN::Verified, |bytes| -> Result<_, CallbackError> {
                        seal_to_recipient(&bytes, &self.disclosure_pubkey)
                            .map(DisclosureOp)
                            .map_err(|e| {
                                safe_logger::debug!("disclosure seal failed: {e}");
                                CallbackError
                            })
                    })?
                    .build();
                Ok(AppendDisclosure(sealed))
            })
            .collect()
    }

    /// Build the `SetState` op from the engine's opaque state blob.
    /// AuthN is closed inside storage-client by the double AEAD-seal (inner
    /// under the session's data key, outer under `tee_seal_key`, both bound
    /// to `binding`); AuthZ by `Storage`'s declaration for every state op;
    /// Covert CLOSED here by `encode_padded`, which encodes the `SessionState`
    /// and pads it to a constant plaintext frame so the sealed ciphertext size
    /// is fixed. Fallible: an encoding over the frame traps.
    fn build_state_op<'a>(
        &self,
        state: &SessionState,
        data_key: &'a [u8],
        binding: StateBinding,
    ) -> Result<SetState<'a>, CallbackError> {
        Ok(SetState {
            state: Storage::expose_builder::<StateOp, _>(state).vouch_with(
                Covert::Transformed,
                |state| -> Result<Vec<u8>, CallbackError> {
                    // Close the size covert channel BY DOING it here: encode +
                    // pad the WHOLE SessionState to a constant plaintext frame,
                    // so the sealed ciphertext is fixed-size regardless of the
                    // `state` and `current_prompt` content (both policy-
                    // controlled). Errors if the encoding exceeds the frame.
                    //
                    // That error NAMES the state's true byte count, which is the
                    // one number this padding exists to hide — so it stays here
                    // and `CallbackError` carries none of it back to the party
                    // whose policy chose the size.
                    encode_padded(state).map_err(|e| {
                        safe_logger::debug!("state pad: {e}");
                        CallbackError
                    })
                },
            )?,
            data_key,
            binding,
        })
    }

    /// Build a `SetMedia` op per frame the APPLICANT captured this round and api
    /// recorded — every one of them, unconditionally ("always store"), so
    /// write-presence carries no policy bandwidth. That used to rest on the
    /// runtime reporting its captures honestly; the set is now api's own, so it
    /// rests on nothing. AuthN is closed inside storage-client by the double
    /// AEAD-seal (inner under the session's data key, outer under
    /// `tee_seal_key`, AAD = the field, the blob's hash, the session); AuthZ by
    /// `Storage`'s declaration for every media op; Covert vouched here. Covert is NOT padded
    /// (unlike state): what a frame's length reveals is the applicant's own
    /// upload, partitioned, and there is no policy-controlled quantity left to
    /// pad.
    fn build_media_ops<'a>(
        &self,
        media: &[([u8; 32], Vec<u8>)],
        data_key: &'a [u8],
    ) -> Vec<SetMedia<'a>> {
        media
            .iter()
            .map(|(hash, bytes)| SetMedia {
                blob_hash: *hash,
                bytes: Storage::expose_builder::<MediaOp, _>(bytes.clone()).vouch(reason!(
                    Covert::AlreadyHeld,
                    "each op is one frame api itself read off /input and content-addressed \
                     here, so op COUNT and each op's LENGTH are functions of the applicant's \
                     upload alone — the per-frame partition of a body the host already \
                     watched arrive encrypted. The worker supplies no byte, no hash and no \
                     member, and a non-media round emits zero ops. Unpadded unlike state \
                     because no policy-controlled quantity is left to pad; residual is that \
                     the worker still chooses whether to call session_change at all"
                )),
                data_key,
            })
            .collect()
    }

    /// Build the `SetMetadata` op carrying the updated metadata (disclosure
    /// chain AND the captured-media gate set and, on the round that finishes,
    /// the status and decision, which the caller set before this). AuthN is
    /// closed inside storage-client by the AEAD-seal under `tee_seal_key`, AuthZ
    /// by `Storage`'s declaration for every metadata op. Called when this commit
    /// finished the session, emitted disclosures, captured media or is the first
    /// to record what preparing the session settled.
    fn build_metadata_op<'m>(&self, metadata: &'m SessionMetadata) -> SetMetadata<'m> {
        SetMetadata(
            Storage::expose_builder::<MetadataOp, _>(metadata).vouch(reason!(
                Covert::AlreadyHeld,
                "sealed under tee_seal_key; caveat: ciphertext size + write-presence \
                 host-observable. Metadata grows by one fixed-size byte string per \
                 disclosure (its leaf hash), whatever the hash = a deterministic function \
                 of the disclosure count M, which the host ALREADY \
                 observes via each ListAppend — zero marginal covert bits, and the emission- \
                 ORDER channel (log2 M!) is REMOVED (set commitment sorts). Residual write- \
                 presence is host-compromise-gated, as before. The captured-media gate hashes \
                 also carried are NOT host-visible — a media write is keyed by an HKDF of \
                 tee_seal_key so the raw hash never leaves the TEE — but they grow this blob \
                 by one fixed-size byte string per frame, whatever its hash, a count the \
                 host reads off the SetMedia ops in this same batch anyway. On the round \
                 that finishes it carries the status and the \
                 decision's one byte: a size delta fixed per transition, whichever decision. \
                 What preparing the session settled rides in one fixed frame whatever the \
                 props, written by the session's first committed round whatever the policy \
                 did: a size delta fixed for that transition too. So does the data key's \
                 lock, one size whoever holds it, written by the round that claims the \
                 session"
            )),
        )
    }

    /// Seal the fields into the round's ops, say why their count says nothing,
    /// and commit them at the current expected version, advancing
    /// `current_version` on success. The version verdict is the store's (a CAS
    /// token only): a store that lied about it self-limits to DoS / a stomped
    /// concurrent winner, with no data-leak path.
    async fn commit_ops(&self, fields: &[&dyn WriteField]) -> Result<(), CallbackError> {
        let expected = self.current_version.load(Ordering::SeqCst);
        let ops = self
            .session_store
            .seal(&self.session_id, fields)
            .map_err(|e| {
                safe_logger::debug!(
                    "persister.commit_ops: sealing the round's ops failed for {}: {e}",
                    self.session_id,
                );
                CallbackError
            })?
            .vouch(reason!(
                Covert::Bounded,
                bits(2 per round, by policy),
                "one state op; one metadata op when the round finished, disclosed, captured \
                 or is the first since preparing — the bit a finishing round gives anyway, as \
                 is the notice it adds where the consumer gave a webhook; at most one \
                 disclosure; one media op per frame the applicant uploaded, a count the policy \
                 does not choose"
            ));
        let new_version = self
            .session_store
            .write(Some(expected), ops)
            .await
            .map_err(|e| {
                // The cause, on the inward tier, before the error flows back over
                // the callback: a persist-side write failure surfaces to the
                // worker as a failed `session_change`, which fails the run, and
                // what actually went wrong would otherwise be reduced to a 5xx.
                safe_logger::debug!(
                    "persister.commit_ops: session_store.write failed for {} \
                     (expected version {expected}): {e}",
                    self.session_id,
                );
                CallbackError
            })?
            .trust(reason!(
                Replay::Fresh,
                "staleness surfaces as next-write CAS mismatch; the run aborts cleanly"
            ))
            .into_inner();
        self.current_version.store(new_version, Ordering::SeqCst);
        Ok(())
    }

    /// The decision this round committed, if it reached one: what the session's
    /// own write holds, read back for the round's reply to be checked against,
    /// or answered in its place when the reply never came.
    pub(super) async fn decided(&self) -> Option<Decision> {
        self.metadata.lock().await.decision
    }
}

/// Advance the disclosure bookkeeping by the round's appends: the count, and
/// each entry's leaf hash in the set-commitment leaf list.
fn record_disclosures(metadata: &mut SessionMetadata, appends: &[AppendDisclosure]) {
    metadata.disclosure_count += appends.len() as u64;
    for a in appends {
        // `as_inner` is the borrow analog of `into_inner` — read the
        // fully-vouched ciphertext to append its per-entry leaf hash to the
        // set-commitment leaf list before the same bytes are added to the write.
        // Order of the list is irrelevant to the consumer's check (commit()
        // sorts); the state's binding hashes it as kept.
        metadata
            .disclosure_entry_hashes
            .push(disclosure_commit::entry_hash(&a.0.as_inner().0));
    }
}

/// Build the padded JSON envelope plaintext for one engine disclosure.
/// Closes the `Covert` concern in the outbound boundary chain on BOTH of
/// its axes: field ORDER is shuffled via a per-envelope HKDF'd ChaCha20
/// permutation (so policy-encoded bits can't reach the consumer through
/// ordering), and the envelope is padded to a constant SIZE
/// ([`pad_envelope`]) so the host-observable age-ciphertext length can't
/// relay the policy-controlled field byte-lengths. The subsequent
/// `vouch_with(AuthN::Verified, seal_to_recipient)` closes confidentiality.
///
/// `session_id` is embedded in the envelope as defense-in-depth:
/// the metadata-level set commitment already binds the per-session
/// list to its session, but a redundant in-envelope copy means a
/// consumer that holds a disclosure apart from its pull can also
/// self-verify the binding.
///
/// Seed: [`ShuffleKey::derive_envelope_seed(session_id,
/// disclosure_index)`](ShuffleKey::derive_envelope_seed), bound to
/// `tee_seal_key` — host can't predict the permutation, consumer
/// can't reverse it. The consent-screen view (which the applicant
/// audits before consenting) renders in policy order separately
/// and is not a leak surface.
fn shuffle_to_envelope_bytes(
    fields: &[DisplayField],
    session_id: &str,
    disclosure_index: u64,
    shuffle_key: &ShuffleKey,
) -> Result<Vec<u8>, CallbackError> {
    use rand::SeedableRng;
    use rand::seq::SliceRandom;

    // Envelope carries `{ key, value }` only — no label. The consumer
    // dispatches by the typed machine `key` (already resolved
    // engine-side); the label's translation set stays inside the TEE so
    // its non-user-locale variants never reach the consumer.
    let mut fields: Vec<_> = fields.iter().map(dto::display_field_from_proto).collect();
    let seed = shuffle_key.derive_envelope_seed(session_id, disclosure_index);
    let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    fields.shuffle(&mut rng);

    let envelope = DisclosureEnvelope {
        version: ENVELOPE_VERSION,
        session_id: session_id.to_string(),
        fields,
    };
    let mut bytes = serde_json::to_vec(&envelope).map_err(|e| {
        safe_logger::debug!("disclosure JSON encode: {e}");
        CallbackError
    })?;
    // Close the SIZE covert channel: pad to a constant plaintext frame so the
    // plaintext handed to the sealed box is a fixed length regardless of the
    // policy-controlled field values. An un-padded entry relays value byte-length
    // ~1:1 into the ciphertext length a colluding host reads (surviving the visual
    // consent audit); once the plaintext is pinned, the ciphertext is that length
    // and the box's fixed 48 bytes. Mirrors state's `encode_padded`.
    pad_envelope(&mut bytes)?;
    Ok(bytes)
}

/// Constant plaintext size every disclosure envelope is padded to before it is
/// sealed to the consumer. The sealed PLAINTEXT is then a fixed length regardless
/// of the policy's field values, so the host-observable ciphertext length carries
/// no policy content — the sealed box adds its fixed 48 bytes, an ephemeral key
/// and a tag (`crypto::sealed_box::SEAL_OVERHEAD_BYTES`). The disclosure
/// counterpart to state's `session_types::state_frame`. Must exceed
/// the largest legitimate envelope: `MAX_CONSENT_FIELDS` (20) fields ×
/// `MAX_VALUE_LENGTH` (4096-byte) values, JSON-escaped (~2× worst case for a value
/// of quotes/backslashes; control chars are stripped upstream by `sanitize`), plus
/// the machine keys and JSON structure — ≈166 KiB. 256 KiB is comfortable headroom.
/// Raising the consent caps raises this frame (and each entry's seal cost) in
/// lockstep, exactly like state; an envelope over the frame traps the seal
/// (fail-safe).
const SEALED_DISCLOSURE_PLAINTEXT_BYTES: usize = 256 * 1024;

/// Pad a serialized disclosure envelope to [`SEALED_DISCLOSURE_PLAINTEXT_BYTES`]
/// with trailing ASCII spaces. Trailing whitespace is ignored by every conformant
/// JSON parser (RFC 8259: a JSON text is `ws value ws`), so the consumer decrypts
/// and parses the envelope unchanged — no wire-format change, no envelope-schema
/// field, no SDK change. Errors if the envelope already exceeds the frame.
///
/// The overflow's own size goes to the inward log and no further. It is the number
/// this padding exists to hide, and the party that would read it back off a failed
/// callback is the party whose policy chose it.
fn pad_envelope(bytes: &mut Vec<u8>) -> Result<(), CallbackError> {
    if bytes.len() > SEALED_DISCLOSURE_PLAINTEXT_BYTES {
        safe_logger::debug!(
            "disclosure envelope is {} bytes, over the {SEALED_DISCLOSURE_PLAINTEXT_BYTES}-byte \
             sealed-disclosure frame",
            bytes.len(),
        );
        return Err(CallbackError);
    }
    bytes.resize(SEALED_DISCLOSURE_PLAINTEXT_BYTES, b' ');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use session_types::{
        Capture, DisplayField, MediaResult, NavigationAction, PhotoCapture, VideoCapture,
    };
    use storage_client::{Metadata, SealedState, StoreError, lock_data_keys, unlock_data_keys};

    /// A capture of the photo `photo`, taken to no guide.
    fn photo(photo: &[u8]) -> Capture {
        Capture::Photo(PhotoCapture {
            photo: photo.to_vec(),
            guide: None,
        })
    }

    /// A media answer of the photo `bytes`.
    fn media_round(bytes: &[u8]) -> Event {
        Event::Media(MediaResult {
            capture: photo(bytes),
        })
    }

    /// The whole point of the change: the pair is a function of the applicant's
    /// own bytes, computed here. Nothing is accepted from the worker, so nothing
    /// is checked — but the derivation itself has to be right, because a later
    /// rehydrate resolves against exactly this hash and the worker derives its
    /// own copy independently. A video capture's blob is its video.
    #[test]
    fn a_capture_is_this_side_s_blake3_over_the_applicants_bytes() {
        let video = Event::Media(MediaResult {
            capture: Capture::Video(VideoCapture {
                video: b"liveness-video".to_vec(),
                guides: Vec::new(),
            }),
        });
        for (event, blob) in [
            (media_round(b"id-card-front"), &b"id-card-front"[..]),
            (video, &b"liveness-video"[..]),
        ] {
            let captured = round_captures(&event);
            assert_eq!(captured.len(), 1);
            assert_eq!(captured[0].1, blob, "the applicant's own bytes");
            assert_eq!(
                &captured[0].0,
                blake3::hash(blob).as_bytes(),
                "the content address the engine will independently derive",
            );
        }
    }

    /// Rounds that carry no capture seal no media — a consent accept must not
    /// write blobs, and the genesis round has none to write.
    #[test]
    fn a_round_without_a_capture_records_nothing() {
        for event in [
            Event::Start,
            Event::ConsentDisclosure(true),
            Event::Form(Default::default()),
            Event::Navigation(NavigationAction::Back),
            Event::Navigation(NavigationAction::Forward),
            Event::TimedOut,
        ] {
            assert!(round_captures(&event).is_empty(), "{event:?}");
        }
    }

    fn field(key: &str, value: &str) -> DisplayField {
        DisplayField {
            key: key.into(),
            label: Default::default(),
            value: value.into(),
        }
    }

    #[test]
    fn envelope_is_padded_to_a_constant_frame_and_still_parses() {
        let sk = ShuffleKey::from_tee_seal_key(&[7u8; 32]);
        let small = vec![field("first_name", "Al")];
        let big = vec![
            field("first_name", &"A".repeat(3000)),
            field("dob", "1990-01-01"),
        ];

        let a = shuffle_to_envelope_bytes(&small, "sid", 0, &sk).unwrap();
        let b = shuffle_to_envelope_bytes(&big, "sid", 1, &sk).unwrap();

        // Constant size regardless of content → the host sees no per-entry size
        // signal (the whole point of V10).
        assert_eq!(a.len(), SEALED_DISCLOSURE_PLAINTEXT_BYTES);
        assert_eq!(b.len(), SEALED_DISCLOSURE_PLAINTEXT_BYTES);

        // Trailing-space padding is ignored by a conformant JSON parser, so the
        // consumer parses the padded envelope with no SDK change.
        let v: serde_json::Value = serde_json::from_slice(&a).unwrap();
        assert_eq!(v["version"], ENVELOPE_VERSION);
        assert_eq!(v["session_id"], "sid");
        assert_eq!(v["fields"][0]["value"], "Al");
    }

    #[test]
    fn envelope_over_the_frame_traps() {
        // A pathological envelope past the frame fails the seal (fail-safe),
        // rather than silently leaking size by emitting a larger ciphertext.
        let sk = ShuffleKey::from_tee_seal_key(&[9u8; 32]);
        let huge = vec![field("k", &"x".repeat(SEALED_DISCLOSURE_PLAINTEXT_BYTES))];
        assert!(shuffle_to_envelope_bytes(&huge, "sid", 0, &sk).is_err());
    }

    /// The session as a round's load reads it under the applicant's key.
    struct Loaded {
        metadata: SessionMetadata,
        /// Unlocked with the key, or a fresh one for a session no applicant
        /// holds yet.
        data_keys: Arc<DataKeys>,
        /// The fresh key's lock, for the round's first write to record.
        new_lock: Option<Vec<u8>>,
        state: Option<SessionState>,
        version: u64,
    }

    /// The session as a round's load reads it, under the applicant's `key`.
    async fn load(store: &SessionStore, id: &str, key: &[u8]) -> Result<Loaded, StoreError> {
        let ((metadata, sealed), version) = store.read(id, (Metadata, SealedState)).await?;
        let metadata = metadata
            .trust(reason!(AuthZ::Matched, "test fixture"))
            .trust_accept_risk(reason!(Replay::AcceptedRisk, "test fixture"))
            .into_inner()
            .expect("the session exists");
        let (data_keys, new_lock) = match &metadata.data_key_lock {
            Some(lock) => (unlock_data_keys(id, lock, key)?, None),
            None => {
                let data_keys = DataKeys::fresh();
                let lock = lock_data_keys(id, &data_keys, key)?;
                (data_keys, Some(lock))
            }
        };
        let state = store
            .open_state(id, sealed, &metadata, data_keys.current())?
            .trust_accept_risk(reason!(Replay::AcceptedRisk, "test fixture"))
            .into_inner();
        let version = version
            .trust(reason!(Replay::Fresh, "test fixture"))
            .into_inner();
        Ok(Loaded {
            metadata,
            data_keys: Arc::new(data_keys),
            new_lock,
            state,
            version,
        })
    }

    /// A persister for one round on the session as `loaded` holds it, its wait
    /// numbered `awaiting_seq`.
    #[allow(clippy::too_many_arguments)]
    fn persister_for(
        store: &Arc<SessionStore>,
        id: &str,
        loaded: &Loaded,
        awaiting_seq: u64,
        consent: &RoundConsent,
        captures: &RoundCaptures,
        answers: &RoundAnswers,
        awaiting: &RoundAwaiting,
    ) -> Arc<SessionPersister> {
        SessionPersister::for_round(
            store.clone(),
            id.into(),
            Arc::downgrade(&loaded.data_keys),
            loaded.new_lock.clone(),
            String::new(),
            loaded.version,
            awaiting_seq,
            loaded.metadata.clone(),
            Prepared {
                props: None,
                model_files: Vec::new(),
            },
            consent,
            captures,
            answers,
            awaiting,
            Arc::new(ShuffleKey::from_tee_seal_key(&[4; 32])),
        )
    }

    /// One round's persist on the session as [`load`] reads it under `key`:
    /// `event`, and the policy's state `n`.
    async fn persist_round(store: &Arc<SessionStore>, id: &str, key: &[u8], event: Event, n: u8) {
        let loaded = load(store, id, key).await.unwrap();
        let consent = round_consent(&event, &None);
        let captures = round_captures(&event);
        let answers = RoundAnswers::default();
        let awaiting = RoundAwaiting::default();
        let persister = persister_for(
            store, id, &loaded, 1, &consent, &captures, &answers, &awaiting,
        );
        let state = SessionState {
            state: vec![n],
            ..Default::default()
        };
        persister.persist(state, None).await.unwrap();
    }

    /// A session with `metadata`, written as its creation is.
    async fn create(
        metadata: &SessionMetadata,
    ) -> (Arc<storage_client::memory::Disk>, Arc<SessionStore>) {
        let disk = Arc::new(storage_client::memory::Disk::default());
        let store = Arc::new(SessionStore::new(disk.connect().await, [4; 32]));
        let set = SetMetadata(
            Storage::expose_builder::<MetadataOp, _>(metadata)
                .vouch(reason!(Covert::NotChosen, "test fixture")),
        );
        let ops = store
            .seal(ID, &[&set])
            .unwrap()
            .vouch(reason!(Covert::Bounded, bits(0 per write), "test fixture"));
        store.write(None, ops).await.unwrap();
        (disk, store)
    }

    const ID: &str = "ses_round";
    const KEY: [u8; 32] = [9; 32];

    /// The round that claims a session records the lock of its data key — even
    /// one that captured and finished nothing, on a session already prepared —
    /// and the session opens under the claim's key alone from then on.
    #[tokio::test]
    async fn the_claiming_round_locks_the_session_to_its_key() {
        let (_disk, store) = create(&SessionMetadata {
            prepared: Some(Prepared {
                props: None,
                model_files: Vec::new(),
            }),
            ..Default::default()
        })
        .await;

        persist_round(&store, ID, &KEY, Event::Start, 1).await;
        let loaded = load(&store, ID, &KEY).await.unwrap();
        assert!(loaded.metadata.data_key_lock.is_some());
        assert_eq!(loaded.new_lock, None);
        assert_eq!(loaded.state.unwrap().state, [1]);
        assert!(matches!(
            load(&store, ID, &[8; 32]).await,
            Err(StoreError::Crypto(_))
        ));
    }

    /// A round's state opens beside the metadata its own write leaves — whether
    /// the round recorded a capture and rewrote the metadata, or recorded nothing
    /// and left the metadata as it was. A state from before a capture, put back
    /// beside metadata that records it, does not.
    #[tokio::test]
    async fn a_round_s_state_opens_beside_the_metadata_its_write_leaves() {
        let (disk, store) = create(&SessionMetadata {
            prepared: Some(Prepared {
                props: None,
                model_files: Vec::new(),
            }),
            ..Default::default()
        })
        .await;

        persist_round(&store, ID, &KEY, media_round(b"passport"), 1).await;
        let loaded = load(&store, ID, &KEY).await.unwrap();
        assert_eq!(loaded.metadata.captured_media.len(), 1);
        assert_eq!(loaded.state.unwrap().state, [1]);

        persist_round(&store, ID, &KEY, Event::Start, 2).await;
        assert_eq!(
            load(&store, ID, &KEY).await.unwrap().state.unwrap().state,
            [2]
        );

        let before = disk.records.lock().unwrap().clone();
        persist_round(&store, ID, &KEY, media_round(b"selfie"), 3).await;
        for (name, record) in disk.records.lock().unwrap().iter_mut() {
            record.state = before[name].state.clone();
        }
        assert!(matches!(
            load(&store, ID, &KEY).await,
            Err(StoreError::Crypto(_))
        ));
    }

    /// The wait a round ends in is numbered by this side, and is not started:
    /// the state written carries the number the round was given and no start,
    /// whatever the worker put there. The screen it awaits, buttons and all, is
    /// kept for the round's own answer.
    #[tokio::test]
    async fn a_round_s_wait_is_numbered_by_this_side() {
        let (_disk, store) = create(&SessionMetadata::default()).await;

        let loaded = load(&store, ID, &KEY).await.unwrap();
        let consent = round_consent(&Event::Start, &None);
        let captures = round_captures(&Event::Start);
        let answers = RoundAnswers::default();
        let awaiting = RoundAwaiting::default();
        let persister = persister_for(
            &store, ID, &loaded, 5, &consent, &captures, &answers, &awaiting,
        );
        let navigation = session_types::Navigation {
            back: Some(Default::default()),
            forward: None,
        };
        let from_the_worker = SessionState {
            current_prompt: Some(Prompt::Media(Default::default())),
            navigation: Some(navigation.clone()),
            awaiting_seq: 999,
            started_at_ms: Some(1),
            ..Default::default()
        };
        persister.persist(from_the_worker, None).await.unwrap();

        let state = load(&store, ID, &KEY).await.unwrap().state.unwrap();
        assert_eq!(state.awaiting_seq, 5);
        assert_eq!(state.started_at_ms, None);
        assert_eq!(
            *awaiting.lock().await,
            Some(Screen {
                prompt: Prompt::Media(Default::default()),
                navigation: Some(navigation),
            })
        );
    }

    fn city(name: &str) -> Answer {
        Answer {
            key: "city".into(),
            value: session_types::FieldValue::Text(name.into()),
        }
    }

    /// A form of one text field, filled in with `value`.
    fn filled(value: Option<&str>) -> Prompt {
        Prompt::Form(session_types::FormSpec {
            fields: vec![session_types::Field {
                key: "city".into(),
                value: value.map(|v| session_types::FieldValue::Text(v.into())),
                ..Default::default()
            }],
            ..Default::default()
        })
    }

    /// A round keeps the answers this side counted, the kept ones and the
    /// event's, whatever the worker wrote; a form it shows filled in with an
    /// answer the session does not keep is refused.
    #[tokio::test]
    async fn a_round_keeps_the_answers_this_side_counted() {
        let (_disk, store) = create(&SessionMetadata::default()).await;
        let loaded = load(&store, ID, &KEY).await.unwrap();
        let event = Event::Form(session_types::FormSubmission {
            action: "continue".into(),
            values: vec![city("Bern")],
        });
        let consent = round_consent(&event, &None);
        let captures = round_captures(&event);
        let answers = round_answers(&event, &[city("Basel")]).unwrap();
        let awaiting = RoundAwaiting::default();
        let persister = persister_for(
            &store, ID, &loaded, 1, &consent, &captures, &answers, &awaiting,
        );

        let forged = SessionState {
            current_prompt: Some(filled(Some("Zurich"))),
            ..Default::default()
        };
        assert!(persister.persist(forged, None).await.is_err());

        let from_the_worker = SessionState {
            current_prompt: Some(filled(Some("Basel"))),
            answers: vec![city("Zurich")],
            ..Default::default()
        };
        persister.persist(from_the_worker, None).await.unwrap();
        let state = load(&store, ID, &KEY).await.unwrap().state.unwrap();
        assert_eq!(state.answers, [city("Basel"), city("Bern")]);
    }

    /// A form is filled in only from the answers of its fields' keys.
    #[test]
    fn a_form_is_filled_from_the_answers_alone() {
        let kept = [city("Bern")];
        assert!(filled_from(&Some(filled(None)), &[]));
        assert!(filled_from(&Some(filled(Some("Bern"))), &kept));
        assert!(!filled_from(&Some(filled(Some("Basel"))), &kept));
        let elsewhere = [Answer {
            key: "town".into(),
            value: session_types::FieldValue::Text("Bern".into()),
        }];
        assert!(!filled_from(&Some(filled(Some("Bern"))), &elsewhere));
        assert!(filled_from(&None, &[]));
    }
}
