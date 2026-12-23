//! The session store over a leg to a store in memory, the test playing the host:
//! what the volume holds is what the test reads, changes and moves.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use enclavid_boundary::reason;
use session_types::{SessionMetadata, SessionState};
use storage_rpc::{DisclosureOp, MediaOp, MetadataOp, Settle, StateOp};

use super::*;
use crate::memory::Disk;

const KEY: [u8; 32] = [7; 32];
const DATA_KEY: [u8; 32] = [9; 32];
/// When the sessions a test creates are dropped: far past any test's run.
const UNTIL: u64 = 4_000_000_000;

async fn store_on(disk: &Arc<Disk>, key: [u8; 32]) -> SessionStore {
    SessionStore::new(disk.connect().await, key)
}

fn metadata(policy_ref: &str) -> SessionMetadata {
    SessionMetadata {
        policy_ref: policy_ref.into(),
        ..SessionMetadata::default()
    }
}

/// The ops `fields` make for `id`, answered for a test.
fn ops(
    store: &SessionStore,
    id: &str,
    fields: &[&dyn WriteField],
) -> Exposed<Ops<Storage>, (), Storage> {
    store
        .seal(id, fields)
        .unwrap()
        .vouch(reason!(Covert::Bounded, bits(0 per write), "test fixture"))
}

fn set_metadata(md: &SessionMetadata) -> SetMetadata<'_> {
    SetMetadata(
        Storage::expose_builder::<MetadataOp, _>(md)
            .vouch(reason!(Covert::NotChosen, "test fixture")),
    )
}

/// `state`, to be written beside the metadata `beside`.
fn set_state(state: &SessionState, beside: &SessionMetadata) -> SetState<'static> {
    SetState {
        state: Storage::expose_builder::<StateOp, _>(state)
            .vouch_with(Covert::Transformed, encode_padded)
            .unwrap(),
        data_key: &DATA_KEY,
        binding: StateBinding::of(beside),
    }
}

fn set_media(hash: [u8; 32], frame: &[u8]) -> SetMedia<'static> {
    SetMedia {
        blob_hash: hash,
        bytes: Storage::expose_builder::<MediaOp, _>(frame.to_vec())
            .vouch(reason!(Covert::AlreadyHeld, "test fixture")),
        data_key: &DATA_KEY,
    }
}

fn state_at(step: &[u8]) -> SessionState {
    SessionState {
        state: step.to_vec(),
        ..SessionState::default()
    }
}

async fn create(store: &SessionStore, id: &str, md: &SessionMetadata) -> u64 {
    let set = set_metadata(md);
    store
        .create(UNTIL, ops(store, id, &[&set]))
        .await
        .unwrap()
        .trust(reason!(Replay::Harmless, "test fixture"))
        .into_inner()
}

/// Write `fields` to `id` at `version`; the version it leaves.
async fn write(store: &SessionStore, id: &str, version: u64, fields: &[&dyn WriteField]) -> u64 {
    store
        .write(Some(version), ops(store, id, fields))
        .await
        .unwrap()
        .trust(reason!(Replay::Harmless, "test fixture"))
        .into_inner()
}

async fn read_metadata(
    store: &SessionStore,
    id: &str,
) -> Result<Option<SessionMetadata>, StoreError> {
    let ((md,), _version) = store.read(id, (Metadata,)).await?;
    Ok(md
        .trust(reason!(AuthZ::Matched, "test fixture"))
        .trust(reason!(Replay::Harmless, "test fixture"))
        .into_inner())
}

/// The state of `id`, opened beside its metadata as api opens it.
async fn read_state(store: &SessionStore, id: &str) -> Result<Option<SessionState>, StoreError> {
    let ((md, sealed), _version) = store.read(id, (Metadata, SealedState)).await?;
    let md = md
        .trust(reason!(AuthZ::Matched, "test fixture"))
        .trust(reason!(Replay::Harmless, "test fixture"))
        .into_inner()
        .expect("the session exists");
    Ok(store
        .open_state(id, sealed, &md, &DATA_KEY)?
        .trust(reason!(Replay::Harmless, "test fixture"))
        .into_inner())
}

/// A record is kept under a keyed digest of its session id: the same for every
/// call of one session, another for another session, and another again under
/// another key — never the id.
#[tokio::test]
async fn a_record_is_named_by_a_keyed_digest_of_its_id() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    create(&store, "ses_a", &metadata("a")).await;

    let names: Vec<RecordName> = disk.records.lock().unwrap().keys().copied().collect();
    assert_eq!(names, [store.record("ses_a").into_inner()]);
    assert_ne!(names[0].0[..5], *b"ses_a");
    assert_ne!(store.record("ses_b").into_inner(), names[0]);
    let other_key = store_on(&disk, [8; 32]).await;
    assert_ne!(other_key.record("ses_a").into_inner(), names[0]);
}

/// Whatever a session writes — metadata, state, media, a disclosure — nothing
/// the volume holds carries its id: not a record's name, not a field, not a
/// media blob's name.
#[tokio::test]
async fn no_session_id_reaches_the_volume() {
    let id = "ses_0123456789abcdefghij";
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let version = create(&store, id, &metadata("a")).await;

    let md = metadata("b");
    let set = set_metadata(&md);
    let state = set_state(&SessionState::default(), &md);
    let media = set_media([3; 32], b"a frame");
    let disclosure = AppendDisclosure(
        Storage::expose_builder::<DisclosureOp, _>(b"sealed to the consumer".to_vec())
            .vouch(reason!(AuthN::Indifferent, "test fixture"))
            .vouch(reason!(AuthZ::Matched, "test fixture"))
            .vouch_with(Covert::NotChosen, |bytes| Ok::<_, ()>(DisclosureOp(bytes)))
            .unwrap()
            .build(),
    );
    write(&store, id, version, &[&set, &state, &media, &disclosure]).await;

    let records = disk.records.lock().unwrap();
    let mut held: Vec<Vec<u8>> = Vec::new();
    for (name, record) in records.iter() {
        held.push(name.0.to_vec());
        held.extend(record.metadata.clone());
        held.extend(record.state.clone());
        held.extend(record.disclosures.iter().cloned());
        for (name, value) in &record.media {
            held.push(name.0.to_vec());
            held.push(value.clone());
        }
    }
    assert!(held.len() >= 6, "every field reached the volume");
    for bytes in &held {
        assert!(
            !bytes.windows(id.len()).any(|w| w == id.as_bytes()),
            "a session id on the volume"
        );
    }
}

/// What a session wrote reads back opened, field by field, at the version its
/// last write returned.
#[tokio::test]
async fn fields_round_trip_over_the_leg() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let md = metadata("a");
    let created = create(&store, "ses_a", &md).await;

    let state = state_at(b"step 3");
    let written = write(&store, "ses_a", created, &[&set_state(&state, &md)]).await;
    assert_eq!(written, created + 1);

    assert_eq!(read_metadata(&store, "ses_a").await.unwrap(), Some(md));
    assert_eq!(read_state(&store, "ses_a").await.unwrap(), Some(state));
    let (_, version) = store.read("ses_a", (Metadata,)).await.unwrap();
    assert_eq!(
        version
            .trust(reason!(Replay::Harmless, "test fixture"))
            .into_inner(),
        written
    );

    let (_, absent) = store.read("ses_none", (Metadata,)).await.unwrap();
    assert_eq!(
        absent
            .trust(reason!(Replay::Harmless, "test fixture"))
            .into_inner(),
        0
    );
}

/// A record the host files under another session's name does not open there:
/// each is sealed to its own session.
#[tokio::test]
async fn a_record_moved_to_another_session_does_not_open() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    create(&store, "ses_a", &metadata("a")).await;
    create(&store, "ses_b", &metadata("b")).await;

    {
        let mut records = disk.records.lock().unwrap();
        let a = records[&store.record("ses_a").into_inner()].clone();
        records.insert(store.record("ses_b").into_inner(), a);
    }
    assert!(matches!(
        read_metadata(&store, "ses_b").await,
        Err(StoreError::Crypto(_))
    ));
    assert_eq!(
        read_metadata(&store, "ses_a").await.unwrap(),
        Some(metadata("a"))
    );
}

/// A state the host puts back from before a newer disclosure does not open: it
/// was sealed beside other metadata than the record's. So an applicant whose old
/// state comes back cannot carry on beside someone else's disclosures.
#[tokio::test]
async fn a_state_opens_only_beside_the_metadata_it_was_sealed_with() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let before = metadata("a");
    let version = create(&store, "ses_a", &before).await;
    let version = write(
        &store,
        "ses_a",
        version,
        &[&set_state(&state_at(b"old"), &before)],
    )
    .await;
    let record = store.record("ses_a").into_inner();
    let old = disk.records.lock().unwrap()[&record].state.clone();

    let mut after = before.clone();
    after.disclosure_entry_hashes.push([5; 32]);
    write(
        &store,
        "ses_a",
        version,
        &[&set_metadata(&after), &set_state(&state_at(b"new"), &after)],
    )
    .await;
    assert_eq!(
        read_state(&store, "ses_a").await.unwrap(),
        Some(state_at(b"new"))
    );

    disk.records.lock().unwrap().get_mut(&record).unwrap().state = old;
    assert!(matches!(
        read_state(&store, "ses_a").await,
        Err(StoreError::Crypto(_))
    ));
}

/// A state missing beside metadata that records an applicant's data was removed
/// by whoever holds the volume, and is refused; missing beside metadata that
/// records none, the session is unclaimed.
#[tokio::test]
async fn a_missing_state_is_believed_only_beside_no_applicant_data() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let fresh = metadata("a");
    let version = create(&store, "ses_a", &fresh).await;
    assert_eq!(read_state(&store, "ses_a").await.unwrap(), None);

    let mut captured = fresh.clone();
    captured.captured_media.push(vec![3; 32]);
    write(
        &store,
        "ses_a",
        version,
        &[
            &set_metadata(&captured),
            &set_state(&state_at(b"s"), &captured),
        ],
    )
    .await;
    let record = store.record("ses_a").into_inner();
    disk.records.lock().unwrap().get_mut(&record).unwrap().state = None;
    assert!(matches!(
        read_state(&store, "ses_a").await,
        Err(StoreError::Crypto(_))
    ));
}

/// Each field is sealed to itself: a state the host puts in the metadata's place
/// does not open as metadata.
#[tokio::test]
async fn a_state_does_not_open_as_metadata() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let md = metadata("a");
    let version = create(&store, "ses_a", &md).await;
    write(
        &store,
        "ses_a",
        version,
        &[&set_state(&state_at(b"s"), &md)],
    )
    .await;

    {
        let mut records = disk.records.lock().unwrap();
        let record = records
            .get_mut(&store.record("ses_a").into_inner())
            .unwrap();
        record.metadata = record.state.clone();
    }
    assert!(matches!(
        read_metadata(&store, "ses_a").await,
        Err(StoreError::Crypto(_))
    ));
}

/// A reply with fewer slots than the read asked for is refused, never read.
#[tokio::test]
async fn a_reply_short_of_its_slots_is_refused() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    create(&store, "ses_a", &metadata("a")).await;

    disk.short_reads.store(true, Ordering::Relaxed);
    assert!(matches!(
        read_metadata(&store, "ses_a").await,
        Err(StoreError::Transport(_))
    ));
}

/// A write at a version the record has moved past is refused, and so is a
/// create for a session that exists; nothing either carried is kept.
#[tokio::test]
async fn a_write_at_another_version_is_refused() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let version = create(&store, "ses_a", &metadata("a")).await;

    let md = metadata("b");
    let set = set_metadata(&md);
    assert!(matches!(
        store
            .write(Some(version + 1), ops(&store, "ses_a", &[&set]))
            .await,
        Err(StoreError::VersionMismatch)
    ));
    assert!(matches!(
        store.create(UNTIL, ops(&store, "ses_a", &[&set])).await,
        Err(StoreError::VersionMismatch)
    ));
    assert_eq!(
        read_metadata(&store, "ses_a").await.unwrap(),
        Some(metadata("a"))
    );
}

/// A create keeps the deadline it names, and a write after it leaves that
/// deadline where it is.
#[tokio::test]
async fn a_create_names_the_deadline_and_no_write_moves_it() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let version = create(&store, "ses_a", &metadata("a")).await;
    let deadline =
        || disk.records.lock().unwrap()[&store.record("ses_a").into_inner()].deadline_unix_secs;
    assert_eq!(deadline(), Some(UNTIL));

    let md = metadata("b");
    write(&store, "ses_a", version, &[&set_metadata(&md)]).await;
    assert_eq!(deadline(), Some(UNTIL));
}

/// A capture reads back opened by its content hash, kept under a name that is
/// not the hash; under another session's name it does not open.
#[tokio::test]
async fn media_round_trips_under_a_name_that_is_not_its_hash() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let version = create(&store, "ses_a", &metadata("a")).await;

    let hash = [3; 32];
    write(&store, "ses_a", version, &[&set_media(hash, b"a frame")]).await;

    let keys = DataKeys::of(&[DATA_KEY]);
    let loaded = store
        .load_media("ses_a", &hash, &keys)
        .await
        .unwrap()
        .trust(reason!(Replay::Idempotent, "test fixture"))
        .into_inner();
    assert_eq!(loaded.as_deref(), Some(&b"a frame"[..]));
    let missing = store
        .load_media("ses_a", &[4; 32], &keys)
        .await
        .unwrap()
        .trust(reason!(Replay::Idempotent, "test fixture"))
        .into_inner();
    assert_eq!(missing, None);

    {
        let mut records = disk.records.lock().unwrap();
        let a = records[&store.record("ses_a").into_inner()].clone();
        assert!(a.media.keys().all(|name| name.0 != hash));
        records.insert(store.record("ses_b").into_inner(), a);
    }
    let moved = store
        .load_media("ses_b", &hash, &keys)
        .await
        .unwrap()
        .trust(reason!(Replay::Idempotent, "test fixture"))
        .into_inner();
    assert_eq!(moved, None, "another session names its media otherwise");
}

/// A capture sealed before a take opens with the keys after it; one sealed
/// after a take does not open with the keys from before it.
#[tokio::test]
async fn media_opens_for_whoever_held_the_key_it_was_sealed_under() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let version = create(&store, "ses_a", &metadata("a")).await;
    const LATER: [u8; 32] = [10; 32];

    let before = [3; 32];
    let version = write(&store, "ses_a", version, &[&set_media(before, b"before")]).await;
    let after = [4; 32];
    let set_after = SetMedia {
        blob_hash: after,
        bytes: Storage::expose_builder::<MediaOp, _>(b"after".to_vec())
            .vouch(reason!(Covert::AlreadyHeld, "test fixture")),
        data_key: &LATER,
    };
    write(&store, "ses_a", version, &[&set_after]).await;

    let load = |hash: [u8; 32], keys: DataKeys| {
        let store = &store;
        async move {
            store.load_media("ses_a", &hash, &keys).await.map(|m| {
                m.trust(reason!(Replay::Idempotent, "test fixture"))
                    .into_inner()
            })
        }
    };
    let taker = || DataKeys::of(&[DATA_KEY, LATER]);
    assert_eq!(
        load(before, taker()).await.unwrap().as_deref(),
        Some(&b"before"[..])
    );
    assert_eq!(
        load(after, taker()).await.unwrap().as_deref(),
        Some(&b"after"[..])
    );
    assert!(matches!(
        load(after, DataKeys::of(&[DATA_KEY])).await,
        Err(StoreError::Crypto(_))
    ));
}

/// A state is bound to the lock beside it: beside another lock — a hand-over it
/// was not written with — it does not open.
#[tokio::test]
async fn a_state_opens_only_beside_the_lock_it_was_written_with() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let mut md = metadata("a");
    md.data_key_lock = Some(vec![1; 60]);
    let version = create(&store, "ses_a", &md).await;
    let version = write(
        &store,
        "ses_a",
        version,
        &[&set_state(&state_at(b"one"), &md)],
    )
    .await;
    assert_eq!(
        read_state(&store, "ses_a").await.unwrap(),
        Some(state_at(b"one"))
    );

    let mut handed = md.clone();
    handed.data_key_lock = Some(vec![2; 60]);
    write(&store, "ses_a", version, &[&set_metadata(&handed)]).await;
    assert!(matches!(
        read_state(&store, "ses_a").await,
        Err(StoreError::Crypto(_))
    ));
}

/// A hand-over opens on this side, for its own session, to the key and the time
/// it was sealed with; for another session, or under another master, it does
/// not open.
#[tokio::test]
async fn a_handoff_opens_only_here_and_for_its_session() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let sealed = store
        .seal_handoff(
            "ses_a",
            &Handoff {
                key: SecretBox::new(Box::new(vec![1; 32])),
                lock: [5; 32],
                until_unix_secs: 1_000,
            },
        )
        .unwrap();
    let opened = store.open_handoff("ses_a", &sealed).unwrap();
    assert_eq!(opened.key.expose_secret().as_slice(), &[1; 32]);
    assert_eq!(opened.lock, [5; 32]);
    assert_eq!(opened.until_unix_secs, 1_000);
    assert!(matches!(
        store.open_handoff("ses_b", &sealed),
        Err(StoreError::Crypto(_))
    ));
    let elsewhere = store_on(&disk, [8; 32]).await;
    assert!(matches!(
        elsewhere.open_handoff("ses_a", &sealed),
        Err(StoreError::Crypto(_))
    ));
}

/// The notice of a session, due at once, carrying `value`.
fn add_notice(value: &[u8]) -> AddNotice {
    AddNotice {
        due: Storage::expose(storage_rpc::NoticeDue(0))
            .vouch(reason!(AuthN::Indifferent, "test fixture"))
            .vouch(reason!(AuthZ::NoSecret, "test fixture"))
            .vouch(reason!(Covert::AlreadyHeld, "test fixture")),
        value: Storage::expose_builder::<storage_rpc::NoticeOp, _>(value.to_vec())
            .vouch(reason!(Covert::NotChosen, "test fixture")),
    }
}

/// The notices due, each held a minute, as the store hands them over opened.
async fn take(store: &SessionStore) -> Vec<TakenNotice> {
    store
        .take_notices(8, std::time::Duration::from_secs(60))
        .await
        .unwrap()
        .notices
        .into_iter()
        .map(|t| {
            t.trust(reason!(AuthZ::NoPrincipal, "test fixture"))
                .trust(reason!(Replay::Harmless, "test fixture"))
                .into_inner()
        })
        .collect()
}

/// When the store says the next notice is due.
async fn next_due(store: &SessionStore) -> Option<u64> {
    let take = store
        .take_notices(0, std::time::Duration::from_secs(60))
        .await
        .unwrap();
    let storage_rpc::NextDue(next) = take
        .next_due
        .trust(reason!(AuthN::Indifferent, "test fixture"))
        .trust(reason!(Replay::Harmless, "test fixture"))
        .into_inner();
    next
}

/// A session with a notice of `value`, written beside its metadata.
async fn noted(store: &SessionStore, id: &str, value: &[u8]) {
    let md = metadata(id);
    let version = create(store, id, &md).await;
    let (set, notice) = (set_metadata(&md), add_notice(value));
    write(store, id, version, &[&set, &notice]).await;
}

/// A notice rides the write it is added with, is kept sealed, opens when it is
/// taken, is held for the take, and is gone once settled done. Added again, it
/// takes the place of the first: one notice a session.
#[tokio::test]
async fn a_notice_rides_its_write_and_opens_when_taken() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    noted(&store, "ses_a", b"ended").await;

    let kept: Vec<Vec<u8>> = disk
        .notices
        .lock()
        .unwrap()
        .values()
        .map(|n| n.value.clone())
        .collect();
    assert_eq!(kept.len(), 1);
    assert!(!kept[0].windows(5).any(|w| w == b"ended"), "kept sealed");

    assert_eq!(next_due(&store).await, Some(0));
    let taken = take(&store).await;
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].value, b"ended");
    assert!(take(&store).await.is_empty(), "held for the take");

    store
        .settle_notice(&taken[0].handle, Settle::Again { due_unix_secs: 0 })
        .await
        .unwrap();
    assert_eq!(take(&store).await.len(), 1, "due again");
    store
        .settle_notice(&taken[0].handle, Settle::Done)
        .await
        .unwrap();
    assert!(disk.notices.lock().unwrap().is_empty());
    assert_eq!(next_due(&store).await, None);

    let md = metadata("ses_a");
    let version = read_version(&store, "ses_a").await;
    let (set, again) = (set_metadata(&md), add_notice(b"again"));
    write(&store, "ses_a", version, &[&set, &again]).await;
    let (set, last) = (set_metadata(&md), add_notice(b"last"));
    write(&store, "ses_a", version + 1, &[&set, &last]).await;
    let taken = take(&store).await;
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].value, b"last");
}

/// A notice that does not open under the name it is kept under — moved there
/// from another, or sealed under another key — is dropped as it is found, never
/// handed over.
#[tokio::test]
async fn a_notice_that_does_not_open_is_dropped() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    noted(&store, "ses_a", b"a").await;
    noted(&store, "ses_b", b"b").await;
    {
        let mut notices = disk.notices.lock().unwrap();
        let names: Vec<_> = notices.keys().copied().collect();
        let first = notices[&names[0]].value.clone();
        let second = std::mem::replace(&mut notices.get_mut(&names[1]).unwrap().value, first);
        notices.get_mut(&names[0]).unwrap().value = second;
    }
    assert!(take(&store).await.is_empty());
    assert!(disk.notices.lock().unwrap().is_empty(), "dropped as found");

    noted(&store, "ses_c", b"c").await;
    let elsewhere = store_on(&disk, [8; 32]).await;
    assert!(take(&elsewhere).await.is_empty());
    assert!(disk.notices.lock().unwrap().is_empty());
}

/// A write that adds a notice wakes whoever waits for one, through any clone
/// of the store, and once is enough however many were written meanwhile; a
/// write without one wakes nobody.
#[tokio::test]
async fn a_write_that_adds_a_notice_wakes_its_taker() {
    let disk = Arc::new(Disk::default());
    let store = store_on(&disk, KEY).await;
    let taker = store.clone();
    let woken =
        || tokio::time::timeout(std::time::Duration::from_millis(50), taker.notice_written());

    let md = metadata("ses_a");
    create(&store, "ses_a", &md).await;
    assert!(woken().await.is_err(), "no notice, nobody woken");

    noted(&store, "ses_b", b"b").await;
    noted(&store, "ses_c", b"c").await;
    assert!(woken().await.is_ok());
    assert!(woken().await.is_err(), "once for both");
}

/// The record's version, as a read returns it.
async fn read_version(store: &SessionStore, id: &str) -> u64 {
    let ((_md,), version) = store.read(id, (Metadata,)).await.unwrap();
    version
        .trust(reason!(Replay::Harmless, "test fixture"))
        .into_inner()
}
