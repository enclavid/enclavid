//! API-side resource and validation limits — every numeric cap the
//! HTTP / multipart / external-input boundary enforces lives here.
//!
//! **These are compile-time constants by design.** Together with
//! [`engine_types::limits`] they form the enclave's full trust
//! contract: a consumer attesting the enclave hash is implicitly
//! attesting these values too. Routing them through env / config /
//! runtime input would let an untrusted host:
//!
//!   * Tune body limits per session to enable selective DoS or to
//!     reject specific user classes (see the host_state-side `limits`
//!     module for the same threat applied to fuel/memory).
//!   * Stretch the entropy of `session_id` down to brute-forceable.
//!   * Inflate `consumer_ref` so it becomes a covert data sink.
//!
//! Changing a value here changes the trust contract. Bump the
//! image, re-attest, communicate to consumers.

// ----- HTTP / multipart body caps -----

/// Body-limit applied to `/api/v1/sessions/{id}/input/{slot_id}` (multipart).
/// Headroom for the largest legitimate payload: one capture — a photo a few
/// hundred KB, a video of some seconds about a megabyte — plus multipart
/// overhead. Enforced via axum's `DefaultBodyLimit::max(...)` at the route
/// layer so handler logic stays free of byte arithmetic. Bounded from above
/// by the one remoc item the capture then travels in — see the wire
/// assertion below.
pub const APPLICANT_INPUT_BODY_LIMIT: usize = 12 * 1024 * 1024;

/// How long past a timed capture's limit what the page recorded may still be
/// arriving: the page sends a video only once its recording ends, and a
/// minute of one is some megabytes on a phone's connection. The capture must
/// be whole by then, whenever its request began.
pub const UPLOAD_GRACE_MS: u64 = 30_000;

/// The most bytes of a video capture's `guides` part: where the page saw each
/// of the prompt's guides held, as JSON pairs of frame indices — at most
/// [`engine_types::limits::MAX_VIDEO_GUIDES`] of them, a couple of dozen
/// bytes each.
pub const MAX_GUIDES_PART_BYTES: usize = 1024;

/// The most bytes of a form's `values` part: each field's answer by its key, as
/// JSON. Answers past it could not fit what a session keeps
/// ([`engine_types::limits::MAX_ANSWERS_BYTES`]), however they encode.
pub const MAX_FORM_VALUES_BYTES: usize = 4 * engine_types::limits::MAX_ANSWERS_BYTES;

/// The least a JSON response to the applicant's page about the session's
/// rounds weighs: a screen, a step moved on, a form's faults. Whitespace after
/// the document makes it up to here, or to its [`crate::dto::step`] past here,
/// so a body that fits says nothing of the answers and values it holds or of
/// the language it is in. A form with a list of every country fits in any
/// language; one with two lists, in all but the longest scripts.
pub const SCREEN_STEP_BYTES: usize = 32 * 1024;

/// The same for a session's status, one of a few labels.
pub const STATUS_STEP_BYTES: usize = 256;

// ----- The consumer's props -----

/// Hard cap on the props a consumer gives a session, measured as the
/// compact JSON value api keeps. Tight enough to prevent a malicious
/// consumer from smuggling a database of names in and extracting
/// match results — the architecture's bulk-matching defence.
pub const MAX_PROPS_SIZE: usize = 1024;

// ----- Session identifier shape -----

/// Random bytes drawn for a fresh `session_id`. 32 bytes = 256-bit
/// entropy. Architecture doc requires ≥ 128 bits to make session
/// guessing infeasible; this is comfortable headroom.
pub const SESSION_ID_RANDOM_BYTES: usize = 32;

/// Random bytes drawn for the `session_token` (per-session
/// bearer the consumer presents in `X-Session-Token` on read endpoints).
/// 32 bytes = 256-bit entropy — unguessable, and matches the
/// applicant_session_token width for symmetry.
pub const SESSION_TOKEN_BYTES: usize = 32;

/// Longest webhook URL a creation may give, in bytes: it is kept in the
/// session's metadata and sent with every attempt.
pub const MAX_WEBHOOK_URL_LEN: usize = 1024;

/// How long a webhook's signing key may be, in bytes, as Standard Webhooks
/// bounds the secrets it issues.
pub const WEBHOOK_SECRET_BYTES: std::ops::RangeInclusive<usize> = 24..=64;

/// Maximum length of the consumer-supplied `consumer_ref` field
/// (their per-session reconciliation tag, opaque to the TEE).
/// Bounds host storage growth and keeps wire frames small; UUIDs
/// and typical consumer identifiers fit comfortably.
pub const MAX_CONSUMER_REF_LEN: usize = 128;

/// Maximum byte length of the `Authorization` header value the TEE
/// is willing to forward as `registry_auth`. Typical Logto-issued
/// JWT access tokens land around 1–2 KB; 8 KB is comfortably above
/// realistic bearer sizes while still bounding session-metadata
/// growth in case a malicious consumer supplies a giant string.
/// Enforced at session-create time, before any persistence.
pub const MAX_REGISTRY_AUTH_LEN: usize = 8 * 1024;

/// Maximum number of plugins one session may pin. Each is a manifest fetched
/// before the session's first round and a layer pulled on a cold compile, so
/// this bounds what one session asks of the registries; real compositions
/// pin a handful. Enforced at session-create time, before any persistence.
pub const MAX_PLUGINS: usize = 32;

/// Maximum number of keys one session may give. Each is a seed kept in the
/// session's metadata, which the composition's encrypted layers are matched to;
/// a composition is sealed to a key or two of its consumer's, and one of each
/// vendor that seals its layers to a seed. Enforced at session-create time,
/// before any persistence.
pub const MAX_KEYS: usize = 8;

// ----- The derivations the worker's own bounds rest on -----
//
// The execution-worker enforces its own bounds on what arrives, because it
// accepts any attested guest and cannot assume its caller ran this crate. Those
// bounds were DERIVED from the caps above, and a derivation nobody checks drifts.
// This is where the check belongs: the only place both numbers are visible.
//
// The direction matters. The worker's bound must be the LOOSER one — if this side
// ever admits more than the worker will, the overrun stops being a 4xx the
// applicant can act on and becomes a failed round.
//
// Written as const assertions rather than tests: a trust-contract derivation that
// stopped holding should not compile, and both sides of every comparison are
// constants, so there is nothing to run.

const _: () = assert!(
    MAX_PROPS_SIZE <= engine_types::limits::MAX_PROPS_BYTES,
    "the props cap admits more bytes than the worker will accept"
);
const _: () = assert!(
    APPLICANT_INPUT_BODY_LIMIT <= session_types::MAX_MEDIA_BYTES,
    "a legal applicant body can exceed the media budget the worker will accept"
);

/// What a request carries besides the capture and the round's state frame: the
/// seal on the capture and on the state, the metadata written with them, CBOR
/// framing.
const WIRE_HEADROOM: usize = 1024 * 1024;

/// The most a round's write to the storage-CVM holds at its bounds: the largest
/// capture, this process's state frame, and what rides beside them.
///
/// The largest capture, with the state frame, travels as ONE remoc item twice: in
/// the run request to the execution-worker
/// (`engine_rpc::largest_run_request_bytes`), and in the round's write. An item
/// past the limit is refused, and remoc closes the channel it was refused on for
/// good — every later call on that leg fails until it is redialled. So a capture
/// api admits must fit beside the frame on every leg a round crosses, or the 413
/// the applicant should have had becomes a dropped leg: api boots only where its
/// own leg item holds both, and takes a leg only where its peer's does. Each
/// leg's door also measures every message before handing it over, since the
/// metadata a session has grown rides in a write too: one that would not fit
/// fails that session's round alone. Saturating, so no frame makes it small.
pub fn largest_write_bytes() -> usize {
    session_types::MAX_MEDIA_BYTES
        .saturating_add(session_types::state_frame())
        .saturating_add(WIRE_HEADROOM)
}

// At the floor's state cap the largest round fits the least a leg takes, remoc's
// own limit.
const _: () = assert!(
    session_types::MAX_MEDIA_BYTES
        + session_types::state_frame_for(engine_types::limits::STATE_MAX_FLOOR_BYTES)
        + WIRE_HEADROOM
        <= remoc::rch::DEFAULT_MAX_ITEM_SIZE,
    "the largest capture with the state frame no longer fits one remoc item"
);
