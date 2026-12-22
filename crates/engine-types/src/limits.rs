//! Engine-side resource and validation limits — the numeric caps of
//! the policy execution layer that are terms of the trust contract.
//!
//! **These are compile-time constants by design.** Together they
//! form the engine's slice of the TEE trust contract: a consumer
//! attesting an enclave hash is implicitly attesting these values
//! too. Loading any of them from env / config / runtime input
//! would let an untrusted host:
//!
//!   * Open covert host→policy channels (a policy can measure a cap
//!     it runs against; one the host varies is side-channel
//!     bandwidth).
//!   * Selectively DoS user classes by tuning caps per-session
//!     based on out-of-band signals (IP, headers, ...).
//!   * Break the "PCR = behavior" attestation contract — the
//!     measured code says one thing, the running instance does
//!     another.
//!
//! Changing a value here changes the trust contract. Bump the
//! image, re-attest, communicate to consumers.
//!
//! The round's memory max and its fuel are not here. They are settings
//! the host gives the execution worker at launch
//! (`engine_executor::admission`, `engine_executor::DEFAULT_ROUND_FUEL`),
//! outside the measurement: how much the service gives a round.
//!
//! What that leaves the host is a threshold of its own choosing. It can
//! run workers of one image with different values and pick which one a
//! session reaches, so it learns whether a round — an honest policy's
//! too — needs more than it chose: one bit per round, and only when the
//! round fails. A threshold in the build would leave that bit too, only
//! at a value the host did not pick. Accepted: the host already times
//! every round it carries, the bit bounds how much a round did rather
//! than what it was about, and a round it makes fail is availability,
//! which the host has anyway.
//!
//! Nor is the cap on the policy's `state`, which the host sets on api and
//! on every execution worker (`state-max-bytes`): how much the service lets
//! a policy keep. It leaves the host the same bit, but a state's size can be
//! about what the round was about — a policy that keeps what it read off a
//! document keeps more for one country than for another — so a cap the host
//! set low would sort sessions by their content. The host may therefore only
//! raise it, from [`STATE_MAX_FLOOR_BYTES`], which is all a consumer can
//! count on. What meets the threshold is the whole encoded `SessionState` —
//! the state, the screen and when it was started — against the frame the cap
//! gives: a session whose encoding fits the floor's frame meets no threshold
//! the host chose, while one past it, which only a raised cap admits, is open
//! to the bit on every request that frames it, again between rounds.
//!
//! For HTTP / multipart / external-input size caps see the api
//! crate's `limits` module — same review discipline applies, but
//! those live at the IO boundary and are reviewed alongside the
//! HTTP routes that enforce them.

// ----- Round resource caps -----

/// The least cap the host may set on the policy's opaque `state` blob
/// (`state-max-bytes`), and the cap where it sets none. `Executor::run` (in
/// `engine-executor`) holds each `handle` round's state to the cap it is
/// given: a larger blob traps the round.
///
/// The engine's data-minimization ceiling. A well-behaved policy keeps only
/// derived results in `state`: captures stay in the host's store, and a policy
/// keeps a capture's hash to open it again in a later round, never its pixels.
/// The cap is the backstop for the malicious or buggy case, sized to still
/// allow one legitimate heavy use the store does NOT cover: a large artifact
/// the policy derived itself and keeps across rounds — a stitched or
/// re-encoded image — which can run to about a megabyte. It still blocks bulk
/// media (a stack of raw frames in the blob), which is tens of megabytes and
/// up. Lighter state — step bookkeeping, hashes, MRZ text, face embeddings,
/// screening verdicts — is a rounding error against it.
///
/// The size channel this blob would otherwise feed is closed by padding, not
/// bounded here: every encoded `SessionState` is padded to the frame its cap
/// gives (`session_types::state_frame`) at both places the host can count
/// bytes — the seal boundary, and the api↔execution-worker hop, where
/// `engine_rpc::Padded` frames the same value in both directions. So a cap
/// costs its frame on every write and every round, however little the policy
/// keeps. How high the host may set it is what its legs carry beside the
/// largest captures (`leg-item-bytes`), checked as each role boots.
pub const STATE_MAX_FLOOR_BYTES: usize = 1024 * 1024;

// ----- The consumer's props, as they arrive on the execute hop -----
//
// The props are the JSON value the consumer gave the session — capped by api at
// `enclavid_api::limits::MAX_PROPS_SIZE`, 1 KiB, the bulk-matching defence. The
// execution-worker reads them as the type the policy declares when the session
// is prepared, and writes them as WAVE, which api keeps and hands every round.
// The WAVE grows with the type as well as with the JSON — `some(…)` around every
// optional value given, a float spelled out in full, which `1e-300` is three
// hundred digits of — so nothing but this bound holds it: a reading past it is
// refused as too long.
//
// The WAVE's length is the type's and the props' own, and the host would count
// it on every hop and every write it crossed, so it crosses and rests in a frame
// of this size: `engine_rpc::RoundProps` on the round's hop,
// `session_types::PREPARED_FRAME` in the sealed metadata. Hence a small bound —
// past what 1 KiB of JSON comes to for any but a contrived type.
//
// The worker holds both to it because it cannot see api's checks and must not
// assume its caller is api: it accepts any attested guest, so "api already
// capped it" is a statement about a peer it cannot identify.

/// Maximum bytes of the props on the execute hop: the JSON a preparation reads,
/// and the WAVE a round is handed.
pub const MAX_PROPS_BYTES: usize = 8 * 1024;

// ----- text-ref validation -----

/// Per-prompt cap on consented fields. Trapping over this is
/// pre-emptive defence against a policy that tries to make the
/// consent screen visually overwhelming (user fatigue → reflexive
/// Allow). 20 lines on a phone is already a lot to read.
pub const MAX_CONSENT_FIELDS: usize = 20;

/// Per-field cap on `display-field.value` byte length. Generous
/// enough for legitimate free-form data — multi-segment international
/// addresses, long legal-entity names, multi-line composite IDs —
/// across all UTF-8 scripts (4096 bytes ≈ 4000 ASCII chars / ~2000
/// Cyrillic / ~1300 CJK). The consent UI handles values past its
/// own visible-region threshold by collapsing with an explicit
/// "Show full" toggle, so the user can always inspect the entire
/// value before consenting. Anything beyond this byte cap is still
/// a policy bug or covert-channel attempt — the cap is the hard
/// outer ceiling, the UI is the in-band UX boundary.
pub const MAX_VALUE_LENGTH: usize = 4096;

/// Soft cap on a sanitised `translation.value` (in characters,
/// not bytes — UTF-8 safe). Labels are well under, consent reasons
/// usually fit. Values longer than this get truncated rather than
/// rejected; [`MAX_TEXT_VALUE_HARD_BYTES`] is the rejection threshold.
pub const MAX_TEXT_VALUE_SOFT_CHARS: usize = 1000;

// ----- The capture -----

/// The most guides one video may show, and so the most frame ranges its
/// capture carries.
pub const MAX_VIDEO_GUIDES: usize = 16;

// ----- The prompts and the forms -----
//
// Every prompt, and every field of a form, is made in the policy's `init` and
// held by the host outside the round's fuel and memory. The caps past the first
// make a runaway `init` a clean trap.

/// The most prompts one round's `init` makes, so which one `handle` renders
/// tells at most 6 bits: the 65th traps.
pub const MAX_ROUND_PROMPTS: usize = 64;

/// The most fields one round's `init` makes, across its forms.
pub const MAX_ROUND_FIELDS: usize = 256;

/// The most field errors one round's `init` makes, across its forms.
pub const MAX_ROUND_FIELD_ERRORS: usize = 64;

/// The most fields one form shows.
pub const MAX_FORM_FIELDS: usize = 32;

/// The most field errors `init` makes for one form: which of them `handle`
/// shows is all it picks, so they tell at most 32 bits of the form's render.
pub const MAX_FORM_FIELD_ERRORS: usize = 32;

/// The most actions one form has: the buttons under its fields.
pub const MAX_FORM_ACTIONS: usize = 4;

/// The most options one radio group, checkbox group or dropdown has: the
/// world's countries, with room to spare.
pub const MAX_FIELD_OPTIONS: usize = 300;

/// The longest key a field or an action has, and the longest value an option
/// gives, in bytes.
pub const MAX_FORM_KEY_BYTES: usize = 64;

/// The most characters a text input or an email input takes.
pub const TEXT_INPUT_MAX_CHARS: u32 = 256;

/// The most characters a textarea takes.
pub const TEXTAREA_MAX_CHARS: u32 = 4096;

/// The most bytes the session's stored answers come to, encoded. They sit in
/// the session's sealed record, in the headroom of its frame beside the
/// prompt.
pub const MAX_ANSWERS_BYTES: usize = 128 * 1024;

// ----- The decoding of a capture -----
//
// A photo or a video is decoded in a process of its own beside the round, one
// a capture, in the round's memory group: these bound what one holds and how
// many a round starts, so a capture of the applicant's — anything the page
// chose to send — costs the round no more than they allow.

/// The most captures one round decodes, each in a process of its own: its
/// descriptors, the capture's bytes and what its decoder holds. A round opens
/// its own capture and those of earlier rounds it reopens by their hashes — a
/// document's sides and a selfie, say — so this counts both.
pub const MAX_MEDIA_DECODES: usize = 16;

/// The most frames of a video a decode reads: a minute at 15 a second. Past
/// them the video ends.
pub const MAX_VIDEO_FRAMES: u32 = 900;

/// How long one ask of a decoding process may take, in seconds. Past it the
/// capture is undecoded from there on, and the round goes on rather than
/// waiting out its own deadline: a process that has not answered by now is one
/// the applicant's bytes have stalled. Measured, the longest a decode took of
/// a capture at the bounds was under two seconds.
pub const MEDIA_ASK_SECS: u64 = 30;

// ----- The capture guide -----

/// The narrowest width:height a `rect` capture guide is drawn at. The
/// frame's width is fixed on screen and its height follows from the
/// aspect, so below this a frame on a phone held upright runs past the
/// screen. A portrait ID-1 card is 0.63, a portrait A4 page 0.707.
pub const GUIDE_ASPECT_MIN: f32 = 0.5;

/// The widest width:height a `rect` capture guide is drawn at. Past it the
/// frame is a strip no document fills; a TD3 passport page is 1.42, an
/// ID-1 card 1.586.
pub const GUIDE_ASPECT_MAX: f32 = 2.0;

/// The narrowest an `oval` guide is drawn, as a fraction of the frame's
/// shorter side.
pub const GUIDE_OVAL_WIDTH_MIN: f32 = 0.1;

/// The widest an `oval` guide is drawn, as a fraction of the frame's shorter
/// side: at it, the oval's height — its width over [`GUIDE_OVAL_ASPECT`] —
/// still fits that side.
pub const GUIDE_OVAL_WIDTH_MAX: f32 = 0.6;

/// The width over the height of an `oval` guide, and of the oval the page
/// draws for a `face`: one to the golden ratio, the proportion of a face.
/// Served to components as `constants.oval-aspect`.
pub const GUIDE_OVAL_ASPECT: f32 = 1.0 / 1.618;

// The widest oval's height still fits the frame's shorter side.
const _: () = assert!(GUIDE_OVAL_WIDTH_MAX / GUIDE_OVAL_ASPECT <= 1.0);

/// The smallest a `face` guide asks the face to be, as a fraction of the
/// frame's shorter side. The page's detector, reading the whole frame at
/// 128 pixels, loses a face at about 0.18 of it.
pub const GUIDE_FACE_WIDTH_MIN: f32 = 0.25;

/// The largest a `face` guide asks the face to be: an `oval`'s widest, since
/// the page draws one for it.
pub const GUIDE_FACE_WIDTH_MAX: f32 = GUIDE_OVAL_WIDTH_MAX;

/// The longest a video's guide may ask to be held, in milliseconds.
pub const GUIDE_HOLD_MS_MAX: u16 = 5000;

/// The longest break in a guide's hold the page may be asked to forgive, in
/// milliseconds: a face gone for longer is no longer a slip.
pub const GUIDE_GRACE_MS_MAX: u16 = 1000;

/// The furthest a `head-turn` guide may ask the head to turn, in degrees
/// either way: past it the face is in profile.
pub const GUIDE_HEAD_TURN_DEGREES_MAX: i8 = 45;

/// The shortest a `face-flashes` guide shows each colour, in milliseconds: two
/// flashes a second at most, under the three past which flashing may bring on
/// a seizure (WCAG 2.3.1), and four of the page's frames to each.
pub const GUIDE_FLASH_MS_MIN: u16 = 250;

/// The longest a `face-flashes` guide shows each colour, in milliseconds: in a
/// longer flash the camera's white balance and exposure even the colour out of
/// the reflection.
pub const GUIDE_FLASH_MS_MAX: u16 = 1000;

/// The most colours one `face-flashes` guide may show.
pub const MAX_FLASH_COLORS: usize = 16;

// ----- The consumer's embedded catalogs, as a whole -----

/// The most embedded-section bytes one composition may carry: every
/// `enclavid:embedded.*.v1` section — disclosure-fields, i18n — of the
/// policy and of every plugin it pins, at every nesting depth, summed as raw
/// bytes. Past it the compile is refused before any section is parsed, and no
/// bundle exists to be cached or installed.
///
/// The per-kind caps below bound what ONE component declares; the plugin set is
/// the consumer's to pin, so they bound no composition. This does, and what
/// holds a composition's catalogs downstream is sized from it: the metadata the
/// execute hop accepts (`engine_rpc::MAX_BUNDLE_META_BYTES`) and, through that,
/// what an execution-worker reserves for one install.
///
/// Here rather than in `enclavid-embedded`, which owns the per-component schema
/// and is shared with the CLI: a composition exists only in the fleet, and this
/// leaf is what both the compiler that holds the cap and the execute contract
/// that derives from it link.
///
/// 2 MiB: the largest catalog shipped today is under 3 KB, so this is hundreds
/// of times what a composition needs, while a decoded catalog of tiny keys —
/// tens of bytes each in a hash table — stays in the tens of MiB.
pub const MAX_EMBEDDED_SECTION_BYTES: u64 = 2 * 1024 * 1024;

/// The most models one composition imports: the functions of its slots'
/// `models`, summed over its artifacts. Each is a graph and at most one data
/// file the execution-worker holds an fd for in every composition it caches,
/// and a process of its own beside a round that runs it, so this bounds its
/// descriptors and processes as well as the compile's metadata.
pub const MAX_MODELS: usize = 16;

/// The longest model file — in practice a data file, the weights a graph points
/// into — a composition may name, in bytes: 1.5 GiB, which a blob of the
/// fleet's legs carries with room for the seal it is kept under.
pub const MAX_MODEL_FILE_BYTES: u64 = 3 * 512 * 1024 * 1024;

/// The most tensors a model's `run` takes, and the most it gives back: what
/// one message to the process a model runs in carries. A face detector of
/// three strides gives nine or twelve.
pub const MAX_RUN_TENSORS: usize = 64;

// ----- Schema-level caps re-exported from `enclavid-embedded` -----
//
// These are the wire-format limits that bound what a single source
// file can declare. They're owned by the schema crate and this leaf
// re-exports them here so callers continue using `limits::*` without
// reaching across crate paths. Single source of truth — bumps land in
// `enclavid-embedded::lib.rs`.
//
// Naming kept verbatim to avoid touching call sites; semantic
// meanings preserved from when they lived here directly:
//
//   * `MAX_LANGUAGE_LENGTH` — BCP-47-shaped `translation.language`
//     tag length cap (longest realistic tag is ~12 bytes,
//     `zh-Hant-HK`). Anything longer is a policy bug or covert
//     channel.
//   * `MAX_KEY_LENGTH` — `text-ref` identifier length cap. Blocks
//     unicode shenanigans on the registry cache index and bounds
//     per-entry memory.
//   * `MAX_TEXT_VALUE_HARD_BYTES` — hard cap on the raw byte length
//     of a `translation.value` before sanitisation. Refuses the
//     whole policy load if any single entry exceeds this. Second-
//     line guard behind the round's memory max, which bounds everything
//     the round's process holds; this caps per-entry size so a million
//     1-byte entries can't slip under the memory wire by spreading
//     the payload.
//   * `MAX_DECLARED_DISCLOSURE_FIELDS` / `MAX_DECLARED_LOCALIZED` —
//     per-kind cardinality caps on a single component's embedded
//     declarations. Split per kind because the covert-channel surfaces
//     aren't symmetric — see `enclavid-embedded::lib.rs` for the
//     per-kind rationale. The compile-time bound is the system-wide
//     trust contract; runtime transparency UI in api views surfaces the
//     actual declared counts to the user as a second-line defence.
//   * `MAX_LANGUAGES` — how many languages one component's texts come in.
pub use enclavid_embedded::{
    MAX_DECLARED_DISCLOSURE_FIELDS, MAX_DECLARED_LOCALIZED, MAX_KEY_LENGTH, MAX_LANGUAGE_LENGTH,
    MAX_LANGUAGES, MAX_TEXT_VALUE_HARD_BYTES,
};
