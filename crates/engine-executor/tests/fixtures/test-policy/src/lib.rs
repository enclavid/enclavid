//! Test policy — `init` makes the round's prompts, then the pure reducer
//! (`enclavid:policy/policy.handle`) picks among them.
//!
//! Drives a minimal KYC walk, composed with the `enclavid:well-known`
//! plugin:
//!
//!   start                       → render media(passport spec)
//!   media(passport capture)     → render media(selfie spec)
//!   media(selfie capture)       → disclose{...}
//!   consent-disclosure(true)    → finish(approved)
//!   consent-disclosure(false)   → finish(rejected)
//!
//! A video in the passport's place is the probe of the host's decode: what
//! decoding it gave is the state, and the walk ends there (`probe_video`).
//! The `form-probe` prop asks the document in well-known's form instead, and
//! ends with its reply.
//!
//! The reducer is stateless across calls except for the opaque `state`
//! blob the runtime threads back in. We encode the current step as a
//! single tag byte — no serde/bincode dependency needed for a small state
//! machine. An empty `state` (genesis) is treated as `Start` so the very
//! first `handle(&[], event::start)` works without a prior write.
//!
//! Every capture spec, consent field label and the form come from the
//! well-known plugin (its own texts, the host's icons); the policy authors
//! only its consent reason, its face-age field and its form's error, as its
//! own texts and disclosure fields.

use std::cell::{Cell, RefCell};

wit_bindgen::generate!({
    // wkg vendors the full dependency tree (host / host-capture /
    // host-disclosure / policy / well-known) under `wit/deps`, so the local
    // package dir is the single resolution root.
    path: "wit",
    world: "enclavid:test-policy/policy@0.1.0",
    // face-age and face-liveness take the face as face-detect gives it, the
    // same records in their own packages: bound to face-detect's, so the
    // policy hands a face over as it is.
    with: {
        "enclavid:face-age/types@0.1.0/bounding-box": crate::enclavid::face_detect::types::BoundingBox,
        "enclavid:face-age/types@0.1.0/point": crate::enclavid::face_detect::types::Point,
        "enclavid:face-age/types@0.1.0/keypoints": crate::enclavid::face_detect::types::Keypoints,
        "enclavid:face-age/types@0.1.0/face": crate::enclavid::face_detect::types::Face,
        "enclavid:face-liveness/types@0.1.0/bounding-box": crate::enclavid::face_detect::types::BoundingBox,
        "enclavid:face-liveness/types@0.1.0/point": crate::enclavid::face_detect::types::Point,
        "enclavid:face-liveness/types@0.1.0/keypoints": crate::enclavid::face_detect::types::Keypoints,
        "enclavid:face-liveness/types@0.1.0/face": crate::enclavid::face_detect::types::Face,
        "enclavid:face-liveness/types@0.1.0/frame-face": crate::enclavid::face_detect::types::FrameFace,
    },
    generate_all,
});

// Mints the policy's `disclosure-field-key-ref`s, each a case of its own list:
// those labelled with well-known's texts, and its own face-age estimate.
use enclavid::host_disclosure::disclosure::{self, Disclosure, DisclosureSpec, DisplayField};
use enclavid::host_disclosure::values::text;
use enclavid_ext::policy::disclosure_fields::{Key as Field, disclosure_field};
// The policy's own texts.
use enclavid_ext::policy::i18n::{Key as Text, localized};
// The host `photo` resource: on the passport round we stash the photo's hash (a
// hex string) in `state`, then rehydrate it on the selfie round through the
// `Photo` constructor — proving cross-round reload. And the host `video`, whose
// frames the probe reads, and the `image`s the host decodes a capture into.
use enclavid::host::media::{Image, Photo, PixelsOptions, Rect, Resize, ResizeMode, Size, Video};
use enclavid::host_capture::capture;
use enclavid::host_form::form::OptionStyle;
use enclavid::host_prompt::prompt::{
    FieldError, Navigation, NavigationAction, OnInitToken, Prompt,
};
use enclavid::policy::types::{Action, Capture, Decision, Event, MediaError};
// The well-known plugin (linked at /connect) supplies the capture specs, the
// consent fields' labels, a screen's ready buttons and the form of the
// document.
use enclavid::well_known::disclosure_fields as wk;
use enclavid::well_known::form_fields::Document;
use enclavid::well_known::photo::{passport, selfie};
use enclavid::well_known::{buttons, forms};
// Second plugin (linked at runtime in the hybrid test): its `get()` is
// `extra-tag`, one of the extra plugin's own texts.
use enclavid::extra::tag;
// The face plugins, threaded across the fused boundary over the host's image
// of the selfie: face-detect locates the `face` in it, face-age reads its crop
// and estimates.
use enclavid::face_age::image as face_age;
use enclavid::face_detect::detect as face_detect;
// The face-liveness plugin, on a probe: whether the selfie's face is live, or
// the faces of a video's frames.
use enclavid::face_detect::types::FrameFace;
use enclavid::face_liveness::image as face_liveness_image;
use enclavid::face_liveness::types::LivenessEstimate;
use enclavid::face_liveness::video as face_liveness_video;
use exports::enclavid::policy::policy::Guest;

struct TestPolicy;

// The consent screen's reason is one of this policy's own texts; the
// requester comes from the extra plugin (see `build_consent`). Every field
// label, capture instruction, guide and icon is owned by the well-known
// plugin.

/// The name the consent fields are of, written with two spaces and a no-break
/// one: the screen shows it, and seals it, with plain single spaces.
const HOLDER: &str = "Jane  Q.\u{00A0}Citizen";

// ~500-char value (labelled by the well-known `address` helper) — well past
// the consent screen's 200-char collapse threshold, exercising the
// "Show full (+N chars)" toggle.
const LONG_ADDRESS: &str = "Block C-42, Phase III, Sapphire Heights Apartments, Plot No. 1284/B (the building with the blue gate next to the old banyan tree), Old Industrial Estate Road, Bandra-Kurla Complex Extension, Mumbai Suburban District, Maharashtra State 400051, India. c/o The Front Desk Manager, 4th Floor, between the elevator lobby and the staircase facing east. Cross street: Junction of MG Road and Linking Road, opposite the Sai Baba Temple. Landmark: behind the Big Bazaar supermarket.";

// --- Opaque state: a single tag byte ---

const STEP_START: u8 = 0;
const STEP_AWAIT_PASSPORT: u8 = 1;
const STEP_AWAIT_SELFIE: u8 = 2;
const STEP_AWAIT_CONSENT: u8 = 3;
/// A video was probed and decoded: its frames follow.
const STEP_VIDEO_DECODED: u8 = 4;
/// A video was probed and did not decode.
const STEP_VIDEO_UNDECODED: u8 = 5;
/// How live a face is was probed: its score follows (an `f32`, big endian),
/// or nothing where no face was usable.
const STEP_LIVENESS: u8 = 6;
/// The document was asked, in well-known's form.
const STEP_ASKED: u8 = 7;
/// The form was answered: [`REPLY_FORM`], the action's key, `:` and the
/// document picked; [`REPLY_BACK`] or [`REPLY_FORWARD`] follow.
const STEP_ANSWERED: u8 = 8;
const REPLY_FORM: u8 = 0;
const REPLY_BACK: u8 = 1;
const REPLY_FORWARD: u8 = 2;

/// Every prompt the policy may render, and the error its form may show:
/// made by `init`, before anything of the session, for `handle` to pick from.
struct Made {
    passport: Prompt,
    selfie: Prompt,
    document: Prompt,
    document_error: FieldError,
}

thread_local! {
    static MADE: RefCell<Option<Made>> = const { RefCell::new(None) };
    /// The handle of the token `init` was lent, kept by the `token-kept`
    /// probe.
    static KEPT: Cell<Option<u32>> = const { Cell::new(None) };
}

/// What this round's `init` made.
fn made() -> Made {
    MADE.with_borrow_mut(Option::take)
        .expect("init made the prompts")
}

/// Decode the step from the opaque state blob. Genesis (empty) ⇒ Start.
fn step_of(state: &[u8]) -> u8 {
    match state.first() {
        None => STEP_START,
        Some(&b) => b,
    }
}

fn state_at(step: u8) -> Vec<u8> {
    vec![step]
}

/// The optional `state-bloat = N` prop. Present only when the harness drives
/// the engine's state cap; absent on every real flow.
fn bloat_bytes() -> Option<usize> {
    enclavid_ext::policy::props::get()
        .state_bloat
        .map(|n| n as usize)
}

/// The optional `skip-passport-read` prop. When set, the selfie round
/// rehydrates the passport handle but does NOT read its `bytes()`, so a
/// counting media store can prove `from-blob-ref` alone triggers no load (the
/// pull is lazy, on `bytes()`). Absent on every real flow.
fn skip_passport_read() -> bool {
    enclavid_ext::policy::props::get()
        .skip_passport_read
        .unwrap_or(false)
}

/// The optional `liveness-probe` prop. When set, the selfie round returns how
/// live its face is, and a video's round how live the faces of its frames are,
/// as the state. Absent on every real flow.
fn liveness_probe() -> bool {
    enclavid_ext::policy::props::get()
        .liveness_probe
        .unwrap_or(false)
}

/// What the liveness probe read, as a state: [`STEP_LIVENESS`], then the score
/// where there is one.
fn liveness_state(estimate: Option<LivenessEstimate>) -> Vec<u8> {
    let mut state = vec![STEP_LIVENESS];
    if let Some(estimate) = estimate {
        state.extend(estimate.liveness.to_be_bytes());
    }
    state
}

/// The optional `wasi-probe` prop. When set, genesis returns what the round's
/// WASI clocks and randomness read instead of the step. Absent on every real
/// flow.
fn wasi_probe() -> bool {
    enclavid_ext::policy::props::get()
        .wasi_probe
        .unwrap_or(false)
}

/// The optional `resets-probe` prop. When set, genesis returns how many times
/// the session was started over, as the platform counts it, as the state:
/// four bytes, big endian. Absent on every real flow.
fn resets_probe() -> bool {
    enclavid_ext::policy::props::get()
        .resets_probe
        .unwrap_or(false)
}

/// The optional `form-probe` prop: ask the document from genesis in
/// well-known's form. Absent on every real flow.
fn form_probe() -> bool {
    enclavid_ext::policy::props::get()
        .form_probe
        .unwrap_or(false)
}

/// The optional `token-kept` prop: keep the token `init` is lent and make a
/// prompt with it from genesis. Absent on every real flow.
fn token_kept() -> bool {
    enclavid_ext::policy::props::get()
        .token_kept
        .unwrap_or(false)
}

/// What the round's WASI imports read, as a state: the wall clock's second,
/// the monotonic clock before and after it (8 bytes each, big endian), asking
/// whether a deadline one nanosecond ahead is ready, then waiting a second, and
/// what that ask and a second one after the wait answered (a byte each), and 16
/// random bytes.
fn probe_state() -> Vec<u8> {
    use wasip2::clocks::{monotonic_clock, wall_clock};

    let wall = wall_clock::now().seconds;
    let before = monotonic_clock::now();
    let ahead = monotonic_clock::subscribe_duration(1);
    let ready_before = ahead.ready();
    monotonic_clock::subscribe_duration(1_000_000_000).block();
    let after = monotonic_clock::now();
    let ready_after = ahead.ready();

    let mut state = Vec::new();
    for n in [wall, before, after] {
        state.extend_from_slice(&n.to_be_bytes());
    }
    state.extend([u8::from(ready_before), u8::from(ready_after)]);
    state.extend(wasip2::random::random::get_random_bytes(16));
    state
}

/// `image` at a quarter of its size each way: that size and its RGB, or
/// `None` where it does not decode.
fn quarter(image: &Image) -> Option<((u32, u32), Vec<u8>)> {
    let size = image.size();
    let (w, h) = ((size.width / 4).max(1), (size.height / 4).max(1));
    let rgb = image.pixels(PixelsOptions {
        crop: None,
        resize: Some(Resize {
            size: Size {
                width: w,
                height: h,
            },
            mode: ResizeMode::Nearest,
        }),
    })?;
    Some(((w, h), rgb))
}

/// What decoding `video` gives, as a state: [`STEP_VIDEO_DECODED`], how many
/// frames it has (4 bytes, big endian), then for each its index and its time
/// (4 bytes each), whether it is a keyframe (a byte), and its image at a
/// quarter of its size — its width and height (4 bytes each) and its RGB; then
/// every pixel of the first frame, read after the last.
/// [`STEP_VIDEO_UNDECODED`] alone where it has no frames, or one does not
/// decode. The props' `region-past-the-bound` asks a region larger than a
/// picture can be instead, which traps; their `liveness-probe` reads how live
/// the faces found in its frames are instead.
fn probe_video(video: &Video) -> Vec<u8> {
    let frames = video.frames(0, u32::MAX);
    let Some(first) = frames.first() else {
        return vec![STEP_VIDEO_UNDECODED];
    };
    if liveness_probe() {
        let faces: Vec<FrameFace> = frames
            .iter()
            .filter_map(|frame| {
                let face = face_detect::detect(&frame.image)?;
                Some(FrameFace {
                    index: frame.index,
                    face,
                })
            })
            .collect();
        return liveness_state(face_liveness_video::estimate(video, &faces));
    }
    if enclavid_ext::policy::props::get().region_past_the_bound == Some(true) {
        let _ = first.image.pixels(PixelsOptions {
            crop: Some(Rect {
                x: 0,
                y: 0,
                size: Size {
                    width: 1,
                    height: 1,
                },
            }),
            resize: Some(Resize {
                size: Size {
                    width: 1921,
                    height: 1081,
                },
                mode: ResizeMode::Nearest,
            }),
        });
    }
    let mut state = vec![STEP_VIDEO_DECODED];
    state.extend((frames.len() as u32).to_be_bytes());
    for frame in &frames {
        state.extend(frame.index.to_be_bytes());
        state.extend(frame.timestamp_ms.to_be_bytes());
        state.push(u8::from(frame.keyframe));
        let Some(((w, h), rgb)) = quarter(&frame.image) else {
            return vec![STEP_VIDEO_UNDECODED];
        };
        state.extend(w.to_be_bytes());
        state.extend(h.to_be_bytes());
        state.extend(rgb);
    }
    // The first frame again, whole and out of order: decoded again from its
    // keyframe.
    let Some(again) = first.image.all_pixels() else {
        return vec![STEP_VIDEO_UNDECODED];
    };
    state.extend(again);
    state
}

fn build_consent(age_years: i32) -> Disclosure {
    // Canonical KYC fields: labels are well-known's own texts; the keys
    // (full-name, date-of-birth, …) are THIS policy's disclosure fields,
    // minted from its own list — the single bandwidth gate for what reaches
    // the consumer. The face-age estimate is a POLICY-owned field, with its
    // own label: shown on the consent screen and sealed only on accept
    // (show == seal) — the sanctioned path for a plugin-computed value to
    // reach the consumer (never auto-shared).
    let parts: Vec<_> = [
        (Field::FullName, wk::full_name(), HOLDER.to_string()),
        (Field::DateOfBirth, wk::date_of_birth(), "1990-04-12".into()),
        (Field::Nationality, wk::nationality(), "Utopia".into()),
        (
            Field::PassportNumber,
            wk::passport_number(),
            "X1234567".into(),
        ),
        (
            Field::DocumentExpiry,
            wk::document_expiry(),
            "2030-01-01".into(),
        ),
        (Field::Address, wk::address(), LONG_ADDRESS.into()),
        (
            Field::EstimatedAge,
            localized(Text::EstimatedAgeLabel),
            age_years.to_string(),
        ),
    ]
    .into_iter()
    .map(|(key, label, value)| (disclosure_field(key), label, text(&value)))
    .collect();
    let reason = localized(Text::ConsentReason);
    // The requester comes from the EXTRA plugin (`tag::get()` →
    // `extra-tag`), one of the extra plugin's own texts. This policy has an
    // `extra-tag` too, with a text of its own, so the plugin's slot, served
    // from the plugin's catalog, yields the plugin's text here — a first match
    // across catalogs would leak the policy's.
    let requester = tag::get();
    disclosure::create(&DisclosureSpec {
        fields: parts
            .iter()
            .map(|(key, label, value)| DisplayField { key, label, value })
            .collect(),
        reason: Some(&reason),
        requester: &requester,
        back: None,
    })
}

impl Guest for TestPolicy {
    fn init(token: &OnInitToken) {
        let back = buttons::back();
        let skip = buttons::skip();
        let document = forms::document_type(
            token,
            &[Document::Passport, Document::IdCard],
            OptionStyle::Cards,
            Some(&Navigation {
                back: Some(&back),
                forward: Some(&skip),
            }),
        );
        let error = localized(Text::DocumentError);
        let document_error = FieldError::new(token, &document, "document-type", &error);
        if token_kept() {
            KEPT.set(Some(token.handle()));
        }
        MADE.set(Some(Made {
            passport: capture::create(token, passport(), None),
            selfie: capture::create(token, selfie(), None),
            document,
            document_error,
        }));
    }

    fn handle(state: Vec<u8>, event: Event) -> (Vec<u8>, Action) {
        match (step_of(&state), event) {
            // Genesis → ask for the passport photo page. When the props
            // carry `state-bloat = N` the policy returns an N-byte blob
            // instead of the 1-byte step, so the harness can exercise the
            // engine's state cap; with `wasi-probe` it is
            // what the round's clocks and randomness read; absent both this is
            // the normal 1-byte step.
            (STEP_START, Event::Start) => {
                if form_probe() {
                    return (state_at(STEP_ASKED), Action::Render(made().document));
                }
                if let Some(handle) = KEPT.get() {
                    // The token `init` was lent, past its return: the prompt
                    // it makes traps the round.
                    let token = unsafe { OnInitToken::from_handle(handle) };
                    let _prompt = capture::create(&token, passport(), None);
                    core::mem::forget(token);
                }
                let state = match bloat_bytes() {
                    Some(n) => vec![0u8; n],
                    None if wasi_probe() => probe_state(),
                    None if resets_probe() => enclavid::host_session::session::resets()
                        .to_be_bytes()
                        .to_vec(),
                    None => state_at(STEP_AWAIT_PASSPORT),
                };
                (state, Action::Render(made().passport))
            }

            // The form answered: an ID card shows it again, with the error
            // `init` made for it and the answer given; any other document, or
            // a press of one of its buttons, is the state.
            (STEP_ASKED, Event::Form(submission)) => {
                let Some((_, value)) = submission
                    .values
                    .into_iter()
                    .find(|(key, _)| key == "document-type")
                else {
                    return (state, Action::Finish(Decision::Rejected));
                };
                let picked = value.selected();
                if picked == "id-card" {
                    let made = made();
                    let again = made
                        .document
                        .with_errors(&[&made.document_error])
                        .with_values(&[&value]);
                    return (state_at(STEP_ASKED), Action::Render(again));
                }
                let mut state = vec![STEP_ANSWERED, REPLY_FORM];
                state.extend(submission.action.as_bytes());
                state.push(b':');
                state.extend(picked.as_bytes());
                (state, Action::Finish(Decision::Review))
            }
            (STEP_ASKED, Event::Navigation(NavigationAction::Back)) => (
                vec![STEP_ANSWERED, REPLY_BACK],
                Action::Finish(Decision::Review),
            ),
            (STEP_ASKED, Event::Navigation(NavigationAction::Forward)) => (
                vec![STEP_ANSWERED, REPLY_FORWARD],
                Action::Finish(Decision::Review),
            ),

            // Passport captured → validate the capture, then ask for the
            // selfie. Exercises the host-owned `blob` resource: the pixels
            // live host-side, so the policy is a pure router. We stash the
            // photo's hash in `state` — the host has already sealed the photo
            // into its blob store — to rehydrate it on the selfie round. Only
            // the hash lives in state; the pixels never do.
            (STEP_AWAIT_PASSPORT, Event::Media(Ok(capture))) => match capture {
                Capture::Photo(capture) => {
                    // Stash the photo's content `hash` (a hex string) after the
                    // step tag. Only the opaque token lives in state — never pixels.
                    let mut next = vec![STEP_AWAIT_SELFIE];
                    next.extend_from_slice(capture.photo.hash().as_bytes());
                    (next, Action::Render(made().selfie))
                }
                Capture::Video(capture) => (
                    probe_video(&capture.video),
                    Action::Finish(Decision::Review),
                ),
            },

            // Selfie captured → the face plugins across the fused boundary,
            // over the host's image of the photo (its pixels stay with the
            // host): face-detect locates the `face`, face-age pulls its crop
            // via `pixels` and estimates. The policy just threads the handles.
            // `none` at any step (undecodable / no face / model failure) →
            // retake.
            (STEP_AWAIT_SELFIE, Event::Media(Ok(capture))) => {
                // Rehydrate the passport photo stashed last round from its hash
                // (the bytes after the step tag). The constructor returns a
                // COLD handle (no load yet); reading `bytes()` is what
                // triggers the LAZY pull — proving the cross-round reload — and a
                // miss traps THERE. A legitimately-stashed hash always resolves,
                // so there's no miss branch to handle.
                let passport_hash = core::str::from_utf8(&state[1..]).unwrap_or_default();
                let passport = Photo::new(passport_hash);
                if !skip_passport_read() {
                    let _passport_bytes = passport.bytes();
                }
                // The face chain on the SELFIE: the host's image of it,
                // face-detect locates the `face`, face-age reads its crop and
                // estimates — or, on the probe, face-liveness reads its crops.
                // The policy threads the handles.
                let image = match capture {
                    Capture::Photo(capture) => capture.photo.image(),
                    Capture::Video(_) => None,
                };
                let found = image
                    .as_ref()
                    .and_then(|image| Some((image, face_detect::detect(image)?)));
                if liveness_probe() {
                    let live =
                        found.and_then(|(image, face)| face_liveness_image::estimate(image, face));
                    return (liveness_state(live), Action::Finish(Decision::Review));
                }
                let age = found.and_then(|(image, face)| face_age::estimate(image, face));
                match age {
                    Some(est) => (
                        state_at(STEP_AWAIT_CONSENT),
                        Action::Disclose(build_consent(est.age.round() as i32)),
                    ),
                    None => (
                        state_at(STEP_AWAIT_SELFIE),
                        Action::Finish(Decision::RejectedRetryable),
                    ),
                }
            }

            // Consent reply → terminal decision. The runtime already
            // sealed (or didn't seal) the disclosure based on this same
            // boolean; the policy just maps it to a decision.
            (STEP_AWAIT_CONSENT, Event::ConsentDisclosure(accepted)) => {
                let decision = if accepted {
                    Decision::Approved
                } else {
                    Decision::Rejected
                };
                (state_at(STEP_AWAIT_CONSENT), Action::Finish(decision))
            }

            // A media prompt's time ran out: the applicant may try again.
            (_, Event::Media(Err(MediaError::TimedOut))) => {
                (state, Action::Finish(Decision::RejectedRetryable))
            }

            // Any other (step, event) pairing is a runtime/replay bug —
            // fail loud with a finish(rejected) rather than silently
            // looping. (The harness never drives this path.)
            (_, _) => (state, Action::Finish(Decision::Rejected)),
        }
    }
}

export!(TestPolicy);
