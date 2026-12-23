//! Constant-size framing for the values whose LENGTH is a covert channel.
//!
//! A fleet leg is necessarily two hops: vsock addresses guest↔host, so a host
//! process splices every byte api and a worker exchange. It reads none of them —
//! the leg is mutual RA-TLS — but it counts them exactly. A value whose encoded
//! length varies with policy-chosen content therefore relays that content to the
//! host at whatever rate the round count allows.
//!
//! The sealed store already closes this for `SessionState`: `SetState`'s `Covert`
//! vouch pads the encoded state to a constant before sealing, so every round
//! writes the same number of ciphertext bytes whatever the policy put in it.
//! Moving execution into its own CVM put the same two policy-chosen lengths — the
//! opaque `state` blob and the rendered `current_prompt` — onto a wire the same
//! observer watches, where nothing padded them. The round's `RunStatus` carries a
//! second copy of the prompt back, and its VARIANT is legible by size too: a
//! terminal `Completed(Decision)` is a few bytes where `AwaitingInput` is a
//! screen.
//!
//! ## Why a type, and not only a call-site vouch
//!
//! [`Padded`] is not a second mechanism beside `Exposed`/`Untrusted`. It is the
//! CODOMAIN of the `Covert` peel, which `Exposed::vouch`'s own contract asks for:
//! *both sides close their concern by performing the transformation, not just
//! attesting to it*. On the storage leg that transformation returns a bare
//! `Vec<u8>` and needs no name, because the value goes straight to a writer in the
//! same crate. Here it has to survive a serde round-trip and be reconstructed by
//! the peer, so the codomain gets a name and a private field.
//!
//! The private field is the part a vouch cannot buy: `vouch_with(Covert::Transformed,
//! |s| Ok(encode(s)))` type-checks while padding nothing. [`Padded::seal`] is the only
//! constructor, so no path on either side puts an unpadded value on this wire —
//! and that matters most in the direction no marker reaches at all, since api is
//! the RECEIVER of `session_change` and `RunReply` and `Covert` is outbound-only
//! by construction.
//!
//! ## The peer is bound too, which is not the same as trusting it
//!
//! The worker constructs these frames on the return path. That does not
//! contradict "a discharge written by the party the marker distrusts is worth
//! nothing" — which is about `Asserted`, a claim about the peer's WORD. `Covert`
//! is a property of the encoding at a hop, and the transformation must be
//! performed by whoever holds the bytes there. That is the worker's supervisor:
//! our own measured code, which api already relies on for exactly this class of
//! obligation — the state cap is enforced worker-side and api takes it.
//! A compromised supervisor can skip the pad, but a compromised supervisor holds
//! the plaintext and a socket, so the pad was never a defence against it. What it
//! denies is the POLICY using the worker as an unwitting relay to the host.
//!
//! Decoding enforces the frame as well as encoding does, so a peer that sends a
//! short frame is refused by the codec rather than merely noticed.
//!
//! ## The failure path beside it, and how it is closed instead
//!
//! Framing is not the only way to make an encoding independent of its content,
//! and on the failure path it is the wrong one. [`ExecError`] used to be
//! `Run(String)` built as `format!("{e:#}")` over the whole trap chain — and that
//! chain interpolates wasm-supplied text, so a policy set the reply's byte count
//! directly. A round that trapped carried on this same hop exactly the channel the
//! frames close on the round that succeeds, and a policy can trap deliberately and
//! retry.
//!
//! That is now closed by CARDINALITY rather than by a frame, and it needed no
//! frame in the end. [`ExecError`](crate::ExecError) is a fixed enum in which NO
//! variant carries a free value: two values, so a policy choosing which failure to
//! provoke moves the reply between two fixed sizes — about half a bit on top of the
//! one it already has by choosing whether to fail at all — and there is no length
//! anywhere for it to set.
//!
//! One variant nearly did carry one — the key of an undeclared embedded ref, which
//! api wanted for a 422. A cap on it would NOT have been enough (1..=128 bytes is
//! seven bits a round on this same hop) and a frame would have worked; the value
//! was dropped instead, because wasm picks that key and it could be a function of
//! the applicant's data. See the variant for why a field safe from one reader is
//! worse than an absent one.
//!
//! `media_load`'s reply is likewise unframed, and the policy chooses which blob
//! it asks for — though there the length is an applicant capture's, already
//! stored and already observable at rest.
//!
//! And the shape of the conversation. On an L1 miss the host still sees a second
//! request plus a multi-megabyte bundle transfer, so "this composition was cold"
//! stays legible, and `composition_key` is a stable per-consumer pseudonym. That
//! is a separate channel; padding values does not touch it.
//!
//! ## TIMING, which dwarfs every byte counted above
//!
//! The residuals named so far are half a bit here and seven bits there, and it
//! would be easy to read this module as though those were the scale of what is
//! left. They are not. The host splices this hop, so it TIMESTAMPS both ends of
//! every round, and how long a round takes is the policy's to choose: it holds a
//! ten-billion-instruction fuel budget and a 120-second deadline and may spend any
//! part of either. That is a clock the policy writes to directly, at whatever
//! resolution the host's own clock reads, and it carries orders of magnitude more
//! than every length this module frames.
//!
//! It is not closed here, and it is not closable at this layer. Making it go away
//! means making every round take the same wall-clock time, which means making every
//! round take the deadline — the product does not survive that. Nothing in this
//! tree bounds it today.
//!
//! So the reason to close the LENGTH channels is not that they are the biggest.
//! It is that they close STRUCTURALLY and permanently, at zero runtime cost: a type
//! with a private field makes an unpadded value unexpressible, and it stays that way
//! without anyone maintaining it. Timing cannot be bought on those terms at any
//! price. Both facts belong in the same place, because a reader who finds only the
//! first will conclude this hop is shut.
//!
//! ## Who the observer is, and why this exists even so
//!
//! Every channel above is POLICY → HOST, and every one of them needs the policy to
//! encode. The policy's author is the consumer, who already receives — legitimately,
//! through consent — what the applicant agreed to share, so the recorded position is
//! that policy/host collusion has no motive and is out of scope.
//!
//! This module is not a bet against that position. It is what lets the platform's
//! claim be "provably cannot learn" rather than "no consumer would want to", which
//! is the same move as a guest with no NIC instead of a firewall rule: the property
//! holds without anyone having to be trusted for it to.

use std::marker::PhantomData;

use serde::de::{self, Deserialize, Deserializer};
use serde::ser::{Serialize, Serializer};

use session_types::{Decision, Event, SessionState};

use crate::execute::{CallbackError, ExecError, PropsRead, RoundEvent, RoundProps, RunStatus};

/// A value that did not fit the constant frame its type must occupy, or a frame
/// that did not decode.
///
/// The message is structural on purpose. On the seal side it may name sizes —
/// they are this side's own. On the open side it names none: the length is the
/// very thing the frame exists to hide, and this error reaches a log.
#[derive(Debug)]
pub struct FrameError(String);

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "frame error: {}", self.0)
    }
}
impl std::error::Error for FrameError {}

/// The frame's own message does NOT travel: it names a length, and a length is the
/// one thing the frame exists to keep off this hop. It stays in the guest's log,
/// where [`FrameError`]'s own doc already puts it.
///
/// `Unknown` is the conservative default, because this conversion cannot see which
/// side built the frame. A site where the POLICY sized the value — a resolved
/// prompt that will not fit — says so at the site instead of leaning on this.
impl From<FrameError> for ExecError {
    fn from(_: FrameError) -> Self {
        ExecError::Unknown
    }
}
/// The message is dropped here too, and here it was the sharpest case: a frame
/// error names a LENGTH, and this conversion used to hand that length straight to
/// the party whose policy chose it.
impl From<FrameError> for CallbackError {
    fn from(_: FrameError) -> Self {
        CallbackError
    }
}

/// A type whose encoding on a host-spliced hop must be a constant number of
/// bytes, and the constant it must be.
///
/// Implementing this is the decision that a value's LENGTH is policy-controlled
/// and therefore carries bandwidth. It is not a default: most wire values are
/// fixed-shape or consumer-chosen, and framing those would cost the hot path
/// without closing anything.
pub trait Framed: Serialize + serde::de::DeserializeOwned {
    /// Encoded size on the wire: the same on every call a process makes. An
    /// encoding OVER this traps the send rather than silently shrinking the
    /// frame, which would reopen the channel.
    fn frame() -> usize;
}

/// `T`, CBOR-encoded and zero-padded to `T::frame()` — the shape a value takes
/// once its `Covert` concern has been closed by transformation.
///
/// The field is private and [`seal`](Self::seal) is the only way to fill it. What
/// crosses the wire is one CBOR byte string of exactly `T::frame()` bytes, on
/// every call, whatever `T` holds.
pub struct Padded<T> {
    frame: Vec<u8>,
    _marker: PhantomData<T>,
}

impl<T> Clone for Padded<T> {
    /// Not derived: a derived `Clone` would demand `T: Clone`, and nothing about
    /// copying a frame depends on the framed type being cloneable.
    fn clone(&self) -> Self {
        Self {
            frame: self.frame.clone(),
            _marker: PhantomData,
        }
    }
}

impl<T: Framed> Padded<T> {
    /// Encode and pad to the frame. Fails if the encoding is already over it —
    /// the caller traps rather than sending a short frame.
    ///
    /// This is written to be the `vouch_with(Covert::Transformed, …)` closure at
    /// the call site that releases the value, so the discharge of the concern IS
    /// this call and not a sentence beside it.
    pub fn seal(value: &T) -> Result<Self, FrameError> {
        let size = T::frame();
        let mut frame = Vec::with_capacity(size);
        ciborium::into_writer(value, &mut frame)
            .map_err(|e| FrameError(format!("encode for the constant frame failed: {e}")))?;
        if frame.len() > size {
            return Err(FrameError(format!(
                "encoded value is {} bytes, over the {size}-byte frame",
                frame.len(),
            )));
        }
        frame.resize(size, 0);
        Ok(Self {
            frame,
            _marker: PhantomData,
        })
    }

    /// Decode the framed value. `ciborium::from_reader` reads exactly one value
    /// and ignores what follows it, so the padding needs no stripping — it is
    /// write-only, transparent on read.
    pub fn open(&self) -> Result<T, FrameError> {
        ciborium::from_reader(self.frame.as_slice())
            .map_err(|_| FrameError("a framed value did not decode".into()))
    }
}

impl<T> Serialize for Padded<T> {
    /// One CBOR byte string, not a sequence of integers — `serde_bytes` for the
    /// same reason `CompiledBundle::cwasm` uses it, and it matters more here
    /// because the frame is over a megabyte on every single round.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::serialize(&self.frame, serializer)
    }
}

impl<'de, T: Framed> Deserialize<'de> for Padded<T> {
    /// The frame is checked HERE as well as at `seal`. Enforcing it only on the
    /// way out would leave a peer free to send whatever length it liked, which is
    /// precisely the channel — so the codec refuses a short frame instead of
    /// handing on a value that merely looks framed.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let frame: Vec<u8> = serde_bytes::deserialize(deserializer)?;
        if frame.len() != T::frame() {
            return Err(de::Error::invalid_length(
                frame.len(),
                &"exactly the constant frame this value is padded to",
            ));
        }
        Ok(Self {
            frame,
            _marker: PhantomData,
        })
    }
}

impl Framed for SessionState {
    /// The same frame the seal boundary pads to, because it is the same two
    /// policy-chosen lengths — the opaque `state` blob and `current_prompt`. One
    /// value for both places the value is observable keeps them from drifting
    /// apart, which is how this hop came to be unpadded in the first place.
    ///
    /// This process's, from the state cap the host set it at boot. So api and
    /// every execution worker must be given the same cap: a frame made under
    /// another is refused as a short one is.
    fn frame() -> usize {
        session_types::state_frame()
    }
}

impl Framed for RunStatus {
    /// The SAME frame as `SessionState`, not the headroom above the state cap.
    ///
    /// The tighter frame is the tempting one — the state frame's
    /// `STATE_FRAME_HEADROOM_BYTES` above the state cap is the prompt's headroom
    /// — and it is wrong, because that headroom is what remains when the state is
    /// AT its cap. A prompt is not bounded on its own: `value` is capped per field
    /// and fields are counted, but the `Localized` labels, reason and requester are
    /// copied verbatim out of the embedded registry, which caps how MANY entries a
    /// component declares and not how long each is. So a round with a small state
    /// and a large prompt seals fine today, and a reply frame of the headroom
    /// would trap it — rejecting rounds the seal path accepts.
    ///
    /// One frame for both keeps the invariant checkable instead of audited: a
    /// status that carries a screen which fits the state frame fits this one.
    fn frame() -> usize {
        SessionState::frame()
    }
}

impl Framed for Option<Decision> {
    /// The decision a finishing round commits, and its absence on every other
    /// round, at one length. The encoding is a variant NAME — eighteen bytes at
    /// the longest — and its absence one byte, so unframed it would say both
    /// whether the round finished and how.
    fn frame() -> usize {
        32
    }
}

/// A round's props at one length, whatever they hold: as read, their length is
/// their type's and their own, and every round carries them. The bytes above the
/// bound are the CBOR heads around them.
pub(crate) const ROUND_PROPS_FRAME: usize = engine_types::limits::MAX_PROPS_BYTES + 16;

impl Framed for RoundProps {
    fn frame() -> usize {
        ROUND_PROPS_FRAME
    }
}

/// A round's answer at one length, whatever it holds — every [`Event`] but a
/// capture: the answers a session keeps at most, which a form's are held to
/// before any round runs, with a kilobyte for the action pressed and the CBOR
/// around them. Every other answer is a few bytes.
pub(crate) const EVENT_FRAME: usize = engine_types::limits::MAX_ANSWERS_BYTES + 1024;

impl Framed for Event {
    fn frame() -> usize {
        EVENT_FRAME
    }
}

impl RoundEvent {
    /// `event` as the hop carries it: a capture as it is, any other answer
    /// sealed in its frame.
    pub fn seal(event: Event) -> Result<Self, FrameError> {
        Ok(match event {
            Event::Media(_) => Self::Capture(event),
            answer => Self::Answer(Padded::seal(&answer)?),
        })
    }

    /// The event, off its frame. Both ends seal by the same rule, so a capture
    /// in an answer's frame, or an answer sent as a capture, is refused.
    pub fn open(self) -> Result<Event, FrameError> {
        match self {
            Self::Capture(event @ Event::Media(_)) => Ok(event),
            Self::Capture(_) => Err(FrameError("an answer outside its frame".into())),
            Self::Answer(framed) => match framed.open()? {
                Event::Media(_) => Err(FrameError("a capture inside an answer's frame".into())),
                answer => Ok(answer),
            },
        }
    }
}

impl Framed for PropsRead {
    /// Whatever a preparation read, at one length: the props in WAVE, at most
    /// `MAX_PROPS_BYTES`, or where they did not fit — the keys on that path the
    /// props' own, out of JSON held to the same bound — or nothing. Unframed, it
    /// would say whether the props fit and how long they are once read. The 4 KiB
    /// above the bound is the variants' names and the CBOR heads: a dozen bytes a
    /// step, and a path no deeper than the JSON nests, which `serde_json` reads
    /// to 128 levels and no further.
    fn frame() -> usize {
        engine_types::limits::MAX_PROPS_BYTES + 4 * 1024
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use session_types::{
        Answer, Capture, FieldValue, FormSubmission, Localized, MediaResult, Navigation,
        NavigationAction, PhotoCapture, Prompt, Screen, Translation, with_answers,
    };

    /// `event` as it crosses the hop, in bytes.
    fn on_the_wire(event: Event) -> usize {
        let mut wire = Vec::new();
        ciborium::into_writer(&RoundEvent::seal(event).expect("seals"), &mut wire)
            .expect("encodes");
        wire.len()
    }

    #[test]
    fn the_widest_answer_api_lets_through_fits_its_frame() {
        use engine_types::limits::{MAX_ANSWERS_BYTES, MAX_FORM_KEY_BYTES};
        let answers = |len| {
            vec![Answer {
                key: "k".repeat(MAX_FORM_KEY_BYTES),
                value: FieldValue::Text("a".repeat(len)),
            }]
        };
        // The longest text the session keeps: api refuses a form whose
        // answers would take more before any round runs.
        let values = (0..MAX_ANSWERS_BYTES)
            .rev()
            .map(answers)
            .find(|values| with_answers(&[], values).is_ok())
            .expect("some text fits");
        let form = Event::Form(FormSubmission {
            action: "a".repeat(MAX_FORM_KEY_BYTES),
            values,
        });
        RoundEvent::seal(form).expect("the widest answer fits its frame");
    }

    #[test]
    fn every_answer_crosses_at_one_length() {
        let form = |text: String| {
            Event::Form(FormSubmission {
                action: "continue".into(),
                values: vec![Answer {
                    key: "name".into(),
                    value: FieldValue::Text(text),
                }],
            })
        };
        let lengths: Vec<usize> = [
            form("Li".into()),
            form("A".repeat(1000)),
            Event::ConsentDisclosure(true),
            Event::ConsentDisclosure(false),
            Event::Navigation(NavigationAction::Back),
            Event::Start,
            Event::TimedOut,
        ]
        .into_iter()
        .map(on_the_wire)
        .collect();
        assert!(lengths.windows(2).all(|w| w[0] == w[1]), "{lengths:?}");
    }

    #[test]
    fn a_capture_travels_as_it_is_and_an_answer_only_in_its_frame() {
        let capture = Event::Media(MediaResult {
            capture: Capture::Photo(PhotoCapture {
                photo: vec![1, 2, 3],
                guide: None,
            }),
        });
        let sealed = RoundEvent::seal(capture.clone()).expect("seals");
        assert!(matches!(sealed, RoundEvent::Capture(_)));
        assert_eq!(sealed.open().expect("opens"), capture);
        let start = RoundEvent::seal(Event::Start).expect("seals");
        assert_eq!(start.open().expect("opens"), Event::Start);
        assert!(RoundEvent::Capture(Event::Start).open().is_err());
        let framed = Padded::seal(&capture).expect("a small capture fits the frame");
        assert!(RoundEvent::Answer(framed).open().is_err());
    }

    #[test]
    fn round_trips_through_the_frame() {
        let state = SessionState {
            state: vec![7u8; 4096],
            current_prompt: None,
            navigation: None,
            answers: Vec::new(),
            awaiting_seq: u64::MAX,
            started_at_ms: Some(u64::MAX),
        };
        let padded = Padded::seal(&state).expect("fits the frame");
        assert_eq!(padded.open().expect("decodes"), state);
    }

    /// The property the whole type exists for: what crosses is the same length
    /// whatever the policy put in the value.
    #[test]
    fn encoded_length_does_not_vary_with_content() {
        let small = Padded::seal(&SessionState::default()).expect("fits");
        let large = Padded::seal(&SessionState {
            state: vec![0xAB; 512 * 1024],
            current_prompt: None,
            navigation: None,
            answers: Vec::new(),
            awaiting_seq: u64::MAX,
            started_at_ms: Some(u64::MAX),
        })
        .expect("fits");

        let mut small_wire = Vec::new();
        let mut large_wire = Vec::new();
        ciborium::into_writer(&small, &mut small_wire).expect("encodes");
        ciborium::into_writer(&large, &mut large_wire).expect("encodes");
        assert_eq!(small_wire.len(), large_wire.len());
    }

    /// Both `RunStatus` variants too — otherwise "the session just ended" is
    /// readable off a short reply.
    #[test]
    fn run_status_variants_are_indistinguishable_by_length() {
        let awaiting = Padded::seal(&RunStatus::AwaitingInput(Screen {
            prompt: Prompt::ConsentDisclosure(Default::default()),
            navigation: None,
        }))
        .expect("fits");
        let completed = Padded::seal(&RunStatus::Completed(Decision::Approved)).expect("fits");

        let mut awaiting_wire = Vec::new();
        let mut completed_wire = Vec::new();
        ciborium::into_writer(&awaiting, &mut awaiting_wire).expect("encodes");
        ciborium::into_writer(&completed, &mut completed_wire).expect("encodes");
        assert_eq!(awaiting_wire.len(), completed_wire.len());
    }

    /// Every value a round commits beside its state — no decision, or any of the
    /// four — crosses at one length, and each comes back as itself.
    #[test]
    fn every_decision_and_none_cross_at_one_length() {
        let all = [
            None,
            Some(Decision::Approved),
            Some(Decision::Rejected),
            Some(Decision::RejectedRetryable),
            Some(Decision::Review),
        ];
        let mut lengths = Vec::new();
        for decision in all {
            let framed = Padded::seal(&decision).expect("fits the frame");
            assert_eq!(framed.open().expect("decodes"), decision);
            let mut wire = Vec::new();
            ciborium::into_writer(&framed, &mut wire).expect("encodes");
            lengths.push(wire.len());
        }
        assert!(lengths.iter().all(|&l| l == lengths[0]), "{lengths:?}");
    }

    /// The invariant the two frames exist to keep: a screen big enough to need
    /// most of the state frame still fits the reply that carries the same screen.
    /// Deriving the status frame as "the headroom above the state cap" broke this
    /// — a small state with a large prompt seals but would not send.
    #[test]
    fn a_screen_that_seals_into_the_state_frame_also_sends_in_the_reply() {
        let text = |words: String| Localized {
            translations: vec![Translation {
                language: "en".into(),
                text: words,
            }],
        };
        let prompt = Prompt::ConsentDisclosure(session_types::Disclosure {
            reason: Some(text("x".repeat(SessionState::frame() / 3))),
            ..Default::default()
        });
        let navigation = Navigation {
            back: Some(text("y".repeat(SessionState::frame() / 8))),
            forward: Some(text("z".repeat(SessionState::frame() / 8))),
        };
        Padded::seal(&SessionState {
            current_prompt: Some(prompt.clone()),
            navigation: Some(navigation.clone()),
            ..Default::default()
        })
        .expect("a small state with a large screen seals, as it does at rest");
        Padded::seal(&RunStatus::AwaitingInput(Screen {
            prompt,
            navigation: Some(navigation),
        }))
        .expect("and the reply carrying that same screen must send");
    }

    /// A state at its cap must fit the frame that cap gives, or the two limits
    /// disagree and a policy obeying the one it is told about trips the other.
    /// They did disagree: without `serde_bytes` on `SessionState::state`, binary
    /// state encoded at ~1.9 bytes per byte and the real ceiling was ~640 KiB.
    /// At the least cap the host may set, at one far above it, and at this
    /// process's.
    #[test]
    fn a_state_at_its_cap_fits_its_frame() {
        use engine_types::limits::STATE_MAX_FLOOR_BYTES;

        for cap in [STATE_MAX_FLOOR_BYTES, 64 * STATE_MAX_FLOOR_BYTES] {
            let mut encoded = Vec::new();
            ciborium::into_writer(&at_cap(cap), &mut encoded).expect("encodes");
            assert!(
                encoded.len() <= session_types::state_frame_for(cap),
                "a state at a {cap}-byte cap encodes past its frame"
            );
        }
        Padded::seal(&at_cap(session_types::state_max_bytes()))
            .expect("a state at this process's cap must fit its frame");
    }

    /// A state of `cap` bytes, api's own fields beside it at their widest.
    fn at_cap(cap: usize) -> SessionState {
        use engine_types::limits::MAX_ANSWERS_BYTES;

        // Answers as many as a session keeps, short of its bound by CBOR's heads.
        let story = session_types::Answer {
            key: "story".into(),
            value: session_types::FieldValue::Text("a".repeat(MAX_ANSWERS_BYTES - 64)),
        };
        let answers = session_types::with_answers(&[], &[story]).expect("within the bound");
        SessionState {
            // Near-uniform bytes: the array encoding cost two bytes for each of
            // these, which is what put a legal state over the frame.
            state: (0..cap).map(|i| (i % 256) as u8).collect(),
            current_prompt: None,
            navigation: None,
            answers,
            // The widest the count encodes at.
            awaiting_seq: u64::MAX,
            started_at_ms: Some(u64::MAX),
        }
    }

    /// Whatever a preparation read crosses at one length, and comes back as
    /// itself: nothing, props at their bound, or a refusal as deep as JSON is
    /// read to nest, whose keys hold all the props' bytes.
    #[test]
    fn every_reading_crosses_at_one_length() {
        use engine_types::limits::MAX_PROPS_BYTES;
        use engine_types::props::{PropsProblem, PropsRefusal, Step};

        // `serde_json`'s nesting limit.
        const DEEPEST: usize = 128;
        let key = "k".repeat(MAX_PROPS_BYTES / DEEPEST);
        let all = [
            PropsRead::NotRead,
            PropsRead::Read(None),
            PropsRead::Read(Some("w".repeat(MAX_PROPS_BYTES))),
            PropsRead::Refused(PropsRefusal {
                path: vec![Step::Key(key); DEEPEST],
                problem: PropsProblem::ShouldBeOneCharacter,
            }),
            PropsRead::Refused(PropsRefusal {
                path: vec![Step::Index(u32::MAX); DEEPEST],
                problem: PropsProblem::Unholdable,
            }),
        ];
        let mut lengths = Vec::new();
        for read in all {
            let framed = Padded::seal(&read).expect("fits the frame");
            assert_eq!(framed.open().expect("decodes"), read);
            let mut wire = Vec::new();
            ciborium::into_writer(&framed, &mut wire).expect("encodes");
            lengths.push(wire.len());
        }
        assert!(lengths.iter().all(|&l| l == lengths[0]), "{lengths:?}");
    }

    #[test]
    fn an_encoding_over_the_frame_traps_the_send() {
        let over = SessionState {
            state: vec![0u8; SessionState::frame() + 1],
            ..Default::default()
        };
        assert!(Padded::seal(&over).is_err());
    }

    /// A peer that sends a short frame is refused by the codec. Without this the
    /// invariant would hold only on the side that already wanted it.
    #[test]
    fn a_short_frame_is_refused_on_decode() {
        let mut wire = Vec::new();
        ciborium::into_writer(&serde_bytes::ByteBuf::from(vec![0u8; 16]), &mut wire)
            .expect("encodes");
        let decoded: Result<Padded<SessionState>, _> = ciborium::from_reader(wire.as_slice());
        assert!(decoded.is_err());
    }
}
