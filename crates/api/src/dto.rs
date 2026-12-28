//! Public JSON wire types for the api crate. Single source of truth
//! for everything that crosses an HTTP boundary or sits inside a
//! disclosure envelope sealed for the platform consumer.
//!
//! Why these mirror WIT / proto by hand instead of deriving Serialize
//! on those:
//!
//!   * **Firewall.** Auto-derived serde would publish every internal
//!     variant the moment it lands in WIT or proto. A new
//!     policy-internal field (debug variant, future-only flag, ...)
//!     would silently appear in the public API. The dto module is
//!     where we explicitly opt fields IN to the wire contract.
//!   * **Shape control.** A view of its own (e.g. `StatusView`) keeps wire
//!     shapes stable independently of foreign type evolution.
//!
//! Used by:
//!   * `applicant::persister` — wraps the round's consented
//!     `DisplayField`s into `DisclosureEnvelope`, JSON-encodes,
//!     seals it to the consumer's key.
//!   * `applicant::views` — converts a `Prompt::ConsentDisclosure` into
//!     `RequestView::Consent` for the applicant frontend.

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use engine_types::writing::{self, Mixed};
use serde::Serialize;
use sha2::{Digest, Sha256};

use session_types::{
    Artifact, CompileFault, Decision, Disclosure as PromptDisclosure,
    DisplayField as ProtoDisplayField, InitError, Localized, PropsProblem, PullProblem,
    SessionMetadata, SessionStatus,
};

use crate::locale::Locale;

/// The policy's verdict on the wire — the same four for the applicant, at
/// the end of their run, and for the consumer, in the session's view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionView {
    Approved,
    Rejected,
    RejectedRetryable,
    Review,
}

impl DecisionView {
    const ALL: [DecisionView; 4] = [
        DecisionView::Approved,
        DecisionView::Rejected,
        DecisionView::RejectedRetryable,
        DecisionView::Review,
    ];

    /// The length of its JSON string.
    fn width(self) -> usize {
        serde_json::to_string(&self).map_or(0, |s| s.len())
    }
}

impl From<Decision> for DecisionView {
    fn from(d: Decision) -> Self {
        match d {
            Decision::Approved => DecisionView::Approved,
            Decision::Rejected => DecisionView::Rejected,
            Decision::RejectedRetryable => DecisionView::RejectedRetryable,
            Decision::Review => DecisionView::Review,
        }
    }
}

/// Why a session could not be prepared to run, as the consumer reads it in the
/// session's view: `{"kind": "pull", "artifact": …, "problem": …}`;
/// `{"kind": "compile", "problem": …}` with what the problem names beside it —
/// an artifact, a plugin by the reference it is pinned by, or an interface by
/// its name; or `{"kind": "props", "at": …,
/// "problem": …}`, `at` the place in the props as they spell it
/// (`props.people[1].name`) — for `missing`, the object a required field is
/// missing from. Each problem is one of a fixed set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InitErrorView {
    Pull {
        artifact: ArtifactView,
        problem: PullProblemView,
    },
    Compile(CompileProblemView),
    Props {
        at: String,
        problem: PropsProblemView,
    },
}

impl From<&InitError> for InitErrorView {
    fn from(error: &InitError) -> Self {
        match error {
            InitError::Compile(fault) => InitErrorView::Compile(fault.into()),
            InitError::Pull { artifact, problem } => InitErrorView::Pull {
                artifact: artifact.into(),
                problem: (*problem).into(),
            },
            InitError::Props(fault) => InitErrorView::Props {
                at: fault.at.clone(),
                problem: fault.problem.into(),
            },
        }
    }
}

/// See [`Artifact`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArtifactView {
    Policy,
    Plugin { reference: String },
}

impl From<&Artifact> for ArtifactView {
    fn from(artifact: &Artifact) -> Self {
        match artifact {
            Artifact::Policy => ArtifactView::Policy,
            Artifact::Plugin(reference) => ArtifactView::Plugin {
                reference: reference.clone(),
            },
        }
    }
}

/// See [`CompileFault`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "problem", rename_all = "snake_case")]
pub enum CompileProblemView {
    NotAComponent { artifact: ArtifactView },
    ReservedExport { artifact: ArtifactView },
    CatalogInvalid { artifact: ArtifactView },
    CatalogsPastCap,
    UnsatisfiedImport { interface: String },
    ExportedTwice { interface: String },
    MismatchedImport { interface: String },
    MissingExport { interface: String },
    ModelsMismatched { artifact: ArtifactView },
    ModelsShared { interface: String },
    Invalid,
    TooLarge,
    OutOfMemory,
}

impl From<&CompileFault> for CompileProblemView {
    fn from(fault: &CompileFault) -> Self {
        match fault {
            CompileFault::NotAComponent(a) => Self::NotAComponent { artifact: a.into() },
            CompileFault::ReservedExport(a) => Self::ReservedExport { artifact: a.into() },
            CompileFault::CatalogInvalid(a) => Self::CatalogInvalid { artifact: a.into() },
            CompileFault::CatalogsPastCap => Self::CatalogsPastCap,
            CompileFault::Unsatisfied(i) => Self::UnsatisfiedImport {
                interface: i.as_str().into(),
            },
            CompileFault::ExportedTwice(i) => Self::ExportedTwice {
                interface: i.as_str().into(),
            },
            CompileFault::Mismatched(i) => Self::MismatchedImport {
                interface: i.as_str().into(),
            },
            CompileFault::MissingExport(i) => Self::MissingExport {
                interface: i.as_str().into(),
            },
            CompileFault::ModelsMismatched(a) => Self::ModelsMismatched { artifact: a.into() },
            CompileFault::ModelsShared(i) => Self::ModelsShared {
                interface: i.as_str().into(),
            },
            CompileFault::Invalid => Self::Invalid,
            CompileFault::TooLarge => Self::TooLarge,
            CompileFault::OutOfMemory => Self::OutOfMemory,
        }
    }
}

/// See [`PullProblem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PullProblemView {
    NotFound,
    Refused,
    NotAsPinned,
    Malformed,
    NoWasmLayer,
    KeyMissing,
    KeyUnused,
    KeyDoesNotOpen,
    KeyNotReleased,
    ModelUnnamed,
    ModelEncrypted,
}

impl From<PullProblem> for PullProblemView {
    fn from(p: PullProblem) -> Self {
        match p {
            PullProblem::NotFound => PullProblemView::NotFound,
            PullProblem::Refused => PullProblemView::Refused,
            PullProblem::NotAsPinned => PullProblemView::NotAsPinned,
            PullProblem::Malformed => PullProblemView::Malformed,
            PullProblem::NoWasmLayer => PullProblemView::NoWasmLayer,
            PullProblem::KeyMissing => PullProblemView::KeyMissing,
            PullProblem::KeyUnused => PullProblemView::KeyUnused,
            PullProblem::KeyDoesNotOpen => PullProblemView::KeyDoesNotOpen,
            PullProblem::KeyNotReleased => PullProblemView::KeyNotReleased,
            PullProblem::ModelUnnamed => PullProblemView::ModelUnnamed,
            PullProblem::ModelEncrypted => PullProblemView::ModelEncrypted,
        }
    }
}

/// See [`PropsProblem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PropsProblemView {
    ShouldBeBool,
    ShouldBeWholeNumber,
    ShouldBeNumber,
    ShouldBeOneCharacter,
    ShouldBeString,
    ShouldBeArray,
    ShouldBeObject,
    Unholdable,
    NotACase,
    OutOfRange,
    UnknownField,
    Missing,
    NotDeclared,
    NotJson,
    TooLong,
}

impl From<PropsProblem> for PropsProblemView {
    fn from(p: PropsProblem) -> Self {
        match p {
            PropsProblem::ShouldBeBool => Self::ShouldBeBool,
            PropsProblem::ShouldBeWholeNumber => Self::ShouldBeWholeNumber,
            PropsProblem::ShouldBeNumber => Self::ShouldBeNumber,
            PropsProblem::ShouldBeOneCharacter => Self::ShouldBeOneCharacter,
            PropsProblem::ShouldBeString => Self::ShouldBeString,
            PropsProblem::ShouldBeArray => Self::ShouldBeArray,
            PropsProblem::ShouldBeObject => Self::ShouldBeObject,
            PropsProblem::Unholdable => Self::Unholdable,
            PropsProblem::NotACase => Self::NotACase,
            PropsProblem::OutOfRange => Self::OutOfRange,
            PropsProblem::UnknownField => Self::UnknownField,
            PropsProblem::Missing => Self::Missing,
            PropsProblem::NotDeclared => Self::NotDeclared,
            PropsProblem::NotJson => Self::NotJson,
            PropsProblem::TooLong => Self::TooLong,
        }
    }
}

/// How much shorter `value`'s JSON is than the longest of `all`'s.
/// `value` as a JSON response whose length does not depend on `decision`:
/// whitespace after the document, which JSON reads past, makes up the
/// difference to the longest verdict's name. The host sees the length of
/// every response, through TLS that pads nothing, and must not read the
/// verdict off it.
pub fn json_hiding_decision<T: Serialize>(value: &T, decision: Option<DecisionView>) -> Response {
    let Ok(mut body) = serde_json::to_vec(value) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if let Some(decision) = decision {
        let longest = DecisionView::ALL
            .iter()
            .map(|d| d.width())
            .max()
            .unwrap_or(0);
        body.resize(body.len() + longest - decision.width(), b' ');
    }
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// `value` as a JSON response of its [`step`]'s length, whitespace after the
/// document, which JSON reads past, making up the difference. The host sees
/// the length of every response, through TLS that pads nothing: a body within
/// `base` tells it nothing of what the body holds, and one past it only which
/// step it took.
pub fn json_in_step<T: Serialize>(value: &T, base: usize) -> Response {
    let Ok(mut body) = serde_json::to_vec(value) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    body.resize(step(body.len(), base), b' ');
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// The length a body of `len` bytes is padded to: `base`, or past it the next
/// power of two. A screen past the base is the policy's to size — a prefilled
/// value, a long consent — so it gets few lengths to pick from: one a doubling,
/// where Padmé's finer steps (Nikitin et al., PETS 2019), at most 12% wasted,
/// left some eighty up to 256 KiB. What it costs is up to twice the bytes of a
/// body past the base, which an honest screen seldom is.
pub fn step(len: usize, base: usize) -> usize {
    if len <= base {
        return base;
    }
    len.checked_next_power_of_two().unwrap_or(len)
}

/// The pinned policy of a session, echoed to the consumer: the full OCI
/// reference plus its `sha256:<hex>` digest substring, and every plugin fused
/// alongside it — none of it bound by the session's quote, which binds the id
/// alone; the channel is what vouches for it. Shared by the create response
/// (`CreateSessionResponse`) and the read view (`SessionView`). All refs are
/// digest-pinned — the TEE only ever runs digest-pinned artifacts.
#[derive(Serialize)]
pub struct ResolvedPolicyView {
    /// Full pinned OCI reference from session metadata / request.
    pub reference: String,
    /// Convenience: the `sha256:<hex>` digest substring extracted from
    /// `reference`.
    pub digest: String,
    /// Every plugin fused into the session's composition, in pin order —
    /// the complete set of artifact digests (with the policy above) that
    /// build the cwasm the TEE runs.
    pub plugins: Vec<PluginView>,
}

/// One plugin pinned into a session's composition, echoed to the consumer.
#[derive(Serialize)]
pub struct PluginView {
    /// Full pinned OCI reference of the plugin artifact.
    pub reference: String,
    /// `sha256:<hex>` digest substring extracted from `reference`.
    pub digest: String,
}

impl PluginView {
    /// Build a view from a sealed plugin pin, extracting the digest from its
    /// pinned ref.
    pub fn from_pin(pin: &session_types::PluginPin) -> Self {
        Self {
            reference: pin.reference.clone(),
            digest: crate::policy_pull::split_pinned_ref(&pin.reference)
                .map(|(_, d)| d.to_string())
                .unwrap_or_default(),
        }
    }
}

/// A session's status on the wire, the same strings for its consumer and its
/// applicant's page: its record's, and `expired` for a running session whose
/// `expires_at` has come ([`SessionMetadata::expired_at`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusView {
    Unspecified,
    Running,
    Completed,
    InitFailed,
    Expired,
}

impl StatusView {
    /// The status of the session `metadata` holds, at `now`.
    pub fn of(metadata: &SessionMetadata, now: u64) -> Self {
        match metadata.status {
            SessionStatus::Running if metadata.expired_at(now) => Self::Expired,
            SessionStatus::Running => Self::Running,
            SessionStatus::Completed => Self::Completed,
            SessionStatus::InitFailed => Self::InitFailed,
            SessionStatus::Unspecified => Self::Unspecified,
        }
    }
}

/// Disclosure envelope schema version. Bumped only when the wire
/// shape (envelope or any inner field shape) changes incompatibly.
/// SDKs read `version` and pick the right deserializer.
pub const ENVELOPE_VERSION: u32 = 1;

/// Public contract carried inside the age-encrypted disclosure entry.
/// Self-describing: SDKs only need age + a JSON parser, no proto.
///
/// `reason` from `prompt-disclosure` is intentionally **not** here —
/// the consumer authored the policy and already knows what each
/// disclosure means; including a policy-controlled string would be a
/// covert channel for arbitrary outbound data.
///
/// `session_id` is embedded as defense-in-depth: the per-session
/// metadata set commitment already binds the list to its session,
/// but a redundant in-envelope copy lets a consumer holding a
/// disclosure apart from its pull also verify the binding without
/// round-tripping to the TEE.
#[derive(Serialize)]
pub struct DisclosureEnvelope {
    pub version: u32,
    pub session_id: String,
    pub fields: Vec<DisplayField>,
}

/// Wire shape for the **sealed envelope to the consumer**. Just the
/// policy-declared `key` text-ref and the data; no label.
///
/// Rationale: the consumer authored the policy and dispatches by the
/// literal `key` string (`"passport_number"`, `"first_name"`, ...).
/// Translations live in the per-session text registry inside the
/// TEE — sending them in the envelope would otherwise leak non-user-
/// locale variants the applicant never saw on consent.
#[derive(Serialize)]
pub struct DisplayField {
    pub key: String,
    pub value: String,
}

/// Wire shape for the **applicant consent screen**. `label` is
/// pre-resolved to the applicant's locale by the server — frontend
/// renders the string verbatim, no client-side i18n. The raw `key`
/// text-ref is surfaced alongside and the consent UI always shows
/// it — user is the sole auditor on this screen, so the full
/// (key, label, value) triple is rendered with nothing suppressed.
#[derive(Serialize)]
pub struct ConsentFieldView {
    pub key: String,
    pub label: String,
    pub value: String,
    /// Where the value's letters are of more than one writing system, or its
    /// digits of more than one number system; none when neither is.
    pub mixed: Option<MixedView>,
}

/// The stretches of a consent value the page marks, found by api in the value
/// it shows ([`engine_types::writing`]).
#[derive(Serialize)]
pub struct MixedView {
    /// None when the letters are of one writing system.
    pub letters: Option<LettersView>,
    /// The digits are of more than one number system.
    pub digits: bool,
    /// Each as `[start, end)`, in characters (code points).
    pub marked: Vec<[usize; 2]>,
}

/// Writing systems go by their ISO 15924 codes.
#[derive(Serialize)]
pub struct LettersView {
    /// The one most of the letters are in.
    pub main: &'static str,
    /// Those of the marked letters.
    pub others: Vec<&'static str>,
}

impl From<Mixed> for MixedView {
    fn from(mixed: Mixed) -> Self {
        MixedView {
            letters: mixed.letters.map(|letters| LettersView {
                main: letters.main,
                others: letters.others,
            }),
            digits: mixed.digits,
            marked: mixed.marked.into_iter().map(|r| [r.start, r.end]).collect(),
        }
    }
}

// --- domain → dto conversion ---
//
// The engine already resolved every ref at the action boundary, so the
// domain [`ProtoDisplayField`] carries the machine `key` and the full
// `label` translation set directly. Rendering here is registry-free —
// just a locale pick — which is what lets a read render without the
// policy component (self-contained sealed prompt).

/// Envelope-shape conversion: `f.key` is already the machine identifier
/// the consumer SDK dispatches on. Used by the persister when sealing
/// disclosures for the consumer.
pub fn display_field_from_proto(f: &ProtoDisplayField) -> DisplayField {
    DisplayField {
        key: f.key.clone(),
        value: f.value.clone(),
    }
}

/// Consent-screen conversion. `f.key` is the machine identifier;
/// `f.label` is the resolved translation set, locale-picked and
/// sanitised. The value is policy free-text, displayed verbatim, with the
/// stretches the page marks.
pub fn consent_field_view_from_proto(f: &ProtoDisplayField, locale: &Locale) -> ConsentFieldView {
    ConsentFieldView {
        key: f.key.clone(),
        label: pick_localized(&f.label, locale),
        value: f.value.clone(),
        mixed: writing::mixed(&f.value).map(MixedView::from),
    }
}

/// Shared helper: a resolved [`Localized`] set → applicant-facing string
/// for the request locale (`en` fallback), sanitised. Empty when the set
/// carries no translation rows.
pub fn pick_localized(localized: &Localized, locale: &Locale) -> String {
    match locale.pick(&localized.translations) {
        Some(picked) => engine_types::sanitize::sanitize_text_value(picked),
        None => String::new(),
    }
}

/// [`pick_localized`] for a text that takes formatting: its line breaks stay.
pub fn pick_formatted(localized: &Localized, locale: &Locale) -> String {
    match locale.pick(&localized.translations) {
        Some(picked) => engine_types::sanitize::sanitize_formatted_text(picked),
        None => String::new(),
    }
}

/// Content digest of a consent-disclosure prompt — the binding between the
/// screen the applicant AUDITED and the fields api SEALS on accept.
///
/// This is what authorizes a seal at all, and the only place the applicant
/// enters the chain. The `/input` consent submit echoes this (host-minted) hex
/// digest; the handler recomputes it over the session's own `current_prompt` and
/// refuses an ACCEPT that does not match (409). Since the sole mint site is
/// `views::consent_view` over the value it rendered, a match means shown and
/// sealed are the same bytes — which matters because `current_prompt` was
/// authored by the execution-worker, the one process here that runs
/// adversary-supplied code. Without this equality api would be sealing whatever
/// that process last wrote.
///
/// It also closes the show==seal TOCTOU it was first written for: if
/// `current_prompt` advanced between render and accept (a stale second tab, a
/// concurrent round), the echoed digest is stale and the accept is rejected —
/// rather than sealing a disclosure the applicant never saw.
///
/// Covers everything the applicant audits on the screen — the disclosed
/// `(key, label, value)` fields in order, the reason, the requester, and the
/// declared-vocabulary count — so any change to what would be sealed, or to whom
/// / why, changes the digest. Locale-independent: the whole translation set is
/// hashed, not the locale-picked string.
pub fn consent_disclosure_digest(d: &PromptDisclosure) -> String {
    // Just SHA-256 over the prompt's JSON. Deterministic because `Disclosure` is
    // map/float-free (only Vec/String/usize), so equal values always serialize to
    // identical bytes — and both call sites hash the SAME `current_prompt` value,
    // so exact byte-canonicality isn't required, only that serialization is a pure
    // function of the value. JSON's own delimiters keep field boundaries
    // unambiguous. (If a `HashMap` field is ever added to this type, switch to an
    // order-independent encoding.)
    let json = serde_json::to_vec(d).expect("PromptDisclosure is always serializable");
    hex::encode(Sha256::digest(json))
}

#[cfg(test)]
mod tests {
    use super::*;
    use session_types::{Disclosure as PromptDisclosure, Translation};

    /// A running session reads as expired from its `expires_at` on, and one
    /// that ended before reads as it ended.
    #[test]
    fn a_running_session_reads_as_expired_from_its_time() {
        let at = |status| SessionMetadata {
            status,
            expires_at: 100,
            ..Default::default()
        };
        let wire = |status, now| serde_json::to_value(StatusView::of(&at(status), now)).unwrap();
        assert_eq!(wire(SessionStatus::Running, 99), "running");
        assert_eq!(wire(SessionStatus::Running, 100), "expired");
        assert_eq!(wire(SessionStatus::Completed, 1_000), "completed");
        assert_eq!(wire(SessionStatus::InitFailed, 1_000), "init_failed");
    }

    fn loc(text: &str) -> Localized {
        Localized {
            translations: vec![Translation {
                language: "en".into(),
                text: text.into(),
            }],
        }
    }

    fn field(key: &str, value: &str) -> ProtoDisplayField {
        ProtoDisplayField {
            key: key.into(),
            label: loc(&format!("{key} label")),
            value: value.into(),
        }
    }

    fn disclosure() -> PromptDisclosure {
        PromptDisclosure {
            fields: vec![field("first_name", "Alice"), field("dob", "1990-01-01")],
            reason: Some(loc("To open an account")),
            requester: loc("Acme Trading"),
            total_declared: 12,
        }
    }

    /// A consent value carries the stretches the page marks, found in the
    /// value it shows; one in a single writing system carries none.
    #[test]
    fn a_consent_value_carries_its_marks() {
        let view = |value: &str| {
            serde_json::to_value(consent_field_view_from_proto(
                &field("full_name", value),
                &Locale::default(),
            ))
            .unwrap()
        };
        assert_eq!(
            view("JO\u{041D}N SMITH")["mixed"],
            serde_json::json!({
                "letters": { "main": "Latn", "others": ["Cyrl"] },
                "digits": false,
                "marked": [[2, 3]],
            })
        );
        assert_eq!(view("JOHN SMITH")["mixed"], serde_json::Value::Null);
    }

    #[test]
    fn digest_is_deterministic_and_64_hex() {
        let a = consent_disclosure_digest(&disclosure());
        assert_eq!(a, consent_disclosure_digest(&disclosure()));
        assert_eq!(a.len(), 64, "sha256 → 64 hex chars");
    }

    #[test]
    fn digest_changes_with_sealed_content_or_recipient() {
        let base = consent_disclosure_digest(&disclosure());

        // A changed field VALUE (the data that leaks) — the core show==seal bind.
        let mut d = disclosure();
        d.fields[0].value = "Bob".into();
        assert_ne!(
            base,
            consent_disclosure_digest(&d),
            "value change must move the digest"
        );

        // A changed field KEY.
        let mut d = disclosure();
        d.fields[1].key = "nationality".into();
        assert_ne!(
            base,
            consent_disclosure_digest(&d),
            "key change must move the digest"
        );

        // An ADDED field (D1 ⊂ D2) — the classic "seal more than was shown".
        let mut d = disclosure();
        d.fields.push(field("passport_number", "X123"));
        assert_ne!(
            base,
            consent_disclosure_digest(&d),
            "added field must move the digest"
        );

        // A changed requester (WHO it is disclosed to).
        let mut d = disclosure();
        d.requester = loc("Evil Corp");
        assert_ne!(
            base,
            consent_disclosure_digest(&d),
            "requester change must move the digest"
        );
    }

    #[test]
    fn field_order_is_significant() {
        let a = consent_disclosure_digest(&disclosure());
        let mut d = disclosure();
        d.fields.swap(0, 1);
        assert_ne!(
            a,
            consent_disclosure_digest(&d),
            "reordered fields are a different screen"
        );
    }

    #[test]
    fn field_boundaries_do_not_collide() {
        // With identical labels, ("ab", "") and ("a", "b") must not collide —
        // JSON's own delimiters keep the key/value boundary unambiguous.
        let lbl = loc("L");
        let a = PromptDisclosure {
            fields: vec![ProtoDisplayField {
                key: "ab".into(),
                label: lbl.clone(),
                value: String::new(),
            }],
            ..Default::default()
        };
        let b = PromptDisclosure {
            fields: vec![ProtoDisplayField {
                key: "a".into(),
                label: lbl,
                value: "b".into(),
            }],
            ..Default::default()
        };
        assert_ne!(consent_disclosure_digest(&a), consent_disclosure_digest(&b));
    }

    /// A response carrying a verdict is as long whichever the verdict, and
    /// still reads as the JSON it was.
    #[tokio::test]
    async fn a_response_is_as_long_whichever_the_verdict() {
        #[derive(Serialize)]
        struct View {
            status: &'static str,
            decision: DecisionView,
        }
        let mut lengths = Vec::new();
        for decision in DecisionView::ALL {
            let response = json_hiding_decision(
                &View {
                    status: "completed",
                    decision,
                },
                Some(decision),
            );
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("the body");
            let read: serde_json::Value = serde_json::from_slice(&body).expect("still JSON");
            assert_eq!(read["decision"], serde_json::to_value(decision).unwrap());
            lengths.push(body.len());
        }
        assert!(lengths.windows(2).all(|w| w[0] == w[1]), "{lengths:?}");
    }

    /// A step holds its body, never shrinks as the body grows, and past the
    /// base takes one length a doubling: from 32 KiB to 4 MiB, eight in all.
    #[test]
    fn a_step_holds_its_body_and_takes_one_length_a_doubling() {
        let base = 32 * 1024;
        let mut last = 0;
        let mut lengths = std::collections::BTreeSet::new();
        for len in (0..4 * 1024 * 1024).step_by(997) {
            let padded = step(len, base);
            assert!(padded >= len.max(base), "{len} → {padded}");
            if len <= base {
                assert_eq!(padded, base, "{len} → {padded}");
            } else {
                assert!(padded < 2 * len, "{len} → {padded}");
            }
            assert!(padded >= last, "{len} → {padded}, after {last}");
            last = padded;
            lengths.insert(padded);
        }
        assert_eq!(
            lengths.into_iter().collect::<Vec<_>>(),
            (15..=22).map(|k| 1 << k).collect::<Vec<usize>>()
        );
        assert_eq!(step(base + 1, base), 2 * base);
    }

    /// Bodies within the base cross at one length, and still read as they
    /// were written.
    #[tokio::test]
    async fn bodies_within_the_base_cross_at_one_length() {
        let values = [
            serde_json::json!({"status": "completed", "decision": "approved"}),
            serde_json::json!({"name": "Li"}),
            serde_json::json!({"name": "Alexandra Konstantinopolskaya-Wright"}),
        ];
        let mut lengths = Vec::new();
        for value in &values {
            let response = json_in_step(value, 1024);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("the body");
            let read: serde_json::Value = serde_json::from_slice(&body).expect("still JSON");
            assert_eq!(&read, value);
            lengths.push(body.len());
        }
        assert_eq!(lengths, [1024; 3]);
    }

    use session_types::InterfaceName;

    /// An init error reads as it was kept: a plugin by its reference, an import
    /// or a missing export by its interface name, the problem by its name.
    #[test]
    fn an_init_error_reads_as_it_was_kept() {
        let view = |e: InitError| serde_json::to_value(InitErrorView::from(&e)).unwrap();
        let face_detect = format!("ghcr.io/enclavid/face-detect@sha256:{}", "ab".repeat(32));
        assert_eq!(
            view(InitError::Pull {
                artifact: Artifact::Plugin(face_detect.clone()),
                problem: PullProblem::KeyUnused,
            }),
            serde_json::json!({
                "kind": "pull",
                "artifact": { "kind": "plugin", "reference": face_detect },
                "problem": "key_unused",
            })
        );
        let twice = InterfaceName::new("acme:kyc/ocr@0.1.0").unwrap();
        assert_eq!(
            view(InitError::Compile(CompileFault::ExportedTwice(twice))),
            serde_json::json!({
                "kind": "compile",
                "problem": "exported_twice",
                "interface": "acme:kyc/ocr@0.1.0",
            })
        );
        assert_eq!(
            view(InitError::Compile(CompileFault::NotAComponent(
                Artifact::Policy
            ))),
            serde_json::json!({
                "kind": "compile",
                "problem": "not_a_component",
                "artifact": { "kind": "policy" },
            })
        );
        let name = InterfaceName::new("enclavid:well-known/photo@0.1.0").unwrap();
        assert_eq!(
            view(InitError::Compile(CompileFault::Unsatisfied(name))),
            serde_json::json!({
                "kind": "compile",
                "problem": "unsatisfied_import",
                "interface": "enclavid:well-known/photo@0.1.0",
            })
        );
        let policy = InterfaceName::new("enclavid:policy/policy@0.2.0").unwrap();
        assert_eq!(
            view(InitError::Compile(CompileFault::MissingExport(policy))),
            serde_json::json!({
                "kind": "compile",
                "problem": "missing_export",
                "interface": "enclavid:policy/policy@0.2.0",
            })
        );
        assert_eq!(
            view(InitError::Compile(CompileFault::OutOfMemory)),
            serde_json::json!({ "kind": "compile", "problem": "out_of_memory" })
        );
        assert_eq!(
            view(InitError::Props(session_types::PropsFault {
                at: "props.people[1].name".into(),
                problem: session_types::PropsProblem::ShouldBeString,
            })),
            serde_json::json!({
                "kind": "props",
                "at": "props.people[1].name",
                "problem": "should_be_string",
            })
        );
    }
}
