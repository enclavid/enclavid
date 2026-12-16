//! JSON-serializable view types and converters for the run-triggering
//! handlers (`/connect`, `/input`). Keep purely data-shape — no I/O, no
//! AppState. Everything here is used by both connect.rs and input.rs.
//!
//! Consent-related field shapes (`DisplayField`, `ConsentFieldView`)
//! live in [`crate::dto`] — the persister and the view layer share
//! dto types so the applicant frontend and the consumer SDK see
//! consistent JSON shapes per audience.
//!
//! Locale resolution is **server-side**: every text-ref the policy
//! emits is resolved to a single string for the request's
//! `Accept-Language` preference, with `en` fallback. The frontend
//! never sees a per-locale translation map.

use axum::response::{IntoResponse, Response};
use serde::Serialize;

use engine_types::limits::GUIDE_OVAL_ASPECT;
use session_types::{
    ActionStyle, Autocomplete, CalendarDate, CameraFacing, CaptureKind, CapturePreferences,
    Disclosure as PromptDisclosure, Field, FieldKind, FieldValue, FormSpec, Localized,
    MAX_MEDIA_BYTES, MediaSpec, Navigation, OptionItem, OptionStyle, PhotoGuide, Prompt,
    SessionState, Shape, VideoGuide,
};
// The run outcome comes back from the execution-worker as the `engine_rpc::RunStatus`
// wire mirror (it wraps the same session_types `Screen` / `Decision`).
use engine_rpc::RunStatus;

use crate::dto::{self, DecisionView};
use crate::locale::Locale;

/// Response for run-triggering endpoints (`init`, `input`). Internally-tagged
/// enum — the `status` field carries the variant discriminator, other fields
/// carry variant-specific payload.
// One a request: not worth a box.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SessionProgress {
    Completed {
        decision: DecisionView,
    },
    AwaitingInput {
        /// Which of the session's waits this is (`SessionState::awaiting_seq`).
        /// The page names it in the answer — `/input/{awaiting_seq}/{slot}` — so
        /// an answer to an earlier wait is refused with the one that is current.
        awaiting_seq: u64,
        request: RequestView,
        navigation: NavigationView,
    },
}

/// The buttons that leave the screen unanswered, each as its label in the
/// request's locale; none where the screen has no such button. A press is
/// sent to `input/{awaiting_seq}/back` or `.../forward`.
#[derive(Serialize)]
pub struct NavigationView {
    pub back: Option<String>,
    pub forward: Option<String>,
}

/// As JSON, as long whichever the verdict — see
/// [`dto::json_hiding_decision`].
impl IntoResponse for SessionProgress {
    fn into_response(self) -> Response {
        let decision = match &self {
            SessionProgress::Completed { decision } => Some(*decision),
            SessionProgress::AwaitingInput { .. } => None,
        };
        dto::json_hiding_decision(&self, decision)
    }
}

/// JSON-friendly view of the prompt the session is awaiting input for.
/// Mirrors the domain `Prompt` variants but in a shape the frontend can
/// consume directly.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RequestView {
    /// One capture, a photo or a video. The page shows `instructions` with
    /// `icon` and the screen's buttons first, and opens the camera on the
    /// applicant's tap — `start/{awaiting_seq}`, which gates the camera
    /// permission prompt behind a deliberate tap — then sends the capture to
    /// `input/{awaiting_seq}/media`. The camera's own cancel goes back to the
    /// instructions, and the policy hears nothing of it.
    Media {
        /// The title on every screen of the capture.
        label: String,
        /// Icon name, one of the host's own (`enclavid:host-icons/icons`)
        /// — the frontend draws it from its bundled SVG library. Icon
        /// names never reach the consumer envelope.
        icon: Option<String>,
        /// What the applicant is about to do, shown before the camera.
        instructions: String,
        /// The short text over the camera.
        camera_label: String,
        /// The camera, and how the device is held.
        preferences: PreferencesView,
        /// What the capture records; none in a prompt with a time limit the
        /// page has not started: the page starts the prompt to be given it.
        capture: Option<CaptureKindView>,
        /// The most bytes the capture may be; past it the upload is refused
        /// with 413. The frontend fits the capture under this rather than
        /// under a number of its own, so the two cannot drift apart.
        max_upload_bytes: usize,
        /// The seconds the applicant has for the capture, from when the page
        /// starts it; none where the prompt has no limit.
        time_limit_secs: Option<u16>,
        /// What is left of that limit since the page started the capture, in
        /// milliseconds by api's clock; none before the start, and where there
        /// is no limit.
        remaining_ms: Option<u64>,
    },
    /// A form: fields the applicant fills in, and the actions that send it.
    /// The answers go to `input/{awaiting_seq}/form` as the key of the action
    /// pressed, then each field's answer by its key; answers the fields refuse
    /// come back as 422, with each field's fault.
    Form {
        title: String,
        description: Option<String>,
        /// In the order the page shows them.
        fields: Vec<FieldView>,
        /// Under the fields, in this order.
        actions: Vec<ActionView>,
    },
    Consent {
        fields: Vec<dto::ConsentFieldView>,
        /// None for a screen that gives no reason.
        reason: Option<String>,
        /// Human-readable name of the party that requested this
        /// verification, resolved from the disclosure's `requester`
        /// via the policy's text registry. Surfaced in the consent
        /// screen header so the applicant sees exactly to whom the
        /// disclosure is being made.
        requester: String,
        /// Host-minted digest of THIS exact disclosure screen. The
        /// frontend echoes it back as `disclosure_hash` on the consent
        /// accept; the input handler refuses an accept whose digest no
        /// longer matches `current_prompt` (stale tab / concurrent
        /// round), so the runtime never seals a disclosure the applicant
        /// did not audit (show == seal). See
        /// [`dto::consent_disclosure_digest`].
        disclosure_digest: String,
        /// Covert-channel bandwidth of the `disclosure-fields`
        /// vocabulary — the only embedded kind whose keys reach the
        /// consumer envelope. Frontend renders `total_declared` vs
        /// `used_in_call` so the applicant sees "wide vocabulary, few
        /// shown". Resolved engine-side and sealed into the prompt, so
        /// the read path surfaces it without the policy component.
        disclosure_schema: DisclosureSchema,
    },
}

/// Covert-channel visibility for the composition's `disclosure-fields`
/// vocabulary. The composition can encode at most
/// `log2(total_declared)` bits per `DisplayField.key`, and "wide
/// vocabulary with few shown" (`total_declared >> used_in_call`) is the
/// visual signal of possible synonym-encoding (`country_a / country_b /
/// …`). `total_declared` is the DISTINCT declared-key count of the
/// composition's one list, the policy's, computed and sealed
/// engine-side; the full key list is intentionally NOT surfaced — the
/// bare count is the load-bearing signal.
#[derive(Serialize)]
pub struct DisclosureSchema {
    /// Distinct `disclosure-field` keys the whole composition can
    /// resolve, deduped. Sealed into the prompt engine-side.
    pub total_declared: usize,
    /// How many of those keys this consent-disclosure prompt surfaces.
    /// `used_in_call ≤ MAX_CONSENT_FIELDS`.
    pub used_in_call: usize,
}

/// One field of a form, in the request's locale.
#[derive(Serialize)]
pub struct FieldView {
    /// The name its answer is sent by.
    pub key: String,
    pub label: String,
    pub description: Option<String>,
    pub placeholder: Option<String>,
    pub required: bool,
    /// The HTML `autocomplete` token; none for none.
    pub autocomplete: Option<Autocomplete>,
    /// The error under the field; none for none.
    pub error: Option<String>,
    #[serde(flatten)]
    pub kind: FieldKindView,
}

/// What a field takes, its rules, and the answer it is filled in with. A day
/// is written `YYYY-MM-DD`, as an HTML date input writes it.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FieldKindView {
    TextInput {
        min_length: Option<u32>,
        max_length: u32,
        value: Option<String>,
    },
    Textarea {
        min_length: Option<u32>,
        max_length: u32,
        value: Option<String>,
    },
    EmailInput {
        value: Option<String>,
    },
    PhoneInput {
        default_country_code: Option<u16>,
        value: Option<String>,
    },
    NumberInput {
        min: Option<f64>,
        max: Option<f64>,
        step: Option<f64>,
        value: Option<f64>,
    },
    DatePicker {
        earliest: Option<String>,
        latest: Option<String>,
        value: Option<String>,
    },
    Checkbox {
        value: Option<bool>,
    },
    RadioGroup {
        options: Vec<OptionView>,
        style: OptionStyleView,
        value: Option<String>,
    },
    CheckboxGroup {
        options: Vec<OptionView>,
        min_selected: Option<u32>,
        max_selected: Option<u32>,
        style: OptionStyleView,
        value: Option<Vec<String>>,
    },
    Dropdown {
        options: Vec<OptionView>,
        value: Option<String>,
    },
}

/// One option of a field.
#[derive(Serialize)]
pub struct OptionView {
    /// What the answer gives when it is picked.
    pub value: String,
    pub label: String,
    /// Icon name, one of the host's own; none for the text alone.
    pub icon: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionStyleView {
    Rows,
    Cards,
}

/// One way to send a form: a button under its fields.
#[derive(Serialize)]
pub struct ActionView {
    /// What the answers are sent with as the action pressed.
    pub key: String,
    pub label: String,
    /// Icon name, one of the host's own; none for the text alone.
    pub icon: Option<String>,
    /// Whether it checks the fields and sends the answers.
    pub validate: bool,
    /// Whether Enter in a field presses it: the first of the form's that does.
    pub submit: bool,
    pub style: ActionStyleView,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStyleView {
    Primary,
    Secondary,
    Tertiary,
}

/// Mirrors `session_types::CaptureKind`.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CaptureKindView {
    /// One frame.
    Photo {
        /// What the camera shows, if anything.
        guide: Option<PhotoGuideView>,
        /// Post-capture review-screen check ("Make sure the MRZ is
        /// sharp, no glare"); none: no review screen.
        review_hint: Option<String>,
    },
    /// A video, recorded while guides are shown.
    Video {
        /// What the video asks, in order.
        guides: Vec<VideoGuideView>,
    },
}

/// What a capture asks of the camera and of how the device is held.
#[derive(Debug, PartialEq, Serialize)]
pub struct PreferencesView {
    pub camera: CameraFacingView,
    /// Whether the page offers switching to the other camera.
    pub camera_switch: bool,
    /// How the device may be held: both when the policy named neither.
    pub orientations: OrientationsView,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraFacingView {
    Front,
    Rear,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct OrientationsView {
    pub portrait: bool,
    pub landscape: bool,
}

/// Mirrors `session_types::Shape`. Tagged JSON enum so the frontend can
/// dispatch via the `kind` field.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShapeView {
    /// A rectangle at the centre of the frame.
    Rect {
        /// Its width:height aspect (passport ≈ 1.42, ID-1 ≈ 1.59).
        aspect: f32,
    },
    /// An oval at the centre of the frame.
    Oval {
        /// As a fraction of the frame's shorter side.
        width: f32,
        /// As a fraction of the frame's shorter side: the width times the
        /// oval's fixed proportion, worked out here so the page draws it as
        /// it is told.
        height: f32,
    },
}

/// Mirrors `session_types::PhotoGuide`, tagged as [`ShapeView`] is.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PhotoGuideView {
    /// A shape the applicant fills, and says with the shutter they have.
    Shape {
        shape: ShapeView,
        /// What the applicant fits into it, in the request's locale.
        label: String,
    },
    /// A face the page finds in the oval it draws, and takes the photo of
    /// once it fills it.
    Face {
        /// The oval's width, as a fraction of the frame's shorter side.
        width: f32,
        /// Its height, worked out here as an `oval`'s is.
        height: f32,
    },
}

/// Mirrors `session_types::VideoGuide`, tagged as [`ShapeView`] is.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VideoGuideView {
    /// A shape the applicant says with a button they have followed.
    Shape {
        shape: ShapeView,
        /// What the applicant lines up with it, in the request's locale.
        label: String,
        /// How long it is held after the button, in milliseconds.
        hold_ms: u16,
    },
    /// A face the page finds at the centre of the frame, and draws an oval
    /// for.
    Face {
        /// The oval's width, as a fraction of the frame's shorter side.
        width: f32,
        /// Its height, worked out here as an `oval`'s is.
        height: f32,
        /// How long the face stays there, in milliseconds.
        hold_ms: u16,
        /// The longest break in the hold the page forgives, in milliseconds.
        grace_ms: u16,
    },
    /// A turn of the head the page reads.
    HeadTurn {
        /// How far, negative to the applicant's left.
        degrees: i8,
        /// How long it is held, in milliseconds.
        hold_ms: u16,
        /// The longest break in the hold the page forgives, in milliseconds.
        grace_ms: u16,
    },
    /// A face the page finds in an oval, as for `Face`, then lights with the
    /// screen around the oval, one colour after another.
    FaceFlashes {
        /// The oval's width, as a fraction of the frame's shorter side.
        width: f32,
        /// Its height, worked out here as an `oval`'s is.
        height: f32,
        /// Each as `#rrggbb`, in the order shown.
        colors: Vec<String>,
        /// How long each is shown, in milliseconds.
        flash_ms: u16,
        /// The longest break in the flashes the page forgives, in
        /// milliseconds.
        grace_ms: u16,
    },
}

/// A round's result as the applicant sees it: the decision, or the wait it
/// ended in — numbered `awaiting_seq`, as the round persisted it.
pub(super) fn progress_from(
    status: RunStatus,
    locale: &Locale,
    awaiting_seq: u64,
) -> SessionProgress {
    match status {
        RunStatus::Completed(decision) => SessionProgress::Completed {
            decision: decision.into(),
        },
        // A round's wait is not started yet.
        RunStatus::AwaitingInput(screen) => awaiting_view(
            awaiting_seq,
            &screen.prompt,
            screen.navigation.as_ref(),
            None,
            locale,
        ),
    }
}

/// The wait `state` is in, as the page is given it; `None` when it awaits
/// nothing.
pub(super) fn awaiting(state: &SessionState, locale: &Locale) -> Option<SessionProgress> {
    let prompt = state.current_prompt.as_ref()?;
    Some(awaiting_view(
        state.awaiting_seq,
        prompt,
        state.navigation.as_ref(),
        state.started_at_ms,
        locale,
    ))
}

/// The wait numbered `awaiting_seq` on the screen of `prompt` and
/// `navigation`, with `started_at_ms` when the page started a media prompt.
fn awaiting_view(
    awaiting_seq: u64,
    prompt: &Prompt,
    navigation: Option<&Navigation>,
    started_at_ms: Option<u64>,
    locale: &Locale,
) -> SessionProgress {
    SessionProgress::AwaitingInput {
        awaiting_seq,
        request: match prompt {
            Prompt::Media(spec) => media_view(spec, started_at_ms, locale),
            Prompt::ConsentDisclosure(d) => consent_view(d, locale),
            Prompt::Form(spec) => form_view(spec, locale),
        },
        navigation: NavigationView {
            back: navigation
                .and_then(|n| n.back.as_ref())
                .map(|text| dto::pick_localized(text, locale)),
            forward: navigation
                .and_then(|n| n.forward.as_ref())
                .map(|text| dto::pick_localized(text, locale)),
        },
    }
}

pub(super) fn consent_view(d: &PromptDisclosure, locale: &Locale) -> RequestView {
    RequestView::Consent {
        fields: d
            .fields
            .iter()
            .map(|f| dto::consent_field_view_from_proto(f, locale))
            .collect(),
        reason: d
            .reason
            .as_ref()
            .map(|reason| dto::pick_localized(reason, locale)),
        requester: dto::pick_localized(&d.requester, locale),
        disclosure_schema: DisclosureSchema {
            // Distinct declared-key count, resolved + sealed engine-side.
            total_declared: d.total_declared,
            used_in_call: d.fields.len(),
        },
        // Binds this rendered screen to the accept the applicant will send
        // back (show == seal); recomputed + checked in `input::build_event`.
        disclosure_digest: dto::consent_disclosure_digest(d),
    }
}

fn media_view(spec: &MediaSpec, started_at_ms: Option<u64>, locale: &Locale) -> RequestView {
    // What the capture asks is given only once a limit's time runs, so it is
    // not known before.
    let shown = spec.time_limit_secs.is_none() || started_at_ms.is_some();
    RequestView::Media {
        label: dto::pick_localized(&spec.label, locale),
        // Already the icon name (engine deref'd the ref); the frontend draws
        // it from its bundled library.
        icon: spec.icon.clone(),
        instructions: dto::pick_formatted(&spec.instructions, locale),
        camera_label: dto::pick_localized(&spec.camera_label, locale),
        preferences: preferences_view(spec.preferences),
        capture: shown.then(|| capture_kind_view(&spec.kind, locale)),
        max_upload_bytes: crate::limits::APPLICANT_INPUT_BODY_LIMIT.min(MAX_MEDIA_BYTES),
        time_limit_secs: spec.time_limit_secs,
        remaining_ms: spec
            .time_limit_secs
            .zip(started_at_ms)
            .map(|(limit, started)| remaining_ms(limit, started, super::now_ms())),
    }
}

fn form_view(spec: &FormSpec, locale: &Locale) -> RequestView {
    let pick = |text: &Localized| dto::pick_localized(text, locale);
    RequestView::Form {
        title: pick(&spec.title),
        description: spec
            .description
            .as_ref()
            .map(|text| dto::pick_formatted(text, locale)),
        fields: spec.fields.iter().map(|f| field_view(f, locale)).collect(),
        actions: spec
            .actions
            .iter()
            .map(|a| ActionView {
                key: a.key.clone(),
                label: pick(&a.label),
                icon: a.icon.clone(),
                validate: a.validate,
                submit: a.submit,
                style: match a.style {
                    ActionStyle::Primary => ActionStyleView::Primary,
                    ActionStyle::Secondary => ActionStyleView::Secondary,
                    ActionStyle::Tertiary => ActionStyleView::Tertiary,
                },
            })
            .collect(),
    }
}

fn field_view(field: &Field, locale: &Locale) -> FieldView {
    let pick = |text: &Localized| dto::pick_localized(text, locale);
    let value = field.value.as_ref();
    let text = || match value {
        Some(FieldValue::Text(text)) => Some(text.clone()),
        _ => None,
    };
    let selected = || match value {
        Some(FieldValue::Selected(picked)) => Some(picked.clone()),
        _ => None,
    };
    let options = |options: &[OptionItem]| {
        options
            .iter()
            .map(|o| OptionView {
                value: o.value.clone(),
                label: pick(&o.label),
                icon: o.icon.clone(),
            })
            .collect()
    };
    let style = |style: OptionStyle| match style {
        OptionStyle::Rows => OptionStyleView::Rows,
        OptionStyle::Cards => OptionStyleView::Cards,
    };
    let kind = match &field.kind {
        FieldKind::TextInput {
            min_length,
            max_length,
        } => FieldKindView::TextInput {
            min_length: *min_length,
            max_length: *max_length,
            value: text(),
        },
        FieldKind::Textarea {
            min_length,
            max_length,
        } => FieldKindView::Textarea {
            min_length: *min_length,
            max_length: *max_length,
            value: text(),
        },
        FieldKind::EmailInput => FieldKindView::EmailInput { value: text() },
        FieldKind::PhoneInput {
            default_country_code,
        } => FieldKindView::PhoneInput {
            default_country_code: *default_country_code,
            value: text(),
        },
        FieldKind::NumberInput { min, max, step } => FieldKindView::NumberInput {
            min: *min,
            max: *max,
            step: *step,
            value: match value {
                Some(FieldValue::Number(number)) => Some(*number),
                _ => None,
            },
        },
        FieldKind::DatePicker { earliest, latest } => FieldKindView::DatePicker {
            earliest: earliest.map(day),
            latest: latest.map(day),
            value: match value {
                Some(FieldValue::Date(date)) => Some(day(*date)),
                _ => None,
            },
        },
        FieldKind::Checkbox => FieldKindView::Checkbox {
            value: match value {
                Some(FieldValue::Checked(checked)) => Some(*checked),
                _ => None,
            },
        },
        FieldKind::RadioGroup {
            options: items,
            style: look,
        } => FieldKindView::RadioGroup {
            options: options(items),
            style: style(*look),
            value: selected(),
        },
        FieldKind::CheckboxGroup {
            options: items,
            min_selected,
            max_selected,
            style: look,
        } => FieldKindView::CheckboxGroup {
            options: options(items),
            min_selected: *min_selected,
            max_selected: *max_selected,
            style: style(*look),
            value: match value {
                Some(FieldValue::SelectedList(picked)) => Some(picked.clone()),
                _ => None,
            },
        },
        FieldKind::Dropdown { options: items } => FieldKindView::Dropdown {
            options: options(items),
            value: selected(),
        },
    };
    FieldView {
        key: field.key.clone(),
        label: pick(&field.label),
        description: field
            .description
            .as_ref()
            .map(|text| dto::pick_formatted(text, locale)),
        placeholder: field.placeholder.as_ref().map(pick),
        required: field.required,
        autocomplete: field.autocomplete,
        error: field.error.as_ref().map(pick),
        kind,
    }
}

/// A day as an HTML date input writes it: `YYYY-MM-DD`.
fn day(date: CalendarDate) -> String {
    format!("{:04}-{:02}-{:02}", date.year, date.month, date.day)
}

/// What is left at `now_ms` of a limit of `limit_secs` started at
/// `started_at_ms`, in milliseconds.
pub(super) fn remaining_ms(limit_secs: u16, started_at_ms: u64, now_ms: u64) -> u64 {
    (u64::from(limit_secs) * 1000).saturating_sub(now_ms.saturating_sub(started_at_ms))
}

fn capture_kind_view(kind: &CaptureKind, locale: &Locale) -> CaptureKindView {
    match kind {
        CaptureKind::Photo(photo) => CaptureKindView::Photo {
            guide: photo.guide.as_ref().map(|g| photo_guide_view(g, locale)),
            review_hint: photo
                .review_hint
                .as_ref()
                .map(|hint| dto::pick_localized(hint, locale)),
        },
        CaptureKind::Video(video) => CaptureKindView::Video {
            guides: video
                .guides
                .iter()
                .map(|g| video_guide_view(g, locale))
                .collect(),
        },
    }
}

fn preferences_view(p: CapturePreferences) -> PreferencesView {
    let any = !p.orientations.portrait && !p.orientations.landscape;
    PreferencesView {
        camera: match p.camera {
            CameraFacing::Front => CameraFacingView::Front,
            CameraFacing::Rear => CameraFacingView::Rear,
        },
        camera_switch: p.camera_switch,
        orientations: OrientationsView {
            portrait: any || p.orientations.portrait,
            landscape: any || p.orientations.landscape,
        },
    }
}

fn shape_view(g: Shape) -> ShapeView {
    match g {
        Shape::Rect(r) => ShapeView::Rect { aspect: r.aspect },
        Shape::Oval(o) => ShapeView::Oval {
            width: o.width,
            height: o.width / GUIDE_OVAL_ASPECT,
        },
    }
}

fn photo_guide_view(g: &PhotoGuide, locale: &Locale) -> PhotoGuideView {
    match g {
        PhotoGuide::Shape(s) => PhotoGuideView::Shape {
            shape: shape_view(s.shape),
            label: dto::pick_localized(&s.label, locale),
        },
        PhotoGuide::Face(f) => PhotoGuideView::Face {
            width: f.width,
            height: f.width / GUIDE_OVAL_ASPECT,
        },
    }
}

fn video_guide_view(g: &VideoGuide, locale: &Locale) -> VideoGuideView {
    match g {
        VideoGuide::Shape(s) => VideoGuideView::Shape {
            shape: shape_view(s.shape),
            label: dto::pick_localized(&s.label, locale),
            hold_ms: s.hold_ms,
        },
        VideoGuide::Face(f) => VideoGuideView::Face {
            width: f.width,
            height: f.width / GUIDE_OVAL_ASPECT,
            hold_ms: f.hold_ms,
            grace_ms: f.grace_ms,
        },
        VideoGuide::HeadTurn(t) => VideoGuideView::HeadTurn {
            degrees: t.degrees,
            hold_ms: t.hold_ms,
            grace_ms: t.grace_ms,
        },
        VideoGuide::FaceFlashes(f) => VideoGuideView::FaceFlashes {
            width: f.width,
            height: f.width / GUIDE_OVAL_ASPECT,
            colors: f
                .colors
                .iter()
                .map(|c| format!("#{:02x}{:02x}{:02x}", c.red, c.green, c.blue))
                .collect(),
            flash_ms: f.flash_ms,
            grace_ms: f.grace_ms,
        },
    }
}

#[cfg(test)]
mod tests {
    use session_types::{
        Color, FaceFlashesGuide, FaceGuide, HeadTurnGuide, Localized, Orientations, PhotoFaceGuide,
        PhotoShapeGuide, PhotoSpec, RectShape, Screen, VideoShapeGuide, VideoSpec,
    };

    use super::*;

    /// The orientations a policy named reach the page as named; none named
    /// reaches it as either.
    #[test]
    fn no_orientation_named_is_either() {
        let held = |portrait, landscape| {
            preferences_view(CapturePreferences {
                orientations: Orientations {
                    portrait,
                    landscape,
                },
                ..Default::default()
            })
            .orientations
        };
        assert_eq!(
            held(true, false),
            OrientationsView {
                portrait: true,
                landscape: false
            }
        );
        assert_eq!(
            held(false, false),
            OrientationsView {
                portrait: true,
                landscape: true
            }
        );
    }

    /// A text as a catalog has it, in English.
    fn text(words: &str) -> Localized {
        Localized {
            translations: vec![session_types::Translation {
                language: "en".into(),
                text: words.into(),
            }],
        }
    }

    /// The request of a session awaiting `prompt`, started at `started_at_ms`.
    fn request(prompt: Prompt, started_at_ms: Option<u64>) -> serde_json::Value {
        let state = SessionState {
            current_prompt: Some(prompt),
            started_at_ms,
            ..Default::default()
        };
        let progress = awaiting(&state, &Locale::default()).unwrap();
        serde_json::to_value(&progress).unwrap()["request"].take()
    }

    /// The wait's number travels beside the request, not inside it, so any kind
    /// of wait carries one, as it does the screen's buttons.
    #[test]
    fn a_wait_names_its_number_beside_its_request() {
        let progress = progress_from(
            RunStatus::AwaitingInput(Screen {
                prompt: Prompt::Media(MediaSpec::default()),
                navigation: None,
            }),
            &Locale::default(),
            3,
        );
        let json = serde_json::to_value(&progress).unwrap();
        assert_eq!(json["status"], "awaiting_input");
        assert_eq!(json["awaiting_seq"], 3);
        assert_eq!(json["request"]["kind"], "media");
        assert_eq!(json["request"]["max_upload_bytes"], MAX_MEDIA_BYTES);
        assert!(json["navigation"]["back"].is_null());
        assert!(json["navigation"]["forward"].is_null());
    }

    /// The screen's buttons come as their labels, each where the screen has
    /// it.
    #[test]
    fn a_wait_names_the_buttons_of_its_screen() {
        let state = SessionState {
            current_prompt: Some(Prompt::Media(MediaSpec::default())),
            navigation: Some(Navigation {
                back: Some(text("Back")),
                forward: None,
            }),
            awaiting_seq: 2,
            ..Default::default()
        };
        let json = serde_json::to_value(awaiting(&state, &Locale::default()).unwrap()).unwrap();
        assert_eq!(json["awaiting_seq"], 2);
        assert_eq!(json["navigation"]["back"], "Back");
        assert!(json["navigation"]["forward"].is_null());
        assert!(awaiting(&SessionState::default(), &Locale::default()).is_none());
    }

    /// A form gives its fields in its order, each tagged by its kind with its
    /// rules, its error and the answer it is filled in with, then its actions.
    /// Its description keeps its line breaks, as a text that takes formatting
    /// does; its title loses them.
    #[test]
    fn a_form_gives_its_fields_and_actions() {
        let json = request(
            Prompt::Form(FormSpec {
                title: text("Your\ndetails"),
                description: Some(text("As in your document:\r\n- your name\n- your birthday")),
                fields: vec![
                    Field {
                        key: "document".into(),
                        label: text("Which document?"),
                        required: true,
                        kind: FieldKind::RadioGroup {
                            options: vec![OptionItem {
                                value: "passport".into(),
                                label: text("Passport"),
                                icon: Some("passport".into()),
                            }],
                            style: OptionStyle::Cards,
                        },
                        value: Some(FieldValue::Selected("passport".into())),
                        ..Default::default()
                    },
                    Field {
                        key: "birthday".into(),
                        label: text("Date of birth"),
                        autocomplete: Some(Autocomplete::Bday),
                        kind: FieldKind::DatePicker {
                            earliest: None,
                            latest: Some(CalendarDate {
                                year: 2008,
                                month: 1,
                                day: 9,
                            }),
                        },
                        error: Some(text("Too young")),
                        ..Default::default()
                    },
                ],
                actions: vec![session_types::FormAction {
                    key: "continue".into(),
                    label: text("Continue"),
                    icon: None,
                    validate: true,
                    submit: true,
                    style: ActionStyle::Primary,
                }],
            }),
            None,
        );
        assert_eq!(json["kind"], "form");
        assert_eq!(json["title"], "Yourdetails");
        assert_eq!(
            json["description"],
            "As in your document:\n- your name\n- your birthday"
        );
        let document = &json["fields"][0];
        assert_eq!(document["kind"], "radio_group");
        assert_eq!(document["style"], "cards");
        assert_eq!(document["options"][0]["label"], "Passport");
        assert_eq!(document["options"][0]["icon"], "passport");
        assert_eq!(document["value"], "passport");
        let birthday = &json["fields"][1];
        assert_eq!(birthday["kind"], "date_picker");
        assert_eq!(birthday["autocomplete"], "bday");
        assert_eq!(birthday["latest"], "2008-01-09");
        assert_eq!(birthday["error"], "Too young");
        assert!(birthday["value"].is_null());
        assert_eq!(json["actions"][0]["key"], "continue");
        assert_eq!(json["actions"][0]["style"], "primary");
        assert_eq!(json["actions"][0]["submit"], true);
    }

    /// A prompt with a time limit gives what its capture asks only once
    /// started, then with the time left; one without a limit gives it whole,
    /// started or not.
    #[test]
    fn a_timed_prompt_gives_its_capture_once_started() {
        let spec = |time_limit_secs| {
            Prompt::Media(MediaSpec {
                camera_label: text("Look at the camera"),
                preferences: CapturePreferences {
                    camera: CameraFacing::Front,
                    ..Default::default()
                },
                kind: CaptureKind::Video(VideoSpec {
                    guides: vec![VideoGuide::Face(FaceGuide {
                        width: 0.5,
                        hold_ms: 1000,
                        grace_ms: 300,
                    })],
                }),
                time_limit_secs,
                ..Default::default()
            })
        };

        let waiting = request(spec(Some(30)), None);
        assert_eq!(waiting["time_limit_secs"], 30);
        assert!(waiting["remaining_ms"].is_null());
        assert!(waiting["capture"].is_null());
        assert_eq!(waiting["camera_label"], "Look at the camera");
        assert_eq!(waiting["preferences"]["camera"], "front");

        let started = request(spec(Some(30)), Some(crate::applicant::now_ms()));
        assert_eq!(started["capture"]["kind"], "video");
        let left = started["remaining_ms"].as_u64().unwrap();
        assert!(left <= 30_000 && left > 25_000, "{left}");

        for started_at_ms in [None, Some(1)] {
            let whole = request(spec(None), started_at_ms);
            assert_eq!(whole["capture"]["kind"], "video");
            assert!(whole["time_limit_secs"].is_null() && whole["remaining_ms"].is_null());
        }
    }

    /// What is left of a limit runs down from it to nothing, and no further.
    #[test]
    fn the_time_left_runs_down_to_nothing() {
        assert_eq!(remaining_ms(30, 1_000, 1_000), 30_000);
        assert_eq!(remaining_ms(30, 1_000, 11_000), 20_000);
        assert_eq!(remaining_ms(30, 1_000, 31_000), 0);
        assert_eq!(remaining_ms(30, 1_000, 99_000), 0);
        // A clock read before the start, as after a restart, leaves it whole.
        assert_eq!(remaining_ms(30, 5_000, 1_000), 30_000);
    }

    /// A capture is tagged by what it records, and each guide by its own kind,
    /// as the page reads them.
    #[test]
    fn a_capture_is_tagged_by_what_it_records() {
        let encoded = |kind| {
            let state = SessionState {
                current_prompt: Some(Prompt::Media(MediaSpec {
                    kind,
                    ..Default::default()
                })),
                ..Default::default()
            };
            serde_json::to_string(&awaiting(&state, &Locale::default()).unwrap()).unwrap()
        };
        let kinds = [
            CaptureKind::Photo(PhotoSpec {
                guide: Some(PhotoGuide::Shape(PhotoShapeGuide {
                    shape: Shape::Rect(RectShape { aspect: 1.42 }),
                    label: text("Your passport"),
                })),
                review_hint: Some(text("Make sure it is sharp")),
            }),
            CaptureKind::Photo(PhotoSpec {
                guide: Some(PhotoGuide::Face(PhotoFaceGuide { width: 0.5 })),
                review_hint: None,
            }),
            CaptureKind::Video(VideoSpec {
                guides: vec![
                    VideoGuide::Shape(VideoShapeGuide {
                        shape: Shape::Rect(RectShape { aspect: 1.59 }),
                        label: text("Your card"),
                        hold_ms: 2000,
                    }),
                    VideoGuide::Face(FaceGuide {
                        width: 0.5,
                        hold_ms: 1000,
                        grace_ms: 300,
                    }),
                    VideoGuide::HeadTurn(HeadTurnGuide {
                        degrees: -30,
                        hold_ms: 800,
                        grace_ms: 200,
                    }),
                    VideoGuide::FaceFlashes(FaceFlashesGuide {
                        width: 0.5,
                        colors: vec![
                            Color {
                                red: 255,
                                green: 136,
                                blue: 0,
                            },
                            Color {
                                red: 0,
                                green: 10,
                                blue: 171,
                            },
                        ],
                        flash_ms: 300,
                        grace_ms: 400,
                    }),
                ],
            }),
        ];
        let [photo, face, video] = kinds.map(encoded);
        // A photo's aspect reads as the policy gave it, not as a widened f32.
        assert!(photo.contains(r#""aspect":1.42"#), "{photo}");
        let [photo, face, video] = [photo, face, video].map(|encoded| {
            let mut json: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            json["request"]["capture"].take()
        });
        assert_eq!(photo["kind"], "photo");
        assert_eq!(photo["guide"]["kind"], "shape");
        assert_eq!(photo["guide"]["shape"]["kind"], "rect");
        assert_eq!(photo["guide"]["label"], "Your passport");
        assert_eq!(photo["review_hint"], "Make sure it is sharp");
        assert_eq!(face["guide"]["kind"], "face");
        assert!(face["guide"].get("height").is_some());
        assert!(face["review_hint"].is_null());
        assert_eq!(video["kind"], "video");
        assert_eq!(video["guides"][0]["kind"], "shape");
        assert_eq!(video["guides"][0]["shape"]["kind"], "rect");
        assert_eq!(video["guides"][0]["label"], "Your card");
        assert_eq!(video["guides"][0]["hold_ms"], 2000);
        assert_eq!(video["guides"][1]["kind"], "face");
        assert_eq!(video["guides"][1]["hold_ms"], 1000);
        assert_eq!(video["guides"][1]["grace_ms"], 300);
        assert!(video["guides"][1].get("height").is_some());
        assert_eq!(video["guides"][2]["kind"], "head_turn");
        assert_eq!(video["guides"][2]["degrees"], -30);
        assert_eq!(video["guides"][2]["grace_ms"], 200);
        assert_eq!(video["guides"][3]["kind"], "face_flashes");
        assert_eq!(video["guides"][3]["colors"][0], "#ff8800");
        assert_eq!(video["guides"][3]["colors"][1], "#000aab");
        assert_eq!(video["guides"][3]["flash_ms"], 300);
        assert_eq!(video["guides"][3]["grace_ms"], 400);
        assert!(video["guides"][3].get("height").is_some());
    }
}
