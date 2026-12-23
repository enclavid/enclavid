use std::sync::Arc;
use std::time::Duration;

use axum::extract::multipart::Field;
use axum::extract::{DefaultBodyLimit, Multipart, Path};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, post};

use session_types::{
    Capture, CaptureKind, Event, FrameRange, MAX_MEDIA_BYTES, MediaResult, Navigation,
    NavigationAction, PhotoCapture, Prompt, SessionState, VideoCapture, VideoGuide, with_answers,
};
use tokio::time::timeout;

use crate::limits::{
    APPLICANT_INPUT_BODY_LIMIT, MAX_FORM_VALUES_BYTES, MAX_GUIDES_PART_BYTES, UPLOAD_GRACE_MS,
};
use crate::state::AppState;

use super::round::SessionRunCtx;
use super::views::awaiting;
use super::{consent, form};

/// Route factory. Auth attached at router level via
/// `.layer(auth())` — see `applicant::router`.
pub(super) fn post_input() -> MethodRouter<Arc<AppState>> {
    post(input).layer(DefaultBodyLimit::max(APPLICANT_INPUT_BODY_LIMIT))
}

/// POST /api/v1/sessions/{id}/input/{awaiting_seq}/{slot_id} — submits applicant
/// input for the screen the session is currently awaiting.
///
/// `awaiting_seq` names the wait the answer is for (`SessionState::awaiting_seq`),
/// as the page was given it with the prompt. An answer to another wait than the
/// session's — a second tap that arrived after the first moved the session on, a
/// retry of a round whose reply was lost, another tab — is refused (409) with the
/// wait that is current, before its body is read, so the page shows where the
/// session stands instead of the answer being taken for the next step's.
///
/// `slot_id` shapes:
///   * `media` — the capture the current `Prompt::Media` asks for (see
///     [`read_capture`]); builds an [`Event::Media`]. A prompt with a time
///     limit takes the capture only whole by its deadline, by this side's
///     clock ([`capture_deadline_ms`]); past it — one not started, or one
///     still arriving — the round runs with an [`Event::TimedOut`] instead,
///     whatever is unread dropped: the page keeps the time, and this side
///     holds it to it.
///   * `consent` — text part `accepted=true|false` plus a `disclosure_hash`
///     (the host-minted digest of the screen the applicant confirmed); builds
///     an [`Event::ConsentDisclosure`]. On accept the digest must match the
///     current disclosure or the round is refused (409) — show == seal.
///   * `form` — text part `action`, the key of the action pressed, then for
///     an action that validates a `values` part: each field's answer by its
///     key, as JSON (see [`form_event`]); builds an [`Event::Form`]. Answers
///     the fields refuse are 422, with each field's fault; answers past what
///     the session keeps, 422 with the form's.
///   * `back`, `forward` — no parts: a press of the screen's button of that
///     name (see [`leave`]); builds an [`Event::Navigation`].
///   * `timed-out` — no parts: the page's word that the time of a media
///     prompt with a time limit ran out; builds an [`Event::TimedOut`].
///
/// The `slot_id` must match the kind/shape of the prompt persisted as
/// `current_prompt`. A mismatch returns 409 (kind/shape desync) or 400
/// (unknown slot id) — the desync is surfaced explicitly rather than
/// silently reinterpreting the body, which could trip fraud heuristics
/// downstream.
async fn input(
    Path((session_id, awaiting_seq, slot_id)): Path<(String, u64, String)>,
    mut ctx: SessionRunCtx,
    multipart: Multipart,
) -> Response {
    let Some(session_state) = ctx.session_state.take() else {
        // /input fires with the assumption that /connect already
        // persisted at least one rendered prompt. If state is None
        // here, either /connect never reached this far (frontend
        // bug — going to /input without /connect succeeding) or
        // /connect ran but the listener silently failed to persist
        // (engine bug). 409 (not 404): the session itself exists
        // (auth passed), but its engine state isn't initialised —
        // a precondition failure, consistent with the
        // wrong-prompt-shape branches in `build_event`. Log enough to
        // disambiguate either cause.
        safe_logger::debug!(
            "/input/{slot_id}: session_state missing for {session_id} — \
             /connect either never ran or its persistence step did \
             not commit before this /input arrived",
        );
        return StatusCode::CONFLICT.into_response();
    };
    if awaiting_seq != session_state.awaiting_seq {
        return moved_on(&session_state, &ctx);
    }
    let event: Result<Event, Refused> = match slot_id.as_str() {
        "media" => match capture_deadline_ms(&session_state) {
            Some(deadline) => {
                by_deadline(
                    deadline,
                    super::now_ms(),
                    media_event(&session_state, multipart),
                )
                .await
            }
            None => media_event(&session_state, multipart).await,
        }
        .map_err(Refused::from),
        "consent" => consent_event(&session_state, multipart)
            .await
            .map_err(Refused::from),
        "form" => form_event(&session_state, multipart).await,
        "back" => leave(&session_state, NavigationAction::Back).map_err(Refused::from),
        "forward" => leave(&session_state, NavigationAction::Forward).map_err(Refused::from),
        "timed-out" => match session_state.current_prompt.as_ref() {
            Some(Prompt::Media(spec)) if spec.time_limit_secs.is_some() => Ok(Event::TimedOut),
            _ => Err(StatusCode::CONFLICT.into()),
        },
        _ => Err(StatusCode::BAD_REQUEST.into()),
    };
    match event {
        Ok(event) => ctx.run(session_state, event).await.into_response(),
        Err(refused) => refused.into_response(),
    }
}

/// Why an answer is refused: with a status alone, or as a form refuses its
/// answers.
enum Refused {
    Status(StatusCode),
    Form(form::Refusal),
}

impl From<StatusCode> for Refused {
    fn from(status: StatusCode) -> Self {
        Refused::Status(status)
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        match self {
            Refused::Status(status) => status.into_response(),
            Refused::Form(refusal) => refusal.into_response(),
        }
    }
}

/// When the capture of a media prompt with a time limit must be whole, by this
/// side's clock: its start, its limit, and [`UPLOAD_GRACE_MS`] for what the
/// page recorded to arrive; 0 for one the page has not started. None for a
/// prompt without a limit.
fn capture_deadline_ms(session_state: &SessionState) -> Option<u64> {
    let Some(Prompt::Media(spec)) = session_state.current_prompt.as_ref() else {
        return None;
    };
    let limit = spec.time_limit_secs?;
    Some(session_state.started_at_ms.map_or(0, |started| {
        started
            .saturating_add(u64::from(limit) * 1000)
            .saturating_add(UPLOAD_GRACE_MS)
    }))
}

/// The capture `read` yields, or [`Event::TimedOut`] where it has not by
/// `deadline_ms`, `now_ms` being this side's clock now: nothing is read past
/// it, and what was is dropped.
async fn by_deadline(
    deadline_ms: u64,
    now_ms: u64,
    read: impl Future<Output = Result<Event, StatusCode>>,
) -> Result<Event, StatusCode> {
    if deadline_ms <= now_ms {
        return Ok(Event::TimedOut);
    }
    let left = Duration::from_millis(deadline_ms - now_ms);
    timeout(left, read).await.unwrap_or(Ok(Event::TimedOut))
}

/// The refusal of an answer to where the session no longer is: 409, with the
/// wait it is in now, as `/connect` would answer it.
pub(super) fn moved_on(session_state: &SessionState, ctx: &SessionRunCtx) -> Response {
    let Some(progress) = awaiting(session_state, &ctx.locale) else {
        return StatusCode::CONFLICT.into_response();
    };
    let mut response = progress.into_response();
    *response.status_mut() = StatusCode::CONFLICT;
    response
}

/// The capture the media prompt the session awaits asks for.
async fn media_event(session: &SessionState, multipart: Multipart) -> Result<Event, StatusCode> {
    let Some(Prompt::Media(spec)) = session.current_prompt.as_ref() else {
        // The page is at a capture but the policy awaits something else.
        return Err(StatusCode::CONFLICT);
    };
    let capture = read_capture(&spec.kind, multipart, MAX_MEDIA_BYTES).await?;
    Ok(Event::Media(MediaResult { capture }))
}

/// The answers to the form the session awaits: a text part `action`, the key
/// of the action pressed, then a `values` part, each field's answer by its key
/// as JSON, checked by [`form::submission`] — `{}` for an action that does not
/// validate. The page sends `values` for every action, the JSON padded with
/// whitespace so that the two parts come to one length, whatever the answers. A
/// part out of place, or one more, is malformed (400); a `values` part past
/// [`MAX_FORM_VALUES_BYTES`] is too large (413); answers past what the session
/// keeps with those it has are refused (422) with the form's fault.
async fn form_event(session: &SessionState, mut multipart: Multipart) -> Result<Event, Refused> {
    let Some(Prompt::Form(spec)) = session.current_prompt.as_ref() else {
        return Err(StatusCode::CONFLICT.into());
    };
    let action = next_part(&mut multipart, "action")
        .await?
        .text()
        .await
        .map_err(|e| e.status())?;
    let values = match multipart.next_field().await.map_err(|e| e.status())? {
        None => None,
        Some(field) if field.name() == Some("values") => {
            let bytes = field.bytes().await.map_err(|e| e.status())?;
            if bytes.len() > MAX_FORM_VALUES_BYTES {
                return Err(StatusCode::PAYLOAD_TOO_LARGE.into());
            }
            no_more_parts(&mut multipart).await?;
            Some(bytes)
        }
        Some(_) => return Err(StatusCode::BAD_REQUEST.into()),
    };
    let submission = form::submission(spec, &action, values.as_deref()).map_err(Refused::Form)?;
    if with_answers(&session.answers, &submission.values).is_err() {
        return Err(Refused::Form(form::Refusal::AnswersFull));
    }
    Ok(Event::Form(submission))
}

/// A press of a button that leaves the screen the session awaits: refused
/// (409) where the screen has no such button. On a media prompt with a time
/// limit that the page has started, the press is an [`Event::TimedOut`]
/// instead: what the capture asks was shown with the start, so leaving it is
/// how its time runs out, and a policy is not asked for another challenge by
/// stepping away from one.
fn leave(session: &SessionState, action: NavigationAction) -> Result<Event, StatusCode> {
    let has = |n: &Navigation| match action {
        NavigationAction::Back => n.back.is_some(),
        NavigationAction::Forward => n.forward.is_some(),
    };
    if !session.navigation.as_ref().is_some_and(has) {
        return Err(StatusCode::CONFLICT);
    }
    Ok(match session.current_prompt.as_ref() {
        Some(Prompt::Media(spec))
            if spec.time_limit_secs.is_some() && session.started_at_ms.is_some() =>
        {
            Event::TimedOut
        }
        _ => Event::Navigation(action),
    })
}

/// The consent answer, checked against the disclosure the session awaits.
async fn consent_event(session: &SessionState, multipart: Multipart) -> Result<Event, StatusCode> {
    let Some(Prompt::ConsentDisclosure(d)) = session.current_prompt.as_ref() else {
        return Err(StatusCode::CONFLICT);
    };
    let (accepted, submitted_digest) = read_consent(multipart).await?;
    consent::authorize(d, accepted, submitted_digest.as_deref())?;
    Ok(Event::ConsentDisclosure(accepted))
}

/// Read the capture a media prompt asks for, of its `kind`, from its parts:
///   * `photo` — one JPEG, for a photo;
///   * `video` — the WebM, for a video, then a `guides` part: where the page
///     saw each of the prompt's guides held, as JSON pairs of frame indices
///     `[[first, last], …]`, one for each guide, in the prompt's order. The
///     guides themselves are the prompt's, copied here: the page names only
///     the frames.
///
/// A part out of place, one missing, or one more is a malformed answer (400).
///
/// The capture may hold at most `budget` bytes: the media budget the worker's
/// `MediaResult` decoder enforces. Applied here as well, and the duplication
/// is the point rather than an oversight. This side can answer the
/// applicant's browser with a 413; the worker can only refuse the round,
/// which reaches the applicant as a failed session. So the cap belongs where
/// the good error is, and it belongs at the worker too because the worker
/// accepts any attested guest and cannot assume its caller ran this code.
///
/// A body past `APPLICANT_INPUT_BODY_LIMIT` surfaces as a multipart error, and
/// `MultipartError::status` is what keeps it a 413 rather than a 400.
async fn read_capture(
    kind: &CaptureKind,
    mut multipart: Multipart,
    budget: usize,
) -> Result<Capture, StatusCode> {
    let capture = match kind {
        CaptureKind::Photo(spec) => Capture::Photo(PhotoCapture {
            photo: media_part(&mut multipart, "photo", budget).await?,
            guide: spec.guide.clone(),
        }),
        CaptureKind::Video(spec) => {
            let video = media_part(&mut multipart, "video", budget).await?;
            let guides = guides_part(&mut multipart, &spec.guides).await?;
            Capture::Video(VideoCapture { video, guides })
        }
    };
    no_more_parts(&mut multipart).await?;
    Ok(capture)
}

/// That no part is left: one more is a malformed answer (400).
async fn no_more_parts(multipart: &mut Multipart) -> Result<(), StatusCode> {
    match multipart.next_field().await.map_err(|e| e.status())? {
        Some(_) => Err(StatusCode::BAD_REQUEST),
        None => Ok(()),
    }
}

/// The next part, which must be named `name`.
async fn next_part<'a>(multipart: &'a mut Multipart, name: &str) -> Result<Field<'a>, StatusCode> {
    let field = multipart
        .next_field()
        .await
        .map_err(|e| e.status())?
        .ok_or(StatusCode::BAD_REQUEST)?;
    if field.name() != Some(name) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(field)
}

/// The next part, which must be named `name`: the applicant's bytes, at most
/// `budget` of them.
async fn media_part(
    multipart: &mut Multipart,
    name: &str,
    budget: usize,
) -> Result<Vec<u8>, StatusCode> {
    let bytes = next_part(multipart, name)
        .await?
        .bytes()
        .await
        .map_err(|e| e.status())?;
    if bytes.len() > budget {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(bytes.to_vec())
}

/// A video's `guides` part, paired with the prompt's `guides`: one range for
/// each, its guide the prompt's and its frames the page's. A range must not
/// end before it begins; anything else about the frames is for a check to
/// verify against the video.
async fn guides_part(
    multipart: &mut Multipart,
    guides: &[VideoGuide],
) -> Result<Vec<FrameRange>, StatusCode> {
    let bytes = next_part(multipart, "guides")
        .await?
        .bytes()
        .await
        .map_err(|e| e.status())?;
    if bytes.len() > MAX_GUIDES_PART_BYTES {
        return Err(StatusCode::BAD_REQUEST);
    }
    let pairs: Vec<(u32, u32)> =
        serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    if pairs.len() != guides.len() || pairs.iter().any(|(first, last)| first > last) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(guides
        .iter()
        .zip(pairs)
        .map(|(guide, (first, last))| FrameRange {
            guide: guide.clone(),
            first,
            last,
        })
        .collect())
}

/// Pull the consent answer from a consent multipart payload: the required
/// `accepted=true|false` flag and the optional `disclosure_hash` — the hex
/// digest of the disclosure screen the applicant confirmed, echoed back so
/// `build_event` can bind an ACCEPT to exactly that screen (show == seal).
/// Returns `(accepted, disclosure_hash)`; a body with no `accepted` part is
/// malformed (400).
async fn read_consent(mut multipart: Multipart) -> Result<(bool, Option<String>), StatusCode> {
    let mut accepted: Option<bool> = None;
    let mut disclosure_hash: Option<String> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        match field.name() {
            Some("accepted") => {
                let text = field.text().await.map_err(|_| StatusCode::BAD_REQUEST)?;
                accepted = Some(matches!(text.as_str(), "true" | "1"));
            }
            Some("disclosure_hash") => {
                disclosure_hash = Some(field.text().await.map_err(|_| StatusCode::BAD_REQUEST)?);
            }
            _ => {}
        }
    }
    Ok((accepted.ok_or(StatusCode::BAD_REQUEST)?, disclosure_hash))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::extract::FromRequest;
    use axum::http::Request;
    use session_types::{
        FaceGuide, Field, FieldKind, FormAction, FormSpec, FormSubmission, HeadTurnGuide,
        Localized, MediaSpec, PhotoFaceGuide, PhotoGuide, PhotoSpec, VideoSpec,
    };

    use super::*;

    const SELFIE: PhotoGuide = PhotoGuide::Face(PhotoFaceGuide { width: 0.5 });

    const FACE: VideoGuide = VideoGuide::Face(FaceGuide {
        width: 0.5,
        hold_ms: 1000,
        grace_ms: 300,
    });
    const TURN: VideoGuide = VideoGuide::HeadTurn(HeadTurnGuide {
        degrees: -30,
        hold_ms: 800,
        grace_ms: 300,
    });

    fn photo_kind() -> CaptureKind {
        CaptureKind::Photo(PhotoSpec {
            guide: Some(SELFIE),
            review_hint: None,
        })
    }

    /// A video of two guides.
    fn video_kind() -> CaptureKind {
        CaptureKind::Video(VideoSpec {
            guides: vec![FACE, TURN],
        })
    }

    /// A multipart body of `parts`, each a name and its bytes, as the page
    /// sends one.
    async fn multipart(parts: &[(&str, &[u8])]) -> Multipart {
        const BOUNDARY: &str = "capture-boundary";
        let mut body = Vec::new();
        for (name, bytes) in parts {
            body.extend_from_slice(
                format!(
                    "--{BOUNDARY}\r\nContent-Disposition: form-data; \
                     name=\"{name}\"; filename=\"{name}\"\r\n\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(bytes);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        let request = Request::builder()
            .header(
                "content-type",
                format!("multipart/form-data; boundary={BOUNDARY}"),
            )
            .body(Body::from(body))
            .unwrap();
        Multipart::from_request(request, &()).await.unwrap()
    }

    /// A capture is read as its kind is: a photo's one JPEG with the prompt's
    /// guide, a video's data with ranges that take the prompt's guides, the
    /// page naming only the frames.
    #[tokio::test]
    async fn a_capture_is_read_with_the_prompts_guides() {
        let photo = read_capture(
            &photo_kind(),
            multipart(&[("photo", b"jpeg")]).await,
            MAX_MEDIA_BYTES,
        )
        .await;
        assert_eq!(
            photo,
            Ok(Capture::Photo(PhotoCapture {
                photo: b"jpeg".to_vec(),
                guide: Some(SELFIE),
            }))
        );
        let video = read_capture(
            &video_kind(),
            multipart(&[("video", b"webm"), ("guides", b"[[0, 10], [11, 30]]")]).await,
            MAX_MEDIA_BYTES,
        )
        .await;
        assert_eq!(
            video,
            Ok(Capture::Video(VideoCapture {
                video: b"webm".to_vec(),
                guides: vec![
                    FrameRange {
                        guide: FACE,
                        first: 0,
                        last: 10,
                    },
                    FrameRange {
                        guide: TURN,
                        first: 11,
                        last: 30,
                    },
                ],
            }))
        );
    }

    /// An answer not of the prompt's shape is malformed: a part of another
    /// kind, one missing, one more, ranges not one for each guide, a range
    /// that ends before it begins, ranges that are not JSON.
    #[tokio::test]
    async fn an_answer_not_of_the_prompts_shape_is_refused() {
        let photo: (&str, &[u8]) = ("photo", b"jpeg");
        let video: (&str, &[u8]) = ("video", b"webm");
        let guides: (&str, &[u8]) = ("guides", b"[[0, 10], [11, 30]]");
        let answers: [(CaptureKind, Vec<(&str, &[u8])>); 8] = [
            (photo_kind(), vec![video]),
            (photo_kind(), vec![photo, photo]),
            (video_kind(), vec![video]),
            (video_kind(), vec![guides, video]),
            (video_kind(), vec![video, guides, photo]),
            (video_kind(), vec![video, ("guides", b"[[0, 10]]")]),
            (
                video_kind(),
                vec![video, ("guides", b"[[0, 10], [30, 11]]")],
            ),
            (video_kind(), vec![video, ("guides", b"zero to ten")]),
        ];
        for (kind, parts) in answers {
            let names: Vec<&str> = parts.iter().map(|(name, _)| *name).collect();
            assert_eq!(
                read_capture(&kind, multipart(&parts).await, MAX_MEDIA_BYTES).await,
                Err(StatusCode::BAD_REQUEST),
                "{names:?}"
            );
        }
    }

    /// A capture past the budget is refused as too large.
    #[tokio::test]
    async fn a_capture_past_the_budget_is_refused() {
        let parts: [(&str, &[u8]); 1] = [("photo", b"jpeg")];
        assert_eq!(
            read_capture(&photo_kind(), multipart(&parts).await, 3).await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
    }

    /// Multipart parts, each a name and its bytes.
    type Parts = &'static [(&'static str, &'static [u8])];

    /// The status a refusal is answered with.
    fn status<T>(result: Result<T, Refused>) -> Result<T, StatusCode> {
        result.map_err(|refused| refused.into_response().status())
    }

    /// A form of one required text input, sent by `continue`.
    fn form() -> Prompt {
        Prompt::Form(FormSpec {
            fields: vec![Field {
                key: "city".into(),
                required: true,
                kind: FieldKind::TextInput {
                    min_length: None,
                    max_length: 256,
                },
                ..Default::default()
            }],
            actions: vec![FormAction {
                key: "continue".into(),
                validate: true,
                ..Default::default()
            }],
            ..Default::default()
        })
    }

    /// A session awaiting `prompt`, with a back button and no forward one,
    /// started at `started_at_ms`.
    fn awaiting_with_back(prompt: Prompt, started_at_ms: Option<u64>) -> SessionState {
        SessionState {
            current_prompt: Some(prompt),
            navigation: Some(Navigation {
                back: Some(Localized::default()),
                forward: None,
            }),
            started_at_ms,
            ..Default::default()
        }
    }

    /// A form's answers come as its action and then its values. A part out of
    /// place or one more is malformed, answers the fields refuse are 422, and
    /// answers where no form is asked are out of place.
    #[tokio::test]
    async fn a_form_is_answered_by_its_action_and_values() {
        let asked = awaiting_with_back(form(), None);
        let answered = |parts: Parts| {
            let asked = asked.clone();
            async move { status(form_event(&asked, multipart(parts).await).await) }
        };
        assert_eq!(
            answered(&[("action", b"continue"), ("values", br#"{"city": "Bern"}"#)]).await,
            Ok(Event::Form(FormSubmission {
                action: "continue".into(),
                values: vec![session_types::Answer {
                    key: "city".into(),
                    value: session_types::FieldValue::Text("Bern".into()),
                }],
            }))
        );
        let malformed: [Parts; 3] = [
            &[("values", b"{}"), ("action", b"continue")],
            &[("action", b"continue"), ("answers", b"{}")],
            &[
                ("action", b"continue"),
                ("values", b"{}"),
                ("values", b"{}"),
            ],
        ];
        for parts in malformed {
            assert_eq!(answered(parts).await, Err(StatusCode::BAD_REQUEST));
        }
        assert_eq!(
            answered(&[("action", b"continue"), ("values", b"{}")]).await,
            Err(StatusCode::UNPROCESSABLE_ENTITY)
        );
        let capture = awaiting_with_back(Prompt::Media(MediaSpec::default()), None);
        assert_eq!(
            status(form_event(&capture, multipart(&[("action", b"continue")]).await).await),
            Err(StatusCode::CONFLICT)
        );
    }

    /// Answers the fields take but the session cannot keep with those it has
    /// are refused (422) with the form's fault.
    #[tokio::test]
    async fn answers_past_what_the_session_keeps_are_refused() {
        let mut asked = awaiting_with_back(form(), None);
        asked.answers = vec![session_types::Answer {
            key: "notes".into(),
            value: session_types::FieldValue::Text(
                "n".repeat(engine_types::limits::MAX_ANSWERS_BYTES - 40),
            ),
        }];
        assert!(with_answers(&asked.answers, &[]).is_ok());
        let values = format!(r#"{{"city": "{}"}}"#, "B".repeat(200));
        let refused = form_event(
            &asked,
            multipart(&[("action", b"continue"), ("values", values.as_bytes())]).await,
        )
        .await
        .unwrap_err()
        .into_response();
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(refused.into_body(), usize::MAX)
            .await
            .unwrap();
        let read: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(
            read,
            serde_json::json!({"faults": [], "form": "answers-too-long"})
        );
        assert_eq!(body.len(), crate::limits::SCREEN_STEP_BYTES);
    }

    /// A press is taken where the screen has the button, and refused where it
    /// has not. On a media prompt with a time limit, once started, it is a
    /// time-out; before the start, or with no limit, it is the press.
    #[test]
    fn a_press_is_of_a_button_the_screen_has() {
        let back = Event::Navigation(NavigationAction::Back);
        let capture = |time_limit_secs| {
            Prompt::Media(MediaSpec {
                time_limit_secs,
                ..Default::default()
            })
        };
        let asked = awaiting_with_back(form(), None);
        assert_eq!(leave(&asked, NavigationAction::Back), Ok(back.clone()));
        assert_eq!(
            leave(&asked, NavigationAction::Forward),
            Err(StatusCode::CONFLICT)
        );
        let no_buttons = SessionState {
            navigation: None,
            ..asked
        };
        assert_eq!(
            leave(&no_buttons, NavigationAction::Back),
            Err(StatusCode::CONFLICT)
        );
        let pressed = |prompt, started_at_ms| {
            leave(
                &awaiting_with_back(prompt, started_at_ms),
                NavigationAction::Back,
            )
        };
        assert_eq!(pressed(capture(Some(30)), None), Ok(back.clone()));
        assert_eq!(pressed(capture(Some(30)), Some(5_000)), Ok(Event::TimedOut));
        assert_eq!(pressed(capture(None), Some(5_000)), Ok(back));
    }

    /// A prompt with a time limit has its capture's deadline at its start, its
    /// limit and the upload's grace on; one not started, already; one without
    /// a limit, none.
    #[test]
    fn a_timed_capture_is_due_by_its_start_limit_and_grace() {
        let waiting = |time_limit_secs, started_at_ms| SessionState {
            current_prompt: Some(Prompt::Media(session_types::MediaSpec {
                time_limit_secs,
                ..Default::default()
            })),
            started_at_ms,
            ..Default::default()
        };
        assert_eq!(capture_deadline_ms(&waiting(Some(30), None)), Some(0));
        assert_eq!(
            capture_deadline_ms(&waiting(Some(30), Some(5_000))),
            Some(35_000 + UPLOAD_GRACE_MS)
        );
        assert_eq!(capture_deadline_ms(&waiting(None, None)), None);
        assert_eq!(capture_deadline_ms(&SessionState::default()), None);
    }

    /// A capture whole by its deadline is taken; one still arriving at it is
    /// cut there and becomes a time-out, however early its request began; and
    /// past the deadline nothing is read at all.
    #[tokio::test]
    async fn a_capture_still_arriving_at_its_deadline_is_a_time_out() {
        let whole = async { Ok(Event::Navigation(NavigationAction::Back)) };
        assert_eq!(
            by_deadline(50, 0, whole).await,
            Ok(Event::Navigation(NavigationAction::Back))
        );
        let trickling = std::future::pending::<Result<Event, StatusCode>>();
        assert_eq!(by_deadline(50, 0, trickling).await, Ok(Event::TimedOut));
        let unread = async { panic!("a body read past its deadline") };
        assert_eq!(by_deadline(50, 50, unread).await, Ok(Event::TimedOut));
    }
}
