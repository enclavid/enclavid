//! WIT ⇄ sealed-domain conversions.
//!
//! Direction map:
//!   * inbound  — domain [`Event`] → WIT `event` (fed to `handle`).
//!   * outbound — WIT `media-spec` → domain [`MediaSpec`](DMediaSpec), as
//!     `capture.create` makes a prompt of it; WIT `navigation` → domain
//!     [`Navigation`](DNavigation); WIT `decision` → domain [`Decision`](DDecision).
//!
//! Every embedded ref a prompt carries (media labels / instructions / icons,
//! a form's texts, a consent screen's keys and labels) is an unforgeable WIT
//! `resource` handle into the run's [`ResourceTable`]. The policy can't
//! fabricate one, so there is nothing to validate here — instead the engine
//! DEREFERENCES each handle to the resolved data the host minted
//! (translations / icon name / DF key) when the prompt is made, and the
//! prompt's own handle carries it resolved. The store-bound handles can't
//! cross the engine→api seam, so this deref is where resolution happens; the
//! api later only picks a locale from the carried translation sets.

use wasmtime::component::{Resource, ResourceTable};

use session_types::{
    CameraFacing as DCameraFacing, Capture, CaptureKind as DCaptureKind,
    CapturePreferences as DCapturePreferences, Color as DColor, Decision as DDecision, Event,
    FaceFlashesGuide as DFaceFlashesGuide, FaceGuide as DFaceGuide, FrameRange,
    HeadTurnGuide as DHeadTurnGuide, Localized as DLocalized, MediaSpec as DMediaSpec,
    Navigation as DNavigation, NavigationAction as DNavigationAction,
    Orientations as DOrientations, OvalShape as DOvalShape, PhotoFaceGuide as DPhotoFaceGuide,
    PhotoGuide as DPhotoGuide, PhotoShapeGuide as DPhotoShapeGuide, PhotoSpec as DPhotoSpec,
    RectShape as DRectShape, Shape as DShape, VideoGuide as DVideoGuide,
    VideoShapeGuide as DVideoShapeGuide, VideoSpec as DVideoSpec,
};

use crate::embedded::{DisclosureFieldKeyRef, DisclosureFieldValueRef, IconRef, LocalizedRef};
use crate::enclavid::host_capture::{
    capture as wit_capture, photo as wit_photo, video as wit_video,
};
use crate::enclavid::host_prompt::prompt as wit_prompt;
use crate::enclavid::policy::types as wit_policy;
use crate::limits::{
    GUIDE_ASPECT_MAX, GUIDE_ASPECT_MIN, GUIDE_FACE_WIDTH_MAX, GUIDE_FACE_WIDTH_MIN,
    GUIDE_FLASH_MS_MAX, GUIDE_FLASH_MS_MIN, GUIDE_GRACE_MS_MAX, GUIDE_HEAD_TURN_DEGREES_MAX,
    GUIDE_HOLD_MS_MAX, GUIDE_OVAL_WIDTH_MAX, GUIDE_OVAL_WIDTH_MIN, MAX_FLASH_COLORS,
    MAX_VIDEO_GUIDES,
};
use crate::media::{PhotoRep, VideoRep};
use crate::prompt::FieldValueRep;

// ---------------------------------------------------------------------
// Inbound: domain Event → WIT event (a shape's text minted anew)
// ---------------------------------------------------------------------

/// Lower a domain [`Event`] into the WIT `event` the policy's `handle`
/// consumes. The captured bytes don't cross into the policy's linear memory —
/// each capture is content-addressed (BLAKE3) and pushed into the run's
/// [`ResourceTable`] host-side as an unforgeable `photo` or `video` handle,
/// minted "warm": the bytes are in hand from `/input`, so no lazy pull is
/// needed. The policy receives the capture and forwards it to a plugin.
/// Minting handles needs `&mut table`, so this runs before the `handle`
/// call while the store is otherwise idle.
///
/// The `(hash, bytes)` pairs are NOT reported back. The orchestrator sent these
/// very bytes in this very event and derives the same BLAKE3 over them, so what
/// it would be receiving is a copy of what it already holds — from the process
/// it has the least reason to take copies from.
pub fn event_to_wit(
    table: &mut ResourceTable,
    event: Event,
) -> wasmtime::Result<wit_policy::Event> {
    Ok(match event {
        Event::Start => wit_policy::Event::Start,
        Event::ConsentDisclosure(accepted) => wit_policy::Event::ConsentDisclosure(accepted),
        Event::Media(result) => wit_policy::Event::Media(Ok(match result.capture {
            Capture::Photo(capture) => {
                let photo = table.push(PhotoRep::warm(capture.photo))?;
                let guide = match capture.guide {
                    Some(guide) => Some(photo_guide_to_wit(guide, table)?),
                    None => None,
                };
                wit_policy::Capture::Photo(wit_policy::PhotoCapture { photo, guide })
            }
            Capture::Video(capture) => {
                let video = table.push(VideoRep::warm(capture.video))?;
                let guides = capture
                    .guides
                    .into_iter()
                    .map(|range| frame_range_to_wit(range, table))
                    .collect::<wasmtime::Result<_>>()?;
                wit_policy::Capture::Video(wit_policy::VideoCapture { video, guides })
            }
        })),
        Event::TimedOut => wit_policy::Event::Media(Err(wit_policy::MediaError::TimedOut)),
        // Each answer a handle of its own, holding it as the applicant sent it.
        Event::Form(submission) => wit_policy::Event::Form(wit_policy::FormSubmission {
            action: submission.action,
            values: submission
                .values
                .into_iter()
                .map(|answer| Ok((answer.key.clone(), table.push(FieldValueRep(answer))?)))
                .collect::<wasmtime::Result<_>>()?,
        }),
        Event::Navigation(action) => wit_policy::Event::Navigation(match action {
            DNavigationAction::Back => wit_prompt::NavigationAction::Back,
            DNavigationAction::Forward => wit_prompt::NavigationAction::Forward,
        }),
    })
}

/// A range as the policy gets it back: its guide's texts minted anew as the
/// handles they were asked with.
fn frame_range_to_wit(
    range: FrameRange,
    table: &mut ResourceTable,
) -> wasmtime::Result<wit_policy::FrameRange> {
    Ok(wit_policy::FrameRange {
        guide: video_guide_to_wit(range.guide, table)?,
        first: range.first,
        last: range.last,
    })
}

/// A photo's guide as the policy gets it back, its shape's text minted anew.
fn photo_guide_to_wit(
    guide: DPhotoGuide,
    table: &mut ResourceTable,
) -> wasmtime::Result<wit_photo::Guide> {
    Ok(match guide {
        DPhotoGuide::Shape(s) => wit_photo::Guide::Shape(wit_photo::ShapeGuide {
            shape: shape_to_wit(s.shape),
            label: table.push(LocalizedRef(s.label))?,
        }),
        DPhotoGuide::Face(f) => wit_photo::Guide::Face(wit_photo::FaceGuide { width: f.width }),
    })
}

fn video_guide_to_wit(
    guide: DVideoGuide,
    table: &mut ResourceTable,
) -> wasmtime::Result<wit_video::Guide> {
    Ok(match guide {
        DVideoGuide::Shape(s) => wit_video::Guide::Shape(wit_video::ShapeGuide {
            shape: shape_to_wit(s.shape),
            label: table.push(LocalizedRef(s.label))?,
            hold_ms: s.hold_ms,
        }),
        DVideoGuide::Face(f) => wit_video::Guide::Face(wit_video::FaceGuide {
            width: f.width,
            hold_ms: f.hold_ms,
            grace_ms: f.grace_ms,
        }),
        DVideoGuide::HeadTurn(t) => wit_video::Guide::HeadTurn(wit_video::HeadTurnGuide {
            degrees: t.degrees,
            hold_ms: t.hold_ms,
            grace_ms: t.grace_ms,
        }),
        DVideoGuide::FaceFlashes(f) => wit_video::Guide::FaceFlashes(wit_video::FaceFlashesGuide {
            width: f.width,
            colors: f
                .colors
                .into_iter()
                .map(|c| wit_video::Color {
                    red: c.red,
                    green: c.green,
                    blue: c.blue,
                })
                .collect(),
            flash_ms: f.flash_ms,
            grace_ms: f.grace_ms,
        }),
    })
}

fn shape_to_wit(shape: DShape) -> wit_photo::Shape {
    match shape {
        DShape::Rect(r) => wit_photo::Shape::Rect(wit_photo::RectShape { aspect: r.aspect }),
        DShape::Oval(o) => wit_photo::Shape::Oval(wit_photo::OvalShape { width: o.width }),
    }
}

// ---------------------------------------------------------------------
// Ref-resource deref helpers
// ---------------------------------------------------------------------

/// Read a `localized-ref` handle into the text it resolved to.
pub(crate) fn localized(
    table: &ResourceTable,
    r: &Resource<LocalizedRef>,
) -> wasmtime::Result<DLocalized> {
    Ok(table.get(r)?.0.clone())
}

/// Read an optional `localized-ref` handle into the text it resolved to.
pub(crate) fn localized_opt(
    table: &ResourceTable,
    r: &Option<Resource<LocalizedRef>>,
) -> wasmtime::Result<Option<DLocalized>> {
    r.as_ref().map(|r| localized(table, r)).transpose()
}

/// Read an `icon-ref` handle into the resolved icon name.
pub(crate) fn icon_name(table: &ResourceTable, r: &Resource<IconRef>) -> wasmtime::Result<String> {
    Ok(table.get(r)?.0.clone())
}

/// Read a `disclosure-field-key-ref` handle into the resolved machine key.
pub(crate) fn df_key(
    table: &ResourceTable,
    r: &Resource<DisclosureFieldKeyRef>,
) -> wasmtime::Result<String> {
    Ok(table.get(r)?.0.clone())
}

/// Read a `disclosure-field-value-ref` handle into the value it was minted
/// with.
pub(crate) fn df_value(
    table: &ResourceTable,
    r: &Resource<DisclosureFieldValueRef>,
) -> wasmtime::Result<String> {
    Ok(table.get(r)?.0.clone())
}

/// A prompt's buttons out, their labels resolved.
pub(crate) fn navigation_to_domain(
    navigation: &Option<wit_prompt::Navigation>,
    table: &ResourceTable,
) -> wasmtime::Result<Option<DNavigation>> {
    let Some(navigation) = navigation else {
        return Ok(None);
    };
    Ok(Some(DNavigation {
        back: localized_opt(table, &navigation.back)?,
        forward: localized_opt(table, &navigation.forward)?,
    }))
}

pub fn decision_to_domain(d: wit_policy::Decision) -> DDecision {
    match d {
        wit_policy::Decision::Approved => DDecision::Approved,
        wit_policy::Decision::Rejected => DDecision::Rejected,
        wit_policy::Decision::RejectedRetryable => DDecision::RejectedRetryable,
        wit_policy::Decision::Review => DDecision::Review,
    }
}

// ---------------------------------------------------------------------
// Media spec — resolve + lower
// ---------------------------------------------------------------------

/// Resolve refs on a media spec and lower it. A time limit of no seconds, a
/// video of no guides, or of more than [`MAX_VIDEO_GUIDES`], and flashes of no
/// colours, or of more than [`MAX_FLASH_COLORS`], trap: none is an applicant's
/// doing.
pub(crate) fn media_spec_to_domain(
    s: wit_capture::MediaSpec,
    table: &ResourceTable,
) -> wasmtime::Result<DMediaSpec> {
    if s.time_limit_secs == Some(0) {
        return Err(wasmtime::Error::msg(
            "media render spec has a time limit of no seconds",
        ));
    }
    let icon = match &s.icon {
        Some(r) => Some(icon_name(table, r)?),
        None => None,
    };
    let kind = match s.kind {
        wit_capture::CaptureKind::Photo(photo) => DCaptureKind::Photo(DPhotoSpec {
            guide: match photo.guide {
                Some(guide) => Some(photo_guide_to_domain(guide, table)?),
                None => None,
            },
            review_hint: match &photo.review_hint {
                Some(hint) => Some(localized(table, hint)?),
                None => None,
            },
        }),
        wit_capture::CaptureKind::Video(video) => {
            if video.guides.is_empty() {
                return Err(wasmtime::Error::msg("a video capture has no guides"));
            }
            if video.guides.len() > MAX_VIDEO_GUIDES {
                return Err(wasmtime::Error::msg(format!(
                    "a video capture exceeds {MAX_VIDEO_GUIDES} guides"
                )));
            }
            DCaptureKind::Video(DVideoSpec {
                guides: video
                    .guides
                    .into_iter()
                    .map(|guide| video_guide_to_domain(guide, table))
                    .collect::<wasmtime::Result<Vec<_>>>()?,
            })
        }
    };
    Ok(DMediaSpec {
        label: localized(table, &s.label)?,
        icon,
        instructions: localized(table, &s.instructions)?,
        camera_label: localized(table, &s.camera_label)?,
        preferences: preferences_to_domain(s.preferences),
        kind,
        time_limit_secs: s.time_limit_secs,
    })
}

fn preferences_to_domain(p: wit_capture::Preferences) -> DCapturePreferences {
    DCapturePreferences {
        camera: match p.camera {
            wit_capture::CameraFacing::Front => DCameraFacing::Front,
            wit_capture::CameraFacing::Rear => DCameraFacing::Rear,
        },
        camera_switch: p.camera_switch,
        orientations: DOrientations {
            portrait: p.orientations.contains(wit_capture::Orientations::PORTRAIT),
            landscape: p
                .orientations
                .contains(wit_capture::Orientations::LANDSCAPE),
        },
    }
}

/// A shape as it is drawn: its number held to its range, as the WIT `shape`
/// says of every guide.
fn shape_to_domain(g: wit_photo::Shape) -> DShape {
    match g {
        wit_photo::Shape::Rect(r) => DShape::Rect(DRectShape {
            aspect: drawn_aspect(r.aspect),
        }),
        wit_photo::Shape::Oval(o) => DShape::Oval(DOvalShape {
            width: drawn(o.width, GUIDE_OVAL_WIDTH_MIN, GUIDE_OVAL_WIDTH_MAX, 0.5),
        }),
    }
}

/// A photo's guide as it is shown: its numbers held to their ranges, its
/// shape's text read.
fn photo_guide_to_domain(
    g: wit_photo::Guide,
    table: &ResourceTable,
) -> wasmtime::Result<DPhotoGuide> {
    Ok(match g {
        wit_photo::Guide::Shape(s) => DPhotoGuide::Shape(DPhotoShapeGuide {
            shape: shape_to_domain(s.shape),
            label: localized(table, &s.label)?,
        }),
        wit_photo::Guide::Face(f) => DPhotoGuide::Face(DPhotoFaceGuide {
            width: drawn(f.width, GUIDE_FACE_WIDTH_MIN, GUIDE_FACE_WIDTH_MAX, 0.5),
        }),
    })
}

/// A video's guide as it is shown: each of its numbers held to its range.
fn video_guide_to_domain(
    g: wit_video::Guide,
    table: &ResourceTable,
) -> wasmtime::Result<DVideoGuide> {
    Ok(match g {
        wit_video::Guide::Shape(s) => DVideoGuide::Shape(DVideoShapeGuide {
            shape: shape_to_domain(s.shape),
            label: localized(table, &s.label)?,
            hold_ms: s.hold_ms.min(GUIDE_HOLD_MS_MAX),
        }),
        wit_video::Guide::Face(f) => DVideoGuide::Face(DFaceGuide {
            width: drawn(f.width, GUIDE_FACE_WIDTH_MIN, GUIDE_FACE_WIDTH_MAX, 0.5),
            hold_ms: f.hold_ms.min(GUIDE_HOLD_MS_MAX),
            grace_ms: f.grace_ms.min(GUIDE_GRACE_MS_MAX),
        }),
        wit_video::Guide::HeadTurn(t) => {
            if t.degrees == 0 {
                return Err(wasmtime::Error::msg("a head-turn guide turns no degrees"));
            }
            DVideoGuide::HeadTurn(DHeadTurnGuide {
                degrees: t
                    .degrees
                    .clamp(-GUIDE_HEAD_TURN_DEGREES_MAX, GUIDE_HEAD_TURN_DEGREES_MAX),
                hold_ms: t.hold_ms.min(GUIDE_HOLD_MS_MAX),
                grace_ms: t.grace_ms.min(GUIDE_GRACE_MS_MAX),
            })
        }
        wit_video::Guide::FaceFlashes(f) => {
            if f.colors.is_empty() {
                return Err(wasmtime::Error::msg("a face-flashes guide has no colours"));
            }
            if f.colors.len() > MAX_FLASH_COLORS {
                return Err(wasmtime::Error::msg(format!(
                    "a face-flashes guide exceeds {MAX_FLASH_COLORS} colours"
                )));
            }
            DVideoGuide::FaceFlashes(DFaceFlashesGuide {
                width: drawn(f.width, GUIDE_FACE_WIDTH_MIN, GUIDE_FACE_WIDTH_MAX, 0.5),
                colors: f
                    .colors
                    .into_iter()
                    .map(|c| DColor {
                        red: c.red,
                        green: c.green,
                        blue: c.blue,
                    })
                    .collect(),
                flash_ms: f.flash_ms.clamp(GUIDE_FLASH_MS_MIN, GUIDE_FLASH_MS_MAX),
                grace_ms: f.grace_ms.min(GUIDE_GRACE_MS_MAX),
            })
        }
    })
}

/// The aspect a `rect` guide is drawn at: the policy's, held to
/// [`GUIDE_ASPECT_MIN`]..=[`GUIDE_ASPECT_MAX`]; a square for NaN, which has no
/// place in the range.
fn drawn_aspect(aspect: f32) -> f32 {
    drawn(aspect, GUIDE_ASPECT_MIN, GUIDE_ASPECT_MAX, 1.0)
}

/// `value` held to `min..=max`; `nan` for NaN, which has no place in the
/// range.
fn drawn(value: f32, min: f32, max: f32, nan: f32) -> f32 {
    if value.is_nan() {
        return nan;
    }
    value.clamp(min, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A text as a catalog has it, in one language.
    fn text(words: &str) -> DLocalized {
        DLocalized {
            translations: vec![session_types::Translation {
                language: "en".into(),
                text: words.into(),
            }],
        }
    }

    /// A shape is drawn within its range. In a video every guide is held no
    /// longer than the longest hold, a face asked for at a size the page
    /// finds, and a head turned no further than a face in profile.
    #[test]
    fn a_guide_is_drawn_within_its_ranges() {
        let mut table = ResourceTable::new();
        let label = table.push(LocalizedRef(text("Your card"))).unwrap();
        let frame = video_guide_to_domain(
            wit_video::Guide::Shape(wit_video::ShapeGuide {
                shape: wit_photo::Shape::Rect(wit_photo::RectShape { aspect: 1.42 }),
                label,
                hold_ms: u16::MAX,
            }),
            &table,
        )
        .unwrap();
        assert_eq!(
            frame,
            DVideoGuide::Shape(DVideoShapeGuide {
                shape: DShape::Rect(DRectShape { aspect: 1.42 }),
                label: text("Your card"),
                hold_ms: GUIDE_HOLD_MS_MAX,
            })
        );
        for (given, drawn) in [
            (0.01, GUIDE_OVAL_WIDTH_MIN),
            (0.456_78, 0.456_78),
            (0.9, GUIDE_OVAL_WIDTH_MAX),
            (f32::NAN, 0.5),
        ] {
            let oval = shape_to_domain(wit_photo::Shape::Oval(wit_photo::OvalShape {
                width: given,
            }));
            assert_eq!(oval, DShape::Oval(DOvalShape { width: drawn }), "{given}");
        }
        for (given, drawn) in [
            (0.1, GUIDE_FACE_WIDTH_MIN),
            (0.456_78, 0.456_78),
            (0.9, GUIDE_FACE_WIDTH_MAX),
            (f32::NAN, 0.5),
        ] {
            let face = photo_guide_to_domain(
                wit_photo::Guide::Face(wit_photo::FaceGuide { width: given }),
                &table,
            )
            .unwrap();
            assert_eq!(
                face,
                DPhotoGuide::Face(DPhotoFaceGuide { width: drawn }),
                "{given}"
            );
            let face = video_guide_to_domain(
                wit_video::Guide::Face(wit_video::FaceGuide {
                    width: given,
                    hold_ms: u16::MAX,
                    grace_ms: u16::MAX,
                }),
                &table,
            )
            .unwrap();
            assert_eq!(
                face,
                DVideoGuide::Face(DFaceGuide {
                    width: drawn,
                    hold_ms: GUIDE_HOLD_MS_MAX,
                    grace_ms: GUIDE_GRACE_MS_MAX,
                }),
                "{given}"
            );
        }
        for (given, drawn) in [
            (i8::MIN, -GUIDE_HEAD_TURN_DEGREES_MAX),
            (30, 30),
            (i8::MAX, GUIDE_HEAD_TURN_DEGREES_MAX),
        ] {
            let turn = video_guide_to_domain(
                wit_video::Guide::HeadTurn(wit_video::HeadTurnGuide {
                    degrees: given,
                    hold_ms: 700,
                    grace_ms: 300,
                }),
                &table,
            )
            .unwrap();
            assert_eq!(
                turn,
                DVideoGuide::HeadTurn(DHeadTurnGuide {
                    degrees: drawn,
                    hold_ms: 700,
                    grace_ms: 300,
                }),
                "{given}"
            );
        }
    }

    /// A turn of no degrees asks nothing of the head: the policy's error.
    #[test]
    fn a_turn_of_no_degrees_traps() {
        let turn = video_guide_to_domain(
            wit_video::Guide::HeadTurn(wit_video::HeadTurnGuide {
                degrees: 0,
                hold_ms: 700,
                grace_ms: 300,
            }),
            &ResourceTable::new(),
        );
        assert!(turn.is_err());
    }

    /// Flashes are of a face at a size the page finds, each colour shown as the
    /// policy gave it, for no shorter and no longer than a flash may be.
    #[test]
    fn flashes_are_shown_within_their_ranges() {
        let colors = [(0, 0, 0), (255, 136, 0), (17, 34, 51)];
        let flashes = |width, flash_ms| {
            video_guide_to_domain(
                wit_video::Guide::FaceFlashes(wit_video::FaceFlashesGuide {
                    width,
                    colors: colors
                        .iter()
                        .map(|&(red, green, blue)| wit_video::Color { red, green, blue })
                        .collect(),
                    flash_ms,
                    grace_ms: u16::MAX,
                }),
                &ResourceTable::new(),
            )
            .unwrap()
        };
        for (given, drawn) in [
            ((0.1, 0), (GUIDE_FACE_WIDTH_MIN, GUIDE_FLASH_MS_MIN)),
            ((0.456_78, 300), (0.456_78, 300)),
            ((f32::NAN, u16::MAX), (0.5, GUIDE_FLASH_MS_MAX)),
        ] {
            assert_eq!(
                flashes(given.0, given.1),
                DVideoGuide::FaceFlashes(DFaceFlashesGuide {
                    width: drawn.0,
                    colors: colors
                        .iter()
                        .map(|&(red, green, blue)| DColor { red, green, blue })
                        .collect(),
                    flash_ms: drawn.1,
                    grace_ms: GUIDE_GRACE_MS_MAX,
                }),
                "{given:?}"
            );
        }
    }

    /// Flashes of no colours, or of more than a guide may show, are the
    /// policy's error, not the applicant's.
    #[test]
    fn flashes_of_no_colours_or_too_many_trap() {
        let flashes = |count| {
            video_guide_to_domain(
                wit_video::Guide::FaceFlashes(wit_video::FaceFlashesGuide {
                    width: 0.5,
                    colors: vec![
                        wit_video::Color {
                            red: 255,
                            green: 255,
                            blue: 255,
                        };
                        count
                    ],
                    flash_ms: 300,
                    grace_ms: 300,
                }),
                &ResourceTable::new(),
            )
        };
        assert!(flashes(0).is_err());
        assert!(flashes(1).is_ok());
        assert!(flashes(MAX_FLASH_COLORS).is_ok());
        assert!(flashes(MAX_FLASH_COLORS + 1).is_err());
    }

    /// A range reaches the policy with the guide the prompt had, flashes with
    /// their colours.
    #[test]
    fn a_range_reaches_the_policy_with_its_guide() {
        let mut table = ResourceTable::new();
        let range = frame_range_to_wit(
            FrameRange {
                guide: DVideoGuide::FaceFlashes(DFaceFlashesGuide {
                    width: 0.5,
                    colors: vec![
                        DColor {
                            red: 255,
                            green: 136,
                            blue: 0,
                        },
                        DColor {
                            red: 0,
                            green: 10,
                            blue: 171,
                        },
                    ],
                    flash_ms: 300,
                    grace_ms: 250,
                }),
                first: 3,
                last: 9,
            },
            &mut table,
        )
        .unwrap();
        assert_eq!((range.first, range.last), (3, 9));
        let wit_video::Guide::FaceFlashes(flashes) = range.guide else {
            panic!("the guide is not the prompt's");
        };
        assert_eq!(
            (flashes.width, flashes.flash_ms, flashes.grace_ms),
            (0.5, 300, 250)
        );
        let colors: Vec<_> = flashes
            .colors
            .iter()
            .map(|c| (c.red, c.green, c.blue))
            .collect();
        assert_eq!(colors, [(255, 136, 0), (0, 10, 171)]);
    }

    /// A shape reaches the policy with its text, as a handle of its own to the
    /// text the prompt had.
    #[test]
    fn a_shape_reaches_the_policy_with_its_text() {
        let mut table = ResourceTable::new();
        let range = frame_range_to_wit(
            FrameRange {
                guide: DVideoGuide::Shape(DVideoShapeGuide {
                    shape: DShape::Rect(DRectShape { aspect: 1.585 }),
                    label: text("Your card"),
                    hold_ms: 500,
                }),
                first: 0,
                last: 7,
            },
            &mut table,
        )
        .unwrap();
        let wit_video::Guide::Shape(shape) = range.guide else {
            panic!("the guide is not the prompt's");
        };
        assert_eq!(shape.hold_ms, 500);
        assert_eq!(localized(&table, &shape.label).unwrap(), text("Your card"));
    }

    /// A photo reaches the policy with the guide it was taken to, its shape's
    /// text a handle of its own.
    #[test]
    fn a_photo_reaches_the_policy_with_its_guide() {
        let mut table = ResourceTable::new();
        let photo = |guide| {
            Capture::Photo(session_types::PhotoCapture {
                photo: vec![0xFF, 0xD8, 0xFF],
                guide,
            })
        };
        let shape = DPhotoGuide::Shape(DPhotoShapeGuide {
            shape: DShape::Oval(DOvalShape { width: 0.5 }),
            label: text("Your face"),
        });
        let mut reply = |capture| {
            let event = Event::Media(session_types::MediaResult { capture });
            match event_to_wit(&mut table, event).unwrap() {
                wit_policy::Event::Media(Ok(wit_policy::Capture::Photo(photo))) => photo,
                _ => panic!("not the photo's reply"),
            }
        };
        let shaped = reply(photo(Some(shape)));
        let bare = reply(photo(None));
        let Some(wit_photo::Guide::Shape(guide)) = &shaped.guide else {
            panic!("the guide is not the prompt's");
        };
        assert_eq!(localized(&table, &guide.label).unwrap(), text("Your face"));
        assert!(bare.guide.is_none());
    }

    /// Past either end an aspect is drawn at that end, and NaN, which is
    /// neither, as a square.
    #[test]
    fn an_aspect_past_the_range_is_drawn_at_its_end() {
        for (given, drawn) in [
            (0.1_f32, GUIDE_ASPECT_MIN),
            (f32::NEG_INFINITY, GUIDE_ASPECT_MIN),
            (-3.0, GUIDE_ASPECT_MIN),
            (40_000.0, GUIDE_ASPECT_MAX),
            (f32::INFINITY, GUIDE_ASPECT_MAX),
            (f32::NAN, 1.0),
        ] {
            assert_eq!(drawn_aspect(given), drawn, "{given}");
        }
    }
}
