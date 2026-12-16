//! `photo`: the capture specs of the documents and a selfie.

use crate::WellKnown;
use crate::enclavid::host::refs::IconRef;
use crate::enclavid::host_capture::capture::{
    CameraFacing, CaptureKind, MediaSpec, Orientations, Preferences,
};
use crate::enclavid::host_capture::photo::{FaceGuide, Guide, PhotoSpec, Shape, ShapeGuide};
use crate::enclavid::host_icons::icons;
use crate::enclavid_ext::well_known::i18n::{Key, localized};
use crate::exports::enclavid::well_known::photo::Guest;
use crate::shapes::{CARD_FRAME, PASSPORT_FRAME, SELFIE_WIDTH};

/// The texts of a document's capture.
struct DocumentTexts {
    title: Key,
    instructions: Key,
    camera_label: Key,
    guide_label: Key,
    review_hint: Key,
}

/// Build a document's photo spec, in `shape` on the rear camera of a device
/// held upright, minting its texts through the host.
fn document(texts: DocumentTexts, icon: IconRef, shape: Shape) -> MediaSpec {
    MediaSpec {
        label: localized(texts.title),
        icon: Some(icon),
        instructions: localized(texts.instructions),
        camera_label: localized(texts.camera_label),
        preferences: Preferences {
            camera: CameraFacing::Rear,
            camera_switch: false,
            orientations: Orientations::PORTRAIT,
        },
        kind: CaptureKind::Photo(PhotoSpec {
            guide: Some(Guide::Shape(ShapeGuide {
                shape,
                label: localized(texts.guide_label),
            })),
            review_hint: Some(localized(texts.review_hint)),
        }),
        time_limit_secs: None,
    }
}

impl Guest for WellKnown {
    fn passport() -> MediaSpec {
        document(
            DocumentTexts {
                title: Key::PassportTitle,
                instructions: Key::PassportInstructions,
                camera_label: Key::PassportStep,
                guide_label: Key::PassportGuide,
                review_hint: Key::PassportReviewHint,
            },
            icons::passport(),
            PASSPORT_FRAME,
        )
    }

    fn id_card_front() -> MediaSpec {
        document(
            DocumentTexts {
                title: Key::IdCardTitle,
                instructions: Key::IdCardFrontInstructions,
                camera_label: Key::IdCardFrontStep,
                guide_label: Key::IdCardFrontGuide,
                review_hint: Key::IdCardFrontReviewHint,
            },
            icons::id_card(),
            CARD_FRAME,
        )
    }

    fn id_card_back() -> MediaSpec {
        document(
            DocumentTexts {
                title: Key::IdCardTitle,
                instructions: Key::IdCardBackInstructions,
                camera_label: Key::IdCardBackStep,
                guide_label: Key::IdCardBackGuide,
                review_hint: Key::IdCardBackReviewHint,
            },
            icons::id_card(),
            CARD_FRAME,
        )
    }

    fn drivers_license_front() -> MediaSpec {
        document(
            DocumentTexts {
                title: Key::DriversLicenseTitle,
                instructions: Key::DriversLicenseFrontInstructions,
                camera_label: Key::DriversLicenseFrontStep,
                guide_label: Key::DriversLicenseFrontGuide,
                review_hint: Key::DriversLicenseFrontReviewHint,
            },
            icons::drivers_license(),
            CARD_FRAME,
        )
    }

    fn drivers_license_back() -> MediaSpec {
        document(
            DocumentTexts {
                title: Key::DriversLicenseTitle,
                instructions: Key::DriversLicenseBackInstructions,
                camera_label: Key::DriversLicenseBackStep,
                guide_label: Key::DriversLicenseBackGuide,
                review_hint: Key::DriversLicenseBackReviewHint,
            },
            icons::drivers_license(),
            CARD_FRAME,
        )
    }

    /// A selfie the page takes once the face fills its oval, kept or taken
    /// again on a review screen.
    fn selfie() -> MediaSpec {
        MediaSpec {
            label: localized(Key::SelfieTitle),
            icon: Some(icons::selfie()),
            instructions: localized(Key::SelfieInstructions),
            camera_label: localized(Key::SelfieStep),
            preferences: Preferences {
                camera: CameraFacing::Front,
                camera_switch: false,
                orientations: Orientations::PORTRAIT,
            },
            kind: CaptureKind::Photo(PhotoSpec {
                guide: Some(Guide::Face(FaceGuide {
                    width: SELFIE_WIDTH,
                })),
                review_hint: Some(localized(Key::SelfieReviewHint)),
            }),
            time_limit_secs: None,
        }
    }
}
