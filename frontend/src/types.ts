// TypeScript mirrors of the public JSON wire types defined in
// `crates/api/src/dto.rs` and `crates/api/src/applicant/views.rs`.
// Keep these in sync — every shape change on the backend should land
// here in the same commit.

// --- Lifecycle ---

export type SessionStatus =
  | "unspecified"
  | "running"
  | "completed"
  | "init_failed"
  | "expired";

export type StatusResponse = {
  status: SessionStatus;
};

// --- Consent display fields (mirror dto::DisplayField) ---

/// One consented field as it appears on the applicant's consent
/// screen. `key` is the policy-declared text-ref — opaque string,
/// always shown raw on the consent UI (the user is the sole auditor
/// on this screen; no canonical/custom distinction). `label` is
/// already resolved to the applicant's locale by the server (per
/// the request's `Accept-Language` header). `value` is the actual
/// data.
///
/// Mirror of `dto::ConsentFieldView`. Distinct from the
/// sealed-envelope `DisplayField` shape (`{ key, value }` only) on
/// the consumer side — the frontend never reads the envelope, so
/// only this view shape is modelled here.
export type ConsentFieldView = {
  key: string;
  label: string;
  value: string;
  /// Where the value's letters are of more than one writing system, or its
  /// digits of more than one number system; null when neither is.
  mixed: MixedView | null;
};

/// The stretches of a consent value the page marks (mirror `dto::MixedView`).
/// Writing systems go by their ISO 15924 codes.
export type MixedView = {
  /// Null when the letters are of one writing system.
  letters: {
    /// The one most of the letters are in.
    main: string;
    /// Those of the marked letters.
    others: string[];
  } | null;
  /// The digits are of more than one number system.
  digits: boolean;
  /// Each as [start, end), in code points.
  marked: [number, number][];
};

// --- Suspended request shapes (mirror RequestView) ---

export type CameraFacing = "front" | "rear";

/// What a capture asks of the camera and of how the device is held (mirror
/// `PreferencesView`).
export type CapturePreferences = {
  camera: CameraFacing;
  /// Whether the page offers switching to the other camera.
  camera_switch: boolean;
  /// How the device may be held: both when the policy named neither.
  orientations: { portrait: boolean; landscape: boolean };
};

/// A shape drawn over the camera, which the page does not read (mirror
/// `ShapeView`).
export type Shape =
  /// A rectangle at the centre of the frame.
  | {
      kind: "rect";
      /// Its width:height aspect.
      aspect: number;
    }
  /// An oval at the centre of the frame.
  | {
      kind: "oval";
      /// As a fraction of the frame's shorter side.
      width: number;
      /// As a fraction of the frame's shorter side.
      height: number;
    };

/// What a photo's camera shows (mirror `PhotoGuideView`).
export type PhotoGuide =
  /// A shape the applicant fills, and says with the shutter they have.
  | {
      kind: "shape";
      shape: Shape;
      /// What the applicant fits into it, the policy's text.
      label: string;
    }
  /// A face the page finds in the oval it draws, and takes the photo of once
  /// it fills it.
  | {
      kind: "face";
      /// The oval's width, as a fraction of the frame's shorter side.
      width: number;
      /// Its height, as a fraction of the frame's shorter side.
      height: number;
    };

/// One thing a video asks (mirror `VideoGuideView`).
export type VideoGuide =
  /// A shape the applicant says with a button they have followed.
  | {
      kind: "shape";
      shape: Shape;
      /// What the applicant lines up with it, the policy's text.
      label: string;
      /// How long it is held after the button, in milliseconds.
      hold_ms: number;
    }
  /// A face the page finds at the centre of the frame, in an oval it draws.
  | {
      kind: "face";
      /// The oval's width, as a fraction of the frame's shorter side.
      width: number;
      /// Its height, as a fraction of the frame's shorter side.
      height: number;
      /// How long the face stays there, in milliseconds.
      hold_ms: number;
      /// The longest break in the hold the page forgives, in milliseconds.
      grace_ms: number;
    }
  /// A turn of the head the page reads.
  | {
      kind: "head_turn";
      /// How far, negative to the applicant's left.
      degrees: number;
      /// How long it is held, in milliseconds.
      hold_ms: number;
      /// The longest break in the hold the page forgives, in milliseconds.
      grace_ms: number;
    }
  /// A face the page finds in an oval, as for `face`, then lights with the
  /// screen around the oval, one colour after another.
  | {
      kind: "face_flashes";
      /// The oval's width, as a fraction of the frame's shorter side.
      width: number;
      /// Its height, as a fraction of the frame's shorter side.
      height: number;
      /// Each as `#rrggbb`, in the order shown.
      colors: string[];
      /// How long each is shown, in milliseconds.
      flash_ms: number;
      /// The longest break in the flashes the page forgives, in milliseconds.
      grace_ms: number;
    };

/// What a capture records (mirror `CaptureKindView`).
export type CaptureKind =
  /// One frame.
  | {
      kind: "photo";
      /// What the camera shows, if anything.
      guide: PhotoGuide | null;
      /// Post-capture review-screen copy ("Make sure the MRZ is
      /// sharp, no glare"). Policy-supplied via `photo-spec.review-hint`
      /// so each artifact type gets its own targeted check; `null`: no
      /// review screen, the photo is sent as taken.
      review_hint: string | null;
    }
  /// A video, recorded while guides are shown.
  | {
      kind: "video";
      /// What the video asks, in order.
      guides: VideoGuide[];
    };

/// What a capture's camera screen shows and asks: the short text over the
/// camera, the camera and whether the applicant may switch it, how the device
/// may be held, and what it records.
type CameraScreen = {
  label: string;
  camera: CameraFacing;
  camera_switch: boolean;
  orientations: CapturePreferences["orientations"];
};

export type PhotoSpec = CameraScreen & Extract<CaptureKind, { kind: "photo" }>;
export type VideoSpec = CameraScreen & Extract<CaptureKind, { kind: "video" }>;

/// One option of a field (mirror `OptionView`).
export type OptionView = {
  /// What the answer gives when it is picked.
  value: string;
  label: string;
  /// Icon name, one of the host's own; null for the text alone.
  icon: string | null;
};

/// How a group shows its options: a row each, or a card each.
export type OptionStyle = "rows" | "cards";

/// What a field takes, its rules, and the answer it is filled in with (mirror
/// `FieldKindView`). A day is written `YYYY-MM-DD`.
export type FieldKind =
  | {
      kind: "text_input" | "textarea";
      min_length: number | null;
      max_length: number;
      value: string | null;
    }
  | { kind: "email_input"; value: string | null }
  | {
      kind: "phone_input";
      /// The country calling code the field starts with; null for none.
      default_country_code: number | null;
      value: string | null;
    }
  | {
      kind: "number_input";
      min: number | null;
      max: number | null;
      step: number | null;
      value: number | null;
    }
  | {
      kind: "date_picker";
      earliest: string | null;
      latest: string | null;
      value: string | null;
    }
  | { kind: "checkbox"; value: boolean | null }
  | {
      kind: "radio_group";
      options: OptionView[];
      style: OptionStyle;
      value: string | null;
    }
  | {
      kind: "checkbox_group";
      options: OptionView[];
      min_selected: number | null;
      max_selected: number | null;
      style: OptionStyle;
      value: string[] | null;
    }
  | { kind: "dropdown"; options: OptionView[]; value: string | null };

/// One field of a form (mirror `FieldView`).
export type FieldView = FieldKind & {
  /// The name its answer is sent by.
  key: string;
  label: string;
  /// Takes formatting.
  description: string | null;
  placeholder: string | null;
  required: boolean;
  /// The HTML `autocomplete` token; null for none.
  autocomplete: string | null;
  /// The policy's error under the field; null for none.
  error: string | null;
};

/// One way to send a form: a button under its fields (mirror `ActionView`).
export type ActionView = {
  /// What the answers are sent with as the action pressed.
  key: string;
  label: string;
  /// Icon name, one of the host's own; null for the text alone.
  icon: string | null;
  /// Whether it checks the fields and sends the answers.
  validate: boolean;
  /// Whether Enter in a field presses it: the first of the form's that does.
  submit: boolean;
  style: "primary" | "secondary" | "tertiary";
};

/// Why the platform refuses an answer (mirror `form::Fault`).
export type Fault =
  | "required"
  | "too-short"
  | "too-long"
  | "below-min"
  | "above-max"
  | "off-step"
  | "not-an-email"
  | "not-a-phone"
  | "no-such-day"
  | "too-early"
  | "too-late"
  | "not-an-option"
  | "too-few"
  | "too-many"
  | "answers-too-long";

/// A form's answers the platform refused (the 422 of `/input/<awaiting_seq>/form`):
/// each field's fault by its key, and the whole form's, if any.
export type FormRefusal = {
  faults: { key: string; fault: Fault }[];
  form?: Fault;
};

/// The buttons that leave a screen unanswered (mirror `NavigationView`), each
/// as its label; null where the screen has no such button. A press is sent
/// to `/input/<awaiting_seq>/back` or `.../forward`.
export type Navigation = {
  back: string | null;
  forward: string | null;
};

export type RequestView =
  | {
      kind: "media";
      /// Overall artifact title surfaced on every screen of the
      /// capture flow as context ("Your passport").
      label: string;
      /// Optional icon name dispatched against the frontend's bundled
      /// SVG library. `null` skips the icon area entirely. The name is
      /// one of the host's own (`enclavid:host-icons/icons`).
      icon: string | null;
      /// Pre-capture intro body, paired with `icon` on the intro screen.
      /// Already resolved to user's locale.
      instructions: string;
      /// Short on-camera overlay text shown during capture.
      camera_label: string;
      /// The camera, and how the device is held.
      preferences: CapturePreferences;
      /// What the capture records; null in a prompt with a time limit the
      /// page has not started: the start gives it. The capture is POSTed to
      /// `/input/<awaiting_seq>/media`.
      capture: CaptureKind | null;
      /// The most bytes the capture may be; past it the server answers 413.
      max_upload_bytes: number;
      /// The seconds the capture has from its start; null for no limit.
      time_limit_secs: number | null;
      /// The milliseconds left of that limit, as the server counted them when
      /// it answered; null before the start, and where there is no limit.
      remaining_ms: number | null;
    }
  | {
      kind: "form";
      title: string;
      /// Takes formatting.
      description: string | null;
      /// In the order the page shows them.
      fields: FieldView[];
      /// Under the fields, in this order. The key of the one pressed, and for
      /// one that validates each field's answer by its key, are POSTed to
      /// `/input/<awaiting_seq>/form`.
      actions: ActionView[];
    }
  | {
      kind: "consent";
      fields: ConsentFieldView[];
      /// Null for a screen that gives no reason.
      reason: string | null;
      /// Policy-supplied name of the party requesting verification
      /// ("Acme Trading"). Rendered prominently in the consent
      /// screen header so the applicant knows to whom the
      /// disclosure is being made — distinguishes the consumer
      /// (the receiving party) from the Enclavid platform (which
      /// runs the check but never reads the data).
      requester: string;
      /// Host-minted digest of this exact disclosure screen. Echoed
      /// back as `disclosure_hash` on the consent accept so the TEE
      /// can verify it still matches the disclosure it is about to
      /// seal — if the flow advanced since this screen was rendered
      /// (e.g. a stale tab), the accept is refused instead of sealing
      /// something the user never saw (show == seal).
      disclosure_digest: string;
    };

// --- /connect, /input response (mirror SessionProgress) ---

export type Decision =
  | "approved"
  | "rejected"
  | "rejected_retryable"
  | "review";

export type SessionProgress =
  | { status: "completed"; decision: Decision }
  | {
      status: "awaiting_input";
      /// Which of the session's waits this is. The answer names it
      /// (`/input/<awaiting_seq>/<slot_id>`), so one composed for an
      /// earlier wait — a second tap, a second tab, a retry after a lost
      /// reply — is refused with the wait that is current.
      awaiting_seq: number;
      request: RequestView;
      navigation: Navigation;
    };

