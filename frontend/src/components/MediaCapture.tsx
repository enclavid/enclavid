import { type ReactNode, useEffect, useRef, useState } from "react";
import {
  BarInstruction,
  CAMERA_BUTTON,
  GuideOverlay,
  ShutterButton,
  SwitchCameraButton,
  TurnAsk,
  cameraBar,
  cameraCard,
  cameraConstraints,
  cameraError,
  facesApplicant,
  haptic,
  hasTwoCameras,
  hintText,
  otherCamera,
  pictureSize,
  shapeText,
  useCameraLayoutNudge,
  useFrameBox,
  useHoldFill,
  useTurnAsk,
} from "@/components/camera";
import { Card } from "@/components/Frame";
import { Button } from "@/components/ui/button";
import { type Detector, loadDetector } from "@/lib/faces";
import { type Box, Head, type Hint, faceBox, hintFor, moved } from "@/lib/guides";
import { useTopSide } from "@/lib/orientation";
import { cn } from "@/lib/utils";
import type { PhotoSpec } from "@/types";

type Props = {
  /// Header shown at the top of the capture screen — describes
  /// the artifact as a whole (e.g. "Your passport", "Holder A's ID").
  promptLabel: string;
  /// The photo asked. Drives camera facing, the overlay guide, the hint
  /// label and whether the photo is reviewed.
  spec: PhotoSpec;
  /// Fired once the user keeps the photo — at once where it has no review
  /// screen: the one frame shown, JPEG-encoded — what is shown is what is
  /// sent.
  onCapture: (photo: Blob) => void;
  /// True while the parent is submitting the capture. Disables both
  /// Retake and Use-photo buttons so the user can't double-tap or
  /// retake mid-submit. Surfaced as a prop (not local state) so the
  /// parent's submit lifecycle is the single source of truth — on
  /// error the parent flips it back to false and the buttons
  /// re-enable for retry.
  sending?: boolean;
  /// Leave the camera for the screen before it, offered on the camera and
  /// where the camera fails.
  onCancel?: () => void;
  /// What the applicant may do where the camera does not open: continue on
  /// another device.
  instead?: ReactNode;
  /// Whether the time left is shown over the top of the camera.
  timed?: boolean;
};

type Phase = "initializing" | "streaming" | "taking" | "preview" | "error";

const JPEG_QUALITY = 0.85;
/// How long the face holds still in a face guide's oval before the page takes
/// the photo — the sharpest of the frames meanwhile — in milliseconds, while
/// the oval's outline fills round.
const STEADY_MS = 1000;
/// How far the face may move from one look to the next and still be holding
/// still, as a share of its width: past what the detector's own jitter moves
/// it.
const STILL_SHIFT = 0.1;
/// How often the face is looked for, in milliseconds.
const LOOK_MS = 1000 / 15;
/// What a face guide asks.
const FACE_TEXT = "Fit your face in the oval";
/// How a photo without a shutter is taken, on the bar under the instruction.
const TAKEN_TEXT = "The photo is taken when your face fills the oval";

export function MediaCapture({
  promptLabel,
  spec,
  onCapture,
  sending = false,
  onCancel,
  instead,
  timed = false,
}: Props) {
  const videoRef = useRef<HTMLVideoElement>(null);
  // Held otherwise than the capture asks: asked to turn, and no photo is
  // taken until the device turns or the applicant goes on as it is.
  const turnAsk = useTurnAsk(spec.orientations);
  // A phone held sideways has its bar beside the picture, at its bottom.
  const topSide = useTopSide();
  // Set from the "Use photo" tap until the parent's submit ends without a new
  // screen — through the moment before the parent's `sending` turns on. The
  // ref turns a second tap away at once; the state shows the first one taken.
  const busyRef = useRef(false);
  const [busy, setBusy] = useState(false);
  const wasSending = useRef(false);
  useEffect(() => {
    // The submit ended and this capture is still on screen — it failed, and
    // the same photo may be sent again or retaken.
    if (wasSending.current && !sending) {
      busyRef.current = false;
      setBusy(false);
    }
    wasSending.current = sending;
  }, [sending]);
  // The photo taken, retained until the user keeps or retakes it.
  const photoRef = useRef<Blob | null>(null);
  // The photo as object URL — drives the preview <img>. Object URL
  // lifecycle is managed via revoke on unmount/retake.
  const previewUrlRef = useRef<string | null>(null);

  const streamRef = useRef<MediaStream | null>(null);
  // Bumped on Retake to re-run the camera-bootstrap effect.
  const [attempt, setAttempt] = useState(0);

  const [phase, setPhase] = useState<Phase>("initializing");
  // A camera facing the applicant is shown as a mirror, as a phone's own
  // camera shows a selfie — otherwise every move reads backwards. Only the
  // view turns: the photo is drawn from the stream as the camera sees it,
  // and the photo to review is the one that is sent.
  const [mirrored, setMirrored] = useState(false);
  // The camera on screen: the one asked, or the other once the applicant
  // switched; and whether the device has both, where switching is allowed.
  const [facing, setFacing] = useState(spec.camera);
  const [twoCameras, setTwoCameras] = useState(false);
  // What went wrong, and whether it was the camera that did not open.
  const [error, setError] = useState({ message: "", camera: false });
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const frame = useFrameBox(videoRef, attempt);
  const guide = spec.guide;
  const face = guide?.kind === "face" ? guide : null;
  const readsFace = face !== null;
  // The face detector, for a face guide: `undefined` while it loads, `null`
  // where this browser runs none — the shutter takes the photo then. The
  // camera waits for it.
  const [detector, setDetector] = useState<Detector | null>();
  // What the applicant is told about the face guide, from the latest frame.
  const [hint, setHint] = useState<Hint | null>(null);
  // Since when the face has held still in the guide's oval, on the page's
  // clock; `null` while it has not.
  const [heldAt, setHeldAt] = useState<number | null>(null);
  const fill = useHoldFill(heldAt, STEADY_MS);
  // The page takes the photo itself where it reads the face.
  const auto = readsFace && !!detector;

  useEffect(() => {
    if (!readsFace) return;
    let cancelled = false;
    loadDetector().then(
      (loaded) => {
        if (!cancelled) setDetector(loaded);
      },
      (error: unknown) => {
        if (cancelled) return;
        console.warn("The face detector did not load:", error);
        setDetector(null);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [readsFace]);

  useEffect(() => {
    if (readsFace && detector === undefined) return;
    let cancelled = false;

    void (async () => {
      try {
        const stream = await navigator.mediaDevices.getUserMedia(
          cameraConstraints(facing),
        );
        if (cancelled) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        streamRef.current = stream;
        setMirrored(facesApplicant(stream, facing));

        const video = videoRef.current;
        if (!video) return;
        video.srcObject = stream;
        await video.play();

        setPhase("streaming");
        if (spec.camera_switch) {
          void hasTwoCameras().then((two) => {
            if (!cancelled) setTwoCameras(two);
          });
        }
      } catch (e) {
        if (cancelled) return;
        setPhase("error");
        setError({ message: cameraError(e), camera: true });
      }
    })();

    return () => {
      cancelled = true;
      streamRef.current?.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [attempt, facing, detector]);

  useEffect(() => {
    return () => {
      if (previewUrlRef.current) URL.revokeObjectURL(previewUrlRef.current);
    };
  }, []);

  // A face guide: the applicant's face read against its oval, and the photo
  // taken once it has held still there for a moment: the sharpest frame of
  // that moment. Not while the device is asked to turn.
  useEffect(() => {
    if (phase !== "streaming" || !face || !detector || turnAsk.ask) return;
    const head = new Head();
    let stopped = false;
    // Since when the face has held still in the oval, its box at the last
    // look, and the sharpest frame since then, at the photo's size.
    let since: number | null = null;
    let last: Box | null = null;
    let best: { frame: HTMLCanvasElement; sharpness: number } | null = null;
    let spare = document.createElement("canvas");
    const look = async () => {
      const video = videoRef.current;
      if (stopped || !video) return;
      const { videoWidth: width, videoHeight: height } = video;
      if (width && height) {
        const faces = await detector.faces(video, width, height);
        if (stopped) return;
        const next = hintFor(face, faces, head, width, height, mirrored);
        setHint(next);
        const box = next === "hold" ? faceBox(faces[0], face.height / face.width) : null;
        const still = box !== null && last !== null && moved(last, box) <= STILL_SHIFT;
        last = box;
        if (!still) {
          since = null;
          best = null;
        } else {
          since ??= performance.now();
          const size = pictureSize(width, height);
          if (spare.width !== size.width || spare.height !== size.height) {
            spare.width = size.width;
            spare.height = size.height;
          }
          spare.getContext("2d")?.drawImage(video, 0, 0, size.width, size.height);
          const k = size.width / width;
          const sharp = detector.sharpness(spare, {
            left: box.left * k,
            top: box.top * k,
            right: box.right * k,
            bottom: box.bottom * k,
          });
          if (!best || sharp > best.sharpness) {
            const previous = best?.frame;
            best = { frame: spare, sharpness: sharp };
            spare = previous ?? document.createElement("canvas");
          }
          if (performance.now() - since >= STEADY_MS) {
            void takePhoto(best.frame);
            return;
          }
        }
        setHeldAt(since);
      }
      setTimeout(() => void look(), LOOK_MS);
    };
    void look();
    return () => {
      stopped = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase, detector, mirrored, turnAsk.ask]);

  /// Take the photo: `frame`, a frame the page picked, drawn at the photo's
  /// size; none: the camera's frame now.
  async function takePhoto(frame?: HTMLCanvasElement) {
    if (phase !== "streaming") return;
    const video = videoRef.current;
    if (!video || video.videoWidth === 0) return;

    setPhase("taking");
    haptic(15);

    let canvas = frame;
    if (!canvas) {
      // At the size the platform decodes the photo at, not one it would halve.
      const { width, height } = pictureSize(video.videoWidth, video.videoHeight);
      canvas = document.createElement("canvas");
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        setPhase("error");
        setError({ message: "Could not capture the photo.", camera: false });
        return;
      }
      ctx.drawImage(video, 0, 0, width, height);
    }
    const picture = canvas;
    const photo = await new Promise<Blob | null>((resolve) =>
      picture.toBlob(resolve, "image/jpeg", JPEG_QUALITY),
    );
    if (!photo) {
      setPhase("error");
      setError({ message: "Capture failed. Please retry.", camera: false });
      return;
    }
    photoRef.current = photo;

    streamRef.current?.getTracks().forEach((t) => t.stop());
    streamRef.current = null;

    if (previewUrlRef.current) URL.revokeObjectURL(previewUrlRef.current);
    previewUrlRef.current = URL.createObjectURL(photo);
    setPreviewUrl(previewUrlRef.current);

    setPhase("preview");
    // With no review screen the photo is sent as taken; the preview stays
    // while it is sent, and its buttons come back if the send fails.
    if (spec.review_hint === null) keep();
  }

  function retake() {
    if (previewUrlRef.current) {
      URL.revokeObjectURL(previewUrlRef.current);
      previewUrlRef.current = null;
    }
    setPreviewUrl(null);
    photoRef.current = null;
    setHint(null);
    setHeldAt(null);
    setPhase("initializing");
    setAttempt((a) => a + 1);
  }

  function switchCamera() {
    setFacing(otherCamera);
    retake();
  }

  function keep() {
    const photo = photoRef.current;
    if (!photo) return;
    // Guard against double-fire: the buttons are disabled from the first
    // tap, but tap-bursts on touch devices can register two onClicks
    // before React commits the disabled state. The ref makes the second a
    // no-op, and holds until the parent's submit is over.
    if (sending || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    onCapture(photo);
  }

  const showCamera = phase === "streaming" || phase === "taking";
  useCameraLayoutNudge(videoRef, showCamera);
  const instruction =
    guide?.kind === "shape"
      ? shapeText(guide.shape, guide.label)
      : face
        ? hint === null
          ? FACE_TEXT
          : hintText(hint, FACE_TEXT)
        : null;
  // A photo without a shutter leaves the picture to the face: its title and
  // step in the corner, the instruction on the bar.
  const textOnBar = auto;
  // Upright, every photo has its title and step in the corner, and what to do
  // on the bar: above the buttons where the shutter or the review holds its
  // middle.
  const upright = topSide === null;
  const rowAbove = !upright
    ? null
    : showCamera
      ? textOnBar
        ? null
        : instruction
      : phase === "preview"
        ? spec.review_hint
        : null;

  // Under the time left, where it is shown.
  const top = timed ? "top-13.5" : "top-5";
  const title = (place: string) => (
    <div className={cn("pointer-events-none absolute flex flex-col gap-1.5", place)}>
      <p className="text-xs tracking-wide text-white/80 uppercase">{promptLabel}</p>
      <p className="rounded-lg bg-black/60 px-3 py-2 text-sm">{spec.label}</p>
    </div>
  );
  const corner = "top-4 left-4 max-w-[40%] items-start";

  return (
    <Card tone="camera" className={cameraCard(topSide)}>
      <div className="relative min-h-0 flex-1 overflow-hidden">
        {/* Video element must be in the DOM before getUserMedia
            resolves, otherwise videoRef stays null and the bootstrap
            effect silently bails before transitioning to "streaming".
            Render it unconditionally; visibility is gated by phase. A new
            attempt has an element of its own: a second stream in the same
            element is painted small on iOS 27. */}
        <video
          key={attempt}
          ref={videoRef}
          playsInline
          muted
          autoPlay
          className={cn(
            "absolute inset-0 size-full object-cover",
            mirrored && "-scale-x-100",
            !showCamera && "invisible",
          )}
        />
        {showCamera && (
          <>
            {guide?.kind === "shape" && (
              <GuideOverlay shape={guide.shape} frame={frame} />
            )}
            {face && (
              <GuideOverlay
                shape={{ kind: "oval", width: face.width, height: face.height }}
                frame={frame}
                met={hint === "hold"}
                fill={fill}
              />
            )}
            {title(
              upright || textOnBar ? corner : cn("inset-x-6 items-center text-center", top),
            )}
            {instruction && !textOnBar && !upright && (
              <div className="pointer-events-none absolute inset-x-0 bottom-5 flex justify-center px-5">
                <div
                  className={cn(
                    "rounded-full px-4 py-1.5 text-center text-sm font-medium",
                    hint === "hold" ? "bg-white text-black" : "bg-black/60",
                  )}
                >
                  {instruction}
                </div>
              </div>
            )}
          </>
        )}

        {phase === "initializing" && (
          <div className="absolute inset-0 flex items-center justify-center">
            <p className="inline-flex items-center gap-2 text-sm text-white/80">
              <span
                aria-hidden
                className="size-3.5 animate-spin rounded-full border-2 border-white/30 border-t-white"
              />
              Getting ready…
            </p>
          </div>
        )}

        {phase === "preview" && previewUrl && (
          <>
            <img
              src={previewUrl}
              alt="Captured preview"
              className="absolute inset-0 size-full object-contain"
            />
            {upright
              ? title(corner)
              : spec.review_hint !== null && (
                  <div
                    className={cn(
                      "pointer-events-none absolute inset-x-5 flex justify-center",
                      top,
                    )}
                  >
                    <p className="rounded-lg bg-white/12 px-3 py-2 text-center text-sm">
                      {spec.review_hint}
                    </p>
                  </div>
                )}
          </>
        )}

        {turnAsk.ask && phase === "streaming" && (
          <TurnAsk to={turnAsk.ask} onGoOn={turnAsk.goOn} />
        )}

        {phase === "error" && (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-4 px-6 text-center">
            <p className="text-sm text-white/90">{error.message}</p>
            <Button onClick={retake} className="bg-white text-black">
              Try again
            </Button>
            {error.camera && instead}
            {onCancel && (
              <Button
                variant="ghost"
                className="text-white hover:bg-white/10"
                onClick={onCancel}
              >
                Cancel
              </Button>
            )}
          </div>
        )}
      </div>

      {rowAbove && (
        <p
          className={cn(
            "shrink-0 px-6 pt-3.5 text-center text-[15px] leading-snug",
            showCamera ? "font-semibold" : "text-white/85",
          )}
        >
          {rowAbove}
        </p>
      )}
      {phase === "preview" ? (
        <div
          className={cn(
            cameraBar(topSide, false),
            timed && topSide !== null && "pt-14",
            rowAbove && "h-26",
          )}
        >
          <button
            type="button"
            className={CAMERA_BUTTON}
            onClick={retake}
            disabled={sending || busy}
          >
            Retake
          </button>
          <button
            type="button"
            className={cn(CAMERA_BUTTON, "font-medium")}
            onClick={keep}
            disabled={sending || busy}
          >
            {sending ? (
              <span className="inline-flex items-center gap-2">
                <span
                  aria-hidden
                  className="size-3.5 animate-spin rounded-full border-2 border-white/30 border-t-white"
                />
                Sending…
              </span>
            ) : (
              "Use photo"
            )}
          </button>
        </div>
      ) : (
        <div
          className={cn(
            cameraBar(topSide, true),
            timed && topSide !== null && "pt-14",
            rowAbove && "h-26",
            phase === "error" && "hidden",
          )}
        >
          {onCancel ? (
            <button
              type="button"
              className={cn(CAMERA_BUTTON, "justify-self-center")}
              onClick={onCancel}
            >
              Cancel
            </button>
          ) : (
            <span />
          )}
          {textOnBar ? (
            <BarInstruction instruction={instruction} note={TAKEN_TEXT} held={hint === "hold"} />
          ) : (
            <ShutterButton
              label="Capture"
              disabled={phase !== "streaming" || turnAsk.ask !== null}
              onClick={() => void takePhoto()}
            />
          )}
          {twoCameras ? (
            <SwitchCameraButton
              onClick={switchCamera}
              disabled={phase !== "streaming"}
            />
          ) : (
            <span />
          )}
        </div>
      )}
    </Card>
  );
}
