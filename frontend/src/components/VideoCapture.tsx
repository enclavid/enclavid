import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  BarInstruction,
  CAMERA_BUTTON,
  GuideOverlay,
  ShutterButton,
  SwitchCameraButton,
  TurnAsk,
  TurnGuide,
  cameraBar,
  cameraCard,
  cameraConstraints,
  cameraError,
  facesApplicant,
  haptic,
  hasTwoCameras,
  hintText,
  otherCamera,
  shapeText,
  turnText,
  useCameraLayoutNudge,
  useFrameBox,
  useHoldFill,
  useTurnAsk,
} from "@/components/camera";
import { Card } from "@/components/Frame";
import { Button } from "@/components/ui/button";
import { type Detector, loadDetector } from "@/lib/faces";
import { Head, type Hint, hintFor } from "@/lib/guides";
import {
  FPS,
  type RecorderKind,
  type Recording,
  readBack,
  recorderFor,
  startRecording,
} from "@/lib/recorder";
import { useTopSide } from "@/lib/orientation";
import { cn } from "@/lib/utils";
import type { VideoGuide, VideoSpec } from "@/types";

type Props = {
  /// Header shown at the top of the capture screen — describes the artifact
  /// as a whole (e.g. "Your selfie").
  promptLabel: string;
  /// The video asked: the camera it faces, and the guides shown while it
  /// records, in order.
  spec: VideoSpec;
  /// The most bytes the video may be.
  maxBytes: number;
  /// Fired once the recording is over: the video, and for each of its
  /// guides, in order, the first and the last frame it was held in.
  onRecorded: (video: Blob, guides: [number, number][]) => void;
  /// True while the parent is sending the video. Surfaced as a prop for the
  /// reason `MediaCapture`'s is: the parent's submit is the one source of
  /// truth, and a send that ends with the capture still on screen failed.
  sending: boolean;
  /// What the applicant may do where the camera does not open or this browser
  /// cannot record the video: continue on another device.
  instead: ReactNode;
  /// Leave the camera for the screen before it, offered on the camera before
  /// the recording, where the camera fails, and where this browser cannot
  /// record.
  onCancel: () => void;
  /// Whether the time left is shown over the top of the camera.
  timed?: boolean;
};

/// How long a guide the page reads waits to be followed before the recording
/// stops.
const FOLLOW_MS = 10_000;
/// How long the face may be gone while a guide that reads it is shown.
const LOST_MS = 1500;
/// How long the applicant follows a guide before the page goes on by itself:
/// the recording starts, or flashes begin.
const GATE_MS = 300;
/// The longest recording, in milliseconds: inside the 900 frames of a video
/// the enclave reads, at the page's rate.
const MAX_MS = (900 / FPS) * 1000 - 5000;
/// The longer side of the recorded frames at most, in pixels.
const MAX_SIDE = 1280;
/// The bits a second the recording is held between.
const MIN_BITRATE = 250_000;
const MAX_BITRATE = 1_500_000;
/// How opaque a flash's colour is drawn over the camera, as the alpha digits a
/// `#rrggbb` takes: around the oval nearly whole, and inside it so the face
/// still shows through — AWS's own, 0.9 and 0.75.
const FLASH_AROUND = "e6";
const FLASH_INSIDE = "bf";
/// How a recording without a shutter starts, on the bar under the instruction.
const STARTS_TEXT = "The recording starts when you follow the prompt";

/// Whether the page reads the applicant's face for `guide`: every guide but a
/// shape, which the applicant confirms.
const reads = (guide: VideoGuide) => guide.kind !== "shape";

type Flashes = Extract<VideoGuide, { kind: "face_flashes" }>;

/// How long `guide` is held once followed, in milliseconds: flashes through
/// all their colours.
function holdMsOf(guide: VideoGuide): number {
  return guide.kind === "face_flashes" ? guide.colors.length * guide.flash_ms : guide.hold_ms;
}

/// How long a hold of `guide` outlasts frames that do not follow it, in
/// milliseconds: none for a shape, which the shutter holds.
function graceMsOf(guide: VideoGuide): number {
  return guide.kind === "shape" ? 0 : guide.grace_ms;
}

/// The oval of the last guide before `index` that draws one: where the face
/// was last asked to be.
function ovalBefore(guides: VideoGuide[], index: number): { width: number; height: number } | null {
  for (let i = index - 1; i >= 0; i--) {
    const guide = guides[i];
    if (guide.kind === "face" || guide.kind === "face_flashes") {
      return { width: guide.width, height: guide.height };
    }
  }
  return null;
}

/// What the page waits for before it records a video whose first guide it
/// reads, `first`: that face, or a head turned no way.
function entryOf(first: VideoGuide): VideoGuide {
  return first.kind === "head_turn"
    ? { kind: "head_turn", degrees: 0, hold_ms: 0, grace_ms: 0 }
    : first;
}

/// The longest a recording of `guides` may last: as long as a recording may
/// where a shape waits on the applicant.
function longest(guides: VideoGuide[]): number {
  if (!guides.every(reads)) return MAX_MS;
  return Math.min(
    MAX_MS,
    guides.reduce((ms, g) => ms + FOLLOW_MS + holdMsOf(g), 0),
  );
}

/// For each of the guides' holds, in order — milliseconds from the first
/// frame — the first and the last of the video's frames, at `times`, inside
/// it; `null` where one has none.
function rangesOf(holds: [number, number][], times: number[]): [number, number][] | null {
  // Half a frame either way: the recording's own times are not the page's to
  // the millisecond.
  const slack = 500 / FPS;
  const ranges: [number, number][] = [];
  for (const [from, to] of holds) {
    let range: [number, number] | null = null;
    for (const [index, time] of times.entries()) {
      if (time < from - slack || time > to + slack) continue;
      range = range ? [range[0], index] : [index, index];
    }
    if (!range) return null;
    ranges.push(range);
  }
  return ranges;
}

/// The size the camera's `width` × `height` frames are recorded at: the
/// camera's own shape, its longer side at most [`MAX_SIDE`], each side even.
function recordedSize(width: number, height: number) {
  const scale = Math.min(1, MAX_SIDE / Math.max(width, height));
  const even = (n: number) => Math.max(2, 2 * Math.round((n * scale) / 2));
  return { width: even(width), height: even(height) };
}

/// The bits a second a recording of `ms` milliseconds may take to fit in
/// `maxBytes`, with room for an encoder that overshoots.
function bitrateFor(maxBytes: number, ms: number): number {
  const bits = (maxBytes * 8 * 0.6) / Math.max(ms / 1000, 1);
  return Math.round(Math.min(MAX_BITRATE, Math.max(MIN_BITRATE, bits)));
}

/// What the applicant is first asked to do for a guide: for a shape, what the
/// policy says to line up, then with what.
function leadText(guide: VideoGuide): string {
  switch (guide.kind) {
    case "shape":
      return shapeText(guide.shape, guide.label);
    case "face":
      return "Fit your face in the oval";
    case "head_turn":
      return turnText(guide.degrees);
    case "face_flashes":
      return "Fit your face in the oval. The screen will flash";
  }
}

/// What the applicant is told about `guide`: by `hint`, where the page reads
/// their face, else by whether the guide is held.
function instructionFor(guide: VideoGuide, hint: Hint | null, holding: boolean): string {
  if (hint === null) return holding ? "Hold still" : leadText(guide);
  return hintText(hint, leadText(guide));
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/// The colour `flashes` show at this display frame, from their hold that
/// began at `heldAt` on the page's clock, the last one past their end;
/// `undefined` while nothing is held.
function useFlash(heldAt: number | null, flashes: Flashes | null): string | undefined {
  const [color, setColor] = useState<string>();
  useEffect(() => {
    if (heldAt === null || !flashes) {
      setColor(undefined);
      return;
    }
    const { colors, flash_ms } = flashes;
    let frame = requestAnimationFrame(function tick() {
      const index = Math.floor((performance.now() - heldAt) / flash_ms);
      setColor(colors[Math.min(index, colors.length - 1)]);
      if (index < colors.length) frame = requestAnimationFrame(tick);
    });
    return () => cancelAnimationFrame(frame);
  }, [heldAt, flashes]);
  return color;
}

type Phase =
  | { kind: "initializing" }
  /// The camera is on and the first guide shown, the recording not started.
  | {
      kind: "ready";
      /// What the applicant is told, where the page reads their face.
      hint: Hint | null;
    }
  | {
      kind: "recording";
      /// The guide on screen.
      index: number;
      /// What the applicant is told about it, where the page reads their
      /// face.
      hint: Hint | null;
      /// When its hold began, on the page's clock; `null` while it is not
      /// held.
      heldAt: number | null;
      /// How far through the guides, from 0 to 1.
      progress: number;
      /// How far the head is turned, in degrees, negative to its own left,
      /// while a turn is on screen.
      turn: number | null;
    }
  /// Recorded, and handed to the parent to send.
  | { kind: "recorded" }
  /// This browser records no WebM of VP8 frames, or runs no face detector
  /// for a video that reads faces.
  | {
      kind: "unsupported";
      /// Why, where something said so; shown in a development build.
      reason: string | null;
    }
  /// `camera`: it was the camera that did not open.
  | { kind: "error"; message: string; camera: boolean };

/// How this browser records, and the canvas it records from at what bitrate.
type Setup = { kind: RecorderKind; canvas: HTMLCanvasElement; bitrate: number };

export function VideoCapture({
  promptLabel,
  spec,
  maxBytes,
  onRecorded,
  sending,
  instead,
  onCancel,
  timed = false,
}: Props) {
  const videoRef = useRef<HTMLVideoElement>(null);
  const streamRef = useRef<MediaStream | null>(null);
  // Held otherwise than the capture asks: asked to turn, and nothing starts
  // until the device turns or the applicant goes on as it is.
  const turnAsk = useTurnAsk(spec.orientations);
  // A phone held sideways has its bar beside the picture, at its bottom.
  const topSide = useTopSide();
  const plan = spec.guides;
  const readsFaces = useMemo(() => plan.some(reads), [plan]);
  // The face detector, for a video that reads faces; the camera waits for it.
  const [detector, setDetector] = useState<Detector>();
  // The applicant's head, followed through the preview and the recording.
  const headRef = useRef(new Head());
  // Set once the camera says its size.
  const setupRef = useRef<Setup | null>(null);
  // The video recorded and where its guides were held, kept to send again.
  const recordedRef = useRef<{ video: Blob; guides: [number, number][] } | null>(
    null,
  );
  // Set while a recording runs. Cleared, the recording stops at its next
  // frame and is dropped.
  const runningRef = useRef(false);
  // Set when the page was hidden during the recording: a hidden page draws
  // no frames on time, so what was held is not on record.
  const hiddenRef = useRef(false);
  // Set when the applicant presses the shutter on the shape on screen.
  const shutterRef = useRef(false);
  // Bumped on Try again to start the camera over.
  const [attempt, setAttempt] = useState(0);
  const [phase, setPhase] = useState<Phase>({ kind: "initializing" });
  // A camera facing the applicant is shown as a mirror; the video is recorded
  // as the camera sees it.
  const [mirrored, setMirrored] = useState(false);
  // The camera on screen: the one asked, or the other once the applicant
  // switched; and whether the device has both, where switching is allowed.
  const [facing, setFacing] = useState(spec.camera);
  const [twoCameras, setTwoCameras] = useState(false);
  // The send ended with this capture still on screen: it failed.
  const [sendFailed, setSendFailed] = useState(false);
  const wasSending = useRef(false);
  const frame = useFrameBox(videoRef, attempt);
  // The recording starts by itself where the page reads the first guide, and
  // on the shutter where it is a shape.
  const auto = detector !== undefined && reads(plan[0]);

  useEffect(() => {
    if (wasSending.current && !sending) setSendFailed(true);
    wasSending.current = sending;
  }, [sending]);

  useEffect(() => {
    if (!readsFaces) return;
    let cancelled = false;
    loadDetector().then(
      (loaded) => {
        if (!cancelled) setDetector(loaded);
      },
      (error: unknown) => {
        if (cancelled) return;
        console.warn("The face detector did not load:", error);
        setPhase({
          kind: "unsupported",
          reason: error instanceof Error ? error.message : String(error),
        });
      },
    );
    return () => {
      cancelled = true;
    };
  }, [readsFaces]);

  function stopCamera() {
    streamRef.current?.getTracks().forEach((t) => t.stop());
    streamRef.current = null;
  }

  useEffect(() => {
    // A video the page reads faces for cannot be taken without the detector.
    if (readsFaces && !detector) return;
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

        const { width, height } = recordedSize(video.videoWidth, video.videoHeight);
        const bitrate = bitrateFor(maxBytes, longest(plan));
        const kind = await recorderFor(width, height, bitrate);
        if (cancelled) return;
        if (!kind) {
          stopCamera();
          setPhase({ kind: "unsupported", reason: null });
          return;
        }
        const canvas = document.createElement("canvas");
        canvas.width = width;
        canvas.height = height;
        setupRef.current = { kind, canvas, bitrate };
        setPhase({ kind: "ready", hint: null });
        if (spec.camera_switch) {
          void hasTwoCameras().then((two) => {
            if (!cancelled) setTwoCameras(two);
          });
        }
      } catch (e) {
        if (cancelled) return;
        setPhase({ kind: "error", message: cameraError(e), camera: true });
      }
    })();

    return () => {
      cancelled = true;
      runningRef.current = false;
      stopCamera();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [attempt, facing, detector]);

  useEffect(() => {
    const onVisibility = () => {
      if (document.hidden && runningRef.current) hiddenRef.current = true;
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, []);

  // Before the recording: the applicant's face read against the first guide,
  // and the recording started once they have followed it for a moment; not
  // while the phone is on its side, the camera hidden.
  useEffect(() => {
    if (phase.kind !== "ready" || !auto || !detector || turnAsk.ask) return;
    const entry = entryOf(plan[0]);
    const head = headRef.current;
    let stopped = false;
    let since: number | null = null;
    const look = async () => {
      const video = videoRef.current;
      if (stopped || !video) return;
      const { videoWidth: width, videoHeight: height } = video;
      if (width && height) {
        const faces = await detector.faces(video, width, height);
        if (stopped) return;
        const hint = hintFor(entry, faces, head, width, height, mirrored);
        setPhase({ kind: "ready", hint });
        if (hint !== "hold") {
          since = null;
        } else {
          since ??= performance.now();
          if (performance.now() - since >= GATE_MS) {
            head.settle();
            void record();
            return;
          }
        }
      }
      setTimeout(() => void look(), 1000 / FPS);
    };
    void look();
    return () => {
      stopped = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase.kind, auto, mirrored, turnAsk.ask]);

  /// The applicant presses the shutter on the shape on screen; the first one
  /// starts the recording.
  function capture() {
    shutterRef.current = true;
    if (phase.kind === "ready") void record();
  }

  /// Record the video: each guide shown in turn until the applicant has held
  /// it — a shape from the shutter — every frame drawn from the camera;
  /// then hand the video to the parent.
  async function record() {
    const setup = setupRef.current;
    const video = videoRef.current;
    const context = setup?.canvas.getContext("2d");
    if (phase.kind !== "ready" || runningRef.current || !setup || !video || !context) return;
    const fail = (message: string) => {
      runningRef.current = false;
      stopCamera();
      setPhase({ kind: "error", message, camera: false });
    };

    // The recording keeps the shape the camera's frame has as it starts.
    if ((video.videoWidth > video.videoHeight) !== (setup.canvas.width > setup.canvas.height)) {
      [setup.canvas.width, setup.canvas.height] = [setup.canvas.height, setup.canvas.width];
    }

    haptic(15);
    runningRef.current = true;
    hiddenRef.current = false;
    let recording: Recording;
    try {
      recording = await startRecording(setup.kind, setup.canvas, setup.bitrate);
    } catch {
      fail("Could not record the video.");
      return;
    }

    const { width, height } = setup.canvas;
    const head = headRef.current;
    // Each guide's hold, from the first frame and to the last it lasted.
    const holds: [number, number][] = [];
    let index = 0;
    // When the guide on screen was shown, its hold began — `null` while it is
    // not held — and it was last followed.
    let shown = 0;
    let held: number | null = null;
    let followed = 0;
    // When a face was last seen, or a guide shown that reads none.
    let seen = 0;
    // Whether the face is held already for the flashes on screen, as the
    // recording's start and a face guide before them leave it; and since when
    // it has been in their oval otherwise.
    let captured = true;
    let settled: number | null = null;
    // When the first frame was drawn: the recording's own times count from it.
    let origin: number | null = null;
    const start = performance.now();
    let next = start;
    try {
      for (;;) {
        if (!runningRef.current) {
          recording.cancel();
          return;
        }
        if (hiddenRef.current) {
          recording.cancel();
          fail("The recording stopped when the page was hidden. Try again.");
          return;
        }
        // A turned frame would be drawn squeezed into the recording's shape.
        if ((video.videoWidth > video.videoHeight) !== (width > height)) {
          recording.cancel();
          fail("The recording stopped when the phone was turned. Try again.");
          return;
        }
        const elapsed = performance.now() - start;
        origin ??= elapsed;
        const guide = plan[index];
        context.drawImage(video, 0, 0, width, height);
        let hint: Hint | null = null;
        let turn: number | null = null;
        let follows: boolean;
        if (detector && reads(guide)) {
          const faces = await detector.faces(setup.canvas, width, height);
          if (faces.length) seen = elapsed;
          hint = hintFor(guide, faces, head, width, height, mirrored);
          if (guide.kind === "head_turn") turn = head.turn();
          follows = hint === "hold";
        } else {
          seen = elapsed;
          follows = shutterRef.current;
        }
        // Flashes begin once the face has been in their oval for a moment, at
        // once where it is held there already.
        if (guide.kind === "face_flashes" && held === null) {
          if (follows) {
            settled ??= elapsed;
            follows = captured || elapsed - settled >= GATE_MS;
          } else {
            captured = false;
            settled = null;
          }
        }
        const begins = follows && held === null;
        if (follows) {
          held ??= elapsed;
          followed = elapsed;
        } else if (held !== null && elapsed - followed > graceMsOf(guide)) {
          held = null;
          // Flashes broken off start over from their first colour, with the
          // time a guide is given to be followed.
          if (guide.kind === "face_flashes") {
            captured = false;
            settled = null;
            shown = elapsed;
          }
        }
        // The first frame a guide is held in is written whole, a picture of
        // its own as a photo is, for what reads the face in it.
        await recording.frame(begins);
        if (held !== null && elapsed - held >= holdMsOf(guide)) {
          holds.push([held - origin, elapsed - origin]);
          if (index === plan.length - 1) break;
          index += 1;
          shown = elapsed;
          held = null;
          seen = elapsed;
          shutterRef.current = false;
          captured = guide.kind === "face" || guide.kind === "face_flashes";
          settled = null;
        } else if (held === null && reads(guide) && elapsed - shown > FOLLOW_MS) {
          recording.cancel();
          fail("The prompt was not followed in time. Try again.");
          return;
        } else if (elapsed - seen > LOST_MS) {
          recording.cancel();
          fail("Your face left the camera. Try again.");
          return;
        } else if (elapsed > MAX_MS) {
          recording.cancel();
          fail("The recording took too long. Try again.");
          return;
        }
        const current = plan[index];
        const share =
          held === null ? 0 : Math.min(1, (elapsed - held) / Math.max(1, holdMsOf(current)));
        setPhase({
          kind: "recording",
          index,
          hint,
          heldAt: held === null ? null : start + held,
          progress: (holds.length + share) / plan.length,
          turn,
        });
        next += 1000 / FPS;
        const wait = next - performance.now();
        if (wait > 0) await sleep(wait);
        else next = performance.now();
      }
      const recorded = await recording.finish();
      runningRef.current = false;
      stopCamera();
      if (recorded.size > maxBytes) {
        fail("This video is too large to send. Try again.");
        return;
      }
      // Read back as the platform will read it: a recording the browser did
      // not write as it should is found here, where it can be made again. The
      // frames a guide was held in are the recording's own, by their times.
      const back = await readBack(recorded);
      const guides =
        back &&
        back.width === setup.canvas.width &&
        back.height === setup.canvas.height &&
        rangesOf(holds, back.times);
      if (!guides) {
        fail("The recording did not come out right. Try again.");
        return;
      }
      haptic(15);
      recordedRef.current = { video: recorded, guides };
      setSendFailed(false);
      setPhase({ kind: "recorded" });
      onRecorded(recorded, guides);
    } catch {
      recording.cancel();
      fail("Could not record the video.");
    }
  }

  function sendAgain() {
    const recorded = recordedRef.current;
    if (!recorded || sending) return;
    setSendFailed(false);
    onRecorded(recorded.video, recorded.guides);
  }

  function tryAgain() {
    runningRef.current = false;
    recordedRef.current = null;
    setupRef.current = null;
    headRef.current = new Head();
    shutterRef.current = false;
    setSendFailed(false);
    setPhase({ kind: "initializing" });
    setAttempt((a) => a + 1);
  }

  function switchCamera() {
    setFacing(otherCamera);
    tryAgain();
  }

  const showCamera = phase.kind === "ready" || phase.kind === "recording";
  useCameraLayoutNudge(videoRef, showCamera);
  const index = phase.kind === "recording" ? phase.index : 0;
  const guide = plan[index];
  // What is drawn for it: before the recording, what starts it.
  const drawn = guide && phase.kind === "ready" && auto ? entryOf(guide) : guide;
  const hint = phase.kind === "ready" || phase.kind === "recording" ? phase.hint : null;
  const heldAt = phase.kind === "recording" ? phase.heldAt : null;
  const turn = phase.kind === "recording" ? phase.turn : null;
  const holding = heldAt !== null;
  // A shape is taken with the shutter, which fills while it is held.
  const shutter = showCamera && guide?.kind === "shape";
  const fill = useHoldFill(shutter ? heldAt : null, guide ? holdMsOf(guide) : 0);
  const flash = useFlash(heldAt, guide?.kind === "face_flashes" ? guide : null);
  const instruction = drawn ? instructionFor(drawn, hint, holding) : null;
  // A capture without a shutter leaves the picture to the face: its title and
  // step in the corner, the instruction and the recording on the bar.
  const textOnBar = !shutter;
  // Upright, every capture has its title and step in the corner, and the
  // instruction on the bar: above the buttons where the shutter holds its
  // middle.
  const upright = topSide === null;
  const corner = upright || textOnBar;
  const rowAbove = upright && shutter ? instruction : null;
  const recordingMark = (
    <p className="inline-flex items-center gap-2 text-sm">
      <span aria-hidden className="size-2.5 animate-pulse rounded-full bg-red-500" />
      Recording
    </p>
  );

  if (phase.kind === "unsupported") {
    return (
      <Card className="items-center overflow-y-auto px-6 py-8 text-center">
        <div className="m-auto flex max-w-sm flex-col items-center gap-4">
          <h1 className="text-xl font-semibold">This browser can't record the video</h1>
          <p className="text-sm text-muted-foreground">
            This step records a short video, which this browser cannot do. Continue
            on another device, or open this page in an up-to-date browser.
          </p>
          {import.meta.env.DEV && phase.reason && (
            <p className="wrap-break-word font-mono text-xs text-muted-foreground">{phase.reason}</p>
          )}
          {instead}
          <Button variant="ghost" onClick={onCancel}>
            Back
          </Button>
        </div>
      </Card>
    );
  }

  return (
    <Card tone="camera" className={cameraCard(topSide)}>
      <div className="relative min-h-0 flex-1 overflow-hidden">
        {/* In the DOM before getUserMedia resolves, and one per attempt, as
            MediaCapture's is. */}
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
        {showCamera && drawn && (
          <>
            {drawn.kind === "shape" && <GuideOverlay shape={drawn.shape} frame={frame} />}
            {(drawn.kind === "face" || drawn.kind === "face_flashes") && (
              <GuideOverlay
                shape={{ kind: "oval", width: drawn.width, height: drawn.height }}
                frame={frame}
                met={hint === "hold"}
                surround={flash && `${flash}${FLASH_AROUND}`}
                inside={flash && `${flash}${FLASH_INSIDE}`}
              />
            )}
            {drawn.kind === "head_turn" && (
              <TurnGuide
                oval={ovalBefore(plan, index)}
                frame={frame}
                degrees={drawn.degrees}
                turn={turn}
                met={hint === "hold"}
                mirrored={mirrored}
              />
            )}
            <div
              className={cn(
                "pointer-events-none absolute flex flex-col gap-2",
                corner
                  ? "top-4 left-4 max-w-[40%] items-start"
                  : cn("inset-x-6 items-center text-center", timed ? "top-13.5" : "top-5"),
              )}
            >
              <p className="text-xs tracking-wide text-white/80 uppercase">
                {promptLabel}
              </p>
              <p className="rounded-lg bg-black/60 px-3 py-2 text-sm">{spec.label}</p>
              {phase.kind === "recording" && !corner && (
                <div className="h-1 w-full overflow-hidden rounded-full bg-white/20">
                  <div
                    className="h-full bg-white"
                    style={{ width: `${Math.min(100, phase.progress * 100)}%` }}
                  />
                </div>
              )}
            </div>
          </>
        )}
        {showCamera && instruction && !textOnBar && !upright && (
          <div className="pointer-events-none absolute inset-x-0 bottom-5 flex justify-center px-5">
            <div
              className={cn(
                "rounded-full px-4 py-1.5 text-sm font-medium",
                holding || hint === "hold" ? "bg-white text-black" : "bg-black/60",
              )}
            >
              {instruction}
            </div>
          </div>
        )}

        {phase.kind === "initializing" && (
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

        {phase.kind === "recorded" && (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-4 px-6 text-center">
            {sendFailed ? (
              <p className="text-sm text-white/90">The video was not sent.</p>
            ) : (
              <p className="inline-flex items-center gap-2 text-sm text-white/90">
                <span
                  aria-hidden
                  className="size-3.5 animate-spin rounded-full border-2 border-white/30 border-t-white"
                />
                Sending the video…
              </p>
            )}
          </div>
        )}

        {turnAsk.ask && phase.kind === "ready" && (
          <TurnAsk to={turnAsk.ask} onGoOn={turnAsk.goOn} />
        )}

        {phase.kind === "error" && (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-4 px-6 text-center">
            <p className="text-sm text-white/90">{phase.message}</p>
            <Button onClick={tryAgain} className="bg-white text-black">
              Try again
            </Button>
            {phase.camera && instead}
            <Button
              variant="ghost"
              className="text-white hover:bg-white/10"
              onClick={onCancel}
            >
              Cancel
            </Button>
          </div>
        )}
      </div>

      {rowAbove && (
        <p className="shrink-0 px-6 pt-3.5 text-center text-[15px] leading-snug font-semibold">
          {rowAbove}
        </p>
      )}
      {phase.kind === "recorded" ? (
        // Only once the send failed; until then their room is kept.
        <div
          className={cn(
            cameraBar(topSide, false),
            timed && topSide !== null && "pt-14",
            rowAbove && "h-26",
            !sendFailed && "invisible",
          )}
        >
          <button
            type="button"
            className={CAMERA_BUTTON}
            onClick={tryAgain}
            disabled={sending || !sendFailed}
          >
            Retake
          </button>
          <button
            type="button"
            className={cn(CAMERA_BUTTON, "font-medium")}
            onClick={sendAgain}
            disabled={sending || !sendFailed}
          >
            Send again
          </button>
        </div>
      ) : (
        <div
          className={cn(
            cameraBar(topSide, true),
            topSide === null ? "relative" : timed && "pt-14",
            rowAbove && "h-26",
            (phase.kind === "error" || phase.kind === "initializing") && "invisible",
          )}
        >
          {/* Upright, the recording's progress runs along the bar's top. */}
          {upright && phase.kind === "recording" && (
            <div className="absolute inset-x-0 top-0 h-0.75 bg-white/20">
              <div
                className="h-full bg-white"
                style={{ width: `${Math.min(100, phase.progress * 100)}%` }}
              />
            </div>
          )}
          {phase.kind === "ready" ? (
            <button
              type="button"
              className={cn(CAMERA_BUTTON, "justify-self-center")}
              onClick={onCancel}
            >
              Cancel
            </button>
          ) : phase.kind === "recording" && (shutter || topSide !== null) ? (
            // A recording is marked for as long as it runs: here, unless the
            // instruction on the bar carries the mark.
            <div className="flex flex-col items-center gap-2">
              {recordingMark}
              {topSide !== null && (
                <div className="h-1 w-24 overflow-hidden rounded-full bg-white/20">
                  <div
                    className="h-full bg-white"
                    style={{ width: `${Math.min(100, phase.progress * 100)}%` }}
                  />
                </div>
              )}
            </div>
          ) : (
            <span />
          )}
          {shutter ? (
            <ShutterButton
              label={fill === undefined ? "Capture" : "Capturing — hold still"}
              onClick={capture}
              fill={fill}
              disabled={phase.kind === "ready" && turnAsk.ask !== null}
            />
          ) : (
            <BarInstruction
              instruction={instruction}
              note={phase.kind === "ready" ? STARTS_TEXT : null}
              held={holding || hint === "hold"}
              mark={topSide === null && phase.kind === "recording" ? recordingMark : null}
            />
          )}
          {twoCameras && phase.kind === "ready" ? (
            <SwitchCameraButton onClick={switchCamera} />
          ) : (
            <span />
          )}
        </div>
      )}
    </Card>
  );
}
