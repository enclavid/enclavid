import { useEffect, useState, type ReactNode, type RefObject } from "react";
import { SwitchCamera } from "lucide-react";
import { PhoneTurn } from "@/components/icons";
import type { Hint } from "@/lib/guides";
import { type Held, type Side, useHeld } from "@/lib/orientation";
import { cn } from "@/lib/utils";
import type { CameraFacing, Shape } from "@/types";

/// Best-effort haptic ping. iOS Safari silently ignores; Android /
/// Chrome OS hit a short vibration. Wrapped so callers don't repeat
/// the optional-chain dance everywhere.
export function haptic(pattern: number | number[]) {
  if (typeof navigator !== "undefined" && navigator.vibrate) {
    navigator.vibrate(pattern);
  }
}

/// What `getUserMedia` is asked for to show `camera`: its facing, at up to
/// 1920×1080, and no sound.
export function cameraConstraints(camera: CameraFacing): MediaStreamConstraints {
  return {
    video: {
      facingMode: cameraFacingHint(camera),
      width: { ideal: 1920 },
      height: { ideal: 1080 },
    },
    audio: false,
  };
}

/// The camera that is not `camera`.
export function otherCamera(camera: CameraFacing): CameraFacing {
  return camera === "front" ? "rear" : "front";
}

/// Whether the device has more than one camera, as the browser lists them
/// once one is open.
export async function hasTwoCameras(): Promise<boolean> {
  try {
    const devices = await navigator.mediaDevices.enumerateDevices();
    return devices.filter((d) => d.kind === "videoinput").length > 1;
  } catch {
    return false;
  }
}

/// The button that switches to the other camera, in the camera bar's right
/// column.
export function SwitchCameraButton({
  onClick,
  disabled,
}: {
  onClick: () => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      aria-label="Switch camera"
      className="flex size-11 items-center justify-center justify-self-center rounded-full bg-white/14 text-white transition-colors hover:bg-white/20 disabled:opacity-50"
      onClick={onClick}
      disabled={disabled}
    >
      <SwitchCamera className="size-5.5" aria-hidden />
    </button>
  );
}

/// The way a capture asks the device to be turned: `ask`, the way to turn it,
/// while it is held in one the capture does not name and the applicant has
/// not chosen to go on as it is.
export function useTurnAsk(orientations: Record<Held, boolean>): {
  ask: Held | null;
  goOn: () => void;
} {
  const held = useHeld();
  const [asIs, setAsIs] = useState(false);
  const ask =
    held === null || orientations[held] || asIs
      ? null
      : held === "portrait"
        ? "landscape"
        : "portrait";
  return { ask, goOn: () => setAsIs(true) };
}

/// The camera's card: its bar under the picture on a phone held upright, or
/// beside it at the phone's bottom when held sideways.
export function cameraCard(top: Side | null): string | undefined {
  if (top === null) return undefined;
  return top === "left" ? "flex-row" : "flex-row-reverse";
}

/// The camera's bar of buttons: under the picture, or, held sideways, beside
/// it, its ends turned with the phone; the same size whatever it holds.
/// `three`: the capture's bar, the shutter in its middle.
export function cameraBar(top: Side | null, three: boolean): string {
  if (top === null) {
    return three
      ? "grid h-28 shrink-0 grid-cols-[1fr_auto_1fr] items-center px-2"
      : "flex h-28 shrink-0 items-center justify-between px-2";
  }
  return cn(
    "flex w-36 shrink-0 items-center justify-between px-2 py-3",
    top === "left" ? "flex-col-reverse" : "flex-col",
  );
}

/// A face capture's instruction on the camera's bar: large, green while it is
/// held, with `mark` over it and `note` under it.
export function BarInstruction({
  instruction,
  note,
  held,
  mark,
}: {
  instruction: string | null;
  note: string | null;
  held: boolean;
  mark?: ReactNode;
}) {
  return (
    <div className="flex max-w-44 flex-col items-center gap-2 text-center">
      {mark}
      {instruction && (
        <p
          className={cn(
            "text-lg leading-snug font-semibold",
            held ? "text-emerald-400" : "text-white",
          )}
        >
          {instruction}
        </p>
      )}
      {note && <p className="text-xs leading-snug text-white/70">{note}</p>}
    </div>
  );
}

/// Over the camera: a request to turn the device to `to`, and a way to go on
/// as it is held.
export function TurnAsk({ to, onGoOn }: { to: Held; onGoOn: () => void }) {
  const device =
    Math.min(window.screen.width, window.screen.height) < 600 ? "phone" : "tablet";
  const way = to === "portrait" ? "vertically" : "horizontally";
  return (
    <div
      role="alert"
      className="absolute inset-0 z-20 flex flex-col items-center justify-center gap-3 bg-black/80 px-8 text-center text-white"
    >
      <PhoneTurn to={to} className="size-14" />
      <p className="text-lg font-semibold">Rotate your {device}</p>
      <p className="max-w-xs text-sm text-white/75">
        This step works best with the {device} held {way}.
      </p>
      <button type="button" className={cn(CAMERA_BUTTON, "mt-1")} onClick={onGoOn}>
        Continue as is
      </button>
    </div>
  );
}

/// The longer side of a picture the platform decodes at its own size, at most
/// — engine-types' `MAX_PICTURE_LONG_SIDE`.
const PICTURE_LONG_SIDE = 1920;
/// Its shorter side at most — `MAX_PICTURE_SHORT_SIDE`.
const PICTURE_SHORT_SIDE = 1080;

/// The size a camera frame of `width` × `height` is drawn at for the platform
/// to decode it at that size: its shape kept, its longer side at most 1920
/// pixels and its shorter 1080.
export function pictureSize(width: number, height: number) {
  const scale = Math.min(
    1,
    PICTURE_LONG_SIDE / Math.max(width, height),
    PICTURE_SHORT_SIDE / Math.min(width, height),
  );
  return {
    width: Math.max(1, Math.round(width * scale)),
    height: Math.max(1, Math.round(height * scale)),
  };
}

/// What the applicant is told when the camera does not start.
export function cameraError(e: unknown): string {
  if (e instanceof DOMException && e.name === "NotAllowedError") {
    return "Camera access was denied. Allow camera permission in your browser settings, then retry.";
  }
  if (e instanceof DOMException && e.name === "NotFoundError") {
    return "No camera was found on this device.";
  }
  return "Could not start the camera.";
}

/// Whether `stream`, started for `camera`, faces the applicant — and so is
/// shown as a mirror, as a phone's own camera shows a selfie. A computer's
/// camera may not say which way it faces; one asked for as the front is taken
/// to face the applicant.
export function facesApplicant(stream: MediaStream, camera: CameraFacing): boolean {
  const facing = stream.getVideoTracks()[0]?.getSettings().facingMode;
  return facing ? facing === "user" : camera === "front";
}

/// Where the camera's frame lies on screen, in the video element's own box,
/// as `object-cover` draws it: scaled to cover the box, centred, and cut at
/// its edges.
export type FrameBox = { left: number; top: number; width: number; height: number };

/// The [`FrameBox`] of `video`, kept as the camera's size or the element's
/// changes; `null` until the camera says its size.
export function useFrameBox(
  videoRef: RefObject<HTMLVideoElement | null>,
  /// Changes whenever the video element itself is replaced, so the new one is
  /// measured.
  mount: number,
): FrameBox | null {
  const [box, setBox] = useState<FrameBox | null>(null);
  useEffect(() => {
    const video = videoRef.current;
    if (!video) return;
    const measure = () => {
      const { videoWidth: w, videoHeight: h, clientWidth, clientHeight } = video;
      if (!w || !h || !clientWidth || !clientHeight) {
        setBox(null);
        return;
      }
      const scale = Math.max(clientWidth / w, clientHeight / h);
      setBox({
        left: (clientWidth - w * scale) / 2,
        top: (clientHeight - h * scale) / 2,
        width: w * scale,
        height: h * scale,
      });
    };
    measure();
    // `resize` is the element's own: the camera's size changed.
    video.addEventListener("loadedmetadata", measure);
    video.addEventListener("resize", measure);
    const observer = new ResizeObserver(measure);
    observer.observe(video);
    return () => {
      video.removeEventListener("loadedmetadata", measure);
      video.removeEventListener("resize", measure);
      observer.disconnect();
    };
  }, [videoRef, mount]);
  return box;
}

/// Whether the page runs on iOS 27, where every browser is WebKit: Safari
/// names its own version (`Version/27`, its iOS version frozen at an older
/// one), the other browsers there the system's (`OS 27_`). iPadOS calls
/// itself a Mac, and its touch screen tells it apart.
const IOS_27 =
  (/iPhone|iPad|iPod/.test(navigator.userAgent) ||
    (navigator.userAgent.includes("Macintosh") && navigator.maxTouchPoints > 1)) &&
  /Version\/27\b|OS 27_/.test(navigator.userAgent);

/// When a camera's picture on iOS 27 is laid out anew, in milliseconds after
/// the camera shows or its frame changes size: every 50 through the first
/// second, then seldom; and how often after the last.
const NUDGES_MS = [...Array.from({ length: 21 }, (_, i) => i * 50), 1500, 2000, 3000];
const NUDGE_EVERY_MS = 2000;

/// On iOS 27, while the camera shows, lays its video out at a new size now and
/// then: often at first and after each change of the frame's size, seldom
/// after. WebKit there sizes a camera picture's layer from the frame before it
/// turns, and only a new size from a layout puts it right, as a turn of the
/// phone does (WebKit bugs 329624, 330932); until then the picture is painted
/// as a narrow strip. The video is a pixel larger each way for one frame, so
/// the picture's own size changes whichever side fits the view.
export function useCameraLayoutNudge(
  videoRef: RefObject<HTMLVideoElement | null>,
  showing: boolean,
) {
  useEffect(() => {
    const video = videoRef.current;
    if (!IOS_27 || !video || !showing) return;
    let timer = 0;
    let frame = 0;
    const nudge = () => {
      cancelAnimationFrame(frame);
      video.style.width = video.style.height = "calc(100% + 1px)";
      // Back two frames on: the frame between is laid out at the larger size.
      frame = requestAnimationFrame(() => {
        frame = requestAnimationFrame(() => {
          video.style.width = video.style.height = "";
        });
      });
    };
    const schedule = (step: number) => {
      const delay =
        step === 0
          ? NUDGES_MS[0]
          : step < NUDGES_MS.length
            ? NUDGES_MS[step] - NUDGES_MS[step - 1]
            : NUDGE_EVERY_MS;
      timer = window.setTimeout(() => {
        nudge();
        schedule(step + 1);
      }, delay);
    };
    const restart = () => {
      clearTimeout(timer);
      schedule(0);
    };
    restart();
    video.addEventListener("resize", restart);
    return () => {
      clearTimeout(timer);
      cancelAnimationFrame(frame);
      video.removeEventListener("resize", restart);
      video.style.width = video.style.height = "";
    };
  }, [videoRef, showing]);
}

/// How far a hold that began at `heldAt`, on the page's clock, is through
/// `holdMs`, from 0 to 1, redrawn every display frame; `undefined` while
/// nothing is held.
export function useHoldFill(heldAt: number | null, holdMs: number): number | undefined {
  const [fill, setFill] = useState<number>();
  useEffect(() => {
    if (heldAt === null) {
      setFill(undefined);
      return;
    }
    let frame = requestAnimationFrame(function tick() {
      const share = holdMs > 0 ? Math.min(1, (performance.now() - heldAt) / holdMs) : 1;
      setFill(share);
      if (share < 1) frame = requestAnimationFrame(tick);
    });
    return () => cancelAnimationFrame(frame);
  }, [heldAt, holdMs]);
  return fill;
}

/// A text button under the camera.
export const CAMERA_BUTTON =
  "h-11 rounded-[10px] px-4 text-[17px] text-white outline-none transition-colors hover:bg-white/10 focus-visible:ring-3 focus-visible:ring-white/40 disabled:pointer-events-none disabled:opacity-50";

/// The round shutter: a white disc in a ring. Given `fill`, from 0 to 1, the
/// disc fills that far round instead, while what it took is held.
export function ShutterButton({
  label,
  disabled = false,
  onClick,
  fill,
}: {
  label: string;
  disabled?: boolean;
  onClick: () => void;
  fill?: number;
}) {
  const filling = fill !== undefined;
  return (
    <button
      type="button"
      aria-label={label}
      disabled={disabled || filling}
      onClick={onClick}
      className={cn(
        "flex size-19 items-center justify-center rounded-full border-4 transition-all duration-150",
        filling ? "cursor-default border-white/40" : "border-white",
        !disabled && !filling && "active:scale-95",
        disabled && "cursor-not-allowed opacity-40",
      )}
    >
      <span
        className={cn("block size-15 rounded-full", !filling && "bg-white")}
        style={
          filling
            ? {
                background: `conic-gradient(from -90deg, white 0deg ${fill * 360}deg, rgba(255,255,255,0.25) ${fill * 360}deg 360deg)`,
              }
            : undefined
        }
      />
    </button>
  );
}

/// The camera around a guide, dimmed.
const DIM = "rgba(0, 0, 0, 0.6)";

/// Render a shape overlaid on the camera preview, one flavour for each kind
/// of the WIT `shape` variant.
export function GuideOverlay({
  shape,
  frame,
  met = false,
  surround = DIM,
  inside,
  fill,
}: {
  shape: Shape;
  frame: FrameBox | null;
  /// Whether the face the page reads fills it, which an oval shows in green.
  met?: boolean;
  /// What the screen shows around it: the camera dimmed, or a colour.
  surround?: string;
  /// A colour drawn over the camera inside an oval; none where it shows the
  /// camera as it is.
  inside?: string;
  /// How far round from its top an oval's outline is filled, from 0 to 1,
  /// while the face is held in it; none while it is not.
  fill?: number;
}) {
  switch (shape.kind) {
    case "rect":
      return <RectGuide aspect={shape.aspect} surround={surround} />;
    case "oval":
      return frame ? (
        <OvalGuide
          oval={shape}
          frame={frame}
          met={met}
          surround={surround}
          inside={inside}
          fill={fill}
        />
      ) : null;
  }
}

/// The frame at the centre of the camera's area, at the policy's
/// aspect and as large as fits there: 86% of the area's width or of its
/// height, whichever binds, and no wider than 560 px.
function RectGuide({ aspect, surround }: { aspect: number; surround: string }) {
  return (
    <div
      className="pointer-events-none absolute inset-0 flex items-center justify-center"
      style={{ containerType: "size" }}
    >
      <div
        className="relative"
        style={{
          width: `min(86cqw, 560px, calc(86cqh * ${aspect}))`,
          aspectRatio: aspect,
          boxShadow: `0 0 0 9999px ${surround}`,
          borderRadius: "1rem",
        }}
      >
        <span
          aria-hidden
          className="absolute -left-0.5 -top-0.5 size-6 rounded-tl-2xl border-l-[3px] border-t-[3px] border-white"
        />
        <span
          aria-hidden
          className="absolute -right-0.5 -top-0.5 size-6 rounded-tr-2xl border-r-[3px] border-t-[3px] border-white"
        />
        <span
          aria-hidden
          className="absolute -right-0.5 -bottom-0.5 size-6 rounded-br-2xl border-r-[3px] border-b-[3px] border-white"
        />
        <span
          aria-hidden
          className="absolute -left-0.5 -bottom-0.5 size-6 rounded-bl-2xl border-l-[3px] border-b-[3px] border-white"
        />
      </div>
    </div>
  );
}

/// The oval at the centre of the frame, its size at its fractions of the
/// frame's shorter side.
function OvalGuide({
  oval,
  frame,
  met,
  surround,
  inside,
  fill,
}: {
  oval: Extract<Shape, { kind: "oval" }>;
  frame: FrameBox;
  met: boolean;
  surround: string;
  inside?: string;
  fill?: number;
}) {
  const shorter = Math.min(frame.width, frame.height);
  const width = oval.width * shorter;
  const height = oval.height * shorter;
  const left = frame.left + (frame.width - width) / 2;
  const top = frame.top + (frame.height - height) / 2;
  return (
    <div className="pointer-events-none absolute inset-0 overflow-hidden">
      <div
        className={cn(
          "absolute border-[3px] transition-colors",
          met ? "border-green-500" : "border-white/80",
        )}
        style={{
          left,
          top,
          width,
          height,
          borderRadius: "50%",
          boxShadow: `0 0 0 9999px ${surround}`,
          background: inside,
        }}
      />
      {fill !== undefined && fill > 0 && (
        <svg
          className="absolute overflow-visible"
          style={{ left, top, width, height }}
          viewBox={`0 0 ${width} ${height}`}
        >
          <path
            d={outline(width, height)}
            pathLength={1}
            strokeDasharray={`${fill} 1`}
            fill="none"
            stroke="#22c55e"
            strokeWidth={ARC_INSET * 2}
            strokeLinecap="round"
          />
        </svg>
      )}
    </div>
  );
}

/// How far in from an oval's edge an arc is drawn on it, in pixels: half its
/// stroke, so the stroke stays inside the oval's box.
const ARC_INSET = 3;

/// The outline of an oval `w` × `h` pixels, from its top round clockwise and
/// back.
function outline(w: number, h: number): string {
  const rx = w / 2 - ARC_INSET;
  const ry = h / 2 - ARC_INSET;
  return [
    `M ${w / 2} ${ARC_INSET}`,
    `A ${rx} ${ry} 0 0 1 ${w / 2} ${h - ARC_INSET}`,
    `A ${rx} ${ry} 0 0 1 ${w / 2} ${ARC_INSET}`,
  ].join(" ");
}

/// A turn of the head, drawn: the oval the face was last asked to fill, if
/// any, its side toward the turn filling out from the middle as the head turns,
/// and chevrons pointing that way. A mirror shows the applicant's left on the
/// screen's left.
export function TurnGuide({
  oval,
  frame,
  degrees,
  turn,
  met,
  mirrored,
}: {
  oval: { width: number; height: number } | null;
  frame: FrameBox | null;
  /// The turn asked for, negative to the applicant's left; 0 for none.
  degrees: number;
  /// How far the head is turned now, in the same degrees; `null` where it is
  /// not read.
  turn: number | null;
  /// Whether the turn is held, which the arc shows whole and in green.
  met: boolean;
  mirrored: boolean;
}) {
  const box =
    oval && frame
      ? (() => {
          const shorter = Math.min(frame.width, frame.height);
          const width = oval.width * shorter;
          const height = oval.height * shorter;
          return {
            left: frame.left + (frame.width - width) / 2,
            top: frame.top + (frame.height - height) / 2,
            width,
            height,
          };
        })()
      : null;
  const ring = oval && frame && (
    <OvalGuide oval={{ kind: "oval", ...oval }} frame={frame} met={met} surround={DIM} />
  );
  if (degrees === 0) return ring;
  const left = degrees < 0 === mirrored;
  const toward = turn !== null && Math.sign(turn) === Math.sign(degrees) ? Math.abs(turn) : 0;
  const share = met ? 1 : Math.min(1, toward / Math.abs(degrees));
  const chevrons = (
    <div className={cn("flex", left && "flex-row-reverse")}>
      {[0, 1, 2].map((i) => (
        <svg
          key={i}
          viewBox="0 0 24 24"
          className="size-7 animate-pulse text-white drop-shadow"
          style={{ animationDelay: `${i * 200}ms` }}
        >
          <path
            d={left ? "M15 5l-7 7 7 7" : "M9 5l7 7-7 7"}
            fill="none"
            stroke="currentColor"
            strokeWidth={3}
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      ))}
    </div>
  );
  if (!box) {
    return (
      <div
        className={cn(
          "pointer-events-none absolute top-1/2 -translate-y-1/2",
          left ? "left-4" : "right-4",
        )}
      >
        {chevrons}
      </div>
    );
  }
  const { width: w, height: h } = box;
  const rx = w / 2 - ARC_INSET;
  const ry = h / 2 - ARC_INSET;
  const side = left ? ARC_INSET : w - ARC_INSET;
  // From the side's middle up to the top and down to the bottom: the sweep
  // that goes round that side.
  const arcs = [
    `M ${side} ${h / 2} A ${rx} ${ry} 0 0 ${left ? 1 : 0} ${w / 2} ${ARC_INSET}`,
    `M ${side} ${h / 2} A ${rx} ${ry} 0 0 ${left ? 0 : 1} ${w / 2} ${h - ARC_INSET}`,
  ];
  return (
    <>
      {ring}
      <svg
        className="pointer-events-none absolute overflow-visible"
        style={{ left: box.left, top: box.top, width: w, height: h }}
        viewBox={`0 0 ${w} ${h}`}
      >
        {share > 0 &&
          arcs.map((d) => (
            <path
              key={d}
              d={d}
              pathLength={1}
              strokeDasharray={`${share} 1`}
              fill="none"
              stroke={met ? "#22c55e" : "white"}
              strokeWidth={ARC_INSET * 2}
              strokeLinecap="round"
            />
          ))}
      </svg>
      <div
        className="pointer-events-none absolute -translate-y-1/2"
        style={{
          top: box.top + h / 2,
          ...(left ? { right: `calc(100% - ${box.left - 4}px)` } : { left: box.left + w + 4 }),
        }}
      >
        {chevrons}
      </div>
    </>
  );
}

/// Which way to turn the head, said by the page: a turn's degrees are the
/// applicant's own, negative to their left.
export function turnText(degrees: number): string {
  return degrees < 0
    ? "Turn your head to your left"
    : degrees > 0
      ? "Turn your head to your right"
      : "Look straight at the camera";
}

/// What the applicant is asked to do with `shape`: line up what the policy's
/// `label` names with it.
export function shapeText(shape: Shape, label: string): string {
  const fit = shape.kind === "rect" ? "Line it up with the frame" : "Line it up with the oval";
  return label ? `${label}. ${fit}` : fit;
}

/// What the applicant is told for `hint` about a guide the page reads their
/// face for; `lead`, what the guide asks, where they are yet to do it.
export function hintText(hint: Hint, lead: string): string {
  switch (hint) {
    case "show-face":
      return "Show your face to the camera";
    case "one-face":
      return "Only one face, please";
    case "closer":
      return "Move closer";
    case "back":
      return "Move back";
    case "left":
      return "Move left";
    case "right":
      return "Move right";
    case "centre":
      return "Center your face in the oval";
    case "turn":
      return lead;
    case "further":
      return "A little further";
    case "hold":
      return "Hold still";
  }
}

/// The `facingMode` `getUserMedia` is asked for: an ideal, so a device
/// without that camera opens the one it has.
function cameraFacingHint(c: CameraFacing): MediaTrackConstraints["facingMode"] {
  switch (c) {
    case "front":
      return { ideal: "user" };
    case "rear":
      return { ideal: "environment" };
  }
}
