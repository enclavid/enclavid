// How a device that turns is held — a phone or a tablet, which a capture may
// ask to turn. A computer does not turn.

import { useSyncExternalStore } from "react";

export type Held = "portrait" | "landscape";

/// Whether the screen is turned to landscape: the screen's own orientation,
/// not the viewport's, which an on-screen keyboard can leave wider than tall.
function screenLandscape(): boolean {
  const type = window.screen.orientation?.type;
  if (type) return type.startsWith("landscape");
  return window.matchMedia("(orientation: landscape)").matches;
}

function snapshot(): Held | null {
  if (!window.matchMedia("(pointer: coarse)").matches) return null;
  return screenLandscape() ? "landscape" : "portrait";
}

function subscribe(listener: () => void): () => void {
  window.screen.orientation?.addEventListener("change", listener);
  window.addEventListener("resize", listener);
  return () => {
    window.screen.orientation?.removeEventListener("change", listener);
    window.removeEventListener("resize", listener);
  };
}

/// How the device is held, as it turns: `null` on one that does not turn,
/// whose pointer is a mouse.
export function useHeld(): Held | null {
  return useSyncExternalStore(subscribe, snapshot);
}

export type Side = "left" | "right";

/// The side of the screen at a phone's top, held sideways: the screen turned
/// a quarter clockwise (90) puts it on the left. A tablet, tall enough either
/// way, has none.
function topSnapshot(): Side | null {
  if (snapshot() !== "landscape") return null;
  if (Math.min(window.screen.width, window.screen.height) >= 600) return null;
  const angle =
    window.screen.orientation?.angle ??
    (window as { orientation?: number }).orientation ??
    90;
  return angle === 270 || angle === -90 ? "right" : "left";
}

/// The side of the screen at the top of a phone held sideways, as it turns:
/// `null` held upright, or on a device that is not a phone.
export function useTopSide(): Side | null {
  return useSyncExternalStore(subscribe, topSnapshot);
}
