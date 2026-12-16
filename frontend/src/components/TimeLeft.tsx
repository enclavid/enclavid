import { type CSSProperties, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { type Side, useTopSide } from "@/lib/orientation";

/// At the top right of the card under the strip, the card's column centred
/// and at most 28rem wide.
const UPRIGHT: CSSProperties = {
  top: "calc(env(safe-area-inset-top, 0px) + 2.75rem + 1rem)",
  right:
    "calc(env(safe-area-inset-right, 0px) + max(0px, (100vw - env(safe-area-inset-left, 0px) - env(safe-area-inset-right, 0px) - 28rem) / 2) + 1.375rem)",
};

/// Over the top of the camera's bar, at the side away from the strip; the bar
/// keeps that room free.
const SIDEWAYS: Record<Side, CSSProperties> = {
  left: {
    top: "calc(env(safe-area-inset-top, 0px) + 1.125rem)",
    right: "calc(env(safe-area-inset-right, 0px) + 0.375rem)",
    width: "9rem",
  },
  right: {
    top: "calc(env(safe-area-inset-top, 0px) + 1.125rem)",
    left: "calc(env(safe-area-inset-left, 0px) + 0.375rem)",
    width: "9rem",
  },
};

/// The time a prompt with a limit has left, counted down on screen from
/// `remainingMs` — what the server said was left when it answered, so the
/// device's own clock setting does not matter. `onExpired` is called once,
/// when it runs out.
export function TimeLeft({
  remainingMs,
  onExpired,
}: {
  remainingMs: number;
  onExpired: () => void;
}) {
  const topSide = useTopSide();
  const [deadline] = useState(() => Date.now() + remainingMs);
  const [now, setNow] = useState(() => Date.now());
  const fired = useRef(false);
  const left = Math.max(0, deadline - now);

  useEffect(() => {
    const tick = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(tick);
  }, []);
  useEffect(() => {
    if (left === 0 && !fired.current) {
      fired.current = true;
      onExpired();
    }
  }, [left, onExpired]);

  const secs = Math.ceil(left / 1000);
  // At the card's top right under the frame's strip; on a phone held
  // sideways, over the top of the camera's bar. In the body: the screen's
  // entrance animates a transform, which would place a fixed element against
  // the screen instead of the viewport.
  return createPortal(
    <div
      className="pointer-events-none fixed z-50 flex justify-center"
      style={topSide === null ? UPRIGHT : SIDEWAYS[topSide]}
    >
      <div
        role="timer"
        className="rounded-full bg-black/70 px-3 py-1 text-sm tabular-nums text-white"
      >
        {Math.floor(secs / 60)}:{String(secs % 60).padStart(2, "0")}
      </div>
    </div>,
    document.body,
  );
}
