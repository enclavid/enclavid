// Shared icon glyphs used across screens. Inline SVGs (rather than a
// dependency) so the bundle stays small and the `currentColor` /
// `className` patterns line up with how the rest of the UI is styled.

import type { Held } from "@/lib/orientation";
import { cn } from "@/lib/utils";

type Props = {
  className?: string;
};

/// A phone turned from the way it is held, faint, to the way it is asked
/// for: upright, or turned a quarter for `landscape`.
export function PhoneTurn({ to, className }: Props & { to: Held }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn(to === "landscape" && "rotate-90", className)}
      aria-hidden
    >
      <rect x="1.5" y="12" width="12" height="7.5" rx="1.5" opacity="0.45" />
      <rect x="15" y="4" width="7.5" height="12" rx="1.5" />
      <path d="M17.75 13.5h2" />
      <path d="M4.5 9.5a7.5 7.5 0 0 1 7.5-5" />
      <path d="M10.25 2.75L12 4.5l-1.75 1.75" />
    </svg>
  );
}

/// Spinning ring loader. Used in active step indicators while the
/// attestation animation is in flight. The trick is the transparent
/// top border on top of `animate-spin` — the gap rotates around the
/// circle, reading as a tail-and-head spinner without any SVG.
export function Spinner({ className }: Props) {
  return (
    <span
      aria-hidden
      className={cn(
        "inline-block animate-spin rounded-full border-2 border-current border-t-transparent",
        className,
      )}
    />
  );
}

/// enclavid's mark, drawn beside its name.
export function ShieldMark({ className }: Props) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden
    >
      <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z" />
    </svg>
  );
}

