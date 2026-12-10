// Pre-capture instruction screen — one per media prompt.
//
// Shown BEFORE the camera turns on, and again when the camera is cancelled:
// it gates the camera-permission prompt behind a deliberate "Start" tap so it
// doesn't fire cold, and it is where the policy's buttons sit.
//
// Styled in the app's default theme (light background, primary
// CTA) — this is an informational screen, not the camera. The
// camera-mode aesthetic kicks in only when the camera actually
// turns on; pretending otherwise here makes the instructions feel
// urgent and movie-mode-ish for no reason.
//
// Composition:
//   - Top: artifact-level title (media-spec.label)
//   - Center: bundled artifact icon above the instructions text
//   - Bottom: "Start capture" CTA, another way to take it, the policy's
//     buttons
//
// Labels arrive already resolved to the user's locale (server
// resolves via `Accept-Language` header). Icon is dispatched against
// the frontend-bundled SVG library so no policy-controlled imagery
// ever reaches the DOM.

import type { ReactNode } from "react";
import { ArtifactIcon } from "@/components/ArtifactIcon";
import { Formatted } from "@/components/Formatted";
import { Button } from "@/components/ui/button";

type Props = {
  /// `media-spec.label` — overall artifact title, locale-resolved.
  artifactLabel: string;
  /// `media-spec.icon` dispatch name; null = no icon area.
  /// Unknown values gracefully render as no icon (see
  /// `ArtifactIcon` component).
  icon: string | null;
  /// `media-spec.instructions` — the pre-capture body, locale-resolved. Takes
  /// formatting.
  instructions: string;
  onStart: () => void;
  /// Another way to take this capture, under the main one — continuing on a
  /// phone, for an applicant on a computer.
  secondaryAction?: ReactNode;
  /// The policy's buttons, at the bottom.
  navigation?: ReactNode;
};

export function MediaInstructions({
  artifactLabel,
  icon,
  instructions,
  onStart,
  secondaryAction,
  navigation,
}: Props) {
  const hasIcon = icon != null;
  return (
    <main
      className="flex min-h-dvh flex-col bg-background px-6 text-foreground"
      style={{
        paddingTop: "max(env(safe-area-inset-top), 1.5rem)",
        paddingBottom: "max(env(safe-area-inset-bottom), 2rem)",
      }}
    >
      <header className="mt-10 flex flex-col items-center gap-1 text-center">
        <h1 className="text-2xl font-semibold">{artifactLabel}</h1>
      </header>

      {hasIcon && (
        <div className="my-8 flex justify-center text-foreground/80">
          <ArtifactIcon name={icon} className="size-28" />
        </div>
      )}

      <Formatted
        text={instructions}
        className={`mx-auto max-w-md text-center text-base leading-relaxed text-muted-foreground ${
          hasIcon ? "" : "mt-10"
        }`}
      />

      <div className="mt-auto pt-8">
        <Button size="lg" className="h-14 w-full text-base" onClick={onStart}>
          Start capture
        </Button>
        {secondaryAction && <div className="mt-4">{secondaryAction}</div>}
        {navigation && <div className="mt-4">{navigation}</div>}
      </div>
    </main>
  );
}
