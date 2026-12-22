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
//   - Top: the policy's buttons, then the artifact-level title
//     (media-spec.label)
//   - Center: bundled artifact icon above the instructions text, and the
//     time the capture will have, for one with a limit
//   - Bottom: "Start capture" CTA, another way to take it
//
// Labels arrive already resolved to the user's locale (server
// resolves via `Accept-Language` header). Icon is dispatched against
// the frontend-bundled SVG library so no policy-controlled imagery
// ever reaches the DOM.

import type { ReactNode } from "react";
import { Clock } from "lucide-react";
import { ArtifactIcon } from "@/components/ArtifactIcon";
import { Formatted } from "@/components/Formatted";
import { Card } from "@/components/Frame";
import { Button } from "@/components/ui/button";
import { useTopSide } from "@/lib/orientation";
import { cn } from "@/lib/utils";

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
  /// The seconds the capture will have once it starts; null for no limit, and
  /// once it has started.
  timeLimitSecs: number | null;
  /// Whether the time left is shown over the top of the card.
  timed: boolean;
  /// Whether the capture was started and its time runs on: the button goes
  /// back to its camera.
  resumes?: boolean;
  onStart: () => void;
  /// Another way to take this capture, under the main one — continuing on a
  /// phone, for an applicant on a computer.
  secondaryAction?: ReactNode;
  /// The policy's buttons, in a row at the top; none where it gives neither.
  navigation?: ReactNode;
};

export function MediaInstructions({
  artifactLabel,
  icon,
  instructions,
  timeLimitSecs,
  timed,
  resumes = false,
  onStart,
  secondaryAction,
  navigation,
}: Props) {
  const hasIcon = icon != null;
  const note = (className: string) =>
    (timeLimitSecs !== null || resumes) && (
      <p
        className={cn(
          "flex items-center gap-2.5 rounded-xl bg-muted px-3.5 py-2.5 text-sm leading-snug text-foreground/85",
          className,
        )}
      >
        <Clock className="size-4.5 shrink-0" aria-hidden />
        {timeLimitSecs !== null
          ? `You will have ${duration(timeLimitSecs)} once you start.`
          : "Your time is still running."}
      </p>
    );
  const start = (
    <>
      <Button size="lg" className="h-13 w-full text-base" onClick={onStart}>
        {resumes ? "Continue capture" : "Start capture"}
      </Button>
      {secondaryAction && <div className="mt-2">{secondaryAction}</div>}
    </>
  );

  // A phone held sideways: the buttons that leave, the heading, at most three
  // lines, and the start under it on the left; the icon, the instructions and
  // the time beside them.
  const sideways = useTopSide() !== null;
  if (sideways) {
    return (
      <Card className="flex-row">
        <div className="flex w-75 shrink-0 flex-col overflow-y-auto pb-5">
          {navigation}
          <div className={cn("px-5", navigation ? "pt-1" : "pt-6")}>
            <h1 className="line-clamp-3 text-2xl font-semibold">{artifactLabel}</h1>
          </div>
          <div className="mt-auto px-5 pt-4">{start}</div>
        </div>
        <div className="flex min-w-0 flex-1 flex-col overflow-y-auto pt-6 pr-6 pb-5 pl-1">
          <div className="my-auto flex flex-col items-center text-center">
            {hasIcon && (
              <div className="mb-4 text-foreground/90">
                <ArtifactIcon name={icon} className="size-28" />
              </div>
            )}
            <Formatted
              text={instructions}
              className="max-w-[300px] text-base leading-relaxed text-muted-foreground"
            />
            {note("mt-4")}
          </div>
        </div>
      </Card>
    );
  }

  return (
    <Card>
      {navigation}
      {/* Room for the time left. */}
      {timed && <div className="h-12 shrink-0" />}
      <div
        className={cn(
          "flex min-h-0 flex-1 flex-col overflow-y-auto px-6 pb-6",
          navigation || timed ? "pt-2" : "pt-6",
        )}
      >
        <h1 className="text-center text-2xl font-semibold">{artifactLabel}</h1>

        {hasIcon && (
          <div className="my-10 flex justify-center text-foreground/90">
            <ArtifactIcon name={icon} className="size-28" />
          </div>
        )}

        <Formatted
          text={instructions}
          className={cn(
            "mx-auto max-w-[300px] text-center text-base leading-relaxed text-muted-foreground",
            !hasIcon && "mt-6",
          )}
        />

        {note("mx-auto mt-6")}

        <div className="mt-auto pt-8">{start}</div>
      </div>
    </Card>
  );
}

/// `secs` in minutes and seconds, as words.
function duration(secs: number): string {
  const minutes = Math.floor(secs / 60);
  const seconds = secs % 60;
  const parts: string[] = [];
  if (minutes > 0) parts.push(minutes === 1 ? "1 minute" : `${minutes} minutes`);
  if (seconds > 0 || minutes === 0) {
    parts.push(seconds === 1 ? "1 second" : `${seconds} seconds`);
  }
  return parts.join(" ");
}
