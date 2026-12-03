/// Reached when `/status` reports `completed` (no decision available
/// — reload path, App.tsx terminal short-circuit) or when the engine
/// returns SessionProgress::Completed via /input or /connect (decision
/// available — fresh-submit path through `Verify.tsx`).
///
/// Visuals diverge by decision because only some outcomes are
/// actionable for the applicant:
///   * `approved` — success-tinged green check; the platform will
///     follow up but the applicant can relax.
///   * `rejected` — neutral-but-firm red X; the platform decides
///     next steps (appeal, retry, etc.) so we don't promise either.
///   * `rejected_retryable` — amber refresh; the engine couldn't
///     decide (bad scan, low-quality liveness, ...) and the
///     applicant CAN retry: the session starts over in this browser,
///     unless something was disclosed or its time ran out, in which
///     case a new session from the requesting service is the way.
///   * `review` — blue clock; case escalated to a human reviewer,
///     applicant waits for an external channel to update them.
///
/// Reload path (`decision` undefined) collapses to a neutral
/// "Verification finished" — we don't have the decision because the
/// public /status endpoint deliberately omits it (sensitive info
/// that should not leak via forwarded session URLs).

import { useState } from "react";
import { Check, Clock, RotateCcw, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { Decision } from "@/types";

type Props = {
  decision?: Decision;
  /// Starts a `rejected_retryable` session over in this browser. Resolves
  /// `refused` where it can no longer be tried again, and rejects where the
  /// attempt could not be made.
  onTryAgain?: () => Promise<"started" | "refused">;
};

/// What a `rejected_retryable` session says when it can be tried again here.
const RETRY_BODY =
  "Something didn't work out — usually a document or photo that wasn't readable. You can try again.";

type Variant = {
  iconBg: string;
  iconText: string;
  Icon: typeof Check;
  title: string;
  body: string;
};

const VARIANTS: Record<Decision, Variant> = {
  approved: {
    iconBg: "bg-emerald-500/10",
    iconText: "text-emerald-600 dark:text-emerald-400",
    Icon: Check,
    title: "Verification approved",
    body: "Your verification was successful. The requesting service has been notified.",
  },
  rejected: {
    iconBg: "bg-destructive/10",
    iconText: "text-destructive",
    Icon: X,
    title: "Verification declined",
    body: "The requesting service has been notified. If you think this is a mistake, please reach out to them.",
  },
  rejected_retryable: {
    iconBg: "bg-amber-500/10",
    iconText: "text-amber-600 dark:text-amber-400",
    Icon: RotateCcw,
    title: "Couldn't verify",
    body: "Something didn't work out — usually a document or photo that wasn't readable. Start a new verification from the requesting service to try again.",
  },
  review: {
    iconBg: "bg-sky-500/10",
    iconText: "text-sky-600 dark:text-sky-400",
    Icon: Clock,
    title: "Pending review",
    body: "Your verification is being reviewed manually. The requesting service will notify you when there's an update.",
  },
};

const FALLBACK: Omit<Variant, "Icon"> & { Icon: typeof Check } = {
  iconBg: "bg-muted",
  iconText: "text-muted-foreground",
  Icon: Check,
  title: "Verification finished",
  body: "You can close this page. The outcome is determined by the requesting service, which has been notified.",
};

export function Completed({ decision, onTryAgain }: Props) {
  const [trying, setTrying] = useState(false);
  const [refused, setRefused] = useState(false);
  const [failed, setFailed] = useState(false);
  const v = decision ? VARIANTS[decision] : FALLBACK;
  const Icon = v.Icon;
  const retry =
    decision === "rejected_retryable" && onTryAgain !== undefined && !refused;

  async function tryAgain() {
    if (!onTryAgain) return;
    setTrying(true);
    setFailed(false);
    try {
      // On a start the page moves on, and this screen goes with it.
      if ((await onTryAgain()) === "refused") setRefused(true);
    } catch {
      setFailed(true);
    } finally {
      setTrying(false);
    }
  }

  return (
    <main
      className="flex min-h-dvh flex-col items-center justify-center px-6 text-center"
      style={{
        paddingTop: "max(env(safe-area-inset-top), 1rem)",
        paddingBottom: "max(env(safe-area-inset-bottom), 1.5rem)",
      }}
    >
      <div className="flex max-w-sm flex-col items-center gap-4">
        <div
          className={`flex size-14 items-center justify-center rounded-full ${v.iconBg} ${v.iconText}`}
        >
          <Icon className="size-7" strokeWidth={2.5} aria-hidden />
        </div>
        <h1 className="text-xl font-semibold">{v.title}</h1>
        <p className="text-sm leading-relaxed text-muted-foreground">
          {retry ? RETRY_BODY : v.body}
        </p>
        {retry && (
          <Button
            size="lg"
            className="mt-2 h-12 w-full text-base"
            onClick={() => void tryAgain()}
            disabled={trying}
          >
            {trying ? "Starting over…" : "Try again"}
          </Button>
        )}
        {failed && (
          <p className="text-sm text-destructive">
            Couldn't start over. Try again in a moment.
          </p>
        )}
      </div>
    </main>
  );
}
