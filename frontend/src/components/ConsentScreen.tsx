// Consent screen for Extract Mode — the ONLY surface where personal data is
// shown to the user before being released to the requesting service.
//
// Security constraints:
// - a value is drawn as sent, its spaces kept (`whitespace-pre-wrap`), in
//   monospace, in the one form the TEE gives it (NFC, plain single spaces)
// - letters alike in look but of different scripts (Latin A, Cyrillic А)
//   read the same, so the TEE finds the letters of another writing system
//   than the value's, and digits of another number system (`mixed`): they
//   are underlined, and a quiet line under the value says what they are and,
//   pressed, why
// - `break-all` so long values wrap; one past VALUE_COLLAPSE_THRESHOLD code
//   points shows its start and a viewer with all of it
// - direction ltr + unicodeBidi plaintext (neutralize RTL-override tricks)
// - text rendered as JSX children (React auto-escapes; no HTML injection)
//
// Sanitization of invisible/control/bidi/zero-width/Unicode-tag codepoints,
// and a value's one form, are done in the TEE
// (`crates/engine-types/src/sanitize.rs`) before the fields reach this
// component.
//
// Key visibility:
// Each field carries a policy-declared `key` text-ref. The raw `key`
// is shown on every row — there is no canonical/custom distinction.
// User is the sole auditor on this screen; nothing about the
// (key, label, value) triple is suppressed for cosmetic reasons.

import { useState } from "react";
import { Info, ShieldAlert } from "lucide-react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogMedia,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { SlideToConfirm } from "@/components/SlideToConfirm";
import { useTopSide } from "@/lib/orientation";
import { cn } from "@/lib/utils";
import type { ConsentFieldView, MixedView } from "@/types";

/// Visible-region threshold (in code points) for a single field's
/// value before the row collapses behind a "Show full" toggle. Picked
/// to comfortably show the typical short value (passport number,
/// short name, tax-id) at full width while preventing a single
/// 4000-char field from dominating the screen. The user can always
/// expand to see the full value before consenting — this is purely a
/// scanability gate, not a security boundary.
const VALUE_COLLAPSE_THRESHOLD = 200;

/// ISO 15924's code a styled letter (𝙹, ℝ, Ⅰ) goes by: it has no script.
const STYLED = "Zmth";

/// How a marked stretch is drawn: on the frame, and in the full value's
/// viewer on the card.
const FRAME_MARK =
  "border-b-[1.5px] border-dotted border-frame-muted box-decoration-clone";
const CARD_MARK =
  "border-b-[1.5px] border-dotted border-muted-foreground box-decoration-clone";

const scriptNames = (() => {
  try {
    return new Intl.DisplayNames(["en"], { type: "script" });
  } catch {
    return null;
  }
})();

export type ConsentScreenProps = {
  fields: ConsentFieldView[];
  /// Null for a screen that gives no reason.
  reasonText: string | null;
  /// Policy-supplied display name of the requesting party (resolved
  /// from `prompt-disclosure.requester` via the policy's text
  /// registry, then picked into the user's locale upstream). Empty
  /// string is treated as a fallback case — the screen still
  /// renders but with a generic descriptor.
  requesterName: string;
  /// True while the parent is submitting the consent answer.
  /// Disables Disclose / Don't-disclose so the user can't re-tap
  /// before the response lands. Surfaced as a prop because the parent
  /// owns the submit lifecycle.
  sending?: boolean;
  onAllow: () => void;
  onDeny: () => void;
  /// The policy's buttons, in the row at the top. Neither discloses anything.
  navigation?: React.ReactNode;
};

/// CSS used for any cell that renders policy-supplied text. The
/// inline `direction`/`unicodeBidi` are belt-and-suspenders alongside
/// the server-side sanitizer that strips RTL/BIDI overrides — if a
/// stripping rule ever regresses, the layout still renders the bytes
/// in their literal LTR order rather than letting the browser flip
/// them.
const LTR_STYLE: React.CSSProperties = {
  direction: "ltr",
  unicodeBidi: "plaintext",
};

export function ConsentScreen({
  fields,
  reasonText,
  requesterName,
  sending = false,
  onAllow,
  onDeny,
  navigation,
}: ConsentScreenProps) {
  // Inline confirmation gate for Don't-disclose. The button itself
  // never directly fires onDeny — first tap flips this to true,
  // swapping the action area for a "really cancel?" two-button row.
  // Tapping "Keep reviewing" flips it back; tapping "Cancel
  // verification" fires onDeny. Single-tap accidental cancels are
  // turned into a two-step intentional cancel.
  const [confirmingDeny, setConfirmingDeny] = useState(false);
  const sideways = useTopSide() !== null;

  const header = (
    <header>
      <h1 className="text-[22px] leading-tight font-semibold">
        {requesterName ? <>Disclose to “{requesterName}”?</> : "Disclose these details?"}
      </h1>
      <p className="mt-1.5 text-sm leading-normal text-frame-muted">
        Check each detail. Disclose only if nothing looks wrong.
      </p>
    </header>
  );
  const reason = reasonText !== null && (
    <div
      className={cn("rounded-[10px] border border-frame-border px-3 py-2.5", !sideways && "mt-4")}
    >
      <p className="text-xs text-frame-muted">
        {requesterName ? <>Reason given by “{requesterName}”</> : "Reason given"}
      </p>
      <p className="mt-1 text-[15px] leading-snug">{reasonText}</p>
    </div>
  );
  const list = (
    <ul className={cn("flex flex-col gap-2", (!sideways || reason) && "mt-3")}>
      {fields.map((f, i) => (
        <FieldRow key={i} field={f} requesterName={requesterName} />
      ))}
    </ul>
  );
  const answers = (
    <div className="mt-auto space-y-3 pt-6">
      <Button
        variant="outline"
        size="lg"
        className="h-12 w-full border-frame-foreground/25 bg-transparent text-base text-frame-foreground hover:bg-frame-foreground/5 hover:text-frame-foreground"
        onClick={() => setConfirmingDeny(true)}
        disabled={sending}
      >
        Don't disclose
      </Button>
      <SlideToConfirm
        label="Slide to disclose"
        sendingLabel="Disclosing…"
        onConfirm={onAllow}
        sending={sending}
      />
    </div>
  );

  // The screen is the platform's alone: drawn on the frame, not on a card. On
  // a phone held sideways: the heading on the left; the reason, the details
  // and both answers beside it, the answers after the details, as upright.
  return (
    <main className="flex min-h-0 flex-1 flex-col text-frame-foreground">
      {sideways ? (
        <div className="flex min-h-0 flex-1 gap-7 px-5">
          <div className="flex w-72.5 shrink-0 flex-col overflow-y-auto pt-1 pb-3.5">
            {navigation}
            {header}
          </div>
          <div className="flex min-w-0 flex-1 flex-col overflow-y-auto pt-1 pb-3.5">
            {reason}
            {list}
            {answers}
          </div>
        </div>
      ) : (
        <>
          {navigation}
          <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-5 pt-3 pb-3.5">
            {header}
            {reason}
            {list}
            {answers}
          </div>
        </>
      )}

      <AlertDialog
        open={confirmingDeny}
        onOpenChange={(open) => {
          // Block dismiss attempts while a submit is in flight —
          // an accidental backdrop tap shouldn't silently drop the
          // commitment. AlertDialog's primitive close button is
          // also routed through here, so we mirror the `disabled`
          // prop on it for consistency.
          if (!open && sending) return;
          setConfirmingDeny(open);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogMedia>
              <ShieldAlert className="text-amber-600 dark:text-amber-400" />
            </AlertDialogMedia>
            <AlertDialogTitle>Don't disclose?</AlertDialogTitle>
            <AlertDialogDescription>
              These details won't be disclosed to{" "}
              {requesterName ? (
                <span className="font-medium text-foreground">
                  “{requesterName}”
                </span>
              ) : (
                "the service"
              )}
              . The verification may continue, or end here.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel
              variant="default"
              disabled={sending}
              autoFocus
            >
              Keep reviewing
            </AlertDialogCancel>
            <AlertDialogAction
              variant="outline"
              onClick={onDeny}
              disabled={sending}
            >
              {sending ? (
                <span className="inline-flex items-center gap-2">
                  <span
                    aria-hidden
                    className="size-3.5 animate-spin rounded-full border-2 border-current/30 border-t-current"
                  />
                  Sending…
                </span>
              ) : (
                "Don't disclose"
              )}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </main>
  );
}

function FieldRow({
  field,
  requesterName,
}: {
  field: ConsentFieldView;
  requesterName: string;
}) {
  const [showFull, setShowFull] = useState(false);
  // Code-point slicing (via Array.from / spread) so we don't cut a
  // surrogate pair in half on emoji or non-BMP scripts. Safer than
  // `String.prototype.slice` which works on UTF-16 code units.
  const codePoints = [...field.value];
  const overflows = codePoints.length > VALUE_COLLAPSE_THRESHOLD;
  const shown = overflows ? VALUE_COLLAPSE_THRESHOLD : codePoints.length;
  const hiddenCount = codePoints.length - VALUE_COLLAPSE_THRESHOLD;
  const label = field.label;
  const mixed = field.mixed;
  return (
    <li className="flex flex-col gap-1 rounded-[10px] bg-frame-raised px-3 py-2.5">
      <div className="flex items-start justify-between gap-3">
        <p className="min-w-0 text-[13px] text-frame-muted">{label}</p>
        <p
          className="max-w-[60%] text-right font-mono text-xs break-all text-frame-muted"
          style={LTR_STYLE}
        >
          {field.key}
        </p>
      </div>
      <p
        className="font-mono text-[15px] font-medium break-all whitespace-pre-wrap"
        style={LTR_STYLE}
      >
        <MarkedValue
          codePoints={codePoints}
          upTo={shown}
          mixed={mixed}
          mark={FRAME_MARK}
        />
        {overflows && "…"}
      </p>
      {overflows && (
        <>
          <button
            type="button"
            aria-haspopup="dialog"
            className="self-start py-1 text-xs text-frame-muted underline-offset-2 hover:underline"
            onClick={() => setShowFull(true)}
          >
            Show full (+{hiddenCount} chars)
          </button>
          <Dialog open={showFull} onOpenChange={setShowFull}>
            {/* Viewer modal — Dialog (not AlertDialog) so backdrop
                click and Escape both dismiss. Semantically a
                read-only viewer, not a confirmation. */}
            <DialogContent className="data-[size=default]:max-w-md data-[size=default]:sm:max-w-md">
              <DialogHeader>
                <DialogTitle>{label}</DialogTitle>
                <DialogDescription>
                  {codePoints.length} characters
                </DialogDescription>
              </DialogHeader>
              <div
                className="max-h-[60vh] overflow-y-auto rounded-md border border-border bg-muted/30 p-3 font-mono text-sm break-all whitespace-pre-wrap text-foreground"
                style={LTR_STYLE}
              >
                <MarkedValue
                  codePoints={codePoints}
                  upTo={codePoints.length}
                  mixed={mixed}
                  mark={CARD_MARK}
                />
              </div>
              {mixed !== null && (
                <MixedNote
                  mixed={mixed}
                  shown={codePoints.length}
                  requesterName={requesterName}
                  onCard
                />
              )}
              <DialogFooter>
                <DialogClose variant="default">Close</DialogClose>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </>
      )}
      {mixed !== null && (
        <MixedNote mixed={mixed} shown={shown} requesterName={requesterName} />
      )}
    </li>
  );
}

/// The value's first `upTo` code points, its marked stretches drawn `mark`.
function MarkedValue({
  codePoints,
  upTo,
  mixed,
  mark,
}: {
  codePoints: string[];
  upTo: number;
  mixed: MixedView | null;
  mark: string;
}) {
  const pieces: React.ReactNode[] = [];
  let at = 0;
  for (const [start, end] of mixed?.marked ?? []) {
    const stop = Math.min(end, upTo);
    if (start < at || start >= stop) continue;
    pieces.push(codePoints.slice(at, start).join(""));
    pieces.push(
      <span key={start} className={mark}>
        {codePoints.slice(start, stop).join("")}
      </span>,
    );
    at = stop;
  }
  pieces.push(codePoints.slice(at, upTo).join(""));
  return <>{pieces}</>;
}

/// The line under a value with marked stretches: what they are, and, pressed,
/// why the page marks them. It says nothing of what to do; the applicant
/// decides.
function MixedNote({
  mixed,
  shown,
  requesterName,
  onCard = false,
}: {
  mixed: MixedView;
  /// Code points of the value on screen; past them the value is cut.
  shown: number;
  requesterName: string;
  /// In the full value's viewer, on the card rather than the frame.
  onCard?: boolean;
}) {
  const [explaining, setExplaining] = useState(false);
  const underlined: string[] = [];
  if (mixed.letters !== null) {
    underlined.push(
      `${writingNames(mixed.letters.others)} letters among ${writingName(mixed.letters.main)} ones`,
    );
  }
  if (mixed.digits) {
    underlined.push("digits from another number system");
  }
  const cut = mixed.marked.some(([, end]) => end > shown);
  const line = `${capitalized(underlined.join(" and "))} are underlined${cut ? " in the full value" : ""}.`;
  const who = requesterName ? `“${requesterName}”` : "the service";
  return (
    <>
      <button
        type="button"
        aria-haspopup="dialog"
        className={cn(
          "mt-1 flex w-full items-start gap-1.5 text-left text-xs leading-[1.45]",
          onCard ? "text-muted-foreground" : "text-frame-muted",
        )}
        onClick={() => setExplaining(true)}
      >
        <Info className="mt-0.5 size-3.5 shrink-0" aria-hidden />
        <span>{line}</span>
      </button>
      <Dialog open={explaining} onOpenChange={setExplaining}>
        <DialogContent className="data-[size=default]:max-w-md data-[size=default]:sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Why it's underlined</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm text-muted-foreground">
            <p>
              Some characters look alike but are different, like Latin A and
              Cyrillic {"А"}, or 0 and {"\u{1D7E2}"}. On screen you can't
              tell them apart, yet {who} gets exactly the characters shown here.
            </p>
            <p>
              Usually it's harmless: a name in two alphabets, or a typo. But
              such characters can also carry information you can't see.
            </p>
          </div>
          <DialogFooter>
            <DialogClose variant="default">Close</DialogClose>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

/// A writing system's name, from its ISO 15924 code.
function writingName(code: string): string {
  if (code === STYLED) return "styled";
  try {
    return scriptNames?.of(code) ?? code;
  } catch {
    return code;
  }
}

function writingNames(codes: string[]): string {
  const names = codes.map(writingName);
  try {
    return new Intl.ListFormat("en", { type: "conjunction" }).format(names);
  } catch {
    return names.join(", ");
  }
}

function capitalized(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}
