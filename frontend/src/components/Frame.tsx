// The page's frame: a strip naming the platform, with how the page's check of
// where the session runs came out, and under it the screen — on a card, or on
// the frame itself for a screen that is the platform's alone. The strip stays
// while the screens under it change.

import { useState, type ReactNode } from "react";
import { CircleCheck, ShieldAlert } from "lucide-react";
import { ShieldMark, Spinner } from "@/components/icons";
import { type SheetSide, StatusSheet } from "@/components/StatusSheet";
import { useEnclave, type EnclaveState } from "@/lib/enclave";
import { useTopSide } from "@/lib/orientation";
import { cn } from "@/lib/utils";

type FrameProps = {
  /// Whether the strip shows the check of where the session runs: a page with
  /// no session has none.
  status?: boolean;
  children: ReactNode;
};

/// The whole page. On a wide screen the frame's column keeps a phone's
/// proportions, centred. On a phone held sideways the strip stays at the
/// phone's top, turned with it, and the screen fills the rest.
export function Frame({ status = true, children }: FrameProps) {
  const top = useTopSide();
  return (
    <div
      className={cn(
        "flex h-dvh bg-frame text-frame-foreground scheme-dark",
        top === null ? "flex-col" : top === "left" ? "flex-row" : "flex-row-reverse",
      )}
      style={{
        paddingTop: "env(safe-area-inset-top, 0px)",
        paddingRight: "env(safe-area-inset-right, 0px)",
        paddingBottom: "max(0.375rem, env(safe-area-inset-bottom, 0px))",
        paddingLeft: "env(safe-area-inset-left, 0px)",
      }}
    >
      {top === null ? (
        <header className="mx-auto flex h-11 w-full max-w-md shrink-0 items-center justify-between gap-2.5 pr-1 pl-3.5">
          <Strip status={status} sheet="top" />
        </header>
      ) : (
        <div className="relative w-11 shrink-0 [container-type:size]">
          <header
            className={cn(
              "absolute flex h-11 w-[100cqh] origin-top-left items-center justify-between gap-2.5 pr-1 pl-3.5",
              top === "left" ? "top-full left-0 -rotate-90" : "top-0 left-full rotate-90",
            )}
          >
            <Strip status={status} sheet={top} />
          </header>
        </div>
      )}
      {/* The same element whichever way the phone is held, so the screen in
          it keeps its state as the phone turns. */}
      <div
        className={cn(
          "flex min-h-0 flex-1 flex-col",
          top === null ? "mx-auto w-full max-w-md" : "min-w-0 pt-1.5",
        )}
      >
        {children}
      </div>
    </div>
  );
}

/// What the strip shows: the platform's name, and the check of where the
/// session runs, its sheet coming in from `sheet`.
function Strip({ status, sheet }: { status: boolean; sheet: SheetSide }) {
  return (
    <>
      <span className="flex items-center gap-1.5 text-[13px] font-semibold whitespace-nowrap">
        <ShieldMark className="size-4" />
        enclavid
      </span>
      {status && <Status sheet={sheet} />}
    </>
  );
}

/// The strip's pill, which opens the status sheet.
function Status({ sheet }: { sheet: SheetSide }) {
  const [open, setOpen] = useState(false);
  const enclave = useEnclave();
  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-haspopup="dialog"
        className="group flex h-11 items-center px-2 text-frame-soft outline-none"
      >
        <span className="flex h-6.5 items-center gap-1.25 rounded-full border border-frame-border pr-2.5 pl-1.75 text-xs whitespace-nowrap transition-colors group-hover:bg-frame-raised group-focus-visible:ring-3 group-focus-visible:ring-ring/50">
          <EnclaveBadgeFace state={enclave} />
        </span>
      </button>
      <StatusSheet open={open} onOpenChange={setOpen} side={sheet} />
    </>
  );
}

/// The check under way, passed, or not.
export function EnclaveBadgeFace({ state }: { state: EnclaveState }) {
  if (state.status === "checking") {
    return (
      <>
        <Spinner className="size-3" />
        <span>Checking enclave</span>
      </>
    );
  }
  if (state.verified) {
    return (
      <>
        <CircleCheck className="size-3.5 text-emerald-400" strokeWidth={2.2} />
        <span>Enclave verified</span>
      </>
    );
  }
  return (
    <>
      <ShieldAlert className="size-3.5 text-amber-400" strokeWidth={2.2} />
      <span>Enclave not verified</span>
    </>
  );
}

type CardProps = {
  /// Light for the session's screens; black for the camera.
  tone?: "light" | "camera";
  className?: string;
  children: ReactNode;
};

/// A screen's card on the frame, filling it under the strip.
export function Card({ tone = "light", className, children }: CardProps) {
  return (
    <main
      className={cn(
        "mx-1.5 flex min-h-0 flex-1 flex-col overflow-hidden rounded-[14px]",
        tone === "light"
          ? "bg-background text-foreground scheme-light"
          : "border border-frame-raised bg-black text-white",
        className,
      )}
    >
      {children}
    </main>
  );
}
