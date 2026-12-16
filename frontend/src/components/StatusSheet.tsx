import { type CSSProperties, useState } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { ChevronDown, CircleAlert, CircleCheck, ShieldAlert } from "lucide-react";
import { ShieldMark, Spinner } from "@/components/icons";
import { useEnclave } from "@/lib/enclave";
import type { Check, CheckId, Facts } from "@/lib/attestation";
import { cn } from "@/lib/utils";

/// Where the steps to check the enclave without this page are written.
const SELF_CHECK_URL = "https://github.com/enclavid/enclavid#verifying-the-gateway";

/// The code the enclave runs.
const SOURCE_URL = "https://github.com/enclavid/enclavid";

/// Each check as the applicant reads it: what it is, and what it found. The
/// verifier's own account of each opens under it.
const PLAIN: Record<CheckId, { title: string; passed: string; failed: string }> = {
  hardware: {
    title: "Genuine AMD chip",
    passed: "Signed by a real AMD processor.",
    failed: "We couldn't confirm the chip is genuine.",
  },
  connection: {
    title: "Sealed connection",
    passed: "Your connection ends inside the enclave.",
    failed: "We couldn't confirm where your connection ends.",
  },
  build: {
    title: "The expected software",
    passed: "Your session runs exactly the software your link points to.",
    failed: "We couldn't confirm which software runs your session.",
  },
  sealed: {
    title: "Private from the operator",
    passed: "Not even the people who run the servers can look inside.",
    failed: "We couldn't confirm it's closed to the operator.",
  },
  firmware: {
    title: "Security fixes installed",
    passed: "The chip has the required security fixes.",
    failed: "We couldn't confirm the chip's security fixes.",
  },
};

/// The side the sheet comes in from: the strip's.
export type SheetSide = "top" | "left" | "right";

type Props = {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  side: SheetSide;
};

/// Where the sheet sits and how it comes in, from each side.
const PLACED: Record<SheetSide, string> = {
  top: "inset-x-0 mx-auto w-[calc(100%-1rem)] max-w-108 data-ending-style:-translate-y-3 data-starting-style:-translate-y-3",
  left: "w-93 max-w-[calc(100%-1rem)] data-ending-style:-translate-x-3 data-starting-style:-translate-x-3",
  right:
    "w-93 max-w-[calc(100%-1rem)] data-ending-style:translate-x-3 data-starting-style:translate-x-3",
};

const TOP = "max(0.5rem, env(safe-area-inset-top, 0px))";
const BOTTOM = "max(0.5rem, env(safe-area-inset-bottom, 0px))";

const PLACED_AT: Record<SheetSide, CSSProperties> = {
  top: {
    top: TOP,
    maxHeight:
      "calc(100dvh - 1rem - env(safe-area-inset-top, 0px) - env(safe-area-inset-bottom, 0px))",
  },
  left: { top: TOP, bottom: BOTTOM, left: "calc(env(safe-area-inset-left, 0px) + 0.5rem)" },
  right: { top: TOP, bottom: BOTTOM, right: "calc(env(safe-area-inset-right, 0px) + 0.5rem)" },
};

/// The sheet the strip's status opens, from the strip's side: what the
/// enclave is for, each check the page made of where the session runs and how
/// it came out, and — never below a fold — that a page's own checks cannot
/// fully vouch for the page, and where to check without it.
export function StatusSheet({ open, onOpenChange, side }: Props) {
  const enclave = useEnclave();
  const done = enclave.status === "done" ? enclave : null;
  const checks = done?.enclave.checks ?? null;

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Backdrop className="fixed inset-0 z-50 bg-zinc-950/60 transition-opacity duration-200 data-ending-style:opacity-0 data-starting-style:opacity-0" />
        <Dialog.Popup
          className={cn(
            "fixed z-50 flex flex-col gap-3.5 overflow-y-auto rounded-[20px] border border-frame-border bg-frame p-4 text-frame-foreground shadow-[0_16px_40px_rgb(0_0_0/0.35)] outline-none transition-all duration-200 data-ending-style:opacity-0 data-starting-style:opacity-0",
            PLACED[side],
          )}
          style={PLACED_AT[side]}
        >
          <span className="flex items-center gap-1.5 text-[13px] font-semibold">
            <ShieldMark className="size-4" />
            enclavid
          </span>

          <div className="flex flex-col gap-1.5">
            <Dialog.Title className="flex items-center gap-2 text-xl leading-snug font-semibold">
              {done === null ? (
                <>
                  <Spinner className="size-4" />
                  Checking enclave
                </>
              ) : done.verified ? (
                <>
                  <CircleCheck className="size-5 shrink-0 text-emerald-400" strokeWidth={2.2} />
                  Enclave verified
                </>
              ) : (
                <>
                  <ShieldAlert className="size-5 shrink-0 text-amber-400" strokeWidth={2.2} />
                  Enclave not verified
                </>
              )}
            </Dialog.Title>
            <Dialog.Description className="text-[13.5px] leading-normal text-frame-muted">
              Your photos and documents are processed inside a sealed enclave
              on an AMD processor. Not even the people who run the servers can
              see them. The company gets the result, and only the details you
              agree to share.
            </Dialog.Description>
          </div>

          {checks === null ? (
            <p className="flex items-center gap-2.5 text-sm text-frame-muted">
              <Spinner className="size-4" />
              Checking…
            </p>
          ) : checks.length === 0 ? (
            <p className="flex items-start gap-2.5 text-sm">
              <CircleAlert className="mt-0.5 size-4 shrink-0 text-amber-400" strokeWidth={2.2} />
              This page couldn't run the checks.
            </p>
          ) : (
            <ul className="flex flex-col gap-2.5">
              {checks.map((check) => (
                <CheckRow key={check.id} check={check} />
              ))}
            </ul>
          )}

          {done && (done.enclave.gateway || done.enclave.session) && (
            <details className="group text-sm">
              <summary className="flex cursor-pointer list-none items-center justify-between gap-3 text-[13.5px] text-frame-soft [&::-webkit-details-marker]:hidden">
                Report details
                <ChevronDown className="size-4 shrink-0 text-frame-muted/70 transition-transform group-open:rotate-180" />
              </summary>
              <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs">
                {done.enclave.gateway && (
                  <FactRows title="Gateway" facts={done.enclave.gateway} />
                )}
                {done.enclave.session && (
                  <FactRows title="Your session" facts={done.enclave.session} />
                )}
              </dl>
            </details>
          )}

          <div className="h-px shrink-0 bg-frame-border" />

          <p className="text-[12.5px] leading-normal text-frame-muted">
            Your browser ran these checks itself. But this page comes from the
            service it checks, so it can't fully vouch for itself.
          </p>
          <div className="-my-2 flex items-center justify-between gap-3">
            <a
              href={SELF_CHECK_URL}
              target="_blank"
              rel="noreferrer"
              className="flex h-11 items-center text-[13.5px] text-frame-soft underline-offset-2 hover:underline"
            >
              How to check it yourself →
            </a>
            <a
              href={SOURCE_URL}
              target="_blank"
              rel="noreferrer"
              className="flex h-11 items-center text-[13.5px] text-frame-soft underline-offset-2 hover:underline"
            >
              Source code →
            </a>
          </div>

          <Dialog.Close className="h-12 shrink-0 rounded-xl bg-frame-foreground text-base font-medium text-frame outline-none transition-opacity hover:opacity-90 focus-visible:ring-3 focus-visible:ring-ring/50">
            Got it
          </Dialog.Close>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/// One check: what it found, and the verifier's own account of it a tap away.
function CheckRow({ check }: { check: Check }) {
  const [open, setOpen] = useState(false);
  const plain = PLAIN[check.id];
  return (
    <li>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="flex w-full items-start gap-2.5 text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
      >
        {check.ok ? (
          <CircleCheck className="mt-0.5 size-4 shrink-0 text-emerald-400" strokeWidth={2.2} />
        ) : (
          <CircleAlert className="mt-0.5 size-4 shrink-0 text-amber-400" strokeWidth={2.2} />
        )}
        <span className="flex min-w-0 flex-1 flex-col gap-px">
          <span className="text-sm font-medium">{plain.title}</span>
          <span className="text-[12.5px] leading-snug text-frame-muted">
            {check.ok ? plain.passed : plain.failed}
          </span>
        </span>
        <ChevronDown
          className={cn(
            "mt-0.5 size-4 shrink-0 text-frame-muted/70 transition-transform",
            open && "rotate-180",
          )}
        />
      </button>
      {open && (
        <p className="mt-1.5 ml-6.5 text-xs leading-normal wrap-break-word text-frame-muted">
          {check.detail}
        </p>
      )}
    </li>
  );
}

/// One report's signed fields, under a heading of whose report it is.
function FactRows({ title, facts }: { title: string; facts: Facts }) {
  return (
    <>
      <dt className="col-span-2 mt-2 font-medium text-frame-foreground first:mt-0">{title}</dt>
      <dt className="text-frame-muted">Build</dt>
      <dd className="font-mono break-all">{facts.measurement}</dd>
      <dt className="text-frame-muted">Processor</dt>
      <dd>{facts.product || "—"}</dd>
      <dt className="text-frame-muted">Chip</dt>
      <dd className="font-mono break-all">{facts.chipId}</dd>
      <dt className="text-frame-muted">Firmware</dt>
      <dd>{facts.reportedTcb}</dd>
      <dt className="text-frame-muted">At launch</dt>
      <dd>{facts.launchTcb}</dd>
      <dt className="text-frame-muted">Guest policy</dt>
      <dd className="font-mono">
        {facts.policy}, report version {facts.version}
      </dd>
    </>
  );
}
