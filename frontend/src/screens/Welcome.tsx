import type { ReactNode } from "react";
import { Lock, ShieldAlert, ShieldCheck, ToggleRight } from "lucide-react";
import { Card } from "@/components/Frame";
import { Spinner } from "@/components/icons";
import { Button } from "@/components/ui/button";
import { useEnclave, type EnclaveState } from "@/lib/enclave";
import { useTopSide } from "@/lib/orientation";
import { cn } from "@/lib/utils";

type Props = {
  /// Invoked when Begin is tapped. Never gated: a check that did not pass is
  /// reported, here and on the strip, and the applicant decides.
  onBegin: () => void;
};

/// What happens to the applicant's photos and documents, before anything is
/// asked of them: processed sealed, shared only on their word, and where the
/// session runs already checked by this page — as the check came out.
export function Welcome({ onBegin }: Props) {
  const enclave = useEnclave();
  // A phone held sideways: the heading and Begin under it on the left, the
  // guarantees beside them.
  const sideways = useTopSide() !== null;
  const begin = (
    <div className={cn("mt-auto shrink-0", sideways ? "pt-4" : "pt-8")}>
      <Button size="lg" className="h-13 w-full text-base" onClick={onBegin}>
        Begin
      </Button>
    </div>
  );
  return (
    <Card>
      <div
        className={cn(
          "flex min-h-0 flex-1",
          !sideways && "flex-col overflow-y-auto px-5 pt-6 pb-5",
        )}
      >
        <div
          className={cn(
            sideways && "flex w-75 shrink-0 flex-col overflow-y-auto px-5 pt-6 pb-5",
          )}
        >
          <h1
            className={cn(
              "leading-tight font-semibold tracking-tight text-balance",
              sideways ? "text-2xl" : "text-[28px]",
            )}
          >
            Verify your identity, not your privacy.
          </h1>
          <p
            className={cn(
              "mt-2.5 leading-normal text-muted-foreground",
              sideways ? "text-sm" : "text-[15px]",
            )}
          >
            Before you start, here is what happens to your photos and documents.
          </p>
          {sideways && begin}
        </div>
        <div
          className={cn(
            "flex flex-1 flex-col",
            sideways ? "min-w-0 overflow-y-auto pt-6 pr-6 pb-5 pl-1" : "mt-6.5",
          )}
        >
          <ul className={cn("flex flex-col", sideways ? "gap-4" : "gap-5")}>
            <Guarantee icon={<Lock />} title="Sealed processing">
              They are checked inside a hardware-sealed enclave. Not even the
              people who run the servers can see them.
            </Guarantee>
            <Guarantee icon={<ToggleRight />} title="You decide what's shared">
              The company gets the result. Your details reach it only if you
              slide to share them.
            </Guarantee>
            <EnclaveChecked state={enclave} />
          </ul>
          {!sideways && begin}
        </div>
      </div>
    </Card>
  );
}

/// The check of where the session runs, as it stands.
function EnclaveChecked({ state }: { state: EnclaveState }) {
  const title = "Checked before you begin";
  if (state.status === "checking") {
    return (
      <Guarantee icon={<Spinner className="size-4" />} title={title}>
        This page is checking that the enclave runs the published code.
      </Guarantee>
    );
  }
  if (state.verified) {
    return (
      <Guarantee icon={<ShieldCheck />} title={title}>
        This page has already confirmed that the enclave runs the published
        code.
      </Guarantee>
    );
  }
  return (
    <Guarantee icon={<ShieldAlert />} title={title} warning>
      This page could not confirm that the enclave runs the published code.
      Tap the status at the top to see why.
    </Guarantee>
  );
}

function Guarantee({
  icon,
  title,
  warning = false,
  children,
}: {
  icon: ReactNode;
  title: string;
  warning?: boolean;
  children: ReactNode;
}) {
  return (
    <li className="flex gap-3.5">
      <span
        className={cn(
          "flex size-10 shrink-0 items-center justify-center rounded-xl [&_svg]:size-5",
          warning ? "bg-amber-50 text-amber-600" : "bg-muted text-foreground",
        )}
      >
        {icon}
      </span>
      <div className="flex min-w-0 flex-col gap-0.75">
        <span className="text-base font-semibold">{title}</span>
        <span className="text-sm leading-normal text-muted-foreground">{children}</span>
      </div>
    </li>
  );
}
