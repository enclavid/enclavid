import { useCallback, useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/Frame";
import { DrawingCanvas } from "@/components/DrawingCanvas";
import { EntropyMeter } from "@/components/EntropyMeter";
import { KeyFingerprint } from "@/components/KeyFingerprint";
import { EntropyAccumulator, storeKey } from "@/lib/key";
import { useTopSide } from "@/lib/orientation";
import { cn } from "@/lib/utils";

type Props = {
  sessionId: string;
  /// Fired once the entropy ritual finished and the applicant key
  /// has been finalized + stashed in localStorage. App handles the
  /// `/connect` call on the next state transition — no key needs to
  /// flow through this callback.
  onReady: () => void;
};

export function Ritual({ sessionId, onReady }: Props) {
  const accumulatorRef = useRef(new EntropyAccumulator());
  const [progress, setProgress] = useState(0);
  const [finalKey, setFinalKey] = useState<Uint8Array | null>(null);
  const [revealed, setRevealed] = useState(false);

  const onPoint = useCallback((x: number, y: number, t: number) => {
    if (finalKey) return;
    accumulatorRef.current.push(x, y, t);
    setProgress(accumulatorRef.current.progress());
  }, [finalKey]);

  // Finalize as soon as the entropy threshold is reached so the
  // fingerprint can play its reveal animation. We deliberately don't
  // call storeKey here — that's deferred to onContinue. Otherwise a
  // reload mid-animation would put a key in localStorage that the
  // user never explicitly committed, and App would auto-/connect.
  useEffect(() => {
    if (finalKey || progress < 1) return;
    let cancelled = false;
    void (async () => {
      const key = await accumulatorRef.current.finalize();
      if (cancelled) return;
      setFinalKey(key);
    })();
    return () => {
      cancelled = true;
    };
  }, [progress, finalKey]);

  const onRevealed = useCallback(() => setRevealed(true), []);

  // Continue waits for the full reveal animation to play. Without
  // this gate, the button would unlock at 100% draw progress and
  // the user might tap through before seeing the fingerprint.
  const continueDisabled = !revealed || !finalKey;
  const ritualComplete = progress >= 1;

  const onContinue = () => {
    if (continueDisabled || !finalKey) return;
    storeKey(sessionId, finalKey);
    onReady();
  };

  // A phone held sideways: the heading and Continue under it on the left, the
  // meter and the drawing area beside them; the area's own hint says to draw.
  // The drawing area keeps its place either way, so the drawing stays as the
  // phone turns.
  const sideways = useTopSide() !== null;
  const meter = <EntropyMeter progress={progress} />;
  const proceed = (
    <div className={cn("shrink-0", sideways ? "mt-auto" : "mt-4")}>
      <Button
        size="lg"
        className="h-13 w-full text-base"
        disabled={continueDisabled}
        onClick={onContinue}
      >
        Continue
      </Button>
    </div>
  );

  return (
    <Card>
      <div className={cn("flex min-h-0 flex-1", !sideways && "flex-col px-5 pt-6 pb-5")}>
        <header
          className={cn(
            "flex flex-col gap-4",
            sideways && "w-75 shrink-0 overflow-y-auto px-5 pt-6 pb-5",
          )}
        >
          <div className="flex flex-col gap-1.5">
            <h1 className="text-2xl leading-tight font-semibold">
              Generating your private key
            </h1>
            <p
              className={cn(
                "leading-normal text-muted-foreground",
                sideways ? "text-sm" : "text-[15px]",
              )}
            >
              {!sideways && "Draw on the area below. "}Your strokes seed a key
              stored on this device. Inside the enclave it lives only in
              hardware-encrypted memory.
            </p>
          </div>
          {!sideways && meter}
          {sideways && proceed}
        </header>

        <div
          className={cn(
            "flex min-h-0 min-w-0 flex-1 flex-col",
            sideways ? "gap-3 pt-6 pr-6 pb-5 pl-1" : "mt-4",
          )}
        >
          {sideways && meter}
          <div className="relative min-h-0 flex-1">
            <DrawingCanvas
              className={cn(
                "absolute inset-0 overflow-hidden rounded-2xl border border-border bg-muted/50 transition-[filter,opacity] duration-500",
                ritualComplete && "opacity-70 blur-md",
              )}
              onPoint={onPoint}
              hint="Draw with your finger to seed your key"
            />
            {ritualComplete && (
              <div
                className="absolute inset-0 flex items-center justify-center px-4"
                style={{ touchAction: "none" }}
              >
                <KeyFingerprint
                  bytes={finalKey ? finalKey.slice(0, 8) : null}
                  onRevealed={onRevealed}
                  className="rounded-2xl border border-border/60 bg-background/80 px-6 py-4 shadow-lg backdrop-blur-md animate-in fade-in zoom-in-95 duration-300 fill-mode-both"
                />
              </div>
            )}
          </div>
          {!sideways && proceed}
        </div>
      </div>
    </Card>
  );
}
