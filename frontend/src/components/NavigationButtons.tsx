// The policy's buttons that leave a screen unanswered, in the row at the top
// of the screen: back on the left, forward on the right. The policy sets
// whether each is there and its label; where they sit is the page's. Drawn in
// the colour of the screen they are on.

import { ChevronLeft } from "lucide-react";
import { cn } from "@/lib/utils";
import type { Navigation } from "@/types";

export type Direction = "back" | "forward";

type Props = {
  navigation: Navigation;
  /// While an answer is being sent.
  disabled: boolean;
  onLeave: (direction: Direction) => void;
};

const BUTTON =
  "inline-flex h-11 max-w-[60%] min-w-0 items-center rounded-[10px] text-base outline-none transition-colors hover:bg-current/10 focus-visible:ring-3 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-50";

/// Whether the policy gives either button: a screen with neither has no row.
export function hasButtons(navigation: Navigation): boolean {
  return navigation.back !== null || navigation.forward !== null;
}

export function NavigationButtons({ navigation, disabled, onLeave }: Props) {
  if (!hasButtons(navigation)) return null;
  return (
    <div className="flex h-12 shrink-0 items-center justify-between gap-3 px-1">
      {navigation.back !== null ? (
        <button
          type="button"
          className={cn(BUTTON, "gap-0.5 pr-2.5 pl-1")}
          disabled={disabled}
          onClick={() => onLeave("back")}
        >
          <ChevronLeft className="size-6 shrink-0" aria-hidden />
          <span className="truncate">{navigation.back}</span>
        </button>
      ) : (
        <span />
      )}
      {navigation.forward !== null && (
        <button
          type="button"
          className={cn(BUTTON, "px-3")}
          disabled={disabled}
          onClick={() => onLeave("forward")}
        >
          <span className="truncate">{navigation.forward}</span>
        </button>
      )}
    </div>
  );
}
