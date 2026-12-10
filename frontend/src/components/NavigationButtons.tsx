// The policy's buttons that leave a screen unanswered: back on the left,
// forward on the right. The policy sets whether each is there and its label;
// where they sit is the page's.

import { Button } from "@/components/ui/button";
import type { Navigation } from "@/types";

export type Direction = "back" | "forward";

type Props = {
  navigation: Navigation;
  /// While an answer is being sent.
  disabled: boolean;
  onLeave: (direction: Direction) => void;
};

export function NavigationButtons({ navigation, disabled, onLeave }: Props) {
  if (navigation.back === null && navigation.forward === null) return null;
  return (
    <div className="flex items-center justify-between gap-3">
      {navigation.back !== null ? (
        <Button
          variant="ghost"
          size="lg"
          className="h-12"
          disabled={disabled}
          onClick={() => onLeave("back")}
        >
          {navigation.back}
        </Button>
      ) : (
        <span />
      )}
      {navigation.forward !== null && (
        <Button
          variant="ghost"
          size="lg"
          className="h-12"
          disabled={disabled}
          onClick={() => onLeave("forward")}
        >
          {navigation.forward}
        </Button>
      )}
    </div>
  );
}
