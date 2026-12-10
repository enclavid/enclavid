// A phone number typed with its country code: a "+" that stays in front, then
// the digits, grouped with spaces as the applicant likes. The answer goes as
// "+" and the digits.

import { cn } from "@/lib/utils";

type Props = {
  id: string;
  /// The digits and spaces typed after the "+".
  value: string;
  onChange: (value: string) => void;
  autoComplete: string;
  placeholder: string | undefined;
  disabled: boolean;
  invalid: boolean;
};

export function PhoneField({
  id,
  value,
  onChange,
  autoComplete,
  placeholder,
  disabled,
  invalid,
}: Props) {
  return (
    <div
      className={cn(
        "flex h-12 w-full items-center rounded-lg border border-input transition-colors",
        "focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/50",
        invalid && "border-destructive ring-3 ring-destructive/20",
        disabled && "opacity-50",
      )}
    >
      <span aria-hidden className="pl-3.5 text-base text-muted-foreground">
        +
      </span>
      <input
        id={id}
        type="tel"
        inputMode="tel"
        autoComplete={autoComplete}
        placeholder={placeholder}
        value={value}
        disabled={disabled}
        aria-invalid={invalid}
        onChange={(event) => onChange(typed(event.target.value))}
        className="h-full min-w-0 flex-1 bg-transparent pr-3.5 pl-1 text-base outline-none placeholder:text-muted-foreground disabled:cursor-not-allowed"
      />
    </div>
  );
}

/// What the field keeps of `text`: its digits and single spaces between them.
/// A "+" typed or filled in is the one already in front.
function typed(text: string): string {
  return text.replace(/[^\d ]/g, "").replace(/ {2,}/g, " ").replace(/^ /, "");
}
