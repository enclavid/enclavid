// A form of the policy's: its fields, the actions that send it under them, and
// the policy's buttons. Texts arrive resolved to the user's locale; icons are
// drawn from the frontend's bundled library. The platform checks the answers
// when they are sent, and what it refuses comes back as a fault under its
// field, or over the actions for the whole form; an error of the policy's
// arrives with the form.

import { type ReactNode, useState } from "react";
import { ChevronDown } from "lucide-react";
import { ArtifactIcon } from "@/components/ArtifactIcon";
import { Formatted } from "@/components/Formatted";
import { PhoneField } from "@/components/PhoneField";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Field,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
  FieldTitle,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import type {
  ActionView,
  Fault,
  FieldView,
  FormRefusal,
  OptionStyle,
  OptionView,
} from "@/types";

/// A field's answer as it is being filled in: the text typed or the value
/// picked, a tick for a checkbox, the values picked for a checkbox group.
type Draft = string | boolean | string[];

/// Each field's answer by its key, as the platform reads it: a field left
/// empty is absent.
export type Answers = Record<string, string | number | boolean | string[]>;

type Props = {
  title: string;
  description: string | null;
  fields: FieldView[];
  actions: ActionView[];
  /// What the platform refused of the answers last sent; null for nothing.
  refusal: FormRefusal | null;
  /// While the answers are being sent.
  sending: boolean;
  /// The action pressed, with the answers for one that validates.
  onSend: (action: ActionView, answers: Answers | null) => void;
  /// The policy's buttons, at the bottom.
  navigation?: ReactNode;
};

const INPUT = "h-12 px-3.5 text-base md:text-base";

export function FormScreen({
  title,
  description,
  fields,
  actions,
  refusal,
  sending,
  onSend,
  navigation,
}: Props) {
  const [drafts, setDrafts] = useState<Record<string, Draft>>(() =>
    Object.fromEntries(fields.map((field) => [field.key, initial(field)])),
  );
  const send = (action: ActionView) =>
    onSend(action, action.validate ? answers(fields, drafts) : null);
  // Enter in a field presses the first action the policy marked `submit`, and
  // none where it marked none.
  const submitter = actions.find((action) => action.submit) ?? null;
  const faults = new Map(refusal?.faults.map((f) => [f.key, f.fault]));
  const formFault = refusal?.form ?? null;

  return (
    <main
      className="flex min-h-dvh flex-col bg-background px-6 text-foreground"
      style={{
        paddingTop: "max(env(safe-area-inset-top), 1.5rem)",
        paddingBottom: "max(env(safe-area-inset-bottom), 2rem)",
      }}
    >
      <header className="mt-10">
        <h1 className="text-2xl font-semibold">{title}</h1>
        {description !== null && (
          <Formatted
            text={description}
            className="mt-2 text-base leading-relaxed text-muted-foreground"
          />
        )}
      </header>

      <form
        noValidate
        className="mt-8 flex flex-1 flex-col"
        onSubmit={(event) => {
          event.preventDefault();
          if (submitter !== null && !sending) send(submitter);
        }}
      >
        <FieldGroup>
          {fields.map((field) => {
            const fault = faults.get(field.key);
            return (
              <FormField
                key={field.key}
                field={field}
                draft={drafts[field.key]}
                onDraft={(draft) => setDrafts((all) => ({ ...all, [field.key]: draft }))}
                error={fault !== undefined ? faultText(fault, field) : field.error}
                disabled={sending}
              />
            );
          })}
        </FieldGroup>

        <div className="mt-auto space-y-3 pt-8">
          {formFault !== null && (
            <p role="alert" className="text-sm text-destructive">
              {faultText(formFault, null)}
            </p>
          )}
          {actions.map((action) => (
            <Button
              key={action.key}
              type={action === submitter ? "submit" : "button"}
              variant={VARIANTS[action.style]}
              size="lg"
              className={cn(
                "w-full text-base",
                action.style === "primary" ? "h-14" : "h-12",
              )}
              disabled={sending}
              onClick={action === submitter ? undefined : () => send(action)}
            >
              {action.icon !== null && (
                <ArtifactIcon name={action.icon} className="size-5" />
              )}
              {action.label}
            </Button>
          ))}
          {navigation}
        </div>
      </form>
    </main>
  );
}

const VARIANTS = {
  primary: "default",
  secondary: "outline",
  tertiary: "ghost",
} as const;

function FormField({
  field,
  draft,
  onDraft,
  error,
  disabled,
}: {
  field: FieldView;
  draft: Draft;
  onDraft: (draft: Draft) => void;
  error: string | null;
  disabled: boolean;
}) {
  const id = `field-${field.key}`;
  const invalid = error !== null;
  const description = field.description !== null && (
    <Formatted
      text={field.description}
      className="text-sm leading-normal text-muted-foreground"
    />
  );
  const fault = invalid && <FieldError>{error}</FieldError>;
  const label = (
    <>
      {field.label}
      {!field.required && (
        <span className="font-normal text-muted-foreground">(optional)</span>
      )}
    </>
  );

  if (field.kind === "checkbox") {
    return (
      <Field data-invalid={invalid}>
        <Field orientation="horizontal">
          <Checkbox
            id={id}
            checked={draft === true}
            onCheckedChange={(checked) => onDraft(checked === true)}
            disabled={disabled}
            aria-invalid={invalid}
            className="size-5"
          />
          <FieldLabel htmlFor={id} className="text-base font-normal">
            {field.label}
          </FieldLabel>
        </Field>
        {description}
        {fault}
      </Field>
    );
  }

  if (field.kind === "radio_group" || field.kind === "checkbox_group") {
    const picked = field.kind === "radio_group" ? [draft as string] : (draft as string[]);
    const choice = (option: OptionView) => {
      const optionId = `${id}-${option.value}`;
      const control =
        field.kind === "radio_group" ? (
          <RadioGroupItem
            value={option.value}
            id={optionId}
            disabled={disabled}
            aria-invalid={invalid}
          />
        ) : (
          <Checkbox
            id={optionId}
            checked={picked.includes(option.value)}
            onCheckedChange={(checked) =>
              onDraft(
                checked
                  ? [...picked, option.value]
                  : picked.filter((value) => value !== option.value),
              )
            }
            disabled={disabled}
            aria-invalid={invalid}
          />
        );
      return (
        <Choice
          key={option.value}
          id={optionId}
          option={option}
          control={control}
          style={field.style}
        />
      );
    };
    return (
      <FieldSet data-invalid={invalid}>
        <FieldLegend variant="label" className="flex gap-2">
          {label}
        </FieldLegend>
        {description}
        {field.kind === "radio_group" ? (
          <RadioGroup
            value={draft as string}
            onValueChange={(value) => onDraft(String(value))}
            className={field.style === "cards" ? "gap-2.5" : "gap-3"}
          >
            {field.options.map(choice)}
          </RadioGroup>
        ) : (
          <div
            data-slot="checkbox-group"
            className={cn("flex flex-col", field.style === "cards" ? "gap-2.5" : "gap-3")}
          >
            {field.options.map(choice)}
          </div>
        )}
        {fault}
      </FieldSet>
    );
  }

  const text = draft as string;
  const common = {
    id,
    value: text,
    disabled,
    placeholder: field.placeholder ?? undefined,
    autoComplete: field.autocomplete ?? undefined,
    "aria-invalid": invalid,
  };
  const change = (event: { target: { value: string } }) => onDraft(event.target.value);

  let control: ReactNode;
  switch (field.kind) {
    case "text_input":
      control = (
        <Input {...common} type="text" maxLength={field.max_length} onChange={change} className={INPUT} />
      );
      break;
    case "textarea":
      control = (
        <Textarea
          {...common}
          rows={4}
          maxLength={field.max_length}
          onChange={change}
          className="min-h-28 px-3.5 py-3 text-base md:text-base"
        />
      );
      break;
    case "email_input":
      control = (
        <Input
          {...common}
          type="email"
          inputMode="email"
          autoComplete={field.autocomplete ?? "email"}
          onChange={change}
          className={INPUT}
        />
      );
      break;
    case "phone_input":
      control = (
        <PhoneField
          id={id}
          value={text}
          onChange={onDraft}
          autoComplete={field.autocomplete ?? "tel"}
          placeholder={field.placeholder ?? undefined}
          disabled={disabled}
          invalid={invalid}
        />
      );
      break;
    case "number_input":
      control = (
        <Input
          {...common}
          type="number"
          inputMode="decimal"
          min={field.min ?? undefined}
          max={field.max ?? undefined}
          step={field.step ?? "any"}
          onChange={change}
          className={INPUT}
        />
      );
      break;
    case "date_picker":
      control = (
        <Input
          {...common}
          type="date"
          min={field.earliest ?? undefined}
          max={field.latest ?? undefined}
          onChange={change}
          className={INPUT}
        />
      );
      break;
    case "dropdown":
      control = (
        <div className="relative">
          <select
            {...common}
            onChange={change}
            className="h-12 w-full min-w-0 appearance-none rounded-lg border border-input bg-transparent pr-10 pl-3.5 text-base transition-colors outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20"
          >
            <option value="">{field.placeholder ?? "Choose…"}</option>
            {field.options.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
          <ChevronDown
            aria-hidden
            className="pointer-events-none absolute top-1/2 right-3.5 size-5 -translate-y-1/2 text-muted-foreground"
          />
        </div>
      );
      break;
  }

  return (
    <Field data-invalid={invalid}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {description}
      {control}
      {fault}
    </Field>
  );
}

/// One option of a group: a row with its control, or a card.
function Choice({
  id,
  option,
  control,
  style,
}: {
  id: string;
  option: OptionView;
  control: ReactNode;
  style: OptionStyle;
}) {
  const icon = option.icon !== null && (
    <ArtifactIcon name={option.icon} className={style === "cards" ? "size-8" : "size-5"} />
  );
  if (style === "cards") {
    return (
      <FieldLabel htmlFor={id}>
        <Field orientation="horizontal" className="min-h-14 items-center gap-3.5">
          {control}
          {icon}
          <FieldTitle className="text-base">{option.label}</FieldTitle>
        </Field>
      </FieldLabel>
    );
  }
  return (
    <Field orientation="horizontal">
      {control}
      <FieldLabel htmlFor={id} className="text-base font-normal">
        {icon}
        {option.label}
      </FieldLabel>
    </Field>
  );
}

/// What a field starts with: the answer it is filled in with, else a phone
/// input's default country code, else nothing.
function initial(field: FieldView): Draft {
  switch (field.kind) {
    case "checkbox":
      return field.value ?? false;
    case "checkbox_group":
      return field.value ?? [];
    case "number_input":
      return field.value === null ? "" : String(field.value);
    case "phone_input":
      if (field.value !== null) return field.value.replace(/^\+/, "");
      return field.default_country_code === null ? "" : `${field.default_country_code} `;
    default:
      return field.value ?? "";
  }
}

/// The answers as the platform reads them: a field left empty is absent, a
/// checkbox is always there, a checkbox group's picks are in its options'
/// order, a phone number is "+" and the digits typed after it.
function answers(fields: FieldView[], drafts: Record<string, Draft>): Answers {
  const out: Answers = {};
  for (const field of fields) {
    const draft = drafts[field.key];
    switch (field.kind) {
      case "checkbox":
        out[field.key] = draft === true;
        break;
      case "checkbox_group": {
        const picked = draft as string[];
        if (picked.length > 0) {
          out[field.key] = field.options
            .map((option) => option.value)
            .filter((value) => picked.includes(value));
        }
        break;
      }
      case "number_input": {
        const text = (draft as string).trim();
        if (text !== "") out[field.key] = Number(text);
        break;
      }
      case "phone_input": {
        const digits = (draft as string).replace(/\D/g, "");
        if (digits !== "") out[field.key] = `+${digits}`;
        break;
      }
      case "text_input":
      case "email_input": {
        const text = (draft as string).trim();
        if (text !== "") out[field.key] = text;
        break;
      }
      default: {
        const text = draft as string;
        if (text.trim() !== "") out[field.key] = text;
      }
    }
  }
  return out;
}

/// What a fault says, with the rule of `field` it broke; `field` is null for
/// the whole form's.
function faultText(fault: Fault, field: FieldView | null): string {
  switch (fault) {
    case "required":
      return field?.kind === "checkbox" ? "This needs to be ticked." : "This is required.";
    case "too-short":
      return field !== null && "min_length" in field && field.min_length !== null
        ? `Enter at least ${field.min_length} characters.`
        : "This is too short.";
    case "too-long":
      return field !== null && "max_length" in field
        ? `Enter at most ${field.max_length} characters.`
        : "This is too long.";
    case "below-min":
      return field?.kind === "number_input" && field.min !== null
        ? `Enter ${field.min} or more.`
        : "This is too small.";
    case "above-max":
      return field?.kind === "number_input" && field.max !== null
        ? `Enter ${field.max} or less.`
        : "This is too large.";
    case "off-step":
      return field?.kind === "number_input" && field.step !== null
        ? `Enter a number in steps of ${field.step}.`
        : "Enter a number in its steps.";
    case "not-an-email":
      return "Enter an email address, like name@example.com.";
    case "not-a-phone":
      return "Enter the number with its country code.";
    case "no-such-day":
      return "Enter a date that exists.";
    case "too-early":
      return field?.kind === "date_picker" && field.earliest !== null
        ? `Pick ${day(field.earliest)} or later.`
        : "This date is too early.";
    case "too-late":
      return field?.kind === "date_picker" && field.latest !== null
        ? `Pick ${day(field.latest)} or earlier.`
        : "This date is too late.";
    case "not-an-option":
      return "Pick one of the options.";
    case "too-few":
      return field?.kind === "checkbox_group" && field.min_selected !== null
        ? `Pick at least ${field.min_selected}.`
        : "Pick more of these.";
    case "too-many":
      return field?.kind === "checkbox_group" && field.max_selected !== null
        ? `Pick at most ${field.max_selected}.`
        : "Pick fewer of these.";
    case "answers-too-long":
      return "Your answers are too long. Shorten them and try again.";
  }
}

/// A `YYYY-MM-DD` day in the user's locale.
function day(text: string): string {
  const [year, month, date] = text.split("-").map(Number);
  return new Intl.DateTimeFormat(undefined, { dateStyle: "long", timeZone: "UTC" }).format(
    Date.UTC(year, month - 1, date),
  );
}
