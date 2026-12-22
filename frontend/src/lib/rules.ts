// The platform's rules for a form's answers, as api holds them
// (crates/api/src/applicant/form.rs). The page checks the answers by them
// before it sends any: an answer the platform would refuse is not sent, so
// that it broke a rule is not told by a refusal on its way back.

import type { Fault, FieldView } from "@/types";

/// One field's answer as the page sends it.
export type Answer = string | number | boolean | string[];

/// The most characters an email input takes (api's `TEXT_INPUT_MAX_CHARS`).
const EMAIL_MAX_CHARS = 256;

/// The fault of each field whose answer in `answers` the platform would
/// refuse, in the form's order; none for answers it takes. `answers` is as the
/// page sends it: a field left empty is absent.
export function faults(
  fields: FieldView[],
  answers: Record<string, Answer>,
): { key: string; fault: Fault }[] {
  const found: { key: string; fault: Fault }[] = [];
  for (const field of fields) {
    const fault = faultOf(field, answers[field.key]);
    if (fault !== null) found.push({ key: field.key, fault });
  }
  return found;
}

function faultOf(field: FieldView, answer: Answer | undefined): Fault | null {
  if (field.kind === "checkbox") {
    return field.required && answer !== true ? "required" : null;
  }
  // A number that is not one is sent as JSON's null: left empty, as the rest.
  const empty =
    answer === undefined ||
    answer === "" ||
    (Array.isArray(answer) && answer.length === 0) ||
    (typeof answer === "number" && !Number.isFinite(answer));
  if (empty) return field.required ? "required" : null;
  switch (field.kind) {
    case "text_input":
    case "textarea": {
      const chars = [...(answer as string)].length;
      if (field.min_length !== null && chars < field.min_length) return "too-short";
      return chars > field.max_length ? "too-long" : null;
    }
    case "email_input": {
      const text = answer as string;
      if ([...text].length > EMAIL_MAX_CHARS) return "too-long";
      return isEmail(text) ? null : "not-an-email";
    }
    case "phone_input":
      return isPhone(answer as string) ? null : "not-a-phone";
    case "number_input": {
      const number = answer as number;
      if (field.min !== null && number < field.min) return "below-min";
      if (field.max !== null && number > field.max) return "above-max";
      if (field.step !== null && !onStep(number, field.min ?? 0, field.step)) return "off-step";
      return null;
    }
    case "date_picker": {
      const text = answer as string;
      if (!isDay(text)) return "no-such-day";
      if (field.earliest !== null && text < field.earliest) return "too-early";
      return field.latest !== null && text > field.latest ? "too-late" : null;
    }
    case "radio_group":
    case "dropdown":
      return field.options.some((option) => option.value === answer) ? null : "not-an-option";
    case "checkbox_group": {
      const picked = answer as string[];
      if (picked.some((value) => !field.options.some((option) => option.value === value))) {
        return "not-an-option";
      }
      if (field.min_selected !== null && picked.length < field.min_selected) return "too-few";
      return field.max_selected !== null && picked.length > field.max_selected ? "too-many" : null;
    }
  }
}

/// Whether `number` lies a whole number of `step`s from `base`, within a
/// billionth of a step.
function onStep(number: number, base: number, step: number): boolean {
  const steps = (number - base) / step;
  return Math.abs(steps - Math.round(steps)) <= 1e-9;
}

/// Whether `text` is a valid email address as the HTML standard defines it.
function isEmail(text: string): boolean {
  const at = text.indexOf("@");
  if (at < 0) return false;
  const local = text.slice(0, at);
  const domain = text.slice(at + 1);
  const localOk = local !== "" && /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local);
  const labelOk = (label: string) =>
    label.length >= 1 &&
    label.length <= 63 &&
    !label.startsWith("-") &&
    !label.endsWith("-") &&
    /^[A-Za-z0-9-]+$/.test(label);
  return localOk && domain.split(".").every(labelOk);
}

/// Whether `text` is a phone number in E.164: `+` and 8 to 15 digits, the
/// first not 0.
function isPhone(text: string): boolean {
  return /^\+[1-9][0-9]{7,14}$/.test(text);
}

/// Whether `text` is a day the calendar has, written `YYYY-MM-DD`.
function isDay(text: string): boolean {
  const parts = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/.exec(text);
  if (parts === null) return false;
  const [year, month, day] = [Number(parts[1]), Number(parts[2]), Number(parts[3])];
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const last = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  return last !== undefined && day >= 1 && day <= last;
}
