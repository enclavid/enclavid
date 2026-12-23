// Lengths that say nothing of what a request holds. The host sees the length
// of every request through TLS, which pads nothing: what the applicant typed
// must not show in it.
import type { Answers } from "@/components/FormScreen";

/// The least a form's answers weigh as the page sends them, the action's key
/// with them.
export const FORM_STEP_BYTES = 16 * 1024;

/// The length `len` bytes are padded to: `base`, or past it the next power of
/// two, as api steps its screens — one length a doubling.
export function step(len: number, base: number): number {
  if (len <= base) return base;
  return 2 ** (32 - Math.clz32(len - 1));
}

/// A form's `values` part: the answers as JSON, `{}` for an action that does
/// not validate, with spaces after it, so that the action's key and the
/// answers come to their step together. JSON reads past the spaces.
export function paddedValues(action: string, answers: Answers | null): string {
  const json = JSON.stringify(answers ?? {});
  const encoder = new TextEncoder();
  const used = encoder.encode(action).length + encoder.encode(json).length;
  return json + " ".repeat(step(used, FORM_STEP_BYTES) - used);
}
