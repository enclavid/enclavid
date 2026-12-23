// Lengths that say nothing of what a request holds. The host sees the length
// of every request through TLS, which pads nothing: what the applicant typed
// must not show in it.
import type { Answers } from "@/components/FormScreen";

/// The least a form's answers weigh as the page sends them, the action's key
/// with them.
export const FORM_STEP_BYTES = 16 * 1024;

/// The length `len` bytes are padded to: `base`, or past it `len` rounded up
/// as Padmé rounds it (Nikitin et al., PETS 2019) — only the top
/// ⌊log₂ ⌊log₂ len⌋⌋ + 1 of its bits may be set — as api steps its answers.
export function step(len: number, base: number): number {
  if (len <= base) return base;
  // ⌊log₂ len⌋, and how many bits that takes.
  const exponent = 31 - Math.clz32(len);
  const kept = 32 - Math.clz32(exponent);
  const mask = (1 << (exponent - kept)) - 1;
  return (len + mask) & ~mask;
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
