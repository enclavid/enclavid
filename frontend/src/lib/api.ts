// Fetch wrappers for the applicant API. All paths are relative to the
// document — no leading slash — so they resolve under whatever path
// the page itself was served at, on the same origin as the SPA bundle
// (TEE-hosted): no CORS, no separate base URL. Behind the gateway the
// page sits under its routing marker, and a relative path keeps every
// request under it too; see `vite.config.ts`.
//
// Errors collapse to a single `ApiError` carrying the HTTP status.
// Callers can disambiguate (404, 403, 500) when the UI distinction
// matters; otherwise generic "request failed" messaging is fine.

import { base64Encode } from "./key";
import type {
  FormRefusal,
  SessionProgress,
  StatusResponse,
} from "@/types";

export class ApiError extends Error {
  // Parameter properties aren't allowed under `erasableSyntaxOnly` —
  // declare the field explicitly and assign in the body.
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}

/// A form's answers the platform refused (422), with why: the form stays to be
/// corrected and sent again.
export class FormRefused extends ApiError {
  readonly refusal: FormRefusal;

  constructor(refusal: FormRefusal) {
    super(422, "HTTP 422");
    this.refusal = refusal;
    this.name = "FormRefused";
  }
}

async function parseOrThrow<T>(res: Response): Promise<T> {
  if (!res.ok) {
    throw new ApiError(res.status, `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

// All applicant endpoints live under `api/v1/sessions/<id>/...`,
// matching the client-side surface, and relative to the page, which
// sits beside them whether its address names a session or not.
function endpoint(sessionId: string, suffix: string): string {
  return `api/v1/sessions/${encodeURIComponent(sessionId)}${suffix}`;
}

export async function getStatus(sessionId: string): Promise<StatusResponse> {
  const res = await fetch(endpoint(sessionId, "/status"));
  return parseOrThrow(res);
}

export async function connect(
  sessionId: string,
  applicantKey: Uint8Array,
): Promise<SessionProgress> {
  const res = await fetch(endpoint(sessionId, "/connect"), {
    method: "POST",
    headers: bearer(applicantKey),
  });
  return parseOrThrow(res);
}

/// Start the media prompt the session awaits, as the camera is about to open:
/// a prompt with a time limit is given its steps whole then, and its time runs
/// from the first start. Every media prompt is started, timed or not.
export async function startPrompt(
  sessionId: string,
  awaitingSeq: number,
  applicantKey: Uint8Array,
): Promise<SessionProgress> {
  const res = await fetch(endpoint(sessionId, `/start/${awaitingSeq}`), {
    method: "POST",
    headers: bearer(applicantKey),
  });
  return movedOrParsed(res);
}

export async function submitInput(
  sessionId: string,
  awaitingSeq: number,
  slotId: string,
  applicantKey: Uint8Array,
  body: FormData,
): Promise<SessionProgress> {
  // Don't set Content-Type — fetch derives `multipart/form-data;
  // boundary=…` from the FormData itself. Setting it manually
  // breaks the boundary detection.
  const res = await fetch(
    endpoint(
      sessionId,
      `/input/${awaitingSeq}/${encodeURIComponent(slotId)}`,
    ),
    {
      method: "POST",
      headers: bearer(applicantKey),
      body,
    },
  );
  if (res.status === 422) {
    const refusal = (await res.json().catch(() => null)) as FormRefusal | null;
    if (refusal !== null && Array.isArray(refusal.faults)) throw new FormRefused(refusal);
  }
  return movedOrParsed(res);
}

async function movedOrParsed(res: Response): Promise<SessionProgress> {
  // A 409 that carries a step is the session having moved on past the wait
  // this answered — a second tap, a retry after a lost reply, another tab.
  // The answer was not taken; the step it carries is where the session is.
  if (res.status === 409) {
    const moved = (await res.json().catch(() => null)) as SessionProgress | null;
    if (moved?.status === "awaiting_input" || moved?.status === "completed") return moved;
    throw new ApiError(res.status, `HTTP ${res.status}`);
  }
  return parseOrThrow(res);
}

// The quote the session was created with, as api keeps it for this page.
export async function getAttestation(
  sessionId: string,
): Promise<{ format: string; quote: string }> {
  const res = await fetch(endpoint(sessionId, "/attestation"));
  return parseOrThrow(res);
}

// The gateway's own attestation. Absolute, unlike every other call here: the
// gateway answers it itself, at the root of the name, outside any link's
// marker.
export async function getGatewayAttestation(): Promise<Uint8Array> {
  const res = await fetch("/.well-known/enclavid-attestation");
  if (!res.ok) throw new ApiError(res.status, `HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

// Asks for the session to be made ready to run while the applicant is
// still on their way to /connect — reading the welcome, drawing their
// key — so the first round does not wait for it. Nothing it answers
// changes what the page does, so it is not awaited for anything and
// its failures are dropped.
export async function warmup(sessionId: string): Promise<void> {
  try {
    await fetch(endpoint(sessionId, "/warmup"), { method: "POST" });
  } catch {
    // Unreachable now: /connect says so itself if it still is.
  }
}

// A hand-over of the session for another device, made for the key that holds
// it: what the code the page shows carries (see `lib/handoff.ts`).
export async function createHandoff(
  sessionId: string,
  key: Uint8Array,
): Promise<string> {
  const res = await fetch(endpoint(sessionId, "/handoff"), {
    method: "POST",
    headers: bearer(key),
  });
  const { handoff } = await parseOrThrow<{ handoff: string }>(res);
  return handoff;
}

// Take the session over from another device's hand-over, with this browser's
// own key: once it lands, that key alone opens the session.
export async function takeOver(
  sessionId: string,
  key: Uint8Array,
  handoff: string,
): Promise<void> {
  const res = await fetch(endpoint(sessionId, "/takeover"), {
    method: "POST",
    headers: { ...bearer(key), "Content-Type": "application/json" },
    body: JSON.stringify({ handoff }),
  });
  if (!res.ok) {
    throw new ApiError(res.status, `HTTP ${res.status}`);
  }
}

// Whether `key` still holds the session, asked without claiming it — unlike
// /connect, which claims a session no applicant holds: `held`, `lost` (another
// key holds it now) or `unclaimed` (no key does).
export async function heldBy(
  sessionId: string,
  key: Uint8Array,
): Promise<"held" | "lost" | "unclaimed"> {
  const res = await fetch(endpoint(sessionId, "/held"), {
    headers: bearer(key),
  });
  if (res.status === 204) return "held";
  if (res.status === 403) return "lost";
  if (res.status === 409) return "unclaimed";
  throw new ApiError(res.status, `HTTP ${res.status}`);
}

// Hands the session back unclaimed: what its applicant did goes, and the next
// /connect takes it with any key. Refused (409) once the session has its
// decision, or when it moved under the reset.
export async function resetState(sessionId: string): Promise<void> {
  const res = await fetch(endpoint(sessionId, "/state"), {
    method: "DELETE",
  });
  if (!res.ok) {
    throw new ApiError(res.status, `HTTP ${res.status}`);
  }
}

function bearer(key: Uint8Array): Record<string, string> {
  return { Authorization: `Bearer ${base64Encode(key)}` };
}
