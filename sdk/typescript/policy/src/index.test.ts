import assert from "node:assert/strict";
import { test } from "node:test";

import { decode, definePolicy, encode, hex } from "./index.js";

// A world's `enclavid:policy/policy` module and what it names, as
// `jco guest-types` writes them.
declare class Token implements Disposable {
  private constructor();
  [Symbol.dispose](): void;
}
type Event = { tag: "start" } | { tag: "consent-disclosure"; val: boolean } | { tag: "media"; val: null };
type Action = { tag: "render"; val: string } | { tag: "finish"; val: "approved" | "rejected" };
declare const world: {
  init(token: Token): void;
  handle(state: Uint8Array, event: Event): [Uint8Array, Action];
};
type World = typeof world;

type State = { step: "passport" } | { step: "selfie"; passport: string };

const approved: Action = { tag: "finish", val: "approved" };
const start: Event = { tag: "start" };
const media: Event = { tag: "media", val: null };
const token = null as unknown as Token;

/** Runs `policy` a round at a time, as the runtime does: `init`, then `handle`. */
function rounds(policy: World, events: Event[]): [Uint8Array, Action][] {
  let state: Uint8Array = new Uint8Array();
  return events.map((event) => {
    policy.init(token);
    const [next, action] = policy.handle(state, event);
    state = next;
    return [next, action];
  });
}

test("with start, each round makes its prompts and the first round alone goes to start", () => {
  const calls: string[] = [];
  let made = 0;
  const policy = definePolicy<World, State>()({
    init: () => {
      made += 1;
      return { passport: `passport ${made}`, selfie: `selfie ${made}` };
    },
    start: (prompts) => {
      calls.push("start");
      return [{ step: "passport" }, { tag: "render", val: prompts.passport }];
    },
    handle: (state, event, prompts) => {
      calls.push(`${state.step} ${event.tag}`);
      return state.step === "passport"
        ? [{ step: "selfie", passport: "ab12" }, { tag: "render", val: prompts.selfie }]
        : [state, approved];
    },
  });
  const [[, asked], [, again], [last, action]] = rounds(policy, [start, media, media]);
  assert.deepEqual(calls, ["start", "passport media", "selfie media"]);
  assert.deepEqual([asked, again], [
    { tag: "render", val: "passport 1" },
    { tag: "render", val: "selfie 2" },
  ]);
  assert.deepEqual(decode(last), { step: "selfie", passport: "ab12" });
  assert.deepEqual(action, approved);
});

test("without start, every round goes to handle, the first with no state and the event start", () => {
  const seen: [State | undefined, Event["tag"]][] = [];
  const policy = definePolicy<World, State>()({
    init: () => "passport",
    handle: (state, event, prompt) => {
      seen.push([state, event.tag]);
      return state === undefined ? [{ step: "passport" }, { tag: "render", val: prompt }] : [state, approved];
    },
  });
  const [, [, action]] = rounds(policy, [start, media]);
  assert.deepEqual(seen, [
    [undefined, "start"],
    [{ step: "passport" }, "media"],
  ]);
  assert.deepEqual(action, approved);
});

test("a round's handle needs its init first", () => {
  const policy = definePolicy<World, State>()({
    init: () => "passport",
    start: (prompt) => [{ step: "passport" }, { tag: "render", val: prompt }],
    handle: (state) => [state, approved],
  });
  assert.throws(() => policy.handle(new Uint8Array(), start), /before `init`/);
});

test("hex reads a colour with its # or without, in either case, and nothing else", () => {
  assert.deepEqual(hex("#ff8800"), { red: 255, green: 136, blue: 0 });
  assert.deepEqual(hex("00AAff"), { red: 0, green: 170, blue: 255 });
  for (const color of ["#ff880", "ff88000", "#gg0000", "##ff8800", "", "#"]) {
    assert.throws(() => hex(color), color);
  }
});

test("a state is never encoded to no bytes", () => {
  for (const state of [null, undefined, ""]) {
    assert.ok(encode(state).length > 0);
  }
  assert.equal(decode(encode(undefined)), undefined);
});

test("a resource in the state ends the round instead of being kept", () => {
  class Photo {
    hash() {
      return "ab";
    }
  }
  assert.throws(() => encode({ step: "selfie", frame: new Photo() }), /non-POJOs/);
});

test("a state comes back as it went, dates and collections included", () => {
  const state = {
    name: "Jane Q. Citizen — Жанна 👩‍💻 ✓",
    passportExpiry: new Date("2030-01-01T00:00:00Z"),
    seen: new Map([["passport", 1]]),
    tags: new Set(["retry"]),
    attempts: 3n,
    photo: new Uint8Array([1, 2, 3]),
    pattern: /^P<UTO/i,
    note: undefined,
  };
  const back = decode<typeof state>(encode(state));
  assert.deepEqual(back, state);
  assert.ok(back.passportExpiry instanceof Date);
  assert.ok(back.seen instanceof Map && back.tags instanceof Set);
  assert.ok(back.photo instanceof Uint8Array && back.pattern instanceof RegExp);
});

// What a state may hold, what `init` made and what each round is handed are
// checked when the policy compiles; `tsc` fails this file if a line below
// stops compiling, or one marked as an error starts to. The resources are
// declared the way `jco guest-types` writes them.
declare class Photo implements Disposable {
  constructor(hash: string);
  hash(): string;
  [Symbol.dispose](): void;
}
declare class LocalizedRef implements Disposable {
  private constructor();
  [Symbol.dispose](): void;
}
class Hidden {
  #at = 0;
  get at() {
    return this.#at;
  }
}
class Guarded {
  private at = 0;
  readonly step = "a";
}
interface Kept {
  step: string;
  issuedAt?: Date;
  seen: Map<string, number[]>;
  readonly checks: readonly { at: Date; passed: boolean | null }[];
}
export const compiles = () => {
  const kept: Kept = { step: "a", seen: new Map(), checks: [] };
  const define = definePolicy<World, Kept>();
  // The token, the events and the state are typed with nothing written.
  define({
    init: (lent) => {
      const _token: Token = lent;
      return { passport: "passport" };
    },
    start: (prompts) => [kept, { tag: "render", val: prompts.passport }],
    handle: (state, event, prompts) => {
      // @ts-expect-error with start, the event start never reaches handle
      if (event.tag === "start") return [state, approved];
      return [state, { tag: "render", val: prompts.passport }];
    },
  });
  define({
    init: () => "passport",
    handle: (state, event, prompt) => {
      if (event.tag === "start") return [kept, { tag: "render", val: prompt }];
      // @ts-expect-error without start, the first round has no state yet
      const _kept: Kept = state;
      return [state ?? kept, approved];
    },
  });
  // A narrower event than the world's, for a policy that renders fewer prompts.
  define({
    init: () => "passport",
    start: (prompt) => [kept, { tag: "render", val: prompt }],
    handle: (state, _event: Extract<Event, { tag: "media" }>) => [state, approved],
  });
  define({
    init: () => ({ passport: "passport" }),
    // @ts-expect-error a prompt `init` did not make
    start: (prompts) => [kept, { tag: "render", val: prompts.selfie }],
    handle: (state) => [state, approved],
  });
  // With its return written, a function returning another state is wrong
  // where it returns it.
  define({
    init: () => "passport",
    // @ts-expect-error a state of another type
    start: (): [Kept, Action] => [{ step: 1 }, approved],
    handle: (state) => [state, approved],
  });
  // @ts-expect-error a resource lives for one round
  definePolicy<World, { frame: Photo }>();
  // @ts-expect-error a ref is a resource too
  definePolicy<World, { reason?: LocalizedRef }>();
  // @ts-expect-error a resource inside a collection is still a resource
  definePolicy<World, { frames: Map<string, Photo> }>();
  // @ts-expect-error a resource deep in one case of a union
  definePolicy<World, { step: "a" } | { step: "b"; deep: { frames: Photo[] } }>();
  // @ts-expect-error what a private field holds is not seen, so not kept
  definePolicy<World, { hidden: Hidden }>();
  // @ts-expect-error nor what a `private` one holds, even in a collection
  definePolicy<World, { guarded: Map<string, Guarded[]> }>();
  // @ts-expect-error a function is not kept
  definePolicy<World, { next: () => void }>();
  // @ts-expect-error what a field holds must be known
  definePolicy<World, { anything: unknown }>();
};
