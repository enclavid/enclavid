// A policy whose state is a value of its own type rather than bytes.
//
// The runtime runs each round on an instance of its own. It calls the policy's
// `init` first, lending it a token to make every prompt the policy may render,
// then `handle` once, with the bytes the round before returned as its state and
// the event that brought this round, and keeps whatever that returns, sealed,
// for the next. The first round has no state and the event `start`.
// `definePolicy` keeps what `init` returns for the round and turns the bytes
// into the policy's own state and back, so the policy never sees them. A
// policy with a `start` has the first round go to it, and every round after it
// to `handle`; a policy without one has every round go to `handle`. `hex` reads
// a guide's colour as CSS writes it.
//
// The token, the event and the action are the policy's world's, read off its
// `enclavid:policy/policy` module as `jco guest-types` writes it; this package
// names none.

import * as devalue from "devalue";

/**
 * What the runtime calls, as a world's `enclavid:policy/policy` module
 * declares it: the state as the bytes the runtime keeps.
 */
export interface Exports {
  init(token: never): void;
  handle(state: Uint8Array, event: never): [Uint8Array, unknown];
}

/** The token `init` is lent, as the world `W` has it. */
export type TokenOf<W extends Exports> = Parameters<W["init"]>[0];

/** An event, as the world `W` has it. */
export type EventOf<W extends Exports> = Parameters<W["handle"]>[1];

/** An action, as the world `W` has it. */
export type ActionOf<W extends Exports> = ReturnType<W["handle"]>[1];

/**
 * A policy over a state of type `S`, with the prompts `P` its `init` makes,
 * whose first round is `start`'s: `handle` takes every round after it, always
 * with a state and never with the event `start`.
 */
export interface WithStart<W extends Exports, S, P> {
  /**
   * Makes the round's prompts — every prompt the policy may render — with the
   * token the round lends it, before anything of the session reaches the
   * policy. What it returns, `start` and `handle` are given.
   */
  init(token: TokenOf<W>): P;
  /** The session's first round, when there is no state yet. */
  start(prompts: P): [S, ActionOf<W>];
  /** Every round after it, with the state the round before returned. */
  handle(
    state: S,
    event: Exclude<EventOf<W>, { tag: "start" }>,
    prompts: P,
  ): [S, ActionOf<W>];
}

/**
 * A policy over a state of type `S`, with the prompts `P` its `init` makes,
 * whose every round is `handle`'s: the first has no state and the event
 * `start`.
 */
export interface WithoutStart<W extends Exports, S, P> {
  /** As {@link WithStart.init}. */
  init(token: TokenOf<W>): P;
  /** Every round, with the state the round before returned, if any. */
  handle(state: S | undefined, event: EventOf<W>, prompts: P): [S, ActionOf<W>];
}

/**
 * What {@link definePolicy} returns: the policy of the world `W` over a state
 * of type `S`. With a `start` comes first: tried the other way round, a
 * policy's functions would be typed as one without a `start`.
 */
export interface Define<W extends Exports, S> {
  <P>(policy: WithStart<W, S, P>): W;
  <P>(policy: WithoutStart<W, S, P>): W;
}

/**
 * A state: an object, a union of objects, or a primitive, whose every field is
 * a {@link StorableValue}. A state that is not does not compile, and the error
 * names the field.
 */
export type Storable<S> = { [K in keyof S]: StorableValue<S[K]> };

/**
 * What a state may hold, which comes back as it went: primitives, BigInt,
 * `undefined`, `Date`, `RegExp`, binary data, and `Map`, `Set`, arrays and
 * objects of these.
 *
 * Not a function, not an object with private members, and not a resource — a
 * `Photo`, a prompt, a ref a plugin hands out — which lives for one round only
 * and has methods where a state has none. Keep what names it instead, such as a
 * photo's `hash()`, and make it again with `new Photo(hash)`.
 */
export type StorableValue<T> = T extends
  | string
  | number
  | boolean
  | bigint
  | null
  | undefined
  | Date
  | RegExp
  | ArrayBuffer
  | ArrayBufferView
  ? T
  : T extends ReadonlyMap<infer K, infer V>
    ? ReadonlyMap<StorableValue<K>, StorableValue<V>>
    : T extends ReadonlySet<infer U>
      ? ReadonlySet<StorableValue<U>>
      : T extends (...args: never[]) => unknown
        ? never
        : T extends object
          ? // Its public fields alone make a `T` unless it has private ones.
            { [K in keyof T]: T[K] } extends T
            ? { [K in keyof T]: StorableValue<T[K]> }
            : never
          : never;

/**
 * The policy of the world `W` over a state of type `S`. `W` is the type of the
 * world's `enclavid:policy/policy` module:
 * `import type * as world from "enclavid:policy/policy@…"`, then
 * `definePolicy<typeof world, State>()({ init, start, handle })`. The world
 * and the state come apart from the policy because TypeScript infers the
 * prompts of a call only where none of its types is written. The state is
 * kept with `devalue` in UTF-8, which needs `TextEncoder` and `TextDecoder`.
 */
export function definePolicy<W extends Exports, S extends Storable<S>>(): Define<W, S> {
  return <P>(policy: WithStart<W, S, P> | WithoutStart<W, S, P>): W => {
    // What `init` made: the round's own, as the instance is.
    let made: { prompts: P } | undefined;
    const exports = {
      init(token: TokenOf<W>) {
        made = { prompts: policy.init(token) };
      },
      handle(state: Uint8Array, event: EventOf<W>): [Uint8Array, ActionOf<W>] {
        if (made === undefined) throw new Error("`handle` before `init`");
        const [next, action] =
          "start" in policy
            ? // Only the first round has the event `start`, and every round
              // after it has the state the round before returned.
              (event as { tag: string }).tag === "start"
              ? policy.start(made.prompts)
              : policy.handle(
                  decode<S>(state),
                  event as Exclude<EventOf<W>, { tag: "start" }>,
                  made.prompts,
                )
            : // Any state, `undefined` included, encodes to some bytes, so no
              // bytes means none yet.
              policy.handle(state.length === 0 ? undefined : decode<S>(state), event, made.prompts);
        return [encode(next), action];
      },
    };
    return exports as unknown as W;
  };
}

/** `state` as the bytes the runtime keeps. */
export function encode<S>(state: S): Uint8Array {
  return new TextEncoder().encode(devalue.stringify(state));
}

/** The state `bytes` hold. */
export function decode<S>(bytes: Uint8Array): S {
  return devalue.parse(new TextDecoder().decode(bytes)) as S;
}

/**
 * A colour for a `face-flashes` guide, from `#rrggbb` with or without its `#`,
 * in either case. Anything else throws.
 */
export function hex(color: string): { red: number; green: number; blue: number } {
  const digits = color.startsWith("#") ? color.slice(1) : color;
  if (!/^[0-9a-f]{6}$/i.test(digits)) throw new Error(`not a colour as #rrggbb: ${color}`);
  const value = Number.parseInt(digits, 16);
  return { red: value >> 16, green: (value >> 8) & 0xff, blue: value & 0xff };
}
