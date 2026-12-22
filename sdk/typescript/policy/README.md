# @enclavid/policy

Write an [enclavid](https://github.com/enclavid/enclavid) policy in
TypeScript, with a state of the policy's own type.

A policy runs inside the enclave as a WebAssembly component, each round on an
instance of its own. The runtime calls its `init` first, lending it a token to
make every prompt the policy may render, then `handle` once, with the state the
round before returned and the event that brought this one, and keeps the state
it returns for the next. `definePolicy` is given the world and the policy's
state, then the policy itself; it keeps what `init` returns for the round and
hands it on, and keeps the state as bytes with `devalue`:

```ts
import "@enclavid/policy-quickjs";
import { definePolicy } from "@enclavid/policy";
import type * as world from "enclavid:policy/policy@0.2.0";
import * as capture from "enclavid:host-capture/capture@0.2.0";
import * as photo from "enclavid:well-known/photo@0.2.0";

type State = { step: "selfie" };

export const policy = definePolicy<typeof world, State>()({
  init: (token) => ({
    selfie: capture.create(token, photo.selfie(), undefined),
  }),
  start: (prompts) => [{ step: "selfie" }, { tag: "render", val: prompts.selfie }],
  handle: (state, event) => [state, { tag: "finish", val: "approved" }],
});
```

The token, the event and the action are the world's, read off its
`enclavid:policy/policy` module as `jco guest-types` writes it; this package
names none. `start` and `handle` are given what `init` returned, typed as it
was. With a `start`, the first round goes to it, and `handle` takes every
round after it, always with a state and never with the event `start`; without
one, `handle` takes every round, the first with no state and the event
`start`. The types say which. A function whose return type is written, such
as `[State, Action]`, is told of a wrong state where it returns it.

A state is plain data — primitives, `Date`, binary data, and arrays, maps,
sets and objects of these — and a state that is not does not compile, naming
the field. `encode` and `decode` are the state as the runtime keeps it, and
`hex` reads a `face-flashes` guide's colour as CSS writes it.

`TextEncoder` and `TextDecoder` keep the state, so a policy on QuickJS imports
[`@enclavid/policy-quickjs`](https://www.npmjs.com/package/@enclavid/policy-quickjs)
first.

Start from a template with `npm create enclavid`. How a policy works and how
to change one is in
[AGENTS.md](https://github.com/enclavid/enclavid/blob/main/templates/typescript/AGENTS.md).
