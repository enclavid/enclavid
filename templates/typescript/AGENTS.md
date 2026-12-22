# Changing an Enclavid policy in TypeScript

The templates beside this file are Enclavid policies: TypeScript built into a
WebAssembly component on QuickJS, which the platform runs inside the enclave.
This file is for an agent changing one, in a checkout of a template or in the
playground.

## The files

| What | In a checkout | In the playground |
| --- | --- | --- |
| The policy | `src/policy.ts` | `policy.ts` |
| Its world | `wit/world.wit` | `world.wit` |
| Its texts | `i18n/<language>.json`, a file per language | `i18n.json`, each language under its tag |

Leave `types/` and `wit/deps/` alone: the build writes the first, and
`wkg fetch` the second, the platform's and the plugins' WIT. The TypeScript
types of the interfaces the world imports are in `types/`; in the playground
they come with the request.

## How a policy works

The runtime runs each round on an instance of its own. It calls the policy's
`init` first, then `handle` once, with the state the round before returned
and the event that brought this one, and keeps the state the policy returns
for the next. `definePolicy` from `@enclavid/policy` is given the world's
module and the state's type first, then the policy's functions:

```ts
import type * as world from "enclavid:policy/policy@0.2.0";

export const policy = definePolicy<typeof world, State>()({ init, start, handle });
```

- `init(token)` makes every prompt the policy may render, and returns them;
- `start(prompts)` takes the session's first round, which has no state yet;
- `handle(state, event, prompts)` takes every round after it.

`start` and `handle` are given what `init` returned, typed as it was, and each
returns `[state, action]`. A policy may leave `start` out: then `handle` takes
every round, the first with no state and the event `start`. The world's module
types the token, the events and the actions; the types below are in
`enclavid:policy/types@0.2.0`.

- A prompt is made in `init` and nowhere else, with the token `init` is lent.
  `create` of `enclavid:host-capture/capture` makes a media prompt of a spec,
  such as well-known's `photo.passport()`; `create` of
  `enclavid:host-form/form` makes a form, and `enclavid:well-known/forms` has
  ready ones. Each takes a navigation: a `back` and a `forward` button, each a
  label or none, such as `buttons.back()` of `enclavid:well-known`; a prompt
  without it has no buttons. A media prompt with a time limit shows them only
  until the applicant starts it: from then on leaving it is a `timed-out`.
- `init` knows no step, so it makes every prompt the policy may render. It may
  read the props, draw random values and call plugins, handing them the token;
  what reads the session or the applicant's material traps there.
- An event is `start`; `media`, the reply to a media prompt — its capture, or
  `timed-out`; `form`, the action that sent a form and its answers;
  `consent-disclosure`, whether the applicant accepted; or `navigation`, the
  button of the prompt pressed: `back` or `forward`.
- An action is `render`, one of the prompts `init` made; `disclose`, a consent
  screen `handle` makes with `create` of
  `enclavid:host-disclosure/disclosure`; or `finish`, with a decision:
  `approved`, `rejected`, `rejected-retryable` or `review`.
- The runtime answers a prompt with the event of its kind, and a button with
  its own, and with no other, so a policy narrows `handle`'s `event` to the
  events of the prompts it renders, with `Extract` on `Event`.
- The decision reaches the consumer whatever happens. Anything else reaches it
  only through a consent screen the applicant accepts, and exactly the fields
  it shows.
- The state is plain data: primitives, `Date`, binary data, and arrays, maps,
  sets and objects of these. Not a photo, a video, a prompt, an answer or a
  ref a plugin hands out: those live for one round. Keep what names one
  instead, such as a photo's `hash()`, and make it again with
  `new Photo(hash)`.
- A prompt is made in `init`, not at the top of the module: a plugin cannot
  be called while the module first runs, as the policy is built.
- The policy writes no text the applicant sees. Every text is a key whose
  wording is in the texts, or a plugin's.

## Forms

A form is a prompt of fields and the actions under them, made in `init`. A
ready one:

```ts
import * as forms from "enclavid:well-known/forms@0.2.0";
import * as buttons from "enclavid:well-known/buttons@0.2.0";

const init = (token: OnInitToken) => ({
  document: forms.documentType(token, ["passport", "id-card"], "cards", {
    back: buttons.back(),
  }),
});
```

The `form` event carries the key of the action pressed and the answers, each
by its field's key:

```ts
const answers = new Map(event.val.values);
answers.get("document-type")?.selected();
```

An answer is read as its field's kind: `text()`, `number()`, `date()`,
`selected()`, `selectedList()` or `checked()`. The platform has checked it
against its field before `handle` sees it. Keep one for a later round by its
`hash()`, and make it again with `new FieldValue(hash)`.

A check of the policy's own is a `FieldError`, made in `init` for one form:
`new FieldError(token, form, key, text)`. `handle` shows the form again with
the errors that apply, and with the answers given, as
`form.withErrors([error]).withValues([answer])`. Make one error for each check
a field may fail, and show the first that fails.

The description of a form and of a field, and a capture's instructions, take
formatting, a subset of Markdown: bold, italic, links, paragraphs and lists.
Every other text shows as written.

## Imports

`policy.ts` imports an interface by its name and version, and `world.wit`
imports the same interface:

```wit
import enclavid:face-age/image@0.1.0;
```

```ts
import { estimate } from "enclavid:face-age/image@0.1.0";
```

The types of the platform's interfaces come the same way, such as
`import type { OnInitToken } from "enclavid:host-prompt/prompt@0.1.0";`.

WIT names are kebab-case and TypeScript's camelCase: `min-age` is `minAge`,
`id-card` is `idCard`. Variants are `{ tag, val }` objects with the case's
name as the tag; enums are their cases' names as strings.

`import "@enclavid/policy-quickjs";` stays the first import of `policy.ts`,
and `import wasi:random/random@0.2.12;` stays in the world: they give QuickJS
`TextEncoder`, `TextDecoder`, `crypto.getRandomValues` and a `Math.random`
fresh for each round.

## The policy's slot

What the host serves this policy alone is a package of its own in `world.wit`,
`enclavid-ext:policy`, beside the world: its texts' keys, the fields it may
disclose, and its props. The world imports the interfaces it uses, and a
policy that uses none has no slot.

### Texts

A text is a case of `key` in `i18n`, with a wording in each language:

```wit
package enclavid-ext:policy@0.1.0 {
    interface i18n {
        use enclavid:host/refs@0.1.0.{localized-ref};

        enum key {
            consent-reason,
            requester,
        }

        localized: func(key: key) -> localized-ref;
    }
}
```

```json
{ "en": { "consent-reason": "To verify your identity.", "requester": "My service" } }
```

```ts
import { localized as t } from "enclavid-ext:policy/i18n@0.1.0";

t("consent-reason");
```

Every key needs a text, and every text a key; a language without a text of
its own shows `en`'s. A text takes no values. A policy with no texts
has no `i18n` interface, and its texts file is `{}`.

A plugin's texts come through its functions, for example well-known's
`disclosure-fields` (a field's label) and `buttons`; a policy does not import
a plugin's slot.

### Disclosure fields

Every field the consumer may receive is a case of `key` in
`disclosure-fields`. `disclosureField` makes the field of a key:

```wit
interface disclosure-fields {
    use enclavid:host/refs@0.1.0.{disclosure-field-key-ref};

    enum key {
        full-name,
        date-of-birth,
    }

    disclosure-field: func(key: key) -> disclosure-field-key-ref;
}
```

The consent screen shows each field by its key, a label and a value: a
well-known helper labels a common field, a text of the policy's own any other,
such as the age face-age reads, and `text` of `enclavid:host-disclosure/values`
makes the value. `handle` makes the screen with `create` of
`enclavid:host-disclosure/disclosure`, which the world imports with them:

```wit
import enclavid:host-disclosure/disclosure@0.2.0;
import enclavid:host-disclosure/values@0.2.0;
```

```ts
import * as disclosure from "enclavid:host-disclosure/disclosure@0.2.0";
import { text } from "enclavid:host-disclosure/values@0.2.0";
import * as labels from "enclavid:well-known/disclosure-fields@0.2.0";
import { disclosureField as df } from "enclavid-ext:policy/disclosure-fields@0.1.0";

const consent = (): Action => ({
  tag: "disclose",
  val: disclosure.create({
    fields: [{ key: df("full-name"), label: labels.fullName(), value: text("Jane Q. Citizen") }],
    reason: t("consent-reason"),
    requester: t("requester"),
  }),
});
```

The applicant is shown how many keys the list holds, so list only the fields
the policy discloses.

### Props

Props are what the consumer sets for each session: a threshold, a mode, a
value to compare against. They are a record in `props`, read with `get()`:

```wit
interface props {
    record props {
        min-age: u8,
        selfie: option<bool>,
    }

    get: func() -> props;
}
```

```ts
import * as props from "enclavid-ext:policy/props@0.1.0";

props.get().minAge;
```

The interface's name and `get` are fixed; the record is the policy's own. A
field may be a `bool`, a number type, `char`, `string`, an `enum`, a `list`,
an `option` or another record. The consumer gives them as JSON keyed by the
WIT's names (`{ "min-age": 18 }`), at most 1 KiB, and a session whose props do
not fit the record fails.

## Plugins

A plugin reads what the policy hands it and answers; the consumer pins an
implementation of each plugin package when it creates a session. The
templates use:

- `enclavid:well-known` — capture specs (passport, the front and the back of
  an ID card and of a driver's license, selfie, a liveness video and its
  guides), the labels of common disclosure fields, ready button labels, ready
  forms and their fields (the document, personal details, an address,
  contacts), and texts of its own.
- `enclavid:face-detect` — the face in a photo or in a video's frames, read
  against the guide it was taken to.
- `enclavid:face-age` — the age of a face face-detect read.
- `enclavid:face-liveness` — how live the face held in a video looks.

To use one, import its interfaces in `world.wit` and in `policy.ts`. In a
checkout, also run `npm run types`, which fetches its WIT into `wit/deps/`;
the playground has the WIT of every plugin above already, and pins those a
build imports.

A plugin's answer is often an `option` or a `result`: a photo that does not
decode, no face, a face too small. Check it, and ask again, reject or send to
review.

## The runtime

- There is no `console`, no network and no file system: what a policy knows
  comes from its events, its props, its plugins and its state.
- `Date.now()` and `new Date()` are the second the round started, the same for
  the whole round.
- `Math.random()` and `crypto.getRandomValues()` draw from the round's
  randomness, fresh for every round.
- An exception the policy does not catch fails the session. Handle every
  `undefined` and `err` it can get.
- The build has `@enclavid/policy`, `@enclavid/policy-quickjs` and the WIT
  interfaces; nothing else can be imported.

## Checking a change

A build checks the world, then the TypeScript against the world's types, then
the texts against their keys, and names the file and line of each problem. In
a checkout, `npm run build`; in the playground, Build.

## Style

Keep the templates' style: a comment above what it explains, saying what the
code does and why; an `init` that makes every prompt, its result's type as
`Prompts`; `handle`'s `event` written with the events the policy gets, by
`Extract`; a `steps` object of functions that each return `[state, action]`.
