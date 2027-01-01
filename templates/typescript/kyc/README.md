# An Enclavid policy in TypeScript, built on QuickJS

A policy decides what an applicant is asked and what the session ends with. It
runs inside the enclave, in a sandbox, as a WebAssembly component — this one
built with `componentize-qjs`, which embeds the QuickJS engine.

This one walks the steps of a KYC — the document the applicant picks, a
passport or an ID card, photographed; a selfie; and a consent screen — but is
not a whole one. It does not:

- read the document: the fields it discloses are fixed sample values;
- check that the document is genuine, not forged or altered;
- match the selfie's face to the document's photo;
- screen the applicant against sanctions lists.

## Build

Needs Node and [wkg](https://github.com/bytecodealliance/wasm-pkg-tools/releases)
0.16.3 or later. `npm install` brings the `enclavid` CLI too, `@enclavid/cli`,
which `npx enclavid` runs, then has `wkg fetch` put the WIT the policy builds
against in `wit/deps/`.

wkg finds enclavid's packages through `enclavid.com`. `npm create enclavid`
maps their namespaces to it in wkg's config; on another machine, or in CI,
they go under `[namespace_registries]` in `~/.config/wasm-pkg/config.toml`
(`%APPDATA%\wasm-pkg\config.toml` on Windows):

```toml
[namespace_registries]
enclavid = "enclavid.com"
enclavid-ext = "enclavid.com"
```

```
npm install
npm run build
```

`dist/policy.wasm` is the policy, ready to push. Every policy a session pins
is encrypted, to a key of your own:

```
npx enclavid oci keygen policy.key
npx enclavid oci push dist/policy.wasm <registry>/<repository>:<tag> --recipient policy.key.pub
```

A session pins the policy with what `policy.key` holds, as its
`encryption.key`. Keep the file to yourself: whoever holds it reads the
policy.

`npm run format` formats `src/` with Prettier.

## On the playground

`npm run playground` builds the policy and runs it on the playground, which
asks for no account: it pushes the policy there, sealed to the open key —
what is pushed to the playground anyone may read — and starts a session of it
with the props in `props.json`.

```
npx enclavid oci push dist/policy.wasm playground.enclavid.com/policies --open --quiet \
  | npx enclavid session create --policy - --props @props.json \
      --api https://playground.enclavid.com --applicants https://verify.enclavid.com
```

Open the applicant link it prints; `npx enclavid session get <id>` and
`npx enclavid session disclosures <id>` show what came of it.

## What is where

- `src/policy.ts` — the policy. `init` makes its prompts, and `start` and
  `handle` take its rounds over a state of its own type; see `definePolicy` in
  `@enclavid/policy`. Its first import, `@enclavid/policy-quickjs`, fills in
  what QuickJS lacks; see below.
- `wit/world.wit` — what the policy imports (the host's interfaces and plugins')
  and exports, and its slot, `enclavid-ext:policy`: the keys of its texts; the
  fields it may disclose to the consumer, on the applicant's consent; and the
  props it takes. `wkg fetch` writes the WIT it imports in `wit/deps/`, at the
  versions `wkg.lock` pins.
- `i18n/en.json` — the texts the policy shows, in English: one JSON file per
  language.
- `types/` — the TypeScript types of everything in `wit/`, written by
  `npm run types` (the build writes them too). Not edited by hand.

## Texts

A text the policy shows is a case of the `key` in `enclavid-ext:policy/i18n`,
in `wit/world.wit`, and its wording is in `i18n/<language>.json`, one file per
language, each text by its key:

```wit
enum key {
    consent-reason,
    requester,
}
```

```json
{
  "consent-reason": "To verify your identity.",
  "requester": "My service"
}
```

```ts
import { localized } from "enclavid-ext:policy/i18n@0.1.0";

localized("consent-reason");
```

A text is shown as it is written: it takes no values.

A plugin's texts come through its functions: well-known's `disclosure-fields`
gives a field's label, and `buttons` the texts of its buttons. A plugin's slot
is its own, and a policy does not import it.

```wit
import enclavid:well-known/disclosure-fields@0.2.0;
```

```ts
import * as labels from "enclavid:well-known/disclosure-fields@0.2.0";

labels.nationality();
```

The texts can also live in one file, every language under its tag —
`{ "en": { "consent-reason": "…" }, "ru": { "consent-reason": "…" } }` —
passed to the build's embed as `--i18n i18n.json`.

The platform picks the applicant's language, and the policy never learns it. A
language without a text of its own shows `en`'s. The build's `enclavid policy
embed` checks the texts against the keys: every key needs a text, and every
text a key.

## Disclosure fields

Every field the consumer may receive is named by a key the policy lists, a
case of the `key` in `enclavid-ext:policy/disclosure-fields`, in
`wit/world.wit`. The consent screen shows each field by its key, a label and
a value: `disclosureField` makes the key, a well-known helper the label — by
convention the helper of its name — and `text` of
`enclavid:host-disclosure/values` the value:

```ts
import { text } from "enclavid:host-disclosure/values@0.2.0";
import * as labels from "enclavid:well-known/disclosure-fields@0.2.0";
import { disclosureField } from "enclavid-ext:policy/disclosure-fields@0.1.0";

const field = {
  key: disclosureField("full-name"),
  label: labels.fullName(),
  value: text("Jane Q. Citizen"),
};
```

A field no well-known helper is for takes a text of the policy's own as its
label. `handle` makes the screen with `create` of
`enclavid:host-disclosure/disclosure`, its fields, reason and requester.

The list is the most a field's key can say to the consumer, so list only the
fields the policy discloses.

## Props

Props are what the consumer sets for each session: a threshold, a mode, a
value to compare the document against. The policy declares them as a record in
`wit/world.wit`, in the interface `enclavid-ext:policy/props`, and reads
them with `get()`:

```ts
import * as props from "enclavid-ext:policy/props@0.1.0";

if (props.get().selfie === false) { … }
```

The record is the policy's own, so its fields are typed like the rest of the
world. The interface's name and its one function, `get`, are fixed: the host
serves them. The consumer gives the props as a JSON object keyed by the
record's field names as the WIT spells them (`min-age`, not `minAge`), at most
1 KiB, when it creates the session:

```json
{ "composition": { "policy": { "reference": "…", "encryption": { "key": "…" } } }, "props": { "selfie": false } }
```

A field may be a `bool`, a number type, `char`, `string`, an `enum`, a `list`,
an `option` (`null` or left out is none) or another record. A session whose
props do not fit the record fails when it runs, as does a session given props
for a policy that takes none. A policy that takes none leaves the import out.

## Using a plugin

Import its interfaces in `wit/world.wit` and run `npm run types`, which
fetches its WIT into `wit/deps/` — from the registry wkg's config names for its
namespace — and writes its types. Then import it in `src/policy.ts` by the
interface name, for example `import * as ocr from "acme:ocr/read@0.1.0"`. The
consumer pins an implementation of the plugin's package when it creates a
session.

## The runtime

The policy runs on QuickJS. There is no `console` and no network: what a
policy may know comes from its events, its props and its plugins, and the
round it runs in.

- `Date.now()` and `new Date()` are the second the round started, the same for
  the whole round.
- `Math.random()` and `crypto.getRandomValues()` draw from the round's
  randomness, through `wasi:random`, which the world imports for it. It is
  fresh for every round and unpredictable to anyone outside the enclave; a
  round that runs again draws anew. QuickJS has no `crypto`, and seeds its own
  `Math.random` once, when the policy is built — so without
  `@enclavid/policy-quickjs` every session would draw the same numbers.
- `TextEncoder` and `TextDecoder`, which `@enclavid/policy` keeps the state
  with, come from the `fast-text-encoding` polyfill, also through
  `@enclavid/policy-quickjs`.

`@enclavid/policy-quickjs` is QuickJS's alone, so `@enclavid/policy` stays
what it is under any engine. It goes first among the policy's imports, so
everything after it finds what it puts in place.
