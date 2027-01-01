# An empty policy, in TypeScript on QuickJS

A policy to write your own on. It asks the applicant nothing and discloses
nothing: the session ends for review at once. What a policy is made of is in
place — its world, its slot with its texts, the fields it may disclose and its
props, and the build — with a placeholder wherever WIT needs one.

`AGENTS.md` says how a policy works and how to change one. The other
templates, which `npm create enclavid` makes projects of too, show a policy at
work: `kyc` a document form and a consent screen with texts, fields and props;
`age-verification` and `liveness` the face plugins; `age-verification-full`
the face plugins, and a document where the face does not settle the age.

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

`npm run playground` builds the policy and runs it on the playground, which
asks for no account, with the props in `props.json`.

## What is where

- `src/policy.ts` — the policy.
- `wit/world.wit` — what the policy imports and exports, and its slot,
  `enclavid-ext:policy`: the keys of its texts, the fields it may disclose to
  the consumer, on the applicant's consent, and the props it takes.
- `i18n/en.json` — the texts the policy shows, in English: one JSON file per
  language.
- `props.json` — the props `npm run playground` starts the session with.
- `wit/deps/` — the WIT the policy builds against: the platform's, and that
  of each plugin the world imports. `wkg fetch` writes it, at the versions
  `wkg.lock` pins.
- `types/` — the TypeScript types of everything in `wit/`, written by
  `npm run types` (the build writes them too). Not edited by hand.

## The placeholders

WIT has no empty enum or record, so each interface of the slot holds one
entry, `example`, which nothing uses:

- `i18n` — the case `example` of `key`, with its text in `i18n/en.json`;
- `disclosure-fields` — the case `example` of `key`;
- `props` — the field `example` of the record.

Replace each with the policy's own. Leave out an interface the policy has no
use for, and its import in the world; `i18n` with `i18n/` too.

## Plugins

The world imports no plugin yet. The platform's are `enclavid:well-known`,
`enclavid:face-detect`, `enclavid:face-age` and `enclavid:face-liveness`. To
use one, import its interfaces in `wit/world.wit`, run `npm run types`, which
fetches its WIT into `wit/deps/`, and import them in `src/policy.ts` by the
same name:

```wit
import enclavid:well-known/photo@0.2.0;
```

```ts
import * as photo from "enclavid:well-known/photo@0.2.0";
```

Another plugin's WIT comes the same way, from the registry wkg's config names
for its namespace. The consumer pins an implementation of each plugin package
the world imports when it creates a session.
