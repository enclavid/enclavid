# An age check by selfie, in TypeScript on QuickJS

The applicant takes a selfie; the policy reads the age of the face in it; the
session ends approved when that age is at least the consumer's `min-age`, and
rejected when it is not. The page takes the selfie once the face fills its
oval; the policy reads the face against that oval again, and a selfie whose
face does not fill it — half a face, a face off to the side, two faces — is
asked for again. Nothing is disclosed and nothing is kept: the consumer learns
the decision alone.

It is built and pushed as the [kyc template](../kyc/README.md) is, which also
covers props, texts, disclosure fields and the runtime. It needs Node,
[wkg](https://github.com/bytecodealliance/wasm-pkg-tools/releases) 0.16.3 or
later, and wkg's config mapping `enclavid` and `enclavid-ext` to
`enclavid.com`, which `npm create enclavid` adds:

```
npm install
npm run build
npx enclavid oci keygen policy.key
npx enclavid oci push dist/policy.wasm <registry>/<repository>:<tag> --recipient policy.key.pub
```

Every policy a session pins is encrypted: a session pins this one with what
`policy.key` holds, as its `encryption.key`. Keep the file to yourself.

`npm run playground` runs it on the playground, with the props in `props.json`.

## What is where

- `src/policy.ts` — the policy.
- `wit/world.wit` — what it imports (the plugins below and its props) and
  exports. It shows no texts of its own — the selfie's are well-known's — and
  discloses no field, so it has neither `i18n/` nor a list of fields.
- `wit/deps/` — the WIT it builds against: the platform's, and each plugin's
  package. `wkg fetch` writes it, at the versions `wkg.lock` pins.

## Plugins

The consumer pins an implementation of each when it creates a session:

- `enclavid:well-known` — the selfie's capture spec, with the face guide whose
  oval the page takes it in.
- `enclavid:face-detect` — reads the face against the guide the selfie was
  taken to: whether it fills the oval, the only face there, and where it is.
- `enclavid:face-age` — reads the face's age.

face-age takes the face as face-detect gives it: the same record, in its own
package, so the policy hands it over as it is. The selfie itself is decoded by
the platform, into the image the face plugins read their patches of.

Which model reads the face is the implementation's, chosen by the pin. The
repository's `plugins/README.md` says how the platform's are built and pushed.

## Props

```json
{ "composition": { "policy": { "reference": "…", "encryption": { "key": "…" } } }, "props": { "min-age": 18 } }
```

`min-age` is the age the face must be read as, at least, for the session to be
approved. A face's age is an estimate, as close as the face-age implementation
the session pins reads it, so a check of 18 may ask for more.
