# An age check by a liveness video, in TypeScript on QuickJS

The applicant records a short video of well-known's guides of a check by
turns: their face in an oval of a size picked at random, then a turn of the
head to one side and to the other. A face that does not look live, or guides
not followed, end the session rejected. The age of the face held in the oval
is read from a frame of the same video.

An estimate is off by years either way, so the consumer may set a
`challenge-age` above `min-age`, as retail's "Challenge 25" is: a face read at
least that old ends the session approved, and one read younger, or not read
at all, asks for a document — the applicant picks a passport, an ID card or a
driver's license and photographs it, with a button back on each photo, from a
card's back to its front and from the first photo to the choice — and the
session ends for review. Without a `challenge-age`,
the face alone decides at `min-age`: approved at least that old, rejected
when younger. A video not taken within its time limit is asked for once more,
with new values. Nothing is disclosed: the consumer learns the decision alone.

It does not read the document: nothing here reads its date of birth, matches
its photo to the face in the video, or checks that it is genuine. The review
the session ends with is the consumer's to make.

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

- `src/policy.ts` — the policy. The constants at its top are what to tune: the
  attempts, and how live the face must look.
- `wit/world.wit` — what it imports (the plugins below and its props) and
  exports. It shows no texts of its own — the video's and the document's are
  well-known's — and discloses no field, so it has neither `i18n/` nor a list
  of fields.
- `wit/deps/` — the WIT it builds against: the platform's, and each plugin's
  package. `wkg fetch` writes it, at the versions `wkg.lock` pins.

## Plugins

The consumer pins an implementation of each when it creates a session:

- `enclavid:well-known` — the guides of a check by turns, drawn from a seed
  the policy picks at random in each round, and the video step that asks them;
  the document form, the capture specs of a passport and of the front and back
  of an ID card and of a driver's license, and the label of the button back on
  each photo.
- `enclavid:face-detect` — reads the face in the frames of each guide: whether
  it filled the oval and turned as asked, and where it was.
- `enclavid:face-liveness` — how live the face held in the oval looks.
- `enclavid:face-age` — reads the face's age from one frame it held the oval
  in.

face-liveness and face-age take the faces as face-detect gives them: the same
records, in their own packages, so the policy hands them over as they are. The
video itself is decoded by the platform, into the frames the face plugins read
their patches of.

Which model reads the face is the implementation's, chosen by the pin. The
repository's `plugins/README.md` says how the platform's are built and pushed.

## Props

```json
{ "composition": { "policy": { "reference": "…", "encryption": { "key": "…" } } }, "props": { "min-age": 18, "challenge-age": 25 } }
```

`min-age` is the age the applicant must be, at least. `challenge-age` is the
age a face must read, at least, to settle the age by itself; a face read
younger asks for a document. Left out, the face alone decides at `min-age`. A
`challenge-age` under `min-age` counts as `min-age`.
