# Plugins

Each directory here is one plugin: a WebAssembly component that a consumer
pins when it creates a session, and that the enclave composes with the policy.
They are built for `wasm32-unknown-unknown` in this one workspace.

Every artifact a session pins is encrypted, and these are open by nature, so
each is pushed sealed to the open key, whose seed anyone may compute: the
SHA-512 of `enclavid:open`. A session pins one with that seed:

```json
{
  "reference": "ghcr.io/enclavid/plugins/face-age/mivolo@sha256:…",
  "encryption": { "key": "6vn3+6lMtoYWjWSpmxRH6+RtzmeovYdcfkeb6dqUARspzkJDkx0o17ZZyN6bw35VfE3rSVqNnIY7eWYgpccu8w==" }
}
```

| Plugin | Package | What it does |
|---|---|---|
| `well-known/` | `enclavid:well-known` | The standard guides, the capture specs (passport, selfie, the liveness video) and the labels of the KYC fields, in its own texts |
| `face-detect/` | `enclavid:face-detect` | Finds the face in an image, and reads it against the guides of a capture, by the page's own rules: a photo's static guide (`photo`), a video's guides (`video`), in its copies of the platform's guides (`guides`) |
| `face-age/` | `enclavid:face-age` | Estimates the age of the face found |
| `face-liveness/` | `enclavid:face-liveness` | Estimates whether the face found is a live person's, in one picture (`image`) or over a video's frames (`video`) |

The platform decodes a capture into the host's `image`; the face plugins
each read from it only the patch they ask for, at the size their model
takes. face-detect's `types` say what a face it finds is; face-age and
face-liveness take the same records, each in its own `types`, so a policy
hands a face over as it is.

## A plugin's directory

- `wit-public/` — its package, what it exports, which a policy imports: the
  contract, in `world.wit`. It is what is published, and what a policy's
  project fetches. Its world imports only what the types of its interfaces
  come from, which WIT imports for them anyway: every package the contract
  names, a policy that fetches it takes at that version, and wkg fetches one
  version of a package.
- `wit/` — how this implementation is built: its slot, `enclavid-ext:<plugin>`
  — the keys of its texts, or the models the host runs for it — and the world
  it is built as: the contract, its slot, and whatever else of the host this
  implementation uses, such as face-detect's oval proportion. It is the
  implementation's own, and is not published.
- `wit-texts/` — well-known's alone: its slot, `enclavid-ext:well-known`, the
  keys of its texts. Like every slot, it is the plugin's own and is not
  published: a policy shows well-known's texts through its functions. The
  world well-known is built as is in `wit/`, `local:well-known`, whose name,
  `well-known`, names the slot.
- `i18n/` — its texts, one JSON file per language.
- `src/` — its code.
- `wkg.toml` — where its WIT dependencies come from, the contract from
  `wit-public/`; `wkg fetch` writes them into `wit/deps/`.

## Models

Each face plugin hands its crop to a model the host runs in a process of its
own. A model's files are layers pushed beside the component, named for the
function of the plugin's slot that hands the model out:

- face-detect: `detector.onnx`, MediaPipe's BlazeFace (short range).
- face-age: `age.onnx` and `age.onnx.data`, MiVOLO v2.
- face-liveness: `minifasnet-v2.onnx` and `minifasnet-v1se.onnx`,
  MiniFASNetV2 and MiniFASNetV1SE.

The files are made and published by
[enclavid/models](https://github.com/enclavid/models), which says where each
comes from, under what license, and how its files are made from it. A face
plugin's `Cargo.toml` pins the version it carries by digest
(`[package.metadata.enclavid] models`).
`enclavid plugin validate <plugin> --models <dir>` checks a directory of them
against what the slot declares. The engine's tests run where no model is, on
the face plugins' contracts as `test-faces` implements them, in the
executor's test fixtures.

## Build and publish

A plugin is published twice: its contract, a WIT package a policy is built
against, and its implementation, the component a session pins, with its
models. The release workflow does both from main, while the repository
variable `RELEASES` is `on`:

- The WIT packages — the platform's, each contract and well-known's texts —
  are published with wkg, each after those it depends on; a version the
  registry holds already is left as it is
  (`cargo xtask publish-wit --registry enclavid.com`). So a change to a
  package goes out with a new version only: a pull request fails while the
  registry holds the version its WIT names with other WIT
  (`cargo xtask check-wit --registry enclavid.com --allow-unpublished`).
- A plugin is released when its crate's version has no tag yet. The pull
  request that raises it builds the plugins twice on x86_64 Linux — the
  second time in a container, with the checkout and cargo's home elsewhere —
  which must give the same bytes. Its merge pushes the component, sealed to
  the open key, as the artifact its `Cargo.toml` names
  (`[package.metadata.enclavid] artifact`), at that version, with the models
  it pins; signs it; and tags
  `<crate>-v<version>` with a release that names the digest a session pins.
  A pull request that changes a released plugin and leaves its version is
  warned of it: the change goes out with the next version.
- Then all of it is fetched as anyone fetches it, with no credentials, before
  any npm package goes out: each WIT package, which must hold the WIT here
  (`cargo xtask check-wit --registry enclavid.com`), and each plugin at its
  version.

An implementation goes under its contract's name and then the model it reads
with, so one on another model goes beside it:
`ghcr.io/enclavid/plugins/face-detect/blazeface`, `…/face-age/mivolo`,
`…/face-liveness/minifasnet`, and `ghcr.io/enclavid/plugins/well-known`.

`build-plugins` builds each plugin as it is published, through the same
pipeline the engine's tests build them with: with the compiler
`rust-toolchain.toml` names, and with the paths of the machine it runs on kept
out of what it compiles in. The kind of host still counts: cargo hashes it into
each crate's metadata, which orders the functions, so a plugin built on macOS
or on arm64 may differ from the one published, which is built on x86_64 Linux.
So a released plugin is checked by building its tag on x86_64 Linux, or
elsewhere in a `linux/amd64` container, here face-age's:

```bash
git checkout face-age-v0.1.0
git archive -o source.tar HEAD
docker run --rm --platform linux/amd64 -v "$PWD:/work" rust:1.100.0-slim-trixie bash -c \
  'mkdir /build && tar -xf /work/source.tar -C /build && cd /build && cargo xtask build-plugins /work/built'
oras pull <the models its Cargo.toml pins> -o models
cargo run -p enclavid-cli -- oci open <the pinned reference the release names> --open -o released
sha256sum built/face-age.wasm models/* released/*
```

A plugin is pushed sealed to the open key, whose seed anyone may compute, so
its digest is new on every push; what is the same is what it holds.
`oci open` opens the released artifact as a session does and says the digest
of each file in it: the component's is the build's, and each model file's is
the one the models' artifact holds. `gh attestation verify
oci://<artifact>@<digest> -R enclavid/enclavid` checks the release's
signature. On x86_64 Linux, `cargo xtask build-plugins built`
builds the same without the container; on Apple silicon, Docker has to run
amd64 with Rosetta, since rustc crashes under QEMU.
