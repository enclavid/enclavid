# enclavid:well-known

Canonical KYC field labels, standard guides and pre-baked captures for
Enclavid policies. Drop-in helpers so policy authors don't hand-roll
text-refs for standard data shapes. Icons are not this plugin's: a
capture names one of the host's own (`enclavid:host-icons/icons`).

## What it provides

- **`disclosure-fields`** — labels for 17 common KYC fields, for the
  `display-field`s a policy builds: its own key, this label, and the
  value it mints with `enclavid:host-disclosure/values`.
- **`shapes`** — the shapes a document or a selfie is photographed
  in: a passport's page, an ID-1 card, and a selfie's oval for a
  selfie taken with the shutter, the page reading no face.
- **`video-guides`** — ready sets of video guides for a check, their
  values drawn from a seed the policy picks at random in `init`:
  `liveness-turns`, `liveness-colors`. The plugin draws nothing at
  random itself.
- **`photo`** — `media-spec` constructors for the standard photo
  captures: passport, the front and the back of an ID card and of a
  driver's license, selfie. Each returns a complete `media-spec` for
  `enclavid:host-capture`'s `create`, in `init`; a two-sided document
  is two of them, each a prompt of its own.
- **`video`** — the liveness video, asking the guides it is given, with
  a time limit.
- **`buttons`** — ready labels for a screen's buttons: back, cancel,
  skip, continue.
- **`form-fields`** — ready fields for the policy's own forms: the
  document question, names, date of birth, nationality and country of
  residence, address, email, phone. Each is read by the key it names;
  the policy says whether it is required, which documents and which
  countries it offers.
- **`forms`** — ready forms of those fields: the document question,
  personal details, address, contacts; each sent by "Continue".

Its texts are its own, in its slot `enclavid-ext:well-known/i18n`. A
policy takes them through the functions above, never by importing the
slot: the slot grows with every text the plugin adds.

## Usage from a policy

```rust
use enclavid::host_capture::capture;
use enclavid::host_disclosure::{disclosure, values};
use enclavid::well_known::{buttons, disclosure_fields, forms, photo};
use enclavid_ext::policy::disclosure_fields::{Key as Field, disclosure_field};

// In `init(token)`, before anything of the session: a passport capture
// (rear camera, ICAO TD3 aspect) and the document question, both with a
// "Back" button, each made with the token `init` is handed.
let back = buttons::back();
let nav = Navigation { back: Some(&back), forward: None };
let passport = capture::create(&token, photo::passport(), Some(&nav));
let document = forms::document_type(&token, &[Document::Passport, Document::IdCard], OptionStyle::Cards, Some(&nav));

// In `handle`: the consent screen, with the session's values. Its parts
// are borrowed, so `back` serves the prompts and the screen alike.
let (key, label, value) = (
    disclosure_field(Field::PassportNumber),
    disclosure_fields::passport_number(),
    values::text("P12345678"),
);
let screen = disclosure::create(&DisclosureSpec {
    fields: &[DisplayField { key: &key, label: &label, value: &value }],
    reason: Some(&reason),
    requester: &requester,
    back: Some(&back),
});
let action = Action::Disclose(screen);
```

## What a policy declares

Every text the plugin shows — the fields' labels, the captures'
titles, instructions and hints — is its own (`i18n/en.json`), so a
policy declares none of them.

A field's key reaches the consumer, so it is the policy's: a case of
the `key` in its `enclavid-ext:policy/disclosure-fields`, which it
mints the key from and puts in its `display-field` beside this
plugin's label. List the fields you disclose, by convention named as
the labels are:

```wit
package enclavid-ext:policy@0.1.0 {
    interface disclosure-fields {
        use enclavid:host/refs@0.1.0.{disclosure-field-key-ref};

        enum key {
            passport-number,
            given-name,
            family-name,
            date-of-birth,
        }

        disclosure-field: func(key: key) -> disclosure-field-key-ref;
    }
}
```

Its WIT is three packages: `enclavid:well-known` (`wit-public/`), the
helpers; `enclavid-ext:well-known` (`wit-texts/`), the keys of its texts;
and `local:well-known` (`wit/`), the world it is built as. A policy fetches
the first; the second is the plugin's own; the third is not published.

## Published

- `enclavid:well-known@0.2.0` and `enclavid-ext:well-known@0.1.1` — the WIT
  packages, published with the platform's (`cargo xtask publish-wit`, see
  `plugins/README.md`); `wkg fetch` brings them to a policy's project.
- `ghcr.io/enclavid/plugins/well-known:0.2.0` — the component, its texts
  embedded, a single `application/wasm` layer, which a session pins by
  digest; the TEE checks the digest on pull. The release workflow publishes
  it when its crate's version has no tag yet (see `plugins/README.md`).

## Build

```bash
cargo xtask build-plugins target/plugins
enclavid plugin validate plugins/well-known
```

`build-plugins` builds it for `wasm32-unknown-unknown`, which keeps it free
of WASI imports, makes it a component, and embeds its texts (`i18n/`),
checked against the keys of its slot's `i18n`.

## Capture settings (baked in by each helper)

| Helper                                     | Camera | Guides                                       |
| ------------------------------------------ | ------ | -------------------------------------------- |
| `photo.passport()`                         | rear   | rect(1.42) — ICAO TD3; review screen         |
| `photo.id-card-front()`, `-back()`         | rear   | rect(1.585) — ICAO TD1 (ID-1); review screen |
| `photo.drivers-license-front()`, `-back()` | rear   | rect(1.585) — ID-1; review screen            |
| `photo.selfie()`                           | front  | face(0.5), taken by the page; review screen  |
| `video.liveness(guides)`                   | front  | `guides`; 60 s for all of them               |

`video-guides` holds two sets, each drawn from a seed and starting with
the face in an oval 0.40–0.55 wide, held 0.8 s. The same seed gives both
the same oval.

- `liveness-turns(seed)` — then a turn of the head by 20–30° to one side,
  then to the other, each held 0.5 s.
- `liveness-colors(seed)` — then flashes of 5 bright colours in that oval,
  0.3 s each.

If your KYC flow needs different settings (e.g., non-standard
document aspect), construct the `media-spec` manually instead of using
the helper — the helper is opinionated for the common case.
