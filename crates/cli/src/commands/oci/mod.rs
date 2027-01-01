//! `enclavid oci ...` — registry operations on Enclavid artifacts.
//!
//! Role-agnostic by design: a policy and a plugin are the same kind of
//! thing on the wire — a wasm component shipped as a single encrypted
//! `application/wasm` OCI layer, sealed to the keys `keygen` makes or to the
//! open key, integrity-pinned by digest (the TEE re-verifies the layer digest
//! on pull). So push/pull live here, once, rather than duplicated per role. The
//! role-specific authoring (`embed` / `validate`, where `policy` carries the
//! disclosure-fields section and `plugin` does not) stays under `policy` /
//! `plugin`.
//!
//! Registry-agnostic: works against any OCI registry; credentials come
//! from the standard docker config chain (see `registry_auth.rs`).

pub mod keygen;
pub mod open;
pub mod push;
