//! `engine-executor` — the EXECUTE half of the engine fleet.
//!
//! Deserialize a compiled `cwasm`, instantiate it, and drive ONE
//! pure-reducer round of `enclavid:policy/policy.handle(state, event) ->
//! (state, action)` through the bindgen host world. [`Executor`] owns the
//! runtime wasmtime `Engine`; it runs the UNTRUSTED policy wasm and carries
//! NO Cranelift — codegen lives in `engine-compiler`, and a serialized
//! `cwasm` is the only input crossing in. The engine owns the mailbox
//! (builds the inbound `event` from `/input`), persistence (threads the
//! opaque `state` blob), and effects (renders prompts). What a round
//! DISCLOSES it neither decides nor reports — see `listener`. No intercept /
//! replay / compaction.
//!
//! ```text
//! runner/      ← Executor + RunStatus; WIT⇄domain conversions +
//!                media validation
//! prompt, form, disclosure ← what a policy shows: the prompts `init` makes,
//!                the answers forms get, the consent screen `handle` makes
//! embedded/    ← `enclavid:embedded/*` ref registry (EmbeddedRegistry) +
//!                the ref resource reps. Section parsing / hashing is in
//!                engine-compiler.
//!   ↓ uses
//! state/       ← Store<T> data layer (HostState, RunInputs)
//! props        ← the consumer's props as the type the policy declares
//! round        ← the WASI a round is served: its own time and randomness, and
//!                the empty rest toolchains' runtimes import
//! listener     ← outbound contract (SessionListener trait, SessionChange);
//!                fired once per round, carrying the state and, on the
//!                round that finishes, the decision
//! limits, sanitize  ← leaf utilities
//! admission    ← what the supervisor's L1 may admit, and what a slot costs
//! ```

pub mod admission;
mod embedded;
pub mod limits;

/// This runtime's cwasm ABI identifier — the `compat_token` the execution-worker
/// returns to the orchestrator on an L1 miss (`RunOutcome::CacheMiss`) so the
/// orchestrator keys L2 (and, later, routes compiles) by it. A cwasm is portable only across
/// runtimes sharing `(wasmtime version + engine_config + target)`.
///
/// The wasmtime half is derived AUTOMATICALLY from wasmtime's own major version
/// via [`ModuleVersionStrategy::WasmtimeVersion`](wasmtime::ModuleVersionStrategy) —
/// the SAME string wasmtime embeds in every serialized cwasm and checks on
/// `deserialize`, so it tracks the exact ABI boundary and needs no manual bump.
/// (We can't use `Engine::precompile_compatibility_hash`, which folds in the full
/// `Config` too, because it is `cfg(cranelift)` and this engine is runtime-only.)
/// The `-cm-fuel` suffix marks our fixed `engine_config` (component-model +
/// consume-fuel); bump it by hand only if `engine_config` ever changes without a
/// wasmtime major bump.
pub fn compat_token() -> String {
    format!(
        "wt{}-cm-fuel",
        wasmtime::ModuleVersionStrategy::WasmtimeVersion.as_str()
    )
}
mod disclosure;
mod form;
mod image;
mod listener;
mod media;
mod media_store;
mod models;
mod prompt;
mod props;
mod round;
mod runner;
mod sanitize;
mod state;
mod tensors;

pub use embedded::{
    CatalogUnreadable, ComponentDecls, DisclosureFields, DisclosureFieldsStore, EmbeddedRegistry,
    EmbeddedRegistryBuilder, Localized, LocalizedStore, RefKind, RefStore, Translation,
};
pub use engine_types::composition::ModelImport;
pub use engine_types::picture::PictureBounds;
pub use image::{DecoderFailed, MediaStarter};
pub use listener::{SessionChange, SessionListener};
pub use media_store::MediaStore;
pub use models::ModelStarter;
pub use runner::{
    DEFAULT_ROUND_FUEL, EmbeddedIface, EmbeddedImport, Executor, PluginInstance, PrimedComposition,
    RunStatus,
};
/// Re-exported for the api crate so it can apply the same
/// control/BIDI/zero-width/Unicode-tag stripping to manifest
/// translation values at resolve time (lazy validation strategy —
/// see `runner::load_manifest` docs).
pub use sanitize::sanitize_text_value;
pub use session_types::{
    Action, Decision, Event, MediaResult, Prompt, SessionMetadata, SessionState,
};
pub use state::RunInputs;
/// Re-exports for API callers so they can implement `SessionListener` and
/// build futures with the right error type without depending on
/// wasmtime directly. `RunError` is `anyhow::Error` under the hood.
pub use wasmtime::{Error as RunError, Result as RunResult};
// Re-exported so callers (api crate) can hold compiled components in
// their session caches without taking a direct wasmtime dependency.
pub use wasmtime::component::Component;

#[cfg(test)]
mod compat_tests {
    /// The token is DERIVED from wasmtime's own major version (not hardcoded), so
    /// a wasmtime bump moves it automatically — proving the derivation without
    /// pinning a version number this test would have to chase.
    #[test]
    fn compat_token_is_derived_from_wasmtime_version() {
        let major = wasmtime::ModuleVersionStrategy::WasmtimeVersion.as_str();
        assert!(
            !major.is_empty(),
            "wasmtime major version should be non-empty"
        );
        assert_eq!(super::compat_token(), format!("wt{major}-cm-fuel"));
    }
}

wasmtime::component::bindgen!({
    inline: r#"
        package enclavid:engine@0.1.0;

        world host {
            import enclavid:host/refs@0.1.0;
            import enclavid:host/media@0.1.0;
            import enclavid:host/tensors@0.1.0;
            import enclavid:host-session/session@0.1.0;
            import enclavid:host-prompt/prompt@0.1.0;
            import enclavid:host-capture/capture@0.2.0;
            import enclavid:host-capture/constants@0.2.0;
            import enclavid:host-form/form@0.1.0;
            import enclavid:host-form/text-input@0.1.0;
            import enclavid:host-form/textarea@0.1.0;
            import enclavid:host-form/email-input@0.1.0;
            import enclavid:host-form/phone-input@0.1.0;
            import enclavid:host-form/number-input@0.1.0;
            import enclavid:host-form/date-picker@0.1.0;
            import enclavid:host-form/checkbox@0.1.0;
            import enclavid:host-form/radio-group@0.1.0;
            import enclavid:host-form/checkbox-group@0.1.0;
            import enclavid:host-form/dropdown@0.1.0;
            import enclavid:host-disclosure/disclosure@0.2.0;
            import enclavid:host-disclosure/values@0.2.0;
            export enclavid:policy/lifecycle@0.2.0;
            export enclavid:policy/policy@0.2.0;
        }
    "#,
    // WASI is not in this world: it is linked from wasmtime-wasi's own
    // bindings, see `round`. Nor are the icons, served at whatever version a
    // component imports them: see `runner::register_icons`. Nor the constants
    // of host-capture's earlier lines: see `runner::register_constants`. Nor
    // the slots' texts and the policy's disclosure fields, whose types are the
    // components' own: see `runner::register_slots` and
    // `runner::register_disclosure_fields`.
    path: [
        "../../wit/host",
        "../../wit/host-session",
        "../../wit/host-prompt",
        "../../wit/host-capture",
        "../../wit/host-disclosure",
        "../../wit/host-form",
        "../../wit/policy",
    ],
    imports: { default: async | trappable },
    exports: { default: async },
    // The refs are host-owned resources; back each with the rep that carries
    // its RESOLVED data (see `embedded::store`), so the action-boundary deref
    // in `runner::convert` is self-contained.
    // `photo` and `video` are likewise host-owned — each rep holds one stored
    // capture's bytes + content hash (see `media`), a Rust type of its own so
    // one cannot be served as the other; the runtime mints a handle per
    // capture into `event::media`. Their pictures' `image`s reach the process
    // the capture is decoded in (see `image`).
    with: {
        "enclavid:host/refs.localized-ref": crate::embedded::LocalizedRef,
        "enclavid:host/refs.icon-ref": crate::embedded::IconRef,
        "enclavid:host/refs.disclosure-field-key-ref": crate::embedded::DisclosureFieldKeyRef,
        "enclavid:host/refs.disclosure-field-value-ref": crate::embedded::DisclosureFieldValueRef,
        "enclavid:host/media.photo": crate::media::PhotoRep,
        "enclavid:host/media.video": crate::media::VideoRep,
        "enclavid:host/media.image": crate::image::ImageRep,
        // A prompt, a field, an answer and a consent screen each hold what
        // they show resolved, as the refs do, so a rendered one needs no
        // handle read again.
        "enclavid:host-prompt/prompt.on-init-token": crate::prompt::OnInitTokenRep,
        "enclavid:host-prompt/prompt.prompt": crate::prompt::PromptRep,
        "enclavid:host-prompt/prompt.field-value": crate::prompt::FieldValueRep,
        "enclavid:host-prompt/prompt.field-error": crate::prompt::FieldErrorRep,
        "enclavid:host-form/form.field": crate::form::FieldRep,
        "enclavid:host-disclosure/disclosure.disclosure": crate::disclosure::DisclosureRep,
        // A model's tensors, each element type a resource and a Rust type of
        // its own (`tensors`): one served for another would be one type.
        "enclavid:host/tensors.tensor-f32": crate::tensors::TensorF32,
        "enclavid:host/tensors.tensor-f64": crate::tensors::TensorF64,
        "enclavid:host/tensors.tensor-f16": crate::tensors::TensorF16,
        "enclavid:host/tensors.tensor-bf16": crate::tensors::TensorBf16,
        "enclavid:host/tensors.tensor-i8": crate::tensors::TensorI8,
        "enclavid:host/tensors.tensor-u8": crate::tensors::TensorU8,
        "enclavid:host/tensors.tensor-i16": crate::tensors::TensorI16,
        "enclavid:host/tensors.tensor-u16": crate::tensors::TensorU16,
        "enclavid:host/tensors.tensor-i32": crate::tensors::TensorI32,
        "enclavid:host/tensors.tensor-u32": crate::tensors::TensorU32,
        "enclavid:host/tensors.tensor-i64": crate::tensors::TensorI64,
        "enclavid:host/tensors.tensor-u64": crate::tensors::TensorU64,
    },
});
