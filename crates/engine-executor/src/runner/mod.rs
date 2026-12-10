//! Top-level policy execution. [`Executor`] owns the RUNTIME wasmtime
//! [`Engine`], deserializes a compiled `cwasm`, and drives ONE pure-reducer
//! round (`enclavid:policy/lifecycle.init`, then
//! `enclavid:policy/policy.handle`) through to a [`RunStatus`]. It carries no
//! Cranelift — codegen (fuse + `Component::new`) is engine-compiler's job;
//! this crate only ever `deserialize`s + runs.
//!
//! No replay, no intercept, no compaction. The executor
//!   1. calls `init`, in which the policy makes the round's prompts before
//!      anything of the session reaches it;
//!   2. builds the inbound WIT `event` from the caller-supplied
//!      [`Event`] (the runtime's mailbox);
//!   3. calls `handle(state, event)` exactly once;
//!   4. performs the returned `action`: `render` and `disclose` persist the
//!      prompt as [`SessionState::current_prompt`] and yield `AwaitingInput`;
//!      `finish` yields `Completed`. (The size covert channel both carry is
//!      closed where the bytes are observable, not here: `SetState`'s Covert
//!      vouch at the seal boundary, and `engine_rpc::Padded` on the api hop the
//!      supervisor frames at. This process is behind a socketpair inside the
//!      CVM, so nothing here is padded.)
//!
//! ## Consent is decided elsewhere (security-critical)
//!
//! The disclosure → consumer seal is not a policy host call, and it is not
//! this process's call either. The orchestrator derives what a round seals
//! from the prompt it rendered and the event it built — the same two values
//! this runner sees, held on the side that did not execute the policy. Nothing
//! about consent is reported from here; see `SessionChange`.

pub(crate) mod convert;
mod status;

use engine_types::composition::ModelImport;
use session_types::{Event, SessionState};
use wasmtime::component::types::ComponentFunc;
use wasmtime::component::{Component, Linker, Resource, ResourceAny, Val};
use wasmtime::{Config, Engine, Store, WasmFeatures};

use crate::Host_ as GeneratedHost;
use crate::Host_Pre as GeneratedHostPre;
use crate::embedded::{
    DisclosureFieldKeyRef, DisclosureFields, IconRef, Localized, LocalizedRef, undeclared_trap,
};
use crate::listener::SessionChange;
use crate::prompt::OnInitTokenRep;
use crate::round::Round;
use crate::state::{HostState, Phase, RunInputs};

pub use status::RunStatus;

/// Composition domain types — the plugin fusion input (`PluginInstance`)
/// and the embedded-import manifest (`EmbeddedImport` / `EmbeddedIface`)
/// — are pure data and live in the [`engine_types::composition`] leaf, so
/// the wasmtime-free halves of the fleet can name them. Re-exported here
/// so callers keep addressing them as `engine_executor::*`.
pub use engine_types::composition::{EmbeddedIface, EmbeddedImport, PluginInstance};

/// How much fuel one round gets unless the host says otherwise (the execution
/// worker's `round-fuel` setting). Each WASM instruction burns about one unit,
/// and a round that runs out traps and is answered as its policy's failure.
/// Paired with the round's memory max: memory stops allocation bombs, fuel
/// stops compute bombs and loops that never end. Generous because the policy
/// carries plugin work inline.
///
/// The host's to set because how long a round may compute is the service's
/// capacity, not a term of what a session discloses. The worker reads it once
/// at boot, so it cannot single out a session, and a policy learns it only by
/// running out, which ends the round.
pub const DEFAULT_ROUND_FUEL: u64 = 10_000_000_000;

/// Runs a compiled policy component against session state.
///
/// Owns the RUNTIME wasmtime [`Engine`] (`deserialize` + instantiate +
/// `handle`). A component is only instantiable on the engine it was
/// compiled on, so a cwasm compiled by a [`Compiler`](engine_compiler::Compiler)
/// on a matching `engine_config` deserializes here — the bridge across the
/// compile→execute seam (in-process the orchestrator holds one of each; the
/// cross-CVM split gives each worker its own engine).
pub struct Executor {
    engine: Engine,
}

/// A composition primed for repeated instantiation. Holds the bindgen
/// [`InstancePre`](wasmtime::component::InstancePre) wrapper (the Linker built +
/// type-checked ONCE — [`add_to_linker`] plus the slots the texts come through)
/// and the composition-wide embedded registry the run reads at the
/// action boundary. Built by [`Executor::prime`]; every [`Executor::run`] against
/// it only mints a fresh `Store` + `instantiate_async`, so the link/type-check
/// cost is paid once per composition, not once per round.
///
/// Under the per-round child-process model this is primed and run exactly once
/// per child; the split still eliminates the previous per-round relink and is the
/// exact shape a warm zygote reuses across many `instantiate_async` calls.
pub struct PrimedComposition {
    pre: GeneratedHostPre<HostState>,
    embedded: std::sync::Arc<crate::embedded::EmbeddedRegistry>,
    /// The type of the props' `get`, when the composition imports it: what
    /// each round reads its props into before the policy runs.
    props: Option<ComponentFunc>,
}

impl Executor {
    /// Build an executor with a fresh runtime engine — the execution-worker
    /// entry point.
    pub fn new() -> wasmtime::Result<Self> {
        Ok(Self {
            engine: Engine::new(&engine_config())?,
        })
    }

    /// Reconstruct a component from `cwasm` bytes in memory.
    ///
    /// TEST-ONLY in this tree — the shipped path is
    /// [`deserialize_component_file`](Self::deserialize_component_file), because a
    /// child MMAPs an inherited fd rather than receiving the bytes. The safety
    /// argument is that one's; see it.
    pub fn deserialize_component(&self, cwasm: &[u8]) -> wasmtime::Result<Component> {
        // SAFETY: see `deserialize_component_file`. Reached only from tests, which
        // feed bytes this workspace just compiled.
        unsafe { Component::deserialize(&self.engine, cwasm) }
    }

    /// Reconstruct a component by MMAP-ing a cwasm FILE (wasmtime
    /// `Component::deserialize_file`) instead of copying a byte slice. The mmap
    /// means the ~7 MiB never crosses the child hop as a copy, and several
    /// children mapping the same file share its read-only code pages.
    ///
    /// ## What makes the `unsafe` acceptable, and what it does not
    ///
    /// Not provenance. This used to read "the caller only feeds bytes it
    /// AEAD-opened under a TEE-only key", which is a claim about WHO the caller is
    /// — and nothing establishes it. The bytes arrive on the execute leg from a
    /// peer the listener accepts under `AcceptAny`: a genuine SNP guest, not
    /// identifiably api. No seal is opened on this side at all.
    ///
    /// What is true, in the order it applies:
    ///
    ///   * **Shape** — the supervisor refuses a bundle whose header is not a
    ///     wasmtime-serialized component before it ever becomes a file
    ///     (`engine_executor::admission`).
    ///   * **Stability** — the file is a write-sealed `memfd` the supervisor
    ///     created and no child can grow, shrink or write, so what is verified is
    ///     what stays mapped.
    ///   * **Version** — wasmtime embeds a compatibility fingerprint (version +
    ///     `Config` + target) and returns `Err` on a mismatch rather than
    ///     executing incompatible code.
    ///   * **Containment** — this runs in a disposable per-round child behind an
    ///     address-space boundary, an egress seccomp filter and a wall-clock
    ///     deadline, so undefined behaviour here reaches one round's plaintext and
    ///     no further.
    ///
    /// None of that verifies the body. A caller that can put bytes past the header
    /// check gets them deserialized, and the containment above is what bounds that
    /// — an accepted risk named where it is taken, not one argued away.
    pub fn deserialize_component_file(
        &self,
        path: impl AsRef<std::path::Path>,
    ) -> wasmtime::Result<Component> {
        // SAFETY: shape-checked at admission, mapped from a write-sealed memfd,
        // version-checked by wasmtime, and contained in a disposable child — see
        // the doc comment above, which says plainly what is NOT checked.
        unsafe { Component::deserialize_file(&self.engine, path) }
    }

    /// Build a [`PrimedComposition`] from an already-deserialized `component`:
    /// construct the host `Linker` for the imports fusion bubbled up and
    /// type-check it into a reusable `InstancePre`, ONCE. `embedded_imports` names
    /// the slots the components' texts come through
    /// (`enclavid-ext:<slot>/i18n@<version>`); `embedded` is the composition-wide
    /// registry those resolve against (and that [`run`](Self::run) reads at the
    /// action boundary).
    ///
    /// bindgen wires the host's types. Plugin↔policy interfaces are internal to
    /// the fused component, so the Linker never sees them. Added on top, each in
    /// the type the component declares: the slots, whose types are the
    /// components' own; the policy's disclosure fields; the icons, one function
    /// each from the host's own list; the props' `get`; and each slot's models,
    /// whose resources and functions the slot declares.
    pub fn prime(
        &self,
        component: &Component,
        embedded_imports: &[EmbeddedImport],
        embedded: std::sync::Arc<crate::embedded::EmbeddedRegistry>,
        models: &[ModelImport],
    ) -> wasmtime::Result<PrimedComposition> {
        let mut linker: Linker<HostState> = Linker::new(&self.engine);
        GeneratedHost::add_to_linker::<_, HasHost>(&mut linker, |s| s)?;
        crate::round::add_to_linker(&mut linker)?;
        register_slots(&mut linker, embedded_imports)?;
        register_disclosure_fields(&mut linker)?;
        register_icons(&mut linker)?;
        register_constants(&mut linker)?;
        let props = crate::props::declared(component, &self.engine);
        if props.is_some() {
            register_props(&mut linker)?;
        }
        crate::models::register_models(&mut linker, models)?;
        let pre = GeneratedHostPre::new(linker.instantiate_pre(component)?)?;
        Ok(PrimedComposition {
            pre,
            embedded,
            props,
        })
    }

    /// The consumer's props, `json`, read as the type the primed composition
    /// declares and written as WAVE — what every round of the session is then
    /// handed — or `None` when it declares none; or where they do not fit, and
    /// why. Nothing of the policy runs: the type is read off the component. See
    /// [`crate::props`].
    pub fn read_props(
        &self,
        primed: &PrimedComposition,
        json: &[u8],
    ) -> Result<Option<String>, engine_types::props::PropsRefusal> {
        crate::props::read(primed.props.as_ref(), json)
    }

    /// Drive one reducer round against a [`PrimedComposition`]. `session` carries
    /// the policy's opaque `state` blob, the `current_prompt` prompt from the
    /// previous round and the answers the session keeps; `event` is the inbound
    /// mailbox message the runtime built from the applicant's `/input`. `props`
    /// is the consumer's props as [`read_props`](Self::read_props) wrote them
    /// when the session was prepared, in WAVE, empty for a composition that
    /// declares none; they become that value before the policy runs (see
    /// [`crate::props`]). `inputs` carries the per-round `listener` +
    /// `media_store` (the composition-wide `embedded` already lives in
    /// `primed`).
    ///
    /// Returns the next [`RunStatus`] and the updated [`SessionState`] (new
    /// opaque `state`, new `current_prompt`, and the answers with the event's
    /// added). The `SessionListener` is
    /// fired exactly once, with the post-round state and, if the round
    /// finished, its decision — neither the round's disclosure nor its
    /// captures, both of which the orchestrator already holds. By then the
    /// round's `Store` is gone: see the call.
    pub async fn run(
        &self,
        primed: &PrimedComposition,
        session: SessionState,
        event: Event,
        props: &[u8],
        inputs: RunInputs,
    ) -> wasmtime::Result<(RunStatus, SessionState)> {
        let props = crate::props::value(primed.props.as_ref(), props)?;
        let embedded = primed.embedded.clone();
        let listener = inputs.listener;
        let media_store = inputs.media_store;
        let models = inputs.models;
        let media = inputs.media;
        let state_max = inputs.state_max_bytes;
        let resets = inputs.resets;

        // The answers the session keeps once this event's are added: what a
        // later round's `field-value` constructor finds.
        let answers = match &event {
            Event::Form(submission) => {
                session_types::with_answers(&session.answers, &submission.values)?
            }
            _ => session.answers.clone(),
        };

        // Instantiate the primed composition, call `init`, then `handle` ONCE.
        // The Linker (imports) was built + type-checked in `prime`; here we
        // only mint a fresh `Store` (the per-round `HostState`) and
        // instantiate against it. The round's time is read here, before any of
        // the component runs.
        let round = Round::starting_now();
        let mut store = Store::new(
            &self.engine,
            HostState::new(
                props,
                embedded.clone(),
                media_store,
                models,
                media,
                inputs.picture_bounds,
                round,
                resets,
                session.answers.clone(),
            ),
        );
        store.set_fuel(inputs.fuel)?;
        let bindings = primed.pre.instantiate_async(&mut store).await?;

        // `init` makes the round's prompts before anything of the session
        // reaches the policy: neither its state nor its event is minted yet.
        // It is lent the round's token, which goes when it returns.
        let token = store.data_mut().table.push(OnInitTokenRep)?;
        store.data_mut().phase = Phase::Init;
        bindings
            .enclavid_policy_lifecycle()
            .call_init(&mut store, Resource::new_borrow(token.rep()))
            .await?;
        store.data_mut().phase = Phase::Handle;
        store.data_mut().table.delete(token)?;

        // Mint the frame handles for this round. Nothing is staged for the
        // listener: the orchestrator sent these frames and keeps them.
        let wit_event = convert::event_to_wit(&mut store.data_mut().table, event)?;
        let (new_state, wit_action) = bindings
            .enclavid_policy_policy()
            .call_handle(&mut store, &session.state, &wit_event)
            .await?;

        // Data-minimization backstop: the policy's opaque blob must stay
        // under the state cap so raw media clips can't be smuggled into the
        // sealed mailbox. A breach traps the round. (The size covert channel
        // is closed separately by constant-size padding wherever the bytes are
        // observable — storage-client `SetState` at rest, `engine_rpc::Padded`
        // on the api hop.)
        if new_state.len() > state_max {
            return Err(wasmtime::Error::msg(format!(
                "policy returned a {}-byte state blob, over the {state_max}-byte state cap",
                new_state.len(),
            )));
        }

        // Perform the action and assemble the next session record.
        // The wait's number is api's to give (`SessionState::awaiting_seq`): it
        // numbers the round as it persists it, whatever this side puts here.
        let mut next_session = SessionState {
            state: new_state,
            current_prompt: None,
            answers,
            ..Default::default()
        };
        // A prompt and a consent screen each hold what they show resolved,
        // since they were made: their handles can't cross the engine→api seam,
        // and a copy of what they hold is all that does.
        let table = &store.data().table;
        let status = match wit_action {
            crate::enclavid::policy::types::Action::Render(prompt) => {
                RunStatus::AwaitingInput(table.get(&prompt)?.screen.clone())
            }
            crate::enclavid::policy::types::Action::Disclose(disclosure) => {
                RunStatus::AwaitingInput(table.get(&disclosure)?.0.clone())
            }
            crate::enclavid::policy::types::Action::Finish(decision) => {
                RunStatus::Completed(convert::decision_to_domain(decision))
            }
        };
        if let RunStatus::AwaitingInput(screen) = &status {
            next_session.current_prompt = Some(screen.prompt.clone());
            next_session.navigation = screen.navigation.clone();
        }

        // The commit is the one wait a round spends at its largest, and the
        // process is held to its memory by a kill, not a refusal. So everything
        // the commit does not need goes first: the store — every linear memory,
        // table and instance, the round's media — and the state it was handed.
        drop(store);
        drop(session);

        // Single listener fire for the round, carrying the post-round state and,
        // if the round finished, its decision — committed together, so a reply
        // lost after the commit leaves a session that reads as finished.
        //
        // The consent gate that used to sit here — accept + a consent
        // `current_prompt` ⇒ seal those exact fields — now runs in the
        // orchestrator instead, over its own copy of the same two values. It
        // could not stay in both places: this process runs the policy, so a
        // disclosure computed here is only ever as trustworthy as this process
        // is, and the orchestrator would have to re-derive it regardless.
        let decision = match &status {
            RunStatus::Completed(decision) => Some(*decision),
            RunStatus::AwaitingInput(_) => None,
        };
        listener
            .on_session_change(SessionChange {
                state: &next_session,
                decision,
            })
            .await?;

        Ok((status, next_session))
    }
}

/// Register the slots the components' texts come through, one per
/// [`EmbeddedImport`]: its `localized` takes a case of the slot's `key` and
/// resolves it STRICTLY against the one catalog of the slot — one slot's key
/// can never resolve to another's text — and mints it as a `localized-ref`.
/// Dynamic, because the `key` is the slot's: the compile held its cases to the
/// catalog. Instance names are unique (the fused composition imports each
/// once), so no double-registration.
fn register_slots(
    linker: &mut Linker<HostState>,
    imports: &[EmbeddedImport],
) -> wasmtime::Result<()> {
    use engine_types::compile::LOCALIZED;

    for imp in imports {
        let hash = imp.catalog_hash;
        match imp.iface {
            EmbeddedIface::I18n => linker.root().instance(&imp.instance_name)?.func_new_async(
                LOCALIZED,
                move |mut store, _ty, params, results| {
                    Box::new(async move {
                        let ([Val::Enum(case)], [result]) = (params, results) else {
                            return Err(wasmtime::Error::msg(
                                "a slot takes one case of its key and returns its text",
                            ));
                        };
                        let translations = store
                            .data()
                            .embedded
                            .localized
                            .resolve_strict(&hash, case)
                            .ok_or_else(|| undeclared_trap::<Localized>(case))?
                            .clone();
                        let text = engine_types::text::Localized { translations };
                        let minted = store.data_mut().table.push(LocalizedRef(text))?;
                        *result =
                            Val::Resource(ResourceAny::try_from_resource(minted, &mut store)?);
                        Ok(())
                    })
                },
            )?,
        }
    }
    Ok(())
}

/// Register the policy's disclosure fields, at the version the host serves —
/// which the linker serves to an import at a compatible version as well: its
/// `disclosure-field` takes a case of the policy's `key` and mints the field of
/// that name, from the composition's one list, the policy's. Dynamic, because
/// the `key` is the policy's: the compile held its cases to the list.
fn register_disclosure_fields(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
    use engine_types::compile::{DISCLOSURE_FIELD, POLICY_DISCLOSURE_FIELDS};

    linker
        .root()
        .instance(POLICY_DISCLOSURE_FIELDS)?
        .func_new_async(DISCLOSURE_FIELD, |mut store, _ty, params, results| {
            Box::new(async move {
                let ([Val::Enum(case)], [result]) = (params, results) else {
                    return Err(wasmtime::Error::msg(
                        "`disclosure-field` takes one case of its key and returns its field",
                    ));
                };
                let key = store
                    .data()
                    .embedded
                    .disclosure_fields
                    .resolve_first_match(case)
                    .ok_or_else(|| undeclared_trap::<DisclosureFields>(case))?
                    .clone();
                let minted = store.data_mut().table.push(DisclosureFieldKeyRef(key))?;
                *result = Val::Resource(ResourceAny::try_from_resource(minted, &mut store)?);
                Ok(())
            })
        })
}

/// Register the icons, one function each, at the version the host serves —
/// which the linker serves to an import at a compatible version as well, of
/// whichever of them it names. Each mints the `icon-ref` of its own icon.
fn register_icons(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
    use engine_types::icons::{INTERFACE, NAMES};
    let mut root = linker.root();
    let mut icons = root.instance(INTERFACE)?;
    for name in NAMES {
        icons.func_wrap_async(name, move |mut store, (): ()| {
            Box::new(async move {
                let icon: Resource<IconRef> =
                    store.data_mut().table.push(IconRef(name.to_owned()))?;
                Ok((icon,))
            })
        })?;
    }
    Ok(())
}

/// Serve `enclavid:host-capture/constants` for the earlier lines of
/// host-capture too: functions alone, the same in each, so a plugin built
/// against an earlier line — face-detect reads the guides' ovals by it — runs
/// without being built again. The current line's is the bindgen world's.
fn register_constants(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
    for interface in engine_types::compile::EARLIER_CONSTANTS {
        linker
            .root()
            .instance(interface)?
            .func_wrap("oval-aspect", |_store, (): ()| {
                Ok((crate::limits::GUIDE_OVAL_ASPECT,))
            })?;
    }
    Ok(())
}

/// Register the props' `get`, which returns the value the round read its props
/// into. Dynamic, because the type is the policy's: the Linker takes whatever
/// type the component declares, and wasmtime checks the value against it on the
/// way out. Registered at [`crate::props::INTERFACE`]'s own version, which the
/// linker serves to a semver-compatible import as well.
fn register_props(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
    linker
        .root()
        .instance(crate::props::INTERFACE)?
        .func_new_async(crate::props::FUNCTION, |store, _ty, _params, results| {
            let props = store.data().props.clone();
            Box::new(async move {
                let [result] = results else {
                    return Err(wasmtime::Error::msg("`get` returns the props"));
                };
                // `run` builds the props whenever the composition imports `get`.
                *result =
                    props.ok_or_else(|| wasmtime::Error::msg("the round has no props built"))?;
                Ok(())
            })
        })
}

/// Marker type bridging bindgen's `HasData` to `&mut HostState`. Host
/// traits are implemented directly on `HostState`, so the Data<'a> is
/// just a mutable reborrow.
struct HasHost;

impl wasmtime::component::HasData for HasHost {
    type Data<'a> = &'a mut HostState;
}

/// The wasm proposals a component may use: engine-compiler's
/// `WASM_FEATURES`, mirrored as `engine_config` is.
const WASM_FEATURES: WasmFeatures = WasmFeatures::WASM2
    .difference(WasmFeatures::GC_TYPES)
    .union(WasmFeatures::MULTI_MEMORY)
    .union(WasmFeatures::RELAXED_SIMD)
    .union(WasmFeatures::TAIL_CALL)
    .union(WasmFeatures::EXTENDED_CONST)
    .union(WasmFeatures::MEMORY64)
    .union(WasmFeatures::COMPONENT_MODEL);

/// The wasmtime [`Config`] this executor builds its runtime [`Engine`] from.
/// It MUST match engine-compiler's `engine_config` verbatim: `consume_fuel`
/// compiles fuel checks INTO the code, so a mismatch would make a
/// compiler-produced `cwasm` fail this engine's compatibility-header check.
/// Duplicated (not shared) because the two crates live in separate CVMs and
/// cannot share a wasmtime-bearing dependency without one pulling the
/// other's toolchain.
fn engine_config() -> Config {
    let mut config = Config::new();
    config.wasm_features(WasmFeatures::all(), false);
    config.wasm_features(WASM_FEATURES, true);
    config.consume_fuel(true);
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Garbage bytes are rejected, not interpreted — wasmtime's header
    /// check turns a toolchain skew / host tamper into a clean `Err`
    /// (which the cache treats as a miss), never undefined behaviour.
    /// (The full compile→serialize→deserialize round-trip is exercised by
    /// the `TestRunner` in this crate's `happy_path` integration test, which
    /// holds both a `Compiler` and an `Executor`.)
    /// The engine takes the proposals listed, the compiler's.
    #[test]
    fn the_engine_takes_the_compilers_proposals() {
        assert_eq!(WASM_FEATURES, engine_compiler::WASM_FEATURES);
        let engine = Engine::new(&engine_config()).unwrap();
        assert_eq!(engine.get_wasm_features(), WASM_FEATURES);
    }

    #[test]
    fn deserialize_rejects_non_cwasm() {
        let executor = Executor::new().unwrap();
        assert!(
            executor
                .deserialize_component(b"definitely not cwasm")
                .is_err()
        );
        assert!(executor.deserialize_component(&[]).is_err());
    }

    /// A policy importing `imports` and exporting the policy interface, beside
    /// the props package `props` — the version it is written at, and its
    /// interface's body — compiled by the fleet's compile and primed here.
    fn primed(imports: &str, props: (&str, &str)) -> (Executor, PrimedComposition) {
        primed_beside(imports, props, "")
    }

    /// [`primed`], with the WIT of `packages` declared beside the props. The
    /// props' package declares the policy's disclosure fields as well, one of
    /// them, which the policy lists.
    fn primed_beside(
        imports: &str,
        props: (&str, &str),
        packages: &str,
    ) -> (Executor, PrimedComposition) {
        use wasm_encoder::{ComponentSection, CustomSection};
        use wit_component::{
            ComponentEncoder, StringEncoding, dummy_module, embed_component_metadata,
        };
        use wit_parser::{ManglingAndAbi, Resolve};

        let mut resolve = Resolve::default();
        // A package each, after those it uses: WASI 0.2.12 as the registry
        // publishes it, which the host serves from wasmtime-wasi, then the
        // repository's own.
        for package in [
            "tests/wit/wasi/io.wit",
            "tests/wit/wasi/clocks.wit",
            "tests/wit/wasi/random.wit",
            "tests/wit/wasi/filesystem.wit",
            "tests/wit/wasi/sockets.wit",
            "tests/wit/wasi/cli.wit",
            "../../wit/host",
            "../../wit/host-session",
            "../../wit/host-icons",
            "../../wit/host-prompt",
            "../../wit/host-capture",
            "../../wit/host-disclosure",
            "../../wit/host-form",
            "../../wit/policy",
        ] {
            resolve
                .push_path(format!("{}/{package}", env!("CARGO_MANIFEST_DIR")))
                .expect("the repository's WIT parses");
        }
        let (version, body) = props;
        let wit = format!(
            "package test:host-served;
             world policy {{
                 {imports}
                 export enclavid:policy/lifecycle@0.2.0;
                 export enclavid:policy/policy@0.2.0;
             }}
             package enclavid-ext:policy@{version} {{
                 interface props {{ {body} }}
                 interface disclosure-fields {{
                     use enclavid:host/refs@0.1.0.{{disclosure-field-key-ref}};
                     enum key {{ full-name }}
                     disclosure-field: func(key: key) -> disclosure-field-key-ref;
                 }}
             }}
             {packages}"
        );
        let package = resolve
            .push_str("policy.wit", &wit)
            .expect("the WIT parses");
        let world = resolve
            .select_world(&[package], Some("policy"))
            .expect("the world");
        let mut module = dummy_module(&resolve, world, ManglingAndAbi::Standard32);
        embed_component_metadata(&mut module, &resolve, world, StringEncoding::UTF8)
            .expect("the metadata");
        let mut bytes = ComponentEncoder::default()
            .module(&module)
            .expect("the module")
            .validate(true)
            .encode()
            .expect("the component");
        CustomSection {
            name: enclavid_embedded::SECTION_DISCLOSURE_FIELDS.into(),
            data: br#"["full-name"]"#.as_slice().into(),
        }
        .append_to_component(&mut bytes);

        let compiler = engine_compiler::Compiler::new().expect("a compiler");
        let parts = compiler
            .compile_to_parts(bytes, Vec::new(), Vec::new())
            .expect("the compile takes every host interface as served");
        let executor = Executor::new().expect("an executor");
        let component = executor
            .deserialize_component(&parts.cwasm)
            .expect("it loads");
        let mut registry = crate::embedded::EmbeddedRegistry::builder();
        for (hash, decls) in parts.catalogs {
            registry.add_component(hash, decls);
        }
        let primed = executor
            .prime(
                &component,
                &parts.embedded_imports,
                std::sync::Arc::new(registry.build().expect("the texts read")),
                &parts.models,
            )
            .expect("the linker serves every host interface");
        (executor, primed)
    }

    const FLAG: &str = "record props { flag: bool } get: func() -> props;";

    /// The icons the host serves are the functions `wit/host-icons` publishes,
    /// at the version it publishes them.
    #[test]
    fn the_icons_are_the_ones_the_wit_declares() {
        use engine_types::icons::{INTERFACE, NAMES};
        use wit_parser::Resolve;

        let mut resolve = Resolve::default();
        resolve
            .push_path(format!("{}/../../wit/host", env!("CARGO_MANIFEST_DIR")))
            .expect("the repository's WIT parses");
        let (package, _) = resolve
            .push_path(format!(
                "{}/../../wit/host-icons",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the repository's WIT parses");
        let icons = resolve.packages[package].interfaces["icons"];
        assert_eq!(
            resolve.id_of(icons).as_deref(),
            Some(INTERFACE),
            "the version the host serves is the one published",
        );
        let mut published: Vec<&str> = resolve.interfaces[icons]
            .functions
            .keys()
            .map(String::as_str)
            .collect();
        let mut served = NAMES.to_vec();
        published.sort_unstable();
        served.sort_unstable();
        assert_eq!(published, served);
    }

    /// The compile refuses a composition that, fused, imports anything outside
    /// [`HOST_INTERFACES`](engine_types::compile::HOST_INTERFACES) that needs
    /// serving — so every name there must be one this linker serves. A policy
    /// importing all of them compiles AND primes; were a name to stop being
    /// served here, the compile would let through compositions no round runs.
    #[test]
    fn the_host_serves_every_interface_the_compile_counts_as_its() {
        use engine_types::compile::{EARLIER_CONSTANTS, HOST_INTERFACES};

        let imports: String = HOST_INTERFACES
            .iter()
            .map(|name| format!("import {name};"))
            .collect();
        // The constants of host-capture's earlier lines, whose WIT the
        // repository no longer holds: each as its line published it.
        let earlier: String = EARLIER_CONSTANTS
            .iter()
            .map(|name| {
                let (package, interface) = name.split_once('/').expect("a package and more");
                let (_, version) = interface.split_once('@').expect("a version");
                format!(
                    "package {package}@{version} {{
                         interface constants {{ oval-aspect: func() -> f32; }}
                     }}"
                )
            })
            .collect();
        // The props' interface is the policy's to write; this one holds a record.
        let (executor, primed) = primed_beside(&imports, ("0.1.0", FLAG), &earlier);
        assert_eq!(
            executor.read_props(&primed, br#"{"flag": true}"#),
            Ok(Some("{flag: true}".into()))
        );
    }

    /// The props' interface imported at a semver-compatible version, which the
    /// compile admits, is found, served and read like its own.
    #[test]
    fn props_at_a_compatible_version_are_served() {
        let (executor, primed) = primed("import enclavid-ext:policy/props@0.1.7;", ("0.1.7", FLAG));
        assert_eq!(
            executor.read_props(&primed, br#"{"flag": false}"#),
            Ok(Some("{flag: false}".into()))
        );
    }

    /// The icons imported at a later compatible version, naming only icons the
    /// host has, compile and are served from the version the host registers
    /// them at.
    #[test]
    fn icons_at_a_compatible_version_are_served() {
        primed_beside(
            "import enclavid:host-icons/icons@0.1.7;",
            ("0.1.0", FLAG),
            "package enclavid:host-icons@0.1.7 {
                 interface icons {
                     use enclavid:host/refs@0.1.0.{icon-ref};
                     passport: func() -> icon-ref;
                     selfie: func() -> icon-ref;
                 }
             }",
        );
    }
}
