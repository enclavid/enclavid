//! Single-store fusion of a policy with its plugins via `wac-graph`, and what
//! a fused composition is held to before it is compiled.
//!
//! [`fuse`] wires each import that names a plugin's interface to the plugin
//! that exports it, and nothing more. The host's own interfaces are never
//! wired to a plugin: they bubble up, and the host serves them. Among them
//! are the slots, `enclavid-ext:<slot>/i18n`: each component's texts come
//! through a slot of its own name, so ANY fusion keeps every component's
//! texts apart without knowing about them — this one, or one a consumer ran
//! with plain `wac` before pinning what it made — and makes one import of
//! every component's that imports the same slot, which the host serves from
//! the slot's one catalog.
//!
//! The result is ONE component (one wasmtime `Store` at run time, so
//! cross-component WIT resources are native handles).

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use enclavid_embedded::{EXTENSIONS, POLICY_SLOT};
use wac_graph::types::{DefinedType, ItemKind, Package, ResourceId, Type, Types, ValueType};
use wac_graph::{
    CompositionGraph, EncodeError, EncodeOptions, InstantiationArgumentError, NodeId, PackageId,
};
use wasmtime_environ::component::alternate_lookup_key;

use engine_types::compile::{
    Artifact, CompileFault, EXTENSIONS_VERSION, HOST_INTERFACES, MODELS, POLICY_EXPORT, TEXTS,
};
use engine_types::composition::{
    EmbeddedIface, EmbeddedImport, ModelFile, ModelImport, ModelLayer, PluginInstance,
};

use crate::decls::EmbeddedCatalog;
use crate::{disclosure_fields, icons, models, props, texts};

/// The interface the refs the host mints belong to.
const HOST_REFS: &str = "enclavid:host/refs@0.1.0";

/// Package label for the policy in the composition graph. Only a
/// registration key (its uniqueness against the plugin labels is all
/// that matters) — wac matches by interface name, not this label.
const POLICY_PACKAGE: &str = "enclavid:composed-policy";

/// Fuse `policy_wasm` with `plugins` into one component's bytes.
///
/// Takes the components whole: the graph keeps them as they are rather than
/// a copy, and they are gone once the fused bytes are made, so a composition
/// is held twice at most here — its components and the component they become.
///
/// Fails loud if a component's bytes aren't a component, if two plugins
/// export an interface a component imports, or if a wac graph operation
/// fails (e.g. a type mismatch on a functional wiring). Where the failure is
/// the composition's, the error carries the [`CompileFault`] saying which.
pub(crate) fn fuse(
    policy_wasm: Vec<u8>,
    plugins: Vec<PluginInstance>,
) -> wasmtime::Result<Vec<u8>> {
    let mut graph = CompositionGraph::new();

    let policy_id = register(&mut graph, POLICY_PACKAGE, policy_wasm, Artifact::Policy)?;
    let mut plugin_ids: Vec<PackageId> = Vec::with_capacity(plugins.len());
    for (i, plugin) in plugins.into_iter().enumerate() {
        // Registered under its place in the composition, as a package's label
        // is spelled: the reference is the session's name for it, not a
        // package's.
        let artifact = Artifact::Plugin(plugin.reference);
        let id = register(
            &mut graph,
            &format!("enclavid:plugin-{i}"),
            plugin.wasm,
            artifact.clone(),
        )?;
        reject_reserved_exports(&graph, id, artifact)?;
        plugin_ids.push(id);
    }

    let policy_inst = graph.instantiate(policy_id);
    let plugin_insts: Vec<(NodeId, PackageId)> = plugin_ids
        .iter()
        .map(|id| (graph.instantiate(*id), *id))
        .collect();

    // Functional wiring: satisfy each import that names a PLUGIN interface
    // with the plugin that exports it — for the POLICY and for every PLUGIN,
    // since a plugin may import another's functions. Host-reserved imports
    // (`is_host_reserved`) are deliberately excluded — served by the host
    // `Linker`, never a plugin — so they bubble up as composite imports
    // (covers `enclavid:host/*` and every slot's `enclavid-ext:<slot>/*`).
    // Any other unmatched import bubbles up too.
    let consumers: Vec<(NodeId, PackageId)> = std::iter::once((policy_inst, policy_id))
        .chain(plugin_insts.iter().copied())
        .collect();
    for (consumer_inst, consumer_id) in consumers {
        let fn_imports: Vec<String> = graph.types()[graph[consumer_id].ty()]
            .imports
            .iter()
            .filter(|(name, _)| !is_host_reserved(name))
            .map(|(name, _)| name.clone())
            .collect();
        for import_name in fn_imports {
            // The exporting plugin (never the consumer itself): one, since a
            // second would be a choice the pins do not make.
            let mut sources = plugin_insts.iter().filter_map(|(inst, id)| {
                (*id != consumer_id
                    && graph.types()[graph[*id].ty()]
                        .exports
                        .contains_key(&import_name))
                .then_some(*inst)
            });
            let source = sources.next();
            if sources.next().is_some() {
                return Err(wasmtime::Error::msg(format!(
                    "more than one plugin exports `{import_name}`"
                ))
                .context(CompileFault::about(
                    &import_name,
                    CompileFault::ExportedTwice,
                )));
            }
            if let Some(inst) = source {
                let export = graph
                    .alias_instance_export(inst, &import_name)
                    .map_err(|e| {
                        wasmtime::Error::msg(format!("wac: alias export `{import_name}`: {e}"))
                    })?;
                graph
                    .set_instantiation_argument(consumer_inst, &import_name, export)
                    .map_err(|e| wiring(&import_name, e))?;
            }
        }
    }

    // Re-export the policy's exports as the fused component's exports.
    let policy_exports: Vec<String> = graph.types()[graph[policy_id].ty()]
        .exports
        .keys()
        .cloned()
        .collect();
    for name in policy_exports {
        let export = graph
            .alias_instance_export(policy_inst, &name)
            .map_err(|e| wasmtime::Error::msg(format!("wac: alias policy export `{name}`: {e}")))?;
        graph
            .export(export, &name)
            .map_err(|e| wasmtime::Error::msg(format!("wac: export `{name}`: {e}")))?;
    }

    graph.encode(EncodeOptions::default()).map_err(encoding)
}

/// A wiring error as the compile answers it: a plugin's export that is not of
/// the type the import names is the composition's, and refuses it.
fn wiring(import_name: &str, e: InstantiationArgumentError) -> wasmtime::Error {
    let mismatched = matches!(e, InstantiationArgumentError::ArgumentTypeMismatch { .. });
    let e = wasmtime::Error::msg(format!("wac: wire import `{import_name}`: {e}"));
    if mismatched {
        e.context(CompileFault::about(import_name, CompileFault::Mismatched))
    } else {
        e
    }
}

/// An encoding error as the compile answers it. Each is the composition's: two
/// components importing one interface as different types, or a fused component
/// that does not validate.
fn encoding(e: EncodeError) -> wasmtime::Error {
    let fault = match &e {
        EncodeError::ImportTypeMergeConflict { import, .. } => {
            CompileFault::about(import, CompileFault::Mismatched)
        }
        EncodeError::ImplicitImportConflict { name, .. } => {
            CompileFault::about(name, CompileFault::Mismatched)
        }
        _ => CompileFault::Invalid,
    };
    wasmtime::Error::msg(format!("wac: encode fused component: {e}")).context(fault)
}

/// The catalog each slot of a composition is served from: the one catalog,
/// of every artifact at every depth, that names the slot. Refused, as the
/// [`CompileFault::CatalogInvalid`] of the artifact that holds it: a second
/// catalog of a slot, unless it is the same bytes as the first; the policy's
/// slot, or a list of disclosure fields, in a plugin; and a second list of
/// disclosure fields, so that the composition's fields are one list, which the
/// consent screen counts. What the policy's artifact holds is the consumer's,
/// a fusion of its own included, so any of its catalogs may be the policy's.
pub(crate) fn slots(
    artifacts: &[(Artifact, Vec<EmbeddedCatalog>)],
) -> wasmtime::Result<HashMap<&str, (&Artifact, &EmbeddedCatalog)>> {
    let refused = |artifact: &Artifact, why: String| {
        wasmtime::Error::msg(why).context(CompileFault::CatalogInvalid(artifact.clone()))
    };
    let mut slots = HashMap::new();
    let mut listed = false;
    for (artifact, catalogs) in artifacts {
        let a_plugin = *artifact != Artifact::Policy;
        for catalog in catalogs {
            let lists_fields = !catalog.decls.disclosure_fields.is_empty();
            if a_plugin && catalog.slot.as_deref() == Some(POLICY_SLOT) {
                return Err(refused(
                    artifact,
                    format!("a plugin's catalog names the slot `{POLICY_SLOT}`"),
                ));
            }
            if a_plugin && lists_fields {
                return Err(refused(
                    artifact,
                    "a plugin's catalog lists disclosure fields".into(),
                ));
            }
            if lists_fields && std::mem::replace(&mut listed, true) {
                return Err(refused(
                    artifact,
                    "a second list of disclosure fields".into(),
                ));
            }
            let Some(slot) = &catalog.slot else {
                continue;
            };
            match slots.entry(slot.as_str()) {
                Entry::Vacant(entry) => {
                    entry.insert((artifact, catalog));
                }
                Entry::Occupied(first) if first.get().1.hash == catalog.hash => {}
                Entry::Occupied(_) => {
                    return Err(refused(
                        artifact,
                        format!("a second catalog names the slot `{slot}`"),
                    ));
                }
            }
        }
    }
    Ok(slots)
}

/// What a fused composition is held to beside the host's own interfaces.
pub(crate) struct Declared<'a> {
    /// The catalog each slot is served from, with the artifact that holds it.
    pub slots: HashMap<&'a str, (&'a Artifact, &'a EmbeddedCatalog)>,
    /// The disclosure fields its catalogs declare.
    pub disclosure_fields: HashSet<&'a str>,
    /// The artifact each slot's models are served from, with its model files:
    /// the one that imports them ([`models::owners`]).
    pub models: HashMap<String, (&'a Artifact, &'a [ModelLayer])>,
    /// Every artifact's model files.
    pub model_layers: Vec<(&'a Artifact, &'a [ModelLayer])>,
}

/// A fused composition as the host serves it: the package, the slots its
/// texts come through, and its models with the files they are.
pub(crate) struct Served {
    pub package: Package,
    pub embedded_imports: Vec<EmbeddedImport>,
    pub models: Vec<ModelImport>,
    pub files: Vec<ModelFile>,
}

/// The fused composition and the slots its host `Linker` registers, refused if
/// it still imports an interface nothing serves: neither the host
/// ([`HOST_INTERFACES`], matched as wasmtime's linker matches a name, and the
/// texts of a slot `declared` has a catalog of, at the version the host serves
/// them) nor — an interface of types alone, its resources all another's — one
/// that needs nothing served. No round of such a composition could run: the
/// execution-worker's linker refuses it before one does. Refused as well: a
/// second import of one of the host's interfaces, or of a slot's texts, at
/// another version on its semver track; and, once all else holds, a
/// composition that does not export [`POLICY_EXPORT`], matched as wasmtime
/// looks an export up, which every round calls.
///
/// Read as a wac package, which validates everything but the function bodies,
/// and kept as one, so the bytes are compiled from where they are. What it
/// declares in a shape the host cannot serve is refused too: its props
/// ([`props::declared`]), its icons ([`icons::declared`]), its slots and the
/// texts behind them ([`texts::declared`]), its disclosure fields
/// ([`disclosure_fields::declared`]), and its models with the files behind
/// them ([`models::declared`]): the host serves a slot's models to the one
/// artifact that imports them. `plugged` says whether there was a fusion:
/// without one the bytes are the policy's own, and bytes that do not read are
/// the policy not being a component.
pub(crate) fn served(
    bytes: Vec<u8>,
    plugged: bool,
    declared: &Declared,
) -> wasmtime::Result<Served> {
    let mut types = Types::default();
    let package = Package::from_bytes("enclavid:fused", None, bytes, &mut types).map_err(|e| {
        let fault = if plugged {
            CompileFault::Invalid
        } else {
            CompileFault::NotAComponent(Artifact::Policy)
        };
        wasmtime::Error::msg(format!("wac: read the fused component: {e}")).context(fault)
    })?;
    let mut hosted: Vec<String> = Vec::new();
    let mut slots = Vec::new();
    for (name, kind) in &types[package.ty()].imports {
        // What the host serves the import as, when it serves it: one of its
        // own interfaces, a slot's texts from the slot's catalog, or a slot's
        // models from the artifact that imports them.
        let host = if let Some(host) = host_interface(name) {
            Some(host.to_string())
        } else if let Some((slot, MODELS, _)) = extension(name) {
            let served = format!("{EXTENSIONS}:{slot}/{MODELS}@{EXTENSIONS_VERSION}");
            (declared.models.contains_key(slot) && same_interface(name, &served)).then_some(served)
        } else if let Some((slot, TEXTS, version)) = extension(name) {
            let served = format!("{EXTENSIONS}:{slot}/{TEXTS}@{EXTENSIONS_VERSION}");
            let catalog = declared.slots.get(slot);
            match catalog {
                Some(&(artifact, catalog)) if same_interface(name, &served) => {
                    slots.push((
                        artifact.clone(),
                        EmbeddedImport {
                            instance_name: name.clone(),
                            catalog_hash: catalog.hash,
                            iface: EmbeddedIface::I18n,
                            version: version.to_string(),
                        },
                        &catalog.texts,
                    ));
                    Some(served)
                }
                _ => None,
            }
        } else {
            None
        };
        match host {
            // The host serves an interface from one definition, which the
            // linker gives every import on its semver track. A second import
            // on the track would be served the first one's: refused, so that
            // what `props`, `icons`, `texts` and `disclosure_fields` check
            // below is every import of their interface.
            Some(host) if hosted.contains(&host) => {
                return Err(wasmtime::Error::msg(format!(
                    "`{name}` imports a second time an interface the host serves once"
                ))
                .context(CompileFault::about(name, CompileFault::Mismatched)));
            }
            Some(host) => hosted.push(host),
            None if !needs_serving(&types, kind) => {}
            None => {
                return Err(
                    wasmtime::Error::msg(format!("nothing serves the import `{name}`"))
                        .context(CompileFault::about(name, CompileFault::Unsatisfied)),
                );
            }
        }
    }
    props::declared(&types, &package).map_err(wasmtime::Error::new)?;
    icons::declared(&types, &package).map_err(wasmtime::Error::new)?;
    let checked: Vec<_> = slots
        .iter()
        .map(|(artifact, slot, texts)| (artifact.clone(), slot, *texts))
        .collect();
    texts::declared(&types, &package, &checked).map_err(wasmtime::Error::new)?;
    disclosure_fields::declared(&types, &package, &declared.disclosure_fields)
        .map_err(wasmtime::Error::new)?;
    let (models, files) =
        models::declared(&types, &package, &declared.models, &declared.model_layers)
            .map_err(wasmtime::Error::new)?;
    if !types[package.ty()]
        .exports
        .keys()
        .any(|name| same_interface(name, POLICY_EXPORT))
    {
        return Err(
            wasmtime::Error::msg(format!("nothing exports `{POLICY_EXPORT}`")).context(
                CompileFault::about(POLICY_EXPORT, CompileFault::MissingExport),
            ),
        );
    }
    let embedded_imports = slots.into_iter().map(|(_, slot, _)| slot).collect();
    Ok(Served {
        package,
        embedded_imports,
        models,
        files,
    })
}

/// Which of [`HOST_INTERFACES`] the import `name` is, if the host serves it.
fn host_interface(name: &str) -> Option<&'static str> {
    HOST_INTERFACES
        .iter()
        .copied()
        .find(|host| same_interface(name, host))
}

/// Whether the interface `name` is the interface `host` serves or calls: `host`
/// exactly, or a semver-compatible version of it — the rule wasmtime looks a
/// name up by, an import's in its linker and an export's in a component.
pub(crate) fn same_interface(name: &str, host: &str) -> bool {
    name == host
        || alternate_lookup_key(name).is_some_and(|(track, _)| {
            alternate_lookup_key(host).is_some_and(|(key, _)| key == track)
        })
}

/// Whether an import has to be served to instantiate: a function, a component,
/// a module, a resource of its own, or an interface holding any of those. An
/// interface of value types, and of resources aliased from another, needs
/// nothing — as wasmtime's linker sees it.
pub(crate) fn needs_serving(types: &Types, kind: &ItemKind) -> bool {
    match kind {
        ItemKind::Instance(id) => types[*id]
            .exports
            .values()
            .any(|export| needs_serving(types, export)),
        ItemKind::Type(Type::Resource(id)) => types[*id].alias.is_none(),
        ItemKind::Type(_) | ItemKind::Value(_) => false,
        ItemKind::Func(_) | ItemKind::Component(_) | ItemKind::Module(_) => true,
    }
}

/// Whether the resource `id` is, through any aliases, the resource `name` of
/// the host's refs interface — one the host mints — rather than another of
/// the host's resources or one a component declares itself.
pub(crate) fn is_host_resource(types: &Types, id: ResourceId, name: &str) -> bool {
    let Some(alias) = &types[id].alias else {
        return false;
    };
    let from_host = alias.owner.is_some_and(|owner| {
        types[owner]
            .id
            .as_deref()
            .is_some_and(|owner| same_interface(owner, HOST_REFS))
    });
    (from_host && types[alias.source].name == name) || is_host_resource(types, alias.source, name)
}

/// The type `ty` defines, through any aliases; `None` for a primitive or a
/// handle.
pub(crate) fn defined<'t>(types: &'t Types, ty: &ValueType) -> Option<&'t DefinedType> {
    match ty {
        ValueType::Defined(id) => match &types[*id] {
            DefinedType::Alias(ty) => defined(types, ty),
            other => Some(other),
        },
        ValueType::Primitive(_) | ValueType::Own(_) | ValueType::Borrow(_) => None,
    }
}

/// The `(slot, interface, version)` of an `enclavid-ext:<slot>/<interface>`
/// import name, its version empty when it has none; `None` for any other name.
pub(crate) fn extension(name: &str) -> Option<(&str, &str, &str)> {
    let rest = name.strip_prefix(EXTENSIONS)?.strip_prefix(':')?;
    let (slot, interface) = rest.split_once('/')?;
    let (interface, version) = interface.split_once('@').unwrap_or((interface, ""));
    Some((slot, interface, version))
}

/// Register a component's bytes as a package in the graph, which keeps them.
fn register(
    graph: &mut CompositionGraph,
    name: &str,
    wasm: Vec<u8>,
    artifact: Artifact,
) -> wasmtime::Result<PackageId> {
    let pkg = Package::from_bytes(name, None, wasm, graph.types_mut()).map_err(|e| {
        wasmtime::Error::msg(format!("wac: parse component `{name}`: {e}"))
            .context(CompileFault::NotAComponent(artifact))
    })?;
    graph
        .register_package(pkg)
        .map_err(|e| wasmtime::Error::msg(format!("wac: register `{name}`: {e}")))
}

/// Interfaces the TEE host `Linker` serves EXCLUSIVELY. A composed
/// plugin may IMPORT one (reading the same host surface the policy does)
/// but must never SATISFY one: wiring a plugin export into a
/// host-reserved import would let the plugin interpose on the props the
/// policy reads (`enclavid-ext:policy/props`), the applicant-facing
/// texts and icons (every slot's `enclavid-ext:<slot>/i18n`,
/// `enclavid:host-icons/icons`), the consumer disclosure vocabulary
/// (`enclavid-ext:policy/disclosure-fields`), or a component's models
/// (`enclavid-ext:<slot>/models`). Reserved is every interface of
/// `enclavid:host`, of any `enclavid:host-*` package, and of every slot in
/// `enclavid-ext` — whose WIT each component writes itself, since the types
/// are its own. Kept as prefix rules so a new host capability in those
/// packages is protected the moment it exists — no per-interface filter to
/// remember, no denylist to drift.
///
/// All of `wasi:` is reserved too. The host serves the clocks and randomness
/// as the round's own values, and a plugin satisfying them would hand the
/// policy a clock or a random stream of its own choosing; the rest it serves
/// empty or not at all, so a plugin has no business with any of it.
fn is_host_reserved(name: &str) -> bool {
    if extension(name).is_some() || name.starts_with("wasi:") {
        return true;
    }
    name.strip_prefix("enclavid:")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(package, _)| package == "host" || package.starts_with("host-"))
}

/// Reject a plugin that EXPORTS a host-reserved interface. A plugin may
/// import host capabilities, but exporting one is an attempt to interpose
/// on the host surface — there is no legitimate reason for it, so fail
/// loud rather than silently leaving the export unwired (which the
/// `is_host_reserved` wiring filter would do). Belt-and-suspenders with
/// that filter: the filter stops the policy import from being satisfied
/// by the plugin; this stops the plugin from shipping the export at all.
fn reject_reserved_exports(
    graph: &CompositionGraph,
    pkg_id: PackageId,
    plugin: Artifact,
) -> wasmtime::Result<()> {
    for name in graph.types()[graph[pkg_id].ty()].exports.keys() {
        if is_host_reserved(name) {
            return Err(wasmtime::Error::msg(format!(
                "the {plugin:?} exports host-reserved interface `{name}`: a \
                 plugin may import host capabilities but must never export one \
                 (host interfaces are served exclusively by the TEE)",
            ))
            .context(CompileFault::ReservedExport(plugin)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_reserved_covers_every_host_served_namespace() {
        // The families the host `Linker` serves exclusively: a plugin may
        // import these but must never satisfy or export one.
        assert!(is_host_reserved("enclavid-ext:policy/props@0.1.0"));
        assert!(is_host_reserved(
            "enclavid-ext:policy/disclosure-fields@0.1.0"
        ));
        // A future host capability in `enclavid:host` or a `enclavid:host-*`
        // package is protected the moment it exists — no edit to this
        // predicate needed.
        assert!(is_host_reserved("enclavid:host/timer@0.1.0"));
        assert!(is_host_reserved("enclavid:host-next/timer@0.1.0"));
        assert!(is_host_reserved("enclavid:host-icons/icons@0.1.0"));
        // Every slot's texts and models, and anything else a slot declares.
        assert!(is_host_reserved("enclavid-ext:policy/i18n@0.1.0"));
        assert!(is_host_reserved("enclavid-ext:well-known/i18n@0.1.0"));
        assert!(is_host_reserved("enclavid-ext:face-age/models@0.1.0"));
        assert!(is_host_reserved("enclavid-ext:well-known/anything@0.1.0"));
        // Every `wasi:` interface: the served clocks and randomness, and the
        // ones nothing serves.
        assert!(is_host_reserved("wasi:clocks/wall-clock@0.2.12"));
        assert!(is_host_reserved("wasi:random/random@0.2.0"));
        assert!(is_host_reserved("wasi:filesystem/types@0.2.12"));
    }

    #[test]
    fn host_reserved_excludes_plugin_and_policy_interfaces() {
        // Plugin exports stay plugin-satisfiable; the policy's own export
        // stays policy-owned. Neither may be mistaken for a host cap.
        assert!(!is_host_reserved("enclavid:well-known/photo@0.1.0"));
        assert!(!is_host_reserved("enclavid:extra/tag@0.1.0"));
        assert!(!is_host_reserved("enclavid:policy/policy@0.1.0"));
        // Load-bearing distinction: the well-known plugin's `disclosure-fields`
        // (helper constructors it EXPORTS) is NOT the policy's
        // `enclavid-ext:policy/disclosure-fields` (the fields the host mints).
        // The namespace is what separates them.
        assert!(!is_host_reserved(
            "enclavid:well-known/disclosure-fields@0.1.0"
        ));
        // Only `host` and `host-*` packages, and only in `enclavid`: a package
        // that merely starts with the letters, or another namespace's `host`,
        // stays satisfiable. And only the `enclavid-ext` namespace itself.
        assert!(!is_host_reserved("enclavid:hosting/plan@0.1.0"));
        assert!(!is_host_reserved("acme:host/props@0.1.0"));
        assert!(!is_host_reserved("enclavid-extra:tag/get@0.1.0"));
    }

    #[test]
    fn an_extension_name_reads_back_as_its_slot_interface_and_version() {
        assert_eq!(
            extension("enclavid-ext:well-known/i18n@0.1.0"),
            Some(("well-known", "i18n", "0.1.0"))
        );
        assert_eq!(
            extension("enclavid-ext:policy/props"),
            Some(("policy", "props", ""))
        );
        assert_eq!(extension("enclavid:well-known/i18n@0.1.0"), None);
        assert_eq!(extension("enclavid-extra:tag/get@0.1.0"), None);
    }
}
