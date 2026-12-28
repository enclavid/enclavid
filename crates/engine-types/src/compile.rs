//! Why a compile refused a composition, as the compile-worker answers it.
//!
//! A fixed set of faults. The only text in any of them is an interface's name,
//! held to a length and an alphabet ([`InterfaceName`]), so a refusal is a
//! bounded value and not a message. Each is decided from the pinned bytes and the
//! deployment's own limits, so the same pins meet it every time — which is what
//! lets api keep it as the session's init error, for the consumer to read whole.
//! No applicant is anywhere near a compile.

use serde::{Deserialize, Deserializer, Serialize};

/// The interfaces the execution-worker's host serves a composition, beside the
/// texts of each slot, `enclavid-ext:<slot>/i18n`, which it serves from the
/// catalog that names the slot. An import a composition still has once fused
/// must be one of these — or one that needs nothing served, an interface of
/// types alone — or no round of it can run.
///
/// Of WASI, the clocks and randomness as values of the round, and what
/// toolchains' runtimes import beside them, served empty: the environment,
/// stdio, the filesystem with nothing opened. Nothing of `wasi:sockets` or
/// `wasi:http`, so a composition importing them is refused.
pub const HOST_INTERFACES: [&str; 44] = [
    "enclavid:host/refs@0.1.0",
    "enclavid:host/media@0.1.0",
    TENSORS,
    "enclavid:host-session/session@0.1.0",
    "enclavid:host-prompt/prompt@0.1.0",
    "enclavid:host-capture/capture@0.2.0",
    "enclavid:host-capture/constants@0.2.0",
    EARLIER_CONSTANTS[0],
    "enclavid:host-form/form@0.1.0",
    "enclavid:host-form/text-input@0.1.0",
    "enclavid:host-form/textarea@0.1.0",
    "enclavid:host-form/email-input@0.1.0",
    "enclavid:host-form/phone-input@0.1.0",
    "enclavid:host-form/number-input@0.1.0",
    "enclavid:host-form/date-picker@0.1.0",
    "enclavid:host-form/checkbox@0.1.0",
    "enclavid:host-form/radio-group@0.1.0",
    "enclavid:host-form/checkbox-group@0.1.0",
    "enclavid:host-form/dropdown@0.1.0",
    "enclavid:host-disclosure/disclosure@0.2.0",
    "enclavid:host-disclosure/values@0.2.0",
    crate::icons::INTERFACE,
    POLICY_PROPS,
    POLICY_DISCLOSURE_FIELDS,
    "wasi:clocks/wall-clock@0.2.12",
    "wasi:clocks/monotonic-clock@0.2.12",
    "wasi:random/random@0.2.12",
    "wasi:random/insecure@0.2.12",
    "wasi:random/insecure-seed@0.2.12",
    "wasi:io/error@0.2.12",
    "wasi:io/poll@0.2.12",
    "wasi:io/streams@0.2.12",
    "wasi:filesystem/types@0.2.12",
    "wasi:filesystem/preopens@0.2.12",
    "wasi:cli/environment@0.2.12",
    "wasi:cli/exit@0.2.12",
    "wasi:cli/stdin@0.2.12",
    "wasi:cli/stdout@0.2.12",
    "wasi:cli/stderr@0.2.12",
    "wasi:cli/terminal-input@0.2.12",
    "wasi:cli/terminal-output@0.2.12",
    "wasi:cli/terminal-stdin@0.2.12",
    "wasi:cli/terminal-stdout@0.2.12",
    "wasi:cli/terminal-stderr@0.2.12",
];

/// `enclavid:host-capture/constants` at host-capture's earlier lines, which the
/// host serves beside the current one: functions alone, the same in each line,
/// so a plugin built against one of them runs without being built again.
pub const EARLIER_CONSTANTS: [&str; 1] = ["enclavid:host-capture/constants@0.1.0"];

/// The version the host serves the extension interfaces at, those of every
/// `enclavid-ext:<slot>` package: one number for them all, so every slot's
/// texts are served alike.
pub const EXTENSIONS_VERSION: &str = "0.1.0";

/// The interface the host calls a policy through each round, `init` then
/// `handle`: a composition must export it, at this version or a
/// semver-compatible one.
pub const POLICY_EXPORT: &str = "enclavid:policy/policy@0.2.0";

/// The interface a policy imports to read its props.
pub const POLICY_PROPS: &str = "enclavid-ext:policy/props@0.1.0";

/// The interface a policy imports its disclosure fields through: the cases of
/// its `key`, which its embedding writes out as its disclosure-fields list.
pub const POLICY_DISCLOSURE_FIELDS: &str = "enclavid-ext:policy/disclosure-fields@0.1.0";

/// The one function the host serves in [`POLICY_DISCLOSURE_FIELDS`]: a case
/// of the policy's `key` in, its `disclosure-field-key-ref` out.
pub const DISCLOSURE_FIELD: &str = "disclosure-field";

/// The interface of a slot its texts come through: `enclavid-ext:<slot>/i18n`.
pub const TEXTS: &str = "i18n";

/// The one function the host serves in a slot's [`TEXTS`]: a case of the
/// slot's `key` in, and its text's `localized-ref` out.
pub const LOCALIZED: &str = "localized";

/// The interface of a slot its models come through:
/// `enclavid-ext:<slot>/models`, a function for each model the artifact that
/// imports it carries, each returning a resource the slot declares, whose one
/// method, [`RUN`], runs the model.
pub const MODELS: &str = "models";

/// The one method of a model's resource: a tensor of [`TENSORS`] for each input
/// of its graph in, one for each output back.
pub const RUN: &str = "run";

/// The interface the host's tensors come from: a resource for each element
/// type, `tensor-<element>`.
pub const TENSORS: &str = "enclavid:host/tensors@0.1.0";

/// What a model's graph is named as a layer of its artifact: the name of the
/// function that hands the model out, then this.
pub const MODEL_GRAPH_SUFFIX: &str = ".onnx";

/// What the data file a model's graph points into is named as a layer of its
/// artifact: the name of the function that hands the model out, then this.
pub const MODEL_DATA_SUFFIX: &str = ".onnx.data";

/// One of the artifacts a composition is made of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UncheckedArtifact")]
pub enum Artifact {
    Policy,
    /// The plugin pinned by this reference, the name a session pins it by.
    /// Held to [`is_reference`] where decoded.
    Plugin(String),
}

/// An [`Artifact`] as it arrives, before its reference is held to the rule.
#[derive(Deserialize)]
enum UncheckedArtifact {
    Policy,
    Plugin(String),
}

impl TryFrom<UncheckedArtifact> for Artifact {
    type Error = &'static str;

    fn try_from(artifact: UncheckedArtifact) -> Result<Self, Self::Error> {
        match artifact {
            UncheckedArtifact::Policy => Ok(Artifact::Policy),
            UncheckedArtifact::Plugin(reference) if is_reference(&reference) => {
                Ok(Artifact::Plugin(reference))
            }
            UncheckedArtifact::Plugin(_) => Err("not an artifact reference"),
        }
    }
}

/// The longest artifact reference a session pins: a registry and repository
/// of the 255 bytes registries take, a scheme, a tag and a digest.
pub const MAX_REFERENCE_BYTES: usize = 512;

/// Whether `reference` is spelled as an artifact reference is —
/// `<registry>/<repository>@sha256:<hex>`, perhaps after `http://` or
/// `https://` — within [`MAX_REFERENCE_BYTES`]. What a refusal may carry as a
/// plugin's name, and nothing more.
pub fn is_reference(reference: &str) -> bool {
    !reference.is_empty()
        && reference.len() <= MAX_REFERENCE_BYTES
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:/@[]".contains(&b))
}

/// Whether `name` is spelled as a WIT package or interface name is —
/// `ns:pkg@version`, `ns:pkg/iface@version` — within [`InterfaceName::MAX_BYTES`].
/// What a refusal may carry as text, and nothing more.
pub fn is_wit_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= InterfaceName::MAX_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-:/@.+".contains(&b))
}

/// Why a compile refused its composition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompileFault {
    /// The artifact's bytes are not a component.
    NotAComponent(Artifact),
    /// A plugin exports an interface only the host may serve.
    ReservedExport(Artifact),
    /// An embedded catalog in the artifact breaks the catalog format.
    CatalogInvalid(Artifact),
    /// The embedded catalogs, summed over the composition, are past their cap.
    CatalogsPastCap,
    /// Fused, the composition imports this interface, and neither a pinned
    /// plugin nor the host serves it.
    Unsatisfied(InterfaceName),
    /// More than one plugin exports this interface, which a component imports
    /// from one.
    ExportedTwice(InterfaceName),
    /// What serves this import is not of the type it is imported as.
    Mismatched(InterfaceName),
    /// Fused, the composition does not export this interface, which the host
    /// calls: the policy is of another line, or not a policy.
    MissingExport(InterfaceName),
    /// The artifact's model files are not the models it imports: a file no
    /// function is for, or a function without its graph.
    ModelsMismatched(Artifact),
    /// More than one artifact imports this slot's models, which hand out the
    /// models of the one artifact that imports them.
    ModelsShared(InterfaceName),
    /// Fused, the composition does not validate or compile.
    Invalid,
    /// Its components, its metadata or its compiled code are past what the
    /// deployment carries.
    TooLarge,
    /// Compiling it took more memory than one compile is given.
    OutOfMemory,
}

impl CompileFault {
    /// A fault about the interface `name`, or [`Invalid`](Self::Invalid) for a
    /// name no [`InterfaceName`] holds — which fusion and validation never
    /// produce.
    pub fn about(name: &str, fault: fn(InterfaceName) -> Self) -> Self {
        InterfaceName::new(name).map_or(Self::Invalid, fault)
    }
}

impl std::fmt::Display for CompileFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAComponent(a) => write!(f, "the {a:?} is not a component"),
            Self::ReservedExport(a) => write!(f, "the {a:?} exports a host interface"),
            Self::CatalogInvalid(a) => write!(f, "the {a:?}'s embedded catalog is invalid"),
            Self::CatalogsPastCap => f.write_str("the embedded catalogs are past their cap"),
            Self::Unsatisfied(i) => write!(f, "nothing serves the import `{}`", i.as_str()),
            Self::ExportedTwice(i) => {
                write!(f, "more than one plugin exports `{}`", i.as_str())
            }
            Self::Mismatched(i) => write!(f, "the import `{}` is served another type", i.as_str()),
            Self::MissingExport(i) => write!(f, "nothing exports `{}`", i.as_str()),
            Self::ModelsMismatched(a) => {
                write!(f, "the {a:?}'s model files are not the models it imports")
            }
            Self::ModelsShared(i) => {
                write!(f, "more than one artifact imports `{}`", i.as_str())
            }
            Self::Invalid => f.write_str("the composition does not validate or compile"),
            Self::TooLarge => f.write_str("the composition is past what the deployment carries"),
            Self::OutOfMemory => {
                f.write_str("compiling took more memory than one compile is given")
            }
        }
    }
}
impl std::error::Error for CompileFault {}

/// An interface's name as a component imports it — `ns:pkg/iface@version` —
/// held to [`is_wit_name`]. Checked again wherever one is decoded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct InterfaceName(String);

impl InterfaceName {
    pub const MAX_BYTES: usize = 128;

    pub fn new(name: &str) -> Option<Self> {
        is_wit_name(name).then(|| Self(name.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for InterfaceName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let name = String::deserialize(d)?;
        Self::new(&name).ok_or_else(|| serde::de::Error::custom("not an interface name"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_name_is_held_to_its_length_and_alphabet() {
        assert!(InterfaceName::new("enclavid:well-known/photo@0.1.0").is_some());
        assert!(InterfaceName::new("wasi:io/poll@0.2.0-rc+build.1").is_some());
        assert!(InterfaceName::new(&"a".repeat(InterfaceName::MAX_BYTES)).is_some());
        for refused in [
            String::new(),
            "a".repeat(InterfaceName::MAX_BYTES + 1),
            "enclavid:x/y z".into(),
            "enclavid:x/\"y\"".into(),
            "enclavid:x/y\n".into(),
        ] {
            assert!(InterfaceName::new(&refused).is_none(), "{refused:?}");
        }
    }

    /// The decoder holds a name to the same rule: a peer cannot hand over text.
    #[test]
    fn a_name_past_the_rule_does_not_decode() {
        let mut bytes = Vec::new();
        ciborium::into_writer(&"enclavid:x/y z", &mut bytes).unwrap();
        assert!(ciborium::from_reader::<InterfaceName, _>(&bytes[..]).is_err());
    }

    /// A plugin's reference is held to its rule where it is decoded.
    #[test]
    fn a_reference_past_the_rule_does_not_decode() {
        let decode = |artifact: &Artifact| {
            let mut bytes = Vec::new();
            ciborium::into_writer(artifact, &mut bytes).unwrap();
            ciborium::from_reader::<Artifact, _>(&bytes[..])
        };
        for pinned in [
            format!("ghcr.io/enclavid/well-known@sha256:{}", "ab".repeat(32)),
            format!("https://[::1]:5000/team/p_1:v2@sha256:{}", "cd".repeat(32)),
        ] {
            let pinned = Artifact::Plugin(pinned);
            assert_eq!(decode(&pinned).unwrap(), pinned);
        }
        assert_eq!(decode(&Artifact::Policy).unwrap(), Artifact::Policy);
        for refused in [
            String::new(),
            "free text, not a reference".into(),
            "r.example/p@sha256:00\n".into(),
            "a".repeat(MAX_REFERENCE_BYTES + 1),
        ] {
            assert!(
                decode(&Artifact::Plugin(refused.clone())).is_err(),
                "{refused:?}"
            );
        }
    }
}
