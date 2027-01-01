use super::*;

fn pin(reference: &str) -> PluginPin {
    PluginPin {
        reference: reference.into(),
        key: None,
    }
}

/// A plugin pinned with `key`.
fn sealed(reference: &str, key: Key) -> PluginPin {
    PluginPin {
        reference: reference.into(),
        key: Some(key),
    }
}

fn seed(byte: u8) -> Key {
    Key::Seed([byte; 64])
}

/// A composition's artifacts are the policy and every plugin, in pin order,
/// each with the bearer kept for its own registry and the key given for it —
/// none left out, none sent to another registry or opening another artifact.
#[test]
fn every_artifact_comes_with_its_registrys_bearer_and_its_key() {
    let composition = Composition {
        policy_ref: "a.example.com/policy@sha256:aa".into(),
        policy_key: Some(seed(1)),
        plugins: vec![
            sealed("b.example.com/p1@sha256:11", seed(2)),
            pin("c.example.com/p2@sha256:22"),
            pin("a.example.com/p3@sha256:33"),
        ],
        registry_auth: HashMap::from([
            ("a.example.com".to_string(), b"bearer-a".to_vec()),
            ("b.example.com".to_string(), b"bearer-b".to_vec()),
        ]),
        consumer: String::new(),
        terms: Terms::default(),
    };
    let plugin = |reference: &str| Artifact::Plugin(reference.into());
    let (policy_key, plugin_key) = (seed(1), seed(2));
    assert_eq!(
        composition.artifacts(),
        vec![
            (
                Artifact::Policy,
                "a.example.com/policy@sha256:aa",
                &b"bearer-a"[..],
                Some(&policy_key)
            ),
            (
                plugin("b.example.com/p1@sha256:11"),
                "b.example.com/p1@sha256:11",
                &b"bearer-b"[..],
                Some(&plugin_key)
            ),
            (
                plugin("c.example.com/p2@sha256:22"),
                "c.example.com/p2@sha256:22",
                &b""[..],
                None
            ),
            (
                plugin("a.example.com/p3@sha256:33"),
                "a.example.com/p3@sha256:33",
                &b"bearer-a"[..],
                None
            ),
        ]
    );
}

/// A pull that will not pass is the session's init error, naming the artifact;
/// one that may pass later is a 503 for this request alone.
#[test]
fn a_pull_failure_fails_init_only_when_it_will_not_pass() {
    let plugin = Artifact::Plugin("r.example/extra@sha256:00".into());
    match pull_failure(plugin.clone(), &policy_pull::PullError::Refused) {
        Unavailable::Init(InitError::Pull { artifact, problem }) => {
            assert_eq!(artifact, plugin);
            assert_eq!(problem, PullProblem::Refused);
        }
        _ => panic!("a refusal is the session's init error"),
    }
    assert!(matches!(
        pull_failure(Artifact::Policy, &policy_pull::PullError::Busy),
        Unavailable::Request(StatusCode::SERVICE_UNAVAILABLE)
    ));
}

/// A refused composition is its pins' to fix: the session's init error, the
/// fault as the compiler gave it. Any other compile failure stays a 500.
#[test]
fn a_refused_composition_is_the_sessions_init_error() {
    let fault = CompileFault::NotAComponent(Artifact::Plugin("r.example/extra@sha256:00".into()));
    match classify_compile_error(
        "ses_test",
        "r/p@sha256:00",
        CompileError::Refused(fault.clone()),
    ) {
        Unavailable::Init(InitError::Compile(kept)) => assert_eq!(kept, fault),
        _ => panic!("a refusal is the session's init error"),
    }
    assert!(matches!(
        classify_compile_error("ses_test", "r/p@sha256:00", CompileError::Failed),
        Unavailable::Request(StatusCode::INTERNAL_SERVER_ERROR)
    ));
}

#[test]
fn composition_key_deterministic_and_order_sensitive() {
    let plugins = [pin("reg/wk@sha256:11"), pin("reg/fa@sha256:22")];
    let key = composition_key("reg/policy@sha256:aa", None, &plugins);

    // Same composition → same key (the whole point: cross-session sharing).
    assert_eq!(key, composition_key("reg/policy@sha256:aa", None, &plugins));

    // Plugin ORDER is significant (fusion order) → reversing must change the
    // key.
    let reversed = [plugins[1].clone(), plugins[0].clone()];
    assert_ne!(
        key,
        composition_key("reg/policy@sha256:aa", None, &reversed)
    );

    // Different policy ref → different key.
    assert_ne!(key, composition_key("reg/policy@sha256:bb", None, &plugins));

    // Different plugin set (dropping one) → different key.
    assert_ne!(
        key,
        composition_key("reg/policy@sha256:aa", None, &plugins[..1])
    );
}

#[test]
fn composition_key_length_prefixed_no_delimiter_collision() {
    // Without length-prefixing, field boundaries could be ambiguous: a
    // policy ref "ab" + plugin "c" would concat-collide with ref "a" +
    // plugin "bc". Length-prefixing must keep them distinct.
    let a = composition_key("ab", None, &[pin("c")]);
    let b = composition_key("a", None, &[pin("bc")]);
    assert_ne!(a, b);
}

#[test]
fn composition_key_partitions_by_decryption_authority() {
    use session_types::KbsKey;
    let plugins = [pin("r")];
    let none = composition_key("policy", None, &plugins);
    let seed_a = composition_key("policy", Some(&seed(1)), &plugins);
    let seed_b = composition_key("policy", Some(&seed(9)), &plugins);

    // Plaintext and encrypted are distinct scopes, and two different seeds
    // never share — a non-holder can't hit a holder's entry (the whole point:
    // a cache hit must not bypass decrypt auth).
    assert_ne!(none, seed_a);
    assert_ne!(seed_a, seed_b);
    // The same seed → the same key: seed holders DO share.
    assert_eq!(seed_a, composition_key("policy", Some(&seed(1)), &plugins));

    // Kbs is attestation-gated (every TEE session equally authorized), so it
    // does NOT partition by endpoint — that would only reduce sharing.
    let kbs = |endpoint: &str| {
        let key = Key::Kbs(KbsKey {
            endpoint: endpoint.into(),
        });
        composition_key("policy", Some(&key), &plugins)
    };
    assert_eq!(kbs("a"), kbs("b"));
}

/// A key is in the key as its own artifact's: the same seed given for the
/// policy and given for a plugin are two compositions, and a plugin's key
/// counts as much as the policy's.
#[test]
fn composition_key_holds_each_key_to_its_artifact() {
    let for_policy = composition_key("policy", Some(&seed(1)), &[pin("r")]);
    let for_plugin = composition_key("policy", None, &[sealed("r", seed(1))]);
    assert_ne!(for_policy, for_plugin);
    assert_ne!(for_plugin, composition_key("policy", None, &[pin("r")]));
    assert_ne!(
        for_plugin,
        composition_key("policy", None, &[sealed("r", seed(9))])
    );
    assert_eq!(
        for_plugin,
        composition_key("policy", None, &[sealed("r", seed(1))])
    );
}

/// A composition's key is the one the session's pins give, wherever the
/// composition was read from.
#[test]
fn a_sessions_composition_has_the_key_its_pins_give() {
    let metadata = SessionMetadata {
        policy_ref: "reg/policy@sha256:aa".into(),
        policy_key: Some(seed(3)),
        consumer: Some(Consumer {
            plugins: vec![sealed("reg/p@sha256:11", seed(4))],
            ..Default::default()
        }),
        ..Default::default()
    };
    let composition = Composition::of(&metadata).expect("a consumer block");
    assert_eq!(
        composition.key(),
        composition_key(
            "reg/policy@sha256:aa",
            Some(&seed(3)),
            &[sealed("reg/p@sha256:11", seed(4))]
        )
    );
    assert!(Composition::of(&SessionMetadata::default()).is_none());
}
