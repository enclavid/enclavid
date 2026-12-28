use super::*;

fn pin(reference: &str) -> PluginPin {
    PluginPin {
        reference: reference.into(),
    }
}

/// A composition's artifacts are the policy and every plugin, in pin order,
/// each with the bearer kept for its own registry — none left out, none sent to
/// another registry.
#[test]
fn every_artifact_comes_with_its_registrys_bearer() {
    let composition = Composition {
        policy_ref: "a.example.com/policy@sha256:aa".into(),
        keys: Vec::new(),
        plugins: vec![
            pin("b.example.com/p1@sha256:11"),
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
    assert_eq!(
        composition.artifacts(),
        vec![
            (
                Artifact::Policy,
                "a.example.com/policy@sha256:aa",
                &b"bearer-a"[..]
            ),
            (
                plugin("b.example.com/p1@sha256:11"),
                "b.example.com/p1@sha256:11",
                &b"bearer-b"[..]
            ),
            (
                plugin("c.example.com/p2@sha256:22"),
                "c.example.com/p2@sha256:22",
                &b""[..]
            ),
            (
                plugin("a.example.com/p3@sha256:33"),
                "a.example.com/p3@sha256:33",
                &b"bearer-a"[..]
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
    let key = composition_key("reg/policy@sha256:aa", &[], &plugins);

    // Same composition → same key (the whole point: cross-session sharing).
    assert_eq!(key, composition_key("reg/policy@sha256:aa", &[], &plugins));

    // Plugin ORDER is significant (fusion order) → reversing must change the
    // key.
    let reversed = [plugins[1].clone(), plugins[0].clone()];
    assert_ne!(key, composition_key("reg/policy@sha256:aa", &[], &reversed));

    // Different policy ref → different key.
    assert_ne!(key, composition_key("reg/policy@sha256:bb", &[], &plugins));

    // Different plugin set (dropping one) → different key.
    assert_ne!(
        key,
        composition_key("reg/policy@sha256:aa", &[], &plugins[..1])
    );
}

#[test]
fn composition_key_length_prefixed_no_delimiter_collision() {
    // Without length-prefixing, field boundaries could be ambiguous: a
    // policy ref "ab" + plugin "c" would concat-collide with ref "a" +
    // plugin "bc". Length-prefixing must keep them distinct.
    let a = composition_key("ab", &[], &[pin("c")]);
    let b = composition_key("a", &[], &[pin("bc")]);
    assert_ne!(a, b);
}

#[test]
fn composition_key_partitions_by_decryption_authority() {
    use session_types::KbsKey;
    let plugins = [pin("r")];
    let none = composition_key("policy", &[], &plugins);
    let seed_a = composition_key("policy", &[Key::Seed([1; 64])], &plugins);
    let seed_b = composition_key("policy", &[Key::Seed([9; 64])], &plugins);

    // Plaintext and encrypted are distinct scopes, and two different seeds
    // never share — a non-holder can't hit a holder's entry (the whole point:
    // a cache hit must not bypass decrypt auth).
    assert_ne!(none, seed_a);
    assert_ne!(seed_a, seed_b);
    // The same seed → the same key: seed holders DO share, in whatever order
    // they give their keys.
    assert_eq!(
        seed_a,
        composition_key("policy", &[Key::Seed([1; 64])], &plugins)
    );
    let both = [Key::Seed([1; 64]), Key::Seed([9; 64])];
    assert_ne!(seed_a, composition_key("policy", &both, &plugins));
    assert_eq!(
        composition_key("policy", &both, &plugins),
        composition_key("policy", &[both[1].clone(), both[0].clone()], &plugins)
    );

    // Kbs is attestation-gated (every TEE session equally authorized), so it
    // does NOT partition by endpoint — that would only reduce sharing.
    let kbs = |endpoint: &str| {
        composition_key(
            "policy",
            &[Key::Kbs(KbsKey {
                endpoint: endpoint.into(),
            })],
            &plugins,
        )
    };
    assert_eq!(kbs("a"), kbs("b"));
}

/// A composition's key is the one the session's pins give, wherever the
/// composition was read from.
#[test]
fn a_sessions_composition_has_the_key_its_pins_give() {
    let metadata = SessionMetadata {
        policy_ref: "reg/policy@sha256:aa".into(),
        keys: vec![Key::Seed([3; 64])],
        consumer: Some(Consumer {
            plugins: vec![pin("reg/p@sha256:11")],
            ..Default::default()
        }),
        ..Default::default()
    };
    let composition = Composition::of(&metadata).expect("a consumer block");
    assert_eq!(
        composition.key(),
        composition_key(
            "reg/policy@sha256:aa",
            &[Key::Seed([3; 64])],
            &[pin("reg/p@sha256:11")]
        )
    );
    assert!(Composition::of(&SessionMetadata::default()).is_none());
}

/// Every key the session gives opens a layer somewhere in its composition; one
/// that opens none is the session's init error, on the policy, where the keys
/// are given.
#[test]
fn every_key_opens_a_layer_of_the_composition() {
    assert!(every_key_opens(0, &[]).is_ok());
    assert!(every_key_opens(2, &[1, 0]).is_ok());
    assert!(every_key_opens(1, &[0, 0]).is_ok());
    for (keys, opened) in [(1, &[][..]), (2, &[0, 0][..]), (2, &[1][..])] {
        match every_key_opens(keys, opened) {
            Err(Unavailable::Init(InitError::Pull { artifact, problem })) => {
                assert_eq!(artifact, Artifact::Policy);
                assert_eq!(problem, PullProblem::KeyUnused);
            }
            _ => panic!("{keys} keys, {opened:?} opened: a key that opens nothing"),
        }
    }
}
