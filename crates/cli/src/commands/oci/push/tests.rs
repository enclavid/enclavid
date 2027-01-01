use super::*;

/// Every model file in the directory is a layer of its own, of the model
/// media type, named for its file, in the order of their names; nothing else
/// there is pushed.
#[test]
fn each_model_file_is_a_layer_named_for_it() {
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes) in [
        ("split.onnx", &b"graph"[..]),
        ("age.onnx.data", b"weights"),
        ("age.onnx", b"age graph"),
        ("README.md", b"not a model"),
    ] {
        std::fs::write(dir.path().join(name), bytes).unwrap();
    }
    let layers = model_layers(dir.path(), &[]).unwrap();
    let named: Vec<(&str, &[u8])> = layers
        .iter()
        .map(|layer| {
            assert_eq!(layer.media_type, MODEL_LAYER_MEDIA_TYPE);
            let title = &layer.annotations.as_ref().unwrap()[ORG_OPENCONTAINERS_IMAGE_TITLE];
            (title.as_str(), &layer.data[..])
        })
        .collect();
    assert_eq!(
        named,
        [
            ("age.onnx", &b"age graph"[..]),
            ("age.onnx.data", b"weights"),
            ("split.onnx", b"graph"),
        ]
    );
}

/// A model file that is a link is refused, not followed: what is pushed is
/// never a file elsewhere a link points at.
#[test]
fn a_link_among_the_model_files_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("secret");
    std::fs::write(&elsewhere, b"not the vendor's").unwrap();
    std::fs::write(dir.path().join("age.onnx"), b"age graph").unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.path().join("age.onnx.data")).unwrap();
    assert!(model_layers(dir.path(), &[]).is_err());
}

/// A directory with no model files, or none at all, is an error: `--models`
/// names files to push.
#[test]
fn a_directory_of_no_model_files_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("README.md"), b"not a model").unwrap();
    assert!(model_layers(dir.path(), &[]).is_err());
    assert!(model_layers(&dir.path().join("absent"), &[]).is_err());
}

/// With recipients, each model file is encrypted under a key of its own,
/// sealed to them, and keeps its name: its key opens it and names its
/// plaintext's digest.
#[test]
fn a_sealed_model_file_opens_with_its_own_key() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("age.onnx"), b"age graph").unwrap();
    std::fs::write(dir.path().join("age.onnx.data"), b"weights").unwrap();
    let key = jwe::Recipient::from_seed(&[3; 64]);
    let layers = model_layers(dir.path(), &[key.public()]).unwrap();
    let mut symkeys = Vec::new();
    for (layer, plain) in layers.iter().zip([&b"age graph"[..], b"weights"]) {
        assert_eq!(
            layer.media_type,
            format!(
                "{MODEL_LAYER_MEDIA_TYPE}{}",
                ocicrypt::ENCRYPTED_MEDIA_SUFFIX
            )
        );
        let annotations = layer.annotations.as_ref().unwrap();
        assert!(annotations[ORG_OPENCONTAINERS_IMAGE_TITLE].starts_with("age.onnx"));
        let public =
            ocicrypt::pubopts_from_annotation(&annotations[ocicrypt::ANNOTATION_PUBOPTS]).unwrap();
        let [sealed] = <[String; 1]>::try_from(
            ocicrypt::jwes_in(&annotations[ocicrypt::ANNOTATION_JWE]).unwrap(),
        )
        .unwrap();
        let private = ocicrypt::privopts_from_json(&key.open(&sealed).unwrap()).unwrap();
        assert_eq!(
            private.digest,
            format!("sha256:{}", hex::encode(Sha256::digest(plain)))
        );
        assert_eq!(
            ocicrypt::decrypt(&layer.data, &public, &private).unwrap(),
            plain
        );
        symkeys.push(private.symmetric_key.expose().to_vec());
    }
    assert_ne!(symkeys[0], symkeys[1]);
}

/// A layer sealed to two keys opens with the seed of either: the JWE naming
/// its key gives the private opts, which decrypt the layer.
#[test]
fn a_sealed_layer_opens_with_each_recipients_seed() {
    let seeds = [[1u8; 64], [2u8; 64]];
    let keys = seeds.map(|seed| jwe::Recipient::from_seed(&seed));
    let layer = build_layer(b"component".to_vec(), &keys.each_ref().map(|k| k.public())).unwrap();
    assert_eq!(
        layer.media_type,
        format!(
            "{WASM_LAYER_MEDIA_TYPE}{}",
            ocicrypt::ENCRYPTED_MEDIA_SUFFIX
        )
    );
    let annotations = layer.annotations.unwrap();
    let public =
        ocicrypt::pubopts_from_annotation(&annotations[ocicrypt::ANNOTATION_PUBOPTS]).unwrap();
    let sealed = ocicrypt::jwes_in(&annotations[ocicrypt::ANNOTATION_JWE]).unwrap();
    assert_eq!(sealed.len(), 2);
    for (key, jwe) in keys.iter().zip(&sealed) {
        assert_eq!(jwe::kid_in(jwe).unwrap(), key.kid());
        let private = ocicrypt::privopts_from_json(&key.open(jwe).unwrap()).unwrap();
        assert_eq!(
            ocicrypt::decrypt(&layer.bytes, &public, &private).unwrap(),
            b"component"
        );
    }
}

/// With no recipient, the component goes in the clear, as it is.
#[test]
fn with_no_recipient_the_layer_goes_in_the_clear() {
    let plain = build_layer(b"c".to_vec(), &[]).unwrap();
    assert_eq!(plain.media_type, WASM_LAYER_MEDIA_TYPE);
    assert_eq!(plain.bytes, b"c");
    assert!(plain.annotations.is_none());
}

/// A registry on this machine takes plain http and no proxy; any other takes
/// https, a name that merely begins like this machine's included.
#[test]
fn plain_http_goes_to_a_registry_on_this_machine_alone() {
    for registry in [
        "localhost:5000",
        "localhost",
        "127.0.0.1:5000",
        "[::1]:5000",
    ] {
        let config = registry_client_config(registry);
        assert_eq!(config.protocol, ClientProtocol::Http, "{registry}");
        assert_eq!(
            config.http_proxy.as_deref(),
            Some(NO_PROXY_ADDRESS),
            "{registry}"
        );
        assert_eq!(config.no_proxy.as_deref(), Some(THIS_MACHINE), "{registry}");
    }
    for registry in [
        "localhost.example.com:5000",
        "127.0.0.1.example.com",
        "ghcr.io",
        "10.0.0.1:5000",
    ] {
        let config = registry_client_config(registry);
        assert_eq!(config.protocol, ClientProtocol::Https, "{registry}");
        assert!(config.http_proxy.is_none(), "{registry}");
    }
}

/// What a dry run of an artifact written into `dir` asks, sealed to
/// `recipients`.
fn dry_run(dir: &Path, recipients: Vec<PathBuf>) -> Asked {
    let artifact = dir.join("plugin.wasm");
    std::fs::write(&artifact, b"component").unwrap();
    Asked {
        artifact,
        reference: "registry.invalid/acme/plugin:1".to_string(),
        auth: None,
        recipients,
        models: None,
        quiet: true,
        dry_run: true,
    }
}

/// A dry run asks no registry: one that no name resolves to still gives the
/// digest.
#[tokio::test]
async fn a_dry_run_asks_no_registry() {
    let dir = tempfile::tempdir().unwrap();
    run(dry_run(dir.path(), Vec::new())).await.unwrap();
}

/// A dry run of an encrypted push is refused: the layer's key is new on every
/// push, and so is the digest.
#[tokio::test]
async fn a_dry_run_of_an_encrypted_push_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    keygen::run(key.clone()).unwrap();
    let public = dir.path().join("key.pub");
    assert!(run(dry_run(dir.path(), vec![public])).await.is_err());
}
