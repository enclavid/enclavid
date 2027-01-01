use super::*;

/// The annotations of a layer of `plaintext` encrypted, its key sealed to the
/// keys of `seeds`; and its ciphertext.
fn sealed(plaintext: &[u8], seeds: &[[u8; 64]]) -> (Vec<u8>, BTreeMap<String, String>) {
    let (ciphertext, public, private) = ocicrypt::encrypt(plaintext);
    let publics: Vec<Vec<u8>> = seeds
        .iter()
        .map(|seed| jwe::Recipient::from_seed(seed).public())
        .collect();
    let annotations = BTreeMap::from([
        (
            ocicrypt::ANNOTATION_PUBOPTS.to_string(),
            ocicrypt::pubopts_to_annotation(&public).unwrap(),
        ),
        (
            ocicrypt::ANNOTATION_JWE.to_string(),
            ocicrypt::jwe_annotation(&private, &publics).unwrap(),
        ),
    ]);
    (ciphertext, annotations)
}

/// A layer opens with the seed of any key it is sealed to, the open key's
/// among them, and with no other.
#[test]
fn a_layer_opens_with_a_key_it_is_sealed_to() {
    let (ciphertext, annotations) = sealed(b"component", &[[4; 64], jwe::open_seed()]);
    for seed in [[4; 64], jwe::open_seed()] {
        let recipient = jwe::Recipient::from_seed(&seed);
        assert_eq!(
            opened_layer(&ciphertext, Some(&annotations), &recipient).unwrap(),
            b"component"
        );
    }
    let other = jwe::Recipient::from_seed(&[5; 64]);
    assert!(opened_layer(&ciphertext, Some(&annotations), &other).is_err());
    assert!(opened_layer(&ciphertext, None, &other).is_err());

    let mut tampered = ciphertext.clone();
    tampered[0] ^= 1;
    let open = jwe::Recipient::from_seed(&jwe::open_seed());
    assert!(opened_layer(&tampered, Some(&annotations), &open).is_err());
}

/// A session takes the first component and each model file, under a model
/// file's name alone; a layer in the clear is refused, and any other is not
/// taken.
#[test]
fn what_is_taken_is_what_a_session_takes() {
    let encrypted = |of: &str| format!("{of}{}", ocicrypt::ENCRYPTED_MEDIA_SUFFIX);
    let titled = |title: &str| {
        BTreeMap::from([(
            ORG_OPENCONTAINERS_IMAGE_TITLE.to_string(),
            title.to_string(),
        )])
    };
    let mut component = false;
    let wasm = encrypted(push::WASM_LAYER_MEDIA_TYPE);
    assert_eq!(
        taken(&wasm, None, &mut component).unwrap().as_deref(),
        Some(COMPONENT)
    );
    assert_eq!(taken(&wasm, None, &mut component).unwrap(), None);

    let model = encrypted(push::MODEL_LAYER_MEDIA_TYPE);
    for name in ["age.onnx", "age.onnx.data"] {
        assert_eq!(
            taken(&model, Some(&titled(name)), &mut component)
                .unwrap()
                .as_deref(),
            Some(name)
        );
    }
    for name in [
        "../age.onnx",
        "/tmp/age.onnx",
        "a/age.onnx",
        ".onnx",
        "age.bin",
    ] {
        assert!(
            taken(&model, Some(&titled(name)), &mut component).is_err(),
            "{name}"
        );
    }
    assert!(taken(&model, None, &mut component).is_err());

    for clear in [push::WASM_LAYER_MEDIA_TYPE, push::MODEL_LAYER_MEDIA_TYPE] {
        assert!(taken(clear, None, &mut component).is_err(), "{clear}");
    }
    assert_eq!(
        taken("application/vnd.oci.empty.v1+json", None, &mut component).unwrap(),
        None
    );
}
