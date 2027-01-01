use std::os::unix::fs::PermissionsExt;

use super::*;

/// The seed goes to a new file only its owner may read, in base64 as a session
/// gives it; the public key beside it reads back as the seed's key.
#[test]
fn a_key_pair_is_its_seed_and_the_seeds_public_key() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("acme.key");
    run(out.clone()).unwrap();

    let mode = std::fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let text = std::fs::read_to_string(&out).unwrap();
    let seed: [u8; jwe::SEED_LEN] = BASE64
        .decode(text.trim())
        .unwrap()
        .try_into()
        .expect("64 bytes");
    let public = read_public(&dir.path().join("acme.key.pub")).unwrap();
    assert_eq!(public, jwe::Recipient::from_seed(&seed).public());
    assert_eq!(read_seed(&out).unwrap(), text.trim());
}

/// A key is read only as the base64 of a 64-byte seed.
#[test]
fn a_key_is_read_only_as_a_seed() {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in [
        ("short", BASE64.encode([1; 63])),
        ("long", BASE64.encode([1; 65])),
        ("text", "not base64!".to_string()),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        assert!(read_seed(&path).is_err(), "{name}");
    }
}

/// Neither file is ever written over: a key pair whose public key is already
/// there writes no seed either.
#[test]
fn a_key_pair_writes_over_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("acme.key");
    run(out.clone()).unwrap();
    let before = std::fs::read(&out).unwrap();
    assert!(run(out.clone()).is_err());
    assert_eq!(std::fs::read(&out).unwrap(), before);

    let other = dir.path().join("other.key");
    std::fs::write(dir.path().join("other.key.pub"), b"{}").unwrap();
    assert!(run(other.clone()).is_err());
    assert!(!other.exists());
}

/// A public key is read only as an ML-KEM-768 AKP key whose `kid`, where it
/// names one, is its thumbprint.
#[test]
fn a_public_key_is_read_only_whole() {
    let dir = tempfile::tempdir().unwrap();
    let key = jwe::Recipient::from_seed(&[5; 64]);
    let good = serde_json::json!({
        "kty": "AKP",
        "alg": jwe::ALG,
        "pub": BASE64URL.encode(key.public()),
        "kid": key.kid(),
    });
    let write = |name: &str, value: &serde_json::Value| {
        let path = dir.path().join(name);
        std::fs::write(&path, value.to_string()).unwrap();
        path
    };
    assert_eq!(read_public(&write("good", &good)).unwrap(), key.public());
    let mut without_kid = good.clone();
    without_kid.as_object_mut().unwrap().remove("kid");
    assert_eq!(
        read_public(&write("no-kid", &without_kid)).unwrap(),
        key.public()
    );
    for (name, field, value) in [
        ("kty", "kty", serde_json::json!("OKP")),
        ("alg", "alg", serde_json::json!("ML-KEM-1024+A256KW")),
        ("short", "pub", serde_json::json!(BASE64URL.encode([0; 32]))),
        ("kid", "kid", serde_json::json!("another")),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        assert!(read_public(&write(name, &bad)).is_err(), "{name}");
    }
}
