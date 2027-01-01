//! The ML-KEM-768 JWE against what fixes it from outside: a JWE CoCo's Trustee
//! KBS sealed, NIST's KMAC256 samples, and RFC 9964's thumbprint example.

use base64ct::{Base64UrlUnpadded as B64, Encoding};
use enclavid_crypto::jwe;
use serde_json::Value;

/// The seed 00 01 … 3f.
fn seed() -> [u8; 64] {
    core::array::from_fn(|i| i as u8)
}

/// What CoCo's Trustee KBS sealed to the key of the seed 00…3f (its
/// `ml_kem_768_a192kw`, built with `pqc-experimental`), as it went on the
/// wire, opens: one KDF, one key wrap, one AAD.
#[test]
fn what_trustee_sealed_opens() {
    let recipient = jwe::Recipient::from_seed(&seed());
    let payload = recipient
        .open(include_str!("data/trustee-ml-kem-768.json").trim())
        .expect("opens");
    assert_eq!(payload.as_slice(), br#"{"symkey":"trustee-sealed"}"#);
}

#[test]
fn what_is_sealed_opens_and_names_its_key() {
    let recipient = jwe::Recipient::from_seed(&seed());
    let sealed = jwe::seal(&recipient.public(), b"private opts").unwrap();
    assert_eq!(jwe::kid_in(&sealed).unwrap(), recipient.kid());
    assert_eq!(recipient.open(&sealed).unwrap().as_slice(), b"private opts");
}

/// The open key's seed is the SHA-512 of its label, as anyone computes it —
/// `printf 'enclavid:open' | shasum -a 512` — and what is sealed to its key
/// opens with it.
#[test]
fn the_open_seed_is_its_labels_sha512() {
    let seed = jwe::open_seed();
    assert_eq!(
        base64ct::Base64::encode_string(&seed),
        "6vn3+6lMtoYWjWSpmxRH6+RtzmeovYdcfkeb6dqUARspzkJDkx0o17ZZyN6bw35VfE3rSVqNnIY7eWYgpccu8w=="
    );
    let open = jwe::Recipient::from_seed(&seed);
    let sealed = jwe::seal(&open.public(), b"published").unwrap();
    assert_eq!(open.open(&sealed).unwrap().as_slice(), b"published");
}

#[test]
fn one_seed_is_one_key() {
    let a = jwe::Recipient::from_seed(&seed());
    let b = jwe::Recipient::from_seed(&seed());
    let mut other = seed();
    other[0] ^= 1;
    let c = jwe::Recipient::from_seed(&other);
    assert_eq!(a.public(), b.public());
    assert_eq!(a.public().len(), jwe::PUBLIC_LEN);
    assert_ne!(a.public(), c.public());
    assert_ne!(a.kid(), c.kid());
}

/// Another key — another `d`, the half of the seed the key pair derives from —
/// does not open.
#[test]
fn another_key_does_not_open() {
    let to = jwe::Recipient::from_seed(&seed());
    let mut other = seed();
    other[31] ^= 1;
    let sealed = jwe::seal(&to.public(), b"x").unwrap();
    assert!(jwe::Recipient::from_seed(&other).open(&sealed).is_err());
}

/// The protected header is the AAD: a header changed on the way does not open.
#[test]
fn a_changed_header_does_not_open() {
    let recipient = jwe::Recipient::from_seed(&seed());
    let sealed = jwe::seal(&recipient.public(), b"x").unwrap();
    let mut f: Value = serde_json::from_str(&sealed).unwrap();
    let protected = B64::decode_vec(f["protected"].as_str().unwrap()).unwrap();
    let mut header: Value = serde_json::from_slice(&protected).unwrap();
    header["kid"] = "another".into();
    f["protected"] = B64::encode_string(&serde_json::to_vec(&header).unwrap()).into();
    assert!(recipient.open(&f.to_string()).is_err());
}

/// A layer's private opts sealed to two keys: a JWE for each, in the order
/// given, naming its key and opening with it alone.
#[test]
fn a_layer_annotation_holds_a_jwe_for_each_key() {
    use enclavid_crypto::ocicrypt;
    let (_, _, private) = ocicrypt::encrypt(b"layer bytes");
    let seeded = |byte: usize| {
        let mut s = seed();
        s[byte] ^= 0xff;
        jwe::Recipient::from_seed(&s)
    };
    let keys = [seeded(0), seeded(1)];
    let value = ocicrypt::jwe_annotation(&private, &keys.each_ref().map(|k| k.public())).unwrap();
    let jwes = ocicrypt::jwes_in(&value).unwrap();
    assert_eq!(jwes.len(), 2);
    for (key, sealed) in keys.iter().zip(&jwes) {
        assert_eq!(jwe::kid_in(sealed).unwrap(), key.kid());
        let opened = ocicrypt::privopts_from_json(&key.open(sealed).unwrap()).unwrap();
        assert_eq!(
            ocicrypt::privopts_to_json(&opened).unwrap(),
            ocicrypt::privopts_to_json(&private).unwrap()
        );
    }
    assert!(keys[1].open(&jwes[0]).is_err());
    assert!(ocicrypt::jwes_in("not base64!").is_err());
}

/// NIST SP 800-185's KMAC256 samples #4–#6 (KMAC_samples.pdf): the key
/// 40…5f, 512 bits out.
#[test]
fn kmac256_is_nists() {
    let key: Vec<u8> = (0x40..=0x5f).collect();
    let short: Vec<u8> = (0x00..=0x03).collect();
    let long: Vec<u8> = (0x00..=0xc7).collect();
    let samples: [(&[u8], &[u8], &str); 3] = [
        (
            &short,
            b"My Tagged Application",
            "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7\
             F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD",
        ),
        (
            &long,
            b"",
            "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691\
             589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69",
        ),
        (
            &long,
            b"My Tagged Application",
            "B58618F71F92E1D56C1B8C55DDD7CD188B97B4CA4D99831EB2699A837DA2E4D9\
             70FBACFDE50033AEA585F1A2708510C32D07880801BD182898FE476876FC8965",
        ),
    ];
    for (i, (data, s, want)) in samples.into_iter().enumerate() {
        let mut got = [0u8; 64];
        jwe::kmac256(&key, data, s, &mut got);
        assert_eq!(hex::encode_upper(got), want, "sample {}", i + 4);
    }
}

/// The thumbprint is RFC 9964's: its own example key, ML-DSA-44, has the `kid`
/// its appendix A.1 gives.
#[test]
fn the_thumbprint_is_rfc_9964s() {
    let example: Value = serde_json::from_str(include_str!("data/rfc9964-a1.json")).unwrap();
    assert_eq!(
        jwe::thumbprint(
            example["alg"].as_str().unwrap(),
            example["pub"].as_str().unwrap()
        ),
        example["kid"].as_str().unwrap()
    );
}
