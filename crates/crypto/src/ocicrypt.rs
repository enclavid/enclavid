//! Faithful ocicrypt layer encryption — the `AES_256_CTR_HMAC_SHA256`
//! scheme, byte-exact to `containers/ocicrypt`'s `LayerBlockCipherOptions`
//! format so artifacts interop with standard ocicrypt tooling (skopeo,
//! coco-keyprovider). We implement it in-house because the upstream
//! `ocicrypt-rs` crate is pinned to an old RustCrypto generation that
//! conflicts with this workspace's `cipher`/`aes` versions.
//!
//! Layout (matches ocicrypt):
//! - The layer blob is AES-256-CTR over the plaintext; integrity is an
//!   HMAC-SHA256 over the **ciphertext**, keyed by the same 32-byte
//!   symmetric key. The 16-byte CTR IV (`nonce`) and the key are SECRET
//!   (private opts); the HMAC and cipher name are PUBLIC.
//! - [`PublicLayerBlockCipherOptions`]  → base64(JSON) in the layer
//!   annotation [`ANNOTATION_PUBOPTS`].
//! - [`PrivateLayerBlockCipherOptions`] → JSON, wrapped per-recipient
//!   under `org.opencontainers.image.enc.keys.<scheme>` (or delivered to
//!   the TEE by its key_source). Carries symkey + nonce + plaintext digest.
//!
//! Both [`encrypt`] (CLI push side) and [`decrypt`] (TEE pull side) live
//! here so they are exercised as a pair against the exact format.

use std::collections::HashMap;

use aes::Aes256;
use base64ct::{Base64, Encoding};
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{CryptoError, SecretBytes};

type Aes256Ctr = Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// ocicrypt cipher identifier for AES-256-CTR with HMAC-SHA256.
pub const CIPHER_AES256CTR_HMAC_SHA256: &str = "AES_256_CTR_HMAC_SHA256";

/// Layer annotation: base64(JSON) of [`PublicLayerBlockCipherOptions`].
pub const ANNOTATION_PUBOPTS: &str = "org.opencontainers.image.enc.pubopts";
/// Layer-annotation prefix for the wrapped private opts; the keywrap
/// scheme name is appended (e.g. `...keys.provider.enclavid-kbs`).
pub const ANNOTATION_KEYS_PREFIX: &str = "org.opencontainers.image.enc.keys.";
/// Layer annotation: the private opts sealed to each ML-KEM-768 key that may
/// open the layer ([`crate::jwe`]), as [`jwe_annotation`] writes them.
pub const ANNOTATION_JWE: &str = "org.opencontainers.image.enc.keys.jwe";
/// mediaType suffix ocicrypt appends to the original layer type.
pub const ENCRYPTED_MEDIA_SUFFIX: &str = "+encrypted";

const KEY_SIZE: usize = 32;
const NONCE_SIZE: usize = 16;
const NONCE_KEY: &str = "nonce";

/// Public block-cipher options — non-secret, carried plaintext in the
/// layer annotation. Field names match ocicrypt's JSON exactly.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicLayerBlockCipherOptions {
    #[serde(rename = "cipher")]
    pub cipher_type: String,
    #[serde(rename = "cipheroptions", default, with = "b64map")]
    pub cipher_options: HashMap<String, Vec<u8>>,
    #[serde(default, with = "b64vec")]
    pub hmac: Vec<u8>,
}

/// Private block-cipher options — secret. Wrapped per-recipient (or
/// delivered to the TEE by its key_source, e.g. a live KBS release). Holds
/// the symmetric key, the CTR nonce, and the plaintext digest.
///
/// The `symmetric_key` is real per-artifact key material that MUST ride the ocicrypt
/// wire format, so it is a [`SecretBytes`] — "serializable secrecy": zeroize-on-drop +
/// redacted `Debug` (like `secrecy::SecretBox`) but it DOES serialize (as base64), which
/// `SecretBox` deliberately refuses. `cipher_options` (the CTR nonce) stays a plain map:
/// a CTR IV is not a confidentiality secret, so it needs no scrubbing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateLayerBlockCipherOptions {
    #[serde(rename = "symkey")]
    pub symmetric_key: SecretBytes,
    #[serde(rename = "cipheroptions", default, with = "b64map")]
    pub cipher_options: HashMap<String, Vec<u8>>,
    #[serde(default)]
    pub digest: String,
}

/// Encrypt `plaintext` under a fresh random key + nonce. Returns the
/// ciphertext layer plus the split public/private options. The CLI writes
/// the public opts into the layer annotation and delivers/wraps the
/// private opts per the chosen key_source.
pub fn encrypt(
    plaintext: &[u8],
) -> (
    Vec<u8>,
    PublicLayerBlockCipherOptions,
    PrivateLayerBlockCipherOptions,
) {
    use rand_core::{OsRng, RngCore};

    let mut symmetric_key = vec![0u8; KEY_SIZE];
    OsRng.fill_bytes(&mut symmetric_key);
    let mut nonce = vec![0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);

    let digest = format!("sha256:{}", hex::encode(Sha256::digest(plaintext)));

    let mut buf = plaintext.to_vec();
    let mut cipher = Aes256Ctr::new(symmetric_key.as_slice().into(), nonce.as_slice().into());
    cipher.apply_keystream(&mut buf);

    let mut mac = HmacSha256::new_from_slice(&symmetric_key).expect("hmac accepts any key length");
    mac.update(&buf);
    let hmac = mac.finalize().into_bytes().to_vec();

    let mut private_opts = HashMap::new();
    private_opts.insert(NONCE_KEY.to_string(), nonce);

    let public = PublicLayerBlockCipherOptions {
        cipher_type: CIPHER_AES256CTR_HMAC_SHA256.to_string(),
        cipher_options: HashMap::new(),
        hmac,
    };
    let private = PrivateLayerBlockCipherOptions {
        symmetric_key: SecretBytes::from(symmetric_key),
        cipher_options: private_opts,
        digest,
    };
    (buf, public, private)
}

/// Decrypt an ocicrypt `AES_256_CTR_HMAC_SHA256` layer held whole: the HMAC
/// over the ciphertext and the plaintext digest, if present, are checked, and
/// nothing is returned unless both pass.
pub fn decrypt(
    ciphertext: &[u8],
    public: &PublicLayerBlockCipherOptions,
    private: &PrivateLayerBlockCipherOptions,
) -> Result<Vec<u8>, CryptoError> {
    let mut decryptor = LayerDecryptor::new(public, private)?;
    let plaintext = decryptor.decrypt(ciphertext);
    decryptor.finish()?;
    Ok(plaintext)
}

/// Decrypts an ocicrypt `AES_256_CTR_HMAC_SHA256` layer as its ciphertext
/// arrives, for a layer too large to hold whole. CTR is a stream cipher, so
/// the plaintext is exactly as long as the ciphertext and comes out piece by
/// piece.
///
/// What comes out is NOT yet authenticated. The HMAC over the ciphertext, and
/// the plaintext's digest where the private opts carry one, are checked only by
/// [`finish`](Self::finish), once the whole layer has passed. So a caller hands
/// the pieces only to a reader that acts on nothing before the layer has ended,
/// and ends the layer with `finish`'s answer.
pub struct LayerDecryptor {
    cipher: Aes256Ctr,
    mac: HmacSha256,
    hmac: Vec<u8>,
    plaintext: Sha256,
    digest: String,
}

impl LayerDecryptor {
    /// A decryptor for the layer `public` and `private` describe.
    pub fn new(
        public: &PublicLayerBlockCipherOptions,
        private: &PrivateLayerBlockCipherOptions,
    ) -> Result<Self, CryptoError> {
        if public.cipher_type != CIPHER_AES256CTR_HMAC_SHA256 {
            return Err(CryptoError::new(format!(
                "unsupported ocicrypt cipher: {}",
                public.cipher_type
            )));
        }
        if private.symmetric_key.len() != KEY_SIZE {
            return Err(CryptoError::new("ocicrypt symkey must be 32 bytes"));
        }
        // ocicrypt `get_opt`: public has priority, falling back to private.
        // The nonce is written to the private opts at encrypt time.
        let nonce = public
            .cipher_options
            .get(NONCE_KEY)
            .or_else(|| private.cipher_options.get(NONCE_KEY))
            .ok_or_else(|| CryptoError::new("ocicrypt nonce missing"))?;
        if nonce.len() != NONCE_SIZE {
            return Err(CryptoError::new("ocicrypt nonce must be 16 bytes"));
        }
        Ok(Self {
            cipher: Aes256Ctr::new(
                private.symmetric_key.expose().into(),
                nonce.as_slice().into(),
            ),
            mac: HmacSha256::new_from_slice(private.symmetric_key.expose())
                .expect("hmac accepts any key length"),
            hmac: public.hmac.clone(),
            plaintext: Sha256::new(),
            digest: private.digest.clone(),
        })
    }

    /// The plaintext of the next piece of ciphertext, unauthenticated.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Vec<u8> {
        self.mac.update(ciphertext);
        let mut piece = ciphertext.to_vec();
        self.cipher.apply_keystream(&mut piece);
        self.plaintext.update(&piece);
        piece
    }

    /// The layer has ended: whether everything that passed is what was
    /// encrypted — the HMAC over the ciphertext, compared in constant time, and
    /// the plaintext digest if the private opts carry one.
    pub fn finish(self) -> Result<(), CryptoError> {
        self.mac
            .verify_slice(&self.hmac)
            .map_err(|_| CryptoError::new("ocicrypt hmac verification failed"))?;
        if !self.digest.is_empty() {
            let actual = format!("sha256:{}", hex::encode(self.plaintext.finalize()));
            if !self.digest.eq_ignore_ascii_case(&actual) {
                return Err(CryptoError::new("ocicrypt plaintext digest mismatch"));
            }
        }
        Ok(())
    }
}

/// Encode public opts for the `enc.pubopts` layer annotation: base64(JSON).
pub fn pubopts_to_annotation(
    public: &PublicLayerBlockCipherOptions,
) -> Result<String, CryptoError> {
    let json = serde_json::to_vec(public).map_err(|e| CryptoError::new(e.to_string()))?;
    Ok(Base64::encode_string(&json))
}

/// Decode the `enc.pubopts` layer annotation value into public opts.
pub fn pubopts_from_annotation(value: &str) -> Result<PublicLayerBlockCipherOptions, CryptoError> {
    let json = Base64::decode_vec(value).map_err(|e| CryptoError::new(e.to_string()))?;
    serde_json::from_slice(&json).map_err(|e| CryptoError::new(e.to_string()))
}

/// Serialize private opts to JSON (the unwrapped form a key_source yields).
pub fn privopts_to_json(private: &PrivateLayerBlockCipherOptions) -> Result<Vec<u8>, CryptoError> {
    serde_json::to_vec(private).map_err(|e| CryptoError::new(e.to_string()))
}

/// Parse private opts from JSON bytes (the unwrapped form a key_source
/// yields — from the inbound key, or the KBS response).
pub fn privopts_from_json(bytes: &[u8]) -> Result<PrivateLayerBlockCipherOptions, CryptoError> {
    serde_json::from_slice(bytes).map_err(|e| CryptoError::new(e.to_string()))
}

/// The [`ANNOTATION_JWE`] value for `private` sealed to each of `recipients`,
/// ML-KEM-768 encapsulation keys: one JWE each, in standard base64, joined by
/// commas as ocicrypt joins a scheme's wrapped keys.
pub fn jwe_annotation(
    private: &PrivateLayerBlockCipherOptions,
    recipients: &[Vec<u8>],
) -> Result<String, CryptoError> {
    let json = zeroize::Zeroizing::new(privopts_to_json(private)?);
    let sealed = recipients
        .iter()
        .map(|public| {
            Ok(Base64::encode_string(
                crate::jwe::seal(public, &json)?.as_bytes(),
            ))
        })
        .collect::<Result<Vec<_>, CryptoError>>()?;
    Ok(sealed.join(","))
}

/// The JWEs of an [`ANNOTATION_JWE`] value, one for each key the layer is
/// sealed to.
pub fn jwes_in(value: &str) -> Result<Vec<String>, CryptoError> {
    value
        .split(',')
        .map(|entry| {
            let bytes = Base64::decode_vec(entry.trim())
                .map_err(|_| CryptoError::new("an enc.keys.jwe entry is not base64"))?;
            String::from_utf8(bytes)
                .map_err(|_| CryptoError::new("an enc.keys.jwe entry is not UTF-8"))
        })
        .collect()
}

/// serde adapter: `Vec<u8>` ⇄ standard-base64 string (ocicrypt JSON).
mod b64vec {
    use super::{Base64, Encoding};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&Base64::encode_string(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        Base64::decode_vec(&s).map_err(serde::de::Error::custom)
    }
}

/// serde adapter: `HashMap<String, Vec<u8>>` ⇄ map of base64 strings.
mod b64map {
    use std::collections::HashMap;

    use super::{Base64, Encoding};
    use serde::{Deserialize, Deserializer, Serializer, ser::SerializeMap};

    pub fn serialize<S: Serializer>(m: &HashMap<String, Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(m.len()))?;
        for (k, v) in m {
            map.serialize_entry(k, &Base64::encode_string(v))?;
        }
        map.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<HashMap<String, Vec<u8>>, D::Error> {
        let raw = HashMap::<String, String>::deserialize(d)?;
        raw.into_iter()
            .map(|(k, v)| {
                Base64::decode_vec(&v)
                    .map(|b| (k, b))
                    .map_err(serde::de::Error::custom)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let plaintext = b"the quick brown wasm component".repeat(100);
        let (ct, public, private) = encrypt(&plaintext);
        assert_ne!(ct, plaintext);
        let out = decrypt(&ct, &public, &private).unwrap();
        assert_eq!(out, plaintext);
    }

    #[test]
    fn round_trip_through_annotation_and_json() {
        let plaintext = b"policy bytes".to_vec();
        let (ct, public, private) = encrypt(&plaintext);

        // public opts survive the base64(JSON) annotation form.
        let ann = pubopts_to_annotation(&public).unwrap();
        let public2 = pubopts_from_annotation(&ann).unwrap();
        // private opts survive the JSON wrap form.
        let json = privopts_to_json(&private).unwrap();
        let private2 = privopts_from_json(&json).unwrap();

        let out = decrypt(&ct, &public2, &private2).unwrap();
        assert_eq!(out, plaintext);
    }

    #[test]
    fn tampered_ciphertext_fails_hmac() {
        let (mut ct, public, private) = encrypt(b"secret");
        ct[0] ^= 0xff;
        let err = decrypt(&ct, &public, &private).unwrap_err();
        assert!(err.to_string().contains("hmac"));
    }

    #[test]
    fn wrong_key_fails() {
        let (ct, public, _private) = encrypt(b"secret");
        let mut bad = PrivateLayerBlockCipherOptions {
            symmetric_key: SecretBytes::from(vec![0u8; KEY_SIZE]),
            cipher_options: HashMap::new(),
            digest: String::new(),
        };
        bad.cipher_options
            .insert(NONCE_KEY.to_string(), vec![0u8; NONCE_SIZE]);
        assert!(decrypt(&ct, &public, &bad).is_err());
    }

    /// Decrypted in pieces, a layer comes out as it does whole, and passes
    /// only once all of it has; a layer short of its end, or with a byte
    /// changed, does not.
    #[test]
    fn a_layer_decrypts_in_pieces_and_is_checked_at_its_end() {
        let plaintext: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        let (ct, public, private) = encrypt(&plaintext);

        let mut d = LayerDecryptor::new(&public, &private).unwrap();
        let out: Vec<u8> = ct.chunks(7_777).flat_map(|p| d.decrypt(p)).collect();
        d.finish().expect("the whole layer passes");
        assert_eq!(out, plaintext);

        let mut d = LayerDecryptor::new(&public, &private).unwrap();
        d.decrypt(&ct[..ct.len() - 1]);
        assert!(d.finish().is_err(), "a layer short of its end");

        let mut flipped = ct.clone();
        flipped[50_000] ^= 1;
        let mut d = LayerDecryptor::new(&public, &private).unwrap();
        d.decrypt(&flipped);
        assert!(d.finish().is_err(), "a layer with a byte changed");
    }
}
