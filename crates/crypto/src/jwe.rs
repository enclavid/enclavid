//! A secret sealed to an ML-KEM-768 key, as a JWE: `ML-KEM-768+A192KW` with
//! `A256GCM` (draft-ietf-jose-pqc-kem-05), byte for byte as CoCo's Trustee KBS
//! seals a resource and its attester opens one.
//!
//! ML-KEM-768 encapsulates a shared secret to the recipient's key; KMAC256
//! derives an AES-192 key-wrap key from it; AES-KW wraps a fresh content key,
//! which seals the payload with the protected header as its AAD. The flattened
//! JSON serialization, which a KBS resource response also is, carries the KEM
//! ciphertext in the protected header as `ek`, and the recipient's key as its
//! `kid`: the RFC 9964 thumbprint of its public key.
//!
//! A recipient holds the 64-byte FIPS 203 seed its key pair derives from.

use aes_gcm::aead::{AeadCore, AeadInPlace, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use aes_kw::KekAes192;
use base64ct::{Base64UrlUnpadded as B64, Encoding};
use cshake::CShake256;
use cshake::digest::{ExtendableOutput, Update};
use ml_kem::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, KeyExport, MlKem768, Seed,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::CryptoError;

/// The key management algorithm, as the protected header names it.
pub const ALG: &str = "ML-KEM-768+A192KW";

/// The content encryption, as the protected header names it.
pub const ENC: &str = "A256GCM";

/// A recipient's seed, FIPS 203 `d ‖ z`.
pub const SEED_LEN: usize = 64;

/// An ML-KEM-768 encapsulation key.
pub const PUBLIC_LEN: usize = 1184;

/// The AES-192 key-wrap key.
const KWK_LEN: usize = 24;

/// The A256GCM content key.
const CEK_LEN: usize = 32;

/// A recipient's key pair, from its seed.
pub struct Recipient {
    dk: DecapsulationKey<MlKem768>,
}

impl std::fmt::Debug for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recipient")
            .field("kid", &self.kid())
            .finish()
    }
}

impl Recipient {
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Recipient {
            dk: DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed)),
        }
    }

    /// The encapsulation key, what a sealer seals to.
    pub fn public(&self) -> Vec<u8> {
        self.dk.encapsulation_key().to_bytes().to_vec()
    }

    pub fn kid(&self) -> String {
        kid_of(&self.public())
    }

    /// The payload of a JWE sealed to this key.
    pub fn open(&self, jwe: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let f: Flattened =
            serde_json::from_str(jwe).map_err(|e| CryptoError::new(format!("JWE JSON: {e}")))?;
        let header = header(&f.protected)?;
        if header.get("alg").and_then(Value::as_str) != Some(ALG)
            || header.get("enc").and_then(Value::as_str) != Some(ENC)
        {
            return Err(CryptoError::new(format!("a JWE not {ALG} with {ENC}")));
        }
        let ek = header
            .get("ek")
            .and_then(Value::as_str)
            .ok_or_else(|| CryptoError::new("no `ek` in the protected header"))?;
        let shared = self
            .dk
            .decapsulate_slice(&decode("ek", ek)?)
            .map_err(|_| CryptoError::new("ML-KEM: not a ciphertext of this key's size"))?;
        let kwk = kdf(shared.as_slice());
        let mut cek = Zeroizing::new([0u8; CEK_LEN]);
        KekAes192::from(*kwk)
            .unwrap(&decode("encrypted_key", &f.encrypted_key)?, cek.as_mut())
            .map_err(|_| CryptoError::new("AES-KW: the content key does not unwrap"))?;
        let aad = match &f.aad {
            Some(aad) => format!("{}.{aad}", f.protected),
            None => f.protected.clone(),
        };
        let iv = decode("iv", &f.iv)?;
        let tag = decode("tag", &f.tag)?;
        if iv.len() != 12 || tag.len() != 16 {
            return Err(CryptoError::new("an A256GCM iv is 12 bytes and its tag 16"));
        }
        let mut buf = Zeroizing::new(decode("ciphertext", &f.ciphertext)?);
        Aes256Gcm::new_from_slice(cek.as_ref())
            .map_err(|_| CryptoError::new("A256GCM key"))?
            .decrypt_in_place_detached(
                Nonce::from_slice(&iv),
                aad.as_bytes(),
                &mut buf,
                Tag::from_slice(&tag),
            )
            .map_err(|_| CryptoError::new("A256GCM: the payload does not open"))?;
        Ok(buf)
    }
}

/// A fresh seed, from the operating system's randomness.
pub fn generate_seed() -> Result<Zeroizing<[u8; SEED_LEN]>, CryptoError> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    getrandom::getrandom(seed.as_mut()).map_err(|e| CryptoError::new(format!("getrandom: {e}")))?;
    Ok(seed)
}

/// What the open key's seed is derived from.
pub const OPEN_LABEL: &str = "enclavid:open";

/// The seed of the open key: the SHA-512 of [`OPEN_LABEL`], which anyone may
/// compute. What is sealed to the open key is sealed in name only: it is for
/// an artifact open by nature, such as a published plugin, that must be
/// encrypted to be pinned all the same.
pub fn open_seed() -> [u8; SEED_LEN] {
    let mut seed = [0; SEED_LEN];
    seed.copy_from_slice(&sha2::Sha512::digest(OPEN_LABEL.as_bytes()));
    seed
}

/// The `kid` of the encapsulation key `public`: its thumbprint.
pub fn kid_of(public: &[u8]) -> String {
    thumbprint(ALG, &B64::encode_string(public))
}

/// An AKP key's JWK thumbprint (RFC 9964 §6, RFC 7638): SHA-256 over its
/// `alg`, `kty` and `pub`, in that order.
pub fn thumbprint(alg: &str, pub_b64: &str) -> String {
    let canonical = format!(
        "{{\"alg\":{},\"kty\":\"AKP\",\"pub\":{}}}",
        Value::from(alg),
        Value::from(pub_b64)
    );
    B64::encode_string(&Sha256::digest(canonical.as_bytes()))
}

/// The `kid` a JWE's protected header names, which says whose key opens it.
pub fn kid_in(jwe: &str) -> Result<String, CryptoError> {
    let f: Flattened =
        serde_json::from_str(jwe).map_err(|e| CryptoError::new(format!("JWE JSON: {e}")))?;
    header(&f.protected)?
        .get("kid")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| CryptoError::new("no `kid` in the protected header"))
}

/// `payload` sealed to the encapsulation key `public`, as a flattened JWE
/// naming the key by its `kid`.
pub fn seal(public: &[u8], payload: &[u8]) -> Result<String, CryptoError> {
    let key: &ml_kem::Key<EncapsulationKey<MlKem768>> = public
        .try_into()
        .map_err(|_| CryptoError::new(format!("an ML-KEM-768 key is {PUBLIC_LEN} bytes")))?;
    let ek = EncapsulationKey::<MlKem768>::new(key)
        .map_err(|_| CryptoError::new("not an ML-KEM-768 encapsulation key"))?;
    let (ct, shared) = ek.encapsulate();
    let kwk = kdf(shared.as_slice());
    let cek = Aes256Gcm::generate_key(&mut OsRng);
    let mut wrapped = [0u8; CEK_LEN + 8];
    KekAes192::from(*kwk)
        .wrap(cek.as_slice(), &mut wrapped)
        .map_err(|_| CryptoError::new("AES-KW wrap"))?;
    let mut header = Map::new();
    header.insert("alg".into(), ALG.into());
    header.insert("enc".into(), ENC.into());
    header.insert("kid".into(), kid_of(public).into());
    header.insert("ek".into(), B64::encode_string(ct.as_slice()).into());
    let protected = B64::encode_string(
        &serde_json::to_vec(&header).map_err(|e| CryptoError::new(e.to_string()))?,
    );
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let mut buf = payload.to_vec();
    let tag = Aes256Gcm::new(&cek)
        .encrypt_in_place_detached(&nonce, protected.as_bytes(), &mut buf)
        .map_err(|_| CryptoError::new("A256GCM seal"))?;
    serde_json::to_string(&Flattened {
        protected,
        encrypted_key: B64::encode_string(&wrapped),
        iv: B64::encode_string(&nonce),
        ciphertext: B64::encode_string(&buf),
        tag: B64::encode_string(&tag),
        aad: None,
    })
    .map_err(|e| CryptoError::new(e.to_string()))
}

/// KMAC256 (NIST SP 800-185 §4.3): cSHAKE256 with function name `KMAC` and
/// customization `s`, over bytepad(encode_string(key), 136) ‖ data ‖
/// right_encode(L), L being `out`'s length in bits.
pub fn kmac256(key: &[u8], data: &[u8], s: &[u8], out: &mut [u8]) {
    const RATE: usize = 136;
    let mut xof = CShake256::new_with_function_name(b"KMAC", s);
    let mut padded = Zeroizing::new(left_encode(RATE as u64));
    padded.extend(left_encode(8 * key.len() as u64));
    padded.extend_from_slice(key);
    let len = padded.len().div_ceil(RATE) * RATE;
    padded.resize(len, 0);
    xof.update(&padded);
    xof.update(data);
    xof.update(&right_encode(8 * out.len() as u64));
    xof.finalize_xof_into(out);
}

/// The flattened JWE JSON serialization (RFC 7516 §7.2.2).
#[derive(Serialize, Deserialize)]
struct Flattened {
    protected: String,
    encrypted_key: String,
    iv: String,
    ciphertext: String,
    tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aad: Option<String>,
}

fn header(protected: &str) -> Result<Map<String, Value>, CryptoError> {
    serde_json::from_slice(&decode("protected", protected)?)
        .map_err(|e| CryptoError::new(format!("protected header JSON: {e}")))
}

fn decode(field: &str, value: &str) -> Result<Vec<u8>, CryptoError> {
    B64::decode_vec(value).map_err(|_| CryptoError::new(format!("`{field}` is not base64url")))
}

/// The key-wrap key from the KEM's shared secret: KMAC256 with K = the secret,
/// X = u32be(len(alg)) ‖ alg ‖ u32be(192), and an empty customization string,
/// as CoCo derives it (draft-ietf-jose-pqc-kem-05 §5.1, its FixedInfo after
/// RFC 7518's ConcatKDF).
fn kdf(shared: &[u8]) -> Zeroizing<[u8; KWK_LEN]> {
    let mut x = Vec::with_capacity(4 + ALG.len() + 4);
    x.extend_from_slice(&(ALG.len() as u32).to_be_bytes());
    x.extend_from_slice(ALG.as_bytes());
    x.extend_from_slice(&((KWK_LEN * 8) as u32).to_be_bytes());
    let mut out = Zeroizing::new([0u8; KWK_LEN]);
    kmac256(shared, &x, b"", out.as_mut());
    out
}

/// SP 800-185 §2.3.1: `x` in the fewest big-endian bytes, one at least, after
/// their count.
fn left_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count().min(7);
    let mut out = vec![(8 - skip) as u8];
    out.extend_from_slice(&bytes[skip..]);
    out
}

/// SP 800-185 §2.3.1: as [`left_encode`], the count after the bytes.
fn right_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count().min(7);
    let mut out = bytes[skip..].to_vec();
    out.push((8 - skip) as u8);
    out
}
