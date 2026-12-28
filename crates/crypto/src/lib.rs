//! Encryption primitives for Enclavid.
//!
//! - [`aead`] — symmetric AEAD (ChaCha20-Poly1305) for session blobs the
//!   TEE reads back, sealed under TEE-held keys (`tee_seal_key`, a session's
//!   data key and the applicant's key that locks it); AAD binds a ciphertext
//!   to its session.
//! - [`sealed_stream`] — the same AEAD over a stream (the STREAM
//!   construction), for blobs too large to seal or open whole: segments
//!   sealed and opened one at a time, the stream's end authenticated with
//!   them.
//! - [`sealed_box`] — anonymous public-key sealing (libsodium `crypto_box_seal`)
//!   to a consumer's X25519 key, for blobs a downstream consumer reads. The
//!   sender's keypair is ephemeral, so the TEE cannot reopen what it sealed.
//! - [`ocicrypt`] — faithful ocicrypt layer encryption
//!   (`AES_256_CTR_HMAC_SHA256`) for encrypted-OCI policy/plugin
//!   artifacts; encrypt (CLI) + decrypt (TEE) as a tested pair.
//! - [`jwe`] — a layer's key sealed to an ML-KEM-768 key
//!   (`ML-KEM-768+A192KW`), as an encrypted layer carries it for each key
//!   that may open it, and as a KBS resource response is sealed.
//!
//! Leaf crate: no enclavid dependencies. Every function takes raw key /
//! recipient material + bytes (+ AAD); callers own key management and
//! map [`CryptoError`] into their own error type.

mod error;

pub mod aead;
pub mod jwe;
pub mod kdf;
pub mod ocicrypt;
pub mod sealed_box;
pub mod sealed_stream;
pub mod secret_bytes;

pub use error::CryptoError;
pub use kdf::derive_key;
pub use sealed_box::{generate_recipient, open_sealed, public_from_secret, seal_to_recipient};
pub use secret_bytes::SecretBytes;
