//! `enclavid oci keygen` — a key pair an artifact's encrypted layers are sealed
//! to: an ML-KEM-768 key, whose public half `enclavid oci push --recipient`
//! seals a component's key to, and whose seed a session gives in the artifact's
//! `encryption.key` to open it.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL};
use enclavid_crypto::jwe;
use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

/// The public key as its file holds it: the JWK of an AKP key (RFC 9964), its
/// `kid` the thumbprint an encrypted layer names it by.
#[derive(Serialize, Deserialize)]
struct PublicJwk {
    kty: String,
    alg: String,
    #[serde(rename = "pub")]
    public: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
}

/// Write a new key pair: its seed to `out`, a new file only its owner may read,
/// in base64 as a session gives it; its public key to `out` with `.pub` after
/// it, a new file too.
pub fn run(out: PathBuf) -> Result<()> {
    let seed = jwe::generate_seed().map_err(|e| anyhow!("a seed: {e}"))?;
    let recipient = jwe::Recipient::from_seed(&seed);
    let kid = recipient.kid();
    let public = PublicJwk {
        kty: "AKP".into(),
        alg: jwe::ALG.into(),
        public: BASE64URL.encode(recipient.public()),
        kid: Some(kid.clone()),
    };
    let public_out = public_path(&out);
    let mut public_json = serde_json::to_vec_pretty(&public).context("writing the public key")?;
    public_json.push(b'\n');
    write_new(&public_out, &public_json, 0o644)?;
    let mut seed_text = BASE64.encode(seed.as_slice()).into_bytes();
    seed_text.push(b'\n');
    if let Err(e) = write_new(&out, &seed_text, 0o600) {
        let _ = std::fs::remove_file(&public_out);
        return Err(e);
    }
    println!("Key:        {} — keep it secret", out.display());
    println!("Public key: {} (kid {kid})", public_out.display());
    println!();
    println!(
        "Seal a component to it:  enclavid oci push <artifact> <ref> --recipient {}",
        public_out.display()
    );
    println!("A session pinning what is sealed to it gives the key's contents:");
    println!(
        "  \"policy\": {{ \"reference\": \"<pinned ref>\", \"encryption\": {{ \"key\": \"<the key>\" }} }}"
    );
    println!(
        "or `enclavid session create --policy <pinned ref> --key {}`.",
        out.display()
    );
    Ok(())
}

/// The seed in the file `path`, as `run` writes one: its base64, held to the
/// 64 bytes a seed is.
pub fn read_seed(path: &Path) -> Result<String> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let seed = text.trim();
    if BASE64
        .decode(seed)
        .ok()
        .is_none_or(|bytes| bytes.len() != jwe::SEED_LEN)
    {
        bail!(
            "{} is not a key as `enclavid oci keygen` writes one: the base64 of a {}-byte seed",
            path.display(),
            jwe::SEED_LEN
        );
    }
    Ok(seed.to_owned())
}

/// Where the public key of the key at `out` goes: `out` with `.pub` after it.
fn public_path(out: &Path) -> PathBuf {
    let mut name = out.as_os_str().to_owned();
    name.push(".pub");
    PathBuf::from(name)
}

/// The ML-KEM-768 encapsulation key in the file `path`, as `run` writes one.
pub fn read_public(path: &Path) -> Result<Vec<u8>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let jwk: PublicJwk = serde_json::from_str(&text).with_context(|| {
        format!(
            "{} is not a public key as `enclavid oci keygen` writes one",
            path.display()
        )
    })?;
    if jwk.kty != "AKP" || jwk.alg != jwe::ALG {
        bail!("{}: not an {} key", path.display(), jwe::ALG);
    }
    let public = BASE64URL
        .decode(&jwk.public)
        .ok()
        .filter(|key| key.len() == jwe::PUBLIC_LEN)
        .ok_or_else(|| {
            anyhow!(
                "{}: `pub` is not an ML-KEM-768 encapsulation key",
                path.display()
            )
        })?;
    if jwk.kid.is_some_and(|kid| kid != jwe::kid_of(&public)) {
        bail!("{}: its `kid` is not its key's thumbprint", path.display());
    }
    Ok(public)
}

/// Write `bytes` to `path`, a new file of `mode`: one already there is never
/// written over.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {} — it must not exist yet", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))
}
