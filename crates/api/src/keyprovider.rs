//! Artifact-key acquisition ("our keyprovider").
//!
//! Given an encrypted OCI layer and the [`Key`] its artifact is pinned with,
//! produce the ocicrypt [`PrivateLayerBlockCipherOptions`] the TEE decrypts
//! the layer with. We run this dispatch ourselves rather than using ocicrypt's
//! grpc/cmd/native keyprovider transports, because the TEE has no outbound
//! network — the KBS handshake is relayed leg-by-leg through the hatch.
//!
//! - [`Key::Seed`] → the layer's [`ocicrypt::ANNOTATION_JWE`] holds its
//!   private opts sealed to each ML-KEM-768 key that may open it, each JWE
//!   naming its key by `kid`; the seed's key opens the one naming it.
//! - [`Key::Kbs`]  → run the standard Trustee **RCAR** handshake against
//!   the KBS the session names and fetch the layer key as the KBS *resource*
//!   the layer's [`KBS_ANNOTATION`] names. The resource bytes are the
//!   private-opts JSON, JWE-sealed to a per-pull ephemeral key. See
//!   `[[project-trustee-rcar-protocol]]`.

use std::collections::HashMap;

use enclavid_boundary::{AuthN, Untrusted, reason};
use enclavid_crypto::CryptoError;
use enclavid_crypto::jwe::Recipient;
use enclavid_crypto::ocicrypt::{self, PrivateLayerBlockCipherOptions};
use enclavid_kbs_client::{RcarSession, SampleEvidence, TeeKeyPair};
use hatch_client::{KbsClient, KbsRequest, KbsResponse};
use session_types::Key;

use crate::boundary::Hatch;

/// The layer annotation naming the KBS resource its key is released as,
/// `kbs:///<repo>/<type>/<tag>`.
pub const KBS_ANNOTATION: &str = "org.opencontainers.image.enc.keys.provider.enclavid-kbs";

/// Context the [`Key::Kbs`] path needs: the hatch relay client that
/// couriers each RCAR leg to the author's KBS.
pub struct KbsContext<'a> {
    pub kbs: &'a KbsClient<Hatch>,
}

/// Failure obtaining the layer key: which kind, and what went wrong for the
/// debug log — no partial secret in it.
#[derive(Debug)]
pub struct KeyError {
    pub kind: KeyFailure,
    detail: String,
}

/// What a failure to obtain a key says about asking again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFailure {
    /// Nothing answered this time — the KBS, or the hatch on the way to it — or
    /// this side failed on its own. The same request may succeed later.
    Unanswered,
    /// The KBS answered and released no key: it refused, or what it sent holds
    /// none.
    NotReleased,
    /// The layer names a key the session gave, and what it seals to that key
    /// does not open with it.
    DoesNotOpen,
    /// What the layer says of its key is not as it must be: a sealed key that
    /// does not parse, or a KBS resource not named as one.
    Malformed,
}

impl KeyError {
    pub(crate) fn new(kind: KeyFailure, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// What every layer of one artifact is opened with: the key the session gives
/// it, made ready once for all of them. Holds the seed's key pair, so it has
/// no `Debug`.
pub enum Opener<'k> {
    /// A seed's ML-KEM-768 key pair, and its key's id.
    Seed { recipient: Recipient, kid: String },
    /// The KBS the session names for the artifact.
    Kbs { endpoint: &'k str },
}

impl<'k> Opener<'k> {
    pub fn of(key: &'k Key) -> Self {
        match key {
            Key::Seed(seed) => {
                let recipient = Recipient::from_seed(seed);
                let kid = recipient.kid();
                Self::Seed { recipient, kid }
            }
            Key::Kbs(params) => Self::Kbs {
                endpoint: &params.endpoint,
            },
        }
    }
}

/// The private block-cipher options of an encrypted layer, as `opener` opens
/// them: a seed where a JWE of the layer names its key, a KBS where the layer
/// names a resource of one. `None` where the layer is sealed to neither.
pub async fn obtain_priv_opts(
    annotations: &HashMap<String, String>,
    opener: &Opener<'_>,
    ctx: Option<&KbsContext<'_>>,
) -> Result<Option<PrivateLayerBlockCipherOptions>, KeyError> {
    match opener {
        Opener::Seed { recipient, kid } => match annotations.get(ocicrypt::ANNOTATION_JWE) {
            Some(sealed) => open_sealed(sealed, recipient, kid),
            None => Ok(None),
        },
        Opener::Kbs { endpoint } => {
            let Some(resource) = annotations.get(KBS_ANNOTATION) else {
                return Ok(None);
            };
            let ctx = ctx.ok_or_else(|| {
                KeyError::new(KeyFailure::Unanswered, "kbs key requires a KBS context")
            })?;
            kbs_release(endpoint, resource.trim(), ctx).await.map(Some)
        }
    }
}

/// What `recipient` opens of `sealed`, an [`ocicrypt::ANNOTATION_JWE`] value:
/// the first JWE in it naming `kid`, its key's id.
fn open_sealed(
    sealed: &str,
    recipient: &Recipient,
    kid: &str,
) -> Result<Option<PrivateLayerBlockCipherOptions>, KeyError> {
    let malformed = |e: CryptoError| KeyError::new(KeyFailure::Malformed, e.to_string());
    for jwe in ocicrypt::jwes_in(sealed).map_err(malformed)? {
        if enclavid_crypto::jwe::kid_in(&jwe).map_err(malformed)? != kid {
            continue;
        }
        let json = recipient
            .open(&jwe)
            .map_err(|e| KeyError::new(KeyFailure::DoesNotOpen, e.to_string()))?;
        return ocicrypt::privopts_from_json(&json)
            .map(Some)
            .map_err(malformed);
    }
    Ok(None)
}

/// Drive the 3-leg Trustee RCAR handshake to release the layer key.
///
/// The TEE has no outbound network, so each leg is couriered through the
/// hatch's `kbs` call; the hatch is a dumb forwarder threading the
/// `kbs-session-id` cookie's bytes only. The released resource is JWE-
/// sealed to a per-pull ephemeral key minted here, so the hatch never
/// sees the key material even though it carries every byte.
async fn kbs_release(
    endpoint: &str,
    resource: &str,
    ctx: &KbsContext<'_>,
) -> Result<PrivateLayerBlockCipherOptions, KeyError> {
    let resource_path = resource_path(resource)?;

    // Per-pull ephemeral keypair. Its public half is bound into the RCAR
    // report_data; the KBS wraps the released resource's CEK to it. The
    // evidence is CoCo `sample` evidence: the Trustee sample verifier checks
    // only the report_data binding, with no hardware signature behind it, so a
    // broker that releases on it releases to anyone. That is why the measured
    // build takes no broker-released key when a session is created.
    let mut session = RcarSession::new(
        TeeKeyPair::generate()
            .map_err(|e| KeyError::new(KeyFailure::Unanswered, format!("ephemeral key: {e}")))?,
        SampleEvidence,
    );

    // Leg 1 — POST /kbs/v0/auth → nonce + `kbs-session-id` cookie.
    let auth_body = session
        .auth_body()
        .map_err(|e| KeyError::new(KeyFailure::Unanswered, e.to_string()))?;
    let resp = relay(
        ctx,
        endpoint,
        "POST",
        "/kbs/v0/auth",
        json_headers(),
        auth_body,
    )
    .await?
    .trust(reason!(
        AuthN::Indifferent,
        "RCAR handshake plumbing carries no secret; the only released secret is the \
         resource, JWE-sealed to our ephemeral key at leg 3 — tampered or stale \
         handshake bytes only break that unwrap and fail closed"
    ))
    .into_inner();
    require_ok(&resp, "auth")?;
    let cookie = session_cookie(&resp.headers)?;
    session
        .set_challenge(&resp.body)
        .map_err(|e| KeyError::new(KeyFailure::NotReleased, format!("challenge: {e}")))?;

    // Leg 2 — POST /kbs/v0/attest (cookie) → attestation token (200).
    let attest_body = session
        .attest_body()
        .map_err(|e| KeyError::new(KeyFailure::Unanswered, e.to_string()))?;
    let mut headers = json_headers();
    headers.push(("cookie".to_string(), cookie.clone()));
    let resp = relay(
        ctx,
        endpoint,
        "POST",
        "/kbs/v0/attest",
        headers,
        attest_body,
    )
    .await?
    .trust(reason!(
        AuthN::Indifferent,
        "handshake plumbing; release secrecy is enforced at the leg-3 JWE unwrap, which a \
         token from another handshake cannot pass"
    ))
    .into_inner();
    require_ok(&resp, "attest")?;

    // Leg 3 — GET the resource (cookie) → JWE = the layer's private-opts.
    let priv_json = relay(
        ctx,
        endpoint,
        "GET",
        &resource_path,
        vec![("cookie".to_string(), cookie)],
        Vec::new(),
    )
    .await?
    // AuthN is closed by the JWE unwrap: only this enclave's per-pull secret,
    // bound in this handshake's report_data, opens the release, so one from an
    // earlier pull opens under none; and only a holder of this handshake's
    // public key could have wrapped it — over TLS, the broker. Which key is the
    // layer's is settled where the layer ends, by its HMAC against its pinned
    // options.
    .trust_with(AuthN::Verified, |r| {
        require_ok(&r, "resource")?;
        session
            .unwrap_resource(&r.body)
            .map_err(|e| KeyError::new(KeyFailure::NotReleased, format!("jwe unwrap: {e}")))
    })?
    .into_inner();

    ocicrypt::privopts_from_json(&priv_json)
        .map_err(|e| KeyError::new(KeyFailure::NotReleased, e.to_string()))
}

/// Relay one RCAR leg through the hatch, which forwards it verbatim: answered by
/// [`Hatch`]'s declaration and, for who reads it, by the scheme of the broker
/// the consumer named. The KBS response comes back open on `AuthN`, for the
/// caller to answer per leg.
async fn relay(
    ctx: &KbsContext<'_>,
    endpoint: &str,
    method: &str,
    path: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> Result<Untrusted<KbsResponse, (AuthN,), Hatch>, KeyError> {
    let req = Hatch::expose(KbsRequest {
        endpoint: endpoint.to_string(),
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body,
    });
    // A session's broker is written `http://` or `https://`: anything else is
    // refused when the session is created.
    let req = if endpoint.starts_with("http://") {
        req.vouch_accept_risk(reason!(
            AuthN::AcceptedRisk,
            "a broker its consumer wrote `http://` is reached in the clear, so the host \
             reads the handshake and which key it asks for, and can answer it; a key it \
             wrapped opens nothing, since the layer's HMAC against its pinned options \
             settles which key is the layer's"
        ))
    } else {
        req.vouch(reason!(
            AuthN::Identified,
            "read by the hatch this leg pins and sent on over TLS that ends inside it, to \
             the broker the consumer named: what is not public in it — the session cookie, \
             the resource the artifact's pinned manifest names — reaches that broker alone"
        ))
    };
    ctx.kbs
        .relay(req)
        .await
        .map_err(|e| KeyError::new(KeyFailure::Unanswered, format!("kbs relay: {e}")))
}

fn json_headers() -> Vec<(String, String)> {
    vec![("content-type".to_string(), "application/json".to_string())]
}

/// A leg that did not answer 200 releases nothing. A KBS that was overloaded,
/// timed out or failed on its side may answer later; any other status is its
/// answer.
fn require_ok(resp: &KbsResponse, leg: &str) -> Result<(), KeyError> {
    if resp.status == 200 {
        return Ok(());
    }
    let kind = match resp.status {
        408 | 429 | 500..=599 => KeyFailure::Unanswered,
        _ => KeyFailure::NotReleased,
    };
    Err(KeyError::new(
        kind,
        format!("kbs {leg} leg returned status {}", resp.status),
    ))
}

/// Extract the `kbs-session-id` cookie from a leg's `Set-Cookie` headers,
/// re-formatted as a `Cookie` header value for the next leg.
fn session_cookie(headers: &[(String, String)]) -> Result<String, KeyError> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("set-cookie")
            && let Some(rest) = v.strip_prefix("kbs-session-id=")
        {
            let val = rest.split(';').next().unwrap_or("");
            return Ok(format!("kbs-session-id={val}"));
        }
    }
    Err(KeyError::new(
        KeyFailure::NotReleased,
        "auth response missing kbs-session-id cookie",
    ))
}

/// Map a `kbs:///<repo>/<type>/<tag>` resource URI, as the layer's
/// [`KBS_ANNOTATION`] names it, to its KBS request path
/// `/kbs/v0/resource/<repo>/<type>/<tag>`. The annotation is the author's and
/// covered by the manifest digest, so the pinned reference fixes which resource
/// the layer key comes from: the hatch or the consumer cannot redirect the TEE
/// to another key.
fn resource_path(resource: &str) -> Result<String, KeyError> {
    let malformed = || {
        KeyError::new(
            KeyFailure::Malformed,
            "kbs resource must be kbs:///<repo>/<type>/<tag>",
        )
    };
    let rest = resource.strip_prefix("kbs:///").ok_or_else(malformed)?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(malformed());
    }
    Ok(format!("/kbs/v0/resource/{rest}"))
}

#[cfg(test)]
mod tests {
    use base64ct::Encoding;

    use super::*;

    fn seed(first: u8) -> [u8; 64] {
        core::array::from_fn(|i| first.wrapping_add(i as u8))
    }

    /// The annotations of a layer whose private opts are sealed to the keys of
    /// `seeds`.
    fn sealed_to(
        private: &PrivateLayerBlockCipherOptions,
        seeds: &[[u8; 64]],
    ) -> HashMap<String, String> {
        let publics: Vec<Vec<u8>> = seeds
            .iter()
            .map(|s| Recipient::from_seed(s).public())
            .collect();
        HashMap::from([(
            ocicrypt::ANNOTATION_JWE.to_string(),
            ocicrypt::jwe_annotation(private, &publics).unwrap(),
        )])
    }

    fn seeded(first: u8) -> Key {
        Key::Seed(seed(first))
    }

    /// A seed opens the JWE that names its key, wherever the JWE is among the
    /// layer's; a layer sealed to another key, or to none, gives nothing.
    #[tokio::test]
    async fn a_seed_opens_what_is_sealed_to_its_key() {
        let (_, _, private) = ocicrypt::encrypt(b"component");
        let annotations = sealed_to(&private, &[seed(1), seed(2)]);
        let opened = obtain_priv_opts(&annotations, &Opener::of(&seeded(2)), None)
            .await
            .unwrap()
            .expect("the second JWE names its key");
        assert_eq!(
            ocicrypt::privopts_to_json(&opened).unwrap(),
            ocicrypt::privopts_to_json(&private).unwrap()
        );
        let none = obtain_priv_opts(&annotations, &Opener::of(&seeded(9)), None).await;
        assert!(none.unwrap().is_none());
        assert!(
            obtain_priv_opts(&HashMap::new(), &Opener::of(&seeded(2)), None)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// A JWE naming a key whose seed does not open it, and an annotation that
    /// does not parse, are told apart: the one a key that does not open, the
    /// other the artifact not as it must be.
    #[tokio::test]
    async fn what_does_not_open_is_told_from_what_does_not_parse() {
        let (_, _, private) = ocicrypt::encrypt(b"component");
        let mut annotations = sealed_to(&private, &[seed(1)]);
        let jwe = &ocicrypt::jwes_in(&annotations[ocicrypt::ANNOTATION_JWE]).unwrap()[0];
        let mut tampered: serde_json::Value = serde_json::from_str(jwe).unwrap();
        tampered["ciphertext"] = "AAAA".into();
        annotations.insert(
            ocicrypt::ANNOTATION_JWE.to_string(),
            base64ct::Base64::encode_string(tampered.to_string().as_bytes()),
        );
        let e = obtain_priv_opts(&annotations, &Opener::of(&seeded(1)), None)
            .await
            .unwrap_err();
        assert_eq!(e.kind, KeyFailure::DoesNotOpen);

        annotations.insert(ocicrypt::ANNOTATION_JWE.to_string(), "not base64!".into());
        let e = obtain_priv_opts(&annotations, &Opener::of(&seeded(1)), None)
            .await
            .unwrap_err();
        assert_eq!(e.kind, KeyFailure::Malformed);
    }

    /// A KBS key goes to the resource the layer names under its one
    /// annotation, and to none where the layer names none: another provider's
    /// annotation is not it.
    #[tokio::test]
    async fn a_kbs_key_is_for_the_layer_naming_a_resource() {
        let key = Key::Kbs(session_types::KbsKey {
            endpoint: "https://kbs.example".into(),
        });
        let kbs = Opener::of(&key);
        let other = HashMap::from([(
            format!("{}provider.other", ocicrypt::ANNOTATION_KEYS_PREFIX),
            "kbs:///myrepo/key/1".to_string(),
        )]);
        assert!(
            obtain_priv_opts(&other, &kbs, None)
                .await
                .unwrap()
                .is_none()
        );
        let named = HashMap::from([(KBS_ANNOTATION.to_string(), "kbs:///myrepo/key/1".into())]);
        let e = obtain_priv_opts(&named, &kbs, None).await.unwrap_err();
        assert_eq!(e.kind, KeyFailure::Unanswered);
    }

    #[test]
    fn resource_path_maps_well_formed_uri() {
        assert_eq!(
            resource_path("kbs:///myrepo/key/1").unwrap(),
            "/kbs/v0/resource/myrepo/key/1"
        );
    }

    #[test]
    fn resource_path_rejects_malformed() {
        for bad in [
            "myrepo/key/1",
            "kbs:///two/parts",
            "kbs:///a/b/c/d",
            "kbs:///a//c",
        ] {
            assert!(resource_path(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn session_cookie_extracts_value_dropping_attributes() {
        let headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            (
                "Set-Cookie".to_string(),
                "kbs-session-id=abc123; Path=/; HttpOnly; SameSite=Strict".to_string(),
            ),
        ];
        assert_eq!(session_cookie(&headers).unwrap(), "kbs-session-id=abc123");
    }

    /// A KBS that was overloaded, timed out or failed on its side may release
    /// the key later; any other answer but 200 is its refusal.
    #[test]
    fn a_leg_that_failed_on_the_kbs_side_may_pass_later() {
        let leg = |status| KbsResponse {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(require_ok(&leg(200), "auth").is_ok());
        for status in [408, 429, 500, 502, 503, 504] {
            let e = require_ok(&leg(status), "auth").unwrap_err();
            assert_eq!(e.kind, KeyFailure::Unanswered, "{status}");
        }
        for status in [400, 401, 403, 404] {
            let e = require_ok(&leg(status), "auth").unwrap_err();
            assert_eq!(e.kind, KeyFailure::NotReleased, "{status}");
        }
    }

    #[test]
    fn session_cookie_absent_errors() {
        let headers = vec![("x".to_string(), "y".to_string())];
        assert!(session_cookie(&headers).is_err());
    }
}
