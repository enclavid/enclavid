//! OCI pulls: the raw manifest a pinned reference names, then one blob of it,
//! from whichever registry the reference names, with the bearer api hands over.
//! The hatch authenticates to no registry on its own.
//!
//! The hatch parses neither. Whether any of the bytes are what the reference
//! pins, api decides: it recomputes the manifest's digest against the pin,
//! picks the layer from the manifest it verified, and holds the blob to that
//! layer's digest and size as it reads it.
//!
//! What one pull may cost the hatch is bounded: so many manifests and so many
//! blobs at a time, counted apart, a blob counted for as long as its stream
//! runs; whatever is read whole — a manifest, a token, an error's body — at
//! most [`WHOLE_BYTES`], a blob no longer than the size api asked for, and
//! each within a deadline — none of it sized by what the registry says.
//! Nothing of a blob is held here beyond the piece in hand.
//!
//! A fresh registry client per call: oci-client caches the first auth value it
//! sees with no way to drop it, so a client per call keeps one consumer's
//! bearer from another's pull. Each goes out through the hatch's own
//! [`Registry`], given to it as its transport.
//!
//! A bearer goes only over TLS: one for a registry written `http://` is
//! refused, as api refuses it when a session is created, and no redirect is
//! followed from TLS to the clear.
//!
//! The registry is a host the hatch sends to as it sends to any
//! ([`Hosts::check`]), and every connection a pull makes past it, where the
//! registry redirects to and the realm it names for a token, is held to the
//! same hosts ([`Registry`]).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use oci_client::Reference;
use oci_client::client::{Client, ClientConfig, ClientProtocol};
use oci_client::errors::{OciDistributionError, OciErrorCode};
use oci_client::secrets::RegistryAuth;
use oci_client::transport::{self, Body, EffectiveUrl, NoRedirect};
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout, timeout_at};
use tower::service_fn;
use tower::util::BoxCloneSyncService;
use url::Url;

use fleet_stream::bin;
use hatch_rpc::{BlobRequest, Manifest, ManifestRequest, PullError};
use safe_logger::debug;

use crate::egress::{BuildError, Hosts, NotReached, Registry};

const MANIFEST_ACCEPTS: &[&str] = &[
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];

/// Manifests fetched at once, unless the host says otherwise (the
/// `concurrent-manifests` setting). Counted apart from blobs, so a check waits
/// on no blob stream; each is read whole, at most [`WHOLE_BYTES`], so all of
/// them together are 32 MiB at most.
pub const DEFAULT_CONCURRENT_MANIFESTS: usize = 128;
/// Blobs streamed at once, unless the host says otherwise (the
/// `concurrent-blobs` setting), each counted for as long as its stream runs.
/// More of them only share the guest's bandwidth further.
pub const DEFAULT_CONCURRENT_BLOBS: usize = 8;

/// The longest body read whole — a manifest, a token, an error's: real ones
/// are a few KiB.
const WHOLE_BYTES: usize = 256 << 10;
/// From the request to the manifest's last byte, under api's own wait.
const MANIFEST_TIMEOUT: Duration = Duration::from_secs(55);
/// From the request to the blob's last byte: a blob at its longest, at a pace
/// well below what a registry serves.
const BLOB_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Between two reads from the registry.
const READ_TIMEOUT: Duration = Duration::from_secs(20);

/// The guest's turns at registries, shared by every pull, the registries it
/// pulls from, and the HTTP it pulls through.
#[derive(Clone)]
pub struct Pulls {
    manifests: Arc<Semaphore>,
    blobs: Arc<Semaphore>,
    registry: Registry,
    /// The token services a registry may send a pull to on a host of their
    /// own, past the one oci-client knows (Docker Hub's): gitlab.com's
    /// registry names its realm on gitlab.com. A pull with a bearer asks no
    /// realm, and one without has no credentials to send it.
    token_origins: HashMap<String, Vec<Url>>,
    hosts: Hosts,
}

impl Pulls {
    pub fn new(manifests: usize, blobs: usize, hosts: Hosts) -> Result<Self, BuildError> {
        Ok(Self {
            manifests: Arc::new(Semaphore::new(manifests)),
            blobs: Arc::new(Semaphore::new(blobs)),
            registry: Registry::new(&hosts, CONNECT_TIMEOUT, READ_TIMEOUT)?,
            token_origins: HashMap::from([(
                "registry.gitlab.com".to_string(),
                vec![Url::parse("https://gitlab.com")?],
            )]),
            hosts,
        })
    }

    /// Whether the hatch pulls from the registry `reference` names: one it does
    /// not send to is refused, and one whose name had no answer is a pull to ask
    /// again.
    async fn reached(&self, reference: &Reference) -> Result<(), PullError> {
        let registry = format!("https://{}/", reference.resolve_registry());
        self.hosts
            .check(&registry)
            .await
            .map_err(|refusal| match refusal {
                NotReached::NotPublic => PullError::Refused,
                NotReached::NoAnswer => {
                    PullError::Failed("the registry's name had no answer".into())
                }
            })
    }

    /// The raw manifest a pinned reference names.
    pub async fn manifest(&self, req: ManifestRequest) -> Result<Manifest, PullError> {
        let (protocol, reference) = scheme(&req.reference);
        let reference = parse_ref(reference)?;
        let auth = build_auth(&protocol, &req.registry_auth)?;
        let client = self.client(protocol, Some(WHOLE_BYTES));

        let manifest = timeout(MANIFEST_TIMEOUT, async {
            self.reached(&reference).await?;
            let _turn = self.manifests.acquire().await.map_err(failed)?;
            let (manifest, _) = client
                .pull_manifest_raw(&reference, &auth, MANIFEST_ACCEPTS)
                .await
                .map_err(|e| {
                    debug!("manifest pull of {reference}: {e}");
                    classify(e)
                })?;
            Ok::<_, PullError>(manifest)
        })
        .await
        .map_err(|_| PullError::Failed("manifest: timed out".into()))??;
        Ok(Manifest(manifest.to_vec()))
    }

    /// One blob, its bytes passed on as they come from the registry, as one
    /// message on the returned channel of at most `req.size` bytes. The answer
    /// says whether the stream started; a failure after that — the registry's,
    /// the size's, the deadline's — abandons the message, which api reads as a
    /// blob that did not arrive.
    pub async fn blob(&self, req: BlobRequest) -> Result<bin::Receiver, PullError> {
        let (protocol, reference) = scheme(&req.reference);
        let reference = parse_ref(reference)?;
        let digest = parse_digest(&req.digest)?;
        let auth = build_auth(&protocol, &req.registry_auth)?;
        let client = self.client(protocol, None);

        let end = Instant::now() + BLOB_TIMEOUT;
        let (turn, stream) = timeout_at(end, async {
            self.reached(&reference).await?;
            let turn = self.blobs.clone().acquire_owned().await.map_err(failed)?;
            // The digest alone, never a descriptor: a descriptor's `urls` would
            // have the client fetch from wherever the manifest names. This
            // client has fetched nothing yet, so it holds no token to send.
            client
                .auth(&reference, &auth, oci_client::RegistryOperation::Pull)
                .await
                .map_err(|e| {
                    debug!("registry auth for {reference}: {e}");
                    classify(e)
                })?;
            let stream = client
                .pull_blob_stream(&reference, digest)
                .await
                .map_err(|e| {
                    debug!("blob pull of {reference}: {e}");
                    classify(e)
                })?;
            Ok::<_, PullError>((turn, stream))
        })
        .await
        .map_err(|_| PullError::Failed("blob: timed out".into()))??;

        let (tx, rx) = bin::channel();
        let pieces = pass_on(
            stream.stream.map_err(std::io::Error::other),
            req.size.get(),
            end,
            turn,
        );
        tokio::spawn(async move {
            if let Err(e) = fleet_stream::send_from(tx, Box::pin(pieces)).await {
                debug!("blob stream ended early: {e:?}");
            }
        });
        Ok(rx)
    }

    /// A registry client for one call over `protocol`, going out through the
    /// hatch's [`Registry`]; what it asks for is read up to `asked`, where
    /// given: a blob's is capped as [`pass_on`] reads it.
    fn client(&self, protocol: ClientProtocol, asked: Option<usize>) -> Client {
        let config = ClientConfig {
            protocol,
            trusted_token_origins: self.token_origins.clone(),
            ..Default::default()
        };
        Client::new_with_transport(config, transport(self.registry.clone(), asked))
    }
}

/// oci-client's transport over `registry`. What oci-client reads whole — a
/// token, an error's body, and what it asked for where `asked` caps it — ends
/// past its cap with a [`PastCap`]. A token request is the one that follows no
/// redirect.
fn transport(registry: Registry, asked: Option<usize>) -> transport::Transport {
    BoxCloneSyncService::new(service_fn(move |request: transport::Request| {
        let registry = registry.clone();
        async move {
            let token = request.extensions().get::<NoRedirect>().is_some();
            let response = registry
                .send(reqwest::Request::try_from(request)?, !token)
                .await?;
            let is_asked = response.status().is_success() && !token;
            let cap = if is_asked { asked } else { Some(WHOLE_BYTES) };
            let at = http::Uri::try_from(response.url().as_str()).ok();
            let mut response = http::Response::from(response).map(|body| match cap {
                None => Body::wrap(body),
                Some(cap) => Body::wrap(Limited::new(body, cap).map_err(move |e| {
                    if e.is::<LengthLimitError>() {
                        Box::new(PastCap { asked: is_asked }) as transport::BoxError
                    } else {
                        e
                    }
                })),
            });
            if let Some(at) = at {
                response.extensions_mut().insert(EffectiveUrl(at));
            }
            Ok::<_, transport::BoxError>(response)
        }
    }))
}

/// A body read whole that ran past its cap: what the client asked for, or
/// another answer — a token, an error's body.
#[derive(Debug)]
struct PastCap {
    asked: bool,
}

impl std::fmt::Display for PastCap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an answer past its cap")
    }
}

impl std::error::Error for PastCap {}

fn failed(e: impl std::fmt::Display) -> PullError {
    PullError::Failed(e.to_string())
}

/// `pieces`, refused past `cap` bytes together or past `end`, and ended at the
/// first refusal or failure. `turn` is held for as long as the stream runs —
/// given back when it ends or is dropped, and not before.
fn pass_on<S, T>(
    pieces: S,
    cap: u64,
    end: Instant,
    turn: T,
) -> impl futures::Stream<Item = std::io::Result<Bytes>> + Send
where
    S: futures::Stream<Item = std::io::Result<Bytes>> + Send + Unpin,
    T: Send,
{
    futures::stream::unfold(
        (pieces, 0u64, Some(turn)),
        move |(mut pieces, mut sent, turn)| async move {
            let turn = turn?;
            let piece = match timeout_at(end, pieces.next()).await {
                Err(_) => Err(std::io::Error::other("blob: past its deadline")),
                Ok(None) => return None,
                Ok(Some(Err(e))) => Err(e),
                Ok(Some(Ok(piece))) => {
                    sent += piece.len() as u64;
                    if sent > cap {
                        Err(std::io::Error::other(format!("blob past {cap} bytes")))
                    } else {
                        Ok(piece)
                    }
                }
            };
            let turn = piece.is_ok().then_some(turn);
            Some((piece, (pieces, sent, turn)))
        },
    )
}

/// A registry refusing the bearer → `Refused`; a 404, or an error envelope
/// saying the manifest, blob or repository is unknown → `NotFound`; a manifest
/// past its cap → `TooLarge`; so api can tell these from a registry that did
/// not answer, which is a fixed text: the error's own carries the URL and
/// whatever the registry wrote, and goes to the debug log instead. Read off the
/// error's fields, never its rendering: a rendering spells the envelope's codes
/// as Rust names, and carries the digest, which can hold any run of digits.
fn classify(e: OciDistributionError) -> PullError {
    if let OciDistributionError::TransportError(error) = &e
        && let Some(past) = error.downcast_ref::<PastCap>()
    {
        return if past.asked {
            PullError::TooLarge
        } else {
            PullError::Failed("an answer past its cap".into())
        };
    }
    let any_code = |envelope: &oci_client::errors::OciEnvelope, codes: &[OciErrorCode]| {
        envelope.errors.iter().any(|e| codes.contains(&e.code))
    };
    let (refused, unknown) = match &e {
        OciDistributionError::UnauthorizedError { .. } => (true, false),
        OciDistributionError::ImageManifestNotFoundError(_) => (false, true),
        OciDistributionError::ServerError { code, .. } => (matches!(code, 401 | 403), *code == 404),
        OciDistributionError::RegistryError { envelope, .. } => (
            any_code(
                envelope,
                &[OciErrorCode::Unauthorized, OciErrorCode::Denied],
            ),
            any_code(
                envelope,
                &[
                    OciErrorCode::ManifestUnknown,
                    OciErrorCode::BlobUnknown,
                    OciErrorCode::NameUnknown,
                    OciErrorCode::NotFound,
                ],
            ),
        ),
        _ => (false, false),
    };
    if refused {
        PullError::Refused
    } else if unknown {
        PullError::NotFound
    } else {
        PullError::Failed("the registry did not answer as one does".into())
    }
}

/// Require digest form (`@sha256:<hex>`): api only ever pins by digest, so a
/// tag is not a reference the hatch fetches.
fn parse_ref(reference: &str) -> Result<Reference, PullError> {
    let parsed = Reference::try_from(reference).map_err(|e| {
        debug!("invalid reference: {e}");
        PullError::Refused
    })?;
    if parsed.digest().is_none() {
        return Err(PullError::Refused);
    }
    Ok(parsed)
}

/// A blob digest is `sha256:` and 64 hex digits, and nothing else is fetched
/// by one.
fn parse_digest(digest: &str) -> Result<&str, PullError> {
    let hex = digest
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    hex.map(|_| digest).ok_or(PullError::Refused)
}

/// The opaque bearer as oci-client's typed `RegistryAuth`: empty → anonymous,
/// `Bearer <token>` → that token, and nothing else — and no bearer at all for a
/// registry reached over `protocol` in the clear.
fn build_auth(protocol: &ClientProtocol, registry_auth: &[u8]) -> Result<RegistryAuth, PullError> {
    if registry_auth.is_empty() {
        return Ok(RegistryAuth::Anonymous);
    }
    if matches!(protocol, ClientProtocol::Http) {
        return Err(PullError::Refused);
    }
    let s = std::str::from_utf8(registry_auth)
        .map_err(|_| PullError::Refused)?
        .trim();
    s.strip_prefix("Bearer ")
        .or_else(|| s.strip_prefix("bearer "))
        .map(|token| RegistryAuth::Bearer(token.to_string()))
        .ok_or(PullError::Refused)
}

/// The registry's scheme as the consumer wrote it at the front of the
/// reference — `http://` for plain HTTP, `https://` or none for HTTPS, as
/// every client takes a reference that names none — and the reference
/// without it.
fn scheme(reference: &str) -> (ClientProtocol, &str) {
    if let Some(rest) = reference.strip_prefix("http://") {
        (ClientProtocol::Http, rest)
    } else if let Some(rest) = reference.strip_prefix("https://") {
        (ClientProtocol::Https, rest)
    } else {
        (ClientProtocol::Https, reference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scheme_is_the_one_written_and_https_without_one() {
        let pinned = "127.0.0.1:5000/enclavid/p@sha256:00";
        let (p, r) = scheme("http://127.0.0.1:5000/enclavid/p@sha256:00");
        assert!(matches!(p, ClientProtocol::Http));
        assert_eq!(r, pinned);
        let (p, r) = scheme("https://127.0.0.1:5000/enclavid/p@sha256:00");
        assert!(matches!(p, ClientProtocol::Https));
        assert_eq!(r, pinned);
        // No name is taken to mean plain HTTP: only what is written.
        for unmarked in [
            pinned,
            "localhost:5050/p@sha256:00",
            "localhost.example/p@sha256:00",
        ] {
            let (p, r) = scheme(unmarked);
            assert!(matches!(p, ClientProtocol::Https), "{unmarked}");
            assert_eq!(r, unmarked);
        }
    }

    /// A blob is passed on up to the cap and refused past it, nothing follows
    /// the refusal, and the turn is given back with it.
    #[tokio::test]
    async fn a_blob_is_passed_on_up_to_its_cap() {
        let pieces = futures::stream::iter(
            [&b"12345"[..], b"678", b"9", b"after"]
                .into_iter()
                .map(|p| Ok(Bytes::from_static(p))),
        );
        let turn = std::sync::Arc::new(());
        let end = Instant::now() + Duration::from_secs(10);
        let got: Vec<_> = pass_on(pieces, 8, end, turn.clone()).collect().await;
        assert_eq!(got.len(), 3);
        assert!(got[0].is_ok() && got[1].is_ok());
        assert!(got[2].is_err(), "the piece past the cap is refused");
        assert_eq!(std::sync::Arc::strong_count(&turn), 1, "the turn is back");
    }

    /// A registry refusing the bearer is told apart from one that is absent
    /// and from one that did not answer, so api can tell a session to stop
    /// from a session to ask again.
    #[test]
    fn a_refusal_is_told_apart_from_no_answer() {
        use oci_client::errors::{OciEnvelope, OciError};
        let server = |code| OciDistributionError::ServerError {
            code,
            url: String::new(),
            message: String::new(),
        };
        let envelope = |code| OciDistributionError::RegistryError {
            code: 400,
            envelope: OciEnvelope {
                errors: vec![OciError {
                    code,
                    message: String::new(),
                    detail: serde_json::Value::Null,
                }],
            },
            url: String::new(),
        };
        let unauthorized = OciDistributionError::UnauthorizedError { url: String::new() };
        for refused in [
            unauthorized,
            server(401),
            server(403),
            envelope(OciErrorCode::Denied),
            envelope(OciErrorCode::Unauthorized),
        ] {
            assert!(matches!(classify(refused), PullError::Refused));
        }
        for unknown in [
            server(404),
            envelope(OciErrorCode::ManifestUnknown),
            envelope(OciErrorCode::BlobUnknown),
            envelope(OciErrorCode::NameUnknown),
        ] {
            assert!(matches!(classify(unknown), PullError::NotFound));
        }
        // A digest is no evidence of anything, whatever digits it holds.
        assert!(matches!(
            classify(OciDistributionError::ServerError {
                code: 503,
                url: "http://r/v2/p/manifests/sha256:404404".to_string(),
                message: "code: 404".to_string(),
            }),
            PullError::Failed(_)
        ));
        for unanswered in [
            server(429),
            server(503),
            envelope(OciErrorCode::Toomanyrequests),
        ] {
            assert!(matches!(classify(unanswered), PullError::Failed(_)));
        }
    }

    /// A stream that stalls past its deadline ends in an error, not a wait.
    #[tokio::test(start_paused = true)]
    async fn a_blob_past_its_deadline_ends() {
        let pieces =
            futures::stream::iter([Ok(Bytes::from_static(b"1"))]).chain(futures::stream::pending());
        let end = Instant::now() + Duration::from_secs(5);
        let got: Vec<_> = pass_on(Box::pin(pieces), 8, end, ()).collect().await;
        assert_eq!(got.len(), 2);
        assert!(got[1].is_err());
    }

    /// Held to public addresses, a pull from a registry at any other address,
    /// or at localhost, is refused before anything is asked of it: a manifest
    /// and a blob alike.
    #[tokio::test]
    async fn a_registry_that_is_not_public_is_refused() {
        let held = Pulls::new(1, 1, Hosts::new(true).unwrap()).unwrap();
        let digest = format!("sha256:{}", "0".repeat(64));
        for registry in ["127.0.0.1:5000", "http://10.0.0.5:5000", "localhost:5000"] {
            let reference = format!("{registry}/repo@{digest}");
            let manifest = held
                .manifest(ManifestRequest {
                    reference: reference.clone(),
                    registry_auth: vec![],
                })
                .await;
            assert!(matches!(manifest, Err(PullError::Refused)), "{registry}");
            let blob = held
                .blob(BlobRequest {
                    reference,
                    digest: digest.clone(),
                    size: fleet_stream::StreamLen::new(1).unwrap(),
                    registry_auth: vec![],
                })
                .await;
            assert!(matches!(blob, Err(PullError::Refused)), "{registry}");
        }
    }

    #[test]
    fn only_a_sha256_digest_names_a_blob() {
        let hex = "ab".repeat(32);
        assert!(parse_digest(&format!("sha256:{hex}")).is_ok());
        for bad in [
            hex.clone(),
            format!("sha512:{hex}"),
            format!("sha256:{}", &hex[..63]),
            format!("sha256:{hex}/../x"),
            format!("sha256:{}", "zz".repeat(32)),
        ] {
            assert!(parse_digest(&bad).is_err(), "{bad}");
        }
    }

    /// Only a bearer, or none, is sent to a registry, and a bearer only over TLS.
    #[test]
    fn a_registry_is_sent_a_bearer_or_nothing() {
        let tls = ClientProtocol::Https;
        assert!(matches!(
            build_auth(&tls, b"").unwrap(),
            RegistryAuth::Anonymous
        ));
        assert!(
            matches!(build_auth(&tls, b"Bearer t").unwrap(), RegistryAuth::Bearer(t) if t == "t")
        );
        for refused in [&b"Basic dTpw"[..], b"t", &[0xff, 0xfe]] {
            assert!(build_auth(&tls, refused).is_err());
        }
        let clear = ClientProtocol::Http;
        assert!(matches!(
            build_auth(&clear, b"").unwrap(),
            RegistryAuth::Anonymous
        ));
        assert!(matches!(
            build_auth(&clear, b"Bearer t"),
            Err(PullError::Refused)
        ));
    }

    /// gitlab.com's realm is trusted for its registry under the key oci-client
    /// looks it up by.
    #[test]
    fn gitlab_com_realm_is_trusted_for_its_registry() {
        let pulls = Pulls::new(1, 1, Hosts::new(false).unwrap()).unwrap();
        let pinned = format!(
            "registry.gitlab.com/group/project@sha256:{}",
            "0".repeat(64)
        );
        let reference = Reference::try_from(pinned.as_str()).unwrap();
        assert_eq!(
            pulls.token_origins[reference.resolve_registry()],
            [Url::parse("https://gitlab.com").unwrap()]
        );
    }

    /// A body past its cap is told by whose it was: the manifest asked for is
    /// too large, any other answer one a registry does not give.
    #[test]
    fn a_body_past_its_cap_is_told_by_whose_it_was() {
        let past = |asked| OciDistributionError::TransportError(Box::new(PastCap { asked }));
        assert!(matches!(classify(past(true)), PullError::TooLarge));
        assert!(matches!(classify(past(false)), PullError::Failed(_)));
    }

    mod registry {
        use axum::Router;
        use axum::body::Body as Answer;
        use axum::http::{StatusCode, header};
        use axum::routing::get;
        use sha2::{Digest, Sha256};

        use super::*;

        /// A registry on this machine answering as the router made for its
        /// origin does; and that origin.
        async fn registry(answers: impl FnOnce(&str) -> Router) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let app = answers(&origin);
            tokio::spawn(async move { axum::serve(listener, app).await });
            origin
        }

        /// A body with no end.
        fn endless() -> Answer {
            Answer::from_stream(futures::stream::repeat_with(|| {
                Ok::<_, std::convert::Infallible>(Bytes::from(vec![b'x'; 64 << 10]))
            }))
        }

        fn pulls() -> Pulls {
            Pulls::new(1, 1, Hosts::new(false).unwrap()).unwrap()
        }

        fn digest_of(bytes: &[u8]) -> String {
            format!("sha256:{:x}", Sha256::digest(bytes))
        }

        /// What a pull comes to, well before any deadline of its own: a body
        /// past its cap is not read to its end.
        async fn soon<T>(pull: impl Future<Output = T>) -> T {
            timeout(Duration::from_secs(10), pull)
                .await
                .expect("the pull ends at the cap")
        }

        fn manifest_of(reference: &str) -> ManifestRequest {
            ManifestRequest {
                reference: reference.to_string(),
                registry_auth: vec![],
            }
        }

        /// A manifest past its cap is too large, and its pull ends at the cap.
        #[tokio::test]
        async fn a_manifest_past_its_cap_is_too_large() {
            let origin = registry(|_| {
                Router::new().route("/v2/", get(|| async { "{}" })).route(
                    "/v2/repo/manifests/{reference}",
                    get(|| async { ([(header::CONTENT_TYPE, MANIFEST_ACCEPTS[0])], endless()) }),
                )
            })
            .await;
            let reference = format!("{origin}/repo@{}", digest_of(b"{}"));
            let got = soon(pulls().manifest(manifest_of(&reference))).await;
            assert!(matches!(got, Err(PullError::TooLarge)), "{got:?}");
        }

        /// A token past its cap ends the pull at the cap, as a registry that
        /// does not answer as one does.
        #[tokio::test]
        async fn a_token_past_its_cap_ends_the_pull() {
            let origin = registry(|origin| {
                let challenge = format!("Bearer realm=\"{origin}/token\",service=\"registry\"");
                let unauthorized = move || {
                    let challenge = challenge.clone();
                    async move {
                        (
                            StatusCode::UNAUTHORIZED,
                            [(header::WWW_AUTHENTICATE, challenge)],
                        )
                    }
                };
                Router::new()
                    .route("/v2/", get(unauthorized.clone()))
                    .route("/v2/repo/manifests/{reference}", get(unauthorized))
                    .route(
                        "/token",
                        get(|| async { ([(header::CONTENT_TYPE, "application/json")], endless()) }),
                    )
            })
            .await;
            let reference = format!("{origin}/repo@{}", digest_of(b"{}"));
            let got = soon(pulls().manifest(manifest_of(&reference))).await;
            assert!(matches!(got, Err(PullError::Failed(_))), "{got:?}");
        }

        /// An error's body past its cap ends the pull at the cap, a manifest's
        /// and a blob's alike.
        #[tokio::test]
        async fn an_error_past_its_cap_ends_the_pull() {
            let origin = registry(|_| {
                let broken = || async { (StatusCode::INTERNAL_SERVER_ERROR, endless()) };
                Router::new()
                    .route("/v2/", get(|| async { "{}" }))
                    .route("/v2/repo/manifests/{reference}", get(broken))
                    .route("/v2/repo/blobs/{digest}", get(broken))
            })
            .await;
            let reference = format!("{origin}/repo@{}", digest_of(b"{}"));
            let got = soon(pulls().manifest(manifest_of(&reference))).await;
            assert!(matches!(got, Err(PullError::Failed(_))), "{got:?}");
            let blob = soon(pulls().blob(BlobRequest {
                reference,
                digest: digest_of(b"blob"),
                size: fleet_stream::StreamLen::new(4).unwrap(),
                registry_auth: vec![],
            }))
            .await;
            assert!(matches!(blob, Err(PullError::Failed(_))));
        }

        /// What is within its caps comes whole: a manifest, and a blob through
        /// the redirect a registry sends it by.
        #[tokio::test]
        async fn a_pull_within_its_caps_comes_whole() {
            let manifest: &'static [u8] = br#"{"schemaVersion":2}"#;
            let blob: &'static [u8] = b"the blob's bytes";
            let origin = registry(|_| {
                Router::new()
                    .route("/v2/", get(|| async { "{}" }))
                    .route(
                        "/v2/repo/manifests/{reference}",
                        get(move || async move {
                            ([(header::CONTENT_TYPE, MANIFEST_ACCEPTS[0])], manifest)
                        }),
                    )
                    .route(
                        "/v2/repo/blobs/{digest}",
                        get(|| async {
                            (
                                StatusCode::TEMPORARY_REDIRECT,
                                [(header::LOCATION, "/storage/blob")],
                            )
                        }),
                    )
                    .route("/storage/blob", get(move || async move { blob }))
            })
            .await;
            let reference = format!("{origin}/repo@{}", digest_of(manifest));
            let got = pulls().manifest(manifest_of(&reference)).await;
            assert!(
                matches!(&got, Ok(Manifest(bytes)) if bytes == manifest),
                "{got:?}"
            );

            let (protocol, reference) = scheme(&reference);
            let reference = parse_ref(reference).unwrap();
            let pieces: Vec<Bytes> = pulls()
                .client(protocol, None)
                .pull_blob_stream(&reference, digest_of(blob).as_str())
                .await
                .unwrap()
                .stream
                .try_collect()
                .await
                .unwrap();
            assert_eq!(pieces.concat(), blob);
        }
    }
}
