//! Where the hatch sends what a consumer names — a webhook, a broker's leg, a
//! registry's pull — and the clients they go out through.
//!
//! Held to the public internet, as the attested build holds it, the hatch
//! checks every host it is to send to by [`Hosts::check`], the same for all
//! three: a host written as an address must be a public one, and a name must
//! have addresses, every one of them public. The clients hold their connections
//! to the same, by the same resolver: they connect only to the public addresses
//! a name resolves to, so a name that answers the check one way and the
//! connection another gets nowhere. The client for webhooks and broker legs
//! follows no redirect, which would take it to a host no check saw. A
//! registry's follows redirects, which registries send blobs through, as
//! [`Registry`] says, and sends nothing — a token realm's request or a
//! redirect's included — to a host written as one the hatch does not send to.
//! A developer's build sends where it is told, loopback included.
//!
//! Names are looked up for their IPv4 addresses alone: the hatch has no IPv6,
//! so an IPv6 address a name has is one no connection of its could use.

use std::net::SocketAddr;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{GOOGLE, LookupIpStrategy, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use reqwest::{Method, RequestBuilder};
use url::{Host, Url};

use hatch_rpc::{is_public, public_as_written};

/// Whether this build holds what it sends to the public internet.
pub const PUBLIC_ONLY: bool = cfg!(feature = "sev-snp");

/// Why a resolver or a client could not be made.
pub type BuildError = Box<dyn std::error::Error + Send + Sync>;

/// Why a host is not one the hatch sends to.
#[derive(Debug, PartialEq, Eq)]
pub enum NotReached {
    /// Written as an address that is not public, or as localhost; a name with
    /// such an address; or no host at all.
    NotPublic,
    /// A name the resolver had no answer for, which it may have later.
    NoAnswer,
}

/// The hosts the hatch sends to.
#[derive(Clone)]
pub struct Hosts {
    /// What names are looked up by, for every check and for every connection
    /// the clients made with these hosts open; none where the hatch does not
    /// hold to public addresses.
    resolver: Option<TokioResolver>,
}

impl Hosts {
    /// The hosts of a hatch held to public addresses where `public_only`.
    pub fn new(public_only: bool) -> Result<Self, BuildError> {
        let resolver = if public_only { Some(resolver()?) } else { None };
        Ok(Self { resolver })
    }

    /// Whether the hatch sends to the host `url` names.
    pub async fn check(&self, url: &str) -> Result<(), NotReached> {
        let Some(resolver) = &self.resolver else {
            return Ok(());
        };
        if !public_as_written(url) {
            return Err(NotReached::NotPublic);
        }
        let url = Url::parse(url).map_err(|_| NotReached::NotPublic)?;
        let Some(Host::Domain(name)) = url.host() else {
            return Ok(());
        };
        let found = resolver
            .lookup_ip(name)
            .await
            .map_err(|_| NotReached::NoAnswer)?;
        let mut addresses = found.iter().peekable();
        if addresses.peek().is_some() && addresses.all(is_public) {
            Ok(())
        } else {
            Err(NotReached::NotPublic)
        }
    }
}

/// A resolver as reqwest's own — hickory, from the system's configuration or,
/// where that does not read, a public resolver's — for IPv4 alone.
fn resolver() -> Result<TokioResolver, BuildError> {
    let mut builder = TokioResolver::builder_tokio().unwrap_or_else(|_| {
        TokioResolver::builder_with_config(
            ResolverConfig::udp_and_tcp(&GOOGLE),
            TokioRuntimeProvider::default(),
        )
    });
    builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4Only;
    Ok(builder.build()?)
}

/// An HTTP client for the hosts consumers name: through no proxy, following no
/// redirect, and to no host its [`Hosts`] does not send to.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    hosts: Hosts,
}

impl Client {
    /// A client held to `hosts`, whose connections open within `connect` and
    /// whose every request ends within `total`. It makes its reqwest client
    /// itself, so nothing given it can follow a redirect or answer a name
    /// another way. It keeps no connection past its answer, as [`Registry`].
    pub fn new(hosts: Hosts, connect: Duration, total: Duration) -> Result<Self, BuildError> {
        let builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .pool_max_idle_per_host(0)
            .connect_timeout(connect)
            .timeout(total);
        let builder = match &hosts.resolver {
            Some(resolver) => builder.dns_resolver(PublicNames(resolver.clone())),
            None => builder,
        };
        Ok(Self {
            http: builder.build()?,
            hosts,
        })
    }

    /// A request to `url` where this client sends to it — an http(s) URL whose
    /// host its [`Hosts`] sends to — or none.
    pub async fn request(&self, method: Method, url: &str) -> Option<RequestBuilder> {
        let parsed = Url::parse(url).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return None;
        }
        self.hosts.check(url).await.ok()?;
        Some(self.http.request(method, parsed))
    }
}

/// The redirects one registry request is followed through, at most.
const REGISTRY_REDIRECTS: usize = 10;

/// Why a request to a registry got no answer.
pub type SendError = Box<dyn std::error::Error + Send + Sync>;

/// The HTTP a registry pull goes out through, held as [`Client`] is: through
/// no proxy, and to no host its [`Hosts`] does not send to — a request whose
/// host is written as one it does not send to, a token realm's say, is refused
/// unsent. Unlike [`Client`], it follows a registry's redirects, as
/// [`refused_hop`] allows.
///
/// It keeps no connection past its answer: every pull shares it, and a pool
/// would keep one connection open for every host and port a consumer's
/// registry redirects to, until the hatch has no descriptor left for anyone.
#[derive(Clone)]
pub struct Registry {
    follow: reqwest::Client,
    stop: reqwest::Client,
    public_only: bool,
}

impl Registry {
    /// A registry's HTTP held to `hosts`, whose connections open within
    /// `connect` and wait at most `read` between two reads.
    pub fn new(hosts: &Hosts, connect: Duration, read: Duration) -> Result<Self, BuildError> {
        let public_only = hosts.resolver.is_some();
        let builder = || {
            let builder = reqwest::Client::builder()
                .no_proxy()
                .pool_max_idle_per_host(0)
                .connect_timeout(connect)
                .read_timeout(read);
            match &hosts.resolver {
                Some(resolver) => builder.dns_resolver(PublicNames(resolver.clone())),
                None => builder,
            }
        };
        let redirects = Policy::custom(move |attempt| {
            match refused_hop(attempt.previous(), attempt.url(), public_only) {
                Some(why) => attempt.error(why),
                None => attempt.follow(),
            }
        });
        Ok(Self {
            follow: builder().redirect(redirects).build()?,
            stop: builder().redirect(Policy::none()).build()?,
            public_only,
        })
    }

    /// Sends `request`, following the registry's redirects where `follow`.
    pub async fn send(
        &self,
        request: reqwest::Request,
        follow: bool,
    ) -> Result<reqwest::Response, SendError> {
        if self.public_only && !public_as_written(request.url().as_str()) {
            return Err("a host the hatch does not send to".into());
        }
        let client = if follow { &self.follow } else { &self.stop };
        Ok(client.execute(request).await?)
    }
}

/// Why a registry's redirect to `to` is not followed, after requests to
/// `previous` (the registry's first, the one that redirects last); none where
/// it is. At most [`REGISTRY_REDIRECTS`]; never from TLS to the clear, which
/// would carry the consumer's bearer in it; never within a host past the
/// registry's, as reqwest puts the bearer back on a hop that stays on the host
/// of the hop before; and never to a host written as one the hatch does not
/// send to.
fn refused_hop(previous: &[Url], to: &Url, public_only: bool) -> Option<&'static str> {
    let from = previous.last();
    let past_registry = previous
        .first()
        .zip(from)
        .is_some_and(|(registry, from)| registry.origin() != from.origin());
    if previous.len() > REGISTRY_REDIRECTS {
        Some("too many redirects")
    } else if from.is_some_and(|from| from.scheme() == "https") && to.scheme() != "https" {
        Some("a redirect from TLS to the clear")
    } else if past_registry && from.is_some_and(|from| from.origin() == to.origin()) {
        Some("a redirect within a host past the registry's")
    } else if public_only && !public_as_written(to.as_str()) {
        Some("a redirect to a host the hatch does not send to")
    } else {
        None
    }
}

/// A name's addresses with every one that is not public dropped: a name left
/// with none does not resolve.
struct PublicNames(TokioResolver);

impl Resolve for PublicNames {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.0.clone();
        Box::pin(async move {
            let found = resolver.lookup_ip(name.as_str()).await?;
            let public: Vec<SocketAddr> = found
                .iter()
                .filter(|ip| is_public(*ip))
                .map(|ip| SocketAddr::new(ip, 0))
                .collect();
            if public.is_empty() {
                return Err(format!("{} has no public address", name.as_str()).into());
            }
            let addrs: Addrs = Box::new(public.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::{get, post};

    use super::*;

    fn hosts(public_only: bool) -> Hosts {
        Hosts::new(public_only).unwrap()
    }

    fn client(public_only: bool) -> Client {
        let (connect, total) = (Duration::from_secs(5), Duration::from_secs(15));
        Client::new(hosts(public_only), connect, total).unwrap()
    }

    /// Held to public addresses, a host written as any other address — in
    /// whatever spelling — or named localhost is not sent to, and an address
    /// of the internet is; not held, every host is.
    #[tokio::test]
    async fn a_host_is_sent_to_only_where_it_is_public() {
        let held = hosts(true);
        for refused in [
            "http://127.0.0.1:8080/hook",
            "http://2130706433/hook",
            "http://0x7f.1/hook",
            "http://[::1]/hook",
            "https://169.254.169.254/latest",
            "https://10.0.0.5:5000/",
            "http://localhost:5000/",
        ] {
            assert_eq!(
                held.check(refused).await,
                Err(NotReached::NotPublic),
                "{refused}"
            );
        }
        assert_eq!(held.check("https://1.1.1.1/hook").await, Ok(()));
        assert_eq!(hosts(false).check("http://127.0.0.1:8080/").await, Ok(()));
    }

    /// The client holds to its hosts, and to http(s): a URL it does not send
    /// to gets no request.
    #[tokio::test]
    async fn the_client_makes_no_request_its_hosts_refuse() {
        let held = client(true);
        for refused in [
            "http://127.0.0.1:8080/hook",
            "ftp://1.1.1.1/hook",
            "not a url",
        ] {
            assert!(
                held.request(Method::POST, refused).await.is_none(),
                "{refused}"
            );
        }
        assert!(
            held.request(Method::POST, "https://1.1.1.1/hook")
                .await
                .is_some()
        );
        let open = client(false);
        assert!(
            open.request(Method::POST, "http://127.0.0.1:8080/hook")
                .await
                .is_some()
        );
    }

    /// A redirect is the answer, not a place the client goes: the host it
    /// names is one no check saw.
    #[tokio::test]
    async fn the_client_follows_no_redirect() {
        let reached = Arc::new(AtomicBool::new(false));
        let seen = reached.clone();
        let app = Router::new()
            .route(
                "/first",
                post(|| async { (StatusCode::TEMPORARY_REDIRECT, [("location", "/second")]) }),
            )
            .route(
                "/second",
                post(move || async move { seen.store(true, Ordering::SeqCst) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let answer = client(false)
            .request(Method::POST, &format!("{origin}/first"))
            .await
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::TEMPORARY_REDIRECT);
        assert!(!reached.load(Ordering::SeqCst));
    }

    /// A registry's redirect is followed within its bound, never from TLS to
    /// the clear, never within a host past the registry's, and, held to public
    /// addresses, never to a host written as one that is not.
    #[test]
    fn a_registry_redirect_is_followed_only_where_it_may_go() {
        let url = |s: &str| Url::parse(s).unwrap();
        let tls = url("https://registry.example/v2/p/blobs/sha256:00");
        let clear = url("http://registry.example/v2/p/blobs/sha256:00");
        let cdn = url("https://cdn.example/blob");
        let (from_tls, from_clear) = (std::slice::from_ref(&tls), std::slice::from_ref(&clear));
        assert_eq!(refused_hop(from_tls, &cdn, true), None);
        assert_eq!(refused_hop(from_clear, &cdn, true), None);
        assert_eq!(refused_hop(from_clear, &clear, false), None);
        assert!(refused_hop(from_tls, &clear, false).is_some());
        let long = vec![tls.clone(); REGISTRY_REDIRECTS + 1];
        assert!(refused_hop(&long, &cdn, false).is_some());
        let private = url("https://10.0.0.5/blob");
        assert!(refused_hop(from_tls, &private, true).is_some());
        assert_eq!(refused_hop(from_tls, &private, false), None);

        // Within the registry's host a hop may stay; past it, a hop goes on
        // only to another host.
        let again = url("https://registry.example/v2/p/blobs/other");
        assert_eq!(
            refused_hop(&[tls.clone(), again.clone()], &tls, false),
            None
        );
        let away = [tls.clone(), cdn.clone()];
        assert!(refused_hop(&away, &url("https://cdn.example/other"), false).is_some());
        assert_eq!(
            refused_hop(&away, &url("https://storage.example/b"), false),
            None
        );
    }

    /// A bearer sent to a registry never reaches a second request within the
    /// host it redirected to: that hop is not made.
    #[tokio::test]
    async fn a_bearer_does_not_follow_a_redirect_within_another_host() {
        let reached = Arc::new(AtomicBool::new(false));
        let seen = reached.clone();
        let cdn_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cdn = format!("http://{}", cdn_listener.local_addr().unwrap());
        let cdn_app = Router::new()
            .route(
                "/first",
                get(|| async { (StatusCode::TEMPORARY_REDIRECT, [("location", "/second")]) }),
            )
            .route(
                "/second",
                get(move || async move { seen.store(true, Ordering::SeqCst) }),
            );
        tokio::spawn(async move { axum::serve(cdn_listener, cdn_app).await });
        let first = format!("{cdn}/first");
        let registry_app = Router::new().route(
            "/v2/p/blobs/b",
            get(move || async move { (StatusCode::TEMPORARY_REDIRECT, [("location", first)]) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blob = Url::parse(&format!(
            "http://{}/v2/p/blobs/b",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        tokio::spawn(async move { axum::serve(listener, registry_app).await });

        let registry = Registry::new(
            &hosts(false),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let mut request = reqwest::Request::new(Method::GET, blob);
        request
            .headers_mut()
            .insert("authorization", "Bearer t".parse().unwrap());
        assert!(registry.send(request, true).await.is_err());
        assert!(!reached.load(Ordering::SeqCst));
    }

    /// Serves one answer at a new address, and tells whether the client
    /// closed its connection once it had read it.
    async fn closed_once_answered<F, Fut>(send: F) -> bool
    where
        F: FnOnce(Url) -> Fut,
        Fut: Future<Output = ()>,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (mut head, mut piece) = (Vec::new(), [0u8; 1024]);
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut piece).await.unwrap();
                head.extend_from_slice(&piece[..n]);
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")
                .await
                .unwrap();
            // The client's end closes, or stays open for its pool.
            tokio::time::timeout(Duration::from_secs(2), socket.read(&mut piece)).await
        });
        send(url).await;
        server.await.unwrap().is_ok()
    }

    /// No connection is kept past its answer, by a registry's HTTP or by the
    /// client for webhooks and broker legs: a consumer that names many hosts
    /// or ports leaves nothing open behind it.
    #[tokio::test]
    async fn a_connection_is_closed_once_answered() {
        let registry = Registry::new(
            &hosts(false),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let client = client(false);
        // Both outlive their answers, as the hatch's do: a pool of theirs would
        // hold the connection open while they last.
        let (registry, client) = (&registry, &client);
        let pulled = closed_once_answered(|url| async move {
            let answer = registry
                .send(reqwest::Request::new(Method::GET, url), true)
                .await
                .unwrap();
            assert_eq!(answer.bytes().await.unwrap(), "{}");
        })
        .await;
        assert!(pulled, "a registry connection was kept open");
        let sent = closed_once_answered(|url| async move {
            let answer = client
                .request(Method::POST, url.as_str())
                .await
                .unwrap()
                .send()
                .await
                .unwrap();
            assert_eq!(answer.bytes().await.unwrap(), "{}");
        })
        .await;
        assert!(sent, "a webhook connection was kept open");
    }

    /// Held to public addresses, a registry request to a host written as any
    /// other — a token realm on a private network, say — is not sent; not
    /// held, it is.
    #[tokio::test]
    async fn a_registry_request_goes_only_where_its_hosts_send() {
        let reached = Arc::new(AtomicBool::new(false));
        let seen = reached.clone();
        let app = Router::new().route(
            "/token",
            get(move || async move { seen.store(true, Ordering::SeqCst) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token =
            Url::parse(&format!("http://{}/token", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });

        let (connect, read) = (Duration::from_secs(5), Duration::from_secs(5));
        let request = || reqwest::Request::new(Method::GET, token.clone());
        let held = Registry::new(&hosts(true), connect, read).unwrap();
        assert!(held.send(request(), false).await.is_err());
        assert!(!reached.load(Ordering::SeqCst));
        let open = Registry::new(&hosts(false), connect, read).unwrap();
        assert!(open.send(request(), false).await.is_ok());
        assert!(reached.load(Ordering::SeqCst));
    }

    /// A connection's name resolves to its public addresses alone: a name with
    /// none does not resolve at all.
    #[tokio::test]
    async fn a_connection_resolves_to_public_addresses_alone() {
        let names = PublicNames(resolver().unwrap());
        assert!(
            names
                .resolve(Name::from_str("localhost").unwrap())
                .await
                .is_err()
        );
    }
}
