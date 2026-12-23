//! Applicant-facing API: per-session endpoints used by the verification
//! frontend, plus the static frontend assets themselves. Each handler in
//! its own file for navigability; the round both `/connect` and `/input`
//! drive lives in `round`, the consent rule in `consent`, and the JSON view
//! types in `views`.
//!
//! Auth model mirrors the consumer API: a single `enforce` middleware,
//! attached per-route via `.layer(auth())`. See `auth.rs` for cache
//! semantics. `/status` (GET), `/attestation` (GET), `/state` (DELETE,
//! recovery path) and `/warmup` (POST, before the applicant has a key) are
//! intentionally unauthenticated and bypass the layer at the router.
//!
//! Static assets:
//! The applicant frontend is served from this same surface, compiled
//! into this binary rather than read from a directory — see
//! `crate::assets` and `build.rs`. So one launch digest covers both
//! the page and the handlers it calls, and an applicant asking what
//! code they are running has one number to check rather than two.
//!
//! The page is served at `/` and its files at their own paths; nothing
//! else. Its client-side routes live in the URL fragment
//! (`/#/session/<id>/...`), which a browser never sends, so every
//! in-page address arrives here as `/`. Any other path no API route
//! claimed is a 404 — see `crate::assets::lookup` for why the page is
//! not served there too.
//!
//! **Empty in dev:** a build that was not given the built page carries
//! no assets and answers 404. Run Vite (`pnpm dev`) alongside and let
//! it proxy API paths here — see `frontend/vite.config.ts`. An
//! attested build cannot be produced without the page at all; `build.rs`
//! refuses.

mod attestation;
mod auth;
mod callbacks;
mod connect;
mod consent;
mod form;
mod handoff;
mod input;
pub(crate) mod media_store;
mod persister;
mod reset;
mod round;
mod start;
mod status;
mod views;
mod warmup;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{from_fn, map_response};
use axum::response::{IntoResponse, Response};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;

use crate::state::AppState;

use self::auth::enforce;

/// Build the applicant-facing router with all route declarations.
/// Endpoint inventory lives here — colocated with auth posture and
/// static-asset wiring — so the surface is auditable in one place.
pub fn router(state: Arc<AppState>) -> Router {
    let auth = || from_fn(enforce);
    // A failed round weighs what its screen would: `round::weigh_failures`.
    let weigh = || map_response(round::weigh_failures);

    // Applicant API routes live under the same `/api/v1/sessions/...`
    // prefix as the consumer API (see `consumer::router`) for a consistent
    // surface across the two audiences. The page calls them by paths
    // relative to itself, so wherever the page was reached the calls
    // follow. The page is served by the fallback below, at the root and
    // at a session's link (`/<session id>`); its steps live in the
    // fragment.
    let routes = Router::new()
        .route("/api/v1/sessions/{id}/status", status::get_status())
        .route(
            "/api/v1/sessions/{id}/attestation",
            attestation::get_attestation(),
        )
        .route("/api/v1/sessions/{id}/state", reset::delete_state())
        .route("/api/v1/sessions/{id}/warmup", warmup::post_warmup())
        .route(
            "/api/v1/sessions/{id}/connect",
            connect::post_connect().layer(auth()).layer(weigh()),
        )
        .route(
            "/api/v1/sessions/{id}/start/{awaiting_seq}",
            start::post_start().layer(auth()).layer(weigh()),
        )
        .route(
            "/api/v1/sessions/{id}/input/{awaiting_seq}/{slot_id}",
            input::post_input().layer(auth()).layer(weigh()),
        )
        .route(
            "/api/v1/sessions/{id}/handoff",
            handoff::post_handoff().layer(auth()),
        )
        .route(
            "/api/v1/sessions/{id}/takeover",
            handoff::post_takeover().layer(auth()),
        )
        .route(
            "/api/v1/sessions/{id}/held",
            handoff::get_held().layer(auth()),
        );

    // The page, out of this binary. Not a directory the host named: it is
    // compiled in, so the bytes a browser runs are covered by the same launch
    // digest as the handlers above. A developer build has an empty table and
    // answers 404 — Vite serves the page on its own port there.
    let routes = routes.fallback(page);

    // Mark the bearer the applicant sends on /connect /input as
    // sensitive. See `consumer::router` for the rationale; same posture
    // applies here — http/2 HPACK side-channel + tracing-safe Debug
    // formatting. Applicant flow only uses `Authorization`; there's
    // no X-Session-Token equivalent on this surface.
    let routes = routes.layer(SetSensitiveRequestHeadersLayer::new([AUTHORIZATION]));

    // Outermost safety net: see consumer/mod.rs for rationale. Caches
    // panics from any source into clean 500s.
    routes.layer(CatchPanicLayer::new()).with_state(state)
}

/// What the page is allowed to be reached from.
///
/// The applicant is the sole auditor of a consent screen, so the screen must not
/// be paintable by anyone else: `frame-ancestors` stops it being framed,
/// `base-uri` stops a relative reference being re-pointed, and `object-src`
/// closes the one embed the other two do not cover.
///
/// Deliberately NOT a `default-src`. A strict source policy has to be checked
/// against what the bundler actually emits — Vite inlines module preloads — and
/// an unverified one that breaks the page is worse than a narrow one that holds.
const PAGE_POLICY: &str = "frame-ancestors 'none'; base-uri 'none'; object-src 'none'";

/// Milliseconds since the Unix epoch by api's clock, which the guest's time
/// sync holds to true time (`timesync::guard`).
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Serve the compiled-in page at `/`, and its files at their own paths, for
/// anything no API route claimed — see `crate::assets::lookup`. A file the
/// build compressed goes out compressed to a browser that takes it.
async fn page(method: Method, uri: Uri, headers: HeaderMap) -> Response {
    if !matches!(method, Method::GET | Method::HEAD) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(asset) = crate::assets::lookup(uri.path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let brotli = asset.brotli.filter(|_| {
        headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|accept| accept.to_str().ok())
            .is_some_and(crate::assets::accepts_brotli)
    });
    let mut response = (
        [
            (header::CONTENT_TYPE, asset.content_type),
            (header::CACHE_CONTROL, crate::assets::cache_control(asset)),
            (header::CONTENT_SECURITY_POLICY, PAGE_POLICY),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            // The page's address names the session, and the group and build
            // the gateway routed it to. A browser sends that whole address as
            // the `Referer` of every request the page makes, its own calls to
            // this api included — so none is sent.
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        brotli.unwrap_or(asset.bytes),
    )
        .into_response();
    if asset.brotli.is_some() {
        response
            .headers_mut()
            .insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    }
    if brotli.is_some() {
        response
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
    }
    response
}
