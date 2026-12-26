//! The HTTP control plane, served by kynos.
//!
//! The API lives under `/v1`; the probes and the Prometheus scrape keep
//! their conventional root paths. Every route — those included — is
//! described in one OpenAPI 3.2 document derived from the handlers and their
//! types, published at `GET /v1/openapi.json` and committed at
//! `docs/api/openapi.json`, where CI fails if it goes stale.
//!
//! [`v1`] holds the versioned operations, and `healthz` and `metrics` the
//! root routes: the probes `/livez`, `/readyz` and `/healthz`, and the
//! scrape `/metrics`; `metrics` also holds the observer that counts and times
//! every request by route and logs every 5xx at `ERROR`. What every operation shares sits beside them: [`ctx`]
//! is the context a handler runs against, [`security`] the bearer scheme and
//! the unauthenticated posture's gate, [`forwarded`] the real client behind
//! a trusted proxy, `headers` the headers every response carries, [`page`]
//! the cursor pagination, and [`validate`] the answer to a request that
//! breaks a declared constraint. `fault_injection` exists only in a
//! `fault-injection` build.

pub mod ctx;
#[cfg(feature = "fault-injection")]
pub(crate) mod fault_injection;
pub mod forwarded;
mod headers;
pub(crate) mod healthz;
mod metrics;
pub(crate) mod page;
pub mod security;
pub mod v1;
pub(crate) mod validate;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use kynos::extract::body::binary::Binary;
use kynos::http::media;
use kynos::middleware::catch_panic::PanicPolicy;
use kynos::openapi::Document;
use kynos::openapi::ExternalDocumentation;
use kynos::openapi::Info;
use kynos::openapi::License;
use kynos::prelude::*;
use kynos::router::policy::FallbackPolicy;
use kynos::router::policy::TrailingSlashPolicy;

use crate::http::ctx::AppCtx;
use crate::http::v1::Operations;

/// The published document, rendered once at startup and served verbatim.
#[derive(Clone)]
pub struct OpenApiJson(pub Arc<bytes::Bytes>);

/// Fetch this API's OpenAPI document.
///
/// OpenAPI 3.2 (Server-Sent Events need its `itemSchema`), derived from the
/// handlers and types the daemon runs, so it cannot drift from them. It needs
/// no credential: it describes the contract, not this daemon's state.
#[kynos::get("/v1/openapi.json", tag = Operations)]
pub async fn get_openapi(Inject(doc): Inject<OpenApiJson>) -> Binary<media::Json> {
    Binary::new(bytes::Bytes::clone(&doc.0))
}

/// Every route the daemon serves, as one router: the running service and
/// the document are both built from it.
fn router() -> Router<AppCtx, impl PanicPolicy, impl Sized, impl Sized> {
    // 32 hex digits from a keyed hash of a counter, keyed afresh at
    // startup: an id names one request across restarts too, and
    // reveals nothing about how many requests the daemon has served.
    let request_id = kynos::middleware::request_id::RequestId::new()
        .source(kynos::middleware::request_id::Random::new());
    // One event per request at each end, the closing one carrying the
    // status, the latency and the request id: the line an operator
    // quoting `X-Request-Id` is looking for. Read from the `RequestId`
    // mounted below, so the two agree on the header and on whether an
    // inbound id is echoed.
    let trace = kynos::middleware::trace::Trace::new().correlating(&request_id);
    let router = Router::<AppCtx>::new()
        .info(info())
        .external_docs(ExternalDocumentation::new(
            "https://github.com/d18580b/torrent/blob/master/docs/api/README.md",
        ))
        // On the router rather than a group, so every response — the
        // root routes and the 404/405 for an unknown path or method
        // included — carries them, and one id source serves every
        // request.
        .intercept(request_id)
        // After `RequestId`, whose id it reads from the request; before
        // everything else, so all of it runs in the span.
        .intercept(crate::http::headers::RequestSpan)
        // `Cache-Control: no-store` (every response describes live
        // daemon state, most of it readable only with a credential),
        // `Referrer-Policy: no-referrer` and
        // `X-Content-Type-Options: nosniff`.
        .intercept(kynos::middleware::security_headers::SecurityHeaders::new())
        .observe(trace)
        .not_found(FallbackPolicy::Problem)
        .method_not_allowed(FallbackPolicy::Problem)
        .trailing_slashes(TrailingSlashPolicy::Strict)
        .map_openapi(unmerge_body_stall_408)
        .mount(kynos::routes![
            healthz::get_live,
            healthz::get_ready,
            healthz::get_health,
            metrics::get_metrics,
            get_openapi
        ]);
    crate::http::v1::mount!(router)
}

/// What kynos prefixes to an operation's 408 description where it merges its
/// own stalled-body 408 into the daemon's.
const BODY_STALL_408: &str = "Request Timeout; ";

/// Puts each operation's 408 back as the daemon declares it.
///
/// kynos declares a 408 on every operation that reads a body, for its
/// request-body idle timer, and merges the daemon's 408 into it: the
/// description gains a leading `Request Timeout; ` and the 408 moves into
/// status order. The daemon turns that timer off
/// (`startup::http_stage`), so the 408 such an operation can send is the
/// daemon's own handler or body deadline; this drops the prefix and puts the
/// 408 last again, where the daemon's interceptors declare it.
fn unmerge_body_stall_408(document: &mut Document) {
    for item in document.paths.items.values_mut() {
        for operation in item.operations_mut() {
            let responses = &mut operation.responses.responses;
            let Some(kynos::openapi::RefOr::Item(response)) = responses.get_mut("408") else {
                continue;
            };
            let Some(own) = response
                .description
                .as_deref()
                .and_then(|description| description.strip_prefix(BODY_STALL_408))
            else {
                continue;
            };
            response.description = Some(own.to_owned());
            if let Some(timed_out) = responses.shift_remove("408") {
                responses.insert("408".to_owned(), timed_out);
            }
        }
    }
}

/// The running service for `state`, serving `openapi` at
/// `GET /v1/openapi.json`.
///
/// Its requests are counted and timed in `state.metrics` by route, every
/// route the service has written at zero before it is returned, so before
/// it serves.
pub fn service(
    state: crate::app_state::AppState,
    openapi: OpenApiJson,
) -> kynos::Result<kynos::router::service::Service<AppCtx>> {
    // Here rather than in `router()`, which the document shares: it holds
    // the sink, and an observer describes nothing.
    let requests = metrics::HttpMetrics::new(Arc::clone(&state.metrics));
    let service = router()
        .observe(requests.clone())
        .build(AppCtx::new(state, openapi))?;
    requests.seed(service.openapi());
    Ok(service)
}

/// The published document.
///
/// No document-level `security`: every operation declares its own, and a
/// default would be inherited by the ones that need no credential (the three
/// probes, this document, and those that sign in or carry a provider's
/// logout).
pub fn document() -> kynos::Result<Document> {
    router().openapi()
}

/// The document as the bytes `docs/api/openapi.json` holds: pretty-printed,
/// with a trailing newline.
pub fn document_json() -> anyhow::Result<String> {
    let doc = document().map_err(|e| anyhow::anyhow!("describe the API: {e}"))?;
    let mut json = serde_json::to_string_pretty(&doc)?;
    json.push('\n');
    Ok(json)
}

/// The document's `info`. Its `version` is the crate's, the one release-plz
/// moves and the release tag names, so a published document says which
/// release it describes; the API's own compatibility line is the `/v1` prefix.
fn info() -> Info {
    Info::new("torrentd", env!("CARGO_PKG_VERSION"))
        .with_summary("Control plane of a headless, multi-account torrent seeding daemon.")
        .with_description(
            "The `/v1` HTTP API of `torrentd`. Conventions — authentication, pagination, \
             errors, and what may change within v1 — are in `docs/api/README.md`; every \
             problem `type` URI resolves to a heading in `docs/api/problems.md`.",
        )
        .with_license(License::spdx("Apache-2.0", "Apache-2.0"))
}
