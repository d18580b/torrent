//! Session tokens: exchanging the operator password, or a sign-in with an
//! OpenID Connect provider ([`crate::auth::oidc`]), for a bearer token, and
//! giving it back.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

use kynos::di::Provides;
use kynos::extract::body::form::Form;
use kynos::extract::connection::ConnectInfo;
use kynos::extract::connection::Connection;
use kynos::extract::connection::TransportAddress;
use kynos::extract::describe::Describe;
use kynos::extract::link::Link;
use kynos::extract::FromRequestParts;
use kynos::http::Parts;
use kynos::prelude::*;
use kynos::router::operation::OperationCx;
use kynos::security::auth::Scoped;
use kynos::HeaderParams;
use serde::Deserialize;
use serde::Serialize;
use torrentd_engine::MetricsSink;
use tracing::info;
use tracing::warn;

use crate::app_state::AppState;
use crate::auth::oidc;
use crate::auth::oidc::Oidc;
use crate::auth::oidc::SignInError;
use crate::auth::Admission;
use crate::auth::LoginClient;
use crate::auth::Scope;
use crate::http::forwarded::Client;
use crate::http::security::Bearer;
use crate::http::security::Caller;
use crate::http::security::Read;
use crate::http::v1::Sessions;
use crate::http::validate::ValidationFailed;

/// The operator password, exchanged for a session token.
#[derive(Deserialize, Schema)]
#[serde(deny_unknown_fields)]
pub struct CreateSession {
    /// The operator password `[auth] password_hash` was made from.
    pub password: String,
}

/// A newly issued session token.
#[derive(Debug, Schema, Serialize)]
pub struct SessionGrant {
    /// The bearer token (`tds_…`). Send it as `Authorization: Bearer <token>`.
    /// It is shown once: the daemon keeps only its hash.
    pub token: String,
    /// Always `Bearer`.
    pub token_type: String,
    /// What the token may do: `read` and `write` for the operator password,
    /// and what the person's roles map to for `POST /v1/oidc/sessions`.
    pub scopes: Vec<Scope>,
    /// When the token stops working, unless revoked sooner.
    pub expires_at: jiff::Timestamp,
}

/// Who the presented credential is.
#[derive(Debug, Schema, Serialize)]
pub struct Principal {
    /// `session` for a token from `POST /v1/sessions` or
    /// `POST /v1/oidc/sessions`, `token` for a static
    /// token from the config, `anonymous` when authentication is disabled.
    pub kind: PrincipalKind,
    /// The static token's configured name; `null` for any other kind.
    pub name: Option<String>,
    /// The provider's `sub` for the person an OpenID Connect sign-in
    /// identified; `null` for any other credential.
    pub subject: Option<String>,
    /// What the credential may do.
    pub scopes: Vec<Scope>,
    /// When a session token expires; `null` for any other kind.
    pub expires_at: Option<jiff::Timestamp>,
}

/// What kind of credential authenticated a request.
#[derive(Clone, Copy, Debug, Schema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// A session token from `POST /v1/sessions` or `POST /v1/oidc/sessions`.
    Session,
    /// A static token from the config's `[[auth.token]]`.
    Token,
    /// No credential: the daemon runs with authentication disabled.
    Anonymous,
}

/// `Retry-After`, on a throttled request.
#[derive(Debug, HeaderParams)]
pub struct RetryAfter {
    /// Seconds to wait before trying again.
    #[header(rename = "Retry-After")]
    retry_after: u64,
}

/// Why a session was not issued.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum CreateSessionError {
    /// The password is wrong. Which part is never said.
    #[error("invalid password")]
    #[problem(status = 401, title = "Invalid credentials")]
    InvalidCredentials,
    /// The daemon runs with `allow_unauthenticated`; there is no session to
    /// create.
    #[error(
        "this daemon runs without authentication (allow_unauthenticated = true). There is no \
         session to create; access control belongs to whatever sits in front of it. Configure \
         [auth] to log in here."
    )]
    #[problem(status = 409, title = "Authentication is not configured")]
    AuthNotConfigured,
    /// The daemon runs with `[auth] password_sign_in = false`.
    #[error("password sign-in is off on this daemon; sign in with its OpenID Connect provider")]
    #[problem(status = 403, title = "Password sign-in is off")]
    PasswordSignInDisabled,
    /// Too many failed attempts from this client, or the daemon-wide
    /// password-verification budget is spent.
    #[error("{detail}")]
    #[problem(status = 429, title = "Too many login attempts")]
    LoginThrottled {
        detail: &'static str,
        /// Seconds until another attempt is admitted; also in `Retry-After`.
        #[problem(extension)]
        retry_after_secs: u64,
        #[problem(headers)]
        retry: RetryAfter,
    },
}

/// The client behind a request, as far as `trusted_proxies` lets the daemon
/// know it. Not a parameter: the headers it reads are the proxy's, and a
/// client that sets them itself is ignored.
pub struct ClientAddr {
    pub client: Client,
    /// Who the login throttle counts the request against: the client's
    /// address, every unix-socket caller as one client of its own, or, where
    /// neither is known, nobody in particular.
    pub login: LoginClient,
}

impl<C: Provides<Arc<AppState>> + Sync> FromRequestParts<C> for ClientAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, context: &C) -> Result<Self, Self::Rejection> {
        // A connection with no IP peer has no client address to resolve.
        let peer: Option<SocketAddr> = ConnectInfo::from_request_parts(parts, context)
            .await
            .ok()
            .map(|ConnectInfo(peer)| peer);
        let over_socket = parts
            .extensions
            .get::<Connection>()
            .is_some_and(|c| matches!(c.peer(), TransportAddress::Unix(_)));
        let state = context.provide();
        let client = crate::http::forwarded::resolve(peer, &parts.headers, &state.trusted_proxies);
        let login = if over_socket {
            LoginClient::Socket
        } else {
            LoginClient::from(client.ip)
        };
        Ok(Self { client, login })
    }
}

impl Describe for ClientAddr {
    fn describe(operation: &mut OperationCx<'_>) {
        // ignore-result: not a result; the client address adds nothing to
        // the operation's description.
        let _ = operation;
    }
}

/// Exchange the operator password for a session token.
///
/// The token carries `read` and `write` and expires after
/// `[auth] session_ttl_secs` (`GET /v1/server` reports it). Failed attempts
/// are throttled per client, and attempts spend from one daemon-wide budget
/// for the memory-hard password hash. Once that budget is spent, a client
/// that has logged in since the daemon started spends from a small reserve
/// that only such clients share instead. Either limit answers
/// `429 login-throttled` with `Retry-After`.
#[kynos::post("/sessions", tag = Sessions)]
pub async fn create_session(
    Inject(s): Inject<Arc<AppState>>,
    addr: ClientAddr,
    current: Link<get_current_session>,
    Json(body): Json<CreateSession>,
) -> Result<Created<Json<SessionGrant>>, CreateSessionError> {
    let ClientAddr { client, login } = addr;
    let Some(auth) = s.auth.as_ref() else {
        return Err(CreateSessionError::AuthNotConfigured);
    };
    if !auth.config.password_sign_in {
        return Err(CreateSessionError::PasswordSignInDisabled);
    }
    let client_ip = client.ip.map(|i| i.to_string()).unwrap_or_default();
    let refused = |reason: &str| {
        s.metrics
            .inc_counter("auth_login_failures_total", &[("reason", reason)]);
    };
    let throttled = |detail: &'static str, wait: std::time::Duration| {
        let secs = wait.as_secs().max(1);
        CreateSessionError::LoginThrottled {
            detail,
            retry_after_secs: secs,
            retry: RetryAfter { retry_after: secs },
        }
    };

    // Argon2id costs ~50 ms of CPU on purpose. Unthrottled, an
    // unauthenticated caller can spend the whole machine's CPU on password
    // verification. kynos has already refused any body that is not a
    // well-formed `CreateSession`, and any body that took longer than
    // `REQUEST_DEADLINE` to arrive, so nothing malformed reaches this.
    if let Some(wait) = auth.throttle.retry_after(login) {
        warn!(
            target: "torrentd::auth",
            client_ip,
            retry_after_secs = wait.as_secs(),
            "login throttled after repeated failures",
        );
        refused("throttled");
        return Err(throttled(
            "too many failed attempts; try again shortly",
            wait,
        ));
    }

    // The daemon-wide ceiling, spent only by a request that is about to run
    // the KDF. The per-client consult above cannot bound this on its own:
    // every address a caller holds brings a bucket of its own, so without
    // one shared budget the Argon2 rate — and the guessing rate — scale with
    // the number of addresses. A client that has logged in before falls back
    // on a reserve once it is spent, so a few polling addresses cannot keep
    // a returning operator out. See `LoginThrottle`.
    match auth.throttle.admit_verification(login) {
        Ok(Admission::Shared) => {}
        Ok(Admission::Reserve) => {
            warn!(
                target: "torrentd::auth",
                client_ip,
                "login admitted from the returning-client reserve: \
                 daemon-wide password verification budget spent",
            );
        }
        Err(wait) => {
            warn!(
                target: "torrentd::auth",
                client_ip,
                retry_after_secs = wait.as_secs(),
                "login refused: daemon-wide password verification budget spent",
            );
            refused("verification_budget");
            return Err(throttled(
                "too many login attempts; try again shortly",
                wait,
            ));
        }
    }

    // ~50 ms of deliberate CPU per call: run on the blocking pool, not on an
    // async worker, so a burst of logins cannot stall every other request the
    // runtime is serving. A join failure (the KDF panicked) never
    // authenticates.
    let verifier = auth.clone();
    let verified =
        crate::startup::tasks::spawn_blocking(move || verifier.verify_password(&body.password))
            .await
            .unwrap_or_else(|e| {
                warn!(
                    target: "torrentd::auth",
                    client_ip,
                    error.cause = %e,
                    "password verification task failed",
                );
                false
            });
    if !verified {
        auth.throttle.note_failure(login);
        // No detail about which part was wrong, and no username to enumerate.
        warn!(target: "torrentd::auth", client_ip, "failed login attempt");
        refused("bad_password");
        return Err(CreateSessionError::InvalidCredentials);
    }
    auth.throttle.note_success(login);

    let (token, expires_at) = auth.sessions.create();
    info!(
        target: "torrentd::auth",
        client_ip,
        via_https = client.secure,
        "session issued",
    );
    Ok(Created::at(
        current.uri(()),
        Json(SessionGrant {
            token,
            token_type: "Bearer".to_owned(),
            scopes: vec![Scope::Read, Scope::Write],
            expires_at: timestamp(expires_at),
        }),
    ))
}

/// The ways to sign in that this daemon has on.
#[derive(Debug, Schema, Serialize)]
pub struct SignInMethods {
    /// Whether `POST /v1/sessions` exchanges the operator password.
    pub password: bool,
    /// Sign-in with an OpenID Connect provider; `null` where it is not
    /// configured.
    pub oidc: Option<OidcSignIn>,
}

/// Sign-in with an OpenID Connect provider.
#[derive(Debug, Schema, Serialize)]
pub struct OidcSignIn {
    /// The provider's issuer URL.
    pub issuer: String,
    /// Lifetime of a session token from `POST /v1/oidc/sessions`, in seconds.
    pub session_ttl_secs: u64,
}

/// List the ways to sign in.
///
/// Needs no credential, so a client can ask before it has one. Where
/// authentication is disabled there is nothing to sign in to, and every way
/// is off. The provider is not contacted, so one that is down is still
/// listed.
#[kynos::get("/sign-in", tag = Sessions)]
pub async fn get_sign_in(Inject(s): Inject<Arc<AppState>>) -> Json<SignInMethods> {
    let config = s.auth.as_ref().map(|auth| &auth.config);
    Json(SignInMethods {
        password: config.is_some_and(|c| c.password_sign_in),
        oidc: config.and_then(|c| c.oidc.as_ref()).map(|c| OidcSignIn {
            issuer: c.issuer.clone(),
            session_ttl_secs: c.session_ttl_secs,
        }),
    })
}

/// Where the provider's redirect is to bring the authorization code.
#[derive(Deserialize, Schema)]
#[serde(deny_unknown_fields)]
pub struct StartOidcAuthorization {
    /// The client's own listener: `http` on `127.0.0.1` or `[::1]`, with a
    /// port, and no query or fragment. The provider must allow it for the
    /// daemon's client (RFC 8252 has it ignore the port).
    pub redirect_uri: String,
}

/// A sign-in to finish in a browser.
#[derive(Debug, Schema, Serialize)]
pub struct OidcAuthorization {
    /// Names this sign-in to `POST /v1/oidc/sessions`.
    pub authorization_id: String,
    /// The provider's page to open in the person's browser.
    pub authorization_url: String,
    /// The `state` the redirect carries. A redirect carrying another is not
    /// this sign-in's.
    pub state: String,
    /// When this sign-in can no longer be finished.
    pub expires_at: jiff::Timestamp,
}

/// A sign-in to finish on any device with a browser.
#[derive(Debug, Schema, Serialize)]
pub struct OidcDeviceAuthorization {
    /// Names this sign-in to `POST /v1/oidc/sessions`.
    pub device_authorization_id: String,
    /// The code the person enters at `verification_uri`.
    pub user_code: String,
    /// The provider's page to open.
    pub verification_uri: String,
    /// The same page with the code filled in; `null` where the provider
    /// offers none.
    pub verification_uri_complete: Option<String>,
    /// Seconds to wait between calls of `POST /v1/oidc/sessions`.
    pub interval_secs: u64,
    /// When this sign-in can no longer be finished.
    pub expires_at: jiff::Timestamp,
}

/// The sign-in to finish, tagged by `kind`.
#[derive(Deserialize, Schema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CreateOidcSession {
    /// One begun by `POST /v1/oidc/authorizations`, whose redirect arrived.
    /// It can be tried once, whatever the outcome.
    Code {
        /// The sign-in's `authorization_id`.
        authorization_id: String,
        /// The redirect's `code`.
        code: String,
        /// The redirect's `state`.
        state: String,
    },
    /// One begun by `POST /v1/oidc/device-authorizations`.
    Device {
        /// The sign-in's `device_authorization_id`.
        device_authorization_id: String,
    },
}

/// A provider's logout request.
#[derive(Deserialize, Schema)]
pub struct EndOidcSessions {
    /// The provider's signed logout token.
    pub logout_token: String,
}

/// Why a sign-in with the provider did not begin.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum OidcStartError {
    /// The daemon has no `[auth.oidc]`.
    #[error("this daemon has no OpenID Connect provider; [auth.oidc] configures one")]
    #[problem(status = 409, title = "OpenID Connect sign-in is not configured")]
    OidcNotConfigured,
    /// Too many sign-ins were begun lately, by this client or by everyone.
    #[error("too many sign-ins were begun; try again shortly")]
    #[problem(status = 429, title = "Too many login attempts")]
    LoginThrottled {
        /// Seconds until another attempt is admitted; also in `Retry-After`.
        #[problem(extension)]
        retry_after_secs: u64,
        #[problem(headers)]
        retry: RetryAfter,
    },
    /// The provider could not be reached, or did not answer as one.
    #[error(transparent)]
    #[problem(transparent)]
    Unavailable(#[from] ProviderUnavailable),
}

/// The provider could not be reached, or did not answer as one.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum ProviderUnavailable {
    /// The daemon's log says why. Sessions already issued are unaffected.
    #[error(
        "the OpenID Connect provider could not be used; the daemon's log says why. Sessions \
         already issued keep working"
    )]
    #[problem(status = 503, title = "The identity provider is unavailable")]
    IdentityProviderUnavailable,
}

/// Why a browser sign-in did not begin.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum StartOidcAuthorizationError {
    #[error(transparent)]
    #[problem(transparent)]
    Start(#[from] OidcStartError),
    /// The redirect URI is not a loopback listener's.
    #[error(transparent)]
    #[problem(transparent)]
    ValidationFailed(#[from] ValidationFailed),
}

/// Why a device sign-in did not begin.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum StartOidcDeviceError {
    #[error(transparent)]
    #[problem(transparent)]
    Start(#[from] OidcStartError),
    /// The provider has no device authorization endpoint.
    #[error("the OpenID Connect provider offers no device sign-in; sign in with a browser")]
    #[problem(status = 409, title = "The provider offers no device sign-in")]
    DeviceSignInUnsupported,
}

/// Why a sign-in with the provider issued no session.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum CreateOidcSessionError {
    /// The daemon has no `[auth.oidc]`.
    #[error("this daemon has no OpenID Connect provider; [auth.oidc] configures one")]
    #[problem(status = 409, title = "OpenID Connect sign-in is not configured")]
    OidcNotConfigured,
    /// The person has not finished at the provider's page.
    #[error("the sign-in is not finished at the provider yet")]
    #[problem(status = 409, title = "The sign-in is not finished")]
    SignInPending {
        /// Seconds to wait before asking again.
        #[problem(extension)]
        retry_after_secs: u64,
    },
    /// No such sign-in: never begun, already finished, or out of time.
    #[error("no such sign-in is under way: it was finished, or ran out of time; begin another")]
    #[problem(status = 404, title = "No such sign-in")]
    SignInNotFound,
    /// The provider refused the person, or what it returned did not verify.
    #[error("the sign-in was refused; the daemon's log says why")]
    #[problem(status = 403, title = "The sign-in was refused")]
    OidcSignInRefused,
    /// The person is known, and none of their roles is in `[auth.oidc] roles`.
    #[error("you are signed in at the provider, but no role of yours may use this daemon")]
    #[problem(status = 403, title = "No role grants access")]
    NoMappedRole,
    /// The provider could not be reached, or did not answer as one.
    #[error(transparent)]
    #[problem(transparent)]
    Unavailable(#[from] ProviderUnavailable),
}

/// Why a provider's logout ended nothing.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum EndOidcSessionsError {
    /// The daemon has no `[auth.oidc]`, or its `backchannel_logout` is off.
    #[error("this daemon accepts no logout tokens; [auth.oidc] backchannel_logout turns them on")]
    #[problem(status = 409, title = "Back-channel logout is not configured")]
    BackchannelLogoutNotConfigured,
    /// The logout token did not verify, or could not be checked. `400` for
    /// both, as OpenID Connect Back-Channel Logout has it.
    #[error("the logout token was refused: {reason}")]
    #[problem(status = 400, title = "The logout token was refused")]
    LogoutTokenRefused { reason: &'static str },
}

/// `client`'s address, for a log line.
fn ip_of(client: &Client) -> String {
    client.ip.map(|ip| ip.to_string()).unwrap_or_default()
}

/// The configured provider, for the operations that need one.
fn provider(s: &AppState) -> Option<Arc<Oidc>> {
    s.auth.as_ref()?.oidc.clone()
}

fn count_refusal(s: &AppState, reason: &str) {
    s.metrics
        .inc_counter("auth_login_failures_total", &[("reason", reason)]);
}

/// Log and count a provider that could not be used.
fn unavailable(s: &AppState, client: &Client, why: &str) -> ProviderUnavailable {
    warn!(
        target: "torrentd::auth",
        client_ip = ip_of(client),
        error.cause = why,
        "OpenID Connect sign-in failed: the provider could not be used",
    );
    count_refusal(s, "oidc_unavailable");
    ProviderUnavailable::IdentityProviderUnavailable
}

/// The provider, once `addr` may begin a sign-in with it.
///
/// Every sign-in begun counts as an attempt, and one finished clears the
/// client's, so a loop that never finishes is locked out as a password
/// guesser is, and costs the provider no more than that.
fn begin(s: &AppState, addr: &ClientAddr) -> Result<Arc<Oidc>, OidcStartError> {
    let oidc = provider(s).ok_or(OidcStartError::OidcNotConfigured)?;
    let admitted = match oidc.throttle.retry_after(addr.login) {
        Some(wait) => Err(wait),
        None => oidc.throttle.admit_verification(addr.login).map(|_| ()),
    };
    if let Err(wait) = admitted {
        let secs = wait.as_secs().max(1);
        warn!(
            target: "torrentd::auth",
            client_ip = ip_of(&addr.client),
            retry_after_secs = secs,
            "OpenID Connect sign-in throttled",
        );
        count_refusal(s, "oidc_throttled");
        return Err(OidcStartError::LoginThrottled {
            retry_after_secs: secs,
            retry: RetryAfter { retry_after: secs },
        });
    }
    oidc.throttle.note_failure(addr.login);
    Ok(oidc)
}

/// When something that lasts `lifetime` from now ends.
fn ends_in(lifetime: std::time::Duration) -> jiff::Timestamp {
    timestamp(SystemTime::now() + lifetime)
}

/// Begin signing in with a browser.
///
/// The authorization code flow with PKCE. Listen on `redirect_uri`, open
/// `authorization_url` in the person's browser, and give the `code` and
/// `state` the redirect brings to `POST /v1/oidc/sessions`. The daemon keeps
/// the PKCE verifier and checks the nonce itself. Beginning is throttled per
/// client and daemon-wide, apart from the password's throttle.
#[kynos::post("/oidc/authorizations", tag = Sessions)]
pub async fn start_oidc_authorization(
    Inject(s): Inject<Arc<AppState>>,
    addr: ClientAddr,
    Json(body): Json<StartOidcAuthorization>,
) -> Result<Json<OidcAuthorization>, StartOidcAuthorizationError> {
    if !oidc::is_loopback_redirect(&body.redirect_uri) {
        return Err(ValidationFailed::at(
            "/redirect_uri",
            "must be http://127.0.0.1:PORT/PATH or http://[::1]:PORT/PATH",
        )
        .into());
    }
    let oidc = begin(&s, &addr)?;
    let started = oidc
        .start_code(&body.redirect_uri)
        .await
        .map_err(|e| OidcStartError::from(unavailable(&s, &addr.client, &e.to_string())))?;
    Ok(Json(OidcAuthorization {
        authorization_id: started.id,
        authorization_url: started.url,
        state: started.state,
        expires_at: ends_in(started.lifetime),
    }))
}

/// Begin signing in on another device.
///
/// The device authorization grant (RFC 8628), for a client with no browser.
/// Show the person `verification_uri` and `user_code`, then call
/// `POST /v1/oidc/sessions` every `interval_secs` until it answers something
/// other than `409 sign-in-pending`. Throttled with
/// `POST /v1/oidc/authorizations`.
#[kynos::post("/oidc/device-authorizations", tag = Sessions)]
pub async fn start_oidc_device_authorization(
    Inject(s): Inject<Arc<AppState>>,
    addr: ClientAddr,
) -> Result<Json<OidcDeviceAuthorization>, StartOidcDeviceError> {
    let oidc = begin(&s, &addr)?;
    let started = oidc.start_device().await.map_err(|e| match e {
        SignInError::DeviceUnsupported => StartOidcDeviceError::DeviceSignInUnsupported,
        e => OidcStartError::from(unavailable(&s, &addr.client, &e.to_string())).into(),
    })?;
    Ok(Json(OidcDeviceAuthorization {
        device_authorization_id: started.id,
        user_code: started.user_code,
        verification_uri: started.verification_uri,
        verification_uri_complete: started.verification_uri_complete,
        interval_secs: started.interval.as_secs(),
        expires_at: ends_in(started.lifetime),
    }))
}

/// Exchange a finished provider sign-in for a session token.
///
/// The token carries the scopes `[auth.oidc] roles` maps the person's roles
/// to, and expires after `[auth.oidc] session_ttl_secs` (`GET /v1/sign-in`
/// reports it). A person none of whose roles is mapped gets
/// `403 no-mapped-role` and no session.
#[kynos::post("/oidc/sessions", tag = Sessions)]
pub async fn create_oidc_session(
    Inject(s): Inject<Arc<AppState>>,
    addr: ClientAddr,
    current: Link<get_current_session>,
    Json(body): Json<CreateOidcSession>,
) -> Result<Created<Json<SessionGrant>>, CreateOidcSessionError> {
    let since = std::time::Instant::now();
    let (Some(auth), Some(oidc)) = (s.auth.as_ref(), provider(&s)) else {
        return Err(CreateOidcSessionError::OidcNotConfigured);
    };
    let client_ip = ip_of(&addr.client);
    let identified = match &body {
        CreateOidcSession::Code {
            authorization_id,
            code,
            state,
        } => oidc.finish_code(authorization_id, code, state).await,
        CreateOidcSession::Device {
            device_authorization_id,
        } => oidc.poll_device(device_authorization_id).await,
    };
    let identity = identified.map_err(|e| match e {
        SignInError::NotFound => CreateOidcSessionError::SignInNotFound,
        SignInError::Pending(wait) => CreateOidcSessionError::SignInPending {
            // Rounded up, so a client that waits this long is not early.
            retry_after_secs: wait.as_millis().div_ceil(1000) as u64,
        },
        SignInError::NoRole { sub, reason } => {
            warn!(
                target: "torrentd::auth",
                client_ip,
                sub,
                reason,
                "OpenID Connect sign-in refused: no role grants access",
            );
            count_refusal(&s, "oidc_refused");
            CreateOidcSessionError::NoMappedRole
        }
        SignInError::Refused(reason) => {
            warn!(
                target: "torrentd::auth",
                client_ip,
                reason,
                "OpenID Connect sign-in refused",
            );
            count_refusal(&s, "oidc_refused");
            CreateOidcSessionError::OidcSignInRefused
        }
        e @ (SignInError::Unavailable(_) | SignInError::DeviceUnsupported) => {
            unavailable(&s, &addr.client, &e.to_string()).into()
        }
    })?;
    let ttl = std::time::Duration::from_secs(oidc.config.session_ttl_secs);
    let sub = identity.person.sub.clone();
    let scopes = identity.scopes;
    let Some((token, expires_at)) =
        auth.sessions
            .create_for(identity.person, scopes.clone(), ttl, since)
    else {
        warn!(
            target: "torrentd::auth",
            client_ip,
            sub,
            "OpenID Connect sign-in refused: the provider logged this person out meanwhile",
        );
        count_refusal(&s, "oidc_refused");
        return Err(CreateOidcSessionError::OidcSignInRefused);
    };
    oidc.throttle.note_success(addr.login);
    info!(
        target: "torrentd::auth",
        client_ip,
        via_https = addr.client.secure,
        sub,
        ?scopes,
        "session issued",
    );
    Ok(Created::at(
        current.uri(()),
        Json(SessionGrant {
            token,
            token_type: "Bearer".to_owned(),
            scopes,
            expires_at: timestamp(expires_at),
        }),
    ))
}

/// End the sessions a provider's logout token names.
///
/// OpenID Connect Back-Channel Logout, for the provider to call: register
/// this URL as the client's back-channel logout URI. It ends every session of
/// the person the token names, or, for a token naming only a provider session
/// (`sid`), those begun in it, and closes their event streams within a
/// second or so. The token's signature is the credential. Answers `200` whether or
/// not a session was left to end.
#[kynos::post("/oidc/backchannel-logout", tag = Sessions)]
pub async fn end_oidc_sessions(
    Inject(s): Inject<Arc<AppState>>,
    addr: ClientAddr,
    Form(body): Form<EndOidcSessions>,
) -> Result<(), EndOidcSessionsError> {
    let (Some(auth), Some(oidc)) = (
        s.auth.as_ref(),
        provider(&s).filter(|oidc| oidc.config.backchannel_logout),
    ) else {
        return Err(EndOidcSessionsError::BackchannelLogoutNotConfigured);
    };
    let client_ip = ip_of(&addr.client);
    let target = oidc.logout_target(&body.logout_token).await.map_err(|e| {
        let (reason, cause) = match e {
            oidc::TokenError::Invalid(reason) => (reason, None),
            oidc::TokenError::Unavailable(why) => {
                ("the provider's keys are unavailable", Some(why))
            }
        };
        warn!(
            target: "torrentd::auth",
            client_ip,
            reason,
            error.cause = cause,
            "refused a logout token",
        );
        EndOidcSessionsError::LogoutTokenRefused { reason }
    })?;
    let (sub, sid) = (target.sub.clone(), target.sid.clone());
    let ended = auth.sessions.log_out(target);
    info!(
        target: "torrentd::auth",
        client_ip,
        sub,
        sid,
        sessions_ended = ended,
        "the provider logged a person out",
    );
    Ok(())
}

/// Describe the presented credential.
///
/// What kind of credential it is, what it may do, and when a session token
/// expires. Useful to check a token without side effects.
#[kynos::get("/sessions/current", tag = Sessions)]
pub async fn get_current_session(caller: Scoped<Bearer, Read>) -> Json<Principal> {
    let principal = caller.into_inner();
    let scopes = principal.scopes();
    Json(match principal {
        Caller::Anonymous => Principal {
            kind: PrincipalKind::Anonymous,
            name: None,
            subject: None,
            scopes,
            expires_at: None,
        },
        Caller::Session {
            expires_at,
            subject,
            ..
        } => Principal {
            kind: PrincipalKind::Session,
            name: None,
            subject,
            scopes,
            expires_at: Some(timestamp(expires_at)),
        },
        Caller::Token { name, .. } => Principal {
            kind: PrincipalKind::Token,
            name: Some(name),
            subject: None,
            scopes,
            expires_at: None,
        },
    })
}

/// Why a credential could not be revoked.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum RevokeSessionError {
    /// The credential is a static token from the config (or authentication is
    /// disabled). A static token is revoked by removing it from the config and
    /// restarting the daemon: `[auth]` is read once at startup, so a reload
    /// leaves a removed token working.
    #[error(
        "only a session token can be revoked here; revoke a static token by removing it from the \
         config and restarting the daemon (a reload does not revoke it)"
    )]
    #[problem(status = 409, title = "Not a session token")]
    NotASession,
}

/// Revoke the presented session token.
///
/// Signs out: the token stops working immediately. Static tokens are not
/// sessions and answer `409 not-a-session`.
#[kynos::delete("/sessions/current", tag = Sessions)]
pub async fn delete_current_session(
    caller: Scoped<Bearer, Read>,
    Inject(s): Inject<Arc<AppState>>,
) -> Result<NoContent, RevokeSessionError> {
    match (caller.into_inner(), s.auth.as_ref()) {
        (Caller::Session { token, .. }, Some(auth)) => {
            auth.sessions.revoke(&token);
            info!(target: "torrentd::auth", "session revoked");
            Ok(NoContent)
        }
        _ => Err(RevokeSessionError::NotASession),
    }
}

/// A wall-clock time as the API reports it.
pub(crate) fn timestamp(t: SystemTime) -> jiff::Timestamp {
    jiff::Timestamp::try_from(t).unwrap_or(jiff::Timestamp::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use kynos::extract::connection::Connection;
    use kynos::extract::FromRequestParts;

    use super::ClientAddr;
    use super::RevokeSessionError;
    use crate::app_state::AppState;
    use crate::auth::LoginClient;

    struct Ctx(Arc<AppState>);

    impl kynos::di::Provides<Arc<AppState>> for Ctx {
        fn provide(&self) -> Arc<AppState> {
            Arc::clone(&self.0)
        }
    }

    /// The property: a connection with no IP peer, which `ConnectInfo`
    /// refuses, resolves to no client address rather than failing the
    /// login, and its forwarding headers are not read; the login throttle
    /// still counts it as the socket's own client, not on the global bucket.
    #[tokio::test]
    async fn a_connection_with_no_ip_peer_resolves_to_no_client_address() {
        let unix = std::os::unix::net::SocketAddr::from_pathname("/run/torrentd/api.sock").unwrap();
        let mut request = kynos::http::Request::new(kynos::http::body::Body::empty());
        let headers = request.headers_mut();
        headers.insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        let (mut parts, _) = request.into_parts();
        parts
            .extensions
            .insert(Connection::from_peer(unix.clone(), unix));
        let ctx = Ctx(Arc::new(crate::app_state::build_test_state(None)));

        let Ok(ClientAddr { client, login }) =
            ClientAddr::from_request_parts(&mut parts, &ctx).await;

        assert_eq!(client.ip, None);
        assert!(!client.secure);
        assert_eq!(login, LoginClient::Socket);
    }

    /// A TCP connection's login is counted against its address, never as
    /// the socket's client.
    #[tokio::test]
    async fn a_tcp_connection_is_counted_against_its_address() {
        let peer: std::net::SocketAddr = "192.0.2.7:40000".parse().unwrap();
        let local: std::net::SocketAddr = "192.0.2.1:9180".parse().unwrap();
        let request = kynos::http::Request::new(kynos::http::body::Body::empty());
        let (mut parts, _) = request.into_parts();
        parts.extensions.insert(Connection::from_peer(peer, local));
        let ctx = Ctx(Arc::new(crate::app_state::build_test_state(None)));

        let Ok(ClientAddr { client, login }) =
            ClientAddr::from_request_parts(&mut parts, &ctx).await;

        assert_eq!(client.ip, Some(peer.ip()));
        assert_eq!(login, LoginClient::Addr(peer.ip()));
    }

    /// The `not-a-session` entry in docs/api/problems.md, heading excluded,
    /// with its line wrapping collapsed to single spaces.
    fn not_a_session_entry() -> String {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/problems.md");
        let catalogue = std::fs::read_to_string(&path).unwrap();
        let (_, rest) = catalogue
            .split_once("## `not-a-session`")
            .expect("problems.md has a `not-a-session` heading");
        let entry = rest.split("\n## ").next().unwrap();
        entry.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The property: an operator told how to revoke a static token is told
    /// the step that does it. `[auth]` is not reloadable, so "remove it from
    /// the config and reload" left a leaked token working after a `202`.
    #[test]
    fn the_not_a_session_answer_sends_a_static_token_to_a_restart() {
        let detail = RevokeSessionError::NotASession.to_string();
        assert!(
            detail.contains("removing it from the config and restarting the daemon"),
            "{detail}",
        );
        assert!(detail.contains("a reload does not revoke it"), "{detail}");

        let entry = not_a_session_entry();
        assert!(
            entry.contains("remove it from the config and restart the daemon"),
            "{entry}",
        );
        assert!(
            !entry.contains("remove it from the config and reload"),
            "problems.md still says a reload revokes a static token: {entry}",
        );
    }
}
