//! Sign-in with an OpenID Connect provider (`[auth.oidc]`).
//!
//! The daemon is the relying party, and the client only carries what a person
//! types or a browser returns:
//!
//! * **Authorization code with PKCE.** The client listens on a loopback port
//!   (RFC 8252), the daemon builds the authorization URL and keeps the PKCE
//!   verifier and the nonce, and the client hands back the code. A code read
//!   off the loopback redirect is worth nothing without the verifier, which
//!   never leaves this process.
//! * **Device authorization grant** (RFC 8628), for a client with no browser.
//!   The daemon asks for the device code and polls for its result.
//!
//! Either way the ID token arrives from the provider's token endpoint and is
//! checked here ([`Oidc::verified`]): signature against the provider's keys,
//! an allowlist of algorithms, `iss`, `aud`, `exp`, and, for the code flow,
//! `nonce`. Its roles claim is then mapped to [`Scope`]s, denying by default,
//! and the person gets an ordinary session token. The ID token itself is
//! dropped, and no token, code or secret is ever logged.
//!
//! The provider is asked for its metadata and keys when they are first
//! needed, not at boot: a provider that is down stops sign-ins and nothing
//! else.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::jwk::KeyAlgorithm;
use jsonwebtoken::jwk::PublicKeyUse;
use jsonwebtoken::Algorithm;
use jsonwebtoken::DecodingKey;
use jsonwebtoken::Header;
use jsonwebtoken::Validation;
use parking_lot::Mutex;
use rand::Rng;
use reqwest::Url;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde::Serialize;
use sha2::Digest;
use sha2::Sha256;

use super::ct_eq;
use super::LoginThrottle;
use super::Scope;
use super::MIN_SESSION_TTL_SECS;

/// The longest `[auth.oidc] session_ttl_secs` the config accepts: a day.
///
/// Far below the password's 30 days: without back-channel logout, a session's
/// end is when someone removed at the provider loses access.
pub const MAX_OIDC_SESSION_TTL_SECS: u64 = 24 * 60 * 60;

/// The signing algorithms an ID or logout token may use. `none` and HMAC are
/// absent by design: the first proves nothing, and the second would accept a
/// token signed with the provider's *public* key.
const ALGORITHMS: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// How long one request to the provider may take. A sign-in makes at most
/// three (metadata, token, keys), which has to fit in
/// `http::v1::REQUEST_DEADLINE`.
const HTTP_TIMEOUT: Duration = Duration::from_secs(8);

/// The largest answer read from the provider.
const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// How long the provider's metadata and keys are used before they are
/// fetched again, so a key the provider withdrew stops being trusted.
const PROVIDER_MAX_AGE: Duration = Duration::from_secs(60 * 60);

/// How soon after fetching the keys a token naming an unknown one may cause
/// another fetch. Without it, anyone could make the daemon ask the provider
/// for its keys once per request, by sending logout tokens it never signed.
const KEY_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// How long a failed fetch answers those waiting behind it, so they do not
/// each wait out [`HTTP_TIMEOUT`] in turn.
const FAILURE_MEMORY: Duration = Duration::from_secs(2);

/// How long a person has to finish signing in with a browser.
const CODE_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// The longest a device sign-in may take, whatever the provider allows.
pub(super) const MAX_DEVICE_LIFETIME: Duration = Duration::from_secs(30 * 60);

/// RFC 8628 §3.5: the polling interval where the provider names none, and
/// what each `slow_down` adds to it.
const DEVICE_INTERVAL: Duration = Duration::from_secs(5);

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The member of a logout token's `events` that makes it one.
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// `[auth.oidc]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// The provider's issuer URL, exactly as its discovery document and its
    /// tokens spell it. `https`, or `http` on a loopback host.
    pub issuer: String,
    /// The client registered for this daemon at the provider.
    pub client_id: String,
    /// A file holding the client's secret, for a provider that gives the
    /// client one. Read at each use. Absent → a public client.
    #[serde(default)]
    pub client_secret_file: Option<PathBuf>,
    /// OAuth scopes to request beside `openid`, such as the one that makes
    /// the provider include the roles claim.
    #[serde(default)]
    pub request_scopes: Vec<String>,
    /// The ID token claim holding the person's roles: an array of strings.
    pub roles_claim: String,
    /// What each role may do. A role that is not here grants nothing, and a
    /// person none of whose roles is here gets no session.
    pub roles: BTreeMap<String, Vec<Scope>>,
    /// How long a session signed in through the provider lasts. Default one
    /// hour; [`MIN_SESSION_TTL_SECS`] to [`MAX_OIDC_SESSION_TTL_SECS`].
    #[serde(default = "OidcConfig::default_ttl")]
    pub session_ttl_secs: u64,
    /// Accept the provider's logout tokens at
    /// `POST /v1/oidc/backchannel-logout`. Off by default.
    #[serde(default)]
    pub backchannel_logout: bool,
}

impl OidcConfig {
    fn default_ttl() -> u64 {
        60 * 60
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let issuer = provider_url(&self.issuer).map_err(|why| {
            anyhow::anyhow!("[auth.oidc] issuer {:?}: {why}", shown(&self.issuer))
        })?;
        if issuer.query().is_some() || issuer.fragment().is_some() {
            anyhow::bail!(
                "[auth.oidc] issuer {:?}: an issuer has no query or fragment",
                self.issuer
            );
        }
        if self.client_id.is_empty() {
            anyhow::bail!("[auth.oidc] client_id is empty");
        }
        if let Some(path) = &self.client_secret_file {
            let secret = std::fs::read_to_string(path).map_err(|e| {
                anyhow::anyhow!(
                    "[auth.oidc] client_secret_file: read {}: {e}",
                    path.display()
                )
            })?;
            if secret.trim().is_empty() {
                anyhow::bail!(
                    "[auth.oidc] client_secret_file: {} is empty",
                    path.display()
                );
            }
        }
        if let Some(bad) = self
            .request_scopes
            .iter()
            .find(|s| s.is_empty() || !s.bytes().all(is_scope_byte))
        {
            anyhow::bail!(
                "[auth.oidc] request_scopes: {bad:?} is not an OAuth scope; list each one \
                 as its own string"
            );
        }
        if self.roles_claim.is_empty() {
            anyhow::bail!("[auth.oidc] roles_claim is empty");
        }
        if self.roles.is_empty() {
            anyhow::bail!(
                "[auth.oidc] roles maps no role to a scope, so nobody could sign in; add \
                 one, such as `\"torrent-admins\" = [\"read\", \"write\"]`"
            );
        }
        for (role, scopes) in &self.roles {
            if role.is_empty() {
                anyhow::bail!("[auth.oidc] roles: a role name is empty");
            }
            if scopes.is_empty() {
                anyhow::bail!("[auth.oidc] roles: {role:?} needs at least one scope");
            }
        }
        if !(MIN_SESSION_TTL_SECS..=MAX_OIDC_SESSION_TTL_SECS).contains(&self.session_ttl_secs) {
            anyhow::bail!(
                "[auth.oidc] session_ttl_secs = {} is out of range; it must be between \
                 {MIN_SESSION_TTL_SECS} and {MAX_OIDC_SESSION_TTL_SECS} (one day)",
                self.session_ttl_secs,
            );
        }
        Ok(())
    }

    /// The scopes `roles` grant together, each once.
    fn scopes_of(&self, roles: &[&str]) -> Vec<Scope> {
        let granted: Vec<&Scope> = roles
            .iter()
            .filter_map(|role| self.roles.get(*role))
            .flatten()
            .collect();
        [Scope::Read, Scope::Write, Scope::Metrics]
            .into_iter()
            .filter(|scope| granted.contains(&scope))
            .collect()
    }
}

/// RFC 6749 §3.3's `NQCHAR`.
fn is_scope_byte(b: u8) -> bool {
    b.is_ascii_graphic() && b != b'"' && b != b'\\'
}

/// A URL of the provider's: `https`, or `http` where nothing but this host
/// could be listening in.
fn provider_url(text: &str) -> Result<Url, String> {
    let url = Url::parse(text).map_err(|e| e.to_string())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("a provider's URL carries no credentials".to_owned());
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if url.host_str().is_some_and(is_loopback) => Ok(url),
        _ => Err("use https (http only for a provider on a loopback address)".to_owned()),
    }
}

/// `url` as a message may quote it: what precedes the last `@` of one that
/// carries credentials, or does not parse and may, is replaced by `***`. An
/// `@` in the path of such a URL hides more than it must, never less.
fn shown(url: &str) -> std::borrow::Cow<'_, str> {
    // `user:password@host` parses, as a URL of the scheme `user`.
    let clean = Url::parse(url).is_ok_and(|url| {
        !url.cannot_be_a_base() && url.username().is_empty() && url.password().is_none()
    });
    match url.rfind('@') {
        Some(at) if !clean => {
            let scheme = ["https://", "http://"]
                .into_iter()
                .find(|scheme| url.starts_with(scheme))
                .unwrap_or_default();
            format!("{scheme}***{}", &url[at..]).into()
        }
        _ => url.into(),
    }
}

fn is_loopback(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether `uri` is one a native client may receive a code on: `http` on a
/// loopback address with a port (RFC 8252 §7.3), and nothing else, so the
/// daemon never builds an authorization URL that sends a code elsewhere.
pub fn is_loopback_redirect(uri: &str) -> bool {
    Url::parse(uri).is_ok_and(|url| {
        url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
            && url.port().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

/// Who signed in: the issuer and its `sub`, the only pair a provider
/// promises never to reassign. An email or username is neither read nor kept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Person {
    pub iss: String,
    pub sub: String,
    /// The provider's own session, where it names one: what a logout token
    /// may name instead of the person.
    pub sid: Option<String>,
}

/// Whose sessions a logout token ends.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogoutTarget {
    pub iss: String,
    pub sub: Option<String>,
    pub sid: Option<String>,
}

impl LogoutTarget {
    /// Whether this logout ends `person`'s session: all of them where it
    /// names a `sub`, and otherwise the ones begun in the provider session
    /// it names.
    pub fn names(&self, person: &Person) -> bool {
        self.iss == person.iss
            && match (&self.sub, &self.sid) {
                (Some(sub), _) => *sub == person.sub,
                (None, Some(sid)) => person.sid.as_ref() == Some(sid),
                (None, None) => false,
            }
    }
}

/// A person the provider vouched for, and what their roles allow.
#[derive(Debug, Eq, PartialEq)]
pub struct Identity {
    pub person: Person,
    pub scopes: Vec<Scope>,
    /// When the provider was about to be asked for the token that says so. A
    /// logout since then may be one that token does not know of.
    pub since: Instant,
}

/// Why a sign-in did not produce an [`Identity`].
#[derive(Debug, Eq, PartialEq)]
pub enum SignInError {
    /// The provider could not be asked, or could not answer.
    Unavailable(String),
    /// What the provider returned does not prove who this is, or it refused.
    Refused(String),
    /// The provider vouched for `sub`, whose roles grant nothing.
    NoRole { sub: String, reason: &'static str },
    /// No such sign-in: unknown, already completed, or out of time.
    NotFound,
    /// The person has not finished at the provider; ask again after this.
    Pending(Duration),
    /// The provider offers no device authorization.
    DeviceUnsupported,
}

/// Why a token was not accepted.
#[derive(Debug, Eq, PartialEq)]
pub enum TokenError {
    Unavailable(String),
    Invalid(&'static str),
}

impl std::fmt::Display for SignInError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(why) | Self::Refused(why) => f.write_str(why),
            Self::NoRole { reason, .. } => f.write_str(reason),
            Self::NotFound => f.write_str("no such sign-in"),
            Self::Pending(_) => f.write_str("the sign-in is not finished"),
            Self::DeviceUnsupported => f.write_str("the provider offers no device sign-in"),
        }
    }
}

impl From<TokenError> for SignInError {
    fn from(e: TokenError) -> Self {
        match e {
            TokenError::Unavailable(why) => Self::Unavailable(why),
            TokenError::Invalid(why) => Self::Refused(format!("its ID token was refused: {why}")),
        }
    }
}

/// A browser sign-in, begun.
#[derive(Debug)]
pub struct CodeStart {
    pub id: String,
    pub url: String,
    pub state: String,
    pub lifetime: Duration,
}

/// A device sign-in, begun.
#[derive(Debug)]
pub struct DeviceStart {
    pub id: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub interval: Duration,
    pub lifetime: Duration,
}

/// What the daemon keeps of a sign-in under way.
struct Pending {
    expires: Instant,
    flow: Flow,
}

enum Flow {
    Code {
        state: String,
        nonce: String,
        verifier: String,
        redirect_uri: String,
    },
    Device {
        device_code: String,
        interval: Duration,
        next_poll: Instant,
    },
    /// A device sign-in the person finished, whose token could not be checked
    /// yet: the provider grants a device code only once, so its answer is
    /// kept for the next poll.
    Granted {
        answer: TokenAnswer,
        /// [`Identity::since`].
        since: Instant,
        interval: Duration,
        next_poll: Instant,
    },
}

/// The provider's discovery document, as far as it is used.
#[derive(Clone, Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    device_authorization_endpoint: Option<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Default)]
struct Provider {
    metadata: Option<(Instant, Metadata)>,
    keys: Option<(Instant, Vec<Key>)>,
    failed: Option<(Instant, String)>,
}

struct Key {
    jwk: Jwk,
    decoding: DecodingKey,
}

/// The provider, and the sign-ins under way with it.
pub struct Oidc {
    pub config: OidcConfig,
    /// Paces the start of sign-ins, per client and daemon-wide, as the
    /// password's own throttle paces verifications: each start costs the
    /// provider a request or more. Apart from the password's, so neither way
    /// in can lock the other. It also bounds `pending`, whose entries expire:
    /// at one start every two seconds, both budgets spent, for at most
    /// [`MAX_DEVICE_LIFETIME`].
    pub throttle: LoginThrottle,
    http: std::sync::OnceLock<reqwest::Client>,
    /// Held across a fetch, so concurrent sign-ins share one.
    provider: tokio::sync::Mutex<Provider>,
    pending: Mutex<HashMap<String, Pending>>,
    key_refresh_cooldown: Duration,
    provider_max_age: Duration,
}

impl std::fmt::Debug for Oidc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the pending sign-ins: they hold verifiers and device codes.
        f.debug_struct("Oidc")
            .field("issuer", &self.config.issuer)
            .finish_non_exhaustive()
    }
}

/// 256 random bits, base64url: a state, nonce, PKCE verifier or sign-in id.
fn random() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// `text` as `application/x-www-form-urlencoded` spells it, which RFC 6749
/// §2.3.1 asks of a client id and secret before HTTP Basic.
fn form_encoded(text: &str) -> String {
    let mut url = Url::parse("http://localhost/").expect("a literal URL parses");
    url.query_pairs_mut().append_key_only(text);
    url.query().unwrap_or_default().to_owned()
}

/// The innermost cause of `e`: reqwest's outer layers only say a request
/// failed.
fn root_cause(e: &(dyn std::error::Error + 'static)) -> String {
    let mut cause = e;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

/// An OAuth error answer (RFC 6749 §5.2). Its `error_description` is not
/// kept: it is free text, and could quote the request.
#[derive(Deserialize)]
struct OAuthError {
    error: String,
}

/// What a token or device authorization endpoint said.
enum Answer<T> {
    Granted(T),
    /// An OAuth error code, cut to a length fit to log.
    Error(String),
}

#[derive(Deserialize)]
struct TokenAnswer {
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct DeviceAnswer {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(#[allow(dead_code, reason = "checked by jsonwebtoken")] String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct IdClaims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    nonce: Option<String>,
    sid: Option<String>,
}

#[derive(Deserialize)]
struct LogoutClaims {
    iss: String,
    #[allow(dead_code, reason = "required, and nothing more is asked of it")]
    iat: f64,
    sub: Option<String>,
    sid: Option<String>,
    events: serde_json::Map<String, serde_json::Value>,
}

impl Oidc {
    pub fn new(config: OidcConfig) -> Self {
        Self {
            config,
            throttle: LoginThrottle::new(),
            http: std::sync::OnceLock::new(),
            provider: tokio::sync::Mutex::default(),
            pending: Mutex::default(),
            key_refresh_cooldown: KEY_REFRESH_COOLDOWN,
            provider_max_age: PROVIDER_MAX_AGE,
        }
    }

    /// The same, asking for the keys again as soon as a token names one it
    /// does not know.
    #[cfg(test)]
    pub(crate) fn without_key_cooldown(config: OidcConfig) -> Self {
        Self {
            key_refresh_cooldown: Duration::ZERO,
            ..Self::new(config)
        }
    }

    /// The same, using the provider's metadata and keys for `max_age`.
    #[cfg(test)]
    pub(crate) fn with_provider_max_age(config: OidcConfig, max_age: Duration) -> Self {
        Self {
            provider_max_age: max_age,
            ..Self::new(config)
        }
    }

    /// Begin a browser sign-in whose code comes back to `redirect_uri`,
    /// which [`is_loopback_redirect`] has admitted.
    pub async fn start_code(&self, redirect_uri: &str) -> Result<CodeStart, SignInError> {
        let metadata = self.metadata().await.map_err(SignInError::Unavailable)?;
        let mut url = endpoint(&metadata.authorization_endpoint)?;
        let (state, nonce, verifier) = (random(), random(), random());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", &self.requested_scope())
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        let id = self.remember(
            CODE_LIFETIME,
            Flow::Code {
                state: state.clone(),
                nonce,
                verifier,
                redirect_uri: redirect_uri.to_owned(),
            },
        );
        Ok(CodeStart {
            id,
            url: url.into(),
            state,
            lifetime: CODE_LIFETIME,
        })
    }

    /// Finish the browser sign-in `id` with the `code` and `state` its
    /// redirect carried. Whatever comes of it, `id` is spent.
    pub async fn finish_code(
        &self,
        id: &str,
        code: &str,
        state: &str,
    ) -> Result<Identity, SignInError> {
        let since = Instant::now();
        let (expected, nonce, verifier, redirect_uri) = {
            let mut pending = self.pending.lock();
            match pending.get(id) {
                Some(p) if p.expires > Instant::now() && matches!(p.flow, Flow::Code { .. }) => {}
                _ => return Err(SignInError::NotFound),
            }
            match pending.remove(id).map(|p| p.flow) {
                Some(Flow::Code {
                    state,
                    nonce,
                    verifier,
                    redirect_uri,
                }) => (state, nonce, verifier, redirect_uri),
                _ => return Err(SignInError::NotFound),
            }
        };
        if !ct_eq(state.as_bytes(), expected.as_bytes()) {
            return Err(SignInError::Refused(
                "the redirect's state is not this sign-in's".to_owned(),
            ));
        }
        let metadata = self.metadata().await.map_err(SignInError::Unavailable)?;
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &redirect_uri),
            ("code_verifier", &verifier),
        ];
        match self
            .post(&metadata, &metadata.token_endpoint, &form)
            .await?
        {
            Answer::Granted(answer) => self.identify(&answer, Some(&nonce), since).await,
            Answer::Error(code) => Err(refused_by_provider(&code)),
        }
    }

    /// Begin a device sign-in.
    pub async fn start_device(&self) -> Result<DeviceStart, SignInError> {
        let metadata = self.metadata().await.map_err(SignInError::Unavailable)?;
        let Some(device_endpoint) = &metadata.device_authorization_endpoint else {
            return Err(SignInError::DeviceUnsupported);
        };
        let scope = self.requested_scope();
        let form = [("scope", scope.as_str())];
        let answer: DeviceAnswer = match self.post(&metadata, device_endpoint, &form).await? {
            Answer::Granted(answer) => answer,
            // A person has done nothing yet, so whatever is wrong is between
            // the daemon and the provider.
            Answer::Error(code) => {
                return Err(SignInError::Unavailable(format!(
                    "the device authorization endpoint answered {code}"
                )))
            }
        };
        let interval = answer
            .interval
            .map_or(DEVICE_INTERVAL, Duration::from_secs)
            .clamp(Duration::from_secs(1), Duration::from_secs(60));
        let lifetime = Duration::from_secs(answer.expires_in).min(MAX_DEVICE_LIFETIME);
        let id = self.remember(
            lifetime,
            Flow::Device {
                device_code: answer.device_code,
                interval,
                next_poll: Instant::now() + interval,
            },
        );
        Ok(DeviceStart {
            id,
            user_code: answer.user_code,
            verification_uri: answer.verification_uri,
            verification_uri_complete: answer.verification_uri_complete,
            interval,
            lifetime,
        })
    }

    /// Ask whether the person has finished the device sign-in `id`. The
    /// provider is asked no more often than it allows, however often this
    /// is.
    pub async fn poll_device(&self, id: &str) -> Result<Identity, SignInError> {
        let since = Instant::now();
        let device_code = {
            let mut pending = self.pending.lock();
            let now = Instant::now();
            match pending.get_mut(id) {
                Some(Pending {
                    expires,
                    flow: Flow::Granted { next_poll, .. },
                }) if *expires > now => {
                    if now < *next_poll {
                        return Err(SignInError::Pending(*next_poll - now));
                    }
                    None
                }
                Some(Pending {
                    expires,
                    flow:
                        Flow::Device {
                            device_code,
                            interval,
                            next_poll,
                        },
                }) if *expires > now => {
                    if now < *next_poll {
                        return Err(SignInError::Pending(*next_poll - now));
                    }
                    *next_poll = now + *interval;
                    Some(device_code.clone())
                }
                _ => return Err(SignInError::NotFound),
            }
        };
        let Some(device_code) = device_code else {
            return self.finish_device(id, None).await;
        };
        let metadata = self.metadata().await.map_err(SignInError::Unavailable)?;
        let form = [("grant_type", DEVICE_GRANT), ("device_code", &device_code)];
        // A provider that could not be asked leaves the sign-in standing.
        let answer = self
            .post(&metadata, &metadata.token_endpoint, &form)
            .await?;
        let code = match answer {
            Answer::Granted(answer) => {
                return self.finish_device(id, Some((answer, since))).await;
            }
            Answer::Error(code) => code,
        };
        let mut pending = self.pending.lock();
        match code.as_str() {
            "authorization_pending" | "slow_down" => match pending.get_mut(id) {
                Some(Pending {
                    flow:
                        Flow::Device {
                            interval,
                            next_poll,
                            ..
                        },
                    ..
                }) => {
                    if code == "slow_down" {
                        *interval += DEVICE_INTERVAL;
                    }
                    *next_poll = Instant::now() + *interval;
                    Err(SignInError::Pending(*interval))
                }
                _ => Err(SignInError::NotFound),
            },
            "expired_token" => {
                pending.remove(id);
                Err(SignInError::NotFound)
            }
            _ => {
                pending.remove(id);
                Err(refused_by_provider(&code))
            }
        }
    }

    /// Finish the device sign-in `id` with the answer just `granted`, or the
    /// one kept from before. It is out of `pending` while its token is
    /// checked, so it buys one session at most, and goes back only where the
    /// provider's keys could not be had to check it with.
    async fn finish_device(
        &self,
        id: &str,
        granted: Option<(TokenAnswer, Instant)>,
    ) -> Result<Identity, SignInError> {
        let Some(Pending { expires, flow }) = self.pending.lock().remove(id) else {
            return Err(SignInError::NotFound);
        };
        let (answer, since, interval) = match (flow, granted) {
            (Flow::Device { interval, .. }, Some((answer, since))) => (answer, since, interval),
            (
                Flow::Granted {
                    answer,
                    since,
                    interval,
                    ..
                },
                None,
            ) => (answer, since, interval),
            _ => return Err(SignInError::NotFound),
        };
        // RFC 8628 has no nonce to check. The token comes straight from the
        // token endpoint, for a device code only this process holds, so there
        // is nothing to replay.
        let identified = self.identify(&answer, None, since).await;
        if matches!(identified, Err(SignInError::Unavailable(_))) {
            self.pending.lock().insert(
                id.to_owned(),
                Pending {
                    expires,
                    flow: Flow::Granted {
                        answer,
                        since,
                        interval,
                        next_poll: Instant::now() + interval,
                    },
                },
            );
        }
        identified
    }

    /// Check a logout token (OpenID Connect Back-Channel Logout 1.0, §2.6)
    /// and return whose sessions it ends.
    pub async fn logout_target(&self, token: &str) -> Result<LogoutTarget, TokenError> {
        let claims = self.verified(token).await?;
        // What keeps an ID token, which the same key signed, from being
        // replayed here as a logout.
        if claims.contains_key("nonce") {
            return Err(TokenError::Invalid("a logout token carries no nonce"));
        }
        let claims: LogoutClaims = typed(claims)?;
        if !claims
            .events
            .get(LOGOUT_EVENT)
            .is_some_and(serde_json::Value::is_object)
        {
            return Err(TokenError::Invalid("it is not a logout token"));
        }
        if claims.sub.is_none() && claims.sid.is_none() {
            return Err(TokenError::Invalid("it names neither a sub nor a sid"));
        }
        Ok(LogoutTarget {
            iss: claims.iss,
            sub: claims.sub,
            sid: claims.sid,
        })
    }

    fn requested_scope(&self) -> String {
        std::iter::once("openid")
            .chain(
                self.config
                    .request_scopes
                    .iter()
                    .map(String::as_str)
                    .filter(|s| *s != "openid"),
            )
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Keep `flow` for `lifetime` under a fresh id, dropping what expired.
    fn remember(&self, lifetime: Duration, flow: Flow) -> String {
        let id = random();
        let now = Instant::now();
        let mut pending = self.pending.lock();
        pending.retain(|_, p| p.expires > now);
        pending.insert(
            id.clone(),
            Pending {
                expires: now + lifetime,
                flow,
            },
        );
        id
    }

    /// Who the ID token in `answer` is for, and what their roles grant.
    async fn identify(
        &self,
        answer: &TokenAnswer,
        nonce: Option<&str>,
        since: Instant,
    ) -> Result<Identity, SignInError> {
        let token = answer
            .id_token
            .as_deref()
            .ok_or_else(|| SignInError::Refused("the provider returned no ID token".to_owned()))?;
        let all = self.verified(token).await?;
        let claims: IdClaims = typed(all.clone())?;
        // OpenID Connect Core §3.1.3.7, steps 3 to 5: a token this client
        // shares with others must say it was issued to this one.
        let shared = matches!(&claims.aud, Audience::Many(aud) if aud.len() > 1);
        match &claims.azp {
            Some(azp) if *azp != self.config.client_id => {
                return Err(TokenError::Invalid("it was issued to another client").into())
            }
            None if shared => {
                return Err(TokenError::Invalid(
                    "it names several audiences and not which client it was issued to",
                )
                .into())
            }
            _ => {}
        }
        if let Some(expected) = nonce {
            if !claims
                .nonce
                .is_some_and(|n| ct_eq(n.as_bytes(), expected.as_bytes()))
            {
                return Err(TokenError::Invalid("its nonce is not this sign-in's").into());
            }
        }
        if claims.sub.is_empty() || claims.sub.len() > 255 {
            return Err(TokenError::Invalid("its sub is not one OpenID Connect allows").into());
        }
        let sub = claims.sub;
        let no_role = |reason| SignInError::NoRole {
            sub: sub.clone(),
            reason,
        };
        let roles = all
            .get(&self.config.roles_claim)
            .ok_or_else(|| no_role("the roles claim is missing"))?
            .as_array()
            .and_then(|roles| {
                roles
                    .iter()
                    .map(serde_json::Value::as_str)
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| no_role("the roles claim is not an array of strings"))?;
        let scopes = self.config.scopes_of(&roles);
        if scopes.is_empty() {
            return Err(no_role("no role is in the role map"));
        }
        Ok(Identity {
            person: Person {
                iss: claims.iss,
                sub,
                sid: claims.sid,
            },
            scopes,
            since,
        })
    }

    /// The claims of `token`, once its algorithm, signature, `iss`, `aud`,
    /// `exp` and `nbf` have been checked.
    async fn verified(
        &self,
        token: &str,
    ) -> Result<serde_json::Map<String, serde_json::Value>, TokenError> {
        // Fails on an `alg` jsonwebtoken does not know, `none` included.
        let header = jsonwebtoken::decode_header(token)
            .map_err(|_| TokenError::Invalid("its header is malformed or its alg unknown"))?;
        if !ALGORITHMS.contains(&header.alg) {
            return Err(TokenError::Invalid("its alg is not an allowed one"));
        }
        if header.crit.is_some() {
            return Err(TokenError::Invalid(
                "it needs an extension this does not know",
            ));
        }
        let key = self.key_for(&header).await?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.client_id]);
        validation.set_required_spec_claims(&["iss", "aud", "exp"]);
        validation.validate_nbf = true;
        jsonwebtoken::decode(token, &key, &validation)
            .map(|data| data.claims)
            .map_err(|e| {
                TokenError::Invalid(match e.kind() {
                    ErrorKind::InvalidSignature => "its signature does not verify",
                    ErrorKind::ExpiredSignature => "it has expired",
                    ErrorKind::ImmatureSignature => "it is not valid yet",
                    ErrorKind::InvalidIssuer => "it is from another issuer",
                    ErrorKind::InvalidAudience => "it is for another audience",
                    ErrorKind::MissingRequiredClaim(_) => "it lacks an iss, aud or exp",
                    _ => "it is malformed",
                })
            })
    }

    /// The provider's key that `header` names, asking for the keys again
    /// where it is not among the ones held: the provider may have rotated.
    async fn key_for(&self, header: &Header) -> Result<DecodingKey, TokenError> {
        let mut provider = self.provider.lock().await;
        let held = provider
            .keys
            .as_ref()
            .filter(|(at, _)| at.elapsed() < self.provider_max_age);
        let found = held.and_then(|(_, keys)| find_key(keys, header));
        if let Some(key) = found {
            return Ok(key);
        }
        if held.is_some_and(|(at, _)| at.elapsed() < self.key_refresh_cooldown) {
            return Err(TokenError::Invalid("no key of the provider's signed it"));
        }
        let keys = self
            .fetch_keys(&mut provider)
            .await
            .map_err(TokenError::Unavailable)?;
        find_key(keys, header).ok_or(TokenError::Invalid("no key of the provider's signed it"))
    }

    async fn fetch_keys<'p>(&self, provider: &'p mut Provider) -> Result<&'p [Key], String> {
        #[derive(Deserialize)]
        struct KeySet {
            keys: Vec<serde_json::Value>,
        }
        let jwks_uri = self.metadata_in(provider).await?.jwks_uri;
        let set: KeySet = self.get(provider, &jwks_uri).await?;
        // A key of a kind this does not know is skipped, not fatal to the
        // rest of the set.
        let keys = set
            .keys
            .into_iter()
            .filter_map(|key| {
                let jwk: Jwk = serde_json::from_value(key).ok()?;
                let decoding = DecodingKey::from_jwk(&jwk).ok()?;
                Some(Key { jwk, decoding })
            })
            .collect();
        Ok(&provider.keys.insert((Instant::now(), keys)).1)
    }

    async fn metadata(&self) -> Result<Metadata, String> {
        self.metadata_in(&mut *self.provider.lock().await).await
    }

    async fn metadata_in(&self, provider: &mut Provider) -> Result<Metadata, String> {
        if let Some((at, metadata)) = &provider.metadata {
            if at.elapsed() < self.provider_max_age {
                return Ok(metadata.clone());
            }
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer.trim_end_matches('/')
        );
        let metadata: Metadata = self.get(provider, &url).await?;
        if metadata.issuer != self.config.issuer {
            return Err(format!(
                "its discovery document names the issuer {:?}, not the configured {:?}",
                shown(&metadata.issuer),
                self.config.issuer
            ));
        }
        provider.metadata = Some((Instant::now(), metadata.clone()));
        Ok(metadata)
    }

    /// `GET url` as JSON, remembering a failure for [`FAILURE_MEMORY`].
    async fn get<T: DeserializeOwned>(
        &self,
        provider: &mut Provider,
        url: &str,
    ) -> Result<T, String> {
        if let Some((at, why)) = &provider.failed {
            if at.elapsed() < FAILURE_MEMORY {
                return Err(why.clone());
            }
        }
        let got = async {
            let url = provider_url(url).map_err(|why| format!("{}: {why}", shown(url)))?;
            let path = url.path().to_owned();
            let request = self.client()?.get(url);
            let (status, body) = exchange(request).await?;
            if !status.is_success() {
                return Err(format!("{path} answered HTTP {}", status.as_u16()));
            }
            serde_json::from_slice(&body)
                .map_err(|e| format!("{path} did not answer the JSON expected: {e}"))
        }
        .await;
        provider.failed = got.as_ref().err().map(|why| (Instant::now(), why.clone()));
        got
    }

    /// `POST form` to `url` as this client, authenticating where it has a
    /// secret.
    async fn post<T: DeserializeOwned>(
        &self,
        metadata: &Metadata,
        url: &str,
        form: &[(&str, &str)],
    ) -> Result<Answer<T>, SignInError> {
        let request = self.client().map_err(SignInError::Unavailable)?;
        let mut request = request
            .post(endpoint(url)?)
            .header("accept", "application/json");
        let mut form = form.to_vec();
        let secret = self.secret().await.map_err(SignInError::Unavailable)?;
        match &secret {
            None => form.push(("client_id", &self.config.client_id)),
            // OpenID Connect Discovery §3: Basic where the provider does not
            // say.
            Some(secret) => match &metadata.token_endpoint_auth_methods_supported {
                Some(methods)
                    if !methods.iter().any(|m| m == "client_secret_basic")
                        && methods.iter().any(|m| m == "client_secret_post") =>
                {
                    form.push(("client_id", &self.config.client_id));
                    form.push(("client_secret", secret));
                }
                _ => {
                    request = request.basic_auth(
                        form_encoded(&self.config.client_id),
                        Some(form_encoded(secret)),
                    );
                }
            },
        }
        let (status, body) = exchange(request.form(&form))
            .await
            .map_err(SignInError::Unavailable)?;
        if status.is_success() {
            // The error is not quoted: serde's could carry part of a token.
            return serde_json::from_slice(&body)
                .map(Answer::Granted)
                .map_err(|_| {
                    SignInError::Unavailable("it did not answer the JSON expected".to_owned())
                });
        }
        match serde_json::from_slice::<OAuthError>(&body) {
            Ok(OAuthError { error }) if status.is_client_error() => {
                Ok(Answer::Error(error.chars().take(64).collect()))
            }
            _ => Err(SignInError::Unavailable(format!(
                "it answered HTTP {}",
                status.as_u16()
            ))),
        }
    }

    async fn secret(&self) -> Result<Option<String>, String> {
        let Some(path) = &self.config.client_secret_file else {
            return Ok(None);
        };
        let text = tokio::fs::read_to_string(path)
            .await
            .map_err(|e| format!("client_secret_file: read {}: {e}", path.display()))?;
        Ok(Some(text.trim().to_owned()))
    }

    fn client(&self) -> Result<&reqwest::Client, String> {
        if let Some(client) = self.http.get() {
            return Ok(client);
        }
        let client = reqwest::Client::builder()
            .user_agent(concat!("torrentd/", env!("CARGO_PKG_VERSION")))
            .timeout(HTTP_TIMEOUT)
            // An endpoint is where the provider's own document says it is; a
            // redirect could send a code or the client's secret elsewhere.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("cannot build an HTTP client: {}", root_cause(&e)))?;
        Ok(self.http.get_or_init(|| client))
    }
}

/// Send `request` and read its answer, up to [`MAX_ANSWER_BYTES`].
async fn exchange(
    request: reqwest::RequestBuilder,
) -> Result<(reqwest::StatusCode, Vec<u8>), String> {
    let mut response = request.send().await.map_err(|e| root_cause(&e))?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| root_cause(&e))? {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            return Err(format!("it answered more than {MAX_ANSWER_BYTES} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((response.status(), body))
}

fn endpoint(url: &str) -> Result<Url, SignInError> {
    provider_url(url).map_err(|why| SignInError::Unavailable(format!("{}: {why}", shown(url))))
}

/// The refusal an OAuth error `code` stands for. Those that say the daemon
/// itself is misconfigured are the operator's to fix, not the person's.
fn refused_by_provider(code: &str) -> SignInError {
    match code {
        "invalid_client"
        | "unauthorized_client"
        | "unsupported_grant_type"
        | "invalid_scope"
        | "invalid_request" => {
            SignInError::Unavailable(format!("it refused this daemon's client: {code}"))
        }
        _ => SignInError::Refused(format!("the provider refused it: {code}")),
    }
}

fn typed<T: DeserializeOwned>(
    claims: serde_json::Map<String, serde_json::Value>,
) -> Result<T, TokenError> {
    serde_json::from_value(serde_json::Value::Object(claims))
        .map_err(|_| TokenError::Invalid("a claim is missing or of the wrong type"))
}

/// The one key in `keys` that may have signed a token with `header`. A
/// header naming no key is matched only where there is no choice to make.
fn find_key(keys: &[Key], header: &Header) -> Option<DecodingKey> {
    let mut candidates = keys.iter().filter(|key| {
        let common = &key.jwk.common;
        key.decoding.family() == header.alg.family()
            && common.public_key_use != Some(PublicKeyUse::Encryption)
            && common
                .key_algorithm
                .is_none_or(|alg| alg == KeyAlgorithm::from(header.alg))
            && (header.kid.is_none() || common.key_id == header.kid)
    });
    let key = candidates.next()?;
    (header.kid.is_some() || candidates.next().is_none()).then(|| key.decoding.clone())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A valid `[auth.oidc]` for `issuer`: a public client `torrentd`, roles
    /// in `groups`, and one role per scope.
    pub(crate) fn config(issuer: &str) -> OidcConfig {
        OidcConfig {
            issuer: issuer.to_owned(),
            client_id: "torrentd".to_owned(),
            client_secret_file: None,
            request_scopes: vec![],
            roles_claim: "groups".to_owned(),
            roles: BTreeMap::from([
                ("readers".to_owned(), vec![Scope::Read]),
                ("writers".to_owned(), vec![Scope::Write]),
                ("scrapers".to_owned(), vec![Scope::Metrics]),
            ]),
            session_ttl_secs: 600,
            backchannel_logout: true,
        }
    }

    #[test]
    fn a_minimal_section_gets_the_documented_defaults() {
        let c: OidcConfig = toml::from_str(
            "issuer = \"https://id.example\"\nclient_id = \"torrentd\"\n\
             roles_claim = \"groups\"\nroles = { admins = [\"read\", \"write\"] }",
        )
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.session_ttl_secs, 3600);
        assert!(!c.backchannel_logout, "off until the operator asks for it");
        assert_eq!(c.client_secret_file, None);
        assert_eq!(c.roles["admins"], [Scope::Read, Scope::Write]);
    }

    #[test]
    fn validation_names_what_is_wrong() {
        type Edit = fn(&mut OidcConfig);
        let cases: [(&str, Edit); 14] = [
            ("use https", |c| c.issuer = "http://id.example".into()),
            ("use https", |c| c.issuer = "ftp://id.example".into()),
            ("relative URL", |c| c.issuer = "id.example".into()),
            ("no credentials", |c| {
                c.issuer = "https://u:p@id.example".into()
            }),
            ("no query", |c| c.issuer = "https://id.example?x=1".into()),
            ("client_id is empty", |c| c.client_id.clear()),
            ("client_secret_file: read", |c| {
                c.client_secret_file = Some("/nonexistent/secret".into())
            }),
            ("is not an OAuth scope", |c| {
                c.request_scopes = vec!["profile groups".into()]
            }),
            ("roles_claim is empty", |c| c.roles_claim.clear()),
            ("maps no role", |c| c.roles.clear()),
            ("a role name is empty", |c| {
                c.roles.insert(String::new(), vec![Scope::Read]);
            }),
            ("at least one scope", |c| {
                c.roles.insert("idle".into(), vec![]);
            }),
            ("out of range", |c| {
                c.session_ttl_secs = MIN_SESSION_TTL_SECS - 1
            }),
            ("out of range", |c| {
                c.session_ttl_secs = MAX_OIDC_SESSION_TTL_SECS + 1
            }),
        ];
        for (expected, edit) in cases {
            let mut c = config("https://id.example");
            edit(&mut c);
            let e = c.validate().unwrap_err().to_string();
            assert!(e.contains(expected), "{expected:?}: {e}");
        }
        for issuer in [
            "https://id.example/realms/home",
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
            "http://localhost:9000/",
        ] {
            config(issuer).validate().unwrap();
        }
    }

    /// Nothing that refuses an issuer repeats the credentials in it, whether
    /// or not it parses.
    #[test]
    fn a_refused_issuer_is_shown_without_its_credentials() {
        for (issuer, quoted) in [
            ("https://user:hunter2@id.example", "https://***@id.example"),
            ("https://hunter2@id.example/x", "https://***@id.example/x"),
            ("https://u:hunter2@id.example?q", "https://***@id.example?q"),
            ("https:u:hunter2@id.example", "***@id.example"),
            ("https://u:hun@ter2@id.example", "https://***@id.example"),
            (
                "https://u:hunter2@id.example:port",
                "https://***@id.example:port",
            ),
            ("u:hunter2@id.example", "***@id.example"),
            ("ftp://u:hunter2@id.example", "***@id.example"),
        ] {
            let e = config(issuer).validate().unwrap_err().to_string();
            assert!(e.contains(&format!("{quoted:?}")), "{issuer}: {e}");
            assert!(!e.contains("hun") && !e.contains("ter2"), "{issuer}: {e}");
        }
        for clean in ["http://id.example/@home", "ftp://id.example"] {
            let e = config(clean).validate().unwrap_err().to_string();
            assert!(e.contains(clean), "{e}");
        }
    }

    #[test]
    fn an_empty_secret_file_is_refused() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), " \n").unwrap();
        let mut c = config("https://id.example");
        c.client_secret_file = Some(file.path().to_owned());
        let e = c.validate().unwrap_err().to_string();
        assert!(e.contains("is empty"), "{e}");
        std::fs::write(file.path(), "s3cret\n").unwrap();
        c.validate().unwrap();
    }

    #[test]
    fn roles_grant_their_scopes_together_and_an_unknown_one_nothing() {
        let c = config("https://id.example");
        assert_eq!(c.scopes_of(&["readers"]), [Scope::Read]);
        assert_eq!(
            c.scopes_of(&["scrapers", "nobody", "readers", "readers"]),
            [Scope::Read, Scope::Metrics]
        );
        assert!(c.scopes_of(&["nobody", "Readers", ""]).is_empty());
        assert!(c.scopes_of(&[]).is_empty());
    }

    #[test]
    fn only_a_loopback_redirect_is_admitted() {
        for good in ["http://127.0.0.1:4000/callback", "http://[::1]:4000/"] {
            assert!(is_loopback_redirect(good), "{good}");
        }
        for bad in [
            "https://127.0.0.1:4000/callback",
            "http://127.0.0.1/callback",
            "http://localhost:4000/callback",
            "http://evil.example:4000/callback",
            "http://127.0.0.1.evil.example:4000/",
            "http://127.0.0.1:4000@evil.example:80/",
            "http://u@127.0.0.1:4000/",
            "http://127.0.0.1:4000/?next=x",
            "http://127.0.0.1:4000/#x",
            "torrentctl://callback",
            "",
        ] {
            assert!(!is_loopback_redirect(bad), "{bad}");
        }
    }

    #[test]
    fn a_basic_credential_is_form_encoded_first() {
        assert_eq!(form_encoded("a b:c%/é"), "a+b%3Ac%25%2F%C3%A9");
    }
}
