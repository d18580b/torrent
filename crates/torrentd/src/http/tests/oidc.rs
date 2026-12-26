//! OpenID Connect sign-in and back-channel logout, against a mock provider:
//! an HTTP server on loopback with its own signing keys, made afresh for each
//! test.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::Algorithm;
use jsonwebtoken::EncodingKey;
use jsonwebtoken::Header;
use kynos::test::TestResponse;
use parking_lot::Mutex;
use serde_json::json;
use serde_json::Value;
use sha2::Digest;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;

use super::support::assert_problem;
use super::support::assert_scope_refused;
use super::support::errors_at;
use super::support::with_auth;
use super::support::Coverage;
use super::support::Harness;
use super::support::PASSWORD;
use crate::auth::oidc::Oidc;
use crate::auth::oidc::OidcConfig;
use crate::auth::Auth;
use crate::auth::Scope;

const REDIRECT: &str = "http://127.0.0.1:4711/callback";
const FORM: &str = "application/x-www-form-urlencoded";
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// One signing key of the provider's.
struct SigningKey {
    kid: &'static str,
    alg: Algorithm,
    private: EncodingKey,
}

impl SigningKey {
    fn ec(kid: &'static str) -> Self {
        let pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .unwrap();
        Self {
            kid,
            alg: Algorithm::ES256,
            private: EncodingKey::from_ec_der(pkcs8.as_ref()),
        }
    }

    fn rsa(kid: &'static str) -> Self {
        use aws_lc_rs::encoding::AsDer as _;
        let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let pkcs8: aws_lc_rs::encoding::Pkcs8V1Der<'_> = pair.as_der().unwrap();
        // jsonwebtoken wants the PKCS#1 key PKCS#8 wraps, after a header
        // whose length a 2048-bit key fixes.
        Self {
            kid,
            alg: Algorithm::RS256,
            private: EncodingKey::from_rsa_der(&pkcs8.as_ref()[26..]),
        }
    }

    fn jwk(&self) -> Value {
        let mut jwk = Jwk::from_encoding_key(&self.private, self.alg).unwrap();
        jwk.common.key_id = Some(self.kid.to_owned());
        serde_json::to_value(jwk).unwrap()
    }

    fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(self.alg);
        header.kid = Some(self.kid.to_owned());
        jsonwebtoken::encode(&header, claims, &self.private).unwrap()
    }
}

/// Makes the ID token out of the claims a well-behaved provider would send.
type Mint = Box<dyn Fn(Value) -> String + Send>;

/// What the provider answers with, and what it has been asked.
struct Provider {
    url: String,
    /// Closes every connection unanswered.
    down: bool,
    /// The published key set.
    keys: Vec<Value>,
    mint: Mint,
    /// Codes issued: the authorization request each stands for.
    codes: HashMap<String, HashMap<String, String>>,
    /// What the token endpoint says to each poll of a device code, in turn;
    /// a token once empty.
    device: Vec<&'static str>,
    device_endpoint: bool,
    auth_methods: Option<Vec<&'static str>>,
    /// What the discovery document says of an endpoint instead.
    endpoints: HashMap<&'static str, String>,
    /// Answers `/keys` with a 500.
    keys_down: bool,
    /// Where `/token` redirects every request instead of answering it.
    token_moved_to: Option<String>,
    /// Holds the next answer of `/token`: told once it is made, and waited
    /// for before it is sent.
    hold: Option<Hold>,
    /// Every request: its path, `Authorization` and form.
    seen: Vec<(String, Option<String>, HashMap<String, String>)>,
}

struct Hold {
    made: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

struct Issuer {
    provider: Arc<Mutex<Provider>>,
    key: Arc<SigningKey>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Issuer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn form_of(text: &str) -> HashMap<String, String> {
    reqwest::Url::parse(&format!("http://localhost/?{text}"))
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

impl Provider {
    fn claims(&self, nonce: Option<&String>) -> Value {
        let now = jiff::Timestamp::now().as_second();
        let mut claims = json!({
            "iss": self.url, "aud": "torrentd", "sub": "person-1", "sid": "s1",
            "iat": now, "exp": now + 300, "groups": ["readers"],
            "email": "someone@example.com",
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        claims
    }

    fn answer(&mut self, path: &str, form: &HashMap<String, String>) -> (u16, Value) {
        let token = |claims| {
            (
                200,
                json!({"id_token": (self.mint)(claims), "token_type": "Bearer"}),
            )
        };
        match path {
            "/.well-known/openid-configuration" => {
                let mut doc = json!({
                    "issuer": self.url,
                    "authorization_endpoint": format!("{}/authorize", self.url),
                    "token_endpoint": format!("{}/token", self.url),
                    "jwks_uri": format!("{}/keys", self.url),
                });
                if self.device_endpoint {
                    doc["device_authorization_endpoint"] = json!(format!("{}/device", self.url));
                }
                if let Some(methods) = &self.auth_methods {
                    doc["token_endpoint_auth_methods_supported"] = json!(methods);
                }
                for (name, url) in &self.endpoints {
                    doc[*name] = json!(url);
                }
                (200, doc)
            }
            "/token" if self.token_moved_to.is_some() => (307, json!({})),
            "/keys" if self.keys_down => (500, json!({})),
            "/keys" => (200, json!({"keys": self.keys})),
            "/device" => (
                200,
                json!({
                    "device_code": "device-secret", "user_code": "ABCD-EFGH",
                    "verification_uri": format!("{}/activate", self.url),
                    "verification_uri_complete": format!("{}/activate?c=ABCD-EFGH", self.url),
                    "expires_in": 600, "interval": 1,
                }),
            ),
            "/token" if form["grant_type"] == "authorization_code" => {
                let Some(asked) = self.codes.remove(&form["code"]) else {
                    return (400, json!({"error": "invalid_grant"}));
                };
                let challenge =
                    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(form["code_verifier"].as_bytes()));
                if challenge != asked["code_challenge"]
                    || form["redirect_uri"] != asked["redirect_uri"]
                {
                    return (400, json!({"error": "invalid_grant"}));
                }
                token(self.claims(asked.get("nonce")))
            }
            "/token" => {
                assert_eq!(form["device_code"], "device-secret");
                if self.device.is_empty() {
                    token(self.claims(None))
                } else {
                    (400, json!({"error": self.device.remove(0)}))
                }
            }
            _ => (404, json!({})),
        }
    }
}

impl Issuer {
    async fn start() -> Self {
        Self::with_key(SigningKey::ec("k1")).await
    }

    async fn with_key(key: SigningKey) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = Arc::new(key);
        let signer = Arc::clone(&key);
        let provider = Arc::new(Mutex::new(Provider {
            url: format!("http://{}", listener.local_addr().unwrap()),
            down: false,
            keys: vec![key.jwk()],
            mint: Box::new(move |claims| signer.sign(&claims)),
            codes: HashMap::new(),
            device: vec![],
            device_endpoint: true,
            auth_methods: None,
            endpoints: HashMap::new(),
            keys_down: false,
            token_moved_to: None,
            hold: None,
            seen: vec![],
        }));
        let server = tokio::spawn(Self::serve(listener, Arc::clone(&provider)));
        Self {
            provider,
            key,
            server,
        }
    }

    async fn serve(listener: tokio::net::TcpListener, provider: Arc<Mutex<Provider>>) {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            if provider.lock().down {
                continue;
            }
            let mut read = Vec::new();
            let (head, mut body) = loop {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0, "the daemon hung up mid-request");
                read.extend_from_slice(&buf[..n]);
                let text = String::from_utf8(read.clone()).unwrap();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    break (head.to_owned(), body.to_owned());
                }
            };
            let header = |name: &str| {
                head.lines().find_map(|line| {
                    let (key, value) = line.split_once(": ")?;
                    key.eq_ignore_ascii_case(name).then(|| value.to_owned())
                })
            };
            let length: usize = header("content-length").map_or(0, |v| v.parse().unwrap());
            while body.len() < length {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                body.push_str(std::str::from_utf8(&buf[..n]).unwrap());
            }
            let path = head.split(' ').nth(1).unwrap().to_owned();
            let form = form_of(&body);
            let ((status, answer), location, hold) = {
                let mut provider = provider.lock();
                let answer = provider.answer(&path, &form);
                let location = provider.token_moved_to.clone().filter(|_| answer.0 == 307);
                let hold = (path == "/token").then(|| provider.hold.take()).flatten();
                provider.seen.push((path, header("authorization"), form));
                (answer, location, hold)
            };
            if let Some(hold) = hold {
                hold.made.send(()).unwrap();
                hold.release.await.unwrap();
            }
            let location = location.map_or_else(String::new, |to| format!("location: {to}\r\n"));
            let answer = answer.to_string();
            let response = format!(
                "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\n{location}connection: close\r\n\r\n{answer}",
                answer.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    }

    fn config(&self) -> OidcConfig {
        crate::auth::oidc::tests::config(&self.provider.lock().url)
    }

    /// Have every ID token from now on carry `edit`'s changes.
    fn edit_claims(&self, edit: impl Fn(&mut Value) + Send + 'static) {
        let key = Arc::clone(&self.key);
        self.mint(move |mut claims| {
            edit(&mut claims);
            key.sign(&claims)
        });
    }

    fn mint(&self, mint: impl Fn(Value) -> String + Send + 'static) {
        self.provider.lock().mint = Box::new(mint);
    }

    fn set_down(&self, down: bool) {
        self.provider.lock().down = down;
    }

    /// The person signs in at `authorization_url`: the redirect's code.
    fn approve(&self, authorization_url: &str) -> String {
        let (endpoint, query) = authorization_url.split_once('?').unwrap();
        let mut provider = self.provider.lock();
        assert_eq!(endpoint, format!("{}/authorize", provider.url));
        let code = format!("code-{}", provider.codes.len());
        provider.codes.insert(code.clone(), form_of(query));
        code
    }

    /// How often `path` was asked for.
    fn asked(&self, path: &str) -> usize {
        let provider = self.provider.lock();
        provider.seen.iter().filter(|(p, ..)| p == path).count()
    }

    /// A logout token as the provider would sign it, after `edit`.
    fn logout_token(&self, edit: impl Fn(&mut Value)) -> String {
        let now = jiff::Timestamp::now().as_second();
        let mut claims = json!({
            "iss": self.provider.lock().url, "aud": "torrentd", "sub": "person-1",
            "iat": now, "exp": now + 120, "jti": "1", "events": {LOGOUT_EVENT: {}},
        });
        edit(&mut claims);
        self.key.sign(&claims)
    }
}

fn harness(cov: &Arc<Coverage>, config: OidcConfig) -> Harness {
    harness_with(cov, config, |_| {})
}

/// A daemon with the password, the static tokens and `config`'s provider.
fn harness_with(
    cov: &Arc<Coverage>,
    config: OidcConfig,
    setup: impl FnOnce(&mut crate::app_state::AppState),
) -> Harness {
    let mut state = crate::app_state::build_test_state(None);
    setup(&mut state);
    let tokens = with_auth(&mut state);
    let mut auth = (*state.auth.unwrap().config).clone();
    auth.oidc = Some(config);
    auth.validate().unwrap();
    state.auth = Some(Auth::new(auth));
    Harness::new(cov, state, tokens)
}

/// The same, with `oidc` as its provider.
fn harness_of(oidc: Oidc) -> Harness {
    let h = harness(&Coverage::new(), oidc.config.clone());
    let mut state = (*h.state).clone();
    state.auth.as_mut().unwrap().oidc = Some(Arc::new(oidc));
    Harness::new(&Coverage::new(), state, h.tokens)
}

async fn post(h: &Harness, path: &str, body: Value) -> TestResponse {
    h.send("POST", path, None, Some(body)).await
}

async fn start_code(h: &Harness) -> Value {
    let resp = post(
        h,
        "/v1/oidc/authorizations",
        json!({"redirect_uri": REDIRECT}),
    )
    .await;
    resp.assert_status(200);
    resp.json()
}

/// Sign in with a browser, whatever comes of it.
async fn sign_in(h: &Harness, issuer: &Issuer) -> TestResponse {
    let started = start_code(h).await;
    let code = issuer.approve(started["authorization_url"].as_str().unwrap());
    let body = json!({
        "kind": "code", "authorization_id": started["authorization_id"],
        "code": code, "state": started["state"],
    });
    post(h, "/v1/oidc/sessions", body).await
}

async fn token(h: &Harness, issuer: &Issuer) -> String {
    let resp = sign_in(h, issuer).await;
    resp.assert_status(201);
    resp.json::<Value>()["token"].as_str().unwrap().to_owned()
}

async fn log_out(h: &Harness, logout_token: &str) -> TestResponse {
    h.client
        .post("/v1/oidc/backchannel-logout")
        .form(&json!({"logout_token": logout_token}))
        .send()
        .await
}

async fn status_of(h: &Harness, token: &str) -> u16 {
    h.send("GET", "/v1/sessions/current", Some(token), None)
        .await
        .status()
        .as_u16()
}

fn failures(reason: &str) -> String {
    format!("torrentd_auth_login_failures_total{{reason=\"{reason}\"}}")
}

/// Every declared response of the sign-in operations and the logout.
pub(crate) async fn scenarios(cov: &Arc<Coverage>) {
    let issuer = Issuer::start().await;
    let h = harness(cov, issuer.config());

    let ways: Value = h.send("GET", "/v1/sign-in", None, None).await.json();
    assert_eq!(ways["password"], true);
    assert_eq!(ways["oidc"]["issuer"], issuer.provider.lock().url.as_str());
    assert_eq!(ways["oidc"]["session_ttl_secs"], 600);
    assert_eq!(issuer.asked("/.well-known/openid-configuration"), 0);

    // A browser sign-in, and the session it buys.
    let resp = sign_in(&h, &issuer).await;
    resp.assert_status(201);
    resp.assert_header("location", "/v1/sessions/current");
    let grant: Value = resp.json();
    assert_eq!(grant["scopes"], json!(["read"]));
    let me: Value = h
        .send(
            "GET",
            "/v1/sessions/current",
            Some(grant["token"].as_str().unwrap()),
            None,
        )
        .await
        .json();
    assert_eq!(me["kind"], "session");
    assert_eq!(me["subject"], "person-1");
    assert_eq!(me["scopes"], json!(["read"]));
    let expires: jiff::Timestamp = me["expires_at"].as_str().unwrap().parse().unwrap();
    let lifetime = expires.as_second() - jiff::Timestamp::now().as_second();
    assert!((595..=605).contains(&lifetime), "{lifetime}");

    // A device sign-in is pending until the person approves it, and the
    // provider is not asked again before its interval has passed.
    issuer.provider.lock().device = vec!["authorization_pending"];
    let resp = h
        .send("POST", "/v1/oidc/device-authorizations", None, None)
        .await;
    resp.assert_status(200);
    let device: Value = resp.json();
    assert_eq!(device["user_code"], "ABCD-EFGH");
    assert_eq!(device["interval_secs"], 1);
    assert!(!resp.text().contains("device-secret"));
    let poll = json!({
        "kind": "device", "device_authorization_id": device["device_authorization_id"],
    });
    for asked in [0, 1, 1] {
        let resp = post(&h, "/v1/oidc/sessions", poll.clone()).await;
        assert_problem(&resp, 409, "sign-in-pending");
        assert_eq!(resp.problem().extension::<u64>("retry_after_secs"), Some(1));
        let device_polls = issuer.asked("/token") - 1;
        assert_eq!(device_polls, asked);
        if asked == 0 {
            tokio::time::sleep(Duration::from_millis(1050)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(1050)).await;
    post(&h, "/v1/oidc/sessions", poll.clone())
        .await
        .assert_status(201);
    let resp = post(&h, "/v1/oidc/sessions", poll).await;
    assert_problem(&resp, 404, "sign-in-not-found");

    // A logout from the provider.
    log_out(&h, &issuer.logout_token(|_| {}))
        .await
        .assert_status(200);
    let resp = log_out(&h, "nonsense").await;
    assert_problem(&resp, 400, "logout-token-refused");

    // Refusals before the provider is asked anything.
    let resp = post(
        &h,
        "/v1/oidc/authorizations",
        json!({"redirect_uri": "https://evil.example/callback"}),
    )
    .await;
    assert_problem(&resp, 422, "validation-failed");
    assert_eq!(errors_at(&resp), ["/redirect_uri"]);
    for (path, media) in [
        ("/v1/oidc/authorizations", "application/json"),
        ("/v1/oidc/sessions", "application/json"),
        ("/v1/oidc/backchannel-logout", FORM),
    ] {
        let send = |media: &str, body: String| h.client.post(path).body(media, body).send();
        send("text/plain", "x".into()).await.assert_status(415);
        let malformed = if media == FORM {
            "logout_token=%ff"
        } else {
            "{"
        };
        send(media, malformed.into()).await.assert_status(400);
        let incomplete = if media == FORM { "state=x" } else { "{}" };
        send(media, incomplete.into()).await.assert_status(422);
        let huge = "x".repeat(crate::http::v1::MAX_BODY_BYTES + 1);
        send(media, huge).await.assert_status(413);
        let (status, _) = h.slow_body("POST", path, None).await;
        assert_eq!(status.as_u16(), 408, "{path}");
    }

    // The provider refuses, or the role map does.
    let started = start_code(&h).await;
    let resp = post(
        &h,
        "/v1/oidc/sessions",
        json!({
            "kind": "code", "authorization_id": started["authorization_id"],
            "code": "never-issued", "state": started["state"],
        }),
    )
    .await;
    assert_problem(&resp, 403, "oidc-sign-in-refused");
    issuer.edit_claims(|c| c["groups"] = json!(["strangers"]));
    let resp = sign_in(&h, &issuer).await;
    assert_problem(&resp, 403, "no-mapped-role");
    assert_eq!(h.metric(&failures("oidc_refused")).await, 2.0);

    // Beginning over and over is throttled, and the password's throttle is
    // not touched by it.
    loop {
        let resp = post(
            &h,
            "/v1/oidc/authorizations",
            json!({"redirect_uri": REDIRECT}),
        )
        .await;
        if resp.status() != 200 {
            assert_problem(&resp, 429, "login-throttled");
            assert!(resp.header("retry-after").is_some());
            break;
        }
    }
    let resp = h
        .send("POST", "/v1/oidc/device-authorizations", None, None)
        .await;
    assert_problem(&resp, 429, "login-throttled");
    assert_eq!(h.metric(&failures("oidc_throttled")).await, 2.0);
    assert_eq!(h.metric(&failures("throttled")).await, 0.0);
    post(&h, "/v1/sessions", json!({"password": PASSWORD}))
        .await
        .assert_status(201);
    h.assert_conformance();

    // A provider with no device endpoint.
    issuer.provider.lock().device_endpoint = false;
    let h = harness(cov, issuer.config());
    let resp = h
        .send("POST", "/v1/oidc/device-authorizations", None, None)
        .await;
    assert_problem(&resp, 409, "device-sign-in-unsupported");
    h.assert_conformance();

    // Nothing of it configured, and the password on its own.
    let h = Harness::authed(cov, |_| {});
    let ways: Value = h.send("GET", "/v1/sign-in", None, None).await.json();
    assert_eq!(ways, json!({"password": true, "oidc": null}));
    for resp in [
        post(
            &h,
            "/v1/oidc/authorizations",
            json!({"redirect_uri": REDIRECT}),
        )
        .await,
        h.send("POST", "/v1/oidc/device-authorizations", None, None)
            .await,
        post(
            &h,
            "/v1/oidc/sessions",
            json!({"kind": "device", "device_authorization_id": "x"}),
        )
        .await,
    ] {
        assert_problem(&resp, 409, "oidc-not-configured");
    }
    let resp = log_out(&h, "x").await;
    assert_problem(&resp, 409, "backchannel-logout-not-configured");
    h.assert_conformance();

    down(cov).await;
    password_off(cov).await;
}

/// The provider being down stops new sign-ins and nothing else.
async fn down(cov: &Arc<Coverage>) {
    let issuer = Issuer::start().await;
    let h = harness(cov, issuer.config());
    let live = token(&h, &issuer).await;
    let started = start_code(&h).await;
    issuer.set_down(true);

    let resp = post(
        &h,
        "/v1/oidc/sessions",
        json!({
            "kind": "code", "authorization_id": started["authorization_id"],
            "code": "c", "state": started["state"],
        }),
    )
    .await;
    assert_problem(&resp, 503, "identity-provider-unavailable");
    assert_eq!(status_of(&h, &live).await, 200, "a live session goes on");
    h.send("GET", "/v1/torrents", Some(&live), None)
        .await
        .assert_status(200);
    assert!(h.metric(&failures("oidc_unavailable")).await >= 1.0);
    h.assert_conformance();

    // A daemon that has never reached its provider starts, and serves every
    // other credential.
    let h = harness(cov, issuer.config());
    let resp = post(
        &h,
        "/v1/oidc/authorizations",
        json!({"redirect_uri": REDIRECT}),
    )
    .await;
    assert_problem(&resp, 503, "identity-provider-unavailable");
    let resp = h
        .send("POST", "/v1/oidc/device-authorizations", None, None)
        .await;
    assert_problem(&resp, 503, "identity-provider-unavailable");
    h.read("/v1/torrents").await.assert_status(200);
    post(&h, "/v1/sessions", json!({"password": PASSWORD}))
        .await
        .assert_status(201);
    h.assert_conformance();

    // And it signs people in once the provider is back.
    issuer.set_down(false);
    tokio::time::sleep(Duration::from_millis(2050)).await;
    token(&h, &issuer).await;
}

/// `password_sign_in = false` refuses the right password, and leaves the
/// provider and the static tokens.
async fn password_off(cov: &Arc<Coverage>) {
    let issuer = Issuer::start().await;
    let mut state = crate::app_state::build_test_state(None);
    let tokens = with_auth(&mut state);
    let mut auth = (*state.auth.unwrap().config).clone();
    auth.oidc = Some(issuer.config());
    auth.password_sign_in = false;
    state.auth = Some(Auth::new(auth));
    let h = Harness::new(cov, state, tokens);
    let resp = post(&h, "/v1/sessions", json!({"password": PASSWORD})).await;
    assert_problem(&resp, 403, "password-sign-in-disabled");
    let ways: Value = h.send("GET", "/v1/sign-in", None, None).await.json();
    assert_eq!(ways["password"], false);
    token(&h, &issuer).await;
    h.read("/v1/torrents").await.assert_status(200);
    h.assert_conformance();
}

#[tokio::test]
async fn sign_in_behaves_as_documented() {
    scenarios(&Coverage::new()).await;
}

/// Each role reaches exactly the operations its scopes allow, over every
/// operation in the published document.
#[tokio::test]
async fn each_role_reaches_exactly_its_scopes_on_every_operation() {
    let doc: Value = serde_json::from_str(&crate::http::document_json().unwrap()).unwrap();
    let mut operations: Vec<(String, String, Option<String>)> = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            let needs = op["security"]
                .as_array()
                .and_then(|any| any.first())
                .map(|s| s["bearer"][0].as_str().unwrap().to_owned());
            operations.push((method.to_uppercase(), path.clone(), needs));
        }
    }
    let open: Vec<&str> = operations
        .iter()
        .filter(|(.., needs)| needs.is_none())
        .map(|(_, path, _)| path.as_str())
        .collect();
    assert_eq!(
        open,
        [
            "/healthz",
            "/livez",
            "/readyz",
            "/v1/oidc/authorizations",
            "/v1/oidc/backchannel-logout",
            "/v1/oidc/device-authorizations",
            "/v1/oidc/sessions",
            "/v1/openapi.json",
            "/v1/sessions",
            "/v1/sign-in",
        ],
        "every other operation needs a scope",
    );
    // Last: it ends the session the others are asked with.
    operations
        .sort_by_key(|(method, path, _)| method == "DELETE" && path == "/v1/sessions/current");

    for (role, scopes) in [
        ("readers", vec!["read"]),
        ("writers", vec!["read", "write"]),
        ("scrapers", vec!["metrics"]),
    ] {
        let issuer = Issuer::start().await;
        issuer.edit_claims(move |c| c["groups"] = json!([role, "unmapped"]));
        // No room for an event stream, so an admitted one answers at once.
        let h = harness_with(&Coverage::new(), issuer.config(), |s| {
            s.events = Arc::new(crate::http::v1::server::EventFeed::with_capacity(0));
        });
        let token = token(&h, &issuer).await;
        let mut reached = 0;
        for (method, path, needs) in &operations {
            let Some(needs) = needs else { continue };
            let concrete = path
                .replace("{infohash}", &"a".repeat(40))
                .replace("{profile_id}", "p")
                .replace("{plan_id}", "1")
                .replace("{root_id}", "1")
                .replace("{index}", "0");
            assert!(!concrete.contains('{'), "a new parameter in {path}");
            let resp = h.send(method, &concrete, Some(&token), None).await;
            if scopes.contains(&needs.as_str()) {
                reached += 1;
                let status = resp.status().as_u16();
                assert!(
                    status != 401 && status != 403,
                    "{role}: {method} {path} answered {status}: {}",
                    resp.text()
                );
            } else {
                assert_scope_refused(&resp);
            }
        }
        assert!(reached > 0, "{role} reached nothing");
    }
}

/// `alg: none`, by hand: jsonwebtoken cannot be made to write one.
fn unsigned(claims: &Value) -> String {
    let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
    format!("{}.{}.", part(&json!({"alg": "none"})), part(claims))
}

/// Every token that does not prove who signed in, to this client, now,
/// buys no session.
#[tokio::test]
async fn a_token_that_proves_nothing_is_refused() {
    type Edit = fn(&mut Value);
    let edits: [(&str, Edit); 12] = [
        ("wrong issuer", |c| c["iss"] = json!("https://evil.example")),
        ("wrong audience", |c| c["aud"] = json!("another-client")),
        ("expired", |c| {
            c["exp"] = json!(jiff::Timestamp::now().as_second() - 120)
        }),
        ("no expiry", |c| {
            c.as_object_mut().unwrap().remove("exp");
        }),
        ("not valid yet", |c| {
            c["nbf"] = json!(jiff::Timestamp::now().as_second() + 120)
        }),
        ("wrong nonce", |c| c["nonce"] = json!("another")),
        ("no nonce", |c| {
            c.as_object_mut().unwrap().remove("nonce");
        }),
        ("issued to another client", |c| {
            c["azp"] = json!("another-client")
        }),
        ("several audiences and no azp", |c| {
            c["aud"] = json!(["torrentd", "another-client"])
        }),
        ("no sub", |c| {
            c.as_object_mut().unwrap().remove("sub");
        }),
        ("empty sub", |c| c["sub"] = json!("")),
        ("a list of issuers", |c| c["iss"] = json!([c["iss"]])),
    ];
    for (what, edit) in edits {
        let issuer = Issuer::start().await;
        issuer.edit_claims(edit);
        let h = harness(&Coverage::new(), issuer.config());
        let resp = sign_in(&h, &issuer).await;
        assert_eq!(resp.status().as_u16(), 403, "{what}: {}", resp.text());
        assert_problem(&resp, 403, "oidc-sign-in-refused");
        assert_eq!(h.state.auth.as_ref().unwrap().sessions.len(), 0, "{what}");
    }

    type MintWith = fn(&Issuer) -> Mint;
    let mints: [(&str, MintWith); 5] = [
        ("alg none", |_| Box::new(|claims| unsigned(&claims))),
        ("HMAC with the public key", |issuer| {
            let public = issuer.provider.lock().keys[0].to_string();
            Box::new(move |claims| {
                let mut header = Header::new(Algorithm::HS256);
                header.kid = Some("k1".to_owned());
                let key = EncodingKey::from_secret(public.as_bytes()).unwrap();
                jsonwebtoken::encode(&header, &claims, &key).unwrap()
            })
        }),
        ("unknown kid", |_| {
            let stranger = SigningKey::ec("k2");
            Box::new(move |claims| stranger.sign(&claims))
        }),
        ("another key under a known kid", |_| {
            let forger = SigningKey::ec("k1");
            Box::new(move |claims| forger.sign(&claims))
        }),
        ("changed after signing", |issuer| {
            let key = Arc::clone(&issuer.key);
            Box::new(move |claims| {
                let signed = key.sign(&claims);
                let mut changed = claims;
                changed["groups"] = json!(["writers"]);
                let parts: Vec<&str> = signed.split('.').collect();
                let payload = URL_SAFE_NO_PAD.encode(changed.to_string());
                format!("{}.{payload}.{}", parts[0], parts[2])
            })
        }),
    ];
    for (what, mint) in mints {
        let issuer = Issuer::start().await;
        let mint = mint(&issuer);
        issuer.mint(mint);
        let h = harness(&Coverage::new(), issuer.config());
        let resp = sign_in(&h, &issuer).await;
        assert_eq!(resp.status().as_u16(), 403, "{what}: {}", resp.text());
        assert_problem(&resp, 403, "oidc-sign-in-refused");
        assert_eq!(h.state.auth.as_ref().unwrap().sessions.len(), 0, "{what}");
    }
}

/// Access is denied unless a role grants it.
#[tokio::test]
async fn no_mapped_role_means_no_session() {
    type Edit = fn(&mut Value);
    let edits: [(&str, Edit); 7] = [
        ("no claim", |c| {
            c.as_object_mut().unwrap().remove("groups");
        }),
        ("no role", |c| c["groups"] = json!([])),
        ("unknown role", |c| c["groups"] = json!(["strangers"])),
        ("a string", |c| c["groups"] = json!("readers")),
        ("an object", |c| c["groups"] = json!({"readers": true})),
        ("not all strings", |c| c["groups"] = json!(["readers", 1])),
        ("null", |c| c["groups"] = json!(null)),
    ];
    for (what, edit) in edits {
        let issuer = Issuer::start().await;
        issuer.edit_claims(edit);
        let h = harness(&Coverage::new(), issuer.config());
        let resp = sign_in(&h, &issuer).await;
        assert_eq!(resp.status().as_u16(), 403, "{what}: {}", resp.text());
        assert_problem(&resp, 403, "no-mapped-role");
        assert_eq!(h.state.auth.as_ref().unwrap().sessions.len(), 0, "{what}");
    }
}

/// An RSA provider works as an EC one does, and a shared audience is fine
/// where the token says it was issued to this client.
#[tokio::test]
async fn an_rs256_token_for_several_audiences_signs_in() {
    let issuer = Issuer::with_key(SigningKey::rsa("r1")).await;
    issuer.edit_claims(|c| {
        c["aud"] = json!(["torrentd", "another"]);
        c["azp"] = json!("torrentd");
        c["groups"] = json!(["scrapers", "readers"]);
    });
    let h = harness(&Coverage::new(), issuer.config());
    let resp = sign_in(&h, &issuer).await;
    resp.assert_status(201);
    assert_eq!(resp.json::<Value>()["scopes"], json!(["read", "metrics"]));
}

/// A redirect that is not this sign-in's spends it, so its code cannot be
/// tried against another state.
#[tokio::test]
async fn a_foreign_state_is_refused_and_spends_the_sign_in() {
    let issuer = Issuer::start().await;
    let h = harness(&Coverage::new(), issuer.config());
    let started = start_code(&h).await;
    let code = issuer.approve(started["authorization_url"].as_str().unwrap());
    let body = |state: &Value| {
        json!({
            "kind": "code", "authorization_id": started["authorization_id"],
            "code": code, "state": state,
        })
    };
    let resp = post(&h, "/v1/oidc/sessions", body(&json!("another"))).await;
    assert_problem(&resp, 403, "oidc-sign-in-refused");
    let resp = post(&h, "/v1/oidc/sessions", body(&started["state"])).await;
    assert_problem(&resp, 404, "sign-in-not-found");
    assert_eq!(issuer.asked("/token"), 0, "the code was never sent on");
}

/// A key published since the keys were fetched is found, and one withdrawn
/// is dropped with that fetch.
#[tokio::test]
async fn a_rotated_key_is_picked_up() {
    let issuer = Issuer::start().await;
    let h = harness_of(Oidc::without_key_cooldown(issuer.config()));
    token(&h, &issuer).await;
    let next = SigningKey::ec("k2");
    issuer.provider.lock().keys = vec![next.jwk()];
    issuer.mint(move |claims| next.sign(&claims));
    token(&h, &issuer).await;
    assert_eq!(issuer.asked("/keys"), 2);
    let old = Arc::clone(&issuer.key);
    issuer.mint(move |claims| old.sign(&claims));
    let resp = sign_in(&h, &issuer).await;
    assert_problem(&resp, 403, "oidc-sign-in-refused");
}

/// A key the provider withdrew is trusted until the keys held are too old,
/// and no longer: its `kid` is still among them, so nothing else would drop it.
#[tokio::test]
async fn a_withdrawn_key_is_refused_once_the_keys_held_are_too_old() {
    for (max_age, status) in [(Duration::from_secs(3600), 201), (Duration::ZERO, 403)] {
        let issuer = Issuer::start().await;
        let h = harness_of(Oidc::with_provider_max_age(issuer.config(), max_age));
        token(&h, &issuer).await;
        issuer.provider.lock().keys = vec![SigningKey::ec("k2").jwk()];
        let resp = sign_in(&h, &issuer).await;
        assert_eq!(
            resp.status().as_u16(),
            status,
            "{max_age:?}: {}",
            resp.text()
        );
        if status == 403 {
            assert_problem(&resp, 403, "oidc-sign-in-refused");
        }
    }
}

/// A code and the client's secret go to the token endpoint and nowhere it
/// redirects to.
#[tokio::test]
async fn a_redirect_of_the_token_endpoint_is_not_followed() {
    let secret = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(secret.path(), "s3cret").unwrap();
    let (issuer, elsewhere) = (Issuer::start().await, Issuer::start().await);
    let to = format!("{}/token", elsewhere.provider.lock().url);
    issuer.provider.lock().token_moved_to = Some(to);
    let mut config = issuer.config();
    config.client_secret_file = Some(secret.path().to_owned());
    let h = harness(&Coverage::new(), config);
    let resp = sign_in(&h, &issuer).await;
    assert_problem(&resp, 503, "identity-provider-unavailable");
    assert_eq!(issuer.asked("/token"), 1);
    assert_eq!(elsewhere.provider.lock().seen.len(), 0);
}

/// Every endpoint the discovery document names is held to `https`, as the
/// issuer is. `0.0.0.0` is not a loopback address, and Linux connects it to
/// this host, so the mock would answer there if it were asked.
#[tokio::test]
async fn a_plain_http_endpoint_elsewhere_is_refused() {
    for (name, path) in [
        ("authorization_endpoint", "/authorize"),
        ("token_endpoint", "/token"),
        ("device_authorization_endpoint", "/device"),
        ("jwks_uri", "/keys"),
    ] {
        let issuer = Issuer::start().await;
        let config = issuer.config();
        {
            let mut provider = issuer.provider.lock();
            let url = provider.url.replace("127.0.0.1", "0.0.0.0") + path;
            provider.endpoints.insert(name, url);
        }
        let h = harness(&Coverage::new(), config);
        let resp = match name {
            "authorization_endpoint" => {
                let body = json!({"redirect_uri": REDIRECT});
                post(&h, "/v1/oidc/authorizations", body).await
            }
            "device_authorization_endpoint" => {
                h.send("POST", "/v1/oidc/device-authorizations", None, None)
                    .await
            }
            _ => sign_in(&h, &issuer).await,
        };
        assert_eq!(resp.status().as_u16(), 503, "{name}: {}", resp.text());
        assert_problem(&resp, 503, "identity-provider-unavailable");
        assert_eq!(issuer.asked(path), 0, "{name}");
    }
}

/// Unsigned junk at the logout endpoint cannot make the daemon ask the
/// provider for its keys over and over.
#[tokio::test]
async fn unknown_keys_do_not_make_the_daemon_hammer_the_provider() {
    let issuer = Issuer::start().await;
    let h = harness(&Coverage::new(), issuer.config());
    let stranger = SigningKey::ec("k9");
    for _ in 0..5 {
        let resp = log_out(&h, &stranger.sign(&json!({}))).await;
        assert_problem(&resp, 400, "logout-token-refused");
    }
    assert_eq!(issuer.asked("/keys"), 1);
}

/// The client authenticates as its provider takes it: with nothing but its
/// id where it is public, else with Basic unless only `client_secret_post`
/// is on offer.
#[tokio::test]
async fn the_client_secret_goes_where_the_provider_takes_it() {
    let secret = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(secret.path(), "s3cret/+\n").unwrap();
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("torrentd:s3cret%2F%2B")
    );
    for (methods, confidential, header, posted) in [
        (None, false, None, None),
        (None, true, Some(&basic), None),
        (
            Some(vec!["client_secret_post", "client_secret_basic"]),
            true,
            Some(&basic),
            None,
        ),
        (
            Some(vec!["client_secret_post"]),
            true,
            None,
            Some("s3cret/+"),
        ),
    ] {
        let issuer = Issuer::start().await;
        issuer.provider.lock().auth_methods = methods.clone();
        let mut config = issuer.config();
        config.client_secret_file = confidential.then(|| secret.path().to_owned());
        let h = harness(&Coverage::new(), config);
        token(&h, &issuer).await;
        let provider = issuer.provider.lock();
        let (_, authorization, form) = provider
            .seen
            .iter()
            .find(|(path, ..)| path == "/token")
            .unwrap();
        assert_eq!(authorization.as_ref(), header, "{methods:?}");
        assert_eq!(
            form.get("client_secret").map(String::as_str),
            posted,
            "{methods:?}"
        );
        assert_eq!(form.contains_key("client_id"), header.is_none());
    }
}

/// What the authorization request asks for.
#[tokio::test]
async fn the_authorization_request_uses_pkce_and_the_configured_scopes() {
    let issuer = Issuer::start().await;
    let mut config = issuer.config();
    config.request_scopes = vec!["groups".into(), "openid".into()];
    let h = harness(&Coverage::new(), config);
    let started = start_code(&h).await;
    let url = started["authorization_url"].as_str().unwrap();
    let asked: BTreeMap<String, String> = form_of(url.split_once('?').unwrap().1)
        .into_iter()
        .collect();
    assert_eq!(asked["response_type"], "code");
    assert_eq!(asked["client_id"], "torrentd");
    assert_eq!(asked["redirect_uri"], REDIRECT);
    assert_eq!(asked["scope"], "openid groups");
    assert_eq!(asked["code_challenge_method"], "S256");
    assert_eq!(asked["state"], started["state"].as_str().unwrap());
    assert!(asked["nonce"].len() >= 43 && asked["code_challenge"].len() == 43);
}

/// A provider whose discovery document names another issuer is not the one
/// configured.
#[tokio::test]
async fn a_discovery_document_of_another_issuer_is_refused() {
    let issuer = Issuer::start().await;
    let config = issuer.config();
    issuer.provider.lock().url = "https://evil.example".into();
    let h = harness(&Coverage::new(), config);
    let resp = post(
        &h,
        "/v1/oidc/authorizations",
        json!({"redirect_uri": REDIRECT}),
    )
    .await;
    assert_problem(&resp, 503, "identity-provider-unavailable");
}

/// A person who declines, or takes too long, ends the device sign-in, and a
/// provider asking for a slower pace gets one.
#[tokio::test]
async fn a_device_sign_in_ends_as_the_provider_says() {
    for (error, status, slug) in [
        ("access_denied", 403, "oidc-sign-in-refused"),
        ("expired_token", 404, "sign-in-not-found"),
        ("slow_down", 409, "sign-in-pending"),
    ] {
        let issuer = Issuer::start().await;
        issuer.provider.lock().device = vec![error];
        let h = harness(&Coverage::new(), issuer.config());
        let device: Value = h
            .send("POST", "/v1/oidc/device-authorizations", None, None)
            .await
            .json();
        tokio::time::sleep(Duration::from_millis(1050)).await;
        let poll = json!({
            "kind": "device", "device_authorization_id": device["device_authorization_id"],
        });
        let resp = post(&h, "/v1/oidc/sessions", poll.clone()).await;
        assert_problem(&resp, status, slug);
        if error == "slow_down" {
            assert_eq!(resp.problem().extension::<u64>("retry_after_secs"), Some(6));
        } else {
            let resp = post(&h, "/v1/oidc/sessions", poll).await;
            assert_problem(&resp, 404, "sign-in-not-found");
        }
    }
}

/// The provider grants a device code once, so a sign-in whose token could not
/// be checked for want of the keys is finished by a later poll, without asking
/// for the token again. A logout in between still counts.
#[tokio::test]
async fn an_approved_device_sign_in_survives_the_keys_being_unavailable() {
    for logged_out in [false, true] {
        let issuer = Issuer::start().await;
        issuer.provider.lock().keys_down = true;
        let h = harness(&Coverage::new(), issuer.config());
        let device: Value = h
            .send("POST", "/v1/oidc/device-authorizations", None, None)
            .await
            .json();
        let poll = json!({
            "kind": "device", "device_authorization_id": device["device_authorization_id"],
        });
        tokio::time::sleep(Duration::from_millis(1050)).await;
        let resp = post(&h, "/v1/oidc/sessions", poll.clone()).await;
        assert_problem(&resp, 503, "identity-provider-unavailable");
        let resp = post(&h, "/v1/oidc/sessions", poll.clone()).await;
        assert_problem(&resp, 409, "sign-in-pending");

        issuer.provider.lock().keys_down = false;
        // Past the time a failed fetch is remembered for.
        tokio::time::sleep(Duration::from_millis(2050)).await;
        if logged_out {
            let logout = issuer.logout_token(|_| {});
            log_out(&h, &logout).await.assert_status(200);
        }
        let resp = post(&h, "/v1/oidc/sessions", poll.clone()).await;
        if logged_out {
            assert_problem(&resp, 403, "oidc-sign-in-refused");
        } else {
            resp.assert_status(201);
        }
        assert_eq!(issuer.asked("/token"), 1);
        let resp = post(&h, "/v1/oidc/sessions", poll).await;
        assert_problem(&resp, 404, "sign-in-not-found");
        let sessions = h.state.auth.as_ref().unwrap().sessions.len();
        assert_eq!(sessions, usize::from(!logged_out));
    }
}

/// A logout that lands while the provider is answering a sign-in refuses it:
/// it found no session to end, and one issued now would outlive it.
#[tokio::test]
async fn a_logout_during_a_sign_in_refuses_it() {
    let issuer = Issuer::start().await;
    let h = harness(&Coverage::new(), issuer.config());
    // So the keys are held, and the logout needs nothing of a busy provider.
    token(&h, &issuer).await;
    let (made, answered) = tokio::sync::oneshot::channel();
    let (send, release) = tokio::sync::oneshot::channel();
    issuer.provider.lock().hold = Some(Hold { made, release });
    let logout = async {
        answered.await.unwrap();
        let resp = log_out(&h, &issuer.logout_token(|_| {})).await;
        send.send(()).unwrap();
        resp
    };
    let both = async { tokio::join!(sign_in(&h, &issuer), logout) };
    let (signed_in, logout) = tokio::time::timeout(Duration::from_secs(20), both)
        .await
        .expect("the logout does not wait for the sign-in");
    logout.assert_status(200);
    assert_problem(&signed_in, 403, "oidc-sign-in-refused");
    assert_eq!(h.state.auth.as_ref().unwrap().sessions.len(), 0);
}

/// A valid logout token ends the person's sessions and closes the event
/// streams opened with them, and leaves everyone else's.
#[tokio::test]
async fn a_logout_ends_the_persons_sessions_and_closes_their_streams() {
    let issuer = Issuer::start().await;
    let h = harness(&Coverage::new(), issuer.config());
    let theirs = token(&h, &issuer).await;
    issuer.edit_claims(|c| c["sub"] = json!("person-2"));
    let another = token(&h, &issuer).await;
    let (operator, _) = h.state.auth.as_ref().unwrap().sessions.create();

    // A backstop, so a stream that does not end fails the test rather than
    // hanging it.
    let shutdown = h.state.shutdown.clone();
    let backstop = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let _ = shutdown.send(torrentd_engine::ShutdownReason::Sigterm);
    });
    let started = std::time::Instant::now();
    let logout = async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        log_out(&h, &issuer.logout_token(|_| {})).await
    };
    let (stream, logout) = tokio::join!(h.send("GET", "/v1/events", Some(&theirs), None), logout,);
    logout.assert_status(200);
    logout.assert_header("cache-control", "no-store");
    assert!(!stream.events().is_empty(), "it streamed until the logout");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the stream ended with the session: {:?}",
        started.elapsed()
    );
    backstop.abort();

    assert_eq!(status_of(&h, &theirs).await, 401);
    assert_eq!(status_of(&h, &another).await, 200);
    assert_eq!(status_of(&h, &operator).await, 200);
    // They may sign in again: the provider decides whether they still can.
    issuer.edit_claims(|_| {});
    token(&h, &issuer).await;
}

#[tokio::test]
async fn a_logout_naming_a_provider_session_ends_only_that_one() {
    let issuer = Issuer::start().await;
    let h = harness(&Coverage::new(), issuer.config());
    let one = token(&h, &issuer).await;
    issuer.edit_claims(|c| c["sid"] = json!("s2"));
    let two = token(&h, &issuer).await;
    let logout = issuer.logout_token(|c| {
        c.as_object_mut().unwrap().remove("sub");
        c["sid"] = json!("s2");
    });
    log_out(&h, &logout).await.assert_status(200);
    assert_eq!(status_of(&h, &one).await, 200);
    assert_eq!(status_of(&h, &two).await, 401);
}

/// Only a logout token logs anyone out: not an ID token the same provider
/// signed, nor one that fails any of an ID token's own checks.
#[tokio::test]
async fn a_token_that_is_not_a_logout_ends_nothing() {
    let issuer = Issuer::start().await;
    let h = harness(&Coverage::new(), issuer.config());
    let live = token(&h, &issuer).await;
    type Edit = fn(&mut Value);
    let edits: [(&str, Edit); 10] = [
        ("wrong issuer", |c| c["iss"] = json!("https://evil.example")),
        ("wrong audience", |c| c["aud"] = json!("another")),
        ("expired", |c| c["exp"] = json!(1)),
        ("no iat", |c| {
            c.as_object_mut().unwrap().remove("iat");
        }),
        ("a nonce", |c| c["nonce"] = json!("n")),
        ("no events", |c| {
            c.as_object_mut().unwrap().remove("events");
        }),
        ("another event", |c| c["events"] = json!({"x": {}})),
        ("a malformed event", |c| {
            c["events"] = json!({LOGOUT_EVENT: 1})
        }),
        ("nobody named", |c| {
            c.as_object_mut().unwrap().remove("sub");
        }),
        ("a sub of the wrong type", |c| c["sub"] = json!(1)),
    ];
    for (what, edit) in edits {
        let resp = log_out(&h, &issuer.logout_token(edit)).await;
        assert_eq!(resp.status().as_u16(), 400, "{what}");
        assert_problem(&resp, 400, "logout-token-refused");
    }
    let forger = SigningKey::ec("k1");
    let claims = json!({
        "iss": issuer.provider.lock().url, "aud": "torrentd", "sub": "person-1",
        "iat": 0, "exp": 4_000_000_000_u64, "events": {LOGOUT_EVENT: {}},
    });
    for forged in [forger.sign(&claims), unsigned(&claims)] {
        let resp = log_out(&h, &forged).await;
        assert_problem(&resp, 400, "logout-token-refused");
    }
    assert_eq!(status_of(&h, &live).await, 200);

    // Nor where the operator has not turned it on.
    let mut config = issuer.config();
    config.backchannel_logout = false;
    let h = harness(&Coverage::new(), config);
    let resp = log_out(&h, &issuer.logout_token(|_| {})).await;
    assert_problem(&resp, 409, "backchannel-logout-not-configured");
}

/// The log and each request's span name the person by `sub`, and carry no
/// token, code, secret or email.
#[tokio::test]
async fn the_log_names_the_sub_and_never_a_token() {
    let log = crate::tracing_init::Buf::default();
    let (_reload, subscriber) =
        crate::tracing_init::for_tests(crate::config::LogLevel::Debug, log.clone());
    let _guard = torrentd_engine::testing::set_subscriber(subscriber);

    let secret = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(secret.path(), "client-secret-value").unwrap();
    let issuer = Issuer::start().await;
    let minted = Arc::new(Mutex::new(Vec::new()));
    {
        let (key, minted) = (Arc::clone(&issuer.key), Arc::clone(&minted));
        issuer.mint(move |mut claims| {
            claims["groups"] = json!(["writers"]);
            let token = key.sign(&claims);
            minted.lock().push(token.clone());
            token
        });
    }
    let mut config = issuer.config();
    config.client_secret_file = Some(secret.path().to_owned());
    let h = harness(&Coverage::new(), config);
    let started = start_code(&h).await;
    let code = issuer.approve(started["authorization_url"].as_str().unwrap());
    let body = json!({
        "kind": "code", "authorization_id": started["authorization_id"],
        "code": code, "state": started["state"],
    });
    let session = post(&h, "/v1/oidc/sessions", body).await.json::<Value>()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    h.send("DELETE", "/v1/sessions/current", Some(&session), None)
        .await
        .assert_status(204);
    token(&h, &issuer).await;
    let logout = issuer.logout_token(|_| {});
    log_out(&h, &logout).await.assert_status(200);
    issuer.edit_claims(|c| c["groups"] = json!([]));
    sign_in(&h, &issuer).await.assert_status(403);

    let text = log.text();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let line = |message: &str| {
        lines
            .iter()
            .find(|l| l["message"] == message)
            .unwrap_or_else(|| panic!("no {message:?} line in {text}"))
    };
    for message in [
        "session issued",
        "the provider logged a person out",
        "OpenID Connect sign-in refused: no role grants access",
    ] {
        assert_eq!(line(message)["sub"], "person-1", "{}", line(message));
    }
    let revoked = line("session revoked");
    assert_eq!(revoked["span"]["sub"], "person-1", "{revoked}");
    assert_eq!(revoked["span"]["principal"], "session", "{revoked}");

    let mut secrets = minted.lock().clone();
    assert_eq!(secrets.len(), 2);
    secrets.extend([
        session,
        logout,
        "client-secret-value".to_owned(),
        started["state"].as_str().unwrap().to_owned(),
        started["authorization_id"].as_str().unwrap().to_owned(),
        "someone@example.com".to_owned(),
    ]);
    for form in issuer.provider.lock().seen.iter().map(|(.., form)| form) {
        secrets.extend(form.get("code_verifier").cloned());
    }
    for secret in secrets {
        assert!(!text.contains(&secret), "the log carries {secret:?}");
    }
}

/// The scopes a session was issued with are the ones its next request has.
#[tokio::test]
async fn a_session_keeps_the_scopes_it_was_issued_with() {
    let issuer = Issuer::start().await;
    let h = harness(&Coverage::new(), issuer.config());
    let t = token(&h, &issuer).await;
    let session = h.state.auth.as_ref().unwrap().sessions.get(&t).unwrap();
    assert_eq!(session.scopes, [Scope::Read]);
    assert_eq!(session.person.unwrap().sub, "person-1");
}
