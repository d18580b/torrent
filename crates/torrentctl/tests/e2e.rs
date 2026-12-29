//! The generated client, and the `App` built on it, against a real daemon.
//!
//! `#[ignore]`d where it spawns `torrentd` with a live libtorrent session.
//! Run those with `mise run test-torrentctl`, which builds the daemon first;
//! set `TORRENTD_BIN` to use another binary.
//!
//! The generated-client tests are the other half of the contract test
//! `torrentd`'s own router tests are: those hold the handlers to the
//! document, this holds a client generated from the document — by a
//! different tool — to the handlers. The `App` tests drive what the
//! operator runs: the model, its effects spawned by the runtime, and the
//! rendered screen. Every test daemon gets its own HTTP and peer ports,
//! since the tests run in parallel.

#![allow(
    clippy::disallowed_methods,
    reason = "test code: no request span to carry"
)]

use std::io::Write as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

use crossterm::event::KeyCode;
use crossterm::event::KeyEvent;
use crossterm::event::KeyModifiers;
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use tokio::sync::mpsc;
use tokio::sync::watch;
use torrentctl::api::Api;
use torrentctl::app;
use torrentctl::app::Live;
use torrentctl::app::Model;
use torrentctl::app::Msg;
use torrentctl::app::Session;
use torrentctl::app::Tab;
use torrentctl::runtime;
use torrentctl::theme::Depth;
use torrentctl::theme::Theme;

#[allow(clippy::all, clippy::pedantic, dead_code, unused, unreachable_patterns)]
mod api {
    include!(concat!(env!("OUT_DIR"), "/api.rs"));
}

use api::types;

const PROFILE: &str = "e2e";
const PASSWORD: &str = "correct-horse-battery";
const HTTP: &str = "127.0.0.1:18191";
const LISTEN_PORT: u16 = 16991;
/// The socket test's peer port. The tests run in parallel, and a daemon
/// whose only session cannot bind its listen socket exits.
const SOCKET_TEST_LISTEN_PORT: u16 = 16992;
/// The `App` test's daemon.
const APP_HTTP: &str = "127.0.0.1:18192";
const APP_LISTEN_PORT: u16 = 16993;
/// The event-stream reconnect test's daemon.
const STREAM_HTTP: &str = "127.0.0.1:18193";
const STREAM_LISTEN_PORT: u16 = 16994;
/// The session-loss test's daemon.
const RESTART_HTTP: &str = "127.0.0.1:18194";
const RESTART_LISTEN_PORT: u16 = 16995;
/// The exit-path revocation test's daemon.
const EXIT_HTTP: &str = "127.0.0.1:18196";
const EXIT_LISTEN_PORT: u16 = 16997;
/// The OpenID Connect test's daemon.
const OIDC_HTTP: &str = "127.0.0.1:18197";
const OIDC_LISTEN_PORT: u16 = 16998;
/// The download test's daemon.
const DOWNLOAD_HTTP: &str = "127.0.0.1:18198";
const DOWNLOAD_LISTEN_PORT: u16 = 16999;
const MAGNET_HEX: &str = "0505050505050505050505050505050505050505";
/// How long the `App` is given to reach each state it is driven to.
const STEP: Duration = Duration::from_secs(30);

fn torrentd() -> PathBuf {
    std::env::var_os("TORRENTD_BIN").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/torrentd"),
        PathBuf::from,
    )
}

fn config(dir: &Path, auth: Option<&str>) -> PathBuf {
    config_listening(dir, auth, &format!("\"{HTTP}\""), LISTEN_PORT)
}

/// [`config`], with `listen` as the TOML value of `http_listen` and whatever
/// keys follow it, and the profile's peer socket on `port`.
fn config_listening(dir: &Path, auth: Option<&str>, listen: &str, port: u16) -> PathBuf {
    for sub in ["data", "resume", "torrents"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    let access = match auth {
        Some(hash) => format!("[auth]\npassword_hash = \"{hash}\"\n"),
        None => "allow_unauthenticated = true\n".to_owned(),
    };
    let path = dir.join("cfg.toml");
    std::fs::write(
        &path,
        format!(
            "default_save_path = \"{d}/data\"\n\
             resume_dir = \"{d}/resume\"\n\
             torrent_dir = \"{d}/torrents\"\n\
             http_listen = {listen}\n\
             log_level = \"warn\"\n\
             enable_lsd = false\n\
             {access}\n\
             [[profile]]\n\
             id = \"{PROFILE}\"\n\
             network = \"host\"\n\
             listen_interfaces = \"127.0.0.1:{port}\"\n\
             dht = false\n",
            d = dir.display()
        ),
    )
    .unwrap();
    path
}

/// The Argon2id hash of [`PASSWORD`], from the daemon's own `hash-password`.
fn password_hash(dir: &Path) -> String {
    let cfg = config(dir, None);
    let mut child = Command::new(torrentd())
        .arg("--config")
        .arg(&cfg)
        .arg("hash-password")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run torrentd hash-password (build it first: cargo build -p torrentd)");
    writeln!(child.stdin.take().unwrap(), "{PASSWORD}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "hash-password failed");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.0.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.0.kill();
    }
}

async fn start(dir: &Path) -> (Daemon, String) {
    let (daemon, base, _) = start_on(dir, Some(&password_hash(dir)), HTTP, LISTEN_PORT).await;
    (daemon, base)
}

/// A ready daemon on `http`, with the password whose hash is `auth` or
/// authentication disabled, and its peer socket on `port`; with its base
/// URL and its config file, to start it again from.
async fn start_on(
    dir: &Path,
    auth: Option<&str>,
    http: &str,
    port: u16,
) -> (Daemon, String, PathBuf) {
    let cfg = config_listening(dir, auth, &format!("\"{http}\""), port);
    let daemon = spawn(&cfg);
    let base = format!("http://{http}");
    wait_ready(&api::Client::new(&base).unwrap()).await;
    (daemon, base, cfg)
}

fn spawn(cfg: &Path) -> Daemon {
    let child = Command::new(torrentd())
        .arg("--config")
        .arg(cfg)
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn torrentd");
    Daemon(child)
}

async fn wait_ready(client: &api::Client) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(ok) = client.get_health().await {
            if ok.into_inner().ok {
                break;
            }
        }
        assert!(Instant::now() < deadline, "the daemon did not become ready");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A generated client that connects to the unix socket at `path`.
fn socket_client(path: &Path) -> api::Client {
    let http = reqwest::Client::builder()
        .unix_socket(path)
        .build()
        .unwrap();
    api::Client::with_client(http, "http://localhost").unwrap()
}

#[tokio::test]
#[ignore = "spawns torrentd; run with `mise run test-torrentctl`"]
async fn a_daemon_on_a_unix_socket_serves_the_api_there_with_the_configured_mode() {
    use std::os::unix::fs::FileTypeExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let hash = password_hash(dir.path());
    let sock = dir.path().join("api.sock");
    let cfg = config_listening(
        dir.path(),
        Some(&hash),
        &format!("\"unix:{}\"\nhttp_socket_mode = 0o600", sock.display()),
        SOCKET_TEST_LISTEN_PORT,
    );
    let daemon = spawn(&cfg);
    let anonymous = socket_client(&sock);
    wait_ready(&anonymous).await;

    let meta = std::fs::symlink_metadata(&sock).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // A login: the request body reaches the handler, and the throttle's
    // reading of the peer address holds for a socket peer.
    let grant = anonymous
        .create_session(types::CreateSession {
            password: PASSWORD.to_owned(),
        })
        .await
        .expect("sign in over the socket")
        .into_inner();
    let client = socket_client(&sock).with_bearer(api::SecretString::from(grant.token));
    let server = client.get_server().await.unwrap().into_inner();
    assert_eq!(server.api_version, "1");

    // A streamed response is delivered as it is written.
    let mut events = client.stream_events().await.expect("open /v1/events");
    let first = tokio::time::timeout(Duration::from_secs(15), events.next())
        .await
        .expect("a tick within 15s")
        .expect("the stream stays open")
        .expect("a well-formed event");
    assert!(matches!(first.kind, types::ServerEventKind::Tick));
    drop(events);

    drop(daemon);
    assert!(!sock.exists(), "a stopped daemon removes its socket");
}

#[tokio::test]
#[ignore = "spawns torrentd; run with `mise run test-torrentctl`"]
async fn the_generated_client_drives_a_real_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, base) = start(dir.path()).await;

    // Unauthenticated: every guarded operation is refused, and the error is
    // a typed documented one.
    let anonymous = api::Client::new(&base).unwrap();
    let err = anonymous.get_status().await.unwrap_err();
    assert!(
        matches!(err, api::Error::RequestConstruction(_)),
        "no credential registered: refused before sending, {err:?}"
    );

    // The password buys a session token.
    let grant = anonymous
        .create_session(types::CreateSession {
            password: PASSWORD.to_owned(),
        })
        .await
        .expect("sign in")
        .into_inner();
    assert!(grant.token.starts_with("tds_"), "{}", grant.token);
    let client = api::Client::new(&base)
        .unwrap()
        .with_bearer(api::SecretString::from(grant.token.clone()));

    let server = client.get_server().await.unwrap().into_inner();
    assert_eq!(server.api_version, "1");
    assert!(!server.pool.configured);
    let me = client.get_current_session().await.unwrap().into_inner();
    assert!(matches!(me.kind, types::PrincipalKind::Session));

    let profiles = client.list_profiles().await.unwrap().into_inner();
    assert_eq!(profiles.items[0].profile_id, PROFILE);

    // Add a magnet and find it again.
    let added = client
        .add_torrent(types::AddTorrentRequest {
            profile_id: PROFILE.to_owned(),
            save_path: api::Nullable::Absent,
            download: api::Nullable::Absent,
            select_files: api::Nullable::Absent,
            source: types::TorrentSource::Magnet(Box::new(types::TorrentSourceMagnet {
                kind: types::TorrentSourceMagnetKind::Magnet,
                uri: format!("magnet:?xt=urn:btih:{MAGNET_HEX}&dn=e2e"),
            })),
        })
        .await
        .expect("add a magnet")
        .into_inner();
    assert_eq!(added.infohash, MAGNET_HEX);
    let page = client
        .list_torrents(api::ListTorrentsParams {
            profile_id: Some(PROFILE.to_owned()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(page.items.iter().any(|t| t.infohash == MAGNET_HEX));
    assert!(page.next_cursor.as_option().is_none());

    // A duplicate is a documented 409, carried as a problem document.
    let err = client
        .add_torrent(types::AddTorrentRequest {
            profile_id: PROFILE.to_owned(),
            save_path: api::Nullable::Absent,
            download: api::Nullable::Absent,
            select_files: api::Nullable::Absent,
            source: types::TorrentSource::Magnet(Box::new(types::TorrentSourceMagnet {
                kind: types::TorrentSourceMagnetKind::Magnet,
                uri: format!("magnet:?xt=urn:btih:{MAGNET_HEX}"),
            })),
        })
        .await
        .unwrap_err();
    match err {
        api::Error::Api(response) => {
            assert_eq!(response.status().as_u16(), 409);
            assert!(matches!(
                response.into_inner(),
                api::AddTorrentError::Status409(_)
            ));
        }
        other => panic!("expected the documented 409, got {other:?}"),
    }

    // The event stream delivers a typed tick.
    let mut events = client.stream_events().await.expect("open /v1/events");
    let first = tokio::time::timeout(Duration::from_secs(15), events.next())
        .await
        .expect("a tick within 15s")
        .expect("the stream stays open")
        .expect("a well-formed event");
    assert!(matches!(first.kind, types::ServerEventKind::Tick));
    assert_eq!(first.fingerprint.len(), 16);

    // Revoking the session ends it.
    client.delete_current_session().await.expect("sign out");
    let err = client.get_status().await.unwrap_err();
    match err {
        api::Error::Api(response) => assert_eq!(response.status().as_u16(), 401),
        other => panic!("a revoked token is a 401, got {other:?}"),
    }
}

/// The `App` as `runtime::run` drives it, with keys typed by the test
/// instead of read from a terminal: each message goes through
/// `app::update`, and the effects it returns are spawned by
/// `runtime::spawn`, whose messages come back on `rx`.
struct Driver {
    model: Model,
    tx: mpsc::UnboundedSender<Msg>,
    rx: mpsc::UnboundedReceiver<Msg>,
}

impl Driver {
    /// A model on `api`, asking the daemon who it is, as the loop's start
    /// does.
    fn start(api: Api) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        runtime::spawn(&tx, vec![app::check_session(&api)]);
        Self {
            model: Model::new(api, Theme::new(Depth::Mono)),
            tx,
            rx,
        }
    }

    fn send(&mut self, msg: Msg) {
        let effects = app::update(&mut self.model, msg);
        runtime::spawn(&self.tx, effects);
    }

    fn key(&mut self, code: KeyCode) {
        self.send(Msg::Key(KeyEvent::new(code, KeyModifiers::NONE)));
    }

    fn type_text(&mut self, text: &str) {
        for c in text.chars() {
            self.key(KeyCode::Char(c));
        }
    }

    /// Apply the effects' messages until `done` holds, failing after
    /// [`STEP`] with what was on screen.
    async fn until(&mut self, what: &str, done: impl Fn(&Model) -> bool) {
        let deadline = tokio::time::Instant::now() + STEP;
        while !done(&self.model) {
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Ok(Some(msg)) => self.send(msg),
                Ok(None) => unreachable!("the driver holds a sender"),
                Err(_) => panic!("{what}: not within {STEP:?}\n{}", self.screen()),
            }
        }
    }

    /// The screen at 160x48, one line per row, trailing spaces trimmed.
    fn screen(&self) -> String {
        let mut terminal = Terminal::new(TestBackend::new(160, 48)).unwrap();
        terminal
            .draw(|frame| torrentctl::ui::view(&self.model, frame))
            .unwrap();
        let buffer = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buffer.area.height {
            let line: String = (0..buffer.area.width)
                .map(|x| buffer[(x, y)].symbol())
                .collect();
            out.push_str(line.trim_end());
            out.push('\n');
        }
        out
    }
}

/// A mock OpenID Connect provider on a loopback port, for as long as the
/// test runs: it approves every browser sign-in at once, and a device one
/// the second time it is asked. Its person has the role `operators`. Its
/// checks of the daemon's requests are `torrentd`'s router tests' to make.
async fn provider() -> String {
    use tokio::io::AsyncReadExt as _;
    use tokio::io::AsyncWriteExt as _;

    let pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &aws_lc_rs::rand::SystemRandom::new(),
    )
    .unwrap();
    let key = jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_ref());
    let alg = jsonwebtoken::Algorithm::ES256;
    let jwk = jsonwebtoken::jwk::Jwk::from_encoding_key(&key, alg).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let issuer = url.clone();
    tokio::spawn(async move {
        let mut nonce = None;
        let mut polls = 0;
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = String::new();
            loop {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                request.push_str(std::str::from_utf8(&buf[..n]).unwrap());
                let Some((head, body)) = request.split_once("\r\n\r\n") else {
                    continue;
                };
                let length = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")?
                            .parse()
                            .ok()
                    })
                    .unwrap_or(0);
                if body.len() >= length {
                    break;
                }
            }
            let target = request.split(' ').nth(1).unwrap().to_owned();
            let asked = url::Url::parse(&format!("{issuer}{target}")).unwrap();
            let param = |name: &str| {
                asked
                    .query_pairs()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.into_owned())
            };
            let mut status = "200 OK";
            let mut location = String::new();
            let answer = match asked.path() {
                "/.well-known/openid-configuration" => serde_json::json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "device_authorization_endpoint": format!("{issuer}/device"),
                    "jwks_uri": format!("{issuer}/keys"),
                }),
                "/keys" => serde_json::json!({"keys": [jwk]}),
                "/authorize" => {
                    nonce = param("nonce");
                    status = "302 Found";
                    location = format!(
                        "location: {}?code=approved&state={}\r\n",
                        param("redirect_uri").unwrap(),
                        param("state").unwrap()
                    );
                    serde_json::json!({})
                }
                "/device" => serde_json::json!({
                    "device_code": "device", "user_code": "ABCD-EFGH",
                    "verification_uri": format!("{issuer}/activate"),
                    "expires_in": 600, "interval": 1,
                }),
                "/token" if request.contains("device_code=") && polls == 0 => {
                    polls += 1;
                    status = "400 Bad Request";
                    serde_json::json!({"error": "authorization_pending"})
                }
                "/token" => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let claims = serde_json::json!({
                        "iss": issuer, "aud": "torrentd", "sub": "person-1", "iat": now,
                        "exp": now + 300, "nonce": nonce.take(), "groups": ["operators"],
                    });
                    let header = jsonwebtoken::Header::new(alg);
                    let token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
                    serde_json::json!({"id_token": token})
                }
                other => panic!("the provider has no {other}"),
            }
            .to_string();
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 {location}connection: close\r\n\r\n{answer}",
                answer.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    url
}

/// The `App` signs in with a provider both ways, against a daemon with the
/// password off, and revokes each session on the way out.
#[tokio::test]
#[ignore = "spawns torrentd; run with `mise run test-torrentctl`"]
async fn app_signs_in_with_an_openid_connect_provider_by_browser_and_by_device() {
    let dir = tempfile::tempdir().unwrap();
    let issuer = provider().await;
    let cfg = config_listening(
        dir.path(),
        None,
        &format!("\"{OIDC_HTTP}\""),
        OIDC_LISTEN_PORT,
    );
    let text = std::fs::read_to_string(&cfg).unwrap();
    let auth = format!(
        "[auth]\npassword_sign_in = false\n\
         [auth.oidc]\nissuer = \"{issuer}\"\nclient_id = \"torrentd\"\n\
         roles_claim = \"groups\"\nroles = {{ operators = [\"write\"] }}\n"
    );
    std::fs::write(&cfg, text.replace("allow_unauthenticated = true\n", &auth)).unwrap();
    let _daemon = spawn(&cfg);
    let base = format!("http://{OIDC_HTTP}");
    wait_ready(&api::Client::new(&base).unwrap()).await;

    for key in ['o', 'd'] {
        let mut app = Driver::start(Api::new(&base, Some(torrentctl::api::ANONYMOUS)).unwrap());
        app.until("the ways to sign in", |m| m.login.methods.is_some())
            .await;
        let screen = app.screen();
        assert!(screen.contains("identity provider"), "{screen}");
        assert!(!screen.contains("password"), "{screen}");

        app.send(Msg::Key(KeyEvent::new(
            KeyCode::Char(key),
            KeyModifiers::CONTROL,
        )));
        app.until("what to do", |m| m.login.prompt.is_some()).await;
        let screen = app.screen();
        if key == 'o' {
            // The browser: the shown page, the provider's, and back.
            let shown = screen
                .split_whitespace()
                .find(|word| {
                    word.trim_start_matches('│')
                        .starts_with("http://127.0.0.1:")
                        && !word.contains(OIDC_HTTP)
                })
                .unwrap_or_else(|| panic!("a page to open:\n{screen}"));
            let page = reqwest::get(shown.trim_matches('│')).await.unwrap();
            assert_eq!(page.status(), 200);
            assert!(page.text().await.unwrap().contains("Return to torrentctl"));
        } else {
            assert!(screen.contains("ABCD-EFGH"), "{screen}");
            assert!(screen.contains(&format!("{issuer}/activate")), "{screen}");
        }
        app.until("signed in", |m| {
            matches!(m.session, Session::SignedIn { .. })
        })
        .await;
        let Session::SignedIn { principal, .. } = &app.model.session else {
            unreachable!("signed in");
        };
        assert_eq!(
            principal.subject.as_option().map(String::as_str),
            Some("person-1")
        );
        let minted = app.model.api.clone();
        app.key(KeyCode::Char('q'));
        app.until("quit", |m| m.quit).await;
        let refused = torrentctl::api::call(minted.client.get_current_session())
            .await
            .expect_err("a revoked token is refused");
        assert_eq!(refused.status, Some(401), "{refused:?}");
    }
}

/// Wait for `follow_events` to report `wanted`, skipping change
/// notifications and other states on the way.
async fn live(rx: &mut mpsc::UnboundedReceiver<Msg>, within: Duration, wanted: fn(&Live) -> bool) {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(Msg::LiveChanged(state))) if wanted(&state) => return,
            Ok(Some(_)) => {}
            Ok(None) => panic!("follow_events stopped"),
            Err(_) => panic!("the event stream did not reach the state within {within:?}"),
        }
    }
}

#[tokio::test]
#[ignore = "spawns torrentd; run with `mise run test-torrentctl`"]
async fn app_against_daemon_logs_in_lists_and_quits() {
    let dir = tempfile::tempdir().unwrap();
    let hash = password_hash(dir.path());
    let (_daemon, base, _) = start_on(dir.path(), Some(&hash), APP_HTTP, APP_LISTEN_PORT).await;

    // No token: the placeholder `main` presents, which the daemon refuses,
    // so the password prompt is what comes up.
    let mut app = Driver::start(Api::new(&base, Some(torrentctl::api::ANONYMOUS)).unwrap());
    app.until("the sign-in prompt", |m| {
        matches!(m.session, Session::SignedOut)
    })
    .await;
    assert!(app.screen().contains("password"), "{}", app.screen());

    app.type_text(PASSWORD);
    app.key(KeyCode::Enter);
    app.until("signed in", |m| {
        matches!(m.session, Session::SignedIn { .. })
    })
    .await;
    assert!(app.model.minted, "the token came from the password");
    let minted = app.model.api.clone();

    // Add a magnet through the palette's `add`, into the one profile.
    app.key(KeyCode::Char(':'));
    app.type_text("add");
    app.key(KeyCode::Enter);
    assert_eq!(app.model.tab, Tab::Torrents);
    app.until("the profiles in the add dialog", |m| {
        !m.torrents.profiles_loading && !m.torrents.profiles.is_empty()
    })
    .await;
    app.type_text(&format!("magnet:?xt=urn:btih:{MAGNET_HEX}&dn=e2e"));
    app.key(KeyCode::Down);
    app.key(KeyCode::Right);
    assert_eq!(
        app.model
            .torrents
            .add
            .as_ref()
            .and_then(|d| d.profile.as_deref()),
        Some(PROFILE)
    );
    app.key(KeyCode::Enter);
    app.until("the added magnet listed", |m| {
        m.torrents.add.is_none()
            && !m.torrents.list.loading
            && m.torrents
                .list
                .items
                .iter()
                .any(|t| t.infohash == MAGNET_HEX)
    })
    .await;
    let screen = app.screen();
    let short = &MAGNET_HEX[..12];
    let row = screen
        .lines()
        .find(|line| line.contains(short) && line.contains(PROFILE) && !line.contains("added"))
        .unwrap_or_else(|| panic!("a list row for {short} in {PROFILE}:\n{screen}"));
    assert!(row.contains(short), "{row}");
    assert!(
        screen.contains(&format!("· {short} to {PROFILE}")),
        "the success toast:\n{screen}"
    );

    // `q` revokes the minted token before leaving.
    app.key(KeyCode::Char('q'));
    assert!(
        app.model.quitting && !app.model.quit,
        "waits for the revocation"
    );
    app.until("quit", |m| m.quit).await;
    let refused = torrentctl::api::call(minted.client.get_current_session())
        .await
        .expect_err("a revoked token is refused");
    assert_eq!(refused.status, Some(401), "{refused:?}");
}

/// A `.torrent` of two files, 16 KiB each in a piece of its own, whose
/// payload is nowhere.
fn two_files() -> Vec<u8> {
    let mut bytes = b"d4:infod5:filesl\
        d6:lengthi16384e4:pathl5:a.isoeed6:lengthi16384e4:pathl5:b.isoeee\
        4:name4:pair12:piece lengthi16384e6:pieces40:"
        .to_vec();
    bytes.extend([7; 40]);
    bytes.extend(b"ee");
    bytes
}

#[tokio::test]
#[ignore = "spawns torrentd; run with `mise run test-torrentctl`"]
async fn app_against_daemon_adds_chooses_starts_and_deletes_a_download() {
    let dir = tempfile::tempdir().unwrap();
    // Apart from the state directory, which the config is held to.
    let disk = tempfile::tempdir().unwrap();
    std::fs::write(disk.path().join(".torrentd-download-dir"), b"").unwrap();
    let torrent = dir.path().join("pair.torrent");
    std::fs::write(&torrent, two_files()).unwrap();
    let cfg = config_listening(
        dir.path(),
        None,
        &format!("\"{DOWNLOAD_HTTP}\""),
        DOWNLOAD_LISTEN_PORT,
    );
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "download_dir = \"{}\"\ndownload_free_space_reserve = 0\n",
        disk.path().display()
    ));
    std::fs::write(&cfg, text).unwrap();
    let _daemon = spawn(&cfg);
    let base = format!("http://{DOWNLOAD_HTTP}");
    wait_ready(&api::Client::new(&base).unwrap()).await;

    let api = Api::new(&base, Some(torrentctl::api::ANONYMOUS)).unwrap();
    let (_api_tx, api_rx) = watch::channel(api.clone());
    let mut app = Driver::start(api);
    let follower = tokio::spawn(runtime::follow_events(api_rx, app.tx.clone()));
    app.until("a daemon that asks for no sign-in", |m| {
        matches!(m.session, Session::SignedIn { .. })
    })
    .await;

    // Add it, to wait for its files to be chosen.
    app.key(KeyCode::Char(':'));
    app.type_text("add");
    app.key(KeyCode::Enter);
    app.until("the profiles in the add dialog", |m| {
        !m.torrents.profiles_loading && !m.torrents.profiles.is_empty()
    })
    .await;
    app.key(KeyCode::Up);
    app.key(KeyCode::Left);
    app.key(KeyCode::Down);
    app.type_text(torrent.to_str().unwrap());
    app.key(KeyCode::Down);
    app.key(KeyCode::Right);
    app.key(KeyCode::Down);
    app.key(KeyCode::Left);
    let screen = app.screen();
    assert!(
        screen.contains("local file") && screen.contains("yes, choosing files first"),
        "{screen}"
    );
    app.key(KeyCode::Enter);
    let state = |m: &Model| {
        let shown = m.torrents.detail.as_ref().and_then(|d| d.download());
        let listed = m.torrents.list.items.first();
        shown
            .or_else(|| listed.and_then(|t| t.download.as_option()))
            .map(|d| d.state.to_string())
    };
    app.until("the download waiting for its files", |m| {
        m.torrents.add.is_none() && state(m).as_deref() == Some("awaiting_selection")
    })
    .await;
    assert!(
        app.screen().contains("‖ awaiting_selection"),
        "{}",
        app.screen()
    );

    // Choose the second file alone, and start.
    app.key(KeyCode::Enter);
    app.key(KeyCode::Right);
    app.until("its files", |m| {
        let files = m.torrents.detail.as_ref().map(|d| &d.files);
        files.is_some_and(|f| f.complete && !f.loading && f.items.len() == 2)
    })
    .await;
    assert!(app.screen().contains("0 skip"), "{}", app.screen());
    app.key(KeyCode::Char('j'));
    app.key(KeyCode::Char('='));
    app.key(KeyCode::Char('4'));
    app.until("the choice taken", |m| {
        m.toasts.iter().any(|(t, _)| t.text.contains("priority 4"))
    })
    .await;
    app.key(KeyCode::Char('s'));
    app.until("the download started", |m| {
        state(m).as_deref() == Some("downloading")
    })
    .await;
    app.key(KeyCode::Left);
    app.until("the bytes it wants", |m| {
        let torrent = m.torrents.detail.as_ref().and_then(|d| d.torrent.as_ref());
        torrent
            .and_then(|t| t.session.as_option())
            .and_then(|s| s.download_totals.as_option())
            .is_some_and(|t| t.wanted == 16_384)
    })
    .await;
    let screen = app.screen();
    assert!(
        screen.contains("↓ downloading") && screen.contains("0 B of 16.0 KiB"),
        "{screen}"
    );

    // Delete it with its files, which needs no `[pool]` here.
    app.key(KeyCode::Char('D'));
    assert!(app.screen().contains("download_dir"), "{}", app.screen());
    app.type_text("delete");
    app.key(KeyCode::Enter);
    app.until("the download gone", |m| {
        m.torrents.detail.is_none() && m.torrents.list.complete && m.torrents.list.items.is_empty()
    })
    .await;
    follower.abort();
}

#[tokio::test]
#[ignore = "spawns torrentd; run with `mise run test-torrentctl`"]
async fn follow_events_reconnects_after_daemon_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, base, cfg) = start_on(dir.path(), None, STREAM_HTTP, STREAM_LISTEN_PORT).await;
    let api = Api::new(&base, Some(torrentctl::api::ANONYMOUS)).unwrap();
    let (api_tx, api_rx) = watch::channel(api);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let follower = tokio::spawn(runtime::follow_events(api_rx, tx));

    live(&mut rx, Duration::from_secs(15), |l| *l == Live::Streaming).await;
    drop(daemon);
    live(&mut rx, Duration::from_secs(15), |l| {
        matches!(l, Live::Reconnecting { .. })
    })
    .await;

    // The same port again: the stream comes back on its own, within the
    // backoff (1s, doubling, at most 30s, never under the daemon's 5s retry).
    let _daemon = spawn(&cfg);
    live(&mut rx, Duration::from_secs(60), |l| *l == Live::Streaming).await;

    drop(api_tx);
    follower.abort();
}

#[tokio::test]
#[ignore = "spawns torrentd; run with `mise run test-torrentctl`"]
async fn a_session_does_not_survive_a_daemon_restart() {
    let dir = tempfile::tempdir().unwrap();
    let hash = password_hash(dir.path());
    let (daemon, base, cfg) =
        start_on(dir.path(), Some(&hash), RESTART_HTTP, RESTART_LISTEN_PORT).await;
    let grant = api::Client::new(&base)
        .unwrap()
        .create_session(types::CreateSession {
            password: PASSWORD.to_owned(),
        })
        .await
        .expect("sign in")
        .into_inner();
    let client = api::Client::new(&base)
        .unwrap()
        .with_bearer(api::SecretString::from(grant.token));
    client
        .get_current_session()
        .await
        .expect("the session works before the restart");

    // Sessions live in the daemon's memory only.
    drop(daemon);
    let _daemon = spawn(&cfg);
    wait_ready(&api::Client::new(&base).unwrap()).await;
    match client.get_current_session().await.unwrap_err() {
        api::Error::Api(response) => assert_eq!(response.status().as_u16(), 401),
        other => panic!("a session from before the restart is a 401, got {other:?}"),
    }
}

/// What `torrentctl` left behind, run under a pty until it exited.
struct PtyRun {
    status: std::process::ExitStatus,
    /// Everything it wrote to the terminal.
    output: String,
    /// The pty's local modes once it had exited.
    lflag: libc::tcflag_t,
    /// Its log file, or empty where it wrote none.
    log: String,
}

impl PtyRun {
    /// Asserts it exited non-zero having entered the alternate screen and
    /// left it ahead of `report`, shown the cursor again, and left the pty
    /// out of raw mode. Returns where `report` starts in the output.
    fn assert_terminal_handed_back(&self, report: &str) -> usize {
        let output = &self.output;
        assert!(
            !self.status.success(),
            "a panic is a failure exit: {output:?}"
        );

        const ENTER_ALTERNATE: &str = "\x1b[?1049h";
        const LEAVE_ALTERNATE: &str = "\x1b[?1049l";
        const SHOW_CURSOR: &str = "\x1b[?25h";
        let entered = output
            .find(ENTER_ALTERNATE)
            .unwrap_or_else(|| panic!("never entered the alternate screen: {output:?}"));
        let left = output[entered..]
            .find(LEAVE_ALTERNATE)
            .map(|at| entered + at)
            .unwrap_or_else(|| panic!("never left the alternate screen: {output:?}"));
        let at = output
            .find(report)
            .unwrap_or_else(|| panic!("no panic report: {output:?}"));
        assert!(
            left < at,
            "the alternate screen is left before the report prints, so it \
             stays on the operator's screen: {output:?}"
        );
        // The cursor comes back as the unwinding drops the terminal, after
        // the report.
        assert!(
            output[entered..].contains(SHOW_CURSOR),
            "the cursor is shown again: {output:?}"
        );
        // And the pty is out of raw mode: line editing and echo are back.
        assert_ne!(self.lflag & libc::ICANON, 0, "canonical mode restored");
        assert_ne!(self.lflag & libc::ECHO, 0, "echo restored");
        at
    }
}

/// A session token signed in from the password, as `Msg::SignedIn` leaves
/// the model holding it.
async fn minted_model(base: &str) -> Model {
    let grant = api::Client::new(base)
        .unwrap()
        .create_session(types::CreateSession {
            password: PASSWORD.to_owned(),
        })
        .await
        .expect("sign in")
        .into_inner();
    let mut model = Model::new(
        Api::new(base, Some(&grant.token)).unwrap(),
        Theme::new(Depth::Mono),
    );
    model.minted = true;
    torrentctl::api::call(model.api.client.get_current_session())
        .await
        .expect("the token works before the exit");
    model
}

/// The daemon refuses the token `model` holds.
async fn assert_refused(model: &Model, path: &str) {
    let refused = torrentctl::api::call(model.api.client.get_current_session())
        .await
        .expect_err("a revoked token is refused");
    assert_eq!(refused.status, Some(401), "{path}: {refused:?}");
}

/// However the client exits — a signal, the end of its input, or a quit
/// after the daemon answered the sign-in but before `SignedIn` landed — the
/// daemon refuses the token it minted afterwards.
#[tokio::test]
#[ignore = "spawns torrentd; run with `mise run test-torrentctl`"]
async fn a_minted_token_is_revoked_on_every_exit_path() {
    let dir = tempfile::tempdir().unwrap();
    let hash = password_hash(dir.path());
    let (_daemon, base, _) = start_on(dir.path(), Some(&hash), EXIT_HTTP, EXIT_LISTEN_PORT).await;
    let no_input = futures_util::stream::pending::<std::io::Result<crossterm::event::Event>>;

    // A real SIGTERM to this process. Until the loop has finished and drops
    // them, the handlers keep SIGHUP, SIGINT and SIGTERM from killing the
    // test process, and tokio installs them once per process, so nothing
    // after this catches them again; `test-torrentctl` runs these tests one
    // at a time.
    let signals = runtime::Signals::install().expect("install the signal handlers");
    let model = minted_model(&base).await;
    let run = tokio::spawn(runtime::run_with(model, |_| Ok(()), no_input(), signals));
    // SAFETY: kill(2) with this process's own id and a valid signal.
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
    let ended = tokio::time::timeout(STEP, run)
        .await
        .expect("the loop left on SIGTERM")
        .expect("no panic");
    assert!(ended.result.is_ok() && ended.model.quit);
    assert_refused(&ended.model, "SIGTERM").await;

    // The terminal's input ends.
    let model = minted_model(&base).await;
    let never = futures_util::stream::pending::<&'static str>();
    let ended = tokio::time::timeout(
        STEP,
        runtime::run_with(model, |_| Ok(()), futures_util::stream::empty(), never),
    )
    .await
    .expect("the loop left at the end of its input");
    assert!(ended.result.is_ok() && ended.model.quit);
    assert_refused(&ended.model, "end of input").await;

    // Esc after the daemon answered the sign-in, before `SignedIn` lands.
    let mut app = Driver::start(Api::new(&base, Some(torrentctl::api::ANONYMOUS)).unwrap());
    app.until("the sign-in prompt", |m| {
        matches!(m.session, Session::SignedOut)
    })
    .await;
    app.type_text(PASSWORD);
    app.key(KeyCode::Enter);
    let deadline = tokio::time::Instant::now() + STEP;
    loop {
        let msg = tokio::time::timeout_at(deadline, app.rx.recv())
            .await
            .expect("the daemon answers the sign-in")
            .expect("the driver holds a sender");
        let login = matches!(msg, Msg::Login(_));
        app.send(msg);
        // Answered with a token: the password is cleared, and the login
        // stays busy until `SignedIn` lands.
        if login && app.model.login.busy && app.model.login.password.value().is_empty() {
            break;
        }
    }
    assert!(!app.model.minted, "SignedIn has not landed yet");
    app.key(KeyCode::Esc);
    assert!(
        app.model.quitting && !app.model.quit,
        "waits for the token on its way"
    );
    app.until("quit", |m| m.quit).await;
    assert!(app.model.minted, "the model holds the token it revoked");
    assert_refused(&app.model, "quit before SignedIn").await;
}

/// A panic inside the loop hands the terminal back: run under a pty, the
/// binary enters the alternate screen, leaves it ahead of the panic report,
/// shows the cursor again, and leaves the pty out of raw mode. Needs no
/// daemon, so it is not ignored.
#[test]
fn a_panic_hands_the_terminal_back() {
    run_under_pty(runtime::PANIC_AFTER_DRAW)
        .assert_terminal_handed_back("TORRENTCTL_TEST_PANIC is set");
}

/// A panic on a background task stops the loop too: the binary exits
/// non-zero with the terminal handed back, and says why after the report,
/// on the restored screen. Without that, tokio swallows the panic and the
/// loop keeps drawing over a terminal the panic hook already restored, until
/// the deadline kills it.
#[test]
fn a_panic_on_a_background_task_exits_with_the_terminal_handed_back() {
    let run = run_under_pty(runtime::PANIC_IN_TASK);
    let report = run.assert_terminal_handed_back("TORRENTCTL_TEST_PANIC_IN_TASK is set");
    let stopped = "torrentctl stopped: a request panicked: TORRENTCTL_TEST_PANIC_IN_TASK is set";
    assert!(
        run.output[report..].contains(stopped),
        "no exit message after the report: {:?}",
        run.output
    );
}

/// A panic is in the log, with its backtrace, though `RUST_BACKTRACE` is
/// off: the report on the terminal is gone with it, and the log is what a
/// bug report attaches. Needs no daemon, so it is not ignored.
#[test]
fn a_panic_is_written_to_the_log_with_its_backtrace() {
    let run = run_under_pty(runtime::PANIC_AFTER_DRAW);
    run.assert_terminal_handed_back("TORRENTCTL_TEST_PANIC is set");
    let log = &run.log;
    let line = log
        .lines()
        .position(|l| l.contains("ERROR") && l.contains("panicked"))
        .unwrap_or_else(|| panic!("no panic in the log: {log:?}"));
    let report: String = log.lines().skip(line).collect::<Vec<_>>().join("\n");
    assert!(report.contains("TORRENTCTL_TEST_PANIC is set"), "{report}");
    assert!(report.contains("backtrace="), "{report}");
    assert!(
        report.contains("torrentctl::runtime"),
        "the backtrace names the frames: {report}"
    );
}

/// `TORRENTCTL_LOG_FORMAT=json` writes the log as JSON lines. Needs no
/// daemon, so it is not ignored.
#[test]
fn the_log_is_json_lines_when_asked() {
    let run = run_under_pty_with(&[
        (runtime::STALL_BLOCKING, "1"),
        ("TORRENTCTL_LOG_FORMAT", "json"),
    ]);
    assert!(
        run.status.success(),
        "a quit exits cleanly: {:?}",
        run.output
    );
    let log = &run.log;
    assert!(log.lines().count() > 0, "something was logged: {log:?}");
    for line in log.lines() {
        let parsed: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("not a JSON line ({e}): {line:?}"));
        assert!(parsed["level"].is_string(), "{line}");
    }
    assert!(
        log.lines().any(|l| l.contains("\"message\":\"exiting\"")),
        "{log:?}"
    );
}

/// An unknown `TORRENTCTL_LOG_FORMAT` writes text, and the log says which
/// value it did not know. Needs no daemon, so it is not ignored.
#[test]
fn an_unknown_log_format_is_warned_about_and_text_is_written() {
    let run = run_under_pty_with(&[
        (runtime::STALL_BLOCKING, "1"),
        ("TORRENTCTL_LOG_FORMAT", "yaml"),
    ]);
    assert!(
        run.status.success(),
        "a quit exits cleanly: {:?}",
        run.output
    );
    let log = &run.log;
    let warning = log
        .lines()
        .find(|l| l.contains("TORRENTCTL_LOG_FORMAT is neither text nor json"))
        .unwrap_or_else(|| panic!("no warning in the log: {log:?}"));
    assert!(warning.contains("WARN"), "{warning}");
    assert!(warning.contains("value=\"yaml\""), "{warning}");
    assert!(
        log.lines().all(|l| !l.starts_with('{')),
        "text, not JSON: {log:?}"
    );
}

/// A log that cannot be opened leaves torrentctl running without one, and
/// it says why on the restored terminal as it exits, rather than going
/// silently unlogged. Needs no daemon, so it is not ignored.
#[test]
fn a_log_that_cannot_be_opened_is_reported_once_the_terminal_is_handed_back() {
    // A state directory under a file: it cannot be created.
    let run = run_under_pty_with(&[
        (runtime::STALL_BLOCKING, "1"),
        ("XDG_STATE_HOME", "/dev/null/state"),
    ]);
    let output = &run.output;
    assert!(run.status.success(), "a quit exits cleanly: {output:?}");
    let left = output
        .find("\x1b[?1049l")
        .unwrap_or_else(|| panic!("never left the alternate screen: {output:?}"));
    let said = output
        .find("torrentctl: logging is off: cannot create /dev/null/state/torrentctl")
        .unwrap_or_else(|| panic!("the failure was not reported: {output:?}"));
    assert!(
        left < said,
        "reported after the terminal is handed back: {output:?}"
    );
    assert_eq!(
        output.matches("logging is off").count(),
        1,
        "reported once: {output:?}"
    );
}

/// A blocking thread that never returns, as one stuck resolving the
/// daemon's host name over a dead tunnel does, does not hold the exit: the
/// binary leaves soon after its loop quits, with a clean status and the
/// terminal handed back, rather than waiting on the thread until the
/// deadline kills it. Needs no daemon, so it is not ignored.
#[test]
fn the_exit_does_not_wait_on_a_blocking_thread_that_never_returns() {
    /// Startup, the loop, the half-second exit wait, and slack for a loaded
    /// machine; far below the [`STEP`] at which a hung exit is killed.
    const BOUND: Duration = Duration::from_secs(10);
    let started = Instant::now();
    let run = run_under_pty(runtime::STALL_BLOCKING);
    let took = started.elapsed();
    assert!(
        run.status.success(),
        "a quit exits cleanly: {:?}",
        run.output
    );
    assert!(took < BOUND, "exited after {took:?}, not within {BOUND:?}");
    assert!(
        run.output.contains("\x1b[?1049l"),
        "left the alternate screen: {:?}",
        run.output
    );
    assert_ne!(run.lflag & libc::ICANON, 0, "canonical mode restored");
}

/// `torrentctl` running against a closed port with a pty as its controlling
/// terminal, the pty's master side held here.
struct Pty {
    child: Child,
    master: std::fs::File,
    /// `HOME`, holding the child's config and state (its log) directories.
    home: tempfile::TempDir,
    /// Held until the run is over: see [`spawn_under_pty`].
    _one_at_a_time: std::sync::MutexGuard<'static, ()>,
}

/// Start `torrentctl` against a closed port under a pty, with `envs` set.
fn spawn_under_pty(envs: &[(&str, &str)]) -> Pty {
    // The child holds the only copies of the pty's other end now.
    spawn_under_pty_holding_tty(envs).0
}

/// [`spawn_under_pty`], also returning a descriptor for the pty's terminal
/// side: held, it keeps the terminal open after the child exits, so what
/// was typed to it and never read is still there to read.
fn spawn_under_pty_holding_tty(envs: &[(&str, &str)]) -> (Pty, std::os::fd::OwnedFd) {
    use std::os::fd::FromRawFd as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::process::CommandExt as _;

    // One pty run at a time: a child forked by another test before this
    // one's descriptors are close-on-exec would hold its pty open, and a
    // binary that hangs would then fail the other run too.
    static PTY: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let one_at_a_time = PTY.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

    let (master, slave) = {
        let mut master = -1;
        let mut slave = -1;
        let size = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: openpty writes two descriptors it opened into the
        // pointers it is given; the name and termios are optional.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
            )
        };
        assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
        // openpty opens both without close-on-exec, so every child another
        // test spawns would inherit them: only the child's 0, 1 and 2, which
        // the spawn dups in, are meant to.
        for fd in [master, slave] {
            // SAFETY: fcntl on a descriptor just opened and owned here.
            let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            assert_eq!(rc, 0, "fcntl: {}", std::io::Error::last_os_error());
        }
        // SAFETY: both descriptors were just opened and are owned here.
        unsafe {
            (
                std::fs::File::from(OwnedFd::from_raw_fd(master)),
                OwnedFd::from_raw_fd(slave),
            )
        }
    };

    let tty = slave.try_clone().unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_torrentctl"));
    command
        .args(["--url", "http://127.0.0.1:9"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env("TERM", "xterm-256color")
        .env("RUST_BACKTRACE", "0")
        .envs(envs.iter().copied())
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    // SAFETY: only async-signal-safe calls between fork and exec: a new
    // session, with the pty on stdin as its controlling terminal.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().expect("run torrentctl");
    drop(command);
    (
        Pty {
            child,
            master,
            home,
            _one_at_a_time: one_at_a_time,
        },
        tty,
    )
}

/// Read from `master` until `wanted` has appeared in what it wrote, or
/// [`STEP`] passes (killing the child and failing the test). Returns all
/// of it.
fn read_until(child: &mut Child, master: &mut std::fs::File, wanted: &str) -> String {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    let deadline = Instant::now() + STEP;
    let mut output = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let drawn = String::from_utf8_lossy(&output);
        if drawn.contains(wanted) {
            return drawn.into_owned();
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("never wrote {wanted:?} within {STEP:?}: {drawn:?}");
        }
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: poll(2) on one descriptor the caller owns, for at most
        // `millis`.
        let ready = unsafe { libc::poll(&mut poll, 1, millis) };
        assert!(ready >= 0, "poll: {}", std::io::Error::last_os_error());
        if ready > 0 {
            let n = master.read(&mut buf).expect("read the pty");
            assert_ne!(n, 0, "the pty closed before {wanted:?}: {drawn:?}");
            output.extend_from_slice(&buf[..n]);
        }
    }
}

/// Wait for `child` to exit, killing it and failing the test if it has not
/// within [`STEP`].
fn wait_within_step(mut child: Child) -> std::process::ExitStatus {
    let (done, exited) = std::sync::mpsc::channel();
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = done.send(child.wait());
    });
    let Ok(status) = exited.recv_timeout(STEP) else {
        // SAFETY: kill(2) on the child this test spawned and has not reaped.
        unsafe { libc::kill(libc::pid_t::try_from(pid).unwrap(), libc::SIGKILL) };
        panic!("torrentctl did not exit within {STEP:?}");
    };
    status.expect("wait for torrentctl")
}

/// A key typed at the terminal reaches the loop through the input thread:
/// Ctrl-C, typed once the first frame is drawn, quits with a clean status.
/// Needs no daemon, so it is not ignored.
#[test]
fn a_key_typed_at_the_terminal_reaches_the_loop() {
    let Pty {
        mut child,
        mut master,
        home: _home,
        _one_at_a_time,
    } = spawn_under_pty(&[]);
    read_until(&mut child, &mut master, "connecting");
    // Raw mode: Ctrl-C is the byte 0x03, read as a key, not a SIGINT.
    master.write_all(b"\x03").expect("type to the pty");
    let status = wait_within_step(child);
    assert!(status.success(), "Ctrl-C quits cleanly: {status:?}");
}

/// The CPU time `pid` has used so far, user and system together.
fn cpu_time(pid: u32) -> Duration {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("read /proc/PID/stat");
    // The command name, in parentheses, may hold spaces: count from after it.
    let fields: Vec<&str> = stat[stat.rfind(')').expect("a comm field") + 2..]
        .split(' ')
        .collect();
    // utime and stime are fields 14 and 15, the 12th and 13th after comm.
    let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    // SAFETY: sysconf(3) reads a constant.
    let per_second = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).unwrap();
    Duration::from_millis(ticks * 1000 / per_second)
}

/// More input than crossterm reads at once (1024 bytes), arriving together
/// as a paste does, leaves the input thread idle rather than spinning: the
/// rest stays readable on the terminal, which crossterm's edge-triggered
/// poll does not report again until more arrives. A key typed after it
/// still reaches the loop.
#[test]
fn a_paste_longer_than_one_read_does_not_spin_the_input_thread() {
    const IDLE: Duration = Duration::from_secs(1);
    let Pty {
        mut child,
        mut master,
        home: _home,
        _one_at_a_time,
    } = spawn_under_pty(&[]);
    read_until(&mut child, &mut master, "connecting");
    // Whatever the client draws from here is read and dropped, so that its
    // writes to the terminal never block. It ends as the child exits.
    let mut drawn = master.try_clone().expect("clone the pty");
    std::thread::spawn(move || std::io::copy(&mut drawn, &mut std::io::sink()));
    // Keys the unreachable screen ignores.
    master.write_all(&[b'x'; 2000]).expect("paste to the pty");
    // Measured once the keys crossterm did read have been handled: a spin
    // goes on for as long as the rest is left on the terminal.
    std::thread::sleep(IDLE);
    let before = cpu_time(child.id());
    std::thread::sleep(IDLE);
    let used = cpu_time(child.id()) - before;
    master.write_all(b"\x03").expect("type to the pty");
    let status = wait_within_step(child);
    assert!(
        used < IDLE / 4,
        "the client used {used:?} of CPU in {IDLE:?} after a paste"
    );
    assert!(status.success(), "Ctrl-C quits cleanly: {status:?}");
}

/// What is typed once the client has quit stays in the terminal for the
/// shell that reads it next, rather than being read and dropped by the
/// client's input thread on its way out. The quit here is followed by the
/// exit's wait on a blocking thread that never returns, so the client is
/// still running with its terminal handed back when the line is typed.
/// Needs no daemon, so it is not ignored.
#[test]
fn input_typed_after_the_quit_is_left_in_the_terminal() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    const TYPED: &[u8] = b"typed after the quit\n";
    let (
        Pty {
            mut child,
            mut master,
            home: _home,
            _one_at_a_time,
        },
        tty,
    ) = spawn_under_pty_holding_tty(&[(runtime::STALL_BLOCKING, "1")]);

    // Leaving the alternate screen is the last of handing the terminal back:
    // raw mode is already off.
    read_until(&mut child, &mut master, "\x1b[?1049l");
    master.write_all(TYPED).expect("type to the pty");
    let status = wait_within_step(child);
    assert!(status.success(), "a quit exits cleanly: {status:?}");

    // The line is still in the terminal's input, for whoever reads it next.
    let mut poll = libc::pollfd {
        fd: tty.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll(2) on one descriptor this test owns, for at most 5 s.
    let ready = unsafe { libc::poll(&mut poll, 1, 5_000) };
    assert!(ready >= 0, "poll: {}", std::io::Error::last_os_error());
    assert_eq!(ready, 1, "nothing left to read: the client consumed it");
    let mut line = vec![0u8; 256];
    let n = std::fs::File::from(tty)
        .read(&mut line)
        .expect("read the tty");
    assert_eq!(
        String::from_utf8_lossy(&line[..n]),
        String::from_utf8_lossy(TYPED)
    );
}

/// The terminal hanging up — its master side closed, as a closed terminal
/// window does — ends the client as SIGHUP: status 129, not an abort. With
/// the pty gone, restoring it and printing to it fail with EIO, and std's
/// `eprintln!`, which ratatui's `restore` reports through, panics on that;
/// the panic hook then restores again and aborts. The exit's last log line
/// reaching the file shows the log guard was dropped and flushed. Needs no
/// daemon, so it is not ignored.
#[test]
fn a_hangup_exits_as_sighup_without_aborting_and_flushes_the_log() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::ExitStatusExt as _;

    let Pty {
        mut child,
        mut master,
        home,
        _one_at_a_time,
    } = spawn_under_pty(&[]);

    // Wait for the first draw: the loop, and the signal handlers installed
    // before it, are up. A hangup before then is the default SIGHUP.
    let deadline = Instant::now() + STEP;
    let mut output = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let drawn = String::from_utf8_lossy(&output);
        if let Some(at) = drawn.find("\x1b[?1049h") {
            if drawn[at..].contains("connecting") {
                break;
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("never drew within {STEP:?}: {drawn:?}");
        }
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: poll(2) on one descriptor this test owns, for at most
        // `millis`.
        let ready = unsafe { libc::poll(&mut poll, 1, millis) };
        assert!(ready >= 0, "poll: {}", std::io::Error::last_os_error());
        if ready > 0 {
            let n = master.read(&mut buf).expect("read the pty");
            assert_ne!(n, 0, "the pty closed before the first draw: {drawn:?}");
            output.extend_from_slice(&buf[..n]);
        }
    }

    // Hang up: this held the master's only descriptor.
    drop(master);
    let (done, exited) = std::sync::mpsc::channel();
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = done.send(child.wait());
    });
    let log_path = home.path().join("state/torrentctl/torrentctl.log");
    let log = || std::fs::read_to_string(&log_path).unwrap_or_default();
    let status = match exited.recv_timeout(STEP) {
        Ok(status) => status.expect("wait for torrentctl"),
        Err(_) => {
            // SAFETY: kill(2) on the child this test spawned and has not
            // reaped.
            unsafe { libc::kill(libc::pid_t::try_from(pid).unwrap(), libc::SIGKILL) };
            panic!(
                "torrentctl did not exit within {STEP:?} of the hangup: {:?}",
                log()
            );
        }
    };
    let log = log();
    assert_eq!(
        status.signal(),
        None,
        "exited, not killed by a signal (SIGABRT is 6): {status:?}: {log:?}"
    );
    assert_eq!(
        status.code(),
        Some(129),
        "SIGHUP's exit status: {status:?}: {log:?}"
    );
    assert!(
        log.contains("exiting signal=\"SIGHUP\""),
        "the exit's last log line was flushed: {log:?}"
    );
    // The default `info` filter keeps the cause of a hangup-time failure:
    // the terminal that could not be handed back is logged at warn.
    assert!(
        log.lines()
            .any(|l| l.contains("WARN") && l.contains("could not restore the terminal")),
        "the restore failure was logged at warn: {log:?}"
    );
}

/// Run `torrentctl` against a closed port under a pty, with `env` (one of
/// the test switches in `runtime`) set, until it exits or [`STEP`] passes.
fn run_under_pty(env: &str) -> PtyRun {
    run_under_pty_with(&[(env, "1")])
}

/// [`run_under_pty`] with `envs` set.
fn run_under_pty_with(envs: &[(&str, &str)]) -> PtyRun {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    // Bound, not `..`, so the home directory and the lock outlive the run.
    let Pty {
        mut child,
        master,
        home,
        _one_at_a_time,
    } = spawn_under_pty(envs);

    // Read on a thread until the child closes its end (Linux reports that as
    // EIO), so a binary that neither panics nor exits fails the test at a
    // deadline instead of hanging it.
    let mut reader = master.try_clone().unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut output = Vec::new();
        let mut buf = [0u8; 4096];
        let result = loop {
            match reader.read(&mut buf) {
                Ok(0) => break Ok(output),
                Ok(n) => output.extend_from_slice(&buf[..n]),
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break Ok(output),
                Err(e) => break Err(e),
            }
        };
        let _ = done.send(result);
    });
    let output = match finished.recv_timeout(STEP) {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => panic!("read the pty ({}): {e}", master.as_raw_fd()),
        Err(_) => {
            // Killing the child closes its end, which ends the reader too.
            let _ = child.kill();
            let _ = child.wait();
            panic!("torrentctl neither panicked nor exited within {STEP:?}");
        }
    };
    let status = child.wait().unwrap();
    let output = String::from_utf8_lossy(&output).into_owned();
    // SAFETY: `termios` is plain data, filled in by tcgetattr on a
    // descriptor this test owns.
    let lflag = unsafe {
        let mut termios: libc::termios = std::mem::zeroed();
        assert_eq!(
            libc::tcgetattr(master.as_raw_fd(), &mut termios),
            0,
            "tcgetattr: {}",
            std::io::Error::last_os_error()
        );
        termios.c_lflag
    };
    let log = std::fs::read_to_string(home.path().join("state/torrentctl/torrentctl.log"))
        .unwrap_or_default();
    PtyRun {
        status,
        output,
        lflag,
        log,
    }
}

/// A token no request could carry stops the binary before it takes the
/// terminal, with a message naming where the token came from — rather than
/// a UI reporting an unreachable daemon every few seconds. Needs no daemon
/// and no terminal, so it is not ignored.
#[test]
fn a_malformed_token_is_refused_before_the_terminal_is_taken() {
    const TOKEN: &str = "tdp_bad\u{1}token";
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_torrentctl"))
        .args(["--url", "http://127.0.0.1:9"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env("TERM", "xterm-256color")
        .env("TORRENTCTL_TOKEN", TOKEN)
        .stdin(Stdio::null())
        .output()
        .expect("run torrentctl");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("the token from TORRENTCTL_TOKEN is not valid"),
        "{stderr}"
    );
    assert!(!stderr.contains(TOKEN), "the token never prints: {stderr}");
    assert!(
        !stdout.contains("\x1b[?1049h"),
        "the alternate screen is never entered: {stdout:?}"
    );
}
