//! Signing in with the daemon's OpenID Connect provider.
//!
//! The daemon runs the protocol; this side only carries what a person does.
//! With a browser on this machine, it listens on a loopback port for the
//! provider's redirect and hands the daemon the code it brings. Without one,
//! it shows a page and a code to use on any device, and asks the daemon
//! until the person has finished. Neither ever holds an ID token.
//!
//! Either way takes two effects. [`start`] asks the daemon to begin and
//! answers [`Msg::Waiting`], so the screen can say what to do; [`wait`] then
//! waits for the person. Dropping the sender either was given cancels it,
//! but never while the request that mints a session token is in flight: that
//! token has to come back, to be used or revoked.

#![allow(
    clippy::result_large_err,
    reason = "a Failure is built once per failed request and moved straight to the UI"
)]

use std::time::Duration;

use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::sync::watch;

use super::Msg;
use crate::api::types;
use crate::api::Api;
use crate::api::Failure;
use crate::screens::contract::Effect;

/// How the person signs in at the provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// In a browser on this machine.
    Browser,
    /// On any device, with a code.
    Device,
}

/// What the person has to do, for the screen to say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prompt {
    /// Finish in the browser, or open `url` in one on this machine.
    Browser { url: String },
    /// Open `url` anywhere and enter `code`.
    Device { url: String, code: String },
}

/// A sign-in begun, for [`wait`] to finish.
pub struct Begun {
    pub prompt: Prompt,
    kind: Kind,
}

enum Kind {
    Browser {
        listener: TcpListener,
        /// The path [`Prompt::Browser`]'s URL has, redirecting to `target`.
        shortcut: String,
        target: String,
        authorization_id: String,
        state: String,
    },
    Device {
        id: String,
        interval: Duration,
    },
}

impl std::fmt::Debug for Begun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Not the ids or the state: they finish the sign-in.
        f.debug_struct("Begun").finish_non_exhaustive()
    }
}

/// Ends its effect when the sender it came from is dropped.
pub type Cancelled = watch::Receiver<()>;

const CANCELLED: &str = "Sign-in cancelled";

/// The answer of a sign-in the person cancelled.
pub fn cancelled() -> Failure {
    Failure::local(CANCELLED, None)
}

/// Whether `failure` is the answer of a sign-in the person cancelled.
pub fn is_cancelled(failure: &Failure) -> bool {
    failure.title == CANCELLED
}

/// Run `work` unless the sign-in is cancelled first.
async fn unless_cancelled<T>(
    cancelled: &mut Cancelled,
    work: impl std::future::Future<Output = T>,
) -> Result<T, Failure> {
    tokio::select! {
        // Nothing is ever sent, so this resolves only once the sender is
        // dropped.
        _ = cancelled.changed() => Err(self::cancelled()),
        done = work => Ok(done),
    }
}

/// How long finishing a sign-in may take. The daemon asks the provider while
/// this waits, and gives up itself after 30 seconds; leaving before it does
/// could leave a session token nobody holds.
const FINISH_TIMEOUT: Duration = Duration::from_secs(35);

/// Ask the daemon to begin a sign-in.
pub fn start(api: Api, way: Way, mut cancelled: Cancelled) -> Effect {
    Effect::new(async move {
        let begun = async {
            match way {
                Way::Browser => begin_browser(&api).await,
                Way::Device => begin_device(&api).await,
            }
        };
        let begun = unless_cancelled(&mut cancelled, begun).await;
        crate::app::Msg::Login(match begun.and_then(|begun| begun) {
            Ok(begun) => Msg::Waiting(begun),
            Err(failure) => Msg::Answered(Err(failure)),
        })
    })
}

async fn begin_browser(api: &Api) -> Result<Begun, Failure> {
    let cannot = |e: std::io::Error| {
        Failure::local(
            "Cannot listen for the browser on this machine",
            Some(e.to_string()),
        )
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(cannot)?;
    let origin = format!("http://{}", listener.local_addr().map_err(cannot)?);
    let begun = crate::api::call(api.client.start_oidc_authorization(
        types::StartOidcAuthorization {
            redirect_uri: format!("{origin}/callback"),
        },
    ))
    .await?;
    // It goes into a `Location` header a browser follows, so it has to be a
    // web page and one line.
    let target = url::Url::parse(&begun.authorization_url)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .ok_or_else(|| {
            Failure::local(
                "The daemon's answer was malformed",
                Some("the provider's page is not a web address".to_owned()),
            )
        })?;
    let shortcut = format!("/{:08x}", rand::random::<u32>());
    Ok(Begun {
        prompt: Prompt::Browser {
            url: format!("{origin}{shortcut}"),
        },
        kind: Kind::Browser {
            listener,
            shortcut,
            target: target.into(),
            authorization_id: begun.authorization_id,
            state: begun.state,
        },
    })
}

async fn begin_device(api: &Api) -> Result<Begun, Failure> {
    let begun = crate::api::call(api.client.start_oidc_device_authorization()).await?;
    Ok(Begun {
        prompt: Prompt::Device {
            url: begun.verification_uri,
            code: begun.user_code,
        },
        kind: Kind::Device {
            id: begun.device_authorization_id,
            interval: Duration::from_secs(begun.interval_secs.max(1)),
        },
    })
}

/// Wait for the person to finish, then exchange the sign-in for a token.
/// `open` also opens the page in this machine's browser.
pub fn wait(api: Api, begun: Begun, open: bool, mut cancelled: Cancelled) -> Effect {
    Effect::new(async move {
        if let (true, Prompt::Browser { url }) = (open, &begun.prompt) {
            open_in_browser(url.clone());
        }
        let answer = match begun.kind {
            Kind::Browser {
                listener,
                shortcut,
                target,
                authorization_id,
                state,
            } => {
                let callback = Callback {
                    shortcut,
                    target,
                    state: state.clone(),
                };
                match unless_cancelled(&mut cancelled, redirected(listener, callback)).await {
                    Ok(Ok(code)) => {
                        let body = types::CreateOidcSession::Code(Box::new(
                            types::CreateOidcSessionCode {
                                kind: types::CreateOidcSessionCodeKind::Code,
                                authorization_id,
                                code,
                                state,
                            },
                        ));
                        exchange(&api, body).await
                    }
                    Ok(Err(failure)) | Err(failure) => Err(failure),
                }
            }
            Kind::Device { id, interval } => poll(&api, &id, interval, &mut cancelled).await,
        };
        crate::app::Msg::Login(Msg::Answered(answer))
    })
}

/// Ask for the session until the person has finished. The daemon ends this:
/// once the sign-in runs out of time it answers that there is none.
async fn poll(
    api: &Api,
    id: &str,
    mut interval: Duration,
    cancelled: &mut Cancelled,
) -> Result<String, Failure> {
    loop {
        unless_cancelled(cancelled, tokio::time::sleep(interval)).await?;
        let body = types::CreateOidcSession::Device(Box::new(types::CreateOidcSessionDevice {
            kind: types::CreateOidcSessionDeviceKind::Device,
            device_authorization_id: id.to_owned(),
        }));
        match exchange(api, body).await {
            Err(failure) if failure.is("sign-in-pending") => {
                interval = Duration::from_secs(failure.retry_after_secs.unwrap_or(5).max(1));
            }
            // The daemon keeps a device sign-in through this, so one lost
            // answer of the provider's does not make the person start over.
            Err(failure) if failure.is("identity-provider-unavailable") => {}
            answer => return answer,
        }
    }
}

async fn exchange(api: &Api, body: types::CreateOidcSession) -> Result<String, Failure> {
    let request = crate::api::call_unbounded(api.client.create_oidc_session(body));
    match tokio::time::timeout(FINISH_TIMEOUT, request).await {
        Ok(grant) => grant.map(|g| g.token),
        Err(_) => Err(Failure::local(
            "The daemon did not answer",
            Some(format!("no response within {}s", FINISH_TIMEOUT.as_secs())),
        )),
    }
}

/// What the loopback listener serves while it waits for the redirect.
#[derive(Clone)]
struct Callback {
    shortcut: String,
    target: String,
    state: String,
}

/// Serve `listener` until the provider's redirect for this sign-in arrives:
/// the code it brings, or the provider's refusal.
///
/// Each connection has a task of its own: a browser opens some it sends
/// nothing on, and those must not hold up the one with the redirect.
async fn redirected(listener: TcpListener, callback: Callback) -> Result<String, Failure> {
    let (tx, mut rx) = mpsc::channel(1);
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            Some(answer) = rx.recv() => return answer,
            Some(_) = connections.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve(stream, callback.clone(), tx.clone()));
                }
                // Out of descriptors, most likely: do not spin on it.
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
        }
    }
}

/// The most of a request's head that is read: far past any redirect's.
const MAX_HEAD: usize = 16 * 1024;

/// Answer one request, and send on what it says if it is the redirect.
async fn serve(
    mut stream: TcpStream,
    callback: Callback,
    tx: mpsc::Sender<Result<String, Failure>>,
) {
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(n) if n > 0 && head.len() + n <= MAX_HEAD => head.extend_from_slice(&buf[..n]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head);
    let target = head
        .strip_prefix("GET ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default();
    let (response, answer) = answer(target, &callback);
    // ignore-result: the person's browser going away changes nothing here.
    let _ = stream.write_all(response.as_bytes()).await;
    // ignore-result: as above.
    let _ = stream.shutdown().await;
    if let Some(answer) = answer {
        // ignore-result: a second redirect after the first was taken.
        let _ = tx.send(answer).await;
    }
}

fn page(status: &str, extra: &str, text: &str) -> String {
    let body =
        format!("<!doctype html><meta charset=utf-8><title>torrentctl</title><p>{text}</p>\n");
    format!(
        "HTTP/1.1 {status}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\n\
         cache-control: no-store\r\nreferrer-policy: no-referrer\r\n{extra}connection: \
         close\r\n\r\n{body}",
        body.len()
    )
}

/// The response to `GET target`, and what it settles.
fn answer(target: &str, callback: &Callback) -> (String, Option<Result<String, Failure>>) {
    let url = url::Url::parse(&format!("http://localhost{target}")).ok();
    let path = url.as_ref().map(url::Url::path).unwrap_or_default();
    if path == callback.shortcut {
        let location = format!("location: {}\r\n", callback.target);
        return (page("302 Found", &location, "Signing in…"), None);
    }
    if path != "/callback" {
        return (page("404 Not Found", "", "Nothing here."), None);
    }
    let param = |name: &str| {
        url.as_ref()?
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    // Any page can send a browser here. Only the provider's redirect knows
    // the state, so anything else is turned away and the wait goes on.
    if param("state").as_deref() != Some(&callback.state) {
        return (
            page(
                "400 Bad Request",
                "",
                "This is not the sign-in torrentctl began.",
            ),
            None,
        );
    }
    match (param("code"), param("error")) {
        (Some(code), None) => (
            page(
                "200 OK",
                "",
                "Return to torrentctl. You can close this page.",
            ),
            Some(Ok(code)),
        ),
        (_, error) => {
            // The provider's words, so only its error code, and only what
            // one is spelled with.
            let error: String = error
                .unwrap_or_else(|| "no code".to_owned())
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(64)
                .collect();
            (
                page(
                    "200 OK",
                    "",
                    "The sign-in was refused. Return to torrentctl.",
                ),
                Some(Err(Failure::local(
                    "The provider refused the sign-in",
                    Some(error),
                ))),
            )
        }
    }
}

/// Whether a browser opened here would be in front of the person: there is a
/// display, and it is not reached over SSH.
pub fn browser_here() -> bool {
    let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    (set("DISPLAY") || set("WAYLAND_DISPLAY")) && !set("SSH_CONNECTION")
}

/// Open `url` with the desktop's own handler. Best effort: the screen shows
/// the URL as well.
fn open_in_browser(url: String) {
    // A thread, to reap the child however long it runs.
    std::thread::spawn(move || {
        let opened = std::process::Command::new("xdg-open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if let Err(e) = opened {
            tracing::info!(target: "torrentctl", error = %e, "could not run xdg-open");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn callback() -> Callback {
        Callback {
            shortcut: "/0badcafe".into(),
            target: "https://id.example/authorize?state=st".into(),
            state: "st".into(),
        }
    }

    #[test]
    fn the_shortcut_leads_to_the_provider() {
        let (response, settled) = answer("/0badcafe", &callback());
        assert!(response.starts_with("HTTP/1.1 302 "), "{response}");
        assert!(
            response.contains("\r\nlocation: https://id.example/authorize?state=st\r\n"),
            "{response}"
        );
        assert_eq!(settled, None);
    }

    #[test]
    fn only_the_redirect_of_this_sign_in_settles_it() {
        for (target, status) in [
            ("/callback?code=c&state=other", 400),
            ("/callback?code=c", 400),
            ("/callback?error=access_denied", 400),
            ("/callback", 400),
            ("/favicon.ico", 404),
            ("", 404),
        ] {
            let (response, settled) = answer(target, &callback());
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{target}: {response}"
            );
            assert_eq!(settled, None, "{target}");
        }
        let (response, settled) = answer("/callback?code=a%2Fb%2B&state=st", &callback());
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(settled, Some(Ok("a/b+".to_owned())));
    }

    #[test]
    fn a_refusal_is_reported_without_the_providers_markup() {
        let (response, settled) = answer(
            "/callback?state=st&error=access_denied%1b%5B2J&error_description=%3Cscript%3E",
            &callback(),
        );
        assert!(!response.contains("script"), "{response}");
        let failure = settled.unwrap().unwrap_err();
        assert_eq!(
            failure.message(),
            "The provider refused the sign-in: access_denied[2J"
        );
    }

    /// A connection that sends nothing, as browsers open, does not hold up
    /// the redirect.
    #[tokio::test]
    async fn an_idle_connection_does_not_hold_up_the_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let waiting = tokio::spawn(redirected(listener, callback()));
        let _idle = TcpStream::connect(at).await.unwrap();
        let mut stream = TcpStream::connect(at).await.unwrap();
        stream
            .write_all(b"GET /callback?code=c&state=st HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.contains("Return to torrentctl"), "{response}");
        let code = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("settled by the redirect")
            .unwrap();
        assert_eq!(code, Ok("c".to_owned()));
    }
}
