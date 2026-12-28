//! Rendering and driving screens in tests, with no terminal and no daemon.

use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::Frame;
use ratatui::Terminal;

use crate::api::types;
use crate::api::Api;
use crate::app::Ctx;
use crate::theme::Depth;
use crate::theme::Theme;
use crate::theme::Tone;

/// An API handle pointed at a port nothing listens on: a test that
/// accidentally awaits an effect fails fast instead of reaching a daemon.
pub fn api() -> Api {
    Api::new("http://127.0.0.1:9", Some("tdp_test")).expect("a valid URL")
}

/// Snapshots render without colour, so they record layout and symbols — the
/// things a colour change must not move.
pub fn theme() -> Theme {
    Theme::new(Depth::Mono)
}

/// A `ServerInfo` from JSON-ish parts.
pub fn server(pool: bool, mutations: bool) -> types::ServerInfo {
    serde_json::from_value(serde_json::json!({
        "version": "0.1.0", "api_version": "1",
        "auth": {"mode": "password", "session_ttl_secs": 43200},
        "pool": {"configured": pool, "allow_mutations": mutations},
    }))
    .expect("a valid ServerInfo")
}

/// Any generated type from JSON, for fixtures.
pub fn from_json<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
    serde_json::from_value(value).expect("fixture matches the generated type")
}

/// Render `draw` into a `width` × `height` buffer and return its text, one
/// line per row, trailing spaces trimmed.
pub fn render(
    width: u16,
    height: u16,
    server: Option<&types::ServerInfo>,
    draw: impl FnOnce(&Ctx<'_>, &mut Frame, Rect),
) -> String {
    let buffer = draw_in(theme(), width, height, server, draw);
    let mut out = String::new();
    for y in 0..buffer.area.height {
        let mut line = String::new();
        for x in 0..buffer.area.width {
            line.push_str(buffer[(x, y)].symbol());
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// Where `draw` leaves the terminal's cursor in a `width` × `height` screen,
/// and the symbol in the cell before it.
pub fn cursor(
    width: u16,
    height: u16,
    draw: impl FnOnce(&Ctx<'_>, &mut Frame, Rect),
) -> ((u16, u16), String) {
    let api = api();
    let ctx = Ctx {
        api: &api,
        server: None,
        theme: &theme(),
        tick: 0,
    };
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("a test terminal");
    terminal
        .draw(|frame| {
            let area = frame.area();
            draw(&ctx, frame, area);
        })
        .expect("draw");
    let at = terminal.get_cursor_position().expect("the cursor");
    let before = terminal.backend().buffer()[(at.x - 1, at.y)]
        .symbol()
        .to_owned();
    ((at.x, at.y), before)
}

/// Draw `draw` in `theme` into a `width` × `height` buffer.
fn draw_in(
    theme: Theme,
    width: u16,
    height: u16,
    server: Option<&types::ServerInfo>,
    draw: impl FnOnce(&Ctx<'_>, &mut Frame, Rect),
) -> Buffer {
    let api = api();
    let ctx = Ctx {
        api: &api,
        server,
        theme: &theme,
        tick: 0,
    };
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("a test terminal");
    terminal
        .draw(|frame| {
            let area = frame.area();
            draw(&ctx, frame, area);
        })
        .expect("draw");
    terminal.backend().buffer().clone()
}

/// The tone `draw` gives `text` on a `width` × `height` true-colour screen:
/// the one whose colour every cell of its first appearance has. Fails where
/// the text is not on one row, or its cells differ.
pub fn tone_of(
    text: &str,
    width: u16,
    height: u16,
    server: Option<&types::ServerInfo>,
    draw: impl FnOnce(&Ctx<'_>, &mut Frame, Rect),
) -> Tone {
    let theme = Theme::new(Depth::TrueColor);
    let buffer = draw_in(theme, width, height, server, draw);
    let wanted: Vec<String> = text.chars().map(String::from).collect();
    let at = (0..height)
        .flat_map(|y| (0..width).map(move |x| (x, y)))
        .find(|&(x, y)| {
            usize::from(width - x) >= wanted.len()
                && (x..)
                    .zip(&wanted)
                    .all(|(x, c)| buffer[(x, y)].symbol() == c)
        });
    let (x, y) = at.unwrap_or_else(|| panic!("{text:?} is not on screen: {buffer:?}"));
    let colors: Vec<_> = (x..).zip(&wanted).map(|(x, _)| buffer[(x, y)].fg).collect();
    assert!(
        colors.iter().all(|c| *c == colors[0]),
        "{text:?} is drawn in several colours: {colors:?}"
    );
    [
        Tone::Good,
        Tone::Warn,
        Tone::Bad,
        Tone::Accent,
        Tone::Muted,
        Tone::Plain,
    ]
    .into_iter()
    .find(|tone| theme.fg(*tone).fg == Some(colors[0]))
    .unwrap_or_else(|| panic!("{text:?} is drawn in no tone: {:?}", colors[0]))
}

/// Run `f` with a context over `server`, for driving `update`.
pub fn with_ctx<R>(server: Option<&types::ServerInfo>, f: impl FnOnce(&Ctx<'_>) -> R) -> R {
    with_api(&api(), server, f)
}

/// [`with_ctx`], with the effects `f` gets back aimed at `api` — a
/// [`Recorder`]'s, to see what they send.
pub fn with_api<R>(
    api: &Api,
    server: Option<&types::ServerInfo>,
    f: impl FnOnce(&Ctx<'_>) -> R,
) -> R {
    let theme = theme();
    let ctx = Ctx {
        api,
        server,
        theme: &theme,
        tick: 0,
    };
    f(&ctx)
}

/// One request a [`Recorder`] received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// `METHOD /path?query`.
    pub line: String,
    /// The bearer token presented, if any.
    pub bearer: Option<String>,
}

/// A stand-in daemon: answers every request with one status and body, and
/// records what each asked for. It lives until the test process exits.
pub struct Recorder {
    pub url: String,
    requests: std::sync::Arc<std::sync::Mutex<Vec<Request>>>,
}

impl Recorder {
    /// Listen on a free loopback port, answering `status` (`"204 No
    /// Content"`) with `body`.
    pub fn start(status: &'static str, body: &str) -> Self {
        use std::io::Read as _;
        use std::io::Write as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("an address"));
        let requests = std::sync::Arc::<std::sync::Mutex<Vec<Request>>>::default();
        let record = requests.clone();
        let response = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nx-request-id: \
             feedface\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { continue };
                let mut received = Vec::new();
                let mut buf = [0u8; 65536];
                let head = loop {
                    let n = socket.read(&mut buf).unwrap_or(0);
                    received.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&received).into_owned();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if received.len() >= end + 4 + length {
                            break text[..end].to_owned();
                        }
                    }
                    if n == 0 {
                        break text;
                    }
                };
                let line = head
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .trim_end_matches(" HTTP/1.1")
                    .to_owned();
                let bearer = bearer(&head);
                // Recorded before the answer, so an effect that has
                // finished has been recorded.
                record
                    .lock()
                    .expect("not poisoned")
                    .push(Request { line, bearer });
                // ignore-result: a test fake; a client that hung up first is
                // the test's to notice.
                let _ = socket.write_all(response.as_bytes());
            }
        });
        Self { url, requests }
    }

    /// An API handle aimed here, presenting `tdp_test`.
    pub fn api(&self) -> Api {
        Api::new(&self.url, Some("tdp_test")).expect("a valid URL")
    }

    /// Every request so far, in arrival order.
    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().expect("not poisoned").clone()
    }

    /// Every request line so far, `METHOD /path?query`, in arrival order.
    pub fn lines(&self) -> Vec<String> {
        self.requests().into_iter().map(|r| r.line).collect()
    }
}

/// The bearer token a request head presents, if any.
fn bearer(head: &str) -> Option<String> {
    head.lines().skip(1).find_map(|l| {
        let (name, value) = l.split_once(':')?;
        let (scheme, token) = value.trim().split_once(' ')?;
        (name.eq_ignore_ascii_case("authorization") && scheme.eq_ignore_ascii_case("bearer"))
            .then(|| token.to_owned())
    })
}

/// A stand-in `GET /v1/events`: hands each connection to the test as it
/// arrives, for the test to answer as it chooses. Runs on the test's own
/// runtime, so a paused clock covers both ends.
pub struct EventServer {
    pub url: String,
    connections: tokio::sync::mpsc::UnboundedReceiver<EventConnection>,
}

/// One connection to an [`EventServer`], its request head already read.
/// Dropping it closes the connection.
pub struct EventConnection {
    /// The bearer token presented, if any.
    pub bearer: Option<String>,
    /// When the request arrived.
    pub at: tokio::time::Instant,
    socket: tokio::net::TcpStream,
}

impl EventServer {
    /// Listen on a free loopback port.
    pub async fn start() -> Self {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("an address"));
        let (tx, connections) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut received = Vec::new();
                let mut buf = [0u8; 4096];
                while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&received).into_owned();
                let connection = EventConnection {
                    bearer: bearer(&head),
                    at: tokio::time::Instant::now(),
                    socket,
                };
                if tx.send(connection).is_err() {
                    return;
                }
            }
        });
        Self { url, connections }
    }

    /// The next connection, failing the test when none comes within
    /// `within`.
    pub async fn next(&mut self, within: std::time::Duration) -> EventConnection {
        tokio::time::timeout(within, self.connections.recv())
            .await
            .unwrap_or_else(|_| panic!("no connection within {within:?}"))
            .expect("the server is listening")
    }
}

impl EventConnection {
    /// Answer `200` and open the stream.
    pub async fn open(&mut self) {
        self.write(
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: \
             no-cache\r\nconnection: close\r\n\r\n",
        )
        .await;
    }

    /// Refuse the stream with `status` (`"503 Service Unavailable"`).
    pub async fn refuse(mut self, status: &str) {
        let body = r#"{"type":"about:blank","title":"refused"}"#;
        self.write(&format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/problem+json\r\ncontent-length: \
             {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ))
        .await;
    }

    /// A `tick` event carrying `fingerprint`, with `extra` SSE field lines
    /// (`retry: 5000\n`) before its data.
    pub async fn tick(&mut self, fingerprint: &str, extra: &str) {
        self.write(&format!(
            "event: tick\n{extra}data: {{\"kind\":\"tick\",\"fingerprint\":\"{fingerprint}\"}}\n\n"
        ))
        .await;
    }

    /// An event named `kind` whose data is `data`, as sent.
    pub async fn event(&mut self, kind: &str, data: &str) {
        self.write(&format!("event: {kind}\ndata: {data}\n\n"))
            .await;
    }

    async fn write(&mut self, text: &str) {
        use tokio::io::AsyncWriteExt as _;
        self.socket
            .write_all(text.as_bytes())
            .await
            .expect("the client is connected");
    }
}

/// Run `effects` to completion, one after another, returning their
/// messages: what they send arrives at the [`Recorder`] they are aimed at in
/// the order given.
pub fn run(effects: Vec<crate::app::Effect>) -> Vec<crate::app::Msg> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a test runtime");
    effects
        .into_iter()
        .map(|effect| runtime.block_on(effect.0))
        .collect()
}

/// The message an effect that needs no daemon — an `Effect::now`, such as a
/// toast — delivers.
pub fn deliver(effect: crate::app::Effect) -> crate::app::Msg {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a test runtime")
        .block_on(effect.0)
}

/// Serve one request with `status` and `body`, returning what was sent.
pub async fn serve_once(
    status: &'static str,
    body: String,
) -> (String, tokio::task::JoinHandle<String>) {
    use tokio::io::AsyncReadExt as _;
    use tokio::io::AsyncWriteExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            received.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&received);
            if let Some(head_end) = text.find("\r\n\r\n") {
                let length = text[..head_end]
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if received.len() >= head_end + 4 + length {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        let response = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nx-request-id: \
             feedface\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8_lossy(&received).into_owned()
    });
    (url, handle)
}

/// A key press.
pub fn key(code: crossterm::event::KeyCode) -> crossterm::event::KeyEvent {
    crossterm::event::KeyEvent::new(code, crossterm::event::KeyModifiers::NONE)
}
