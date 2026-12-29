//! The daemon against a tracker that misbehaves: slow, silent, redirecting,
//! malformed, over UDP, or refusing every torrent; what a seed tells one; and
//! how many announces a boot has in flight at once.
//!
//! The trackers are scripted and on loopback. Each records every announce it
//! was sent, and a test can change what it answers while the daemon runs.

use std::collections::BTreeSet;
use std::net::TcpListener;
use std::net::UdpSocket;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;

use super::*;

/// How many failures a profile warns about individually in a window
/// (`torrentd_engine::handlers::warning::TRACKER_FAILURE_WARNS_PER_WINDOW`).
const WARNS_PER_WINDOW: usize = 10;

/// Shortest wait libtorrent may leave before retrying a failed announce:
/// `tracker_retry_delay_min` (5 s) plus 250% of it, in whole seconds.
const FIRST_RETRY: Duration = Duration::from_secs(17);

const PIECE: usize = 16384;

/// The query parameter an announce names its torrent by. The protocol's
/// spelling is the one `lint-tracing` forbids as a log field, so it is not
/// written as one word.
const INFOHASH_PARAM: &str = concat!("info", "_hash");

/// An announce as a tracker received it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Announce {
    at: Instant,
    /// The request path, without its query. Empty over UDP.
    path: String,
    infohash: String,
    /// `started`, `stopped`, `completed`, or empty for a regular announce.
    event: String,
    uploaded: u64,
    downloaded: u64,
    left: u64,
}

/// What a scripted HTTP tracker does with one announce.
pub(super) enum Answer {
    /// Answer `200` with this body.
    Body(Vec<u8>),
    /// Answer as [`Answer::Body`], this long after the request.
    After(Duration, Vec<u8>),
    /// Never answer; hold the connection until the daemon closes it.
    Hang,
    /// Answer `302` to this path of the same tracker, keeping the query.
    Redirect(&'static str),
}

/// A tracker's reply with no peers.
fn ok_reply() -> Vec<u8> {
    b"d8:intervali1800e5:peers0:e".to_vec()
}

/// A tracker's refusal, for `reason`.
fn failure(reason: &str) -> Vec<u8> {
    format!("d14:failure reason{}:{reason}e", reason.len()).into_bytes()
}

type Script = Arc<dyn Fn(&Announce) -> Answer + Send + Sync>;

struct Shared {
    script: Mutex<Script>,
    announces: Mutex<Vec<Announce>>,
    in_flight: AtomicUsize,
    peak: AtomicUsize,
    stop: AtomicBool,
}

/// A scripted HTTP tracker on loopback, stopped when dropped.
pub(super) struct Tracker {
    port: u16,
    shared: Arc<Shared>,
}

impl Tracker {
    pub(super) fn new(script: impl Fn(&Announce) -> Answer + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the tracker");
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Shared {
            script: Mutex::new(Arc::new(script)),
            announces: Mutex::default(),
            in_flight: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
        });
        let serving = Arc::clone(&shared);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if serving.stop.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(stream) = stream else { continue };
                let shared = Arc::clone(&serving);
                std::thread::spawn(move || serve(stream, &shared));
            }
        });
        Self { port, shared }
    }

    /// Answers every announce with a plain reply.
    fn answering() -> Self {
        Self::new(|_| Answer::Body(ok_reply()))
    }

    pub(super) fn url(&self) -> String {
        format!("http://127.0.0.1:{}/announce", self.port)
    }

    /// Answer by `script` from here on.
    fn now(&self, script: impl Fn(&Announce) -> Answer + Send + Sync + 'static) {
        *self.shared.script.lock().unwrap() = Arc::new(script);
    }

    /// Every announce received so far, in the order received.
    fn announces(&self) -> Vec<Announce> {
        self.shared.announces.lock().unwrap().clone()
    }

    /// The announces received for `ih`.
    fn of(&self, ih: &str) -> Vec<Announce> {
        let mut all = self.announces();
        all.retain(|a| a.infohash == ih);
        all
    }

    /// Forget every announce, and the in-flight peak.
    fn forget(&self) {
        self.shared.announces.lock().unwrap().clear();
        self.shared.peak.store(0, Ordering::SeqCst);
    }

    /// The most announces that have been in flight at once.
    fn peak(&self) -> usize {
        self.shared.peak.load(Ordering::SeqCst)
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // Wakes the accept loop, which then sees `stop`.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// Read one HTTP request, record its announce, and answer by the script. The
/// announce is in flight until it is answered or the daemon closes it.
fn serve(mut stream: TcpStream, shared: &Shared) {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => raw.push(byte[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    let target = head.split_whitespace().nth(1).unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let field = |name: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_default()
    };
    let number = |name: &str| field(name).parse().unwrap_or(u64::MAX);
    let announce = Announce {
        at: Instant::now(),
        path: path.to_owned(),
        infohash: unescape_hex(field(INFOHASH_PARAM)),
        event: field("event").to_owned(),
        uploaded: number("uploaded"),
        downloaded: number("downloaded"),
        left: number("left"),
    };
    let flying = shared.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    shared.peak.fetch_max(flying, Ordering::SeqCst);
    shared.announces.lock().unwrap().push(announce.clone());
    let script = Arc::clone(&*shared.script.lock().unwrap());
    let respond = |stream: &mut TcpStream, body: &[u8]| {
        let head = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        // A daemon that gave up on the announce has closed the connection.
        let _ = stream.write_all(&[head.as_bytes(), body].concat());
    };
    let answer = script(&announce);
    if let Answer::After(delay, _) = &answer {
        std::thread::sleep(*delay);
    }
    // Counted out before the reply goes: the daemon may start the next queued
    // announce the moment it has read this one's, and must not be seen with
    // one more in flight than it has.
    if !matches!(answer, Answer::Hang) {
        shared.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
    match answer {
        Answer::Body(body) | Answer::After(_, body) => respond(&mut stream, &body),
        Answer::Redirect(to) => {
            let head = format!(
                "HTTP/1.1 302 Found\r\nConnection: close\r\nLocation: {to}?{query}\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            let _ = stream.write_all(head.as_bytes());
        }
        Answer::Hang => {
            while matches!(stream.read(&mut byte), Ok(n) if n > 0) {}
            shared.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// The bytes of a percent-encoded `s`, as lowercase hex.
fn unescape_hex(s: &str) -> String {
    let (mut out, bytes) = (String::new(), s.as_bytes());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            out.push_str(&s[i + 1..i + 3].to_lowercase());
            i += 3;
        } else {
            out.push_str(&format!("{:02x}", bytes[i]));
            i += 1;
        }
    }
    out
}

/// A scripted UDP tracker (BEP 15) on loopback, which answers every connect
/// and, by `refuse`, answers each announce or fails it. Once
/// [`UdpTracker::go_silent`] it still records each announce, and answers
/// nothing.
struct UdpTracker {
    port: u16,
    announces: Arc<Mutex<Vec<Announce>>>,
    silent: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

impl UdpTracker {
    fn new(refuse: Option<&'static str>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind the UDP tracker");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let port = socket.local_addr().unwrap().port();
        let announces = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let silent = Arc::new(AtomicBool::new(false));
        let (record, stopping, quiet) = (
            Arc::clone(&announces),
            Arc::clone(&stop),
            Arc::clone(&silent),
        );
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stopping.load(Ordering::SeqCst) {
                let Ok((n, from)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let packet = &buf[..n];
                if n < 16 {
                    continue;
                }
                let be64 = |at: usize| u64::from_be_bytes(packet[at..at + 8].try_into().unwrap());
                let action = u32::from_be_bytes(packet[8..12].try_into().unwrap());
                let transaction = &packet[12..16];
                let reply = match action {
                    0 => [&0u32.to_be_bytes()[..], transaction, &7u64.to_be_bytes()].concat(),
                    1 if n >= 98 && be64(0) == 7 => {
                        let event = u32::from_be_bytes(packet[80..84].try_into().unwrap());
                        record.lock().unwrap().push(Announce {
                            at: Instant::now(),
                            path: String::new(),
                            infohash: packet[16..36].iter().map(|b| format!("{b:02x}")).collect(),
                            event: ["", "completed", "started", "stopped"][event as usize]
                                .to_owned(),
                            downloaded: be64(56),
                            left: be64(64),
                            uploaded: be64(72),
                        });
                        match refuse {
                            Some(why) => {
                                [&3u32.to_be_bytes()[..], transaction, why.as_bytes()].concat()
                            }
                            None => [
                                &1u32.to_be_bytes()[..],
                                transaction,
                                &1800u32.to_be_bytes(),
                                &[0; 8],
                            ]
                            .concat(),
                        }
                    }
                    _ => continue,
                };
                if !quiet.load(Ordering::SeqCst) {
                    let _ = socket.send_to(&reply, from);
                }
            }
        });
        Self {
            port,
            announces,
            silent,
            stop,
        }
    }

    /// Answer nothing from now on, connects included.
    fn go_silent(&self) {
        self.silent.store(true, Ordering::SeqCst);
    }

    fn url(&self) -> String {
        format!("udp://127.0.0.1:{}/announce", self.port)
    }

    fn announces(&self) -> Vec<Announce> {
        self.announces.lock().unwrap().clone()
    }
}

impl Drop for UdpTracker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// A daemon in its own tempdir, with its log captured.
struct Daemon {
    // In drop order: the daemon is killed, then its log printed, then the
    // directory removed.
    running: Option<Running>,
    log: DaemonLog,
    addr: String,
    listen_port: u16,
    dir: tempfile::TempDir,
}

impl Daemon {
    /// Spawn one, with `extra` put before the rest of its config.
    fn spawn(extra: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (addr, listen_port) = (free_http(), free_port());
        let cfg = write_config(dir.path(), listen_port, &addr);
        let body = std::fs::read_to_string(&cfg).unwrap();
        std::fs::write(&cfg, format!("{extra}\n{body}")).unwrap();
        let mut daemon = Self {
            running: None,
            log: DaemonLog::new(dir.path()),
            addr,
            listen_port,
            dir,
        };
        daemon.start();
        daemon
    }

    fn start(&mut self) {
        self.running = Some(Running(
            Command::new(env!("CARGO_BIN_EXE_torrentd"))
                .arg("--config")
                .arg(self.dir.path().join("cfg.toml"))
                .stdout(self.log.stdio())
                .stderr(self.log.stdio())
                .spawn()
                .expect("spawn daemon"),
        ));
        wait_healthy(&self.addr);
    }

    fn stop(&mut self) {
        self.running.take().expect("running").stop();
    }

    /// Add a complete one-piece torrent named `name` that announces to
    /// `announce`, and return its infohash.
    fn seed(&self, name: &str, announce: &str) -> String {
        use base64::Engine as _;

        let data = payload_of(name);
        std::fs::write(self.dir.path().join("data").join(name), &data).unwrap();
        let plain = support::single_file_torrent(name, &data, PIECE);
        let torrent = [
            format!("d8:announce{}:{announce}", announce.len()).as_bytes(),
            &plain[1..],
        ]
        .concat();
        let (code, body) = http(
            &self.addr,
            "POST",
            "/v1/torrents",
            Some(&format!(
                "{{\"profile_id\":\"{PROFILE}\",\"source\":{{\"kind\":\"metainfo\",\
                 \"data\":\"{}\"}}}}",
                base64::engine::general_purpose::STANDARD.encode(&torrent),
            )),
        );
        assert_eq!(code, 201, "add {name}: {body}");
        libtorrent_safe::info_hash_from_torrent(&torrent)
            .unwrap()
            .to_hex()
    }

    /// The status and message `GET /v1/torrents/{ih}/trackers` reports for
    /// the torrent's one tracker, or `None` while it answers 404: a daemon is
    /// healthy before its boot has the torrents it loaded to show.
    fn tracker(&self, ih: &str) -> Option<(String, String)> {
        let path = format!("/v1/torrents/{ih}/trackers");
        let (code, body) = http(&self.addr, "GET", &path, None);
        if code == 404 {
            return None;
        }
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        Some((
            v["items"][0]["status"].as_str().unwrap().to_owned(),
            v["items"][0]["message"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        ))
    }

    /// Wait until `ih`'s tracker reads `status`, returning its message.
    fn wait_tracker(&self, ih: &str, status: &str, within: Duration) -> String {
        poll(&format!("{ih}'s tracker to be {status}"), within, || {
            let (now, message) = self.tracker(ih)?;
            (now == status).then_some(message)
        })
    }

    fn assert_seeding(&self, ih: &str) {
        let seen = settled_in(
            &self.addr,
            ih,
            Duration::from_secs(10),
            |phase, progress| phase == "seeding" && progress == 1.0,
        );
        assert!(seen.is_ok(), "{ih} is not seeding: {seen:?}");
    }

    /// How many lines of the daemon's log hold `text`.
    fn log_lines(&self, text: &str) -> usize {
        let log = std::fs::read_to_string(&self.log.0).unwrap();
        log.lines().filter(|l| l.contains(text)).count()
    }

    /// `tracker_alerts_total` for `kind`.
    fn tracker_alerts(&self, kind: &str) -> f64 {
        let (code, body) = http(&self.addr, "GET", "/metrics", None);
        assert_eq!(code, 200, "{body}");
        body.lines()
            .find(|l| {
                l.contains("tracker_alerts_total{") && l.contains(&format!("kind=\"{kind}\""))
            })
            .and_then(|l| l.rsplit(' ').next()?.parse().ok())
            .unwrap_or_else(|| panic!("no tracker_alerts_total{{kind={kind:?}}} in\n{body}"))
    }

    /// Ask for an announce of `ih` now.
    fn reannounce(&self, ih: &str) {
        let path = format!("/v1/torrents/{ih}/reannounce");
        let (code, body) = http(&self.addr, "POST", &path, None);
        assert!((200..300).contains(&code), "{code} {body}");
    }

    /// Hold `ih`'s next announce to the interval an HTTP reply that names none
    /// gets, half an hour. A `200` is given it however bad its body; a redirect
    /// loop and a UDP refusal are retried on the short backoff instead.
    fn assert_retry_scheduled(&self, ih: &str) {
        let path = format!("/v1/torrents/{ih}/trackers");
        let (code, body) = http(&self.addr, "GET", &path, None);
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let next: jiff::Timestamp = v["items"][0]["next_announce_at"]
            .as_str()
            .unwrap_or_else(|| panic!("no retry is scheduled: {body}"))
            .parse()
            .unwrap();
        let wait = next.as_second() - jiff::Timestamp::now().as_second();
        assert!((1500..=1810).contains(&wait), "the retry is in {wait} s");
    }

    /// Wait for a request past the `first` ones in `announces`, which were the
    /// first announce, and hold it to the retry of a failed one: still the
    /// `started` the tracker never accepted, and no sooner than libtorrent's
    /// first backoff after them.
    fn assert_retried(&self, first: usize, announces: impl Fn() -> Vec<Announce>) {
        let seen = poll("the retry", Duration::from_secs(60), || {
            let seen = announces();
            (seen.len() > first).then_some(seen)
        });
        let waited = seen[first].at - seen[first - 1].at;
        // Two seconds' grace: libtorrent's clock is in whole seconds here, and
        // it announces up to a second before one is due.
        assert!(
            waited >= FIRST_RETRY - Duration::from_secs(2),
            "retried after only {waited:?}"
        );
        assert_eq!(seen[first].event, "started", "{seen:?}");
    }

    /// Wait for `failures` announces to have failed, then hold the log to one
    /// line. The count is raised after the line is written, so a daemon that
    /// warned on the last failure too has already said so.
    fn assert_one_line_for(&self, failures: usize) {
        poll("the failures", Duration::from_secs(60), || {
            (self.tracker_alerts("error") >= failures as f64).then_some(())
        });
        assert_eq!(self.log_lines(FAILED), 1, "one line for the streak");
    }
}

/// The payload of the torrent [`Daemon::seed`] adds as `name`.
fn payload_of(name: &str) -> Vec<u8> {
    name.bytes().cycle().take(PIECE).collect()
}

const FAILED: &str = "tracker announce failed";

/// libtorrent's text for a refusal whose reason it does not have.
const NO_REASON: &str = "tracker sent a failure message";

/// A log line whose cause says nothing.
const EMPTY_CAUSE: &str = "\"error.cause\":\"\"";

/// A tracker slower than any healthy one, but inside libtorrent's receive
/// timeout, is a working tracker: no failure, no retry, no log line.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_slow_tracker_is_a_working_one() {
    let tracker = Tracker::new(|_| Answer::After(Duration::from_secs(4), ok_reply()));
    let mut daemon = Daemon::spawn("");
    let ih = daemon.seed("slow", &tracker.url());
    daemon.assert_seeding(&ih);
    daemon.wait_tracker(&ih, "working", Duration::from_secs(20));
    assert_eq!(tracker.of(&ih).len(), 1, "{:?}", tracker.announces());
    assert_eq!(daemon.tracker_alerts("error"), 0.0);
    assert_eq!(daemon.log_lines(FAILED), 0);
    daemon.stop();
}

/// A tracker that accepts an announce and never answers: the announce times
/// out, the torrent goes on seeding, the API goes on answering, the announce
/// is retried on libtorrent's backoff, and the streak is one log line.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_hanging_tracker_is_timed_out_and_retried() {
    let tracker = Tracker::new(|_| Answer::Hang);
    let mut daemon = Daemon::spawn("");
    let ih = daemon.seed("hang", &tracker.url());
    poll("the announce", Duration::from_secs(20), || {
        (!tracker.of(&ih).is_empty()).then_some(())
    });
    daemon.assert_seeding(&ih);
    daemon.wait_tracker(&ih, "error", Duration::from_secs(40));
    daemon.assert_retried(1, || tracker.of(&ih));
    daemon.assert_one_line_for(2);
    daemon.assert_seeding(&ih);

    // A tracker that answers again is working again.
    tracker.now(|_| Answer::Body(ok_reply()));
    daemon.wait_tracker(&ih, "working", Duration::from_secs(90));
    daemon.stop();
}

/// A redirect is followed with the announce's query intact; one that leads
/// back to itself is given up on, and is then a failure retried on the backoff
/// like any other, with one log line for the streak.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_redirect_is_followed_and_a_redirect_loop_is_not() {
    let moved = Tracker::new(|a| match a.path.as_str() {
        "/announce" => Answer::Redirect("/announce/moved"),
        _ => Answer::Body(ok_reply()),
    });
    let looping = Tracker::new(|_| Answer::Redirect("/announce"));
    let mut daemon = Daemon::spawn("");
    let ih = daemon.seed("moved", &moved.url());
    daemon.wait_tracker(&ih, "working", Duration::from_secs(20));
    let seen = moved.of(&ih);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[1].path, "/announce/moved");
    assert_eq!(
        (seen[1].event.as_str(), seen[1].left),
        ("started", 0),
        "the query survives the redirect"
    );
    assert_eq!(daemon.log_lines(FAILED), 0);

    let ih = daemon.seed("loop", &looping.url());
    daemon.wait_tracker(&ih, "error", Duration::from_secs(40));
    let hops = looping.of(&ih).len();
    assert!((2..=6).contains(&hops), "{hops} requests for one announce");
    daemon.assert_retried(hops, || looping.of(&ih));
    daemon.assert_one_line_for(2);
    daemon.assert_seeding(&ih);
    daemon.stop();
}

/// Replies that are not a tracker's: not bencode, a truncated dictionary,
/// bencode that is not a dictionary, nothing at all, and a nesting bomb. Each
/// is a failure the daemon reports and survives, with a retry scheduled and
/// none sent early.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn malformed_replies_fail_the_announce_and_nothing_else() {
    let bodies: [(&str, Vec<u8>); 5] = [
        ("html", b"<html>502 Bad Gateway</html>".to_vec()),
        ("truncated", b"d8:intervali1800e5:pe".to_vec()),
        ("list", b"le".to_vec()),
        ("empty", Vec::new()),
        ("nested", vec![b'l'; 100_000]),
    ];
    let trackers =
        bodies.map(|(name, body)| (name, Tracker::new(move |_| Answer::Body(body.clone()))));
    let mut daemon = Daemon::spawn("");
    let hashes: Vec<String> = trackers
        .iter()
        .map(|(name, tracker)| daemon.seed(name, &tracker.url()))
        .collect();
    for ((name, _), ih) in trackers.iter().zip(&hashes) {
        let message = daemon.wait_tracker(ih, "error", Duration::from_secs(40));
        assert!(!message.is_empty(), "{name}: the failure says why");
        assert_ne!(message, NO_REASON, "{name}: the tracker refused nothing");
        daemon.assert_seeding(ih);
    }
    for ((name, tracker), ih) in trackers.iter().zip(&hashes) {
        daemon.assert_retry_scheduled(ih);
        assert_eq!(tracker.of(ih).len(), 1, "{name}: none retried early");
    }
    // The tracker answering properly again is all it takes.
    trackers[0].1.now(|_| Answer::Body(ok_reply()));
    daemon.reannounce(&hashes[0]);
    daemon.wait_tracker(&hashes[0], "working", Duration::from_secs(20));
    assert_eq!(
        daemon.log_lines(FAILED),
        trackers.len(),
        "one line for each torrent's streak"
    );
    assert_eq!(daemon.log_lines(EMPTY_CAUSE), 0, "each line says why");
    daemon.stop();
}

/// Announces over UDP: accepted, the seed's counters and events are what the
/// tracker reads; refused, the API and the log say the tracker sent a failure
/// (its own words are lost inside libtorrent), and the announce is retried on
/// the backoff.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_udp_tracker_is_announced_to_and_its_refusal_reported() {
    let (accepts, refuses) = (
        UdpTracker::new(None),
        UdpTracker::new(Some("unregistered torrent")),
    );
    let mut daemon = Daemon::spawn("");
    let ih = daemon.seed("udp", &accepts.url());
    let refused = daemon.seed("udp-refused", &refuses.url());
    daemon.wait_tracker(&ih, "working", Duration::from_secs(20));
    let message = daemon.wait_tracker(&refused, "error", Duration::from_secs(20));
    assert_eq!(message, NO_REASON);
    daemon.assert_retried(1, || refuses.announces());
    daemon.assert_one_line_for(2);
    assert_eq!(
        daemon.log_lines(&format!("\"error.cause\":\"{NO_REASON}\"")),
        1,
        "the line says why"
    );
    daemon.assert_seeding(&refused);

    // Stopped with the daemon, after a peer has taken a block: the `stopped`
    // announce goes out before the session's UDP sockets close (#843), and
    // carries what the run uploaded.
    assert_eq!(
        fetch_block(daemon.listen_port, &ih),
        payload_of("udp"),
        "the block served is the payload"
    );
    daemon.stop();
    let seen: Vec<_> = accepts
        .announces()
        .into_iter()
        .map(|a| (a.infohash, a.event, a.uploaded, a.downloaded, a.left))
        .collect();
    let expected = |event: &str, uploaded| (ih.clone(), event.to_owned(), uploaded, 0, 0);
    assert_eq!(
        seen,
        [expected("started", 0), expected("stopped", PIECE as u64)]
    );
}

/// A UDP tracker that never answers the `stopped` announce does not hold the
/// daemon's stop past libtorrent's `stop_tracker_timeout` (5 s): the announce
/// is sent, and the daemon exits without its answer.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_udp_tracker_that_never_answers_stopped_does_not_hold_the_stop() {
    /// `stop_tracker_timeout`, which bounds the wait for `stopped` answers,
    /// and what a stop with no tracker to wait for may take besides it.
    const STOP_TRACKER_TIMEOUT: Duration = Duration::from_secs(5);
    const REST_OF_THE_STOP: Duration = Duration::from_secs(5);
    let tracker = UdpTracker::new(None);
    let mut daemon = Daemon::spawn("");
    let ih = daemon.seed("udp-silent", &tracker.url());
    daemon.wait_tracker(&ih, "working", Duration::from_secs(20));
    tracker.go_silent();
    let stopping = Instant::now();
    daemon.stop();
    let took = stopping.elapsed();
    let events: Vec<_> = tracker.announces().into_iter().map(|a| a.event).collect();
    assert_eq!(
        events,
        ["started", "stopped"],
        "the stopped announce is sent"
    );
    assert!(
        took < STOP_TRACKER_TIMEOUT + REST_OF_THE_STOP,
        "the stop took {took:?} waiting on a tracker that never answers"
    );
}

/// A tracker that has unregistered every torrent: each reads as failed,
/// each goes on seeding and is counted, and the log holds at most the lines
/// the failure window allows, not one per torrent. None hammers the tracker
/// with retries, and registered again, each recovers at its next announce.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn unregistered_torrents_at_scale_stay_seeding_within_the_log_bound() {
    const TORRENTS: usize = 150;
    let tracker = Tracker::new(|_| Answer::Body(failure("unregistered torrent")));
    let mut daemon = Daemon::spawn("");
    let hashes: Vec<String> = (0..TORRENTS)
        .map(|i| daemon.seed(&format!("gone{i}"), &tracker.url()))
        .collect();
    poll("every failure", Duration::from_secs(60), || {
        (daemon.tracker_alerts("error") >= TORRENTS as f64).then_some(())
    });
    for ih in &hashes {
        let message = daemon.wait_tracker(ih, "error", Duration::from_secs(20));
        assert_eq!(message, "unregistered torrent", "{ih}");
        daemon.assert_seeding(ih);
    }
    let windows = daemon.log_lines("more tracker announces failed") + 1;
    let lines = daemon.log_lines(FAILED);
    assert!(
        lines >= WARNS_PER_WINDOW && lines <= windows * WARNS_PER_WINDOW,
        "{lines} failure lines for {TORRENTS} torrents in {windows} windows"
    );
    assert!(
        daemon.log_lines("\"error.cause\":\"unregistered torrent\"") >= WARNS_PER_WINDOW,
        "each failure line gives the tracker's reason"
    );
    for ih in &hashes {
        daemon.assert_retry_scheduled(ih);
    }
    assert_eq!(tracker.announces().len(), TORRENTS, "none retried early");

    tracker.now(|_| Answer::Body(ok_reply()));
    for ih in &hashes {
        daemon.reannounce(ih);
    }
    for ih in &hashes {
        daemon.wait_tracker(ih, "working", Duration::from_secs(60));
    }
    daemon.stop();
}

/// Download one 16 KiB block of `ih` from the daemon at `port`, as a peer
/// that speaks the plain protocol and nothing beyond it.
fn fetch_block(port: u16, ih: &str) -> Vec<u8> {
    let mut peer = TcpStream::connect(("127.0.0.1", port)).expect("connect to the daemon");
    peer.set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let infohash = libtorrent_safe::InfoHash::from_hex(ih).unwrap();
    let hello = [
        b"\x13BitTorrent protocol".as_slice(),
        &[0; 8],
        &infohash.0,
        b"-XX0000-0123456789ab",
    ]
    .concat();
    peer.write_all(&hello).unwrap();
    peer.read_exact(&mut [0; 68]).expect("the handshake");
    peer.write_all(&[0, 0, 0, 1, 2]).expect("interested");
    let mut requested = false;
    loop {
        let mut len = [0; 4];
        peer.read_exact(&mut len).expect("a message");
        let mut message = vec![0; u32::from_be_bytes(len) as usize];
        peer.read_exact(&mut message).expect("its body");
        match message.first() {
            // Unchoked: request the piece's one block, once. A seed can say
            // unchoke twice, and a second request is a second block uploaded.
            Some(1) if !requested => {
                requested = true;
                let request = [
                    &13u32.to_be_bytes()[..],
                    &[6],
                    &[0; 8],
                    &(PIECE as u32).to_be_bytes(),
                ]
                .concat();
                peer.write_all(&request).expect("request");
            }
            Some(7) => return message[9..].to_vec(),
            _ => {}
        }
    }
}

/// What a seed tells its tracker: `started` with nothing left and nothing
/// transferred, never `completed`, what it uploaded once a peer has taken it,
/// and `stopped` as it goes. What it uploaded before a restart is not claimed
/// again by the next run, whose own counters start at nothing.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_seed_announces_its_counters_and_events() {
    let tracker = Tracker::answering();
    let mut daemon = Daemon::spawn("");
    let ih = daemon.seed("counted", &tracker.url());
    daemon.wait_tracker(&ih, "working", Duration::from_secs(20));
    assert_eq!(
        fetch_block(daemon.listen_port, &ih),
        payload_of("counted"),
        "the block served is the payload"
    );
    daemon.stop();
    daemon.start();
    daemon.wait_tracker(&ih, "working", Duration::from_secs(20));
    daemon.stop();

    let seen: Vec<_> = tracker
        .of(&ih)
        .into_iter()
        .map(|a| (a.event, a.uploaded, a.downloaded, a.left))
        .collect();
    let expected = |event: &str, uploaded| (event.to_owned(), uploaded, 0, 0);
    assert_eq!(
        seen,
        [
            expected("started", 0),
            expected("stopped", PIECE as u64),
            expected("started", 0),
            expected("stopped", 0),
        ]
    );
}

/// The bound on a boot's HTTP announces: however many torrents it loads, a
/// session has at most `max_concurrent_http_announces` in flight at once, and
/// every torrent is announced as `started` exactly once. The bound is reached
/// as well as kept, so the boot did have more than it waiting.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_boot_s_http_announces_are_held_to_the_concurrency_bound() {
    const TORRENTS: usize = 150;
    const BOUND: usize = 20;
    let tracker = Tracker::answering();
    let mut daemon = Daemon::spawn(&format!("max_concurrent_http_announces = {BOUND}"));
    let hashes: std::collections::BTreeSet<String> = (0..TORRENTS)
        .map(|i| daemon.seed(&format!("boot{i}"), &tracker.url()))
        .collect();
    poll("every first announce", Duration::from_secs(60), || {
        (daemon.tracker_alerts("reply") >= TORRENTS as f64).then_some(())
    });
    // Until the record of held adds lets a torrent go, a restart loads it
    // paused and queues its check again, so it would announce at the check
    // queue's pace rather than the boot's.
    let holds = daemon.dir.path().join("check_holds.json");
    poll("the check holds to clear", Duration::from_secs(120), || {
        let record = std::fs::read_to_string(&holds).unwrap_or_default();
        (!hashes.iter().any(|ih| record.contains(ih.as_str()))).then_some(())
    });
    daemon.stop();

    tracker.forget();
    tracker.now(|_| Answer::After(Duration::from_millis(500), ok_reply()));
    daemon.start();
    poll(
        "every announce of the boot",
        Duration::from_secs(60),
        || (daemon.tracker_alerts("reply") >= TORRENTS as f64).then_some(()),
    );
    let seen = tracker.announces();
    assert_eq!(seen.len(), TORRENTS, "one announce per torrent");
    assert!(
        seen.iter().all(|a| a.event == "started" && a.left == 0),
        "{seen:?}"
    );
    let announced: std::collections::BTreeSet<String> =
        seen.into_iter().map(|a| a.infohash).collect();
    assert_eq!(announced, hashes);
    assert_eq!(tracker.peak(), BOUND, "announces in flight at once");
    daemon.stop();
}

/// How many torrents a boot has go out in one batch, and how long apart two
/// batches are (`torrentd::pacing`'s `REANNOUNCE_BATCH` and
/// `REANNOUNCE_PACE`), as `docs/running.md` states them.
const BOOT_BATCH: usize = 100;
const BOOT_PACE: Duration = Duration::from_secs(1);

impl Daemon {
    /// Seed `n` torrents named from `prefix` on `announce`, each announced and
    /// past its first check, so the next boot loads every one running.
    ///
    /// Until the record of held adds lets a torrent go, a restart loads it
    /// paused and queues its check again, so it would announce at the check
    /// queue's pace rather than the boot's. Each is resumed by hand, which
    /// starts its check at once rather than four a second.
    fn seed_settled(&self, prefix: &str, n: usize, announce: &str) -> BTreeSet<String> {
        let hashes: BTreeSet<String> = (0..n)
            .map(|i| self.seed(&format!("{prefix}{i}"), announce))
            .collect();
        for ih in &hashes {
            let path = format!("/v1/torrents/{ih}/resume");
            // 404 until the add's alert is handled.
            poll(&path, Duration::from_secs(20), || {
                let (code, body) = http(&self.addr, "POST", &path, None);
                assert!(matches!(code, 204 | 404), "{code} {body}");
                (code == 204).then_some(())
            });
        }
        self.wait_unrecorded("check_holds.json", &hashes);
        poll("every first announce", Duration::from_secs(60), || {
            (self.tracker_alerts("reply") >= n as f64).then_some(())
        });
        hashes
    }

    /// Wait until the state directory's `record` names none of `hashes`.
    fn wait_unrecorded(&self, record: &str, hashes: &BTreeSet<String>) {
        let path = self.dir.path().join(record);
        poll(
            &format!("{record} to clear"),
            Duration::from_secs(120),
            || {
                let record = std::fs::read_to_string(&path).unwrap_or_default();
                (!hashes.iter().any(|ih| record.contains(ih.as_str()))).then_some(())
            },
        );
    }

    /// Kill the daemon where it stands, as a crash would.
    fn crash(&mut self) {
        drop(self.running.take().expect("running"));
    }
}

/// The first `started` announce of each torrent in `announces`, in order.
fn first_started(announces: &[Announce]) -> Vec<Announce> {
    let mut seen = BTreeSet::new();
    announces
        .iter()
        .filter(|a| a.event == "started" && seen.insert(a.infohash.clone()))
        .cloned()
        .collect()
}

/// The bound on a boot's announces, over UDP, which libtorrent queues behind
/// nothing: a batch of [`BOOT_BATCH`] torrents each [`BOOT_PACE`], and every
/// torrent announced.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_boot_s_udp_announces_are_paced() {
    const TORRENTS: usize = 250;
    let tracker = UdpTracker::new(None);
    let mut daemon = Daemon::spawn("");
    let hashes = daemon.seed_settled("udp-boot", TORRENTS, &tracker.url());
    daemon.stop();

    let before = tracker.announces().len();
    daemon.start();
    let started = poll(
        "every announce of the boot",
        Duration::from_secs(60),
        || {
            let started = first_started(&tracker.announces()[before..]);
            (started.len() == TORRENTS).then_some(started)
        },
    );
    let announced: BTreeSet<String> = started.iter().map(|a| a.infohash.clone()).collect();
    assert_eq!(announced, hashes);
    // Half a pace, so a batch that goes out late still leaves the one after it
    // outside the window.
    let burst = started
        .iter()
        .map(|from| {
            started
                .iter()
                .filter(|a| a.at >= from.at && a.at - from.at < BOOT_PACE / 2)
                .count()
        })
        .max()
        .unwrap();
    let took = started[TORRENTS - 1].at - started[0].at;
    println!("{TORRENTS} announces in {took:?}, at most {burst} within half a pace");
    assert!(
        burst <= BOOT_BATCH,
        "{burst} announces within half a pace, of {TORRENTS} in {took:?}"
    );
    daemon.stop();
}

/// The boot pauses each torrent until its batch, and a daemon stopped before
/// that saves the pause. However it stops part-way, and once the boot is done
/// with a torrent too, the next boot starts every torrent that was running,
/// and leaves paused the one the operator had paused.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_boot_cut_short_leaves_no_torrent_paused() {
    const TORRENTS: usize = 250;
    let tracker = UdpTracker::new(None);
    let mut daemon = Daemon::spawn("");
    let mut hashes = daemon.seed_settled("cut", TORRENTS, &tracker.url());
    let paused = hashes.pop_first().unwrap();
    let path = format!("/v1/torrents/{paused}/pause");
    let (code, body) = http(&daemon.addr, "POST", &path, None);
    assert_eq!(code, 204, "{body}");
    daemon.stop();

    // Boot until the first batch is out and others are not, `cut` it there,
    // and return what it had announced.
    let part_way = |daemon: &mut Daemon, cut: fn(&mut Daemon)| {
        let before = tracker.announces().len();
        daemon.start();
        poll("the first batch", Duration::from_secs(60), || {
            (tracker.announces().len() > before).then_some(())
        });
        let started = first_started(&tracker.announces()[before..]);
        assert!(started.len() < hashes.len(), "cut short: {}", started.len());
        cut(daemon);
    };
    // A clean stop saves each pause; the crash after it leaves them as saved.
    part_way(&mut daemon, Daemon::stop);
    part_way(&mut daemon, Daemon::crash);

    // Every torrent runs again, and once the record lets go of them their
    // resume data says so: a crash then leaves none paused either.
    for boot in ["after the crash", "after the record cleared"] {
        let before = tracker.announces().len();
        daemon.start();
        let started = poll(boot, Duration::from_secs(60), || {
            let started = first_started(&tracker.announces()[before..]);
            (started.len() >= hashes.len()).then_some(started)
        });
        let announced: BTreeSet<String> = started.into_iter().map(|a| a.infohash).collect();
        assert_eq!(announced, hashes, "{boot}");
        // The end of its check reads as seeding until the next status update.
        poll(
            &format!("{boot}: the operator's pause to be reported"),
            Duration::from_secs(20),
            || (torrent_phase(&daemon.addr, &paused).as_deref() == Some("paused")).then_some(()),
        );
        daemon.wait_unrecorded("paced_holds.json", &hashes);
        assert!(
            !tracker.announces()[before..]
                .iter()
                .any(|a| a.infohash == paused),
            "{boot}: the torrent the operator paused was started"
        );
        daemon.crash();
    }
}
