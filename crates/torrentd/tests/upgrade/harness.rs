//! What the upgrade tests share: the two binaries, a state directory both
//! run on, a daemon spawned against it, and a blocking HTTP client.

use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

use serde_json::Value;

/// The directory of the unpacked v0.2.0 release: `torrentd` and its sample
/// configs. `mise run test-upgrade` fetches it and sets this.
pub const FROM: &str = "TORRENTD_UPGRADE_FROM";

/// The released build's directory, from [`FROM`]. These tests are run on
/// purpose (they are ignored by default), so a missing release is a failure
/// that names the task that provides it, not a skip.
pub fn release_dir() -> PathBuf {
    let dir = std::env::var_os(FROM)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            panic!(
                "{FROM} is not set: run `mise run test-upgrade`, which fetches v0.2.0 and sets it"
            )
        });
    assert!(
        dir.join("torrentd").is_file(),
        "{FROM}={} holds no torrentd: run `mise run test-upgrade`",
        dir.display()
    );
    dir
}

/// Which build a daemon runs.
#[derive(Clone, Copy, Debug)]
pub enum Build {
    /// The v0.2.0 release.
    Released,
    /// This checkout's.
    Head,
}

impl Build {
    pub fn path(self) -> PathBuf {
        match self {
            Self::Released => release_dir().join("torrentd"),
            Self::Head => PathBuf::from(env!("CARGO_BIN_EXE_torrentd")),
        }
    }
}

/// The two host profiles the state is spread across, so the registry has
/// more than one answer to keep.
pub const PROFILES: [&str; 2] = ["a", "b"];

/// A state directory and the config both builds boot on.
pub struct State {
    pub dir: PathBuf,
    pub cfg: PathBuf,
    pub http: String,
}

impl State {
    /// Lay out `dir` and write a config that v0.2.0 accepts as it is: two
    /// host profiles, and a pool whose plans may change the files.
    pub fn new(dir: &Path) -> Self {
        for sub in ["data", "resume", "torrents", "pool", "library"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let http = format!("127.0.0.1:{}", free_port());
        let mut text = format!(
            "default_save_path = \"{d}/data\"\n\
             resume_dir = \"{d}/resume\"\n\
             torrent_dir = \"{d}/torrents\"\n\
             http_listen = \"{http}\"\n\
             log_level = \"info\"\n\
             allow_unauthenticated = true\n\
             enable_lsd = false\n",
            d = dir.display()
        );
        for id in PROFILES {
            text.push_str(&format!(
                "\n[[profile]]\nid = \"{id}\"\nnetwork = \"host\"\n\
                 listen_interfaces = \"127.0.0.1:{}\"\ndht = false\n",
                free_port()
            ));
        }
        text.push_str(&format!(
            "\n[pool]\nroots = [\"{d}/pool\"]\nlibrary_dir = \"{d}/library\"\n\
             allow_mutations = true\n",
            d = dir.display()
        ));
        let cfg = dir.join("cfg.toml");
        std::fs::write(&cfg, text).unwrap();
        Self {
            dir: dir.to_path_buf(),
            cfg,
            http,
        }
    }

    /// Append `line` to the config.
    pub fn configure(&self, line: &str) {
        let mut text = std::fs::read_to_string(&self.cfg).unwrap();
        // Top-level keys go before the first table.
        let at = text.find("\n[").unwrap_or(text.len());
        text.insert_str(at, &format!("\n{line}"));
        std::fs::write(&self.cfg, text).unwrap();
    }

    /// Spawn `build` on this state, and wait for it to be healthy.
    pub fn boot(&self, build: Build) -> Daemon {
        let log = self.dir.join(format!("{build:?}.log").to_lowercase());
        let out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        let child = Command::new(build.path())
            .arg("--config")
            .arg(&self.cfg)
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {build:?} torrentd: {e}"));
        let daemon = Daemon {
            child,
            log,
            http: self.http.clone(),
        };
        daemon.wait_healthy();
        daemon
    }

    /// Run `build` on this state to its exit, with `args` after the config.
    /// Returns its exit code and its output.
    pub fn run(&self, build: Build, args: &[&str]) -> (i32, String) {
        run_to_exit(
            Command::new(build.path())
                .arg("--config")
                .arg(&self.cfg)
                .args(args),
        )
    }
}

/// Run `cmd` to its exit, within five minutes (the overlayfs test's re-run
/// boots three daemons); its exit code and both streams. The streams are
/// read while it runs, so one that fills a pipe cannot stall it.
pub fn run_to_exit(cmd: &mut Command) -> (i32, String) {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {cmd:?}: {e}"));
    let drain = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            // Lossy: the output is read to be shown and searched, and a
            // byte that is not UTF-8 must not fail the test for it.
            let mut bytes = Vec::new();
            r.read_to_end(&mut bytes).unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        })
    };
    let stdout = drain(Box::new(child.stdout.take().unwrap()));
    let stderr = drain(Box::new(child.stderr.take().unwrap()));
    let deadline = Instant::now() + Duration::from_secs(300);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            // ignore-result: it is being given up on either way.
            let _ = child.kill();
            panic!("{cmd:?} did not exit within five minutes");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let mut out = stdout.join().unwrap();
    out.push_str(&stderr.join().unwrap());
    (
        status
            .code()
            .unwrap_or_else(|| panic!("{cmd:?} was killed: {status:?}\n{out}")),
        out,
    )
}

/// A spawned daemon, killed if the test panics first, when its log is
/// printed.
pub struct Daemon {
    child: Child,
    log: PathBuf,
    http: String,
}

impl Daemon {
    fn wait_healthy(&self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok((200, _)) = try_http(&self.http, "GET", "/healthz", None) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the daemon on {} was not healthy within a minute",
                self.http
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// `method path` with `body`, which must answer 2xx; its JSON, `null`
    /// for an empty body.
    pub fn ok(&self, method: &str, path: &str, body: Option<&str>) -> Value {
        let (code, text) = try_http(&self.http, method, path, body)
            .unwrap_or_else(|e| panic!("{method} {path}: {e}"));
        assert!((200..300).contains(&code), "{method} {path}: {code} {text}");
        if text.is_empty() {
            return Value::Null;
        }
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{method} {path}: {e}: {text}"))
    }

    /// Every JSON log line of this build's runs on this state whose
    /// `message` is `message`, oldest first.
    pub fn logged(&self, message: &str) -> Vec<Value> {
        std::fs::read_to_string(&self.log)
            .unwrap()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["message"] == message)
            .collect()
    }

    /// SIGTERM, which must end in exit 0 within 30 seconds.
    pub fn stop(mut self) {
        // SAFETY: a signal to a child this process spawned and has not
        // reaped.
        let pid = libc::pid_t::try_from(self.child.id()).unwrap();
        assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "no exit within 30s of SIGTERM");
            std::thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(status.code(), Some(0), "SIGTERM must exit 0: {status:?}");
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            // ignore-result: a daemon already gone needs no killing.
            let _ = self.child.kill();
            // ignore-result: reaping only; its status is not asked.
            let _ = self.child.wait();
        }
        if std::thread::panicking() {
            let text = std::fs::read_to_string(&self.log).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            let tail = &lines[lines.len().saturating_sub(200)..];
            eprintln!(
                "--- {} (last {} lines) ---\n{}\n--- end ---",
                self.log.display(),
                tail.len(),
                tail.join("\n")
            );
        }
    }
}

/// Poll `f` every 200 ms until it returns `Some`, or panic naming `what`
/// and the last value it saw.
pub fn poll<T>(what: &str, within: Duration, mut f: impl FnMut() -> Result<T, String>) -> T {
    let deadline = Instant::now() + within;
    loop {
        match f() {
            Ok(v) => return v,
            Err(last) => assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}; last saw {last}"
            ),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A blocking HTTP/1.1 exchange: `(status, body)`.
pub fn try_http(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    let resp = String::from_utf8_lossy(&buf);
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = resp
        .split_once("\r\n\r\n")
        .map_or("", |(_, b)| b)
        .to_owned();
    Ok((status, body))
}

/// A loopback port free for TCP and UDP now, below the ephemeral range and
/// never returned twice in one process (tests/daemon.rs's `free_port` says
/// why each).
pub fn free_port() -> u16 {
    static ISSUED: std::sync::Mutex<std::collections::BTreeSet<u16>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    const FLOOR: u32 = 10_000;
    let low: u32 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|r| r.split_whitespace().next()?.parse().ok())
        .unwrap_or(32_768);
    let span = low.saturating_sub(FLOOR).max(1_000);
    let start = std::process::id().wrapping_mul(7_919) % span;
    let mut issued = ISSUED.lock().unwrap();
    (0..span)
        .map(|i| u16::try_from(FLOOR + (start + i) % span).unwrap())
        .find(|&port| {
            !issued.contains(&port)
                && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
                && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
                && issued.insert(port)
        })
        .expect("a free loopback port")
}

/// A one-file, one-piece `.torrent` named `name` over `payload`, and its
/// infohash.
pub fn metainfo(name: &str, payload: &[u8]) -> (Vec<u8>, String) {
    use sha1::Digest;
    let mut t = format!(
        "d4:infod6:lengthi{}e4:name{}:{name}12:piece lengthi16384e6:pieces20:",
        payload.len(),
        name.len()
    )
    .into_bytes();
    t.extend_from_slice(&sha1::Sha1::digest(payload));
    t.extend_from_slice(b"ee");
    let ih = libtorrent_safe::info_hash_from_torrent(&t)
        .unwrap()
        .to_hex();
    (t, ih)
}
