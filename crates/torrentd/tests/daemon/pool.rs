//! The pool: scans, adoption and its verification, and payload deletes.

use super::*;

/// How long the host held a page up, measured from this process while the
/// daemon answers it ([`HostProbe::watch`]).
struct HostProbe {
    /// Files read past the page cache, one on each disk a page can wait for:
    /// the daemon's own binary, whose code is read back from there once
    /// memory pressure evicts it, and a file beside the index.
    disks: Vec<std::fs::File>,
    /// The daemon, whose major faults are counted.
    daemon: u32,
}

/// One page of the listing, as this process saw it.
#[derive(Clone, Copy, Default)]
struct PageTime {
    /// From the request to the end of the answer.
    took: Duration,
    /// How much of `took` the host held this process up for.
    held: Duration,
    /// Major faults the daemon took meanwhile: memory it had to read back
    /// from disk. Reported, never judged.
    faults: u64,
}

impl PageTime {
    /// The most of a page the host answers for. The longest page measured
    /// took 2.6 s, all told: four of these tests and a build side by side,
    /// short of memory, on a disk kept busy (issue #886).
    const MOST_HELD: Duration = Duration::from_secs(3);

    /// What is left to the daemon.
    fn own(&self) -> Duration {
        self.took.saturating_sub(self.held.min(Self::MOST_HELD))
    }
}

impl std::fmt::Display for PageTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { took, held, faults } = self;
        write!(
            f,
            "{took:?}, the host holding it up for {held:?}, with {faults} major faults in the daemon",
        )
    }
}

impl HostProbe {
    /// The most a 4 KiB read takes from a disk that is keeping up, an idle
    /// SSD. Only time past it is put down to the host. A page waits for one
    /// such read after another, so what is allowed each is kept small.
    const PROMPT_READ: Duration = Duration::from_micros(500);
    /// The most a 1 ms sleep takes on a host that is keeping up.
    const PROMPT_SLEEP: Duration = Duration::from_millis(2);
    const BLOCK: usize = 4096;
    /// Blocks in the file written beside the index.
    const BLOCKS: usize = 4096;

    fn new(dir: &std::path::Path, daemon: u32) -> Self {
        use std::os::unix::fs::OpenOptionsExt;
        // Noise, which a compressing filesystem stores as it is: a compressed
        // extent is read through the page cache whatever the flags.
        let mut x = 0x9e37_79b9_7f4a_7c15_u64;
        let noise: Vec<u8> = (0..Self::BLOCKS * Self::BLOCK / 8)
            .flat_map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_ne_bytes()
            })
            .collect();
        let beside = dir.join("host-probe");
        std::fs::write(&beside, noise).unwrap();
        std::fs::File::open(&beside).unwrap().sync_all().unwrap();
        let disks = [
            std::path::Path::new(env!("CARGO_BIN_EXE_torrentd")),
            &beside,
        ]
        .into_iter()
        // A filesystem that refuses `O_DIRECT` goes unprobed, so nothing is
        // discounted for it.
        .filter_map(|path| {
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECT)
                .open(path)
                .ok()
        })
        .collect();
        Self { disks, daemon }
    }

    /// Run `page`, timing it, while one thread per disk reads random blocks
    /// and another sleeps a millisecond at a time. Whatever a step takes past
    /// its allowance is put down to the host, and the thread held up longest
    /// says how long the host held the page up. A step still running when the
    /// page ends counts up to there, and the first counts from the request, so
    /// a thread the host is slow to start is held up too.
    ///
    /// No step asks the daemon for anything, so none waits because the daemon
    /// does. They do share its disk and CPUs, though, and cannot tell who is
    /// keeping those busy: load the daemon itself makes, the scan's included,
    /// is put down to the host as well.
    fn watch<T>(&self, page: impl FnOnce() -> T) -> (T, PageTime) {
        struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let done = std::sync::atomic::AtomicBool::new(false);
        let faults = major_faults(self.daemon);
        let asked = Instant::now();
        let steps = |allowed: Duration, mut step: Box<dyn FnMut() + '_>| {
            let mut ends = Vec::new();
            loop {
                step();
                ends.push(asked.elapsed());
                if done.load(std::sync::atomic::Ordering::Relaxed) {
                    return (ends, allowed);
                }
            }
        };
        std::thread::scope(|scope| {
            let mut probes = vec![scope.spawn(|| {
                let nap = || std::thread::sleep(Duration::from_millis(1));
                steps(Self::PROMPT_SLEEP, Box::new(nap))
            })];
            for disk in &self.disks {
                probes.push(scope.spawn(|| steps(Self::PROMPT_READ, Box::new(Self::reader(disk)))));
            }
            // Stopped even where `page` panics, or the scope would never end.
            let stop = StopOnDrop(&done);
            let out = page();
            let took = asked.elapsed();
            drop(stop);
            let faults = major_faults(self.daemon).saturating_sub(faults);
            let held = probes
                .into_iter()
                .map(|probe| {
                    let (ends, allowed) = probe.join().unwrap();
                    Self::held(&ends, allowed, took)
                })
                .max()
                .unwrap_or_default();
            (out, PageTime { took, held, faults })
        })
    }

    /// A step that reads one random block of `disk`.
    fn reader(disk: &std::fs::File) -> impl FnMut() + '_ {
        use std::os::unix::fs::FileExt;
        let blocks = disk.metadata().unwrap().len() / Self::BLOCK as u64;
        // `O_DIRECT` takes an aligned buffer only.
        let mut buf = vec![0u8; 2 * Self::BLOCK];
        let at = buf.as_ptr().align_offset(Self::BLOCK);
        // Other blocks on every page, or a cache in the device answers.
        let mut x = std::time::UNIX_EPOCH
            .elapsed()
            .map_or(1, |since| u64::from(since.subsec_nanos()));
        move || {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let block = (x >> 33) % blocks;
            disk.read_exact_at(&mut buf[at..at + Self::BLOCK], block * Self::BLOCK as u64)
                .unwrap();
        }
    }

    /// The time past `allowed` in each step of a probe, given when each
    /// ended, within the `took` the page lasted.
    fn held(ends: &[Duration], allowed: Duration, took: Duration) -> Duration {
        let mut from = Duration::ZERO;
        let mut held = Duration::ZERO;
        for end in ends {
            let end = (*end).min(took);
            held += end.saturating_sub(from).saturating_sub(allowed);
            from = end;
        }
        held
    }
}

/// The major faults process `pid` has taken, from `/proc/<pid>/stat`.
fn major_faults(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    // The fields after the name, which may itself hold spaces and `)`.
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(9)?.parse().ok())
        .unwrap_or_default()
}

/// Issue #76's acceptance: a scan of a million files leaves the daemon
/// responsive. While it runs, `/healthz` keeps answering 200, the systemd
/// watchdog keeps being pinged, and no page of `/v1/pool/torrents` waits for
/// the scan.
///
/// Before, every pool read waited on the one index mutex the scan holds for
/// its whole run, so a page answered only when the scan ended. The library
/// is indexed by a first scan before the files exist, so the pages read
/// during the second are a real library's, from the last committed index.
///
/// What a page may take during the scan is measured in the same run rather
/// than fixed, because a page's latency is the host's as much as the
/// daemon's: a fixed 200 ms failed on a loaded host, though the scan adds
/// next to nothing to a page on an idle host or under a steady CPU load
/// (issue #857). Every page of the library is read the same way just before
/// the scan, and each page during it must answer within `STALL_FACTOR` times
/// the slowest of those, or within 200 ms where that is longer. A page that
/// waits for the scan waits for nearly all of it, which is many times any
/// page read before it.
///
/// The 200 ms floor keeps the old fixed check wherever the pages before the
/// scan answer in under 20 ms.
///
/// What is judged, before the scan and during it, is a page's time less what
/// the host held it up for ([`HostProbe`]). Issue #886 measured pages of 280
/// ms to 2.6 s during the scan, and one of 776 ms with no scan running,
/// where other processes kept the disk busy and memory pressure had evicted
/// memory the daemon or this test had to read back. A read of this process's
/// own is as slow at that moment, so that time is discounted.
///
/// The discount is blind to who keeps the host busy. The scan reads the same
/// disk and runs on the same CPUs as the probes, so a page slowed by load the
/// scan itself makes is excused along with one slowed by another process.
/// And a page the daemon makes wait, on a lock say, is discounted whatever
/// the probes were held up for meanwhile: a fifth to over half of every
/// second on a disk in ordinary use, with no scan running. So a wait of the
/// daemon's own, or one for the scan's load, can pass here where the discount
/// brings it under the budget.
///
/// What bounds that is the cap: at most three seconds of a page are
/// discounted, however slow the host. On a disk that is busy throughout, the
/// probes are held up for nearly all of any page, a page that waits for the
/// scan included, and that one waits for far longer.
///
/// `TORRENTD_SCALE_FILES` sets the file count; a million when unset.
#[test]
#[ignore = "spawns the real daemon + libtorrent and writes a million files; run with --ignored"]
fn a_million_file_scan_leaves_the_daemon_responsive() {
    // The tightest budget a page is held to, however quick the pages before
    // the scan were.
    const PAGE_BUDGET: Duration = Duration::from_millis(200);
    // How many times the slowest page before the scan a page during it may
    // take.
    const STALL_FACTOR: u32 = 10;
    const LIBRARY: usize = 2_000;
    // Pages read before the scan: each page of the library once, at the pace
    // of those read during it.
    const BASELINE_PAGES: usize = LIBRARY / 100;
    const PACE: Duration = Duration::from_millis(250);
    // The daemon pings every half of it, so the host may hold one ping up for
    // the other half, as long as `PageTime::MOST_HELD`, before the test takes
    // the daemon for stalled. A scan that stalls it does so for longer.
    const WATCHDOG_USEC: u64 = 6_000_000;
    let files: usize = std::env::var("TORRENTD_SCALE_FILES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000_000);
    fn median(of: &[PageTime]) -> Duration {
        let mut sorted: Vec<Duration> = of.iter().map(PageTime::own).collect();
        sorted.sort_unstable();
        sorted.get(sorted.len() / 2).copied().unwrap_or_default()
    }

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    let root = p.join("pool");
    let library = p.join("library");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&library).unwrap();
    for i in 0..LIBRARY {
        std::fs::write(
            library.join(format!("t{i}.torrent")),
            metainfo(&format!("payload-{i}"), "http://tracker.example/announce"),
        )
        .unwrap();
    }

    let addr = &free_http();
    let cfg = write_config(p, free_port(), addr);
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[pool]\nroots = [\"{}\"]\nlibrary_dir = \"{}\"\n",
        root.display(),
        library.display()
    ));
    std::fs::write(&cfg, text).unwrap();

    // systemd's side of the watchdog: a datagram socket the daemon pings,
    // every `WATCHDOG_USEC / 2`.
    let sock_path = p.join("notify.sock");
    let sock = std::os::unix::net::UnixDatagram::bind(&sock_path).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let pings = std::sync::Arc::new(parking_lot::Mutex::new(Vec::<Instant>::new()));
    let listening = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let listener = {
        let (pings, listening) = (pings.clone(), listening.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while listening.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok(n) = sock.recv(&mut buf) {
                    if String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .any(|l| l == "WATCHDOG=1")
                    {
                        pings.lock().push(Instant::now());
                    }
                }
            }
        })
    };

    // Killed if an assertion below panics, before the directory it writes
    // into is removed, rather than left running.
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    // Its output, printed if anything below panics: declared before `child`,
    // so it is read once the daemon is dead.
    let log = DaemonLog::new(p);
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .arg("--config")
            .arg(&cfg)
            .env("NOTIFY_SOCKET", &sock_path)
            .env("WATCHDOG_USEC", WATCHDOG_USEC.to_string())
            .env_remove("WATCHDOG_PID")
            // One runtime worker, as tokio gives a pod limited to one CPU: a
            // scan run on the runtime then stalls every request, where on a
            // worker per core here the others would answer for it.
            .env("TOKIO_WORKER_THREADS", "1")
            .stdout(log.stdio())
            .stderr(log.stdio())
            .spawn()
            .expect("spawn daemon"),
    );
    // A longer boot deadline than the other tests': this one boots while the
    // rest of Layer 3 starts its own daemons and libtorrent sessions on the
    // same runner, and 30s once proved too little on CI (issue #359).
    wait_healthy_within(addr, Duration::from_secs(120));

    // The library alone, so the index the second scan replaces holds it.
    let (code, body) = http_within(addr, "POST", "/v1/pool/scan", Duration::from_secs(600));
    assert_eq!(code, 200, "{body}");
    assert!(body.contains(&format!("\"torrents\":{LIBRARY}")), "{body}");

    // A million files, a thousand to a directory.
    for i in 0..files {
        let dir = root.join(format!("d{:04}", i / 1000));
        if i % 1000 == 0 {
            std::fs::create_dir_all(&dir).unwrap();
        }
        std::fs::File::create(dir.join(format!("f{i}"))).unwrap();
    }

    // One sample: `/healthz` answers 200, then the next page of the library
    // is read, and how long it took is returned.
    let host = HostProbe::new(p, child.0.id());
    let mut cursor: Option<String> = None;
    let mut read_page = |when: &str| -> PageTime {
        // A generous read timeout, so a slow answer fails on its measured
        // latency rather than on a socket error, even one that waits for a
        // scan slowed by the host.
        const PATIENCE: Duration = Duration::from_secs(3600);
        let (code, body) = http_within(addr, "GET", "/healthz", PATIENCE);
        assert_eq!(code, 200, "/healthz {when}: {body}");

        let path = match &cursor {
            Some(c) => format!("/v1/pool/torrents?limit=100&cursor={c}"),
            None => "/v1/pool/torrents?limit=100".to_owned(),
        };
        let ((code, body), took) = host.watch(|| http_within(addr, "GET", &path, PATIENCE));
        assert_eq!(code, 200, "{path} {when}: {body}");
        let page: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["items"].as_array().map(Vec::len), Some(100), "{body}");
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        took
    };

    // The same pages, read the same way, by the same daemon on the same host
    // with no scan running: what a page costs here and now, whatever else
    // the host is doing.
    //
    // One page first, uncounted: writing a million files is itself what
    // evicts an idle daemon's memory on a small host, and the page that reads
    // it all back would set the budget for every other.
    read_page("before the scan");
    let quiet: Vec<PageTime> = (0..BASELINE_PAGES)
        .map(|_| {
            let took = read_page("before the scan");
            std::thread::sleep(PACE);
            took
        })
        .collect();
    let quiet_slowest = quiet.iter().map(PageTime::own).max().unwrap_or_default();
    let budget = PAGE_BUDGET.max(quiet_slowest * STALL_FACTOR);

    let scan = {
        let addr = addr.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            let r = http_within(&addr, "POST", "/v1/pool/scan", Duration::from_secs(3600));
            (r, started.elapsed())
        })
    };

    let mut during = Vec::new();
    let started = Instant::now();
    while !scan.is_finished() {
        let page = read_page("during the scan");
        let own = page.own();
        assert!(
            own < budget,
            "a page took {own:?} during the scan beyond what the host held it up for \
             ({page}), over its budget of {budget:?}: \
             {STALL_FACTOR} times the slowest of {BASELINE_PAGES} pages read before the scan \
             ({quiet_slowest:?}, median {:?}), or {PAGE_BUDGET:?} where that is less",
            median(&quiet),
        );
        during.push(page);
        std::thread::sleep(PACE);
    }
    let ((code, body), took) = scan.join().unwrap();
    assert_eq!(code, 200, "{body}");
    assert!(body.contains(&format!("\"files\":{files}")), "{body}");
    let samples = during.len();
    assert!(
        samples >= 4,
        "the scan ended after {took:?}, too soon to have been observed ({samples} samples)",
    );

    let slowest = during
        .iter()
        .copied()
        .max_by_key(|page| page.took)
        .unwrap_or_default();

    // The watchdog kept being pinged throughout: no gap between pings across
    // the scan is longer than the interval systemd would kill the unit at.
    let pings = pings.lock().clone();
    let pinged: Vec<Instant> = pings
        .iter()
        .copied()
        .filter(|t| *t >= started && *t <= started + took)
        .collect();
    // No count of pings is asked for besides. Gaps this short already mean a
    // ping for every whole `WATCHDOG_USEC` of the scan, and a scan shorter
    // than that may rightly meet one or none.
    let mut edges = vec![started];
    edges.extend(&pinged);
    edges.push(started + took);
    let widest = edges
        .windows(2)
        .map(|w| w[1] - w[0])
        .max()
        .unwrap_or_default();
    assert!(
        widest < Duration::from_micros(WATCHDOG_USEC),
        "the watchdog went {widest:?} without a ping during the scan",
    );
    eprintln!(
        "{files} files scanned in {took:?}; {samples} pages during it, median {:?}, slowest \
         {:?}, budget {budget:?}; {BASELINE_PAGES} pages before it, median {:?}, slowest \
         {quiet_slowest:?}; {} pings; longest page during it {slowest}",
        median(&during),
        during.iter().map(PageTime::own).max().unwrap_or_default(),
        median(&quiet),
        pinged.len(),
    );

    sigterm(&child.0);
    assert_exits_zero(&mut child.0, Duration::from_secs(60));
    listening.store(false, std::sync::atomic::Ordering::Relaxed);
    listener.join().unwrap();
}

/// Issue #432: a bulk adopt of ten thousand torrents never has more than
/// `[pool] max_concurrent_verify` of them verifying at once. `GET /v1/pool`
/// is sampled from when the adopt request is sent, through the request
/// adding every torrent, until the queue drains or fifteen seconds of
/// verification have been watched after it answered: `verify_in_flight`
/// never exceeds the limit, the queue never holds more than was adopted, and
/// checks keep completing.
///
/// `TORRENTD_SCALE_ADOPT` sets the torrent count; ten thousand when unset.
/// At ten thousand the test takes minutes in a debug build, nearly all of it
/// the adopt request itself.
#[test]
#[ignore = "spawns the real daemon + libtorrent and adopts ten thousand torrents; run with --ignored"]
fn a_bulk_adopt_verifies_at_most_the_verify_limit_at_once() {
    use sha1::Digest;

    const LIMIT: u64 = 4;
    const WATCH: Duration = Duration::from_secs(15);
    let count: u64 = std::env::var("TORRENTD_SCALE_ADOPT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    let root = p.join("pool");
    let library = p.join("library");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&library).unwrap();
    // One one-byte payload file per torrent, and a `.torrent` whose piece
    // hash it matches, so every verification passes.
    let piece = sha1::Sha1::digest(b"x");
    for i in 0..count {
        let name = format!("p{i}");
        std::fs::write(root.join(&name), b"x").unwrap();
        let mut t = format!(
            "d4:infod6:lengthi1e4:name{}:{name}12:piece lengthi16384e6:pieces20:",
            name.len()
        )
        .into_bytes();
        t.extend_from_slice(&piece);
        t.extend_from_slice(b"ee");
        std::fs::write(library.join(format!("{name}.torrent")), t).unwrap();
    }

    let addr = &free_http();
    let cfg = write_config(p, free_port(), addr);
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[pool]\nroots = [\"{}\"]\nlibrary_dir = \"{}\"\nmax_concurrent_verify = {LIMIT}\n",
        root.display(),
        library.display()
    ));
    std::fs::write(&cfg, text).unwrap();

    // Killed if an assertion below panics, rather than left running.
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let log = DaemonLog::new(p);
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .arg("--config")
            .arg(&cfg)
            .stdout(log.stdio())
            .stderr(log.stdio())
            .spawn()
            .expect("spawn daemon"),
    );
    wait_healthy_within(addr, Duration::from_secs(120));

    let (code, body) = http_within(addr, "POST", "/v1/pool/scan", Duration::from_secs(600));
    assert_eq!(code, 200, "{body}");
    let scan: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(scan["torrents"], count, "{body}");
    assert_eq!(scan["matched"], count, "{body}");
    let (code, body) = http(addr, "GET", "/v1/pool", None);
    assert_eq!(code, 200, "{body}");
    let pool: serde_json::Value = serde_json::from_str(&body).unwrap();
    let root_id = pool["roots"][0]["root_id"].as_i64().unwrap();

    let adopt = {
        let addr = addr.clone();
        let req = format!(
            "{{\"profile_id\":\"{PROFILE}\",\"selector\":{{\"kind\":\"subtree\",\
             \"root_id\":{root_id},\"path\":\"\"}}}}"
        );
        std::thread::spawn(move || {
            http_body_within(
                &addr,
                "POST",
                "/v1/pool/adoptions",
                &req,
                Duration::from_secs(1800),
            )
        })
    };

    let mut samples = 0u64;
    let mut widest = 0u64;
    let mut adopted: Option<Instant> = None;
    // Fewest torrents seen waiting or verifying since the adopt answered.
    let mut least_left = count;
    loop {
        let (code, body) = http(addr, "GET", "/v1/pool", None);
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let in_flight = v["verify_in_flight"].as_u64().unwrap();
        let depth = v["verify_queue_depth"].as_u64().unwrap();
        assert!(
            in_flight <= LIMIT,
            "{in_flight} verifying at once, over max_concurrent_verify = {LIMIT}: {body}",
        );
        assert!(
            depth + in_flight <= count,
            "{depth} waiting and {in_flight} verifying, of {count} adopted: {body}",
        );
        widest = widest.max(in_flight);
        samples += 1;
        if adopted.is_none() && adopt.is_finished() {
            adopted = Some(Instant::now());
        }
        if let Some(at) = adopted {
            least_left = least_left.min(depth + in_flight);
            if depth + in_flight == 0 || at.elapsed() >= WATCH {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let (code, body) = adopt.join().unwrap();
    assert_eq!(code, 200, "{body}");
    let result: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        result["queued_for_verification"].as_array().map(Vec::len),
        Some(count as usize),
        "every torrent goes down the verify path: {}",
        &body[..body.len().min(500)],
    );
    // The bound was met under load, not merely never approached: the queue
    // filled every slot, and enough checks finished for several rounds of
    // admission to have been watched.
    assert_eq!(widest, LIMIT.min(count), "never saw every slot in use");
    let done = count - least_left;
    assert!(
        done >= (3 * LIMIT).min(count),
        "only {done} of {count} verifications finished in {WATCH:?}",
    );
    eprintln!("{count} adopted; {samples} samples, at most {widest} verifying; {done} verified");

    sigterm(&child.0);
    assert_exits_zero(&mut child.0, Duration::from_secs(120));
}

/// Issue #108's acceptance: a torrent the pool adopts keeps its metadata
/// across a restart.
///
/// The resume scan attaches metadata from the torrent store alone, and
/// adoption never wrote there, so an adopted torrent came back with none —
/// and on a private profile never seeded again. The adoption now writes its
/// `.torrent` to the store; and a torrent adopted before it did, with no
/// `.torrent` in the store, is re-attached from the library's copy, which
/// the boot writes back.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn an_adopted_torrent_keeps_its_metadata_across_a_restart() {
    use sha1::Digest;

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    let root = p.join("pool");
    let library = p.join("library");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&library).unwrap();
    // A one-byte payload and a `.torrent` whose piece hash it matches, so the
    // verify the adoption runs passes.
    std::fs::write(root.join("a"), b"x").unwrap();
    let mut torrent = b"d4:infod6:lengthi1e4:name1:a12:piece lengthi16384e6:pieces20:".to_vec();
    torrent.extend_from_slice(&sha1::Sha1::digest(b"x"));
    torrent.extend_from_slice(b"ee");
    std::fs::write(library.join("t.torrent"), &torrent).unwrap();
    let ih = libtorrent_safe::info_hash_from_torrent(&torrent)
        .unwrap()
        .to_hex();

    let addr = &free_http();
    let cfg = write_config(p, free_port(), addr);
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[pool]\nroots = [\"{}\"]\nlibrary_dir = \"{}\"\n",
        root.display(),
        library.display()
    ));
    std::fs::write(&cfg, text).unwrap();
    let stored = p
        .join("torrents")
        .join(PROFILE)
        .join(format!("{ih}.torrent"));
    // Killed if an assertion below panics, rather than left running with the
    // test harness's output pipes open.
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let spawn = || {
        let child = KillOnDrop(
            Command::new(env!("CARGO_BIN_EXE_torrentd"))
                .arg("--config")
                .arg(&cfg)
                .spawn()
                .expect("spawn daemon"),
        );
        wait_healthy(addr);
        child
    };
    let stop = |mut child: KillOnDrop| {
        sigterm(&child.0);
        assert_exits_zero(&mut child.0, Duration::from_secs(30));
    };

    let child = spawn();
    let (code, body) = http(addr, "POST", "/v1/pool/scan", None);
    assert_eq!(code, 200, "{body}");
    let (code, body) = http(
        addr,
        "POST",
        "/v1/pool/adoptions",
        Some(&format!(
            "{{\"profile_id\":\"{PROFILE}\",\"selector\":{{\"kind\":\"infohashes\",\
             \"infohashes\":[\"{ih}\"]}}}}"
        )),
    );
    assert_eq!(code, 200, "{body}");
    assert!(body.contains(&ih), "{body}");
    // The verify queue admits it within a tick or two.
    assert_eq!(
        session_name(addr, &ih, Duration::from_secs(30)).as_deref(),
        Some("a"),
        "the adopted torrent never loaded",
    );
    // The verify queue writes the `.torrent` once the session holds the
    // torrent, so the session can report it a moment before the write lands.
    assert_eq!(
        read_within(&stored, Duration::from_secs(10)).as_deref(),
        Some(torrent.as_slice()),
        "the adoption did not write its .torrent to the torrent store",
    );
    stop(child);

    // Restarted, it loads from its resume data with its metadata.
    let child = spawn();
    assert_eq!(
        session_name(addr, &ih, Duration::from_secs(10)).as_deref(),
        Some("a"),
        "the adopted torrent came back from a restart without its metadata",
    );
    stop(child);

    // Adopted before the store was written to: no `.torrent` there. The boot
    // takes the library's, and keeps it.
    std::fs::remove_file(&stored).unwrap();
    let child = spawn();
    assert_eq!(
        session_name(addr, &ih, Duration::from_secs(10)).as_deref(),
        Some("a"),
        "the resume scan did not fall back to the pool library's .torrent",
    );
    assert_eq!(
        std::fs::read(&stored).ok().as_deref(),
        Some(torrent.as_slice()),
        "the boot did not write the library's .torrent back to the store",
    );
    stop(child);
}

/// Issue #215's acceptance: a `.torrent` added over the API, or found in the
/// profile's `torrent_dir` at boot, is hash-checked before it seeds.
///
/// Both paths used to add in libtorrent's seed mode, which assumes every
/// piece is correct and checks no more than file sizes, so a torrent whose
/// payload was the right length but not yet written reported `seeding` and
/// announced itself complete until a peer's request failed a piece. Here a
/// complete payload still reaches `seeding`; an absent, a truncated and an
/// unwritten one over the API, and an unwritten one from the torrent-dir
/// scan, settle `incomplete` and are never `seeding`.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn an_add_whose_payload_is_absent_or_wrong_is_never_reported_seeding() {
    use base64::Engine as _;
    use sha1::Digest;

    // A one-file, one-piece `.torrent` named `name` over `payload`.
    let torrent = |name: &str, payload: &[u8]| {
        let mut t = format!(
            "d4:infod6:lengthi{}e4:name{}:{name}12:piece lengthi16384e6:pieces20:",
            payload.len(),
            name.len()
        )
        .into_bytes();
        t.extend_from_slice(&sha1::Sha1::digest(payload));
        t.extend_from_slice(b"ee");
        t
    };
    let hex = |t: &[u8]| libtorrent_safe::info_hash_from_torrent(t).unwrap().to_hex();

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    let addr = &free_http();
    let cfg = write_config(p, free_port(), addr);
    let data = p.join("data");
    let complete = torrent("complete", b"xy");
    std::fs::write(data.join("complete"), b"xy").unwrap();
    let absent = torrent("absent", b"xy");
    let truncated = torrent("truncated", b"xy");
    std::fs::write(data.join("truncated"), b"x").unwrap();
    // Full length, wrong bytes: a copy still in flight into a preallocated
    // file. A size check passes it, and only hashing finds it out.
    let unwritten = torrent("unwritten", b"xy");
    std::fs::write(data.join("unwritten"), [0u8; 2]).unwrap();
    let dir_unwritten = torrent("dir_unwritten", b"xy");
    std::fs::write(data.join("dir_unwritten"), [0u8; 2]).unwrap();
    let torrents = p.join("torrents").join(PROFILE);
    std::fs::create_dir_all(&torrents).unwrap();
    std::fs::write(
        torrents.join(format!("{}.torrent", hex(&dir_unwritten))),
        &dir_unwritten,
    )
    .unwrap();

    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .arg("--config")
            .arg(&cfg)
            .spawn()
            .expect("spawn daemon"),
    );
    wait_healthy(addr);

    for t in [&complete, &absent, &truncated, &unwritten] {
        let (code, body) = http(
            addr,
            "POST",
            "/v1/torrents",
            Some(&format!(
                "{{\"profile_id\":\"{PROFILE}\",\"source\":{{\"kind\":\"metainfo\",\
                 \"data\":\"{}\"}}}}",
                base64::engine::general_purpose::STANDARD.encode(t),
            )),
        );
        assert_eq!(code, 201, "{body}");
    }

    let unverifiable = [
        ("absent", hex(&absent)),
        ("truncated", hex(&truncated)),
        ("unwritten", hex(&unwritten)),
        ("dir_unwritten", hex(&dir_unwritten)),
    ];
    let complete = hex(&complete);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let mut settled = torrent_phase(addr, &complete).as_deref() == Some("seeding");
        for (name, ih) in &unverifiable {
            let phase = torrent_phase(addr, ih);
            assert_ne!(
                phase.as_deref(),
                Some("seeding"),
                "{name}: reported seeding with its payload unverifiable",
            );
            settled &= phase.as_deref() == Some("incomplete");
        }
        if settled {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "not settled within 60s: complete {:?}, {:?}",
            torrent_phase(addr, &complete),
            unverifiable
                .iter()
                .map(|(name, ih)| (name, torrent_phase(addr, ih)))
                .collect::<Vec<_>>(),
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    sigterm(&child.0);
    assert_exits_zero(&mut child.0, Duration::from_secs(30));
}

/// Issue #187's acceptance: a restart while an adoption is still hashing
/// records the verdict the boot's check reaches, as the adoption would have
/// without the restart.
///
/// An 8 GiB sparse payload with one wrong byte in its last piece is adopted
/// without resume data, so the verify queue hashes it. One graceful SIGTERM
/// lands while it is still `checking`. The worker used to forget the
/// adoption's persisted queue entry once the session held the torrent, and
/// the boot forgot every entry a scan loaded, so after the restart nothing
/// waited for the check: the torrent came back `incomplete`, unpaused and
/// announcing, and the pool index said `matched`. It has to end `paused` and
/// `drifted`.
#[test]
#[ignore = "spawns the real daemon + libtorrent and hashes 8 GiB; run with --ignored"]
fn a_restart_while_an_adoption_hashes_still_records_its_verdict() {
    restart_mid_verification(Stop::Term, Interrupt::WhileChecking);
}

/// [`a_restart_while_an_adoption_hashes_still_records_its_verdict`] with
/// the daemon killed rather than stopped: no drain, no resume save, no
/// shutdown of the verify queue. The adoption's queue entry is all the next
/// boot has to go on, and it must still hash the payload and record the
/// verdict.
#[test]
#[ignore = "spawns the real daemon + libtorrent and hashes 8 GiB; run with --ignored"]
fn a_sigkill_while_an_adoption_hashes_still_records_its_verdict() {
    restart_mid_verification(Stop::Kill, Interrupt::WhileChecking);
}

/// A SIGKILL straight after the adoption is answered
/// `queued_for_verification`, while the verify queue is admitting it: the
/// persisted queue entry is requeued at the next boot, and the payload is
/// hashed and its verdict recorded as if nothing had happened.
#[test]
#[ignore = "spawns the real daemon + libtorrent and hashes 8 GiB; run with --ignored"]
fn a_sigkill_during_verify_admission_requeues_the_adoption() {
    restart_mid_verification(Stop::Kill, Interrupt::AtAdmission);
}

/// How a test ends a daemon it restarts.
#[derive(Clone, Copy, Debug)]
enum Stop {
    /// SIGTERM, and a clean exit within the bound.
    Term,
    /// SIGKILL: nothing after it runs.
    Kill,
}

/// Where [`restart_mid_verification`] interrupts the adoption.
#[derive(Clone, Copy, Debug)]
enum Interrupt {
    /// As soon as the adoption is answered, before or while the verify queue
    /// admits it.
    AtAdmission,
    /// Once libtorrent reports it `checking`.
    WhileChecking,
}

/// Adopt an 8 GiB payload with one wrong byte, stop the daemon at `at` by
/// `stop`, and boot it again: the torrent has to end `paused` and the index
/// `drifted`, whatever the stop interrupted.
fn restart_mid_verification(stop: Stop, at: Interrupt) {
    use sha1::Digest;

    const PIECE: u64 = 16 << 20;
    const SIZE: u64 = 8 << 30;
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    let root = p.join("pool");
    let library = p.join("library");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&library).unwrap();
    // Sparse, so it costs no disk: every byte reads as zero but the last.
    let payload = std::fs::File::create(root.join("big")).unwrap();
    payload.set_len(SIZE).unwrap();
    {
        use std::os::unix::fs::FileExt;
        payload.write_at(&[1], SIZE - 1).unwrap();
    }
    drop(payload);
    // Every piece's hash is the all-zero piece's, so the last one fails.
    let zero = sha1::Sha1::digest(vec![0u8; PIECE as usize]);
    let mut torrent = format!(
        "d4:infod6:lengthi{SIZE}e4:name3:big12:piece lengthi{PIECE}e6:pieces{}:",
        SIZE / PIECE * 20
    )
    .into_bytes();
    for _ in 0..SIZE / PIECE {
        torrent.extend_from_slice(&zero);
    }
    torrent.extend_from_slice(b"ee");
    std::fs::write(library.join("t.torrent"), &torrent).unwrap();
    let ih = libtorrent_safe::info_hash_from_torrent(&torrent)
        .unwrap()
        .to_hex();

    let addr = &free_http();
    let cfg = write_config(p, free_port(), addr);
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[pool]\nroots = [\"{}\"]\nlibrary_dir = \"{}\"\n",
        root.display(),
        library.display()
    ));
    std::fs::write(&cfg, text).unwrap();
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let spawn = || {
        let child = KillOnDrop(
            Command::new(env!("CARGO_BIN_EXE_torrentd"))
                .arg("--config")
                .arg(&cfg)
                .spawn()
                .expect("spawn daemon"),
        );
        wait_healthy(addr);
        child
    };

    let mut child = spawn();
    let (code, body) = http(addr, "POST", "/v1/pool/scan", None);
    assert_eq!(code, 200, "{body}");
    let (code, body) = http(
        addr,
        "POST",
        "/v1/pool/adoptions",
        Some(&format!(
            "{{\"profile_id\":\"{PROFILE}\",\"selector\":{{\"kind\":\"infohashes\",\
             \"infohashes\":[\"{ih}\"]}}}}"
        )),
    );
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("queued_for_verification"), "{body}");
    if let Interrupt::WhileChecking = at {
        // The verify queue admits it within a tick or two, and 8 GiB takes
        // libtorrent a good while longer than that to hash.
        let deadline = Instant::now() + Duration::from_secs(30);
        while torrent_phase(addr, &ih).as_deref() != Some("checking") {
            assert!(
                Instant::now() < deadline,
                "the adoption never started hashing: {:?}",
                torrent_phase(addr, &ih),
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    match stop {
        Stop::Term => {
            sigterm(&child.0);
            assert_exits_zero(&mut child.0, Duration::from_secs(60));
        }
        Stop::Kill => {
            child.0.kill().unwrap();
            child.0.wait().unwrap();
        }
    }

    let _child = spawn();
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let phase = torrent_phase(addr, &ih);
        let state = pool_state(addr, &ih);
        if phase.as_deref() == Some("paused") && state.as_deref() == Some("drifted") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "after a {stop:?} {at:?} the failed payload was left {phase:?} and \
             indexed {state:?}, not paused and drifted",
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Issue #828: a download with every file at its full size and half its bytes
/// not there is in no pool operation, before a SIGKILL and after the boot that
/// goes on with it, whether the pool holds a hard link of its file or a
/// cross-seed over one. Once it completes it goes into the library by the
/// route `docs/operations.md` gives, and an adopted torrent whose payload then
/// fails its hash is paused and never becomes a download again.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_download_stays_out_of_the_pool_across_a_sigkill_and_enters_it_complete() {
    use sha1::Digest;

    const PIECE: usize = 16384;
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    // Apart from the state directory, which the config is held to.
    let disk = tempfile::tempdir_in(p.parent().unwrap()).unwrap();
    let downloads = disk.path();
    let (root, library) = (p.join("pool"), p.join("library"));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&library).unwrap();
    let whole = [vec![1u8; PIECE], vec![2u8; PIECE]].concat();
    let half = [vec![1u8; PIECE], vec![0u8; PIECE]].concat();
    // `source` alone sets the two torrents' info-hashes apart.
    let torrent = |source: &str| {
        let mut t = format!(
            "d4:infod6:lengthi{}e4:name4:film12:piece lengthi{PIECE}e6:pieces40:",
            whole.len()
        )
        .into_bytes();
        for piece in whole.chunks(PIECE) {
            t.extend_from_slice(&sha1::Sha1::digest(piece));
        }
        t.extend_from_slice(format!("6:source{}:{source}ee", source.len()).as_bytes());
        let ih = libtorrent_safe::info_hash_from_torrent(&t).unwrap();
        (t, ih.to_hex())
    };
    let (own, ih) = torrent("a");
    let (cross, cross_ih) = torrent("bb");
    std::fs::write(library.join("own.torrent"), &own).unwrap();
    std::fs::write(library.join("cross.torrent"), &cross).unwrap();
    let film = downloads.join("film");
    std::fs::write(&film, &half).unwrap();
    std::fs::write(downloads.join(".torrentd-download-dir"), b"").unwrap();
    std::fs::hard_link(&film, root.join("film")).unwrap();

    let addr = &free_http();
    let cfg = write_config(p, free_port(), addr);
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "download_dir = \"{}\"\ndownload_free_space_reserve = 0\n\
         \n[pool]\nroots = [\"{}\"]\nlibrary_dir = \"{}\"\nallow_mutations = true\n",
        downloads.display(),
        root.display(),
        library.display()
    ));
    std::fs::write(&cfg, text).unwrap();
    let torrents = p.join("torrents").join(PROFILE);
    std::fs::create_dir_all(&torrents).unwrap();
    let record = torrents.join(format!("{ih}.download"));
    let save_path = downloads.display().to_string();
    std::fs::write(torrents.join(format!("{ih}.torrent")), &own).unwrap();
    std::fs::write(torrents.join(format!("{ih}.save_path")), save_path).unwrap();
    std::fs::write(&record, b"").unwrap();

    let log = DaemonLog::new(p);
    let spawn = || {
        let daemon = Running(
            Command::new(env!("CARGO_BIN_EXE_torrentd"))
                .arg("--config")
                .arg(&cfg)
                .stdout(log.stdio())
                .stderr(log.stdio())
                .spawn()
                .expect("spawn daemon"),
        );
        wait_healthy(addr);
        daemon
    };
    let post = |path: &str, body: serde_json::Value| -> (u16, serde_json::Value) {
        let body = (!body.is_null()).then(|| body.to_string());
        let (code, body) = http(addr, "POST", path, body.as_deref());
        (code, serde_json::from_str(&body).unwrap_or_default())
    };
    let scan = || assert_eq!(post("/v1/pool/scan", serde_json::Value::Null).0, 200);
    let adopt = |ihs: &[&str]| {
        let selector = serde_json::json!({"kind": "infohashes", "infohashes": ihs});
        let (code, r) = post(
            "/v1/pool/adoptions",
            serde_json::json!({"profile_id": PROFILE, "selector": selector}),
        );
        assert_eq!(code, 200, "{r}");
        r
    };
    let left_alone = || {
        // Its first check over: half of it is there.
        poll("the download's check", Duration::from_secs(30), || {
            let phase = torrent_phase(addr, &ih)?;
            (phase != "checking" && phase != "idle").then_some(())
        });
        scan();
        for ih in [&ih, &cross_ih] {
            assert_eq!(pool_state(addr, ih).as_deref(), Some("missing"), "{ih}");
        }
        let r = adopt(&[&ih, &cross_ih]);
        assert_eq!(r["refused"].as_array().unwrap().len(), 2, "{r}");
        let orphans = serde_json::json!({"kind": "delete_orphans", "root_id": 1, "prefix": ""});
        let (code, r) = post("/v1/pool/plans", orphans);
        assert_eq!(code, 409, "{r}");
        let (_, r) = post(
            "/v1/pool/verifications",
            serde_json::json!({"infohashes": [ih]}),
        );
        assert_eq!(r["skipped"][0]["reason"], "still downloading", "{r}");
        let (code, r) = post("/v1/pool/drift-check", serde_json::Value::Null);
        assert_eq!(code, 200, "{r}");
        assert!(!r.to_string().contains(&cross_ih), "{r}");
        let phase = torrent_phase(addr, &ih);
        assert!(!matches!(phase.as_deref(), Some("paused" | "seeding")));
        assert!(record.exists(), "still a download");
        assert_eq!(std::fs::read(root.join("film")).unwrap(), half);
    };

    let mut daemon = spawn();
    left_alone();
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();
    let daemon = spawn();
    left_alone();

    // The rest arrives, written in place as libtorrent writes it.
    {
        use std::os::unix::fs::FileExt;
        let f = std::fs::File::options().write(true).open(&film).unwrap();
        f.write_all_at(&whole[PIECE..], PIECE as u64).unwrap();
    }
    let recheck = format!("/v1/torrents/{ih}/recheck");
    assert!(post(&recheck, serde_json::Value::Null).0 < 300);
    poll("the download to complete", Duration::from_secs(60), || {
        (!record.exists() && torrent_phase(addr, &ih)? == "seeding").then_some(())
    });

    // Into the library: out of its session, then scanned and adopted.
    let (code, body) = http(addr, "DELETE", &format!("/v1/torrents/{ih}"), None);
    assert!(code < 300, "{code}: {body}");
    poll("the torrent to leave", Duration::from_secs(30), || {
        torrent_phase(addr, &ih).is_none().then_some(())
    });
    assert!(film.exists(), "the payload stays");
    scan();
    assert_eq!(pool_state(addr, &ih).as_deref(), Some("shared"));
    let r = adopt(&[&ih]);
    assert_eq!(r["queued_for_verification"].as_array().unwrap().len(), 1);
    poll("the adoption to seed", Duration::from_secs(60), || {
        (torrent_phase(addr, &ih)? == "seeding").then_some(())
    });
    std::fs::remove_file(&film).unwrap();

    // Bytes lost since: the re-hash fails. The adopted torrent is paused, and
    // resumed it stays short of them, with no record to download it by.
    std::fs::write(root.join("film"), &half).unwrap();
    let body = serde_json::json!({"infohashes": [ih]});
    assert_eq!(post("/v1/pool/verifications", body).0, 202);
    poll("the failed re-hash", Duration::from_secs(60), || {
        let paused = torrent_phase(addr, &ih)? == "paused";
        (paused && pool_state(addr, &ih)? == "drifted").then_some(())
    });
    let resume = format!("/v1/torrents/{ih}/resume");
    assert!(post(&resume, serde_json::Value::Null).0 < 300);
    poll("the resume", Duration::from_secs(30), || {
        (torrent_phase(addr, &ih)? == "incomplete").then_some(())
    });
    assert!(!record.exists());
    daemon.stop();
    assert_eq!(std::fs::read(root.join("film")).unwrap(), half);
}

/// Issue #192's acceptance: `delete_files` refuses a payload another loaded
/// torrent has files at, however that torrent was added.
///
/// T1 is adopted from the pool into one profile, so the index records it
/// claiming the file. T2 — the same file, another infohash, as a cross-seed
/// tool would add it — goes through `POST /v1/torrents` into a second
/// profile with a `save_path` over the same directory, and claims nothing.
/// The co-claimant check reads the index alone, so it used to find nobody
/// sharing T1's payload and move the file T2 was serving into the trash.
/// The delete has to be refused, and the file left where T2 reads it; once
/// T2 is gone, the same delete goes through.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn delete_files_refuses_a_payload_a_torrent_added_over_it_still_serves() {
    use base64::Engine as _;
    use sha1::Digest;

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    let root = p.join("pool");
    let library = p.join("library");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&library).unwrap();
    let file = root.join("a");
    std::fs::write(&file, b"x").unwrap();
    // One file, `a`, whose piece hash the payload matches. T2 differs only by
    // a `source` key in its info dict, which changes the infohash and
    // nothing about the files.
    let torrent = |source: &str| {
        let mut t = b"d4:infod6:lengthi1e4:name1:a12:piece lengthi16384e6:pieces20:".to_vec();
        t.extend_from_slice(&sha1::Sha1::digest(b"x"));
        if !source.is_empty() {
            t.extend_from_slice(format!("6:source{}:{source}", source.len()).as_bytes());
        }
        t.extend_from_slice(b"ee");
        t
    };
    let (t1, t2) = (torrent(""), torrent("cross-seed"));
    std::fs::write(library.join("t1.torrent"), &t1).unwrap();
    let hex = |t: &[u8]| libtorrent_safe::info_hash_from_torrent(t).unwrap().to_hex();
    let (ih1, ih2) = (hex(&t1), hex(&t2));
    assert_ne!(ih1, ih2);

    let addr = &free_http();
    let cfg = write_config(p, free_port(), addr);
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[[profile]]\nid = \"cross\"\nnetwork = \"host\"\n\
         listen_interfaces = \"127.0.0.1:{}\"\n\
         \n[pool]\nroots = [\"{}\"]\nlibrary_dir = \"{}\"\nallow_mutations = true\n",
        free_port(),
        root.display(),
        library.display()
    ));
    std::fs::write(&cfg, text).unwrap();
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .arg("--config")
            .arg(&cfg)
            .spawn()
            .expect("spawn daemon"),
    );
    wait_healthy(addr);

    let (code, body) = http(addr, "POST", "/v1/pool/scan", None);
    assert_eq!(code, 200, "{body}");
    let (code, body) = http(
        addr,
        "POST",
        "/v1/pool/adoptions",
        Some(&format!(
            "{{\"profile_id\":\"{PROFILE}\",\"selector\":{{\"kind\":\"infohashes\",\
             \"infohashes\":[\"{ih1}\"]}}}}"
        )),
    );
    assert_eq!(code, 200, "{body}");
    assert_eq!(
        session_name(addr, &ih1, Duration::from_secs(30)).as_deref(),
        Some("a"),
        "the adopted torrent never loaded",
    );
    let (code, body) = http(
        addr,
        "POST",
        "/v1/torrents",
        Some(&format!(
            "{{\"profile_id\":\"cross\",\"save_path\":\"{}\",\"source\":{{\"kind\":\
             \"metainfo\",\"data\":\"{}\"}}}}",
            root.display(),
            base64::engine::general_purpose::STANDARD.encode(&t2),
        )),
    );
    assert_eq!(code, 201, "{body}");
    assert_eq!(
        session_name(addr, &ih2, Duration::from_secs(30)).as_deref(),
        Some("a"),
        "the cross-seed never loaded",
    );

    let delete_t1 = format!("/v1/torrents/{ih1}?delete_files=true&confirm={ih1}");
    let (code, body) = http(addr, "DELETE", &delete_t1, None);
    assert_eq!(code, 409, "{body}");
    assert!(body.contains("payload-shared"), "{body}");
    assert!(
        body.contains(&ih2),
        "the refusal names the cross-seed: {body}"
    );
    assert_eq!(
        std::fs::read(&file).unwrap(),
        b"x",
        "the cross-seed's file left its place"
    );
    assert!(!root.join(".torrentd-trash").exists());
    assert!(torrent_phase(addr, &ih1).is_some(), "T1 left its session");

    // With the cross-seed gone, nothing else serves the file, and the same
    // delete moves it to the trash. Its session settles the removal a moment
    // after the 204, until when the file is still its.
    let (code, body) = http(addr, "DELETE", &format!("/v1/torrents/{ih2}"), None);
    assert_eq!(code, 204, "{body}");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (code, body) = http(addr, "DELETE", &delete_t1, None);
        if code == 204 {
            break;
        }
        assert!(
            code == 409 && Instant::now() < deadline,
            "the delete with the cross-seed gone: {code} {body}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(!file.exists(), "the payload was not moved to the trash");

    sigterm(&child.0);
    assert_exits_zero(&mut child.0, Duration::from_secs(30));
}

/// Issue #199's acceptance: a rescan never relabels an adopted torrent a
/// session still holds, whatever its payload reads as.
///
/// A root unmounted for maintenance used to commit an empty index for it, so
/// the rescan turned every adopted torrent on it `missing` while its session
/// went on seeding, and the rescan after the remount `matched`: the index
/// offered them all for adoption again. Removed, the root keeps its previous
/// index; with the root present but the payload gone, the matcher keeps the
/// verdict of a torrent a session holds. Back in place, it is still adopted.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_rescan_with_the_root_or_payload_gone_keeps_a_loaded_torrent_adopted() {
    use sha1::Digest;

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    let root = p.join("pool");
    let away = p.join("pool-unmounted");
    let library = p.join("library");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&library).unwrap();
    std::fs::write(root.join("a"), b"x").unwrap();
    let mut torrent = b"d4:infod6:lengthi1e4:name1:a12:piece lengthi16384e6:pieces20:".to_vec();
    torrent.extend_from_slice(&sha1::Sha1::digest(b"x"));
    torrent.extend_from_slice(b"ee");
    std::fs::write(library.join("t.torrent"), &torrent).unwrap();
    let ih = libtorrent_safe::info_hash_from_torrent(&torrent)
        .unwrap()
        .to_hex();

    let addr = &free_http();
    let cfg = write_config(p, free_port(), addr);
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[pool]\nroots = [\"{}\"]\nlibrary_dir = \"{}\"\n",
        root.display(),
        library.display()
    ));
    std::fs::write(&cfg, text).unwrap();
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .arg("--config")
            .arg(&cfg)
            .spawn()
            .expect("spawn daemon"),
    );
    wait_healthy(addr);

    let scan = || {
        let (code, body) = http(addr, "POST", "/v1/pool/scan", None);
        assert_eq!(code, 200, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()
    };
    scan();
    let (code, body) = http(
        addr,
        "POST",
        "/v1/pool/adoptions",
        Some(&format!(
            "{{\"profile_id\":\"{PROFILE}\",\"selector\":{{\"kind\":\"infohashes\",\
             \"infohashes\":[\"{ih}\"]}}}}"
        )),
    );
    assert_eq!(code, 200, "{body}");
    assert_eq!(
        session_name(addr, &ih, Duration::from_secs(30)).as_deref(),
        Some("a"),
        "the adopted torrent never loaded",
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while pool_state(addr, &ih).as_deref() != Some("adopted") {
        assert!(
            Instant::now() < deadline,
            "the adoption never recorded `adopted`: {:?}",
            pool_state(addr, &ih),
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // The root unmounted: counted as an error, and its previous index kept.
    std::fs::rename(&root, &away).unwrap();
    let summary = scan();
    assert!(summary["errors"].as_u64().unwrap() >= 1, "{summary}");
    assert_eq!(
        pool_state(addr, &ih).as_deref(),
        Some("adopted"),
        "{summary}"
    );

    // The root back without the payload: the index finds nothing, and the
    // session still holds the torrent.
    std::fs::create_dir_all(&root).unwrap();
    let summary = scan();
    assert_eq!(summary["missing"], 1, "{summary}");
    assert_eq!(
        pool_state(addr, &ih).as_deref(),
        Some("adopted"),
        "{summary}"
    );

    // The payload back.
    std::fs::remove_dir(&root).unwrap();
    std::fs::rename(&away, &root).unwrap();
    let summary = scan();
    assert_eq!(summary["matched"], 1, "{summary}");
    assert_eq!(
        pool_state(addr, &ih).as_deref(),
        Some("adopted"),
        "{summary}"
    );

    sigterm(&child.0);
    assert_exits_zero(&mut child.0, Duration::from_secs(30));
}

/// Preloaded into a daemon: appends `fsync PATH` and `remove PATH` to the
/// file `TRACE_LOG` names, as the calls are made. With `TRACE_HOLD` set, the
/// removal of that path happens and then never returns; with `TRACE_FAIL`
/// set, an fsync of a path containing it fails with EIO. With `TRACE_SHRINK`
/// set, that file is cut to `TRACE_SHRINK_TO` bytes as the copy named by
/// `TRACE_SHRINK_ON` is given its size, which is once the source's has been
/// read and before any of it is copied.
const TRACE_C: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void note(const char *what, const char *path) {
    const char *log = getenv("TRACE_LOG");
    char line[8192];
    int n = snprintf(line, sizeof line, "%s %s\n", what, path);
    int fd = log ? open(log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600) : -1;
    if (fd < 0) return;
    if (write(fd, line, n) != n) abort();
    close(fd);
}

int fsync(int fd) {
    int (*real)(int) = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    char link[64], path[4096];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    path[n < 0 ? 0 : n] = 0;
    const char *fail = getenv("TRACE_FAIL");
    if (fail && strstr(path, fail)) { errno = EIO; return -1; }
    int r = real(fd);
    if (r == 0) note("fsync", path);
    return r;
}

static void shrink_on(int fd) {
    const char *on = getenv("TRACE_SHRINK_ON");
    const char *victim = getenv("TRACE_SHRINK");
    const char *to = getenv("TRACE_SHRINK_TO");
    char link[64], path[4096];
    if (!on || !victim || !to) return;
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    path[n < 0 ? 0 : n] = 0;
    if (strcmp(path, on) != 0) return;
    if (truncate(victim, atol(to)) != 0) abort();
    note("shrink", victim);
}

int ftruncate(int fd, off_t len) {
    int (*real)(int, off_t) = (int (*)(int, off_t))dlsym(RTLD_NEXT, "ftruncate");
    shrink_on(fd);
    return real(fd, len);
}

int ftruncate64(int fd, off64_t len) {
    int (*real)(int, off64_t) = (int (*)(int, off64_t))dlsym(RTLD_NEXT, "ftruncate64");
    shrink_on(fd);
    return real(fd, len);
}

int remove(const char *path) {
    int (*real)(const char *) = (int (*)(const char *))dlsym(RTLD_NEXT, "remove");
    note("remove", path);
    int r = real(path);
    const char *hold = getenv("TRACE_HOLD");
    if (hold && strcmp(hold, path) == 0) for (;;) pause();
    return r;
}
"#;

/// A library adopted by a real daemon, with a second root on another
/// filesystem (`/dev/shm`) to relocate a torrent to, and the tracer.
struct CrossDevice {
    tmp: tempfile::TempDir,
    other: tempfile::TempDir,
    addr: String,
    cfg: std::path::PathBuf,
    trace: std::path::PathBuf,
    ih: String,
    data: Vec<u8>,
}

impl CrossDevice {
    fn new() -> Self {
        Self::with_holes(&[])
    }

    /// [`Self::new`], with `holes` of the payload left unwritten.
    fn with_holes(holes: &[std::ops::Range<usize>]) -> Self {
        use std::os::unix::fs::FileExt;
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir_in("/dev/shm").unwrap();
        std::fs::create_dir(other.path().join("root")).unwrap();
        let p = tmp.path();
        let dev = |p: &std::path::Path| std::fs::metadata(p).unwrap().dev();
        assert_ne!(
            dev(p),
            dev(other.path()),
            "TMPDIR must be on another filesystem than /dev/shm"
        );
        std::fs::create_dir_all(p.join("pool/old")).unwrap();
        std::fs::create_dir_all(p.join("library")).unwrap();
        // Over one read buffer of the copy, and not a multiple of it.
        let mut data = support::payload(3, (5 << 20) + 12_345);
        let file = std::fs::File::create(p.join("pool/old/a")).unwrap();
        file.set_len(data.len() as u64).unwrap();
        let mut at = 0;
        for hole in holes {
            file.write_all_at(&data[at..hole.start], at as u64).unwrap();
            data[hole.clone()].fill(0);
            at = hole.end;
        }
        file.write_all_at(&data[at..], at as u64).unwrap();
        file.sync_all().unwrap();
        // What the shim takes for sparse, so the test reaches the copy it names.
        assert_eq!(
            file.metadata().unwrap().blocks() * 512 < data.len() as u64,
            !holes.is_empty(),
            "TMPDIR must be on a filesystem that keeps holes, and only those"
        );
        let torrent = support::single_file_torrent("a", &data, 1 << 18);
        std::fs::write(p.join("library/t.torrent"), &torrent).unwrap();
        let ih = libtorrent_safe::info_hash_from_torrent(&torrent)
            .unwrap()
            .to_hex();

        let addr = free_http();
        let cfg = write_config(p, free_port(), &addr);
        let mut text = std::fs::read_to_string(&cfg).unwrap();
        text.push_str(&format!(
            "\n[pool]\nroots = [\"{}\", \"{}\"]\nlibrary_dir = \"{}\"\nallow_mutations = true\n",
            p.join("pool").display(),
            other.path().join("root").display(),
            p.join("library").display()
        ));
        std::fs::write(&cfg, text).unwrap();

        let trace = p.join("trace.so");
        let source = p.join("trace.c");
        std::fs::write(&source, TRACE_C).unwrap();
        let built = Command::new("cc")
            .args(["-shared", "-fPIC", "-O1", "-o"])
            .arg(&trace)
            .arg(&source)
            .arg("-ldl")
            .status()
            .expect("run cc");
        assert!(built.success(), "cc could not build the tracer");
        Self {
            tmp,
            other,
            addr,
            cfg,
            trace,
            ih,
            data,
        }
    }

    fn src(&self) -> std::path::PathBuf {
        self.tmp.path().join("pool/old/a")
    }

    fn dst(&self) -> std::path::PathBuf {
        self.root().join("new/a")
    }

    /// The root relocated to. The directory above it is the test's own too.
    fn root(&self) -> std::path::PathBuf {
        self.other.path().join("root")
    }

    /// Apply the plan, with `sealed` a directory that can be entered and
    /// written in but not opened to be read while it runs.
    fn apply_with_unreadable(&self, plan_id: i64, sealed: &std::path::Path) -> (u16, String) {
        use std::os::unix::fs::PermissionsExt;
        // Readable again even where the apply panics, or the directory stays.
        struct Unseal<'a>(&'a std::path::Path);
        impl Drop for Unseal<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
            }
        }
        std::fs::set_permissions(sealed, std::fs::Permissions::from_mode(0o300)).unwrap();
        let _unseal = Unseal(sealed);
        assert!(
            std::fs::File::open(sealed).is_err(),
            "this user reads any directory, so the case cannot be built: run the tests as a \
             non-root user"
        );
        self.apply(plan_id)
    }

    /// The move failed, and the source it was to remove is still there.
    fn assert_kept(&self, body: &str) {
        assert!(body.contains("\"status\":\"failed\""), "{body}");
        assert!(self.src().exists(), "{body}");
        let removed = format!("remove {}", self.src().display());
        assert!(!self.trace_lines().contains(&removed), "{body}");
    }

    /// Spawn the daemon under the tracer, with `env` set.
    fn traced(&self, log: &DaemonLog, env: &[(&str, &std::path::Path)]) -> Running {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_torrentd"));
        cmd.arg("--config")
            .arg(&self.cfg)
            .env("LD_PRELOAD", &self.trace)
            .env("TRACE_LOG", self.tmp.path().join("trace.log"))
            .envs(env.iter().copied())
            .stdout(log.stdio())
            .stderr(log.stdio());
        let child = Running(cmd.spawn().expect("spawn daemon"));
        wait_healthy(&self.addr);
        child
    }

    /// Scan, adopt, wait until it seeds, and build the relocate plan.
    fn adopt_and_plan(&self) -> i64 {
        let addr = &self.addr;
        let (code, body) = http(addr, "POST", "/v1/pool/scan", None);
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(
            addr,
            "POST",
            "/v1/pool/adoptions",
            Some(&format!(
                "{{\"profile_id\":\"{PROFILE}\",\"selector\":{{\"kind\":\"infohashes\",\
                 \"infohashes\":[\"{}\"]}}}}",
                self.ih
            )),
        );
        assert_eq!(code, 200, "{body}");
        poll("the adoption to seed", Duration::from_secs(60), || {
            (torrent_phase(addr, &self.ih).as_deref() == Some("seeding")
                && pool_state(addr, &self.ih).as_deref() == Some("adopted"))
            .then_some(())
        });
        let (code, body) = http(addr, "GET", "/v1/pool", None);
        assert_eq!(code, 200, "{body}");
        let pool: serde_json::Value = serde_json::from_str(&body).unwrap();
        let root_id = pool["roots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"].as_str() == self.root().to_str())
            .and_then(|r| r["root_id"].as_i64())
            .unwrap_or_else(|| panic!("no root for /dev/shm: {body}"));
        let (code, body) = http(
            addr,
            "POST",
            "/v1/pool/plans",
            Some(&format!(
                "{{\"kind\":\"relocate\",\"infohash\":\"{}\",\"dest_root_id\":{root_id},\
                 \"dest_rel\":\"new\"}}",
                self.ih
            )),
        );
        assert_eq!(code, 201, "{body}");
        let plan: serde_json::Value = serde_json::from_str(&body).unwrap();
        plan["id"].as_i64().unwrap()
    }

    fn apply(&self, plan_id: i64) -> (u16, String) {
        http_body_within(
            &self.addr,
            "POST",
            &format!("/v1/pool/plans/{plan_id}/apply"),
            "{}",
            Duration::from_secs(120),
        )
    }

    fn trace_lines(&self) -> Vec<String> {
        std::fs::read_to_string(self.tmp.path().join("trace.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// Across filesystems libtorrent copies a file and then removes its source.
/// The copy, and every directory entry that leads to it, is on disk before
/// the source goes, or a power loss between the two leaves neither.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_cross_device_relocate_syncs_the_copy_before_it_removes_the_source() {
    let lib = CrossDevice::new();
    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.traced(&log, &[]);
    let plan_id = lib.adopt_and_plan();
    let (code, body) = lib.apply(plan_id);
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("\"status\":\"applied\""), "{body}");
    assert!(!lib.src().exists());
    assert_eq!(std::fs::read(lib.dst()).unwrap(), lib.data);

    let lines = lib.trace_lines();
    let removed = format!("remove {}", lib.src().display());
    let at = lines
        .iter()
        .position(|l| *l == removed)
        .unwrap_or_else(|| panic!("the source's removal was not traced: {lines:#?}"));
    for path in [
        lib.dst().as_path(),
        lib.dst().parent().unwrap(),
        &lib.root(),
        lib.other.path(),
    ] {
        let synced = format!("fsync {}", path.display());
        assert!(
            lines[..at].contains(&synced),
            "{} was not fsynced before the source was removed: {lines:#?}",
            path.display(),
        );
    }
    child.stop();
}

/// Holes at the start, in the middle and at the end of [`CrossDevice`]'s
/// payload, the data between them off any block boundary.
const HOLES: [std::ops::Range<usize>; 3] = [
    0..(1 << 20) + 77,
    (2 << 20) + 5_001..(3 << 20) + 9,
    (4 << 20) + 333..(5 << 20) + 12_345,
];

/// A sparse source arrives byte for byte, its holes still holes.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_cross_device_relocate_of_a_sparse_file_copies_it_whole() {
    use std::os::unix::fs::MetadataExt;
    let lib = CrossDevice::with_holes(&HOLES);
    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.traced(&log, &[]);
    let plan_id = lib.adopt_and_plan();
    let (code, body) = lib.apply(plan_id);
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("\"status\":\"applied\""), "{body}");
    assert!(!lib.src().exists());
    assert!(
        std::fs::read(lib.dst()).unwrap() == lib.data,
        "the copy differs"
    );
    let md = std::fs::metadata(lib.dst()).unwrap();
    assert!(md.blocks() * 512 < md.len(), "the holes were filled in");
    child.stop();
}

/// A source that shrinks under the copy is not whole at the destination, and
/// is kept, whether its data or only a hole is what went missing.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_cross_device_relocate_whose_source_shrinks_keeps_it() {
    let in_the_data = (3 << 20) + 100_000;
    let in_the_last_hole = (4 << 20) + 500_000;
    for (holes, to) in [
        (&[][..], in_the_data),
        (&HOLES[..], in_the_data),
        (&HOLES[..], in_the_last_hole),
    ] {
        let lib = CrossDevice::with_holes(holes);
        let log = DaemonLog::new(lib.tmp.path());
        let child = lib.traced(
            &log,
            &[
                ("TRACE_SHRINK", &lib.src()),
                ("TRACE_SHRINK_ON", &lib.dst()),
                ("TRACE_SHRINK_TO", std::path::Path::new(&to.to_string())),
            ],
        );
        let plan_id = lib.adopt_and_plan();
        let (_, body) = lib.apply(plan_id);
        let shrunk = format!("shrink {}", lib.src().display());
        assert!(lib.trace_lines().contains(&shrunk), "{body}");
        lib.assert_kept(&body);
        assert!(
            std::fs::read(lib.src()).unwrap() == lib.data[..to],
            "the source's data changed"
        );
        child.stop();
    }
}

/// A directory above the copy's own that this user may not read cannot be
/// synced, and is not one the move made: it does not fail the move.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_cross_device_relocate_passes_an_unreadable_directory_above() {
    let lib = CrossDevice::new();
    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.traced(&log, &[]);
    let plan_id = lib.adopt_and_plan();
    let (code, body) = lib.apply_with_unreadable(plan_id, lib.other.path());
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("\"status\":\"applied\""), "{body}");
    assert!(!lib.src().exists());
    assert_eq!(std::fs::read(lib.dst()).unwrap(), lib.data);
    child.stop();
}

/// The copy's own directory holds its entry, so one that cannot be opened to
/// be synced fails the move, and the source stays.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_cross_device_relocate_into_an_unreadable_directory_keeps_the_source() {
    let lib = CrossDevice::new();
    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.traced(&log, &[]);
    let plan_id = lib.adopt_and_plan();
    let own = lib.dst().parent().unwrap().to_path_buf();
    std::fs::create_dir(&own).unwrap();
    let (_, body) = lib.apply_with_unreadable(plan_id, &own);
    lib.assert_kept(&body);
    assert_eq!(std::fs::read(lib.src()).unwrap(), lib.data);
    let copied = format!("fsync {}", lib.dst().display());
    assert!(lib.trace_lines().contains(&copied), "never copied: {body}");
    assert!(!lib.dst().exists(), "the copy was left for a retry to meet");
    child.stop();
}

/// A move that lands in a daemon killed before it could record it is
/// recorded by the next boot: the plan ends `applied`, the torrent is served
/// from the destination, and it verifies there.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_cross_device_relocate_that_lands_under_a_sigkill_is_recorded_at_the_next_boot() {
    let lib = CrossDevice::new();
    let log = DaemonLog::new(lib.tmp.path());
    // The move stops inside the source's removal, so its report never comes.
    let mut child = lib.traced(&log, &[("TRACE_HOLD", &lib.src())]);
    let plan_id = lib.adopt_and_plan();
    let addr = lib.addr.clone();
    let path = format!("/v1/pool/plans/{plan_id}/apply");
    let apply =
        std::thread::spawn(move || try_http_as(&addr, "POST", &path, Some("{}"), "localhost"));
    poll("the source to be removed", Duration::from_secs(60), || {
        (!lib.src().exists()).then_some(())
    });
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    // It was cut off by the kill, whatever it answers.
    let _ = apply.join();

    let child = lib.traced(&log, &[]);
    let addr = &lib.addr;
    let status = poll("the plan to be settled", Duration::from_secs(60), || {
        let (code, body) = http(addr, "GET", &format!("/v1/pool/plans/{plan_id}"), None);
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let status = v["status"].as_str().unwrap().to_owned();
        (status != "applying").then_some(status)
    });
    assert_eq!(status, "applied");
    let settled = settled_in(addr, &lib.ih, Duration::from_secs(60), |phase, progress| {
        phase == "seeding" && progress == 1.0
    });
    assert!(settled.is_ok(), "settled as {settled:?}, not seeding");
    let (_, body) = http(addr, "GET", &format!("/v1/torrents/{}", lib.ih), None);
    let new = lib.dst().parent().unwrap().display().to_string();
    assert!(body.contains(&new), "not served from {new}: {body}");
    assert_eq!(std::fs::read(lib.dst()).unwrap(), lib.data);
    child.stop();

    // And it stays there: what was recorded is what the next boot loads.
    let child = lib.traced(&log, &[]);
    let settled = settled_in(addr, &lib.ih, Duration::from_secs(60), |phase, progress| {
        phase == "seeding" && progress == 1.0
    });
    assert!(settled.is_ok(), "reloaded as {settled:?}, not seeding");
    child.stop();
}

/// A copy that cannot be made durable fails the move, and the source stays.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_cross_device_relocate_whose_copy_cannot_be_synced_keeps_the_source() {
    let lib = CrossDevice::new();
    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.traced(&log, &[("TRACE_FAIL", &lib.dst())]);
    let plan_id = lib.adopt_and_plan();
    let (_, body) = lib.apply(plan_id);
    assert!(body.contains("\"status\":\"failed\""), "{body}");
    assert_eq!(std::fs::read(lib.src()).unwrap(), lib.data);
    let removed = format!("remove {}", lib.src().display());
    assert!(!lib.trace_lines().contains(&removed));
    child.stop();
}
