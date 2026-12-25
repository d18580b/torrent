//! A real daemon on filesystems that fail: payload whose device answers EIO
//! part-way, payload unmounted while it is being downloaded, and state
//! directories that are full or whose device fails. The filesystems are
//! mounted in a namespace of the test's own (`support/faultfs.rs`).

use std::path::PathBuf;

use base64::Engine as _;

use super::relocate::noise;
use super::relocate::Peer;
use super::relocate::BLOCK;
use super::relocate::PIECE_LEN;
use super::support::faultfs::in_mount_namespace;
use super::support::faultfs::FaultFs;
use super::support::faultfs::SmallFs;
use super::*;

const NAME: &str = "payload";
const LEN: usize = 4 << 20;

/// The blocks the kernel reads ahead around the broken range may fail with
/// it, so the ones a test expects to be served are far from it.
const BROKEN: std::ops::Range<usize> = (3 << 20)..((3 << 20) + PIECE_LEN);
const BROKEN_BLOCK: usize = BROKEN.start / BLOCK;

/// A daemon's directories and one torrent of its library.
struct Host {
    tmp: tempfile::TempDir,
    addr: String,
    port: u16,
    cfg: PathBuf,
    data: Vec<u8>,
    ih: String,
}

impl Host {
    fn new() -> Self {
        Self::in_dir(tempfile::tempdir().unwrap())
    }

    fn in_dir(tmp: tempfile::TempDir) -> Self {
        let (addr, port) = (free_http(), free_port());
        let cfg = write_config(tmp.path(), port, &addr);
        let data = noise(LEN);
        let torrent = support::single_file_torrent(NAME, &data, PIECE_LEN);
        let host = Self {
            tmp,
            addr,
            port,
            cfg,
            data,
            ih: infohash(&torrent),
        };
        let torrents = host.state("torrents");
        std::fs::create_dir_all(&torrents).unwrap();
        std::fs::write(torrents.join(format!("{}.torrent", host.ih)), torrent).unwrap();
        host
    }

    fn payload_dir(&self) -> PathBuf {
        self.tmp.path().join("data")
    }

    /// The profile's directory of the state kept in `sub`.
    fn state(&self, sub: &str) -> PathBuf {
        self.tmp.path().join(sub).join(PROFILE)
    }

    fn mount_payload(&self) -> FaultFs {
        FaultFs::mount(&self.payload_dir(), NAME, self.data.clone())
    }

    fn start(&self, log: &DaemonLog) -> Running {
        let child = Running(
            Command::new(env!("CARGO_BIN_EXE_torrentd"))
                .arg("--config")
                .arg(&self.cfg)
                .stdout(log.stdio())
                .stderr(log.stdio())
                .spawn()
                .expect("spawn daemon"),
        );
        wait_healthy(&self.addr);
        child
    }

    fn await_seeding(&self) {
        let settled = settled_in(&self.addr, &self.ih, Duration::from_secs(60), |ph, pr| {
            ph == "seeding" && pr == 1.0
        });
        assert!(settled.is_ok(), "settled as {settled:?}, not seeding");
    }

    fn post(&self, action: &str) {
        let path = format!("/v1/torrents/{}/{action}", self.ih);
        let (code, body) = http(&self.addr, "POST", &path, None);
        assert!((200..300).contains(&code), "{path}: {code} {body}");
    }

    fn peer(&self) -> Peer {
        Peer::connect_to(&self.ih, self.port, self.data.len())
    }

    fn block(&self, n: usize) -> &[u8] {
        &self.data[n * BLOCK..(n + 1) * BLOCK]
    }

    /// A torrent of its own, and the body of the request that adds it.
    fn another(&self, name: &str) -> (String, String) {
        let torrent = metainfo(name, "http://127.0.0.1:1/announce");
        let body = format!(
            "{{\"profile_id\":\"{PROFILE}\",\"source\":{{\"kind\":\"metainfo\",\
             \"data\":\"{}\"}}}}",
            base64::engine::general_purpose::STANDARD.encode(&torrent)
        );
        (infohash(&torrent), body)
    }

    /// The daemon refuses to add `name`, and is left without it.
    fn assert_add_refused(&self, name: &str) {
        let (ih, body) = self.another(name);
        let (code, answer) = http(&self.addr, "POST", "/v1/torrents", Some(&body));
        assert!((500..600).contains(&code), "the add: {code} {answer}");
        assert_eq!(torrent_phase(&self.addr, &ih), None, "half-added");
        let file = self.state("torrents").join(format!("{ih}.torrent"));
        assert!(!file.exists(), "left {}", file.display());
    }

    /// The daemon adds `name`, and has it on disk.
    fn assert_add_taken(&self, name: &str) {
        let (ih, body) = self.another(name);
        let (code, answer) = http(&self.addr, "POST", "/v1/torrents", Some(&body));
        assert!((200..300).contains(&code), "the add: {code} {answer}");
        assert!(self
            .state("torrents")
            .join(format!("{ih}.torrent"))
            .exists());
    }

    fn resume_write_errors(&self) -> f64 {
        metric(
            &self.addr,
            &format!("torrentd_resume_write_errors_total{{profile_id=\"{PROFILE}\"}}"),
        )
    }
}

fn infohash(torrent: &[u8]) -> String {
    libtorrent_safe::info_hash_from_torrent(torrent)
        .unwrap()
        .to_hex()
}

/// A device that fails part-way through the file, under a peer's download:
/// the peer is given no byte it did not ask for, the blocks that can be read
/// are still served, the torrent is shown in error, and a recheck brings it
/// back once the device is repaired. Nothing is written to the payload.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn payload_failing_part_way_is_reported_and_the_rest_still_served() {
    if !in_mount_namespace("faults::payload_failing_part_way_is_reported_and_the_rest_still_served")
    {
        return;
    }
    let host = Host::new();
    let fs = host.mount_payload();
    let log = DaemonLog::new(host.tmp.path());
    let child = host.start(&log);
    host.await_seeding();

    let mut peer = host.peer();
    assert!(peer.block(0) == host.block(0));
    fs.break_range(BROKEN.start, BROKEN.end);
    assert_eq!(
        peer.try_block(BROKEN_BLOCK, Duration::from_secs(5)),
        None,
        "a block that cannot be read was answered"
    );
    assert!(fs.faults() > 0, "the device was never asked");
    poll("the disk error to show", Duration::from_secs(30), || {
        (torrent_phase(&host.addr, &host.ih).as_deref() == Some("disk_error")).then_some(())
    });
    drop(peer);
    let mut peer = host.peer();
    assert!(
        peer.block(1) == host.block(1),
        "a readable block is refused"
    );
    drop(peer);

    // A recheck meets the same sector, and libtorrent pauses the torrent.
    host.post("recheck");
    poll("the check to fail", Duration::from_secs(30), || {
        (torrent_phase(&host.addr, &host.ih).as_deref() == Some("paused")).then_some(())
    });

    fs.repair();
    host.post("resume");
    host.await_seeding();
    assert!(host.peer().all() == host.data, "the peer got other bytes");
    assert_eq!(fs.changes(), 0, "the payload's filesystem was written to");
    child.stop();
}

/// A payload root force-unmounted while a peer downloads from it: the peer is
/// given no wrong byte, the daemon goes on, and it writes nothing to the
/// directory the mount point turns back into. With the root mounted again a
/// recheck seeds it.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_payload_root_unmounted_under_load_is_survived_and_never_written_beneath() {
    if !in_mount_namespace(
        "faults::a_payload_root_unmounted_under_load_is_survived_and_never_written_beneath",
    ) {
        return;
    }
    let host = Host::new();
    let fs = host.mount_payload();
    let log = DaemonLog::new(host.tmp.path());
    let child = host.start(&log);
    host.await_seeding();

    let downloading = std::thread::scope(|s| {
        let (started, begun) = std::sync::mpsc::channel();
        let host = &host;
        let load = s.spawn(move || {
            let mut peer = host.peer();
            let mut got = 0;
            // Until the unmount cuts it off, whatever it has left to ask for.
            for n in (0..peer.blocks()).cycle() {
                match peer.try_block(n, Duration::from_secs(3)) {
                    Some(block) => assert!(block == host.block(n), "block {n} is wrong"),
                    None => return got,
                }
                got += 1;
                if got == 16 {
                    let _ = started.send(());
                }
            }
            unreachable!("cycled for ever")
        });
        begun
            .recv_timeout(Duration::from_secs(60))
            .expect("the peer to be downloading");
        fs.drop_cache();
        fs.force_unmount();
        load.join().expect("the download")
    });
    assert!(downloading >= 16);

    wait_healthy(&host.addr);
    let beneath = || std::fs::read_dir(host.payload_dir()).unwrap().count();
    assert_eq!(beneath(), 0, "still mounted, or written beneath");
    host.post("recheck");
    let settled = settled_in(&host.addr, &host.ih, Duration::from_secs(60), |ph, _| {
        matches!(ph, "incomplete" | "paused" | "disk_error")
    });
    assert!(settled.is_ok(), "settled as {settled:?} with no payload");
    assert_eq!(beneath(), 0, "written beneath the mount point");

    let fs = host.mount_payload();
    if torrent_phase(&host.addr, &host.ih).as_deref() == Some("paused") {
        host.post("resume");
    } else {
        host.post("recheck");
    }
    host.await_seeding();
    assert!(host.peer().all() == host.data, "the peer got other bytes");
    assert_eq!(fs.changes(), 0, "the payload's filesystem was written to");
    child.stop();
}

/// A full state filesystem: an add is refused and leaves nothing behind, a
/// resume save that cannot be written is counted and the file it would have
/// replaced is whole, and seeding goes on. Once there is room both succeed,
/// and a kill then loses nothing.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_full_state_filesystem_refuses_adds_and_keeps_what_it_holds() {
    if !in_mount_namespace("faults::a_full_state_filesystem_refuses_adds_and_keeps_what_it_holds") {
        return;
    }
    // All of the daemon's state is on it, the registry included, but the
    // payload.
    let outside = tempfile::tempdir().unwrap();
    let [payload, state] = ["payload-dir", "state"].map(|d| outside.path().join(d));
    std::fs::create_dir(&payload).unwrap();
    std::fs::create_dir(&state).unwrap();
    let full = SmallFs::mount(state.clone(), 16 << 20);
    let host = Host::in_dir(tempfile::tempdir_in(&state).unwrap());
    std::fs::write(payload.join(NAME), &host.data).unwrap();
    let text = std::fs::read_to_string(&host.cfg).unwrap().replace(
        &format!("{}/data", host.tmp.path().display()),
        payload.to_str().unwrap(),
    );
    std::fs::write(&host.cfg, text).unwrap();
    let log = DaemonLog::new(outside.path());
    let child = host.start(&log);
    host.await_seeding();
    let resume = host.state("resume").join(format!("{}.resume", host.ih));
    let before = read_within(&resume, Duration::from_secs(30)).expect("a first resume save");

    let ballast = full.fill();
    host.assert_add_refused("while-full");
    host.post("pause");
    host.post("resume");
    poll("the failed save to count", Duration::from_secs(30), || {
        (host.resume_write_errors() > 0.0).then_some(())
    });
    assert!(
        std::fs::read(&resume).unwrap() == before,
        "a save that failed changed the file it would have replaced"
    );
    assert!(
        host.peer().all() == host.data,
        "a full state disk stopped it"
    );

    std::fs::remove_file(ballast).unwrap();
    host.assert_add_taken("once-there-is-room");
    host.post("pause");
    poll("the save to land", Duration::from_secs(30), || {
        (std::fs::read(&resume).unwrap() != before).then_some(())
    });
    restarts::sigkill(child);
    let child = host.start(&log);
    assert_eq!(
        listed(&host.addr).len(),
        2,
        "a torrent was lost with the full disk"
    );
    child.stop();
}

/// A device that fails under the resume and `.torrent` directories, but not
/// under the registry: every write to them answers EIO. An add whose
/// `.torrent` cannot be kept is taken and counted, as is a resume save that
/// fails, and seeding goes on.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_failing_state_device_is_counted_and_seeding_goes_on() {
    if !in_mount_namespace("faults::a_failing_state_device_is_counted_and_seeding_goes_on") {
        return;
    }
    let host = Host::new();
    std::fs::write(host.payload_dir().join(NAME), &host.data).unwrap();
    let log = DaemonLog::new(host.tmp.path());
    let child = host.start(&log);
    host.await_seeding();
    let resume = host.state("resume").join(format!("{}.resume", host.ih));
    let before = read_within(&resume, Duration::from_secs(30)).expect("a first resume save");

    // Read-only as a failing device is: what it holds is still read.
    let broken = [("resume", "resume"), ("torrents", "torrent")]
        .map(|(sub, ext)| FaultFs::mount(&host.state(sub), &format!("{}.{ext}", host.ih), vec![]));
    let (_, body) = host.another("while-broken");
    let (code, answer) = http(&host.addr, "POST", "/v1/torrents", Some(&body));
    assert!((200..300).contains(&code), "the add: {code} {answer}");
    let uncounted = metric(
        &host.addr,
        &format!(
            "torrentd_torrent_file_persist_errors_total{{profile_id=\"{PROFILE}\",source=\"api\"}}"
        ),
    );
    assert!(uncounted > 0.0, "the .torrent not kept was not counted");
    host.post("pause");
    host.post("resume");
    poll("the failed save to count", Duration::from_secs(30), || {
        (host.resume_write_errors() > 0.0).then_some(())
    });
    for fs in &broken {
        assert!(fs.changes() > 0, "the device was never written to");
    }
    assert!(
        host.peer().all() == host.data,
        "a failing state disk stopped it"
    );

    drop(broken);
    assert!(
        std::fs::read(&resume).unwrap() == before,
        "the file beneath changed"
    );
    host.assert_add_taken("once-repaired");
    host.post("pause");
    poll("the save to land", Duration::from_secs(30), || {
        (std::fs::read(&resume).unwrap() != before).then_some(())
    });
    child.stop();
}
