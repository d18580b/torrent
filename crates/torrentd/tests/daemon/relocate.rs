//! Relocates of a multi-file torrent by a real daemon over real filesystems:
//! a rename, a copy, a full target, a kill part-way, and a peer downloading
//! through it. Every case compares the payload's bytes on disk, and where the
//! torrent seeds afterwards a peer takes every block of it.

use std::collections::BTreeMap;
use std::path::Path;
use std::path::PathBuf;

use sha1::Digest;

use super::*;

/// Preloaded into a daemon. While the file `HOLD_GATE` names exists, the call
/// that writes to, removes, unlinks, or renames a file to, the path `HOLD_AT`
/// names does so and then does not return; `HOLD_GATE` with `.held` appended
/// appears once it is waiting. With `HOLD_CALL` set, only the call it names
/// (`pwrite`, `remove`, `unlink` or `rename`) is held. A rename or an unlink
/// that fails, as a rename to another filesystem does, returns.
const HOLD_C: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void hold(const char *call, const char *path) {
    const char *at = getenv("HOLD_AT"), *gate = getenv("HOLD_GATE");
    const char *only = getenv("HOLD_CALL");
    char held[4096];
    if (!at || !gate || strcmp(at, path) != 0) return;
    if (only && strcmp(only, call) != 0) return;
    snprintf(held, sizeof held, "%s.held", gate);
    int fd = open(held, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) abort();
    close(fd);
    while (access(gate, F_OK) == 0) usleep(10000);
}

static void hold_fd(int fd) {
    char link[64], path[4096];
    if (!getenv("HOLD_AT")) return;
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    path[n < 0 ? 0 : n] = 0;
    hold("pwrite", path);
}

ssize_t pwrite(int fd, const void *buf, size_t n, off_t at) {
    ssize_t (*real)(int, const void *, size_t, off_t) = dlsym(RTLD_NEXT, "pwrite");
    ssize_t r = real(fd, buf, n, at);
    int err = errno;
    hold_fd(fd);
    errno = err;
    return r;
}

ssize_t pwrite64(int fd, const void *buf, size_t n, off64_t at) {
    ssize_t (*real)(int, const void *, size_t, off64_t) = dlsym(RTLD_NEXT, "pwrite64");
    ssize_t r = real(fd, buf, n, at);
    int err = errno;
    hold_fd(fd);
    errno = err;
    return r;
}

int rename(const char *from, const char *to) {
    int (*real)(const char *, const char *) = dlsym(RTLD_NEXT, "rename");
    int r = real(from, to);
    int err = errno;
    if (r == 0) hold("rename", to);
    errno = err;
    return r;
}

int remove(const char *path) {
    int (*real)(const char *) = dlsym(RTLD_NEXT, "remove");
    int r = real(path);
    int err = errno;
    hold("remove", path);
    errno = err;
    return r;
}

int unlink(const char *path) {
    int (*real)(const char *) = dlsym(RTLD_NEXT, "unlink");
    int r = real(path);
    int err = errno;
    if (r == 0) hold("unlink", path);
    errno = err;
    return r;
}
"#;

const BLOCK: usize = 16 * 1024;
const PIECE_LEN: usize = 64 * 1024;

/// The torrent's files, in order, and their sizes: each copied in more than
/// one write but the last, and none ending on a piece.
const FILES: [(&str, usize); 3] = [
    ("T/a", (2 << 20) + 4_321),
    ("T/sub/b", (3 << 20) + 12_345),
    ("T/c", 54_321),
];

/// Every regular file under a directory, by its path in it.
type Tree = BTreeMap<String, Vec<u8>>;

fn tree(dir: &Path) -> Tree {
    let mut out = Tree::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries {
            let path = e.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                let rel = path.strip_prefix(dir).unwrap().to_str().unwrap().to_owned();
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    out
}

/// What a [`Tree`] holds, short enough to print.
fn outline(tree: &Tree) -> Vec<(&str, usize, String)> {
    tree.iter()
        .map(|(rel, data)| {
            let sum = &sha1::Sha1::digest(data)[..4];
            (rel.as_str(), data.len(), format!("{sum:02x?}"))
        })
        .collect()
}

/// `len` bytes no two blocks of which are alike, so a block served from the
/// wrong place is one that differs.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// A `.torrent` named `T` of [`FILES`], over `data`.
fn multi_file_torrent(data: &[u8]) -> Vec<u8> {
    let mut out = b"d4:infod5:filesl".to_vec();
    for (rel, len) in FILES {
        out.extend_from_slice(format!("d6:lengthi{len}e4:pathl").as_bytes());
        for part in rel.split('/').skip(1) {
            out.extend_from_slice(format!("{}:{part}", part.len()).as_bytes());
        }
        out.extend_from_slice(b"ee");
    }
    let pieces: Vec<u8> = data
        .chunks(PIECE_LEN)
        .flat_map(|piece| sha1::Sha1::digest(piece).to_vec())
        .collect();
    out.extend_from_slice(format!("e4:name1:T12:piece lengthi{PIECE_LEN}e").as_bytes());
    out.extend_from_slice(format!("6:pieces{}:", pieces.len()).as_bytes());
    out.extend_from_slice(&pieces);
    out.extend_from_slice(b"ee");
    out
}

/// Where a relocate goes.
#[derive(Clone, Copy)]
enum To {
    /// Another directory of the root the payload is in.
    SameRoot,
    /// The root in `/dev/shm`.
    OtherDevice,
}

/// A library of one multi-file torrent, its payload at `old` in a root beside
/// the daemon's state, and a second root on another filesystem.
struct Library {
    tmp: tempfile::TempDir,
    other: tempfile::TempDir,
    addr: String,
    port: u16,
    cfg: PathBuf,
    ih: String,
    data: Vec<u8>,
    payload: Tree,
}

impl Library {
    fn new() -> Self {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir_in("/dev/shm").unwrap();
        let p = tmp.path();
        let dev = |p: &Path| std::fs::metadata(p).unwrap().dev();
        assert_ne!(
            dev(p),
            dev(other.path()),
            "TMPDIR must be on another filesystem than /dev/shm"
        );
        std::fs::create_dir(other.path().join("root")).unwrap();
        std::fs::create_dir_all(p.join("library")).unwrap();

        let data = noise(FILES.iter().map(|(_, len)| len).sum());
        let mut payload = Tree::new();
        let mut at = 0;
        for (rel, len) in FILES {
            let file = p.join("pool/old").join(rel);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            let bytes = data[at..at + len].to_vec();
            std::fs::write(&file, &bytes).unwrap();
            // Its blocks allocated, so the copy does not take it for sparse.
            std::fs::File::open(&file).unwrap().sync_all().unwrap();
            payload.insert(rel.to_owned(), bytes);
            at += len;
        }
        let torrent = multi_file_torrent(&data);
        std::fs::write(p.join("library/t.torrent"), &torrent).unwrap();
        let ih = libtorrent_safe::info_hash_from_torrent(&torrent)
            .unwrap()
            .to_hex();

        let (addr, port) = (free_http(), free_port());
        let cfg = write_config(p, port, &addr);
        let mut text = std::fs::read_to_string(&cfg).unwrap();
        text.push_str(&format!(
            "\n[pool]\nroots = [\"{}\", \"{}\"]\nlibrary_dir = \"{}\"\nallow_mutations = true\n",
            p.join("pool").display(),
            other.path().join("root").display(),
            p.join("library").display()
        ));
        std::fs::write(&cfg, text).unwrap();

        std::fs::write(p.join("hold.c"), HOLD_C).unwrap();
        let built = Command::new("cc")
            .args(["-shared", "-fPIC", "-O1", "-o"])
            .arg(p.join("hold.so"))
            .arg(p.join("hold.c"))
            .arg("-ldl")
            .status()
            .expect("run cc");
        assert!(built.success(), "cc could not build the preload");
        Self {
            tmp,
            other,
            addr,
            port,
            cfg,
            ih,
            data,
            payload,
        }
    }

    fn root(&self, to: To) -> PathBuf {
        match to {
            To::SameRoot => self.tmp.path().join("pool"),
            To::OtherDevice => self.other.path().join("root"),
        }
    }

    fn src(&self) -> PathBuf {
        self.tmp.path().join("pool/old")
    }

    fn dst(&self, to: To) -> PathBuf {
        self.root(to).join("new")
    }

    fn start(&self, log: &DaemonLog) -> Running {
        self.start_holding(log, None)
    }

    /// Start the daemon, to be held once it writes to, removes, unlinks, or
    /// renames a file to, `at`, as [`HOLD_C`] says.
    fn start_holding(&self, log: &DaemonLog, at: Option<&Path>) -> Running {
        self.start_held(log, at.map(|at| (at, None)))
    }

    /// Start the daemon, to be held once `call` (a name [`HOLD_C`] gives)
    /// acts on `at`, and on nothing else.
    fn start_holding_call(&self, log: &DaemonLog, at: &Path, call: &str) -> Running {
        self.start_held(log, Some((at, Some(call))))
    }

    fn start_held(&self, log: &DaemonLog, hold: Option<(&Path, Option<&str>)>) -> Running {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_torrentd"));
        cmd.arg("--config")
            .arg(&self.cfg)
            .stdout(log.stdio())
            .stderr(log.stdio());
        if let Some((at, call)) = hold {
            std::fs::write(self.gate(), "").unwrap();
            cmd.env("LD_PRELOAD", self.tmp.path().join("hold.so"))
                .env("HOLD_AT", at)
                .env("HOLD_GATE", self.gate());
            if let Some(call) = call {
                cmd.env("HOLD_CALL", call);
            }
        }
        let child = Running(cmd.spawn().expect("spawn daemon"));
        wait_healthy(&self.addr);
        child
    }

    fn gate(&self) -> PathBuf {
        self.tmp.path().join("gate")
    }

    fn await_held(&self) {
        let held = self.tmp.path().join("gate.held");
        poll("the move to be held", Duration::from_secs(60), || {
            held.exists().then_some(())
        });
    }

    fn release(&self) {
        std::fs::remove_file(self.gate()).unwrap();
    }

    fn scan(&self) {
        let (code, body) = http(&self.addr, "POST", "/v1/pool/scan", None);
        assert_eq!(code, 200, "{body}");
    }

    /// Scan, adopt, and wait until it seeds.
    fn adopt(&self) {
        self.scan();
        let (code, body) = http(
            &self.addr,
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
            (torrent_phase(&self.addr, &self.ih).as_deref() == Some("seeding")
                && pool_state(&self.addr, &self.ih).as_deref() == Some("adopted"))
            .then_some(())
        });
    }

    /// Ask for a plan that relocates the torrent to `new` in `to`.
    fn ask_plan(&self, to: To) -> (u16, String) {
        let (code, body) = http(&self.addr, "GET", "/v1/pool", None);
        assert_eq!(code, 200, "{body}");
        let pool: serde_json::Value = serde_json::from_str(&body).unwrap();
        let root_id = pool["roots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"].as_str() == self.root(to).to_str())
            .and_then(|r| r["root_id"].as_i64())
            .unwrap_or_else(|| panic!("no root for the destination: {body}"));
        http(
            &self.addr,
            "POST",
            "/v1/pool/plans",
            Some(&format!(
                "{{\"kind\":\"relocate\",\"infohash\":\"{}\",\"dest_root_id\":{root_id},\
                 \"dest_rel\":\"new\"}}",
                self.ih
            )),
        )
    }

    fn plan(&self, to: To) -> i64 {
        let (code, body) = self.ask_plan(to);
        assert_eq!(code, 201, "{body}");
        let plan: serde_json::Value = serde_json::from_str(&body).unwrap();
        plan["id"].as_i64().unwrap()
    }

    /// Apply the plan, returning the status it ended in and the answer.
    fn apply(&self, plan_id: i64) -> (String, String) {
        let (_, body) = http_body_within(
            &self.addr,
            "POST",
            &format!("/v1/pool/plans/{plan_id}/apply"),
            "{}",
            Duration::from_secs(120),
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let status = v["status"].as_str().unwrap_or_default().to_owned();
        (status, body)
    }

    /// Apply the plan from another thread, for what happens meanwhile.
    fn apply_meanwhile(&self, plan_id: i64) -> std::thread::JoinHandle<(u16, String)> {
        let addr = self.addr.clone();
        std::thread::spawn(move || {
            let path = format!("/v1/pool/plans/{plan_id}/apply");
            http_body_within(&addr, "POST", &path, "{}", Duration::from_secs(120))
        })
    }

    /// The plan's status once it is not `applying`.
    fn settled_plan(&self, plan_id: i64) -> String {
        poll("the plan to be settled", Duration::from_secs(60), || {
            let (code, body) = http(
                &self.addr,
                "GET",
                &format!("/v1/pool/plans/{plan_id}"),
                None,
            );
            assert_eq!(code, 200, "{body}");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            let status = v["status"].as_str().unwrap().to_owned();
            (status != "applying").then_some(status)
        })
    }

    /// The payload, whole and byte for byte, is in `dir` and nothing else is.
    fn assert_whole_in(&self, dir: &Path) {
        let found = tree(dir);
        assert!(
            found == self.payload,
            "{} holds {:?}, not the payload {:?}",
            dir.display(),
            outline(&found),
            outline(&self.payload),
        );
    }

    /// Every file of the payload is in `to` and none of it is at the source.
    fn assert_moved(&self, to: To) {
        self.assert_whole_in(&self.dst(to));
        let left = tree(&self.src());
        assert!(left.is_empty(), "left at the source: {:?}", outline(&left));
        self.assert_serves(&self.dst(to));
    }

    /// The torrent is served from `dir`, and a peer gets every byte of it.
    fn assert_serves(&self, dir: &Path) {
        let settled = settled_in(&self.addr, &self.ih, Duration::from_secs(60), |ph, pr| {
            ph == "seeding" && pr == 1.0
        });
        assert!(settled.is_ok(), "settled as {settled:?}, not seeding");
        let path = format!("/v1/torrents/{}", self.ih);
        let (_, body) = http(&self.addr, "GET", &path, None);
        let dir = dir.to_str().unwrap();
        assert!(
            body.contains(&format!("\"{dir}\"")),
            "not served from {dir}: {body}"
        );
        let mut peer = Peer::connect(self);
        assert!(peer.all() == self.data, "the peer got other bytes");
    }
}

/// A peer of the daemon, which downloads what it asks for and no more.
struct Peer {
    stream: TcpStream,
    unchoked: bool,
    len: usize,
}

impl Peer {
    fn connect(lib: &Library) -> Self {
        let infohash = libtorrent_safe::InfoHash::from_hex(&lib.ih).unwrap();
        let mut hello = b"\x13BitTorrent protocol".to_vec();
        hello.extend_from_slice(&[0; 8]);
        hello.extend_from_slice(&infohash.0);
        hello.extend_from_slice(b"-XX0000-");
        // No two peers alike, or the daemon drops one as a duplicate.
        static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        hello.extend_from_slice(format!("{n:012}").as_bytes());
        // One connection per address: the daemon turns this one away until it
        // has noticed that the last peer left.
        let mut stream = poll("the handshake", Duration::from_secs(30), || {
            let mut stream = TcpStream::connect(("127.0.0.1", lib.port)).ok()?;
            stream
                .set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            stream.write_all(&hello).ok()?;
            stream.read_exact(&mut [0; 68]).ok()?;
            Some(stream)
        });
        stream.write_all(&[0, 0, 0, 1, 2]).expect("interested");
        let mut peer = Self {
            stream,
            unchoked: false,
            len: lib.data.len(),
        };
        while !peer.unchoked {
            peer.message();
        }
        peer
    }

    fn blocks(&self) -> usize {
        self.len.div_ceil(BLOCK)
    }

    /// One message, returning the block it carries where it carries one.
    fn message(&mut self) -> Option<(usize, Vec<u8>)> {
        let mut len = [0; 4];
        self.stream.read_exact(&mut len).expect("a message");
        let mut message = vec![0; u32::from_be_bytes(len) as usize];
        self.stream.read_exact(&mut message).expect("its body");
        match message.first() {
            Some(0) => panic!("the daemon choked a peer it has slots for"),
            Some(1) => self.unchoked = true,
            Some(7) => {
                let field = |at: usize| {
                    u32::from_be_bytes(message[at..at + 4].try_into().unwrap()) as usize
                };
                let n = (field(1) * PIECE_LEN + field(5)) / BLOCK;
                return Some((n, message[9..].to_vec()));
            }
            _ => {}
        }
        None
    }

    fn request(&mut self, n: usize) {
        let at = n * BLOCK;
        let len = BLOCK.min(self.len - at);
        let mut request = vec![0, 0, 0, 13, 6];
        for field in [at / PIECE_LEN, at % PIECE_LEN, len] {
            request.extend_from_slice(&(field as u32).to_be_bytes());
        }
        self.stream.write_all(&request).expect("request");
    }

    /// Whether anything can be read from the daemon within `within`.
    fn heard_within(&self, within: Duration) -> bool {
        self.stream.set_read_timeout(Some(within)).unwrap();
        let heard = self.stream.peek(&mut [0]).is_ok();
        self.stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        heard
    }

    /// The answer to a request made for block `n`.
    fn answer(&mut self, n: usize) -> Vec<u8> {
        loop {
            if let Some((got, block)) = self.message() {
                assert_eq!(got, n, "a block this peer did not ask for");
                return block;
            }
        }
    }

    fn block(&mut self, n: usize) -> Vec<u8> {
        self.request(n);
        self.answer(n)
    }

    /// Every block of the torrent, in order.
    fn all(&mut self) -> Vec<u8> {
        (0..self.blocks()).flat_map(|n| self.block(n)).collect()
    }
}

/// Inside one filesystem a relocate renames: the files at the destination are
/// the very ones that were at the source.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_relocate_inside_a_filesystem_renames_every_file() {
    use std::os::unix::fs::MetadataExt;
    let lib = Library::new();
    let log = DaemonLog::new(lib.tmp.path());
    let inodes = |dir: &Path| {
        FILES.map(|(rel, _)| {
            let md = std::fs::metadata(dir.join(rel)).unwrap();
            (md.dev(), md.ino())
        })
    };
    let before = inodes(&lib.src());
    let child = lib.start(&log);
    lib.adopt();
    let (status, body) = lib.apply(lib.plan(To::SameRoot));
    assert_eq!(status, "applied", "{body}");
    assert_eq!(
        inodes(&lib.dst(To::SameRoot)),
        before,
        "copied, not renamed"
    );
    lib.assert_moved(To::SameRoot);
    child.stop();

    let child = lib.start(&log);
    lib.assert_moved(To::SameRoot);
    child.stop();
}

/// Across filesystems it copies, and what it copied is what is served, there
/// and after a restart.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_relocate_across_filesystems_copies_every_file() {
    let lib = Library::new();
    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.start(&log);
    lib.adopt();
    let (status, body) = lib.apply(lib.plan(To::OtherDevice));
    assert_eq!(status, "applied", "{body}");
    lib.assert_moved(To::OtherDevice);
    child.stop();

    let child = lib.start(&log);
    lib.assert_moved(To::OtherDevice);
    child.stop();
}

/// Set in the re-run that is inside the namespace.
const IN_NAMESPACE: &str = "TORRENTD_TEST_RELOCATE_NAMESPACE";
/// Set to `1` where a host that cannot make the namespace fails the test, as
/// it is for the upgrade suite's overlayfs test.
const REQUIRE_USERNS: &str = "TORRENTD_REQUIRE_USERNS";

/// Re-run `test` in a user and mount namespace, so it can mount a filesystem
/// nothing outside it sees, and fail with its output if it fails. Returns
/// `true` in the re-run, where the test body runs.
///
/// Ubuntu's AppArmor can deny an unprivileged namespace its capabilities.
/// Only where the kernel says it does is the test skipped, saying so, and
/// with `TORRENTD_REQUIRE_USERNS=1`, which CI sets, it fails there instead.
fn in_mount_namespace(test: &str) -> bool {
    if std::env::var_os(IN_NAMESPACE).is_some() {
        return true;
    }
    let restricted =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    if restricted.is_ok_and(|v| v.trim() == "1") {
        assert!(
            std::env::var(REQUIRE_USERNS).as_deref() != Ok("1"),
            "{test}: {REQUIRE_USERNS}=1, and AppArmor keeps this user from mounting in a \
             namespace; `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` lifts it"
        );
        eprintln!("{test}: SKIPPED, AppArmor keeps this user from mounting in a namespace");
        return false;
    }
    let out = Command::new("unshare")
        .args([
            "--user",
            "--map-current-user",
            "--mount",
            "--keep-caps",
            "--",
        ])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            test,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(IN_NAMESPACE, "1")
        .output()
        .expect("run unshare");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("1 passed"),
        "{test} failed in its namespace:\n{said}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    false
}

/// A tmpfs of a set size, unmounted when dropped.
struct SmallFs(PathBuf);

impl SmallFs {
    fn mount(at: PathBuf, bytes: usize) -> Self {
        let mounted = Command::new("mount")
            .args(["-t", "tmpfs", "-o"])
            .arg(format!("size={bytes},mode=700"))
            .arg("torrentd-test")
            .arg(&at)
            .status()
            .expect("run mount");
        assert!(mounted.success(), "could not mount a tmpfs");
        Self(at)
    }
}

impl Drop for SmallFs {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg("-l").arg(&self.0).status();
    }
}

/// A target that fills part-way fails the move with the source whole and
/// still served, and nothing of the torrent left on the target: a retry meets
/// a full disk again, not its own leftovers, and succeeds once there is room.
/// What else the target holds is not touched.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_relocate_to_a_full_filesystem_can_be_retried_once_there_is_room() {
    if !in_mount_namespace(
        "relocate::a_relocate_to_a_full_filesystem_can_be_retried_once_there_is_room",
    ) {
        return;
    }
    let lib = Library::new();
    let (root, dst) = (lib.root(To::OtherDevice), lib.dst(To::OtherDevice));
    let _small = SmallFs::mount(root.clone(), 8 << 20);
    // Room for the first file whole and the second in part.
    let ballast = noise((8 << 20) - (3 << 20) - (512 << 10));
    let beside = noise(1_000);
    std::fs::write(root.join("ballast"), &ballast).unwrap();
    std::fs::create_dir(&dst).unwrap();
    std::fs::write(dst.join("beside"), &beside).unwrap();

    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.start(&log);
    lib.adopt();
    let plan_id = lib.plan(To::OtherDevice);
    for attempt in 1..=2 {
        let (status, body) = lib.apply(plan_id);
        assert_eq!(status, "failed", "attempt {attempt}: {body}");
        let (_, steps) = http(
            &lib.addr,
            "GET",
            &format!("/v1/pool/plans/{plan_id}/steps"),
            None,
        );
        assert!(
            steps.contains("No space left on device"),
            "attempt {attempt} did not fail on the full disk: {steps}"
        );
        lib.assert_whole_in(&lib.src());
        lib.assert_serves(&lib.src());
        let on_target = tree(&root);
        assert_eq!(
            outline(&on_target)
                .iter()
                .map(|(rel, ..)| *rel)
                .collect::<Vec<_>>(),
            ["ballast", "new/beside"],
            "attempt {attempt} left something on the target"
        );
        assert!(on_target["ballast"] == ballast && on_target["new/beside"] == beside);
    }
    // A new plan is not refused either.
    let (code, body) = lib.ask_plan(To::OtherDevice);
    assert_eq!(code, 201, "{body}");

    std::fs::remove_file(root.join("ballast")).unwrap();
    let (status, body) = lib.apply(plan_id);
    assert_eq!(status, "applied", "{body}");
    assert!(std::fs::read(dst.join("beside")).unwrap() == beside);
    std::fs::remove_file(dst.join("beside")).unwrap();
    lib.assert_moved(To::OtherDevice);
    child.stop();
}

/// A kill between two of the removals a failed move makes at the destination
/// loses nothing: the source is whole, and what is left at the destination is
/// what libtorrent copied there, less the copy already removed. The next boot
/// finds the payload whole at the source but not absent from the destination,
/// so it settles nothing and removes neither: it parks the plan `failed` with
/// its step `in_progress`, logs why, and serves the source.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_failed_relocate_killed_between_its_removals_loses_nothing() {
    if !in_mount_namespace("relocate::a_failed_relocate_killed_between_its_removals_loses_nothing")
    {
        return;
    }
    let lib = Library::new();
    let (root, dst) = (lib.root(To::OtherDevice), lib.dst(To::OtherDevice));
    let _small = SmallFs::mount(root.clone(), 8 << 20);
    // Room for the first file whole and the second in part.
    let ballast = noise((8 << 20) - (3 << 20) - (512 << 10));
    std::fs::write(root.join("ballast"), &ballast).unwrap();

    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.start_holding_call(&log, &dst.join("T/a"), "unlink");
    lib.adopt();
    let plan_id = lib.plan(To::OtherDevice);
    let apply = lib.apply_meanwhile(plan_id);
    lib.await_held();
    restarts::sigkill(child);
    let _ = apply.join();

    lib.assert_whole_in(&lib.src());
    let left = tree(&dst);
    let b = &lib.payload["T/sub/b"];
    let cut_short = |copy: &[u8]| {
        let same = copy.iter().zip(b).take_while(|(x, y)| x == y).count();
        copy.len() <= b.len() && copy[same..].iter().all(|x| *x == 0)
    };
    assert!(
        left.keys().eq(["T/sub/b"]) && cut_short(&left["T/sub/b"]),
        "not killed between the removals of a copy and a copy cut short: {:?}",
        outline(&left)
    );

    let child = lib.start(&log);
    assert_eq!(lib.settled_plan(plan_id), "failed");
    let (code, steps) = http(
        &lib.addr,
        "GET",
        &format!("/v1/pool/plans/{plan_id}/steps"),
        None,
    );
    assert_eq!(code, 200, "{steps}");
    let steps: serde_json::Value = serde_json::from_str(&steps).unwrap();
    assert_eq!(steps["items"][0]["status"], "in_progress", "{steps}");
    let said = std::fs::read_to_string(lib.tmp.path().join("daemon.log")).unwrap();
    let why = said
        .lines()
        .find(|l| l.contains("could not settle an interrupted relocate"))
        .expect("the boot did not say why it parked the plan");
    assert!(why.contains("not whole in exactly one of"), "{why}");
    lib.assert_whole_in(&lib.src());
    lib.assert_serves(&lib.src());
    assert!(tree(&dst) == left, "the boot touched the destination");
    child.stop();
}

/// A kill while the second file is being copied loses nothing: the source is
/// whole, and the next boot serves it, removes neither copy, and parks the
/// plan for a human. With the part copy removed, a new plan moves it.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_relocate_killed_mid_copy_keeps_the_source_and_can_be_planned_again() {
    let lib = Library::new();
    let dst = lib.dst(To::OtherDevice);
    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.start_holding(&log, Some(&dst.join("T/sub/b")));
    lib.adopt();
    let plan_id = lib.plan(To::OtherDevice);
    let apply = lib.apply_meanwhile(plan_id);
    lib.await_held();
    restarts::sigkill(child);
    let _ = apply.join();

    lib.assert_whole_in(&lib.src());
    let part = tree(&dst);
    assert!(
        part["T/a"] == lib.payload["T/a"],
        "the first file was not copied before the second"
    );
    assert!(
        part["T/sub/b"] != lib.payload["T/sub/b"] && !part.contains_key("T/c"),
        "the kill was not mid-copy: {:?}",
        outline(&part)
    );

    let child = lib.start(&log);
    assert_eq!(lib.settled_plan(plan_id), "failed");
    lib.assert_whole_in(&lib.src());
    lib.assert_serves(&lib.src());
    assert!(tree(&dst) == part, "the boot touched the part copy");
    let (code, body) = lib.ask_plan(To::OtherDevice);
    assert!(
        code != 201 && body.contains("already contains"),
        "planned over the part copy: {code} {body}"
    );

    std::fs::remove_dir_all(&dst).unwrap();
    lib.scan();
    let (status, body) = lib.apply(lib.plan(To::OtherDevice));
    assert_eq!(status, "applied", "{body}");
    lib.assert_moved(To::OtherDevice);
    child.stop();
}

/// A kill between the sources' removals leaves every byte at the destination.
/// The boot does not guess which place is right: it parks the plan, and does
/// not call the torrent it finds at the source a seed.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_relocate_killed_between_the_removals_keeps_the_copy() {
    let lib = Library::new();
    let dst = lib.dst(To::OtherDevice);
    let log = DaemonLog::new(lib.tmp.path());
    let child = lib.start_holding(&log, Some(&lib.src().join("T/a")));
    lib.adopt();
    let plan_id = lib.plan(To::OtherDevice);
    let apply = lib.apply_meanwhile(plan_id);
    lib.await_held();
    restarts::sigkill(child);
    let _ = apply.join();

    let left = tree(&lib.src());
    assert!(
        !left.contains_key("T/a") && left.len() == FILES.len() - 1,
        "not killed between the removals: {:?}",
        outline(&left)
    );
    lib.assert_whole_in(&dst);

    let child = lib.start(&log);
    assert_eq!(lib.settled_plan(plan_id), "failed");
    let settled = settled_in(&lib.addr, &lib.ih, Duration::from_secs(60), |phase, pr| {
        phase == "incomplete" && pr < 1.0
    });
    assert!(settled.is_ok(), "settled as {settled:?}, not incomplete");
    lib.assert_whole_in(&dst);
    assert!(tree(&lib.src()) == left, "the boot touched the source");
    child.stop();
}

/// A peer stays connected through a rename held with two of the three files
/// renamed. The block it asks for then, of the file renamed last, arrives
/// when the move ends, whole and from the same connection, and so does every
/// other.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_peer_downloads_through_a_rename() {
    let lib = Library::new();
    let log = DaemonLog::new(lib.tmp.path());
    let dst = lib.dst(To::SameRoot);
    let child = lib.start_holding(&log, Some(&dst.join("T/sub/b")));
    lib.adopt();
    let plan_id = lib.plan(To::SameRoot);
    let mut peer = Peer::connect(&lib);
    assert!(peer.block(0) == lib.data[..BLOCK]);
    let apply = lib.apply_meanwhile(plan_id);
    lib.await_held();

    let names = |dir: &Path| tree(dir).into_keys().collect::<Vec<_>>();
    assert_eq!(
        (names(&dst), names(&lib.src())),
        (
            vec!["T/a".to_owned(), "T/sub/b".to_owned()],
            vec!["T/c".to_owned()]
        ),
        "not held part-way through the rename"
    );
    let last = peer.blocks() - 1;
    peer.request(last);
    assert!(
        !peer.heard_within(Duration::from_secs(3)),
        "libtorrent serves a torrent while its files are renamed: say so where the docs say \
         it does not"
    );
    lib.release();

    assert!(
        peer.answer(last) == lib.data[last * BLOCK..],
        "block {last}"
    );
    assert!(peer.all() == lib.data, "the peer got other bytes");
    drop(peer);
    let (code, body) = apply.join().unwrap();
    assert!(
        code == 200 && body.contains("\"status\":\"applied\""),
        "{code} {body}"
    );
    lib.assert_moved(To::SameRoot);
    child.stop();
}

/// A peer connected before a copy stays connected across it. libtorrent
/// queues a torrent's reads while its storage moves, so a block asked for
/// part-way arrives when the copy ends, whole and from the same connection.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_peer_downloads_across_a_copy() {
    let lib = Library::new();
    let log = DaemonLog::new(lib.tmp.path());
    let dst = lib.dst(To::OtherDevice);
    let child = lib.start_holding(&log, Some(&dst.join("T/sub/b")));
    lib.adopt();
    let plan_id = lib.plan(To::OtherDevice);
    let mut peer = Peer::connect(&lib);
    assert!(peer.block(0) == lib.data[..BLOCK]);
    let apply = lib.apply_meanwhile(plan_id);
    lib.await_held();

    peer.request(1);
    assert!(
        !peer.heard_within(Duration::from_secs(3)),
        "libtorrent serves a torrent while its storage is copied: say so where the docs say \
         it does not"
    );
    assert!(
        lib.src().join("T/a").exists() && lib.src().join("T/sub/b").exists(),
        "a source was removed before every file was copied"
    );
    lib.release();

    assert!(peer.answer(1) == lib.data[BLOCK..2 * BLOCK]);
    assert!(peer.all() == lib.data, "the peer got other bytes");
    drop(peer);
    let (code, body) = apply.join().unwrap();
    assert!(
        code == 200 && body.contains("\"status\":\"applied\""),
        "{code} {body}"
    );
    lib.assert_moved(To::OtherDevice);
    child.stop();
}
