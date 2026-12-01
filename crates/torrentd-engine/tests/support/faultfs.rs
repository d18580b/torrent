//! Filesystems that fail, mounted in a user and mount namespace of the test's
//! own, so no real one is filled, unmounted or broken and nothing outside the
//! namespace sees them.
//!
//! [`FaultFs`] is a FUSE filesystem the test serves itself, over the kernel's
//! own protocol: the kernel's page cache, `mmap` and errors are the real ones,
//! and the test decides what the device under them answers.

use std::fs::File;
use std::io::Read;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Set in the re-run that is inside the namespace.
const IN_NAMESPACE: &str = "TORRENTD_TEST_IN_MOUNT_NAMESPACE";
/// Set to `1` where a host that cannot make the namespace fails the test, as
/// it is for the upgrade suite's overlayfs test.
const REQUIRE_USERNS: &str = "TORRENTD_REQUIRE_USERNS";

/// Re-run `test` in a user and mount namespace, so it can mount a filesystem
/// nothing outside it sees, and fail with its output if it fails. Returns
/// `true` in the re-run, where the test body runs.
///
/// Ubuntu's AppArmor can deny an unprivileged namespace its capabilities.
/// Only where the kernel says it does is the test skipped, saying so past the
/// output the test harness captures; with `TORRENTD_REQUIRE_USERNS=1`, which
/// CI sets, it fails there instead.
pub fn in_mount_namespace(test: &str) -> bool {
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
        let _ = writeln!(
            std::io::stderr(),
            "{test}: SKIPPED, AppArmor keeps this user from mounting in a namespace"
        );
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
pub struct SmallFs(PathBuf);

impl SmallFs {
    pub fn mount(at: PathBuf, bytes: usize) -> Self {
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

    /// Fill what is left of it with a file, which the caller removes to make
    /// room again.
    pub fn fill(&self) -> PathBuf {
        let path = self.0.join("ballast");
        let mut ballast = File::create(&path).unwrap();
        for chunk in [64 << 10, 4 << 10, 1] {
            let bytes = vec![0xAA; chunk];
            let full = loop {
                if let Err(e) = ballast.write_all(&bytes) {
                    break e;
                }
            };
            assert_eq!(full.raw_os_error(), Some(libc::ENOSPC), "{full}");
        }
        path
    }
}

impl Drop for SmallFs {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg("-l").arg(&self.0).status();
    }
}

const ROOT: u64 = 1;
const FILE: u64 = 2;
const NOWHERE: u64 = u64::MAX;

#[derive(Default)]
struct Shared {
    /// A read overlapping the byte range `[from, to)` answers `EIO`.
    from: AtomicU64,
    to: AtomicU64,
    /// Every other read answers its bytes inverted.
    garbled: AtomicBool,
    /// Bytes answered to reads.
    served: AtomicU64,
    /// Reads answered `EIO`.
    faults: AtomicU64,
    /// Attempts to change anything.
    changes: AtomicU64,
}

/// A FUSE filesystem of one read-only file, mounted over a directory.
///
/// A read of the range [`break_range`](Self::break_range) set fails with
/// `EIO`, and so does everything that would change the filesystem.
pub struct FaultFs {
    at: PathBuf,
    dev: File,
    shared: Arc<Shared>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl FaultFs {
    pub fn mount(at: &Path, name: &str, data: Vec<u8>) -> Self {
        let dev = File::options()
            .read(true)
            .write(true)
            .open("/dev/fuse")
            .expect("open /dev/fuse");
        // SAFETY: plain getters.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let options = format!(
            "fd={},rootmode=40000,user_id={uid},group_id={gid}\0",
            dev.as_raw_fd()
        );
        let target = std::ffi::CString::new(at.as_os_str().as_bytes()).unwrap();
        // SAFETY: every pointer is to a NUL-terminated string that outlives
        // the call.
        let mounted = unsafe {
            libc::mount(
                c"torrentd-test".as_ptr(),
                target.as_ptr(),
                c"fuse".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                options.as_ptr().cast(),
            )
        };
        assert_eq!(mounted, 0, "mount: {}", std::io::Error::last_os_error());

        let shared = Arc::new(Shared::default());
        shared.from.store(NOWHERE, Ordering::SeqCst);
        let server = Server {
            dev: dev.try_clone().unwrap(),
            name: name.to_owned(),
            data,
            owner: (uid, gid),
            shared: Arc::clone(&shared),
        };
        let fs = Self {
            at: at.to_owned(),
            dev,
            shared,
            server: Some(std::thread::spawn(move || server.run())),
        };
        // Returns once the kernel and the server have agreed on the protocol,
        // before which a notification is refused.
        std::fs::metadata(at.join(name)).expect("stat the file just mounted");
        fs
    }

    /// From now on a read of any of the bytes in `[from, to)` fails. Pages
    /// already cached are dropped, so they are read again.
    pub fn break_range(&self, from: usize, to: usize) {
        self.shared.to.store(to as u64, Ordering::SeqCst);
        self.shared.from.store(from as u64, Ordering::SeqCst);
        self.drop_cache();
    }

    /// From now on every byte that can be read is the wrong one.
    pub fn garble(&self) {
        self.shared.garbled.store(true, Ordering::SeqCst);
        self.drop_cache();
    }

    /// The device works again.
    pub fn repair(&self) {
        self.shared.garbled.store(false, Ordering::SeqCst);
        self.shared.from.store(NOWHERE, Ordering::SeqCst);
        self.drop_cache();
    }

    /// Drop the file's pages from the kernel's cache, as memory pressure does
    /// to those of a payload larger than memory.
    pub fn drop_cache(&self) {
        let mut note = Vec::new();
        note.extend_from_slice(&40u32.to_ne_bytes());
        note.extend_from_slice(&2i32.to_ne_bytes()); // FUSE_NOTIFY_INVAL_INODE
        note.extend_from_slice(&0u64.to_ne_bytes());
        note.extend_from_slice(&FILE.to_ne_bytes());
        note.extend_from_slice(&0i64.to_ne_bytes());
        note.extend_from_slice(&(-1i64).to_ne_bytes());
        match (&self.dev).write(&note) {
            Ok(_) => {}
            // Nothing has looked the file up yet, so nothing is cached.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => panic!("drop the page cache: {e}"),
        }
    }

    pub fn served(&self) -> u64 {
        self.shared.served.load(Ordering::SeqCst)
    }

    pub fn faults(&self) -> u64 {
        self.shared.faults.load(Ordering::SeqCst)
    }

    /// Attempts to create, write, rename, truncate or remove anything.
    pub fn changes(&self) -> u64 {
        self.shared.changes.load(Ordering::SeqCst)
    }

    /// Force-unmount it, whatever is using it: every request in flight and
    /// every later read of a file still open fails.
    pub fn force_unmount(mut self) {
        self.unmount();
    }

    fn unmount(&mut self) {
        let Some(server) = self.server.take() else {
            return;
        };
        let at = std::ffi::CString::new(self.at.as_os_str().as_bytes()).unwrap();
        // SAFETY: `at` is a NUL-terminated string. The first aborts the
        // connection, whether or not it can unmount; the second detaches a
        // mount that is still busy.
        unsafe {
            if libc::umount2(at.as_ptr(), libc::MNT_FORCE) != 0 {
                libc::umount2(at.as_ptr(), libc::MNT_DETACH);
            }
        }
        // The device reads as gone once the connection is aborted.
        let _ = server.join();
    }
}

impl Drop for FaultFs {
    fn drop(&mut self) {
        self.unmount();
    }
}

/// Answers the kernel's requests until the connection is gone. The layouts
/// are `<linux/fuse.h>`'s, protocol 7.31.
struct Server {
    dev: File,
    name: String,
    data: Vec<u8>,
    owner: (u32, u32),
    shared: Arc<Shared>,
}

impl Server {
    fn run(mut self) {
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = match self.dev.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.raw_os_error() == Some(libc::ENODEV) => return,
                // ENOENT: the request was interrupted before it was read.
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ENOENT | libc::EINTR | libc::EAGAIN)
                    ) =>
                {
                    continue
                }
                Err(e) => panic!("read /dev/fuse: {e}"),
            };
            let opcode = u32_at(&buf, 4);
            let unique = u64_at(&buf, 8);
            // FORGET, INTERRUPT and BATCH_FORGET take no answer.
            if matches!(opcode, 2 | 36 | 42) {
                continue;
            }
            let (error, body) = match self.answer(opcode, u64_at(&buf, 16), &buf[40..n]) {
                Ok(body) => (0, body),
                Err(errno) => (-errno, Vec::new()),
            };
            let mut out = Vec::with_capacity(16 + body.len());
            out.extend_from_slice(&(16 + body.len() as u32).to_ne_bytes());
            out.extend_from_slice(&error.to_ne_bytes());
            out.extend_from_slice(&unique.to_ne_bytes());
            out.extend_from_slice(&body);
            // A request aborted meanwhile takes no answer.
            let _ = self.dev.write(&out);
        }
    }

    fn answer(&self, opcode: u32, node: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        let mut out = Vec::new();
        match opcode {
            // LOOKUP
            1 => {
                let name = body.split(|b| *b == 0).next().unwrap_or_default();
                if node != ROOT || name != self.name.as_bytes() {
                    return Err(libc::ENOENT);
                }
                out.extend_from_slice(&FILE.to_ne_bytes());
                out.extend_from_slice(&[0; 32]);
                self.push_attr(&mut out, FILE);
            }
            // GETATTR
            3 => {
                out.extend_from_slice(&[0; 16]);
                self.push_attr(&mut out, node);
            }
            // OPEN for writing
            14 if u32_at(body, 0) & libc::O_ACCMODE as u32 != libc::O_RDONLY as u32 => {
                return self.change();
            }
            // OPEN, OPENDIR
            14 | 27 => out.extend_from_slice(&[0; 16]),
            // READ
            15 => {
                let len = self.data.len();
                let from = (u64_at(body, 8) as usize).min(len);
                let to = (from + u32_at(body, 16) as usize).min(len);
                let bad_from = self.shared.from.load(Ordering::SeqCst);
                let bad_to = self.shared.to.load(Ordering::SeqCst);
                if bad_from < to as u64 && (from as u64) < bad_to {
                    self.shared.faults.fetch_add(1, Ordering::SeqCst);
                    return Err(libc::EIO);
                }
                let served = &self.data[from..to];
                self.shared
                    .served
                    .fetch_add(served.len() as u64, Ordering::SeqCst);
                if self.shared.garbled.load(Ordering::SeqCst) {
                    out.extend(served.iter().map(|b| !b));
                } else {
                    out.extend_from_slice(served);
                }
            }
            // READDIR
            28 => {
                if u64_at(body, 8) == 0 {
                    out.extend_from_slice(&FILE.to_ne_bytes());
                    out.extend_from_slice(&1u64.to_ne_bytes());
                    out.extend_from_slice(&(self.name.len() as u32).to_ne_bytes());
                    out.extend_from_slice(&u32::from(libc::DT_REG).to_ne_bytes());
                    out.extend_from_slice(self.name.as_bytes());
                    out.resize(out.len().next_multiple_of(8), 0);
                }
            }
            // STATFS
            17 => out.extend_from_slice(&[0; 80]),
            // RELEASE, FLUSH, RELEASEDIR, DESTROY
            18 | 25 | 29 | 38 => {}
            // INIT
            26 => {
                out.extend_from_slice(&7u32.to_ne_bytes());
                out.extend_from_slice(&31u32.to_ne_bytes());
                out.extend_from_slice(&u32_at(body, 8).to_ne_bytes()); // readahead
                out.extend_from_slice(&0u32.to_ne_bytes());
                out.extend_from_slice(&0u32.to_ne_bytes());
                out.extend_from_slice(&4096u32.to_ne_bytes()); // max_write
                out.resize(64, 0);
            }
            // SETATTR, SYMLINK, MKNOD, MKDIR, UNLINK, RMDIR, RENAME, LINK,
            // WRITE, CREATE, FALLOCATE, RENAME2
            4 | 6 | 8 | 9 | 10 | 11 | 12 | 13 | 16 | 35 | 43 | 45 => return self.change(),
            _ => return Err(libc::ENOSYS),
        }
        Ok(out)
    }

    fn change(&self) -> Result<Vec<u8>, i32> {
        self.shared.changes.fetch_add(1, Ordering::SeqCst);
        Err(libc::EIO)
    }

    /// A `fuse_attr`.
    fn push_attr(&self, out: &mut Vec<u8>, node: u64) {
        let (mode, size) = if node == ROOT {
            (libc::S_IFDIR | 0o755, 0)
        } else {
            (libc::S_IFREG | 0o644, self.data.len() as u64)
        };
        for v in [node, size, size.div_ceil(512), 0, 0, 0] {
            out.extend_from_slice(&v.to_ne_bytes());
        }
        for v in [0, 0, 0, mode, 1, self.owner.0, self.owner.1, 0, 4096, 0] {
            out.extend_from_slice(&v.to_ne_bytes());
        }
    }
}

fn u32_at(buf: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap())
}

fn u64_at(buf: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(buf[at..at + 8].try_into().unwrap())
}
