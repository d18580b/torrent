//! Durable file writes, batched onto a thread of their own.
//!
//! The resume and `.torrent` stores each wrote a file as temp file → `fsync`
//! → `rename` → `fsync(dir)`: two synchronous flushes per file, on the alert
//! loop's thread. At 100K torrents a resume sweep or the shutdown drain is
//! 200K flushes, serialised, with every alert queued behind them — and the
//! alert queue is bounded, so the loop falling behind is also how alerts get
//! dropped.
//!
//! [`BatchWriter`] takes those writes off the caller's thread. A write is
//! queued and returns at once; the writer thread takes whatever has queued up,
//! and for the whole batch:
//!
//! 1. opens each directory, then writes every temp file, without flushing
//!    each;
//! 2. flushes each filesystem once with `syncfs(2)` through the directory
//!    opened in step 1, so every temp file's data is on disk before any
//!    rename can expose it. The descriptor predates the writes because
//!    `syncfs` reports a writeback error only to descriptors opened before
//!    it was recorded: one opened after could see a clean flush while a temp
//!    file's data was lost, and the rename would replace a good file with it;
//! 3. renames every temp file over its target;
//! 4. `fsync`s each directory once, so the renames are durable. This step is
//!    best effort: a failure is logged once per directory, counted every
//!    time, and does not fail the writes (see `sync_dir`).
//!
//! The atomicity is the per-file protocol's: a crash at any point leaves each
//! target either whole-old or whole-new. What changes is that the flushes are
//! paid per batch rather than per file.
//!
//! A queued write stays visible to [`BatchWriter::pending`] until it is on
//! disk, so a reader never sees a torrent's file missing between the queue and
//! the rename. A write's rename happens under the queue's lock and only while
//! the write is still the newest queued for its path, and
//! [`BatchWriter::delete_now`] drops the queued write and unlinks under that
//! same lock, so a queued write can never land after (and resurrect) a delete
//! that followed it — without the delete, which the alert loop calls when a
//! torrent is removed, waiting out a batch's flushes. [`BatchWriter::write_now`],
//! the API's synchronous path, drops the queued write the same way and then
//! flushes its own file through a temp file of its own, so it does not wait
//! out a batch either.
//!
//! `syncfs(2)` flushes the whole filesystem holding the state directory, not
//! only the batch's files, so a batch's flush also pays for whatever else is
//! dirty there — torrent payload, where it shares that filesystem. Only the
//! writer thread and [`BatchWriter::flush`] wait on it.

use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

use libtorrent_safe::InfoHash;
use parking_lot::Condvar;
use parking_lot::Mutex;
use tracing::debug;
use tracing::warn;

use crate::profile::ProfileId;
use crate::resume_store::Payload;
use crate::resume_store::PayloadSyncError;

/// One durable-write step, as the tests see it. Every step that orders a
/// write against a crash is recorded where it succeeds, so a test can assert
/// the protocol's order (data, flush, rename, directory flush) rather than
/// only its end state, which a crash-free run reaches in any order.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// This directory was opened for the `syncfs(2)` that flushes a batch.
    OpenDir(PathBuf),
    /// The temp file at this path was written, not yet flushed.
    Write(PathBuf),
    /// The file at this path was `fsync`ed.
    SyncFile(PathBuf),
    /// `syncfs(2)` ran on the filesystem holding this directory.
    SyncFs(PathBuf),
    /// A temp file was renamed over this target.
    Rename(PathBuf),
    /// This file was unlinked.
    Unlink(PathBuf),
    /// This directory was `fsync`ed.
    SyncDir(PathBuf),
}

/// Every [`Step`] this process has taken, from any thread: the batch runs on
/// the writer's thread or the caller's, whichever takes it first. Tests share
/// the process, so each reads only the steps under its own directory.
#[cfg(test)]
static STEPS: std::sync::Mutex<Vec<Step>> = std::sync::Mutex::new(Vec::new());

/// Record a step for the tests. Outside them `step` is never called, so the
/// seam costs nothing.
#[inline]
pub(crate) fn record(step: impl FnOnce() -> Step) {
    #[cfg(test)]
    STEPS.lock().unwrap().push(step());
    #[cfg(not(test))]
    // ignore-result: a closure, not a result; outside tests it goes unused.
    let _ = step;
}

/// Every step recorded so far whose path lies under `root`, in order.
#[cfg(test)]
pub(crate) fn steps_under(root: &Path) -> Vec<Step> {
    STEPS
        .lock()
        .unwrap()
        .iter()
        .filter(|s| {
            let (Step::OpenDir(p)
            | Step::Write(p)
            | Step::SyncFile(p)
            | Step::SyncFs(p)
            | Step::Rename(p)
            | Step::Unlink(p)
            | Step::SyncDir(p)) = s;
            p.starts_with(root)
        })
        .cloned()
        .collect()
}

/// How long the writer waits after its first queued write before taking the
/// batch, so a burst — a resume sweep, the shutdown drain — is flushed as a
/// few batches rather than one flush per file.
const COALESCE: Duration = Duration::from_millis(50);

/// Called from the writer thread for every queued write that failed. The
/// caller that queued it has long since returned `Ok`, so this is the only
/// place the failure can be counted.
pub type WriteErrorHook = Arc<dyn Fn(&ProfileId, &InfoHash, &io::Error) + Send + Sync>;

#[derive(Clone)]
struct Queued {
    generation: u64,
    profile: ProfileId,
    ih: InfoHash,
    data: Arc<[u8]>,
    /// Flushed before `data` is written, which makes claims about it.
    payload: Option<Arc<Payload>>,
}

#[derive(Default)]
struct Pending {
    by_path: HashMap<PathBuf, Queued>,
    next_generation: u64,
}

struct Shared {
    pending: Mutex<Pending>,
    wake: Condvar,
    /// Held for the whole of a batch, so the thread's batches and
    /// [`BatchWriter::flush`] do not run at once.
    io: Mutex<()>,
    /// The targets a payload flush failed for. The kernel reports a writeback
    /// error once and then counts the lost pages clean, so a later flush of
    /// the same payload succeeds without it being on disk. No write that
    /// depends on that payload is performed again in this process: the file
    /// already there makes only claims an earlier flush stood behind.
    payload_lost: Mutex<HashSet<PathBuf>>,
    stop: AtomicBool,
    /// Set by the writer thread as it dies by a panic. See [`DeathWatch`].
    dead: AtomicBool,
    on_error: Option<WriteErrorHook>,
}

/// A thread that performs queued durable writes in batches. See the module
/// docs.
pub struct BatchWriter {
    shared: Arc<Shared>,
    thread: Option<thread::JoinHandle<()>>,
}

impl std::fmt::Debug for BatchWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchWriter")
            .field("pending", &self.shared.pending.lock().by_path.len())
            .finish_non_exhaustive()
    }
}

impl BatchWriter {
    /// Start the writer thread, named `name`.
    pub fn spawn(name: &str, on_error: Option<WriteErrorHook>) -> Self {
        let shared = Arc::new(Shared {
            pending: Mutex::new(Pending::default()),
            wake: Condvar::new(),
            io: Mutex::new(()),
            payload_lost: Mutex::new(HashSet::new()),
            stop: AtomicBool::new(false),
            dead: AtomicBool::new(false),
            on_error,
        });
        let thread = thread::Builder::new()
            .name(name.into())
            .spawn({
                let shared = Arc::clone(&shared);
                move || {
                    let _watch = DeathWatch(&shared);
                    run(&shared)
                }
            })
            .expect("spawn batch writer thread");
        Self {
            shared,
            thread: Some(thread),
        }
    }

    /// Queue `data` to replace `path`. A write already queued for `path` is
    /// superseded: only the newest reaches the disk.
    pub fn enqueue(&self, path: PathBuf, profile: &ProfileId, ih: &InfoHash, data: &[u8]) {
        self.queue(path, profile, ih, data, None);
    }

    /// [`BatchWriter::enqueue`], with `payload` flushed, on the writer's
    /// thread, before `data` is written. A flush that fails fails this write
    /// and every later one for `path`, until it is deleted; a payload that
    /// could not be reached to be flushed fails this write alone.
    pub fn enqueue_after(
        &self,
        path: PathBuf,
        profile: &ProfileId,
        ih: &InfoHash,
        data: &[u8],
        payload: Payload,
    ) {
        self.queue(path, profile, ih, data, Some(Arc::new(payload)));
    }

    fn queue(
        &self,
        path: PathBuf,
        profile: &ProfileId,
        ih: &InfoHash,
        data: &[u8],
        payload: Option<Arc<Payload>>,
    ) {
        let mut p = self.shared.pending.lock();
        p.next_generation += 1;
        let generation = p.next_generation;
        p.by_path.insert(
            path,
            Queued {
                generation,
                profile: profile.clone(),
                ih: *ih,
                data: Arc::from(data),
                payload,
            },
        );
        self.shared.wake.notify_one();
    }

    /// The bytes queued for `path` and not yet on disk, if any.
    pub fn pending(&self, path: &Path) -> Option<Arc<[u8]>> {
        self.shared
            .pending
            .lock()
            .by_path
            .get(path)
            .map(|q| Arc::clone(&q.data))
    }

    /// Write `path` now, durably, superseding anything queued for it. Never
    /// waits for a batch, as [`BatchWriter::delete_now`] does not: the API's
    /// add calls this, and a batch holds its I/O lock across a `syncfs` of
    /// the whole filesystem.
    ///
    /// Dropping the queued write under the queue's lock is what keeps a batch
    /// that already took it from landing over this one: its rename finds the
    /// write no longer queued and is skipped. The temp file is this path's
    /// own, so a batch writing or removing `<path>.tmp` meanwhile cannot touch
    /// it.
    pub fn write_now(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        self.shared.pending.lock().by_path.remove(path);
        write_atomic_via(path, &now_tmp_for(path), data)
    }

    /// Delete `path` now, dropping anything queued for it. A missing file is
    /// not an error. Never waits for a batch: see the module docs.
    pub fn delete_now(&self, path: &Path) -> io::Result<()> {
        let mut p = self.shared.pending.lock();
        p.by_path.remove(path);
        self.shared.payload_lost.lock().remove(path);
        remove_if_present(path)
    }

    /// Perform everything queued so far, on the caller's thread, and return
    /// once it is durable. Failures go to the error hook, as on the thread.
    pub fn flush(&self) {
        run_batch(&self.shared);
    }

    /// Writes queued and not yet on disk.
    pub fn pending_len(&self) -> usize {
        self.shared.pending.lock().by_path.len()
    }

    /// Whether the writer thread is still running: false once it has died
    /// by a panic. A dead writer takes no more batches, so what is queued
    /// reaches the disk only through [`BatchWriter::flush`].
    pub fn is_alive(&self) -> bool {
        !self.shared.dead.load(Ordering::SeqCst)
    }

    /// Run `f` with no batch in progress and none starting until it returns.
    pub(crate) fn between_batches<R>(&self, f: impl FnOnce() -> R) -> R {
        let _io = self.shared.io.lock();
        f()
    }
}

/// Remove every temp file a write to `<infohash><suffix>` in `dir` leaves
/// behind when the process dies between writing it and renaming it:
/// `<infohash><suffix>.tmp` (a batch's or [`write_atomic`]'s) and
/// `<infohash><suffix>.now.tmp` ([`BatchWriter::write_now`]'s). Returns how
/// many it removed. A missing directory holds none.
///
/// Only names whose info-hash `is_name` accepts are touched, so nothing the
/// stores did not write is removed. Meant for boot, before anything writes:
/// a temp file a write is still filling would be removed from under it, and
/// that write would then fail. A file that cannot be removed is logged and
/// skipped; it is never read, and the next write for its torrent replaces
/// it.
pub(crate) fn remove_stale_temps(
    dir: &Path,
    suffix: &str,
    is_name: impl Fn(&str) -> bool,
) -> io::Result<usize> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut removed = 0;
    for entry in entries {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(target) = name
            .strip_suffix(".now.tmp")
            .or_else(|| name.strip_suffix(".tmp"))
        else {
            continue;
        };
        if !target.strip_suffix(suffix).is_some_and(&is_name) {
            continue;
        }
        let path = dir.join(name);
        match remove_if_present(&path) {
            Ok(()) => removed += 1,
            Err(e) => warn!(
                target: "torrentd_engine::batch_writer",
                file = %path.display(),
                error.cause = %e,
                "could not remove a temp file left by an interrupted write",
            ),
        }
    }
    Ok(removed)
}

impl Drop for BatchWriter {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        {
            let _p = self.shared.pending.lock();
            self.shared.wake.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let name = t.thread().name().unwrap_or("batch writer").to_owned();
            if t.join().is_err() {
                // `DeathWatch` reported the death when it happened; this says
                // what it cost, now that the writer is being let go of.
                tracing::error!(
                    target: "torrentd_engine::batch_writer",
                    thread = %name,
                    pending = self.shared.pending.lock().by_path.len(),
                    "the batch writer thread had died by a panic; writes queued since then \
                     reached the disk only where a flush wrote them",
                );
            }
        }
    }
}

/// Every batch writer thread that has died by a panic in this process.
static WRITER_DEATHS: AtomicU64 = AtomicU64::new(0);

/// How many batch writer threads have died by a panic in this process. A
/// writer never comes back from one, so any nonzero count means some store's
/// queued writes have stopped reaching the disk: the liveness a probe reads.
/// Process-wide for the reason [`dir_fsync_errors`] is; the exporter reads
/// it at scrape time as `batch_writer_deaths_total`.
pub fn writer_deaths() -> u64 {
    WRITER_DEATHS.load(Ordering::Relaxed)
}

/// Held by the writer thread for its whole life. Dropped while the thread
/// unwinds from a panic, it marks the writer dead, counts it in
/// [`writer_deaths`] and logs it at ERROR, at the moment it happens: the
/// thread is joined only when the writer is dropped, at shutdown, and until
/// then nothing else would notice that resume saves had stopped.
struct DeathWatch<'a>(&'a Shared);

impl Drop for DeathWatch<'_> {
    fn drop(&mut self) {
        if !thread::panicking() {
            return;
        }
        self.0.dead.store(true, Ordering::SeqCst);
        WRITER_DEATHS.fetch_add(1, Ordering::Relaxed);
        // `try_lock`: the queue's lock is released by the time this runs,
        // since its guard lived in a frame the unwind has already left, but
        // a count is not worth a deadlock if it were not.
        let pending = self.0.pending.try_lock().map(|p| p.by_path.len());
        tracing::error!(
            target: "torrentd_engine::batch_writer",
            thread = thread::current().name().unwrap_or("batch writer"),
            pending = ?pending,
            "the batch writer thread died by a panic; queued writes no longer reach the disk \
             until the shutdown drain flushes them, so restart the daemon",
        );
    }
}

fn run(shared: &Shared) {
    loop {
        {
            let mut p = shared.pending.lock();
            while p.by_path.is_empty() && !shared.stop.load(Ordering::SeqCst) {
                shared.wake.wait(&mut p);
            }
            if p.by_path.is_empty() {
                return;
            }
        }
        if !shared.stop.load(Ordering::SeqCst) {
            thread::sleep(COALESCE);
        }
        run_batch(shared);
    }
}

/// The temp file a write to `path` goes through: `<path>.tmp`, in the same
/// directory so the rename cannot cross a filesystem.
fn tmp_for(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// The temp file [`BatchWriter::write_now`] goes through, distinct from a
/// batch's: `<path>.now.tmp`.
fn now_tmp_for(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".now.tmp");
    PathBuf::from(s)
}

fn run_batch(shared: &Shared) {
    let _io = shared.io.lock();
    let batch: Vec<(PathBuf, Queued)> = shared
        .pending
        .lock()
        .by_path
        .iter()
        .map(|(p, q)| (p.clone(), q.clone()))
        .collect();
    if batch.is_empty() {
        return;
    }

    let report = |q: &Queued, path: &Path, e: &io::Error| {
        warn!(
            target: "torrentd_engine::batch_writer",
            profile_id = %q.profile,
            infohash = %q.ih,
            file = %path.display(),
            error.cause = %e,
            "queued write failed",
        );
        if let Some(hook) = &shared.on_error {
            hook(&q.profile, &q.ih, e);
        }
    };

    // 0. Each directory, created and opened before any temp file in it is
    //    written. `syncfs(2)` reports a writeback error only to a descriptor
    //    opened before the error was recorded (the filesystem's errseq is
    //    sampled at open), so a descriptor opened after the temp files were
    //    written and closed can miss an EIO on them, and step 3 would then
    //    rename a file whose data never reached the disk over a good one.
    let mut dir_fds: HashMap<PathBuf, Result<fs::File, io::ErrorKind>> = HashMap::new();
    for (path, _) in &batch {
        let dir = path.parent().unwrap_or(Path::new("."));
        if dir_fds.contains_key(dir) {
            continue;
        }
        let r = fs::create_dir_all(dir).and_then(|()| fs::File::open(dir));
        if r.is_ok() {
            record(|| Step::OpenDir(dir.to_path_buf()));
        }
        dir_fds.insert(dir.to_path_buf(), r.map_err(|e| e.kind()));
    }

    // 1. Every temp file, unflushed.
    let mut written: Vec<(&PathBuf, &Queued)> = Vec::with_capacity(batch.len());
    for (path, q) in &batch {
        let dir = path.parent().unwrap_or(Path::new("."));
        let r = (|| {
            if let Some(Err(kind)) = dir_fds.get(dir) {
                return Err(io::Error::from(*kind));
            }
            if let Some(payload) = &q.payload {
                sync_payload(shared, path, payload)?;
            }
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(tmp_for(path))?;
            f.write_all(&q.data)?;
            record(|| Step::Write(tmp_for(path)));
            Ok(())
        })();
        match r {
            Ok(()) => written.push((path, q)),
            Err(e) => {
                // ignore-result: the write's own error is reported below; a
                // temp file left behind is never read, and the path's next
                // write truncates it.
                let _ = fs::remove_file(tmp_for(path));
                report(q, path, &e);
            }
        }
    }

    // 2. One flush per filesystem. A directory whose flush fails has its
    //    temp files abandoned: renaming them could expose data that never
    //    reached the disk.
    let mut dirs: Vec<PathBuf> = written
        .iter()
        .map(|(p, _)| p.parent().unwrap_or(Path::new(".")).to_path_buf())
        .collect();
    dirs.sort();
    dirs.dedup();
    let mut flushed_devices: HashMap<u64, Result<(), io::ErrorKind>> = HashMap::new();
    let mut dir_ok: HashMap<PathBuf, Result<(), io::ErrorKind>> = HashMap::new();
    for dir in &dirs {
        let d = match dir_fds.get(dir) {
            Some(Ok(d)) => Ok(d),
            Some(Err(kind)) => Err(io::Error::from(*kind)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        };
        let r = d.and_then(|d| {
            let dev = d.metadata()?.dev();
            if let Some(done) = flushed_devices.get(&dev) {
                return done.map_err(io::Error::from);
            }
            let r = syncfs(d);
            if r.is_ok() {
                record(|| Step::SyncFs(dir.clone()));
            }
            flushed_devices.insert(dev, r.as_ref().map(|_| ()).map_err(|e| e.kind()));
            r
        });
        dir_ok.insert(dir.clone(), r.map_err(|e| e.kind()));
    }

    // 3. Renames, then 4. one fsync per directory. Each rename happens under
    //    the queue's lock and only while this write is still the one queued:
    //    one deleted or superseded since the batch was taken is dropped, so it
    //    cannot land over the delete or the newer write.
    for (path, q) in written {
        let dir = path.parent().unwrap_or(Path::new("."));
        let r = {
            let p = shared.pending.lock();
            let current = p
                .by_path
                .get(path)
                .is_some_and(|now| now.generation == q.generation);
            if !current {
                // ignore-result: a temp file left behind is never read, and
                // the path's next write truncates it.
                let _ = fs::remove_file(tmp_for(path));
                continue;
            }
            match dir_ok.get(dir) {
                Some(Err(kind)) => Err(io::Error::from(*kind)),
                _ => fs::rename(tmp_for(path), path)
                    .inspect(|()| record(|| Step::Rename(path.clone()))),
            }
        };
        if let Err(e) = r {
            // ignore-result: the rename's own error is reported below; a
            // temp file left behind is never read, and the path's next write
            // truncates it.
            let _ = fs::remove_file(tmp_for(path));
            report(q, path, &e);
        }
    }
    for dir in &dirs {
        // Best effort, as the per-file protocol always was: the data is
        // already on disk, and only the new name may not be. See `sync_dir`.
        sync_dir(dir);
    }

    // Done with these, success or not; a write queued for the same path
    // meanwhile carries a newer generation and stays.
    let mut p = shared.pending.lock();
    for (path, q) in &batch {
        if p.by_path
            .get(path)
            .is_some_and(|now| now.generation == q.generation)
        {
            p.by_path.remove(path);
        }
    }
}

/// Flush the payload the write to `path` makes claims about, or refuse where
/// an earlier flush of it failed.
fn sync_payload(shared: &Shared, path: &Path, payload: &Payload) -> io::Result<()> {
    if shared.payload_lost.lock().contains(path) {
        return Err(io::Error::other(
            "an earlier flush of the payload it claims failed; restart the daemon to load the \
             torrent from what was saved before",
        ));
    }
    payload.sync().map_err(|e| {
        if matches!(e, PayloadSyncError::Lost(_)) {
            shared.payload_lost.lock().insert(path.to_path_buf());
        }
        e.into()
    })
}

/// `syncfs(2)` on the filesystem holding `f`.
fn syncfs(f: &fs::File) -> io::Result<()> {
    // SAFETY: `f` is an open descriptor for the duration of the call, and
    // `syncfs` reads nothing through it but the filesystem it names.
    let rc = unsafe { libc::syncfs(f.as_raw_fd()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Replace `path` with `data` durably: temp file → `fsync` → `rename` →
/// `fsync(dir)`. A crash at any point leaves the previous file intact. The
/// directory `fsync` is best effort; see `sync_dir`.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    write_atomic_via(path, &tmp_for(path), data)
}

/// [`write_atomic`] through the temp file `tmp`.
fn write_atomic_via(path: &Path, tmp: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(tmp)?;
        f.write_all(data)?;
        record(|| Step::Write(tmp.to_path_buf()));
        f.sync_all()?;
        record(|| Step::SyncFile(tmp.to_path_buf()));
    }
    fs::rename(tmp, path)?;
    record(|| Step::Rename(path.to_path_buf()));
    // Best effort: the file itself is already durable. See `sync_dir`.
    sync_dir(dir);
    Ok(())
}

/// Directories whose last `fsync` failed. See [`sync_dir`].
fn dir_sync_failures() -> &'static Mutex<HashSet<PathBuf>> {
    static FAILED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    FAILED.get_or_init(Mutex::default)
}

/// Every directory `fsync` that has failed in this process. See [`sync_dir`].
static DIR_FSYNC_ERRORS: AtomicU64 = AtomicU64::new(0);

/// How many directory `fsync`s have failed in this process, every one of them
/// rather than only those [`sync_dir`] logged. Process-wide, because the
/// writes that sync a directory ([`write_atomic`] and every [`BatchWriter`])
/// hold no metrics sink; the exporter reads it at scrape time as
/// `dir_fsync_errors_total`.
pub fn dir_fsync_errors() -> u64 {
    DIR_FSYNC_ERRORS.load(Ordering::Relaxed)
}

/// `fsync` `dir`, so a rename into it, or an unlink from it, survives a power
/// loss.
///
/// Best effort: a failure does not fail the write. The renamed file's data is
/// already on disk, and a filesystem that refuses to fsync a directory refuses
/// it every time, so failing the write would fail every write there. What a
/// failure risks is the rename: a power loss can revert the name to the
/// previous file, or to none. That is logged, once per directory until it next
/// syncs, so a rename that may not be durable no longer looks like one that is.
/// Every failure, logged or not, is counted in [`dir_fsync_errors`].
pub(crate) fn sync_dir(dir: &Path) {
    let r = fs::File::open(dir).and_then(|d| d.sync_all());
    match &r {
        Ok(()) => record(|| Step::SyncDir(dir.to_path_buf())),
        Err(_) => {
            DIR_FSYNC_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
    }
    note_dir_sync(dir_sync_failures(), dir, &r);
}

/// Record the outcome of syncing `dir` in `failed`: warn on a failure the first
/// time since `dir` last synced, and only note it at debug after that. Returns
/// whether it warned.
fn note_dir_sync(failed: &Mutex<HashSet<PathBuf>>, dir: &Path, r: &io::Result<()>) -> bool {
    match r {
        Ok(()) => {
            let mut failed = failed.lock();
            if !failed.is_empty() {
                failed.remove(dir);
            }
            false
        }
        Err(e) => {
            let first = failed.lock().insert(dir.to_path_buf());
            if first {
                warn!(
                    target: "torrentd_engine::batch_writer",
                    dir = %dir.display(),
                    error.cause = %e,
                    "directory fsync failed; renames into it may not survive a power loss \
                     (logged once until the directory syncs again)",
                );
            } else {
                debug!(
                    target: "torrentd_engine::batch_writer",
                    dir = %dir.display(),
                    error.cause = %e,
                    "directory fsync failed again",
                );
            }
            first
        }
    }
}

/// Remove `path`; a missing file is not an error.
pub fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            record(|| Step::Unlink(path.to_path_buf()));
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn ih(b: u8) -> InfoHash {
        InfoHash([b; 20])
    }

    #[test]
    fn a_queued_write_is_visible_until_it_lands_and_on_disk_after() {
        let dir = tempdir().unwrap();
        let w = BatchWriter::spawn("test-writer", None);
        let path = dir.path().join("p").join("a.resume");
        w.enqueue(path.clone(), &ProfileId::new("p"), &ih(1), b"one");
        // Queued or already written: either way a reader sees the bytes.
        let seen = w
            .pending(&path)
            .map(|b| b.to_vec())
            .or_else(|| fs::read(&path).ok());
        assert_eq!(seen.as_deref(), Some(&b"one"[..]));
        w.flush();
        assert_eq!(w.pending_len(), 0);
        assert_eq!(fs::read(&path).unwrap(), b"one");
        assert!(!tmp_for(&path).exists(), "no temp file is left behind");
    }

    /// Where `want` first happened in `steps`; a step that never happened
    /// fails the test, naming everything that did.
    fn at(steps: &[Step], want: &Step) -> usize {
        steps
            .iter()
            .position(|s| s == want)
            .unwrap_or_else(|| panic!("{want:?} never happened; the steps were {steps:?}"))
    }

    /// A crash between a rename and the flush of the data it names leaves a
    /// target that is neither the old file nor the new one. The batch is
    /// safe only in this order: every temp file written, the filesystem
    /// flushed, then the renames, then the directory flushed so the renames
    /// survive a power loss. A crash-free run ends in the same files
    /// whatever the order, so the order is what this asserts.
    #[test]
    fn a_batch_flushes_before_any_rename_exposes_it() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let w = BatchWriter::spawn("test-writer", None);
        let paths: Vec<PathBuf> = (1..=3u8)
            .map(|i| root.join(format!("{i}.resume")))
            .collect();
        {
            // Held while queueing, so whichever of the thread and `flush`
            // takes the batch takes all three: exactly one batch.
            let _io = w.shared.io.lock();
            for (i, p) in (1u8..).zip(&paths) {
                w.enqueue(p.clone(), &ProfileId::new("p"), &ih(i), b"x");
            }
        }
        w.flush();
        let steps = steps_under(&root);
        let flushed = at(&steps, &Step::SyncFs(root.clone()));
        let dir_synced = at(&steps, &Step::SyncDir(root.clone()));
        for p in &paths {
            let renamed = at(&steps, &Step::Rename(p.clone()));
            assert!(
                at(&steps, &Step::Write(tmp_for(p))) < flushed,
                "{} was flushed before it was written: {steps:?}",
                p.display(),
            );
            assert!(
                flushed < renamed,
                "{} was renamed before its data was flushed: {steps:?}",
                p.display(),
            );
            assert!(
                renamed < dir_synced,
                "the directory was flushed before {} was renamed into it: {steps:?}",
                p.display(),
            );
        }
        let count = |f: fn(&Step) -> bool| steps.iter().filter(|s| f(s)).count();
        assert_eq!(
            count(|s| matches!(s, Step::SyncFs(_))),
            1,
            "one flush per batch, not one per file: {steps:?}",
        );
        assert_eq!(count(|s| matches!(s, Step::SyncDir(_))), 1, "{steps:?}");
        assert_eq!(count(|s| matches!(s, Step::SyncFile(_))), 0, "{steps:?}");
    }

    /// `syncfs(2)` reports a writeback error only to a descriptor opened
    /// before the error was recorded. A batch that opened its directory
    /// after writing and closing its temp files could miss an EIO on one of
    /// them and rename lost data over a good file, so the directory the
    /// flush goes through is opened before the first temp file is written.
    #[test]
    fn a_batch_opens_the_directory_it_flushes_before_writing_any_temp_file() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("p");
        let w = BatchWriter::spawn("test-writer", None);
        let paths: Vec<PathBuf> = (1..=2u8)
            .map(|i| root.join(format!("{i}.resume")))
            .collect();
        {
            let _io = w.shared.io.lock();
            for (i, p) in (1u8..).zip(&paths) {
                w.enqueue(p.clone(), &ProfileId::new("p"), &ih(i), b"x");
            }
        }
        w.flush();
        let steps = steps_under(&root);
        let opened = at(&steps, &Step::OpenDir(root.clone()));
        for p in &paths {
            assert!(
                opened < at(&steps, &Step::Write(tmp_for(p))),
                "{} was written before the directory its flush goes through was opened: \
                 {steps:?}",
                p.display(),
            );
        }
        assert!(opened < at(&steps, &Step::SyncFs(root.clone())));
    }

    /// The per-file protocol, [`write_atomic`] and [`BatchWriter::write_now`]:
    /// the temp file is written and `fsync`ed before the rename exposes it,
    /// and the directory is `fsync`ed after.
    #[test]
    fn a_single_write_syncs_its_file_before_the_rename_and_its_directory_after() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let w = BatchWriter::spawn("test-writer", None);
        let atomic = root.join("atomic.torrent");
        let now = root.join("now.torrent");
        write_atomic(&atomic, b"a").unwrap();
        w.write_now(&now, b"n").unwrap();
        let steps = steps_under(&root);
        for (path, tmp) in [(&atomic, tmp_for(&atomic)), (&now, now_tmp_for(&now))] {
            let order = [
                at(&steps, &Step::Write(tmp.clone())),
                at(&steps, &Step::SyncFile(tmp.clone())),
                at(&steps, &Step::Rename(path.clone())),
            ];
            assert!(
                order.is_sorted(),
                "{}: write, fsync, rename out of order: {steps:?}",
                path.display(),
            );
            let synced_after = steps[order[2]..]
                .iter()
                .any(|s| *s == Step::SyncDir(root.clone()));
            assert!(
                synced_after,
                "{}: no directory fsync after its rename: {steps:?}",
                path.display(),
            );
        }
        assert!(
            !steps.iter().any(|s| matches!(s, Step::SyncFs(_))),
            "a single write flushes its own file, not the filesystem: {steps:?}",
        );
    }

    #[test]
    fn only_the_newest_of_several_queued_writes_lands() {
        let dir = tempdir().unwrap();
        let w = BatchWriter::spawn("test-writer", None);
        let path = dir.path().join("a.resume");
        for data in [&b"1"[..], b"2", b"3"] {
            w.enqueue(path.clone(), &ProfileId::new("p"), &ih(1), data);
        }
        w.flush();
        assert_eq!(fs::read(&path).unwrap(), b"3");
    }

    #[test]
    fn a_delete_after_a_queued_write_is_not_undone_by_it() {
        // The ordering hazard a background writer introduces: the torrent is
        // removed while its last resume save is still queued, and the queued
        // write then recreates the file the removal just deleted.
        let dir = tempdir().unwrap();
        let w = BatchWriter::spawn("test-writer", None);
        let path = dir.path().join("a.resume");
        w.enqueue(path.clone(), &ProfileId::new("p"), &ih(1), b"stale");
        w.delete_now(&path).unwrap();
        w.flush();
        assert!(
            !path.exists(),
            "the queued write resurrected a deleted file"
        );
        assert!(w.pending(&path).is_none());
    }

    #[test]
    fn a_write_now_does_not_wait_out_a_batch() {
        // A batch holds the I/O lock across its `syncfs`, which on a
        // filesystem shared with payload can take as long as flushing all of
        // it. The API's add writes through `write_now` on a runtime worker.
        let dir = tempdir().unwrap();
        let w = Arc::new(BatchWriter::spawn("test-writer", None));
        let path = dir.path().join("a.torrent");
        let _batch = w.shared.io.lock();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn({
            let w = Arc::clone(&w);
            let path = path.clone();
            move || tx.send(w.write_now(&path, b"now").is_ok()).unwrap()
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "write_now waited for the batch in progress",
        );
        assert_eq!(fs::read(&path).unwrap(), b"now");
        assert!(!now_tmp_for(&path).exists());
    }

    #[test]
    fn a_queued_write_does_not_land_over_a_later_write_now() {
        let dir = tempdir().unwrap();
        let w = BatchWriter::spawn("test-writer", None);
        let path = dir.path().join("a.torrent");
        w.enqueue(path.clone(), &ProfileId::new("p"), &ih(1), b"stale");
        w.write_now(&path, b"fresh").unwrap();
        w.flush();
        assert_eq!(fs::read(&path).unwrap(), b"fresh");
        assert!(w.pending(&path).is_none());
    }

    /// The payload a write makes claims about is flushed, with the part
    /// files beside it and the directories naming it, before the write's
    /// rename exposes the claim.
    #[test]
    fn a_write_flushes_the_payload_it_claims_before_it_lands() {
        let dir = tempdir().unwrap();
        let save = dir.path().join("save");
        fs::create_dir_all(save.join("t/sub")).unwrap();
        let files = [save.join("t/sub/a"), save.join(".0123.parts")];
        for f in &files {
            fs::write(f, b"x").unwrap();
        }
        let path = dir.path().join("state/a.resume");
        let w = BatchWriter::spawn("test-writer", None);
        let payload = Payload::new(&save, ["t/sub/a", "t/missing"]);
        w.enqueue_after(path.clone(), &ProfileId::new("p"), &ih(1), b"d", payload);
        w.flush();
        let steps = steps_under(dir.path());
        let rename = at(&steps, &Step::Rename(path));
        for f in &files {
            assert!(at(&steps, &Step::SyncFile(f.clone())) < rename, "{f:?}");
        }
        for d in [save.join("t/sub"), save.join("t"), save.clone()] {
            assert!(at(&steps, &Step::SyncFile(d.clone())) < rename, "{d:?}");
        }
    }

    /// A payload flush that fails fails the write, and every later one for
    /// the torrent: the kernel reports lost pages once, so a second flush
    /// that succeeds proves nothing. Deleting the torrent's file ends it.
    #[test]
    fn a_failed_payload_flush_keeps_the_file_from_ever_claiming_it() {
        let dir = tempdir().unwrap();
        let save = dir.path().join("save");
        let path = dir.path().join("a.resume");
        let failed = Arc::new(Mutex::new(0));
        let hook: WriteErrorHook = {
            let failed = Arc::clone(&failed);
            Arc::new(move |_, _, _| *failed.lock() += 1)
        };
        let w = BatchWriter::spawn("test-writer", Some(hook));
        let p = ProfileId::new("p");
        w.write_now(&path, b"before").unwrap();
        // A device that cannot be flushed at all.
        fs::create_dir(&save).unwrap();
        std::os::unix::fs::symlink("/dev/null", save.join("f")).unwrap();
        let payload = Payload::new(&save, ["f"]);
        w.enqueue_after(path.clone(), &p, &ih(1), b"lost", payload.clone());
        w.flush();
        assert_eq!(*failed.lock(), 1);
        fs::remove_file(save.join("f")).unwrap();
        fs::write(save.join("f"), b"x").unwrap();
        w.enqueue_after(path.clone(), &p, &ih(1), b"lost", payload.clone());
        w.flush();
        assert_eq!(*failed.lock(), 2);
        assert_eq!(fs::read(&path).unwrap(), b"before");
        assert!(w.pending(&path).is_none());

        w.delete_now(&path).unwrap();
        w.enqueue_after(path.clone(), &p, &ih(1), b"again", payload);
        w.flush();
        assert_eq!(fs::read(&path).unwrap(), b"again");
    }

    /// A save path that is not there, or cannot be read, had no flush fail:
    /// it refuses the write that needed it and none after it is back.
    #[test]
    fn a_payload_that_could_not_be_reached_refuses_one_write_only() {
        let dir = tempdir().unwrap();
        let save = dir.path().join("save");
        let path = dir.path().join("a.resume");
        let failed = Arc::new(Mutex::new(0));
        let hook: WriteErrorHook = {
            let failed = Arc::clone(&failed);
            Arc::new(move |_, _, _| *failed.lock() += 1)
        };
        let w = BatchWriter::spawn("test-writer", Some(hook));
        let p = ProfileId::new("p");
        let payload = Payload::new(&save, ["f"]);
        let unmade = payload.clone().or_unmade();
        w.enqueue_after(path.clone(), &p, &ih(1), b"nothing yet", unmade.clone());
        w.flush();
        assert_eq!(*failed.lock(), 0);
        assert_eq!(fs::read(&path).unwrap(), b"nothing yet");
        fs::remove_file(&path).unwrap();
        w.enqueue_after(path.clone(), &p, &ih(1), b"early", payload.clone());
        w.flush();
        assert_eq!(*failed.lock(), 1);
        assert!(!path.exists());

        // A symlink to itself: opening it fails, and not as missing.
        fs::create_dir(&save).unwrap();
        std::os::unix::fs::symlink("f", save.join("f")).unwrap();
        w.enqueue_after(path.clone(), &p, &ih(1), b"unread", payload.clone());
        w.flush();
        assert_eq!(*failed.lock(), 2);
        assert!(!path.exists());

        fs::remove_file(save.join("f")).unwrap();
        fs::write(save.join("f"), b"x").unwrap();
        w.enqueue_after(path.clone(), &p, &ih(1), b"later", payload);
        w.flush();
        assert_eq!(*failed.lock(), 2);
        assert_eq!(fs::read(&path).unwrap(), b"later");

        // One said to have nothing is flushed where there is something.
        w.enqueue_after(path.clone(), &p, &ih(1), b"flushed", unmade);
        w.flush();
        let steps = steps_under(&save);
        let flushed = Step::SyncFile(save.join("f"));
        assert_eq!(steps.iter().filter(|s| **s == flushed).count(), 2);
    }

    #[test]
    fn a_failed_write_reaches_the_hook_and_leaves_nothing_queued() {
        let dir = tempdir().unwrap();
        // A file where the parent directory should be: create_dir_all fails.
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"x").unwrap();
        let seen: Arc<Mutex<Vec<InfoHash>>> = Arc::default();
        let hook: WriteErrorHook = {
            let seen = Arc::clone(&seen);
            Arc::new(move |_, ih, _| seen.lock().push(*ih))
        };
        let w = BatchWriter::spawn("test-writer", Some(hook));
        let bad = blocker.join("a.resume");
        let good = dir.path().join("b.resume");
        w.enqueue(bad.clone(), &ProfileId::new("p"), &ih(1), b"x");
        w.enqueue(good.clone(), &ProfileId::new("p"), &ih(2), b"y");
        w.flush();
        assert_eq!(*seen.lock(), vec![ih(1)]);
        assert_eq!(
            fs::read(&good).unwrap(),
            b"y",
            "one failure spares the rest"
        );
        assert_eq!(w.pending_len(), 0);
    }

    #[test]
    fn dropping_the_writer_lands_what_was_queued() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("a.resume");
        {
            let w = BatchWriter::spawn("test-writer", None);
            w.enqueue(path.clone(), &ProfileId::new("p"), &ih(1), b"late");
        }
        assert_eq!(fs::read(&path).unwrap(), b"late");
    }

    #[test]
    fn a_failed_dir_sync_warns_once_until_the_directory_syncs_again() {
        let failed = Mutex::default();
        let a = Path::new("/state/a");
        let b = Path::new("/state/b");
        let eio = || Err(io::Error::from_raw_os_error(libc::EIO));
        assert!(note_dir_sync(&failed, a, &eio()), "the first failure warns");
        assert!(!note_dir_sync(&failed, a, &eio()), "a repeat does not");
        assert!(note_dir_sync(&failed, b, &eio()), "each directory warns");
        assert!(!note_dir_sync(&failed, a, &Ok(())));
        assert!(
            note_dir_sync(&failed, a, &eio()),
            "a directory that synced warns on its next failure",
        );
    }

    #[test]
    fn a_dir_sync_that_cannot_open_the_directory_is_noted_not_raised() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("gone");
        sync_dir(&missing);
        assert!(dir_sync_failures().lock().contains(&missing));
    }

    #[test]
    fn every_failed_dir_sync_is_counted_not_only_the_logged_one() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("gone");
        // Other tests may fail a sync concurrently; the count only grows.
        let before = dir_fsync_errors();
        sync_dir(&missing);
        sync_dir(&missing);
        assert!(dir_fsync_errors() >= before + 2, "the repeat counts too");
    }

    /// Waits for the write itself to appear rather than for the queue to
    /// empty: a batch's `syncfs` can outlast any short bound on a loaded host,
    /// and a bound that expires silently would read a file not yet renamed.
    /// A failed write reaches the hook, so it fails the test with its cause
    /// instead of running out the clock.
    #[test]
    fn the_thread_lands_writes_without_being_asked() {
        let dir = tempdir().unwrap();
        let failed: Arc<Mutex<Option<String>>> = Arc::default();
        let hook: WriteErrorHook = {
            let failed = Arc::clone(&failed);
            Arc::new(move |_, _, e| *failed.lock() = Some(e.to_string()))
        };
        let w = BatchWriter::spawn("test-writer", Some(hook));
        let path = dir.path().join("a.resume");
        w.enqueue(path.clone(), &ProfileId::new("p"), &ih(1), b"bg");
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            // A rename is atomic: the file is absent or holds every byte.
            if let Ok(got) = fs::read(&path) {
                assert_eq!(got, b"bg");
                break;
            }
            if let Some(e) = failed.lock().take() {
                panic!("the queued write failed: {e}");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{} not written within 60s; {} still queued, steps: {:?}",
                path.display(),
                w.pending_len(),
                steps_under(dir.path()),
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// A writer thread that panics (here, in the error hook it calls for a
    /// write whose directory is a file) is reported dead as it dies, counted
    /// in `writer_deaths`, and dropping it later checks the join rather than
    /// panicking on it. What it had queued still lands through `flush`.
    #[test]
    fn a_writer_that_panics_is_reported_dead_and_counted() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        fs::write(&file, b"").unwrap();
        let hook: WriteErrorHook = Arc::new(|_, _, e| panic!("hook refused: {e}"));
        let before = writer_deaths();
        let w = BatchWriter::spawn("test-writer", Some(hook));
        assert!(w.is_alive());
        w.enqueue(
            file.join("a.resume"),
            &ProfileId::new("p"),
            &ih(1),
            b"never",
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while w.is_alive() {
            assert!(
                std::time::Instant::now() < deadline,
                "the writer thread did not die within 60s"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert!(writer_deaths() > before, "the death is counted");

        let path = dir.path().join("b.resume");
        w.enqueue(path.clone(), &ProfileId::new("p"), &ih(2), b"flushed");
        // Dropped from the queue, so the flush does not run the hook on it
        // again; its unlink fails, the path's parent being a file.
        let _ = w.delete_now(&file.join("a.resume"));
        w.flush();
        assert_eq!(fs::read(&path).unwrap(), b"flushed");
        drop(w);
    }
}
