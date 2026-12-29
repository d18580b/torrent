//! Whether each profile's `download_dir` may be written to: that it is the
//! directory the operator marked, and that its filesystem has room to spare.
//!
//! The operator creates [`MARKER`] in the directory once, on the disk meant to
//! hold the downloads. Where that disk is not mounted the marker is not there,
//! and the mount point is never written to in its place. The daemon never
//! creates the marker itself: one that did would mark whatever it found.
//!
//! The boot checks each directory before its scans load a download
//! ([`open_at_boot`]), and [`run`] checks each again every [`POLL_INTERVAL`]
//! until the shutdown closes the sessions. What a check finds is set as the
//! profile's download gate ([`torrentd_engine::downloads::Gate`]), which stops
//! the downloads and nothing else: the profile goes on seeding. It is also
//! what the `download_dir_*` series say.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use torrentd_engine::downloads::set_gate;
use torrentd_engine::downloads::Gate;
use torrentd_engine::downloads::Hold;
use torrentd_engine::downloads::Intent;
use torrentd_engine::DownloadConfig;
use torrentd_engine::InfoHash;
use torrentd_engine::MetricsSink;
use torrentd_engine::ProfileConfig;
use torrentd_engine::ProfileId;
use torrentd_engine::StateMap;
use torrentd_engine::TorrentStore;
use tracing::error;
use tracing::info;
use tracing::warn;

use crate::config::resolve_creatable;
use crate::fence::FencingGate;
use crate::fence::FencingStopped;
use crate::profile_registry::ProfileEntry;
use crate::profile_registry::ProfileRegistry;

/// The file the operator creates in a `download_dir`.
pub(crate) const MARKER: &str = ".torrentd-download-dir";

/// How long a monitor waits between two checks of a directory. A download may
/// write for this long into a directory unmounted under it, or past the
/// reserve.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// How long a check may take before the directory is held as missing: one on
/// a network filesystem whose server is gone never returns.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// What a check reads: the bytes free to the daemon in the directory's
/// filesystem, or why the directory may not be written to.
type Found = Result<u64, String>;

/// The check itself, replaceable in tests.
type Probe = Arc<dyn Fn(&Path) -> Found + Send + Sync>;

/// How a directory is checked, and how long that may take.
#[derive(Clone)]
struct Check {
    probe: Probe,
    timeout: Duration,
}

impl Check {
    fn new() -> Self {
        Self {
            probe: Arc::new(probe),
            timeout: PROBE_TIMEOUT,
        }
    }
}

/// Check `dir` now. The marker and the free space are both read through one
/// open directory, so both describe the same filesystem.
fn probe(dir: &Path) -> Found {
    let open = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(dir)
        .map_err(|e| format!("could not open the directory: {e}"))?;
    if !has_marker(&open).map_err(|e| format!("could not look for {MARKER} in it: {e}"))? {
        return Err(format!("{MARKER} in it is not a regular file"));
    }
    free_bytes(&open).map_err(|e| format!("could not read its free space: {e}"))
}

/// Whether [`MARKER`] in `dir` is a regular file. A symlink is not one: it
/// may lead off the disk.
fn has_marker(dir: &File) -> std::io::Result<bool> {
    let name = std::ffi::CString::new(MARKER)?;
    // SAFETY: `stat` is plain old data, for which all zeroes is a value.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open for as long as `dir` is borrowed, `name`
    // is NUL-terminated, and `st` is a valid place to write one `stat`.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &raw mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st.st_mode & libc::S_IFMT == libc::S_IFREG)
}

/// The bytes an unprivileged writer may still use in `dir`'s filesystem.
fn free_bytes(dir: &File) -> std::io::Result<u64> {
    // SAFETY: as for `stat` above.
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open for as long as `dir` is borrowed, and
    // `vfs` is a valid place to write one `statvfs`.
    if unsafe { libc::fstatvfs(dir.as_raw_fd(), &raw mut vfs) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(vfs.f_bavail.saturating_mul(vfs.f_frsize))
}

/// The gate a check calls for, given the one in place.
///
/// Downloads held for space start again only once a tenth more than the
/// reserve is free: they would otherwise stop and start with each piece
/// written and each file deleted at the line.
fn decide(before: Gate, found: &Found, reserve: u64) -> Gate {
    let Ok(free) = *found else {
        return Gate::Held(Hold::DirMissing);
    };
    let needed = if before == Gate::Held(Hold::LowSpace) {
        reserve.saturating_add(reserve / 10)
    } else {
        reserve
    };
    if free < needed {
        Gate::Held(Hold::LowSpace)
    } else {
        Gate::Open
    }
}

/// The `reason` values of `download_dir_held`.
pub(crate) const HELD_REASONS: &[&str] = &["dir_missing", "low_space"];

/// Export what a check found, and the `gate` it called for.
fn publish(
    profile: &ProfileId,
    reserve: u64,
    gate: Gate,
    found: &Found,
    metrics: &dyn MetricsSink,
) {
    let id = ("profile_id", profile.as_str());
    // Not a 0, which would say that the disk is full, nor the last figure,
    // which would say that it is still there.
    let free = found.as_ref().map_or(f64::NAN, |free| *free as f64);
    metrics.set_gauge("download_dir_free_bytes", free, &[id]);
    metrics.set_gauge("download_dir_reserve_bytes", reserve as f64, &[id]);
    let held = match gate {
        Gate::Held(Hold::DirMissing) => Some("dir_missing"),
        Gate::Held(Hold::LowSpace) => Some("low_space"),
        Gate::Off | Gate::Open => None,
    };
    for &reason in HELD_REASONS {
        let value = if held == Some(reason) { 1.0 } else { 0.0 };
        metrics.set_gauge("download_dir_held", value, &[id, ("reason", reason)]);
    }
}

/// Set `entry`'s gate by what a check found, export both, and log the gate
/// where it changed.
fn settle(
    entry: &ProfileEntry,
    downloads: &DownloadConfig,
    state: &StateMap,
    metrics: &dyn MetricsSink,
    found: &Found,
) {
    let before = state.download_gate(entry.id());
    let reserve = downloads.free_space_reserve;
    let gate = decide(before, found, reserve);
    set_gate(&*entry.engine, state, entry.id(), gate);
    publish(entry.id(), reserve, gate, found, metrics);
    if gate == before {
        return;
    }
    let path = downloads.dir.display();
    match (gate, found) {
        (Gate::Held(Hold::DirMissing), Err(why)) => error!(
            target: "torrentd::download_dir",
            profile_id = %entry.id(),
            path = %path,
            marker = MARKER,
            error.cause = %why,
            "the profile's download_dir is not the directory marked for it, so its downloads \
             are stopped; mount its disk, or create the marker file in it if it is new",
        ),
        (Gate::Held(Hold::LowSpace), Ok(free)) => warn!(
            target: "torrentd::download_dir",
            profile_id = %entry.id(),
            path = %path,
            free_bytes = free,
            reserve_bytes = downloads.free_space_reserve,
            "the filesystem of the profile's download_dir has less free than \
             download_free_space_reserve, so its downloads are stopped until there is more",
        ),
        _ => info!(
            target: "torrentd::download_dir",
            profile_id = %entry.id(),
            path = %path,
            free_bytes = found.as_ref().ok(),
            "the profile's download_dir is in place with room to spare; its downloads may run",
        ),
    }
}

/// The boot's checks that did not answer in time and still run, by profile.
/// [`run`] waits for each before it starts another on the same directory.
pub(crate) type Unanswered = HashMap<ProfileId, tokio::task::JoinHandle<Found>>;

/// Check every opted-in profile's directory once, before the scans load any
/// download, and set its gate. A profile that names none keeps the gate it
/// has, which is off.
pub(crate) async fn open_at_boot(
    profiles: &ProfileRegistry,
    state: &StateMap,
    metrics: &dyn MetricsSink,
) -> Unanswered {
    open_at_boot_with(profiles, state, metrics, &Check::new()).await
}

async fn open_at_boot_with(
    profiles: &ProfileRegistry,
    state: &StateMap,
    metrics: &dyn MetricsSink,
    how: &Check,
) -> Unanswered {
    let checks = profiles.iter().filter_map(|entry| {
        let downloads = entry.config.downloads.as_ref()?;
        let mut check = start(&how.probe, &downloads.dir);
        Some(async move {
            let (found, unanswered) = match within(how.timeout, &mut check).await {
                Ok(found) => (found, None),
                Err(after) => (unanswered(after), Some((entry.id().clone(), check))),
            };
            settle(entry, downloads, state, metrics, &found);
            unanswered
        })
    });
    let checked = futures_util::future::join_all(checks).await;
    checked.into_iter().flatten().collect()
}

/// Run one check on the blocking pool.
fn start(probe: &Probe, dir: &Path) -> tokio::task::JoinHandle<Found> {
    let (probe, dir): (Probe, PathBuf) = (probe.clone(), dir.to_path_buf());
    crate::startup::tasks::spawn_blocking(move || probe(&dir))
}

/// What a check found, or `Err` with the bound it did not answer in.
async fn within(
    timeout: Duration,
    check: &mut tokio::task::JoinHandle<Found>,
) -> Result<Found, Duration> {
    match tokio::time::timeout(timeout, check).await {
        Ok(Ok(found)) => Ok(found),
        Ok(Err(e)) => Ok(Err(format!("the check failed: {e}"))),
        Err(_) => Err(timeout),
    }
}

fn unanswered(timeout: Duration) -> Found {
    Err(format!("the check did not finish within {timeout:?}"))
}

/// Check every opted-in profile's directory every [`POLL_INTERVAL`], until
/// `stop` says the shutdown is about to close the sessions: they go on
/// downloading through the drain before it. `unanswered` is what
/// [`open_at_boot`] left running.
pub(crate) async fn run(
    profiles: Arc<ProfileRegistry>,
    state: Arc<StateMap>,
    metrics: Arc<dyn MetricsSink>,
    stop: FencingStopped,
    unanswered: Unanswered,
) {
    run_with(
        profiles,
        state,
        metrics,
        stop,
        unanswered,
        Check::new(),
        POLL_INTERVAL,
    )
    .await;
}

async fn run_with(
    profiles: Arc<ProfileRegistry>,
    state: Arc<StateMap>,
    metrics: Arc<dyn MetricsSink>,
    mut stop: FencingStopped,
    mut unanswered: Unanswered,
    how: Check,
    interval: Duration,
) {
    let gate = stop.gate();
    // Each directory on its own: one that hangs holds back no other.
    let watches = profiles.iter().filter_map(|entry| {
        let downloads = entry.config.downloads.as_ref()?;
        let pending = unanswered.remove(entry.id());
        let (gate, how, state, metrics) = (&gate, &how, &*state, &*metrics);
        Some(async move {
            if let Some(check) = pending {
                // ignore-result: as in `watch`, its answer is out of date.
                let _ = check.await;
            }
            watch(entry, downloads, state, metrics, gate, how, interval).await;
        })
    });
    tokio::select! {
        _ = futures_util::future::join_all(watches) => {}
        () = stop.stopped() => {
            info!(target: "torrentd::download_dir", "download directory monitor shutting down");
        }
    }
}

/// Check one profile's directory for as long as it is polled.
async fn watch(
    entry: &ProfileEntry,
    downloads: &DownloadConfig,
    state: &StateMap,
    metrics: &dyn MetricsSink,
    gate: &FencingGate,
    how: &Check,
    interval: Duration,
) {
    let settle = |found: &Found| gate.run(|| settle(entry, downloads, state, metrics, found));
    loop {
        tokio::time::sleep(interval).await;
        let mut check = start(&how.probe, &downloads.dir);
        match within(how.timeout, &mut check).await {
            Ok(found) => {
                settle(&found);
            }
            Err(after) => {
                settle(&unanswered(after));
                // Waited for, so checks do not pile up on a directory that
                // answers none, and then asked again: what this one says was
                // read before it hung.
                // ignore-result: its answer is out of date whatever it is.
                let _ = check.await;
            }
        }
    }
}

/// Where the boot loads `ih` in `profile` if `intent` says it is a download:
/// the save path recorded beside it, once that is inside the `download_dir`.
/// `None` where it is no download, or that could not be read, in which case
/// the add, given the same `intent`, loads it in upload mode.
///
/// `Err` says why it may not be loaded. A download is never given
/// `default_save_path`, nor any other directory in place of its own: it would
/// fetch its whole payload there.
pub(crate) fn boot_save_path(
    state: &StateMap,
    store: &dyn TorrentStore,
    profile: &ProfileConfig,
    ih: &InfoHash,
    intent: &Intent,
) -> Result<Option<String>, String> {
    if !matches!(intent, Intent::Download { .. }) {
        return Ok(None);
    }
    let Some(downloads) = &profile.downloads else {
        return Err("its profile names no download_dir".to_owned());
    };
    if !matches!(
        state.download_gate(&profile.id),
        Gate::Open | Gate::Held(Hold::LowSpace)
    ) {
        return Err("its profile's download_dir is not in place".to_owned());
    }
    let recorded = store
        .read_save_path(&profile.id, ih)
        .map_err(|e| format!("its recorded save path could not be read: {e}"))?
        .ok_or("no save path is recorded for it")?;
    if !Path::new(&recorded).is_absolute() {
        return Err(format!(
            "its recorded save path {recorded:?} is not absolute"
        ));
    }
    if !resolve_creatable(Path::new(&recorded)).starts_with(resolve_creatable(&downloads.dir)) {
        return Err(format!(
            "its recorded save path {recorded:?} is outside its profile's download_dir"
        ));
    }
    Ok(Some(recorded))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::sync::Mutex;

    use torrentd_engine::AddParams;
    use torrentd_engine::MemoryTorrentStore;
    use torrentd_engine::MockEngine;
    use torrentd_engine::NoopSink;
    use torrentd_engine::RecordedCall;
    use torrentd_engine::TorrentFlags;

    use super::*;
    use crate::fence::FencingStop;

    const RESERVE: u64 = 1_000;

    /// A profile whose downloads go to `dir`, and its session.
    fn entry(id: &str, dir: Option<&Path>) -> (ProfileEntry, Arc<MockEngine>) {
        let engine = Arc::new(MockEngine::new());
        let mut config = crate::profile_registry::test_host_entry(id).config;
        config.downloads = dir.map(|dir| DownloadConfig {
            dir: dir.to_path_buf(),
            rate_limit: None,
            free_space_reserve: RESERVE,
        });
        let entry = ProfileEntry::new(config, engine.clone(), None, None, 0);
        (entry, engine)
    }

    fn mark(dir: &Path) {
        std::fs::write(dir.join(MARKER), b"").unwrap();
    }

    /// Add a download to `entry` and return what tells its starts and stops.
    fn add(entry: &ProfileEntry, state: &StateMap) {
        let ih = InfoHash([7; 20]);
        let params = AddParams::Magnet {
            uri: format!("magnet:?xt=urn:btih:{}", ih.to_hex()),
            save_path: "/x".to_owned(),
            flags: TorrentFlags::empty(),
        };
        let store = MemoryTorrentStore::new();
        torrentd_engine::downloads::add(
            &*entry.engine,
            state,
            &store,
            entry.id(),
            ih,
            params,
            torrentd_engine::downloads::Start::AtOnce,
        )
        .unwrap();
    }

    fn told(engine: &MockEngine) -> Vec<bool> {
        let calls = engine.calls();
        calls
            .iter()
            .filter_map(|c| match c {
                RecordedCall::SetDownload { enable, .. } => Some(*enable),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn only_a_directory_holding_the_marker_as_a_regular_file_is_accepted() {
        let tmp = tempfile::tempdir().unwrap();
        let refused = |dir: &Path| probe(dir).expect_err("refused");

        let gone = tmp.path().join("gone");
        assert!(refused(&gone).contains("could not open"));
        // An unmounted disk's mount point: there, and empty.
        let dir = tmp.path().join("dir");
        std::fs::create_dir(&dir).unwrap();
        assert!(refused(&dir).contains("could not look for"));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "not marked");

        let elsewhere = tmp.path().join("elsewhere");
        std::fs::write(&elsewhere, b"").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join(MARKER)).unwrap();
        assert!(refused(&dir).contains("not a regular file"));
        std::fs::remove_file(dir.join(MARKER)).unwrap();
        std::fs::create_dir(dir.join(MARKER)).unwrap();
        assert!(refused(&dir).contains("not a regular file"));
        std::fs::remove_dir(dir.join(MARKER)).unwrap();
        assert!(refused(&elsewhere).contains("could not open"));

        mark(&dir);
        assert!(probe(&dir).unwrap() > 0);
        // The directory may itself be reached through a link.
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(probe(&link).is_ok());
    }

    #[test]
    fn downloads_held_for_space_wait_for_more_than_the_reserve() {
        let low = Gate::Held(Hold::LowSpace);
        let missing = Gate::Held(Hold::DirMissing);
        for (before, found, reserve, after) in [
            (Gate::Off, Ok(1_000), 1_000, Gate::Open),
            (Gate::Open, Ok(1_000), 1_000, Gate::Open),
            (Gate::Open, Ok(999), 1_000, low),
            (low, Ok(1_099), 1_000, low),
            (low, Ok(1_100), 1_000, Gate::Open),
            (missing, Ok(1_000), 1_000, Gate::Open),
            (missing, Ok(999), 1_000, low),
            // No reserve: the disk may be filled.
            (low, Ok(0), 0, Gate::Open),
            (low, Ok(u64::MAX), u64::MAX, Gate::Open),
            (Gate::Open, Err("gone".to_owned()), 0, missing),
            (low, Err("gone".to_owned()), 1_000, missing),
        ] {
            assert_eq!(
                decide(before, &found, reserve),
                after,
                "{before:?} {found:?} {reserve}"
            );
        }
    }

    /// Every check exports what it found, whether or not it changed the gate.
    #[test]
    fn a_check_exports_the_free_space_and_what_holds_the_downloads() {
        let sink = crate::metrics_sink::PromSink::new();
        let state = StateMap::new();
        let (entry, _) = entry("p", Some(Path::new("/x")));
        let downloads = entry.config.downloads.clone().unwrap();
        for (found, free, missing, low) in [
            (Ok(5_000), "5000", "0", "0"),
            (Ok(4_000), "4000", "0", "0"),
            (Ok(999), "999", "0", "1"),
            (Err("gone".to_owned()), "NaN", "1", "0"),
            (Ok(1_100), "1100", "0", "0"),
        ] {
            settle(&entry, &downloads, &state, &sink, &found);
            let text = String::from_utf8(sink.render()).unwrap();
            for line in [
                format!("free_bytes{{profile_id=\"p\"}} {free}"),
                "reserve_bytes{profile_id=\"p\"} 1000".to_owned(),
                format!("held{{profile_id=\"p\",reason=\"dir_missing\"}} {missing}"),
                format!("held{{profile_id=\"p\",reason=\"low_space\"}} {low}"),
            ] {
                let line = format!("torrentd_download_dir_{line}");
                assert!(text.lines().any(|l| l == line), "{line}: {text}");
            }
        }
    }

    /// Issue #827: the boot opens the gate only of a profile whose directory
    /// is marked, says so where one is not, and creates no marker.
    #[tokio::test]
    async fn the_boot_opens_only_the_profiles_whose_directory_is_marked() {
        let log = crate::tracing_init::Buf::default();
        let (_handle, subscriber) =
            crate::tracing_init::for_tests(crate::config::LogLevel::Info, log.clone());
        let _guard = torrentd_engine::testing::set_subscriber(subscriber);
        let (marked, unmounted) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        mark(marked.path());
        let profiles = ProfileRegistry::new(vec![
            entry("marked", Some(marked.path())).0,
            entry("unmounted", Some(unmounted.path())).0,
            entry("seeds", None).0,
        ]);
        let state = StateMap::new();
        open_at_boot(&profiles, &state, &NoopSink).await;

        let gate = |id: &str| state.download_gate(&torrentd_engine::ProfileId::new(id));
        assert_eq!(gate("marked"), Gate::Open);
        assert_eq!(gate("unmounted"), Gate::Held(Hold::DirMissing));
        assert_eq!(gate("seeds"), Gate::Off);
        assert_eq!(std::fs::read_dir(unmounted.path()).unwrap().count(), 0);
        let text = log.text();
        let errors: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("\"level\":\"ERROR\""))
            .collect();
        assert!(
            matches!(errors[..], [line] if line.contains("\"profile_id\":\"unmounted\"")),
            "{text}"
        );
    }

    /// A check that does not return holds up the boot no longer than its
    /// bound, and its profile's downloads stay off. The monitor starts none
    /// beside it, and opens the gate once it is over.
    #[tokio::test]
    async fn a_directory_that_does_not_answer_at_boot_is_held_as_missing() {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Mutex::new(released);
        let started = Arc::new(AtomicUsize::new(0));
        let hung: Probe = Arc::new({
            let started = started.clone();
            move |_| {
                started.fetch_add(1, Ordering::SeqCst);
                // ignore-result: a dropped sender releases it too.
                let _ = released.lock().unwrap().recv();
                Ok(u64::MAX)
            }
        });
        let profiles = Arc::new(ProfileRegistry::new(vec![
            entry("p", Some(Path::new("/x"))).0,
        ]));
        let state = Arc::new(StateMap::new());
        let gate = || state.download_gate(&ProfileId::new("p"));
        let hung = |timeout| Check {
            probe: hung.clone(),
            timeout,
        };
        let bound = Duration::from_millis(20);
        let unanswered = open_at_boot_with(&profiles, &state, &NoopSink, &hung(bound)).await;
        assert_eq!(gate(), Gate::Held(Hold::DirMissing));

        let stop = FencingStop::new();
        let monitor = tokio::spawn(run_with(
            profiles.clone(),
            state.clone(),
            Arc::new(NoopSink),
            stop.subscribe(),
            unanswered,
            hung(Duration::from_secs(20)),
            Duration::from_millis(1),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(started.load(Ordering::SeqCst), 1, "none beside the first");
        drop(release);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while gate() != Gate::Open {
            assert!(tokio::time::Instant::now() < deadline, "never opened");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(stop.stop(Duration::from_secs(20)).await);
        monitor.await.unwrap();
    }

    /// Issue #827: the running daemon stops a profile's downloads when the
    /// disk goes, when it runs short, and when the check stops answering, and
    /// starts them again after each. It leaves the disk's own marker to
    /// decide, and stops checking when the shutdown says so.
    #[tokio::test]
    async fn the_monitor_stops_downloads_with_the_disk_and_starts_them_again() {
        let dir = tempfile::tempdir().unwrap();
        mark(dir.path());
        // What the filesystem has free, and whether a check hangs.
        let free = Arc::new(Mutex::new(u64::MAX));
        let hang = Arc::new(tokio::sync::RwLock::new(()));
        let probe: Probe = Arc::new({
            let (free, hang) = (free.clone(), hang.clone());
            move |dir| {
                drop(hang.blocking_read());
                probe(dir).map(|_| *free.lock().unwrap())
            }
        });
        let (entry, engine) = entry("p", Some(dir.path()));
        let profiles = Arc::new(ProfileRegistry::new(vec![entry]));
        let state = Arc::new(StateMap::new());
        let how = Check {
            probe,
            timeout: Duration::from_secs(2),
        };
        let unanswered = open_at_boot_with(&profiles, &state, &NoopSink, &how).await;
        assert!(unanswered.is_empty());
        add(profiles.iter().next().unwrap(), &state);
        assert!(told(&engine).is_empty());

        let stop = FencingStop::new();
        let monitor = tokio::spawn(run_with(
            profiles.clone(),
            state.clone(),
            Arc::new(NoopSink),
            stop.subscribe(),
            unanswered,
            how,
            Duration::from_millis(5),
        ));
        let until = |want: Gate| {
            let state = state.clone();
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
                let p = torrentd_engine::ProfileId::new("p");
                while state.download_gate(&p) != want {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "never became {want:?}"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };

        let marker = dir.path().join(MARKER);
        std::fs::remove_file(&marker).unwrap();
        until(Gate::Held(Hold::DirMissing)).await;
        assert_eq!(told(&engine), [false]);
        assert!(!marker.exists(), "never created by the daemon");
        mark(dir.path());
        until(Gate::Open).await;
        assert_eq!(told(&engine), [false, true]);

        *free.lock().unwrap() = RESERVE - 1;
        until(Gate::Held(Hold::LowSpace)).await;
        *free.lock().unwrap() = u64::MAX;
        until(Gate::Open).await;
        assert_eq!(told(&engine), [false, true, false, true]);

        let hung = hang.write().await;
        until(Gate::Held(Hold::DirMissing)).await;
        drop(hung);
        until(Gate::Open).await;
        assert_eq!(told(&engine), [false, true, false, true, false, true]);

        assert!(stop.stop(Duration::from_secs(20)).await);
        monitor.await.unwrap();
    }
}
