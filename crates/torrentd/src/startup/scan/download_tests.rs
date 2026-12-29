use std::sync::Arc;

use libtorrent_safe::InfoHash;
use torrentd_engine::downloads::Gate;
use torrentd_engine::downloads::Hold;
use torrentd_engine::FsTorrentStore;
use torrentd_engine::MemoryResumeStore;
use torrentd_engine::MockEngine;
use torrentd_engine::ProfileSource;
use torrentd_engine::RecordedCall;

use super::*;
use crate::profile_registry::ProfileStatus;
use crate::startup::test_support::cfg_with;

/// A `.torrent` of one zeroed byte, whose info-hash `name` makes its own.
fn torrent(name: char) -> Vec<u8> {
    let mut out =
        format!("d4:infod6:lengthi1e4:name1:{name}12:piece lengthi16384e6:pieces20:").into_bytes();
    out.extend_from_slice(&[0xab; 20]);
    out.extend_from_slice(b"ee");
    out
}

/// The profile, its session and its stores, holding two torrents per route
/// the boot adds by (resume data, a `.torrent` with none, a recorded magnet),
/// the first of each recorded as a download saved to `dir/downloads/x`.
struct World {
    dir: tempfile::TempDir,
    p: ProfileId,
    engine: Arc<MockEngine>,
    profiles: ProfileRegistry,
    registry: AssignmentRegistry,
    torrents: FsTorrentStore,
    resume: MemoryResumeStore,
    state: StateMap,
    filed: Vec<InfoHash>,
}

impl World {
    /// One whose profile downloads, with its gate at `gate`.
    fn new(gate: Gate) -> Self {
        Self::with(gate, true)
    }

    fn with(gate: Gate, opted_in: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let p = ProfileId::new("p");
        let engine = Arc::new(MockEngine::new());
        let mut config = crate::profile_registry::test_entry("p", ProfileStatus::Active).config;
        config.downloads = opted_in.then(|| torrentd_engine::DownloadConfig {
            dir: dir.path().join("downloads"),
            rate_limit: None,
            free_space_reserve: 0,
        });
        std::fs::create_dir(dir.path().join("downloads")).unwrap();
        let entry =
            crate::profile_registry::ProfileEntry::new(config, engine.clone(), None, None, 0);
        let w = Self {
            registry: AssignmentRegistry::new_empty(dir.path().join("reg.db")),
            torrents: FsTorrentStore::new(dir.path().join("torrents")),
            resume: MemoryResumeStore::new(),
            state: StateMap::new(),
            profiles: ProfileRegistry::new(vec![entry]),
            filed: Vec::new(),
            dir,
            p,
            engine,
        };
        w.gate(gate);
        w.file()
    }

    fn file(mut self) -> Self {
        for b in [1, 2] {
            let ih = InfoHash([b; 20]);
            self.file_resume(&ih);
            self.filed.push(ih);
        }
        for name in ['a', 'b'] {
            let bytes = torrent(name);
            let ih = libtorrent_safe::info_hash_from_torrent(&bytes).unwrap();
            self.torrents.write(&self.p, &ih, &bytes).unwrap();
            self.filed.push(ih);
        }
        for b in [3, 4] {
            let ih = InfoHash([b; 20]);
            let uri = format!("magnet:?xt=urn:btih:{}", ih.to_hex());
            self.torrents.write_magnet(&self.p, &ih, &uri).unwrap();
            self.filed.push(ih);
        }
        let path = self.save_path();
        for ih in self.downloads() {
            self.torrents.record_download(&self.p, &ih).unwrap();
            self.torrents.write_save_path(&self.p, &ih, &path).unwrap();
        }
        self
    }

    fn save_path(&self) -> String {
        format!("{}/downloads/x", self.dir.path().display())
    }

    fn downloads(&self) -> Vec<InfoHash> {
        self.filed.chunks(2).map(|pair| pair[0]).collect()
    }

    /// File resume data for `ih`.
    fn file_resume(&self, ih: &InfoHash) {
        self.file_resume_naming(ih, ih);
    }

    /// File resume data under `ih` that names the torrent `named`.
    fn file_resume_naming(&self, ih: &InfoHash, named: &InfoHash) {
        let mut data =
            b"d11:file-format22:libtorrent resume file12:file-versioni1e9:info-hash20:".to_vec();
        data.extend_from_slice(&named.0);
        data.extend_from_slice(b"e");
        self.resume.write(&self.p, ih, &data).unwrap();
    }

    fn gate(&self, gate: Gate) {
        torrentd_engine::downloads::set_gate(&*self.engine, &self.state, &self.p, gate);
    }

    /// Run both scans, as a boot does.
    async fn scan(&self) -> ScanTally {
        self.scan_with(|| {}).await
    }

    /// Run both scans, with `between` run between the two.
    async fn scan_with(&self, between: impl FnOnce()) -> ScanTally {
        self.scan_over(&self.torrents, between).await
    }

    /// [`World::scan_with`] over `torrents` rather than the world's own.
    async fn scan_over(&self, torrents: &dyn TorrentStore, between: impl FnOnce()) -> ScanTally {
        let cfg = cfg_with(self.dir.path(), &[]);
        let source = ProfileSource::new(vec![(
            self.p.clone(),
            self.engine.clone() as Arc<dyn TorrentEngine>,
        )]);
        let metrics = PromSink::new();
        let checks = crate::check_queue::VerifyQueue::for_daemon(None);
        let checked_hold = CheckedHold::new(&source, Arc::new(|_: &ProfileId, _: &str| Ok(())));
        let progress = sd_notify::Progress::new();
        let (_tx, mut shutdown) = broadcast::channel::<ShutdownReason>(1);
        let mut fence = ScanFence::new(None);
        let mut tally = ScanTally::default();
        let inputs = ScanInputs {
            cfg: &cfg,
            source: &source,
            profile_registry: &self.profiles,
            resume_store: &self.resume,
            torrent_store: torrents,
            registry: &self.registry,
            metrics: &metrics,
            state: &self.state,
            pool: None,
            checks: &checks,
            checked_hold: &checked_hold,
            boot_progress: &progress,
        };
        resume_scan(&inputs, &mut tally, &mut fence, &mut shutdown)
            .await
            .unwrap();
        between();
        torrent_dir_scan(&inputs, &mut tally, &mut fence, &mut shutdown)
            .await
            .unwrap();
        tally
    }
}

/// Each of the boot's three adds (from resume data, from a `.torrent` with
/// none, from a recorded magnet) adds a recorded download as one, at the save
/// path recorded for it, and the torrent beside it that is none under upload
/// mode. A disk short of space holds a download back without unloading it.
#[tokio::test]
async fn every_boot_add_reads_the_recorded_intent() {
    for gate in [Gate::Open, Gate::Held(Hold::LowSpace)] {
        let w = World::new(gate);
        let tally = w.scan().await;

        let (mut opted_in, mut upload_mode) = (0, 0);
        for call in w.engine.calls() {
            match call {
                RecordedCall::AddTorrentDownload(a) => {
                    let told = format!("{a:?}");
                    assert!(told.contains(&w.save_path()), "{told}");
                    opted_in += 1;
                }
                RecordedCall::AddTorrent(a) => {
                    assert!(a.forbids_downloading(), "{a:?}");
                    upload_mode += 1;
                }
                _ => {}
            }
        }
        assert_eq!((opted_in, upload_mode), (3, 3));
        for (i, ih) in w.filed.iter().enumerate() {
            assert!(tally.loaded.contains(ih), "{i}");
            let h = w.engine.register_handle(*ih);
            assert_eq!(w.state.download(&w.p, h).is_some(), i % 2 == 0, "{i}");
        }
        assert!(tally.refused_downloads.is_empty());
        assert_eq!(tally.loaded_by_profile[&w.p], w.filed.len());
    }
}

/// Each torrent the session refuses is counted under the scan that offered
/// it, beside the ones it took.
#[tokio::test]
async fn an_add_the_session_refuses_is_counted_by_the_scan_that_made_it() {
    let refuse = |w: &World| {
        let refused = torrentd_engine::EngineError::Shutdown;
        w.engine.inject_error("add_torrent", refused);
    };
    let w = World::new(Gate::Open);
    refuse(&w);
    let tally = w.scan_with(|| refuse(&w)).await;
    let failures = tally.load_failures[&w.p];
    assert_eq!((failures.resume_add, failures.torrent_dir_add), (1, 1));
    assert_eq!(tally.loaded_by_profile[&w.p], w.filed.len() - 2);
}

/// Resume data its session would key by another infohash than the one it is
/// filed under is not loaded, and is counted.
#[tokio::test]
async fn resume_data_filed_under_another_infohash_is_counted_and_not_loaded() {
    let w = World::new(Gate::Open);
    let (filed, named) = (InfoHash([8; 20]), InfoHash([9; 20]));
    w.file_resume_naming(&filed, &named);
    let tally = w.scan().await;
    assert!(!tally.loaded.contains(&filed) && !tally.loaded.contains(&named));
    assert_eq!(w.registry.lookup(&filed), None);
    assert_eq!(tally.load_failures[&w.p].resume_add, 1);
}

/// Where the profile restricts its trackers, a resume file or a `.torrent`
/// that cannot be parsed is refused by the tracker guard, before its add would
/// refuse the same bytes, and is counted by the scan that found it. What the
/// guard refuses for its trackers is no load failure.
#[tokio::test]
async fn a_file_the_tracker_guard_cannot_parse_is_counted_as_a_load_failure() {
    let mut w = World::new(Gate::Open);
    let mut config = (*w.profiles.config(&w.p).unwrap()).clone();
    config.allowed_tracker_domains = vec!["tracker.example".to_owned()];
    w.profiles = ProfileRegistry::new(vec![crate::profile_registry::ProfileEntry::new(
        config,
        w.engine.clone(),
        None,
        None,
        0,
    )]);
    let (resume, torrent) = (InfoHash([8; 20]), InfoHash([9; 20]));
    w.resume.write(&w.p, &resume, b"not bencode").unwrap();
    w.torrents.write(&w.p, &torrent, b"not bencode").unwrap();

    let tally = w.scan().await;
    let failures = tally.load_failures[&w.p];
    assert_eq!((failures.resume_add, failures.torrent_dir_add), (1, 1));
    // Refused by the guard, so nothing reached the session or a claim.
    assert!(w.engine.calls().iter().all(|c| !matches!(
        c,
        RecordedCall::AddTorrent(_) | RecordedCall::AddTorrentDownload(_)
    )));
    assert_eq!(w.registry.lookup(&resume), None);
    assert_eq!(w.registry.lookup(&torrent), None);
}

/// What the torrent directory's listing could not read is counted once,
/// though the magnets' listing walks the same directory.
#[tokio::test]
async fn entries_the_listing_could_not_read_are_counted() {
    let w = World::new(Gate::Open);
    let torrents = torrentd_engine::MemoryTorrentStore::new();
    torrents.set_unreadable(2);
    let tally = w.scan_over(&torrents, || {}).await;
    assert_eq!(tally.load_failures[&w.p].torrent_file, 2);
}

/// Issue #827: a recorded download with nowhere to write is not loaded by any
/// of the three adds, at `default_save_path` or anywhere else, while the seeds
/// beside it are. It is counted once, claims nothing, and keeps its record for
/// a boot that finds its directory in place.
#[tokio::test]
async fn a_download_with_no_directory_to_write_to_is_left_out_of_the_boot() {
    type Spoil = fn(&World, &InfoHash);
    let cases: [(&str, World, Spoil); 7] = [
        ("not opted in", World::with(Gate::Off, false), |_, _| {}),
        (
            "directory not in place",
            World::new(Gate::Held(Hold::DirMissing)),
            |_, _| {},
        ),
        ("no save path", World::new(Gate::Open), |w, ih| {
            std::fs::remove_file(w.torrents.save_path_path_for(&w.p, ih)).unwrap();
        }),
        ("unreadable save path", World::new(Gate::Open), |w, ih| {
            std::fs::write(w.torrents.save_path_path_for(&w.p, ih), [0xff, 0xfe]).unwrap();
        }),
        ("relative save path", World::new(Gate::Open), |w, ih| {
            w.torrents.write_save_path(&w.p, ih, "downloads/x").unwrap();
        }),
        ("save path outside", World::new(Gate::Open), |w, ih| {
            let path = format!("{}/../elsewhere", w.save_path());
            let path = path.replace("/x/..", "/..");
            w.torrents.write_save_path(&w.p, ih, &path).unwrap();
        }),
        (
            "save path linked outside",
            World::new(Gate::Open),
            |w, _| {
                let link = w.dir.path().join("downloads/x");
                // ignore-result: there from the second download on.
                let _ = std::os::unix::fs::symlink(w.dir.path(), link);
            },
        ),
    ];
    for (case, w, spoil) in cases {
        for ih in w.downloads() {
            spoil(&w, &ih);
        }
        let tally = w.scan().await;
        let added: Vec<_> = w
            .engine
            .calls()
            .into_iter()
            .filter(|c| {
                matches!(
                    c,
                    RecordedCall::AddTorrent(_) | RecordedCall::AddTorrentDownload(_)
                )
            })
            .collect();
        assert_eq!(added.len(), 3, "{case}: the seeds, and only them");
        for ih in w.downloads() {
            assert!(!tally.loaded.contains(&ih), "{case}");
            assert!(w.torrents.is_download(&w.p, &ih).unwrap(), "{case}");
            assert_eq!(w.registry.lookup(&ih), None, "{case}");
        }
        let failures = tally.load_failures[&w.p];
        assert_eq!(
            (failures.resume_add, failures.torrent_dir_add),
            (1, 2),
            "{case}"
        );
    }
}

/// A download the resume scan left out has its `.torrent` too, which the
/// torrent-dir scan finds: it is left out again, and not counted again.
#[tokio::test]
async fn a_download_left_out_by_one_scan_is_left_out_by_the_next() {
    let w = World::new(Gate::Held(Hold::DirMissing));
    let ih = w.downloads()[1];
    w.file_resume(&ih);
    let tally = w.scan().await;
    assert!(!tally.loaded.contains(&ih));
    let failures = tally.load_failures[&w.p];
    assert_eq!((failures.resume_add, failures.torrent_dir_add), (2, 1));
}

/// How many torrents the session was asked to add as downloads, and how many
/// under upload mode.
fn added(w: &World) -> (usize, usize) {
    let calls = w.engine.calls();
    let count = |of: fn(&RecordedCall) -> bool| calls.iter().filter(|c| of(c)).count();
    (
        count(|c| matches!(c, RecordedCall::AddTorrentDownload(_))),
        count(|c| matches!(c, RecordedCall::AddTorrent(_))),
    )
}

/// The monitor opens the gate between the two scans. The download the resume
/// scan left out stays out: the `.torrent` beside it would load it without its
/// resume data, and an operator's pause with that.
#[tokio::test]
async fn a_download_left_out_stays_out_when_its_directory_is_back_for_the_next_scan() {
    let w = World::new(Gate::Held(Hold::DirMissing));
    let [_, ih, magnet] = w.downloads()[..] else {
        unreachable!()
    };
    w.file_resume(&ih);
    let tally = w.scan_with(|| w.gate(Gate::Open)).await;
    assert!(!tally.loaded.contains(&ih));
    assert_eq!(added(&w), (1, 3), "the magnet, and the seeds");
    assert!(w.torrents.is_download(&w.p, &ih).unwrap());
    assert!(tally.loaded.contains(&magnet), "no scan had left it out");
    let failures = tally.load_failures[&w.p];
    assert_eq!((failures.resume_add, failures.torrent_dir_add), (2, 0));
}

/// Run both scans over `w` with resume data beside the `.torrent` `a`, and
/// `during` run as the resume scan reads that `.torrent`: after it chose where
/// the torrent goes and before it adds it. The gate is open again, and the
/// file as it was, by the second scan. The download with resume data alone is
/// left out of it.
fn scan_changing_before_the_add(w: &World, during: impl FnOnce() + Send) -> ScanTally {
    let ih = w.downloads()[1];
    w.resume.delete(&w.p, &w.downloads()[0]).unwrap();
    w.file_resume(&ih);
    let path = w.torrents.path_for(&w.p, &ih);
    std::fs::remove_file(&path).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(made.unwrap().success());
    std::thread::scope(|s| {
        s.spawn(|| {
            // Opens once the scan does, which then waits for the bytes.
            let mut to = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            during();
            std::io::Write::write_all(&mut to, &torrent('a')).unwrap();
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(w.scan_with(|| {
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, torrent('a')).unwrap();
            w.gate(Gate::Open);
        }))
    })
}

/// The directory goes between the scan's look at the gate and its add, and is
/// back for the next scan: left out by both, as above.
#[test]
fn a_download_its_add_refused_is_left_out_by_the_next_scan() {
    let w = World::new(Gate::Open);
    let ih = w.downloads()[1];
    let tally = scan_changing_before_the_add(&w, || w.gate(Gate::Held(Hold::DirMissing)));
    assert_eq!(added(&w), (1, 3), "the magnet, and the seeds");
    assert!(!tally.loaded.contains(&ih));
    assert!(w.torrents.is_download(&w.p, &ih).unwrap());
}

/// A record the scan could not read, and that reads by the time of the add,
/// does not make the torrent a download: where it goes was chosen for a seed.
#[test]
fn a_record_that_reads_again_by_the_add_is_not_followed() {
    let w = World::new(Gate::Open);
    let ih = w.downloads()[1];
    let record = w.torrents.path_for(&w.p, &ih).with_extension("download");
    // A link to itself: neither there nor missing.
    std::fs::remove_file(&record).unwrap();
    std::os::unix::fs::symlink(&record, &record).unwrap();
    let tally = scan_changing_before_the_add(&w, || {
        std::fs::remove_file(&record).unwrap();
        w.torrents.record_download(&w.p, &ih).unwrap();
    });
    assert_eq!(added(&w), (1, 4), "added as the seeds are");
    assert!(tally.loaded.contains(&ih));
    assert!(w.torrents.is_download(&w.p, &ih).unwrap(), "kept");
}
