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
        torrentd_engine::downloads::set_gate(&*w.engine, &w.state, &w.p, gate);
        w.file()
    }

    fn file(mut self) -> Self {
        for b in [1, 2] {
            let ih = InfoHash([b; 20]);
            let mut data =
                b"d11:file-format22:libtorrent resume file12:file-versioni1e9:info-hash20:"
                    .to_vec();
            data.extend_from_slice(&ih.0);
            data.extend_from_slice(b"e");
            self.resume.write(&self.p, &ih, &data).unwrap();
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

    /// Run both scans, as a boot does.
    async fn scan(&self) -> ScanTally {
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
            torrent_store: &self.torrents,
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
    }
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
    let data = [
        b"d11:file-format22:libtorrent resume file12:file-versioni1e9:info-hash20:".as_slice(),
        &ih.0,
        b"e",
    ]
    .concat();
    w.resume.write(&w.p, &ih, &data).unwrap();
    let tally = w.scan().await;
    assert!(!tally.loaded.contains(&ih));
    let failures = tally.load_failures[&w.p];
    assert_eq!((failures.resume_add, failures.torrent_dir_add), (2, 1));
}
