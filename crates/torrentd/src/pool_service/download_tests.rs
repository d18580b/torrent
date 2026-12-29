//! Downloads in progress as the pool sees them: which torrents and files
//! count, and what each operation does with them.

use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use torrentd_engine::downloads;
use torrentd_engine::downloads::Gate;
use torrentd_engine::downloads::Hold;
use torrentd_engine::AlertSource;
use torrentd_engine::EngineError;
use torrentd_engine::FsTorrentStore;
use torrentd_engine::InfoHash;
use torrentd_engine::MemoryTorrentStore;
use torrentd_engine::MockEngine;
use torrentd_engine::ProfileId;
use torrentd_engine::StateMap;
use torrentd_engine::TorrentEngine;
use torrentd_engine::TorrentPhase;
use torrentd_engine::TorrentState;
use torrentd_engine::TorrentStore;
use torrentd_pool::plan::PlanSpec;
use torrentd_pool::AdoptPlan;
use torrentd_pool::AdoptionState;
use torrentd_pool::InProgress;

use super::PoolService;
use crate::apply::apply;
use crate::apply::test_support::add_and_rematch;
use crate::apply::test_support::claimed;
use crate::apply::test_support::engine_and_state;
use crate::apply::test_support::write;
use crate::config::Config;
use crate::profile_registry::test_entry;
use crate::profile_registry::ProfileRegistry;
use crate::profile_registry::ProfileStatus;
use crate::registry::AssignmentRegistry;

/// A library torrent sharing the download's file.
const CROSS_SEED: &str = "cccccccccccccccccccccccccccccccccccccccc";

/// A pool with a profile `p`, whose downloads go to a directory beside it.
struct Fixture {
    dir: tempfile::TempDir,
    pool: Arc<PoolService>,
    /// The profile's torrent store, as the boot opens it.
    store: FsTorrentStore,
    p: ProfileId,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::minimal_for_tests(dir.path(), true);
        cfg.profile = vec![test_entry("p", ProfileStatus::Active).config];
        let pool = PoolService::open(&cfg).unwrap().unwrap();
        Self {
            store: FsTorrentStore::new(cfg.torrent_dir),
            pool,
            p: ProfileId::new("p"),
            dir,
        }
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("pool")
    }

    /// Record a download of the one-byte file `film`, which it has written.
    fn record(&self) -> InfoHash {
        let mut t = b"d4:infod6:lengthi1e4:name4:film12:piece lengthi16384e6:pieces20:".to_vec();
        t.extend_from_slice(&[0u8; 20]);
        t.extend_from_slice(b"ee");
        let ih = libtorrent_safe::info_hash_from_torrent(&t).unwrap();
        self.store.write(&self.p, &ih, &t).unwrap();
        let at = write(self.dir.path(), "downloads/film", 1);
        let at = at.parent().unwrap().to_str().unwrap();
        self.store.write_save_path(&self.p, &ih, at).unwrap();
        self.store.record_download(&self.p, &ih).unwrap();
        ih
    }

    /// Hard-link the download's file to `rel` under the root.
    fn link(&self, rel: &str) -> PathBuf {
        let to = self.root().join(rel);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::hard_link(self.dir.path().join("downloads/film"), &to).unwrap();
        to
    }

    /// Set the registry, assigning each of `owned`.
    fn assign(&self, owned: &[(InfoHash, &str)]) -> Arc<AssignmentRegistry> {
        let path = self.dir.path().join("registry.db");
        let registry = Arc::new(AssignmentRegistry::new_empty(path));
        for (ih, profile) in owned {
            registry.assign(*ih, ProfileId::new(*profile)).unwrap();
        }
        self.pool.set_registry(Arc::clone(&registry));
        registry
    }

    /// Load `ih` into `p`'s session as a download at `downloads/`.
    fn load(&self, ih: InfoHash) -> (Arc<MockEngine>, Arc<StateMap>) {
        let engine = Arc::new(MockEngine::new());
        let state = Arc::new(StateMap::new());
        self.pool.set_state(Arc::clone(&state));
        self.pool.set_source(source(&engine));
        downloads::set_gate(&*engine, &state, &self.p, Gate::Open);
        download(
            &engine,
            &state,
            &self.p,
            ih,
            &self.dir.path().join("downloads"),
        );
        (engine, state)
    }

    fn state_of(&self, ih: &str) -> Option<AdoptionState> {
        self.pool.with_store(|s| s.adoption_state(ih)).unwrap()
    }
}

fn source(engine: &Arc<MockEngine>) -> Arc<dyn AlertSource> {
    Arc::new(torrentd_engine::ProfileSource::new(vec![(
        ProfileId::new("p"),
        Arc::clone(engine) as Arc<dyn TorrentEngine>,
    )]))
}

/// Add `ih` to `engine` as a download of `film` at `save_path`, tracked as the
/// alert loop tracks it.
pub(crate) fn download(
    engine: &MockEngine,
    state: &StateMap,
    profile: &ProfileId,
    ih: InfoHash,
    save_path: &Path,
) {
    let params = torrentd_engine::AddParams::Magnet {
        uri: format!("magnet:?xt=urn:btih:{}", ih.to_hex()),
        save_path: save_path.to_string_lossy().into_owned(),
        flags: torrentd_engine::TorrentFlags::empty(),
    };
    let store = MemoryTorrentStore::new();
    let h = downloads::add(
        engine,
        state,
        &store,
        profile,
        ih,
        params,
        downloads::Start::AtOnce,
    )
    .unwrap();
    engine.set_torrent_details(
        h,
        libtorrent_safe::TorrentDetails {
            save_path: save_path.to_string_lossy().into_owned(),
            ..MockEngine::default_details()
        },
    );
    engine.set_torrent_files(
        h,
        Some(vec![libtorrent_safe::TorrentFile {
            index: 0,
            path: "film".into(),
            size: 1,
            downloaded: 0,
            priority: 4,
        }]),
    );
    let mut st = TorrentState::newly_added(h, profile.clone(), std::time::Instant::now());
    st.phase = TorrentPhase::Downloading;
    state.insert(ih, st);
}

/// The record's name is the engine's own: one it writes is found, with every
/// path to the file it names.
#[test]
fn a_recorded_download_no_session_holds_is_in_progress() {
    let f = Fixture::new();
    assert_eq!(f.pool.in_progress(), InProgress::none());
    let ih = f.record();
    let link = f.link("X/film");
    let found = f.pool.in_progress();
    assert!(found.contains(&ih.to_hex()));
    assert_eq!(found.writer_at(&link), Some(ih.to_hex().as_str()));
    assert_eq!(found.unknown(), None);

    f.store.clear_download(&f.p, &ih).unwrap();
    assert_eq!(f.pool.in_progress(), InProgress::none());
}

/// A record a removal left behind is no download, and adopting the torrent
/// removes it: a boot would load the adopted torrent as a download.
#[test]
fn a_record_left_by_a_removal_counts_for_nothing() {
    for (owner, torrent, counts) in [
        (Some("p"), false, true),
        (Some("q"), true, false),
        (None, true, true),
        (None, false, false),
    ] {
        let f = Fixture::new();
        let ih = f.record();
        if !torrent {
            std::fs::remove_file(f.store.path_for(&f.p, &ih)).unwrap();
        }
        let owned: Vec<_> = owner.map(|o| (ih, o)).into_iter().collect();
        f.assign(&owned);
        let found = f.pool.in_progress();
        assert_eq!(
            found.contains(&ih.to_hex()),
            counts,
            "owner {owner:?}, .torrent {torrent}"
        );
    }
}

#[test]
fn adopting_a_torrent_removes_its_leftover_download_record() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, ih, engine, source) = super::tests::fast_path_library(dir.path());
    let store = pool.torrents.get().unwrap().clone();
    let (p, hash) = (ProfileId::new("p"), InfoHash::from_hex(&ih).unwrap());
    store.record_download(&p, &hash).unwrap();
    let profiles = ProfileRegistry::new(vec![test_entry("p", ProfileStatus::Active)]);
    let adopt = |dry_run| {
        pool.adopt(
            &source,
            &profiles,
            &ih,
            p.clone(),
            &InProgress::none(),
            dry_run,
        )
        .unwrap_or_else(|e| panic!("{}", e.reason))
    };
    adopt(true);
    assert!(
        store.is_download(&p, &hash).unwrap(),
        "a dry run writes nothing"
    );
    adopt(false);
    assert!(!store.is_download(&p, &hash).unwrap());
    // Added in upload mode, not as a download.
    let calls = engine.calls();
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, torrentd_engine::RecordedCall::AddTorrent(_))),
        "{calls:?}"
    );
}

/// Where a download's files cannot be told, the view says so.
#[test]
fn a_download_whose_files_cannot_be_told_makes_the_view_unknown() {
    let f = Fixture::new();
    let ih = f.record();
    let downloads = f.dir.path().join("downloads");
    std::fs::rename(&downloads, f.dir.path().join("away")).unwrap();
    let why = f.pool.in_progress().unknown().unwrap().to_owned();
    assert!(
        why.contains("is not there") && why.contains(&ih.to_hex()),
        "{why}"
    );
    std::fs::rename(f.dir.path().join("away"), &downloads).unwrap();
    assert_eq!(f.pool.in_progress().unknown(), None);

    let (engine, state) = f.load(ih);
    assert_eq!(f.pool.in_progress().unknown(), None);
    engine.inject_error("torrent_files", EngineError::Shutdown);
    let why = f.pool.in_progress().unknown().unwrap().to_owned();
    assert!(why.contains("could not be read from its session"), "{why}");
    downloads::set_gate(&*engine, &state, &f.p, Gate::Held(Hold::DirMissing));
    let why = f.pool.in_progress().unknown().unwrap().to_owned();
    assert!(why.contains("download_dir, which is missing"), "{why}");
}

/// A cross-seed matched over a hard link of a file a loaded download writes:
/// an adoption and a relocate are refused, its payload is not trashed, and the
/// file's changes are not its drift.
#[test]
fn a_cross_seed_of_a_loaded_download_is_refused_by_every_operation() {
    let f = Fixture::new();
    let ih = InfoHash([0xdd; 20]);
    write(f.dir.path(), "downloads/film", 1);
    let link = f.link("X/film");
    f.pool.scan().unwrap();
    add_and_rematch(&f.pool, CROSS_SEED, "X", None, &[("X/film", 1)]);
    assert_eq!(f.state_of(CROSS_SEED), Some(AdoptionState::Matched));

    f.load(ih);
    let now = f.pool.in_progress();
    assert_eq!(now.writer_at(&link), Some(ih.to_hex().as_str()));
    assert_eq!(
        f.pool.adopt_plan(CROSS_SEED, &now).unwrap(),
        AdoptPlan::Refuse {
            reason: torrentd_pool::adopt::refusal::FILES_DOWNLOADING
        }
    );
    let refused = f
        .pool
        .create_plan(&PlanSpec::Relocate {
            infohash: CROSS_SEED.into(),
            dest_root_id: f.pool.roots()[0].0,
            dest_rel: "new".into(),
        })
        .unwrap()
        .unwrap_err();
    assert!(refused.0.contains("still in progress"), "{refused:?}");
    let trash =
        crate::pool_trash::torrent_payload(&f.pool, CROSS_SEED, &f.root(), &["X/film".to_owned()])
            .unwrap_err();
    assert!(trash.to_string().contains("still in progress"), "{trash}");
    // The file changes as it is written, which is no drift.
    std::fs::write(&link, b"yy").unwrap();
    assert!(f.pool.drift_check().unwrap().drifted.is_empty());
}

/// A scan, over a real library holding a download's own `.torrent` and a
/// cross-seed's, matches neither until the download completes.
#[test]
fn a_scan_matches_neither_a_download_nor_its_cross_seed() {
    let f = Fixture::new();
    let ih = f.record();
    f.link("film");
    let own = f.store.read(&f.p, &ih).unwrap().unwrap();
    // The same file under another info-hash: only the piece hash differs.
    let mut cross = own.clone();
    let last = cross.len() - 3;
    cross[last] = 1;
    let cross_ih = libtorrent_safe::info_hash_from_torrent(&cross).unwrap();
    let library = f.dir.path().join("library");
    std::fs::write(library.join("own.torrent"), own).unwrap();
    std::fs::write(library.join("cross.torrent"), cross).unwrap();
    let states = || {
        f.pool.scan().unwrap();
        [ih, cross_ih].map(|ih| f.state_of(&ih.to_hex()).unwrap())
    };
    assert_eq!(states(), [AdoptionState::Missing; 2]);
    f.store.clear_download(&f.p, &ih).unwrap();
    assert_eq!(states(), [AdoptionState::Shared; 2]);
}

/// A download itself claimed in the index is not trashed.
#[test]
fn the_payload_of_a_download_is_not_trashed() {
    let f = Fixture::new();
    let ih = f.record();
    let kept = write(&f.root(), "T/film", 1);
    f.pool.scan().unwrap();
    claimed(&f.pool, f.dir.path(), &ih.to_hex(), "T/film");
    let files = ["T/film".to_owned()];
    let e = crate::pool_trash::torrent_payload(&f.pool, &ih.to_hex(), &f.root(), &files)
        .unwrap_err()
        .to_string();
    assert!(e.contains("still downloading"), "{e}");
    assert!(kept.exists());
}

/// A download that begins between a plan's draft and its apply: the file it
/// writes is neither trashed nor moved.
#[test]
fn applying_a_plan_refuses_a_file_a_download_began_writing_since() {
    let f = Fixture::new();
    write(f.dir.path(), "downloads/film", 1);
    let orphan = f.link("junk/film");
    f.pool.scan().unwrap();
    let root_id = f.pool.roots()[0].0;
    let delete = PlanSpec::DeleteOrphans {
        root_id,
        prefix: String::new(),
    };
    let delete = f.pool.create_plan(&delete).unwrap().unwrap();
    f.record();
    let (source, state) = engine_and_state();
    let out = apply(&f.pool, &source, &state, delete, &|| false).unwrap();
    assert_eq!((out.done, out.failed), (0, 1), "{out:?}");
    assert!(orphan.exists());

    let f = Fixture::new();
    write(f.dir.path(), "downloads/film", 1);
    let source_file = f.link("old/X/film");
    f.pool.scan().unwrap();
    let old = f.root().join("old");
    add_and_rematch(&f.pool, CROSS_SEED, "X", Some(&old), &[("X/film", 1)]);
    let relocate = PlanSpec::Relocate {
        infohash: CROSS_SEED.into(),
        dest_root_id: f.pool.roots()[0].0,
        dest_rel: "new".into(),
    };
    let relocate = f.pool.create_plan(&relocate).unwrap().unwrap();
    f.record();
    f.assign(&[]);
    let out = apply(&f.pool, &source, &state, relocate, &|| false).unwrap();
    assert_eq!((out.done, out.failed), (0, 1), "{out:?}");
    assert!(source_file.exists() && !f.root().join("new").exists());
}

/// A download whose files stop being tellable between a plan's draft and its
/// apply: nothing can then be shown not to be one of them, so nothing is
/// trashed or moved, through a plan or a delete of the payload.
#[test]
fn nothing_is_deleted_or_moved_while_a_download_s_files_cannot_be_told() {
    let lose_the_disk = |f: &Fixture| {
        f.record();
        let downloads = f.dir.path().join("downloads");
        std::fs::rename(&downloads, f.dir.path().join("away")).unwrap();
        assert!(f.pool.in_progress().unknown().is_some());
    };
    let refused = |f: &Fixture, plan: i64| {
        let (source, state) = engine_and_state();
        let out = apply(&f.pool, &source, &state, plan, &|| false).unwrap();
        assert_eq!((out.done, out.failed), (0, 1), "{out:?}");
        let steps = f.pool.with_store(|s| s.plan_steps(plan)).unwrap();
        let why = steps[0].error.clone().unwrap();
        assert!(why.contains("could not all be read"), "{why}");
    };

    let f = Fixture::new();
    let orphan = write(&f.root(), "junk/old.bin", 64);
    f.pool.scan().unwrap();
    let delete = PlanSpec::DeleteOrphans {
        root_id: f.pool.roots()[0].0,
        prefix: String::new(),
    };
    let delete = f.pool.create_plan(&delete).unwrap().unwrap();
    lose_the_disk(&f);
    refused(&f, delete);
    assert!(orphan.exists());

    let f = Fixture::new();
    let kept = write(&f.root(), "old/X/film", 64);
    f.pool.scan().unwrap();
    let old = f.root().join("old");
    add_and_rematch(&f.pool, CROSS_SEED, "X", Some(&old), &[("X/film", 64)]);
    let relocate = PlanSpec::Relocate {
        infohash: CROSS_SEED.into(),
        dest_root_id: f.pool.roots()[0].0,
        dest_rel: "new".into(),
    };
    let relocate = f.pool.create_plan(&relocate).unwrap().unwrap();
    let files = ["X/film".to_owned()];
    let payload = || crate::pool_trash::torrent_payload(&f.pool, CROSS_SEED, &old, &files);
    assert!(payload().is_ok());
    lose_the_disk(&f);
    f.assign(&[]);
    refused(&f, relocate);
    let why = payload().unwrap_err().to_string();
    assert!(why.contains("could not all be read"), "{why}");
    assert!(kept.exists() && !f.root().join("new").exists());
}

/// A download has no handle to read its files by until its add returns.
#[test]
fn a_download_being_added_makes_the_view_unknown() {
    let f = Fixture::new();
    let state = Arc::new(StateMap::new());
    f.pool.set_state(Arc::clone(&state));
    let engine = MockEngine::new();
    downloads::set_gate(&engine, &state, &f.p, Gate::Open);
    let held = engine.hold_next("add_torrent_download");
    let at = f.dir.path().join("downloads");
    std::thread::scope(|s| {
        s.spawn(|| download(&engine, &state, &f.p, InfoHash([0xdd; 20]), &at));
        held.wait_entered();
        let found = f.pool.in_progress();
        held.release();
        assert_eq!(found.unknown(), Some("a download is being added"));
    });
    assert_eq!(f.pool.in_progress().unknown(), None);
}

/// `torrentd pool scan` has no session to ask: the records say what the next
/// boot goes on downloading, judged by the registry as the daemon judges them.
/// With no record, the registry is not opened.
#[test]
fn the_offline_view_reads_the_records() {
    let f = Fixture::new();
    let mut cfg = Config::minimal_for_tests(f.dir.path(), true);
    cfg.profile = vec![test_entry("p", ProfileStatus::Active).config];
    let found = super::RecordedDownloads::new(&cfg)
        .in_progress(|| panic!("no record to judge"))
        .unwrap();
    assert_eq!(found, InProgress::none());

    let ih = f.record();
    let link = f.link("X/film");
    let registry = || {
        Ok(AssignmentRegistry::new_empty(
            f.dir.path().join("registry.db"),
        ))
    };
    let offline = || {
        super::RecordedDownloads::new(&cfg)
            .in_progress(registry)
            .unwrap()
    };
    let found = offline();
    assert!(found.contains(&ih.to_hex()));
    assert_eq!(found.writer_at(&link), Some(ih.to_hex().as_str()));

    registry().unwrap().assign(ih, f.p.clone()).unwrap();
    assert!(offline().contains(&ih.to_hex()));
    registry().unwrap().remove(&ih).unwrap();
    registry().unwrap().assign(ih, ProfileId::new("q")).unwrap();
    assert_eq!(offline(), InProgress::none());
    registry().unwrap().remove(&ih).unwrap();
    std::fs::remove_file(f.store.path_for(&f.p, &ih)).unwrap();
    assert_eq!(offline(), InProgress::none());
}
