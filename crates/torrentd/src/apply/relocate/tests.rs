//! The relocate step: what it refuses, what it records, and how it reads
//! libtorrent's verdict on a storage move.

use std::path::PathBuf;

use torrentd_pool::model::step_status;

use super::*;
use crate::apply::apply;
use crate::apply::test_support::add_and_rematch;
use crate::apply::test_support::assert_names_the_unknown_outcome_remedy;
use crate::apply::test_support::assign;
use crate::apply::test_support::claimed;
use crate::apply::test_support::engine_and_state;
use crate::apply::test_support::failed;
use crate::apply::test_support::long_rel_path;
use crate::apply::test_support::plan_state;
use crate::apply::test_support::relocate_plan;
use crate::apply::test_support::service;
use crate::apply::test_support::unclaimed_loaded;
use crate::apply::test_support::unclaimed_loaded_on;
use crate::apply::test_support::write;
use crate::config::Config;

/// [`relocate_plan`], stored with its request as the API stores it.
fn stored_relocate_plan(pool: &PoolService, ih: &str) -> i64 {
    let spec = PlanSpec::Relocate {
        infohash: ih.to_owned(),
        dest_root_id: pool.roots()[0].0,
        dest_rel: "new".into(),
    };
    pool.create_plan(&spec).unwrap().expect("plan builds")
}

/// Index `T` with its payload at `old/T/a.bin`, matched, and mark it
/// adopted as an adoption into a profile would.
fn adopted_at_old(pool: &PoolService, root: &Path, ih: &str) {
    add_and_rematch(pool, ih, "T", Some(&root.join("old")), &[("T/a.bin", 100)]);
    pool.with_store(|s| {
        let (root_id, base) = s.adoption_base(ih)?.expect("matched with a base");
        s.set_adoption(
            ih,
            AdoptionState::Adopted,
            Some(root_id),
            Some(&base),
            None,
            None,
            None,
        )
    })
    .unwrap();
}

/// An adopted torrent whose profile is down is still that profile's: its
/// resume data and recorded save path name the source, so torrentd must
/// not rename the directory under them.
#[test]
fn relocating_refuses_an_adopted_torrent_its_profile_did_not_load() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let src_file = write(&root, "old/T/a.bin", 100);

    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    adopted_at_old(&pool, &root, &ih);
    let plan_id = relocate_plan(&pool, &ih);
    assign(&pool, dir.path(), &ih);

    let (source, state) = engine_and_state();
    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!((out.done, out.status.as_str()), (0, "failed"), "{out:?}");
    let steps = pool.with_store(|st| st.plan_steps(plan_id)).unwrap();
    assert_eq!(steps[0].status, step_status::FAILED);
    let why = steps[0].error.clone().unwrap_or_default();
    assert!(
        why.contains("the registry assigns it to profile p"),
        "{why}"
    );
    assert!(src_file.exists(), "the payload was renamed");
    assert!(!root.join("new").exists());
    let base = pool.with_store(|s| s.adoption_base(&ih)).unwrap();
    assert_eq!(base.map(|(_, b)| b), Some("old".to_owned()));
}

/// The verify queue's persisted row names the source as the save path it
/// adds the torrent at, so a queued adoption is refused the same way.
#[test]
fn relocating_refuses_a_queued_adoption() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let src_file = write(&root, "old/T/a.bin", 100);

    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    add_and_rematch(
        &pool,
        &ih,
        "T",
        Some(&root.join("old")),
        &[("T/a.bin", 100)],
    );
    let plan_id = relocate_plan(&pool, &ih);
    pool.with_store(|st| {
        st.enqueue_verify(&torrentd_pool::VerifyQueueRow {
            infohash: ih.clone(),
            profile: "p".into(),
            torrent_path: dir.path().join("t.torrent"),
            save_path: root.join("old"),
            owner_recorded: false,
            trackers: vec![],
        })
    })
    .unwrap();

    let (source, state) = engine_and_state();
    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!(out.status, "failed", "{out:?}");
    let why = pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0]
        .error
        .clone()
        .unwrap_or_default();
    assert!(why.contains("verify queue"), "{why}");
    assert!(src_file.exists(), "the payload was renamed");
}

/// A `matched` torrent nothing owns is still moved by torrentd itself.
#[test]
fn relocating_moves_an_unowned_matched_torrent() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let src_file = write(&root, "old/T/a.bin", 100);

    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    add_and_rematch(
        &pool,
        &ih,
        "T",
        Some(&root.join("old")),
        &[("T/a.bin", 100)],
    );
    let plan_id = relocate_plan(&pool, &ih);
    // A registry that assigns some other torrent is no owner of this one.
    assign(&pool, dir.path(), &"cd".repeat(20));

    let (source, state) = engine_and_state();
    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!((out.done, out.status.as_str()), (1, "applied"), "{out:?}");
    assert!(!src_file.exists());
    assert!(root.join("new/T/a.bin").exists());
}

/// A matched torrent nothing owns at `root/old/T/a.bin`, and a one-step
/// relocate plan moving it to `root/new`. Returns the plan and the file.
fn unowned_relocate(dir: &Path) -> (Arc<PoolService>, i64, PathBuf) {
    let root = dir.join("pool");
    let src_file = write(&root, "old/T/a.bin", 100);
    let pool = service(dir, true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    add_and_rematch(
        &pool,
        &ih,
        "T",
        Some(&root.join("old")),
        &[("T/a.bin", 100)],
    );
    let plan_id = stored_relocate_plan(&pool, &ih);
    (pool, plan_id, src_file)
}

/// Build [`unowned_relocate`] in a fresh directory, load what `load`
/// returns for that directory, and apply the plan, expecting its one
/// step to fail with an error containing each of `needles` and the
/// source to be left in place.
fn assert_relocate_refused(
    load: impl FnOnce(&Path) -> (Arc<dyn AlertSource>, StateMap),
    needles: &[&str],
) {
    let dir = tempfile::tempdir().unwrap();
    let (pool, plan_id, src_file) = unowned_relocate(dir.path());
    let (source, state) = load(dir.path());
    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!((out.done, out.status.as_str()), (0, "failed"), "{out:?}");
    let why = pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0]
        .error
        .clone()
        .unwrap_or_default();
    for needle in needles {
        assert!(why.contains(needle), "{needle:?} not in {why}");
    }
    assert!(src_file.exists(), "the payload was renamed: {why}");
    assert!(!dir.path().join("pool/new").exists(), "{why}");
}

/// The planner walks the source directory: a file the scan never saw
/// would travel with the rename without appearing in the plan.
#[test]
fn planning_a_relocate_refuses_a_file_the_index_does_not_list() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    write(&root, "old/T/a.bin", 100);
    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    add_and_rematch(
        &pool,
        &ih,
        "T",
        Some(&root.join("old")),
        &[("T/a.bin", 100)],
    );
    write(&root, "old/T/since-the-scan.bin", 5);

    let spec = torrentd_pool::plan::PlanSpec::Relocate {
        infohash: ih,
        dest_root_id: pool.roots()[0].0,
        dest_rel: "new".into(),
    };
    let built = pool
        .with_store(|st| torrentd_pool::plan::build(st, &spec, |id| pool.root_path_of(id)))
        .unwrap();
    let why = built
        .expect_err("the plan was built over an unlisted file")
        .0;
    assert!(
        why.contains("old/T/since-the-scan.bin") && why.contains("does not list"),
        "{why}"
    );
}

/// The executor walks it again: whatever appears under the source after
/// the plan was built refuses the rename, which moves nothing.
#[test]
fn relocating_refuses_a_file_that_appeared_since_planning() {
    assert_relocate_refused(
        |dir| {
            write(&dir.join("pool"), "old/T/late.bin", 5);
            engine_and_state()
        },
        &["old/T/late.bin", "does not list", "would take that too"],
    );
}

#[test]
fn relocating_refuses_a_symlink_under_the_source() {
    assert_relocate_refused(
        |dir| {
            std::os::unix::fs::symlink(dir, dir.join("pool/old/T/link")).unwrap();
            engine_and_state()
        },
        &["old/T/link, a symlink"],
    );
}

#[test]
fn relocating_refuses_a_name_that_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    assert_relocate_refused(
        |dir| {
            let name = std::ffi::OsStr::from_bytes(b"\xff.bin");
            std::fs::write(dir.join("pool/old/T").join(name), b"x").unwrap();
            engine_and_state()
        },
        &["is not UTF-8"],
    );
}

/// A subdirectory that cannot be listed may hold anything. Root lists
/// it regardless, so there the case cannot be built and is not asserted.
#[test]
fn relocating_refuses_a_subdirectory_that_cannot_be_listed() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } == 0 {
        // CI runs as a non-root user, so there the skip is a failure.
        assert!(
            std::env::var_os("CI").is_none(),
            "root lists any directory, so this case cannot be built: \
                 CI must run the tests as a non-root user"
        );
        eprintln!("skipped: root lists any directory");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (pool, plan_id, src_file) = unowned_relocate(dir.path());
    let sealed = dir.path().join("pool/old/T/sealed");
    std::fs::create_dir(&sealed).unwrap();
    std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (source, state) = engine_and_state();
    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!((out.done, out.status.as_str()), (0, "failed"), "{out:?}");
    let why = pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0]
        .error
        .clone()
        .unwrap_or_default();
    assert!(why.contains("cannot be listed"), "{why}");
    assert!(src_file.exists(), "the payload was renamed: {why}");
}

/// The rename itself refuses to replace what is at the destination, an
/// empty directory included, and leaves the source where it was.
#[test]
fn moving_a_directory_never_replaces_the_destination() {
    let dir = tempfile::tempdir().unwrap();
    let src_file = write(dir.path(), "src/a.bin", 3);
    std::fs::create_dir(dir.path().join("dst")).unwrap();
    let e = failed(move_directory(
        &dir.path().join("src"),
        &dir.path().join("dst"),
        dir.path(),
    ));
    assert!(e.contains("already exists"), "{e}");
    assert!(src_file.exists());
    assert_eq!(
        std::fs::read_dir(dir.path().join("dst")).unwrap().count(),
        0
    );
}

/// Every directory that gains an entry when the destination's missing
/// ancestors are made is fsynced before the move returns, as are the two
/// the rename changed: otherwise a crash can lose the path to the payload
/// while the journal says the step is done.
#[test]
fn moving_a_directory_fsyncs_every_directory_that_gained_an_entry() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "old/T/a.bin", 3);
    let dst = dir.path().join("x/y/z/T");
    fsat::FSYNCED.with_borrow_mut(Vec::clear);
    move_directory(&dir.path().join("old/T"), &dst, dir.path()).unwrap();
    let synced = fsat::FSYNCED.take();
    for d in ["", "old", "x", "x/y", "x/y/z"] {
        let d = dir.path().join(d);
        let md = std::fs::metadata(&d).unwrap();
        assert!(
            synced.contains(&(md.dev(), md.ino())),
            "{} gained an entry but was not fsynced",
            d.display(),
        );
    }
    assert!(dst.join("a.bin").exists());
}

/// A destination ancestor inside the root that already exists is fsynced
/// too, since a concurrent step may have just made it and not fsynced it
/// yet; one above the root that this move made nothing in is left alone.
#[test]
fn moving_a_directory_fsyncs_existing_directories_on_the_way_within_the_root() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    write(&root, "old/T/a.bin", 3);
    std::fs::create_dir_all(root.join("x/y")).unwrap();
    let dst = root.join("x/y/z/T");
    fsat::FSYNCED.with_borrow_mut(Vec::clear);
    move_directory(&root.join("old/T"), &dst, &root).unwrap();
    let synced = fsat::FSYNCED.take();
    let id = |d: &Path| {
        let md = std::fs::metadata(d).unwrap();
        (md.dev(), md.ino())
    };
    for d in ["", "x", "x/y", "x/y/z"] {
        let d = root.join(d);
        assert!(
            synced.contains(&id(&d)),
            "{} is on the way to the destination but was not fsynced",
            d.display(),
        );
    }
    assert!(!synced.contains(&id(dir.path())));
    assert!(dst.join("a.bin").exists());
}

/// An fsync that fails after the rename is not a step that did not
/// happen: the payload is at the destination, so the step stays
/// `in_progress` for a human and the adoption base follows the payload.
#[test]
fn a_relocate_whose_fsync_fails_after_the_rename_is_an_unknown_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, plan_id, src_file) = unowned_relocate(dir.path());
    let (source, state) = engine_and_state();
    fsat::FAIL_FSYNC.set(true);
    let out = apply(&pool, &source, &state, plan_id, &|| false);
    fsat::FAIL_FSYNC.set(false);
    let out = out.unwrap();
    assert_eq!(
        (out.done, out.failed, out.status.as_str()),
        (0, 1, "failed"),
        "{out:?}"
    );
    let step = &pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0];
    assert_eq!(step.status, step_status::IN_PROGRESS);
    let why = step.error.clone().unwrap_or_default();
    assert!(
        why.contains("outcome unknown") && why.contains("fsync"),
        "{why}"
    );
    assert!(!src_file.exists());
    assert!(dir.path().join("pool/new/T/a.bin").exists());
    let base = pool
        .with_store(|s| s.adoption_base(&"ab".repeat(20)))
        .unwrap();
    assert_eq!(base.map(|(_, b)| b), Some("new".to_owned()));
}

/// A torrent added through the API over the unloaded torrent's files has
/// no claims, so only its session shows it serves them: renaming the
/// directory would pull them from under it.
#[test]
fn relocating_refuses_an_unloaded_torrent_a_loaded_one_serves_files_from() {
    assert_relocate_refused(
        |dir| unclaimed_loaded(&dir.join("pool/old"), Some(&["T/a.bin"])),
        &[&"ee".repeat(20), "serves", "T/a.bin", "nothing was moved"],
    );
}

/// The same, reached through a symlink: a save path that is a symlink to
/// the source's parent, and one whose directory below it is a symlink
/// into the source.
#[test]
fn relocating_refuses_an_unloaded_torrent_a_loaded_one_serves_through_a_symlink() {
    assert_relocate_refused(
        |dir| {
            let link = dir.join("link");
            std::os::unix::fs::symlink(dir.join("pool/old"), &link).unwrap();
            unclaimed_loaded(&link, Some(&["T/a.bin"]))
        },
        &[&"ee".repeat(20), "link/T/a.bin"],
    );
    assert_relocate_refused(
        |dir| {
            let below = dir.join("below");
            std::fs::create_dir_all(&below).unwrap();
            std::os::unix::fs::symlink(dir.join("pool/old/T"), below.join("X")).unwrap();
            unclaimed_loaded(&below, Some(&["X/a.bin"]))
        },
        &[&"ee".repeat(20), "below/X/a.bin"],
    );
    // A file it lists but has not written yet resolves through its
    // parent, the symlinked directory into the source.
    assert_relocate_refused(
        |dir| {
            let below = dir.join("below");
            std::fs::create_dir_all(&below).unwrap();
            std::os::unix::fs::symlink(dir.join("pool/old/T"), below.join("X")).unwrap();
            unclaimed_loaded(&below, Some(&["X/unwritten.bin"]))
        },
        &[&"ee".repeat(20), "below/X/unwritten.bin"],
    );
}

/// A loaded torrent with no metadata yet could write any file under its
/// save path, so one saved above the source refuses the move, and so
/// does one saved below it; so does one whose session cannot be read.
#[test]
fn relocating_refuses_an_unloaded_torrent_a_loaded_one_may_serve_from() {
    assert_relocate_refused(
        |dir| unclaimed_loaded(&dir.join("pool"), None),
        &[&"ee".repeat(20), "serves"],
    );
    assert_relocate_refused(
        |dir| unclaimed_loaded(&dir.join("pool/old/T"), None),
        &[&"ee".repeat(20), "serves", "pool/old/T from under"],
    );
    for op in ["torrent_details", "torrent_files"] {
        assert_relocate_refused(
            |dir| {
                let mock = Arc::new(torrentd_engine::MockEngine::new());
                let loaded =
                    unclaimed_loaded_on(mock.clone(), &dir.join("other"), Some(&["a.bin"]));
                mock.inject_error(op, torrentd_engine::EngineError::Shutdown);
                loaded
            },
            &["could not be read from its session", "cannot be ruled out"],
        );
    }
    assert_relocate_refused(
        |_| {
            let (source, _) = engine_and_state();
            let state = StateMap::new();
            let hash = libtorrent_safe::InfoHash([0xee; 20]);
            state.insert(
                hash,
                torrentd_engine::TorrentState::newly_added(
                    torrentd_engine::TorrentHandle {
                        id: 1,
                        infohash: hash,
                    },
                    torrentd_engine::ProfileId::new("q"),
                    std::time::Instant::now(),
                ),
            );
            (source, state)
        },
        &["profile q, which has no session", "cannot be ruled out"],
    );
}

/// A loaded torrent serving from elsewhere does not block the move, with
/// or without its metadata, nor does one in a sibling directory whose
/// name merely starts with the source's.
#[test]
fn relocating_moves_an_unloaded_torrent_beside_a_loaded_one_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, plan_id, src_file) = unowned_relocate(dir.path());
    // The step renames the torrent's base directory, `pool/old`.
    let src = pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0]
        .src
        .clone();
    assert_eq!(Path::new(&src), dir.path().join("pool/old"));
    let elsewhere = dir.path().join("other");
    write(&elsewhere, "U/b.bin", 64);
    let sibling = dir.path().join("pool/older");
    write(&sibling, "T/a.bin", 64);
    for save_path in [&elsewhere, &sibling] {
        for files in [Some(&["U/b.bin", "T/a.bin"][..]), None] {
            let (source, state) = unclaimed_loaded(save_path, files);
            refuse_live_files_under(&source, &state, Path::new(&src))
                .unwrap_or_else(|e| panic!("refused {save_path:?} with {files:?}: {e}"));
        }
    }
    let (source, state) = unclaimed_loaded(&elsewhere, Some(&["U/b.bin"]));
    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    let steps = pool.with_store(|st| st.plan_steps(plan_id)).unwrap();
    assert_eq!(
        (out.done, out.status.as_str()),
        (1, "applied"),
        "{out:?} {:?}",
        steps[0].error,
    );
    assert!(!src_file.exists());
    assert!(dir.path().join("pool/new/T/a.bin").exists());
}

/// A file of the torrent that lands at the destination between planning
/// and applying refuses the step before libtorrent is asked to move
/// anything: `DontReplace` would skip it silently and split the payload.
#[test]
fn a_destination_file_that_appears_after_planning_refuses_the_move() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let src_file = write(&root, "old/T/a.bin", 100);

    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    add_and_rematch(
        &pool,
        &ih,
        "T",
        Some(&root.join("old")),
        &[("T/a.bin", 100)],
    );
    let root_id = pool.roots()[0].0;
    let spec = torrentd_pool::plan::PlanSpec::Relocate {
        infohash: ih.clone(),
        dest_root_id: root_id,
        dest_rel: "new".into(),
    };
    let steps = pool
        .with_store(|st| torrentd_pool::plan::build(st, &spec, |id| pool.root_path_of(id)))
        .unwrap()
        .expect("plan builds");
    let plan_id = pool
        .with_store(|st| st.create_plan("relocate", "{}", 0))
        .unwrap();
    pool.with_store_mut(|st| st.add_plan_steps(plan_id, &steps))
        .unwrap();

    // Someone else's copy arrives at the destination after the plan.
    let foreign = write(&root, "new/T/a.bin", 100);

    let mock = Arc::new(torrentd_engine::MockEngine::new());
    // Without the re-check, the step reaches `move_storage`; failing it
    // there makes that a quick wrong answer rather than a ten-minute wait
    // for an alert the mock never delivers.
    mock.inject_error("move_storage", torrentd_engine::EngineError::Shutdown);
    let engine: Arc<dyn torrentd_engine::TorrentEngine> = mock.clone();
    let source: Arc<dyn AlertSource> = Arc::new(torrentd_engine::ProfileSource::new(vec![(
        torrentd_engine::ProfileId::new("p"),
        engine,
    )]));
    let state = StateMap::new();
    let hash = libtorrent_safe::InfoHash::from_hex(&ih).unwrap();
    state.insert(
        hash,
        torrentd_engine::TorrentState::newly_added(
            torrentd_engine::TorrentHandle {
                id: 1,
                infohash: hash,
            },
            torrentd_engine::ProfileId::new("p"),
            std::time::Instant::now(),
        ),
    );

    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!((out.done, out.status.as_str()), (0, "failed"), "{out:?}");
    let steps = pool.with_store(|st| st.plan_steps(plan_id)).unwrap();
    assert_eq!(steps[0].status, step_status::FAILED);
    let why = steps[0].error.clone().unwrap_or_default();
    assert!(why.contains("already contains T/a.bin"), "{why}");
    assert!(
        !mock
            .calls()
            .iter()
            .any(|c| matches!(c, torrentd_engine::RecordedCall::MoveStorage { .. })),
        "move_storage was called: {:?}",
        mock.calls(),
    );
    assert!(src_file.exists() && foreign.exists());
}

/// A relocate of `T` from `old` to `new`, with `T` loaded in profile
/// `p`'s mock session at `held_at`. `move_storage` fails fast, so a step
/// that reaches it ends with the engine's error rather than a ten-minute
/// wait for an alert the mock never delivers.
fn loaded_relocate(
    pool: &PoolService,
    root: &Path,
    ih: &str,
    held_at: &Path,
) -> (
    i64,
    Arc<torrentd_engine::MockEngine>,
    Arc<dyn AlertSource>,
    StateMap,
) {
    let loaded = loaded_session(pool, root, ih, held_at);
    loaded
        .1
        .inject_error("move_storage", torrentd_engine::EngineError::Shutdown);
    loaded
}

/// [`loaded_relocate`] with a `move_storage` that succeeds and moves
/// nothing: the test plays libtorrent's part on the disk and in the state.
fn loaded_session(
    pool: &PoolService,
    root: &Path,
    ih: &str,
    held_at: &Path,
) -> (
    i64,
    Arc<torrentd_engine::MockEngine>,
    Arc<dyn AlertSource>,
    StateMap,
) {
    add_and_rematch(pool, ih, "T", Some(&root.join("old")), &[("T/a.bin", 100)]);
    let plan_id = stored_relocate_plan(pool, ih);
    let mock = Arc::new(torrentd_engine::MockEngine::new());
    let hash = libtorrent_safe::InfoHash::from_hex(ih).unwrap();
    let handle = mock.register_handle(hash);
    mock.set_torrent_details(
        handle,
        libtorrent_safe::TorrentDetails {
            save_path: held_at.to_string_lossy().into_owned(),
            ..torrentd_engine::MockEngine::default_details()
        },
    );
    let engine: Arc<dyn torrentd_engine::TorrentEngine> = mock.clone();
    let source: Arc<dyn AlertSource> = Arc::new(torrentd_engine::ProfileSource::new(vec![(
        torrentd_engine::ProfileId::new("p"),
        engine,
    )]));
    let state = StateMap::new();
    state.insert(
        hash,
        torrentd_engine::TorrentState::newly_added(
            handle,
            torrentd_engine::ProfileId::new("p"),
            std::time::Instant::now(),
        ),
    );
    (plan_id, mock, source, state)
}

fn moved_storage(mock: &torrentd_engine::MockEngine) -> bool {
    mock.calls()
        .iter()
        .any(|c| matches!(c, torrentd_engine::RecordedCall::MoveStorage { .. }))
}

/// `move_storage` moves from where the session holds the torrent, and
/// reports done even when nothing was there. A session holding it away
/// from the plan's source refuses the step before the move, naming both,
/// and leaves the index where the payload is.
#[test]
fn a_session_holding_the_torrent_elsewhere_refuses_the_move() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let src_file = write(&root, "old/T/a.bin", 100);
    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    let elsewhere = root.join("elsewhere");
    let (plan_id, mock, source, state) = loaded_relocate(&pool, &root, &ih, &elsewhere);

    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!((out.done, out.status.as_str()), (0, "failed"), "{out:?}");
    let steps = pool.with_store(|st| st.plan_steps(plan_id)).unwrap();
    assert_eq!(steps[0].status, step_status::FAILED);
    let why = steps[0].error.clone().unwrap_or_default();
    assert!(
        why.contains(&*elsewhere.to_string_lossy())
            && why.contains(&*root.join("old").to_string_lossy()),
        "{why}"
    );
    assert!(
        !moved_storage(&mock),
        "move_storage was called: {:?}",
        mock.calls()
    );
    assert!(src_file.exists());
    let base = pool.with_store(|s| s.adoption_base(&ih)).unwrap();
    assert_eq!(base.map(|(_, b)| b), Some("old".to_owned()));
}

/// A session that cannot say where it holds the torrent cannot be shown to
/// hold it at the source, so the step is refused before the move rather
/// than trusting `move_storage` to start from the right place.
#[test]
fn a_session_that_cannot_report_its_save_path_refuses_the_move() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let src_file = write(&root, "old/T/a.bin", 100);
    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    let (plan_id, mock, source, state) = loaded_relocate(&pool, &root, &ih, &root.join("old"));
    mock.inject_error("torrent_details", torrentd_engine::EngineError::Shutdown);

    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!((out.done, out.status.as_str()), (0, "failed"), "{out:?}");
    let steps = pool.with_store(|st| st.plan_steps(plan_id)).unwrap();
    assert_eq!(steps[0].status, step_status::FAILED);
    let why = steps[0].error.clone().unwrap_or_default();
    assert!(
        why.contains("could not read where the session holds torrent"),
        "{why}"
    );
    assert!(
        !moved_storage(&mock),
        "move_storage was called: {:?}",
        mock.calls()
    );
    assert!(src_file.exists());
    let base = pool.with_store(|s| s.adoption_base(&ih)).unwrap();
    assert_eq!(base.map(|(_, b)| b), Some("old".to_owned()));
}

/// The same directory spelled with a trailing separator is the source, and
/// the step goes on to the move.
#[test]
fn a_session_holding_the_torrent_at_the_source_reaches_the_move() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    write(&root, "old/T/a.bin", 100);
    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    let held_at = PathBuf::from(format!("{}/", root.join("old").display()));
    let (plan_id, mock, source, state) = loaded_relocate(&pool, &root, &ih, &held_at);

    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!(out.status, "failed", "{out:?}");
    assert!(
        moved_storage(&mock),
        "move_storage was not called: {:?}",
        mock.calls()
    );
}

/// Apply a relocate of loaded `T` from `pool/old` to `pool/new`, playing
/// libtorrent's part from another thread: once the step asks for the move,
/// the payload is renamed to the destination and the move reported done.
/// The apply, and so every step's fsync, runs on this thread.
fn apply_a_landed_move(dir: &Path) -> (Arc<PoolService>, i64, crate::apply::ApplyOutcome) {
    let root = dir.join("pool");
    write(&root, "old/T/a.bin", 100);
    let pool = service(dir, true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    let (plan_id, _mock, source, state) = loaded_session(&pool, &root, &ih, &root.join("old"));
    let hash = libtorrent_safe::InfoHash::from_hex(&ih).unwrap();
    let out = std::thread::scope(|s| {
        s.spawn(|| {
            let give_up = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !matches!(
                state.get(&hash).and_then(|t| t.storage_move),
                Some(StorageMove::Pending)
            ) {
                assert!(
                    std::time::Instant::now() < give_up,
                    "the move was never asked for"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            std::fs::create_dir_all(root.join("new")).unwrap();
            std::fs::rename(root.join("old/T"), root.join("new/T")).unwrap();
            state.update(&hash, |t| {
                t.storage_move = Some(StorageMove::Moved {
                    path: root.join("new").to_string_lossy().into_owned(),
                })
            });
        });
        apply(&pool, &source, &state, plan_id, &|| false).unwrap()
    });
    (pool, plan_id, out)
}

/// The part file of [`apply_a_landed_move`]'s torrent.
fn part_name() -> String {
    format!(".{}.parts", "ab".repeat(20))
}

/// libtorrent moves the part file only where the session has it open with
/// pieces in it, and reports the move done either way. One it left behind
/// follows the payload, and is durable before the step is recorded done.
#[test]
fn a_part_file_libtorrent_left_behind_follows_the_move() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let left = write(&root, &format!("old/{}", part_name()), 48);
    fsat::FSYNCED.with_borrow_mut(Vec::clear);
    let (pool, plan_id, out) = apply_a_landed_move(dir.path());
    let synced = fsat::FSYNCED.take();
    let why = pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0]
        .error
        .clone();
    assert_eq!(
        (out.done, out.status.as_str()),
        (1, "applied"),
        "{out:?} {why:?}"
    );
    assert!(!left.exists(), "the part file was stranded at the source");
    let moved = root.join("new").join(part_name());
    let md = std::fs::metadata(&moved).unwrap();
    assert_eq!(md.len(), 48);
    assert!(synced.contains(&(md.dev(), md.ino())), "it was not fsynced");
}

/// A part file carried after the move replaces nothing, and one that cannot
/// be carried is an unknown outcome: the payload has already moved.
#[test]
fn a_part_file_never_replaces_one_at_the_destination() {
    let dir = tempfile::tempdir().unwrap();
    let (src, dst) = (dir.path().join("old"), dir.path().join("new"));
    let names = || vec![part_name()];
    std::fs::create_dir_all(&dst).unwrap();
    // In neither place: libtorrent removed one that held no pieces.
    assert!(carry_part_files(names(), &src, &dst).unwrap().is_empty());

    let there = write(&dst, &part_name(), 7);
    assert_eq!(carry_part_files(names(), &src, &dst).unwrap(), names());

    let left = write(&src, &part_name(), 48);
    match carry_part_files(names(), &src, &dst) {
        Err(StepFailure::Unknown(e)) => assert_names_the_unknown_outcome_remedy(&e),
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::metadata(&left).unwrap().len(), 48);
    assert_eq!(std::fs::metadata(&there).unwrap().len(), 7);

    std::fs::remove_file(&there).unwrap();
    std::fs::remove_file(&left).unwrap();
    std::os::unix::fs::symlink(dir.path(), &left).unwrap();
    match carry_part_files(names(), &src, &dst) {
        Err(StepFailure::Unknown(e)) => assert!(e.contains("not a regular file"), "{e}"),
        other => panic!("{other:?}"),
    }
}

/// Across filesystems the part file is copied, and the source goes only
/// once the copy is durable.
#[test]
fn a_part_file_copy_keeps_the_source_until_it_is_durable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let src = write(dir.path(), "old/p", 48);
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::create_dir(dir.path().join("new")).unwrap();
    let dst = dir.path().join("new/p");
    let dst_dir = std::fs::File::open(dir.path().join("new")).unwrap();

    fsat::FAIL_FSYNC.set(true);
    let cut_short = copy_part_file(&src, &dst, &dst_dir);
    fsat::FAIL_FSYNC.set(false);
    cut_short.unwrap_err();
    assert!(src.exists() && !dst.exists());

    copy_part_file(&src, &dst, &dst_dir).unwrap();
    assert!(!src.exists());
    assert_eq!(std::fs::read(&dst).unwrap(), vec![7u8; 48]);
    let mode = std::fs::metadata(&dst).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    write(dir.path(), "old/p", 5);
    copy_part_file(&src, &dst, &dst_dir).unwrap_err();
    assert_eq!(std::fs::metadata(&dst).unwrap().len(), 48);
    assert!(src.exists());
}

/// A part file left on another filesystem is carried by copying it: the
/// kernel refuses the rename with `EXDEV`. Any other refusal copies nothing.
#[test]
fn a_part_file_is_carried_to_another_filesystem() {
    use std::os::unix::fs::MetadataExt;
    let here = tempfile::tempdir().unwrap();
    let there = tempfile::tempdir_in("/dev/shm").unwrap();
    let (src, dst) = (here.path(), there.path());
    let dev = |p: &Path| std::fs::metadata(p).unwrap().dev();
    assert_ne!(
        dev(src),
        dev(dst),
        "TMPDIR must be on another filesystem than /dev/shm"
    );
    let left = write(src, &part_name(), 48);
    let moved = dst.join(part_name());
    let carry = || carry_part_files(vec![part_name()], src, dst);

    fsat::FAIL_RENAME_NOREPLACE.set(true);
    let refused = carry();
    fsat::FAIL_RENAME_NOREPLACE.set(false);
    assert!(
        matches!(refused, Err(StepFailure::Unknown(_))),
        "{refused:?}"
    );
    assert!(left.exists() && !moved.exists(), "a refusal was copied");

    fsat::FAIL_FSYNC.set(true);
    let cut_short = carry();
    fsat::FAIL_FSYNC.set(false);
    match cut_short {
        Err(StepFailure::Unknown(e)) => assert_names_the_unknown_outcome_remedy(&e),
        other => panic!("{other:?}"),
    }
    assert!(left.exists() && !moved.exists(), "the source was not kept");

    assert_eq!(carry().unwrap(), vec![part_name()]);
    assert!(!left.exists(), "the part file was stranded at the source");
    assert_eq!(std::fs::read(&moved).unwrap(), vec![7u8; 48]);

    write(src, &part_name(), 5);
    let onto_one = carry();
    assert!(
        matches!(onto_one, Err(StepFailure::Unknown(_))),
        "{onto_one:?}"
    );
    assert!(left.exists());
    assert_eq!(std::fs::metadata(&moved).unwrap().len(), 48);
}

/// A torrent nothing owns is renamed by torrentd, part file and all.
#[test]
fn renaming_an_unloaded_torrent_takes_its_part_file() {
    let dir = tempfile::tempdir().unwrap();
    let left = write(dir.path(), &format!("pool/old/{}", part_name()), 48);
    let (pool, plan_id, _) = unowned_relocate(dir.path());
    let (source, state) = engine_and_state();
    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!((out.done, out.status.as_str()), (1, "applied"), "{out:?}");
    assert!(!left.exists());
    assert!(dir.path().join("pool/new").join(part_name()).exists());
}

/// A storage move libtorrent reported done is made durable before its step
/// is journaled done: across devices libtorrent copied each file and removed
/// the source, so the moved file and every directory from its own up to the
/// root are fsynced, or a power loss could leave neither copy.
#[test]
fn a_landed_storage_move_fsyncs_the_payload_before_it_is_recorded_done() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    fsat::FSYNCED.with_borrow_mut(Vec::clear);
    let (pool, plan_id, out) = apply_a_landed_move(dir.path());
    let synced = fsat::FSYNCED.take();
    assert_eq!((out.done, out.status.as_str()), (1, "applied"), "{out:?}");
    let step = &pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0];
    assert_eq!(step.status, step_status::DONE);
    for p in ["new/T/a.bin", "new/T", "new", ""] {
        let p = root.join(p);
        let md = std::fs::metadata(&p).unwrap();
        assert!(
            synced.contains(&(md.dev(), md.ino())),
            "{} was not fsynced before the step was recorded done",
            p.display(),
        );
    }
    let above = std::fs::metadata(dir.path()).unwrap();
    assert!(!synced.contains(&(above.dev(), above.ino())));
}

/// The step is journaled only after its fsyncs: one that fails leaves the
/// step `in_progress` as an unknown outcome, never `done`, and never
/// `failed`, since the payload has already left the source.
#[test]
fn a_landed_storage_move_whose_fsync_fails_is_an_unknown_outcome() {
    let dir = tempfile::tempdir().unwrap();
    fsat::FAIL_FSYNC.set(true);
    let (pool, plan_id, out) = apply_a_landed_move(dir.path());
    fsat::FAIL_FSYNC.set(false);
    assert_eq!(
        (out.done, out.failed, out.status.as_str()),
        (0, 1, "failed"),
        "{out:?}"
    );
    let step = &pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0];
    assert_eq!(step.status, step_status::IN_PROGRESS);
    let why = step.error.clone().unwrap_or_default();
    assert!(
        why.contains("outcome unknown") && why.contains("fsync"),
        "{why}"
    );
    assert_names_the_unknown_outcome_remedy(&why);
    assert!(dir.path().join("pool/new/T/a.bin").exists());
}

/// A payload spread over sibling subdirectories fsyncs each file, then each
/// directory from the files' own up to the root exactly once, every child
/// before its parent, so no directory entry is made durable before the
/// entries beneath it, and nothing above the root is touched.
#[test]
fn a_multi_file_move_fsyncs_each_directory_once_children_before_parents() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let dst = root.join("new");
    let files = ["T/x/a.bin", "T/y/b.bin", "T/x/c.bin", "T/d.bin"];
    for f in files {
        write(&dst, f, 10);
    }
    let present: Vec<String> = files.iter().map(|f| (*f).to_owned()).collect();
    let id = |p: &Path| {
        let md = std::fs::metadata(p).unwrap();
        (md.dev(), md.ino())
    };

    fsat::FSYNCED.with_borrow_mut(Vec::clear);
    make_durable(&present, &root.join("old"), &dst, &root).unwrap();
    let synced = fsat::FSYNCED.take();

    let file_ids: Vec<_> = files.iter().map(|f| id(&dst.join(f))).collect();
    assert_eq!(synced[..files.len()], file_ids[..], "files come first");
    let dirs = ["new/T/x", "new/T/y", "new/T", "new", ""].map(|d| root.join(d));
    let pos = |p: &Path| {
        let want = id(p);
        let hits: Vec<usize> = (0..synced.len()).filter(|&i| synced[i] == want).collect();
        assert_eq!(
            hits.len(),
            1,
            "{} fsynced {} times",
            p.display(),
            hits.len()
        );
        hits[0]
    };
    for (child, parent) in [(0, 2), (1, 2), (2, 3), (3, 4)] {
        assert!(
            pos(&dirs[child]) < pos(&dirs[parent]),
            "{} was fsynced after its parent {}",
            dirs[child].display(),
            dirs[parent].display(),
        );
    }
    assert_eq!(synced.len(), files.len() + dirs.len(), "{synced:?}");
    assert!(!synced.contains(&id(dir.path())));
}

/// A session at the source with none of the payload there has nothing to
/// move, and libtorrent would report that nothing as done.
#[test]
fn a_source_holding_none_of_the_payload_refuses_the_move() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let src_file = write(&root, "old/T/a.bin", 100);
    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    let (plan_id, mock, source, state) = loaded_relocate(&pool, &root, &ih, &root.join("old"));
    std::fs::remove_file(&src_file).unwrap();

    let out = apply(&pool, &source, &state, plan_id, &|| false).unwrap();
    assert_eq!((out.done, out.status.as_str()), (0, "failed"), "{out:?}");
    let why = pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0]
        .error
        .clone()
        .unwrap_or_default();
    assert!(why.contains("none of torrent"), "{why}");
    assert!(
        !moved_storage(&mock),
        "move_storage was called: {:?}",
        mock.calls()
    );
}

/// A move libtorrent reported done is confirmed at the destination: a file
/// that was at the source and is not there is an unknown outcome.
#[test]
fn a_file_missing_at_the_destination_after_a_move_is_an_unknown_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("old");
    let dst = dir.path().join("new");
    let dst_str = dst.to_string_lossy();
    let present = vec!["T/a.bin".to_owned()];

    match arrived(&present, &src, &dst_str) {
        Err(StepFailure::Unknown(e)) => assert!(e.contains("T/a.bin"), "{e}"),
        Err(StepFailure::Failed(e)) => panic!("recorded as failed: {e}"),
        Ok(()) => panic!("a file missing at the destination was recorded as moved"),
    }

    write(&dst, "T/a.bin", 100);
    arrived(&present, &src, &dst_str).unwrap_or_else(|_| panic!("the file arrived"));
}

/// A move libtorrent reported done that left a file at the source is the
/// trace of a `DontReplace` skip, and is recorded unknown rather than done.
#[test]
fn a_file_left_at_the_source_after_a_move_is_an_unknown_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    std::fs::create_dir_all(&root).unwrap();
    let pool = service(dir.path(), true);
    let ih = "cd".repeat(20);
    add_and_rematch(&pool, &ih, "T", None, &[("T/a.bin", 100), ("T/b.bin", 5)]);
    let src = root.join("old");

    left_behind(&pool, &ih, &src, "/dst").unwrap_or_else(|_| panic!("nothing was left"));

    let stray = write(&src, "T/b.bin", 5);
    match left_behind(&pool, &ih, &src, "/dst") {
        Err(StepFailure::Unknown(e)) => assert!(e.contains("left T/b.bin"), "{e}"),
        Err(StepFailure::Failed(e)) => panic!("recorded as failed: {e}"),
        Ok(()) => panic!("a skipped file was recorded as moved"),
    }
    assert!(stray.exists());
}

/// Apply a relocate of loaded `T`, one file, whose move libtorrent reports
/// failed once `meanwhile` has done to `old` and `new` what it did there.
/// Returns the plan's status, its step's, and why.
fn apply_a_failed_move(
    dir: &Path,
    meanwhile: impl FnOnce(&Path, &Path) + Send,
) -> (String, String, String) {
    apply_a_failed_move_beside(dir, |_, old, new| meanwhile(old, new))
}

/// [`apply_a_failed_move`], with the index at hand for `meanwhile`.
fn apply_a_failed_move_beside(
    dir: &Path,
    meanwhile: impl FnOnce(&PoolService, &Path, &Path) + Send,
) -> (String, String, String) {
    let root = dir.join("pool");
    write(&root, "old/T/a.bin", 100);
    let pool = service(dir, true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    let (plan_id, _mock, source, state) = loaded_session(&pool, &root, &ih, &root.join("old"));
    let hash = libtorrent_safe::InfoHash::from_hex(&ih).unwrap();
    let out = std::thread::scope(|s| {
        s.spawn(|| {
            let give_up = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !matches!(
                state.get(&hash).and_then(|t| t.storage_move),
                Some(StorageMove::Pending)
            ) {
                assert!(
                    std::time::Instant::now() < give_up,
                    "the move was never asked for"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            std::fs::create_dir_all(root.join("new/T")).unwrap();
            meanwhile(&pool, &root.join("old/T/a.bin"), &root.join("new/T/a.bin"));
            state.update(&hash, |t| {
                t.storage_move = Some(StorageMove::Failed {
                    message: "no space".into(),
                })
            });
        });
        apply(&pool, &source, &state, plan_id, &|| false).unwrap()
    });
    let step = pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0].clone();
    (out.status, step.status, step.error.unwrap_or_default())
}

/// What a failed move copied, whole or in part, is removed, so a retry is not
/// refused over it; the source is not touched.
#[test]
fn a_failed_move_s_copies_are_removed() {
    let whole = vec![7; 100];
    let cut = [vec![7; 40], vec![0; 60]].concat();
    for left in [whole, cut, vec![0; 100], vec![]] {
        let dir = tempfile::tempdir().unwrap();
        let (plan, step, why) =
            apply_a_failed_move(dir.path(), |_, new| std::fs::write(new, &left).unwrap());
        assert_eq!((plan.as_str(), step.as_str()), ("failed", "failed"));
        assert!(
            why.contains("no space") && !why.contains("could not be removed"),
            "{why}"
        );
        assert!(!dir.path().join("pool/new/T/a.bin").exists(), "{left:?}");
        let kept = std::fs::read(dir.path().join("pool/old/T/a.bin")).unwrap();
        assert_eq!(kept, vec![7; 100]);
    }
}

/// A part file's copy goes with the payload's.
#[test]
fn a_failed_move_s_part_file_copy_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (dir.path().join("old"), dir.path().join("new"));
    write(&old, &part_name(), 48);
    let copy = write(&new, &part_name(), 48);
    let after = after_failed_move(
        &[],
        &[part_name()],
        &old,
        &new,
        "no".into(),
        &unclaimed,
        &|| false,
    );
    assert!(
        matches!(&after, StepFailure::Failed(e) if e == "no"),
        "{after:?}"
    );
    assert!(!copy.exists() && old.join(part_name()).exists());
}

/// A file at the destination holding a byte the source does not, or that
/// cannot be shown not to, is not a copy libtorrent left: it is kept and named.
#[test]
fn a_failed_move_keeps_what_is_not_a_copy_of_the_source() {
    let other = [vec![7; 99], vec![8]].concat();
    let past_the_cut = [vec![7; 10], vec![0; 10], vec![7; 80]].concat();
    for found in [other, past_the_cut, vec![7; 101], vec![0; 101]] {
        let dir = tempfile::tempdir().unwrap();
        let (_, step, why) =
            apply_a_failed_move(dir.path(), |_, new| std::fs::write(new, &found).unwrap());
        assert_eq!(step, "failed");
        assert!(why.contains("new: T/a.bin ("), "{why}");
        let kept = std::fs::read(dir.path().join("pool/new/T/a.bin")).unwrap();
        assert_eq!(kept, found);
    }
    let links: [fn(&Path, &Path); 2] = [
        |old, new| std::fs::hard_link(old, new).unwrap(),
        |old, new| std::os::unix::fs::symlink(old, new).unwrap(),
    ];
    for link in links {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, why) = apply_a_failed_move(dir.path(), link);
        assert!(why.contains("new: T/a.bin ("), "{why}");
        let new = dir.path().join("pool/new/T/a.bin");
        assert!(new.symlink_metadata().is_ok(), "the link was removed");
        assert!(dir.path().join("pool/old/T/a.bin").exists());
    }
}

/// No torrent but the moving one claims anything: [`remove_copy`]'s
/// `claimant` where the index is not what a test is about.
fn unclaimed(_: &Path) -> Result<Option<String>, String> {
    Ok(None)
}

/// A copy another torrent claims is kept, its bytes the source's though they
/// are: a scan while the move ran placed that torrent over it, and removing
/// it would leave that torrent's bytes only under the moving one's claim.
#[test]
fn a_failed_move_keeps_a_copy_another_torrent_claims() {
    let dir = tempfile::tempdir().unwrap();
    let other = "cd".repeat(20);
    let (plan, step, why) = apply_a_failed_move_beside(dir.path(), |pool, _, new| {
        std::fs::write(new, [7; 100]).unwrap();
        claimed(pool, dir.path(), &other, "new/T/a.bin");
    });
    assert_eq!((plan.as_str(), step.as_str()), ("failed", "failed"));
    let named = format!("new: T/a.bin (torrent {other} claims it)");
    assert!(why.contains(&named), "{why}");
    let kept = std::fs::read(dir.path().join("pool/new/T/a.bin")).unwrap();
    assert_eq!(kept, vec![7; 100]);
    assert!(dir.path().join("pool/old/T/a.bin").exists());
}

/// A copy with another name is kept, whether it had it before the comparison
/// or was given it during it: removing it would leave its bytes only under
/// that name, which is not where whoever made it looks for them.
#[test]
fn a_failed_move_keeps_a_copy_with_another_name() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("pool/elsewhere");
    let (_, step, why) = apply_a_failed_move(dir.path(), |_, new| {
        std::fs::write(new, [7; 100]).unwrap();
        std::fs::hard_link(new, &elsewhere).unwrap();
    });
    assert_eq!(step, "failed");
    assert!(why.contains("new: T/a.bin (it has another name"), "{why}");
    let kept = std::fs::read(dir.path().join("pool/new/T/a.bin")).unwrap();
    assert_eq!(
        (kept, std::fs::read(&elsewhere).unwrap()),
        (vec![7; 100], vec![7; 100])
    );

    let of = write(dir.path(), "of", 100);
    let copy = write(dir.path(), "copy", 100);
    let link = dir.path().join("link");
    let linking = |at: &Path| -> Result<Option<String>, String> {
        std::fs::hard_link(at, &link).unwrap();
        Ok(None)
    };
    let e = remove_copy(&of, &copy, &linking, &|| false).unwrap_err();
    assert!(e.to_string().contains("another name"), "{e}");
    assert!(copy.exists() && link.exists() && of.exists());
}

/// What the claim lookup cannot answer keeps the copy, with why.
#[test]
fn a_copy_whose_claims_cannot_be_read_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let of = write(dir.path(), "of", 100);
    let copy = write(dir.path(), "copy", 100);
    let unreadable =
        |_: &Path| -> Result<Option<String>, String> { Err("the index is gone".into()) };
    let e = remove_copy(&of, &copy, &unreadable, &|| false).unwrap_err();
    assert_eq!(e.to_string(), "the index is gone");
    assert!(copy.exists());
}

/// The claims asked are those at the copy's path in each spelling the index
/// may hold it under, from every root; the moving torrent's own are not
/// counted, and a path under no root is not taken for an unclaimed one.
#[test]
fn a_copy_s_claimant_is_looked_up_as_the_index_spells_its_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    write(&root, "real/T/a.bin", 10);
    std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let (moving, other) = ("ab".repeat(20), "cd".repeat(20));
    let claimant = |path: &Path| other_claimant(&pool, &moving, path);
    let (real, link) = (root.join("real/T/a.bin"), root.join("link/T/a.bin"));

    assert_eq!(claimant(&real), Ok(None));
    claimed(&pool, dir.path(), &moving, "real/T/a.bin");
    assert_eq!(claimant(&real), Ok(None), "its own claim was counted");
    claimed(&pool, dir.path(), &other, "real/T/a.bin");
    for path in [&real, &link] {
        assert_eq!(
            claimant(path),
            Ok(Some(other.clone())),
            "{}",
            path.display()
        );
    }
    assert!(claimant(&dir.path().join("elsewhere/a.bin")).is_err());
}

/// Every file kept is in the error, the part file too: an operator who
/// removes what it names is not refused again over another. What was removed
/// is not in it.
#[test]
fn a_failed_move_names_every_file_it_keeps() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (dir.path().join("old"), dir.path().join("new"));
    let names = ["T/a", "T/b", "T/c"].map(String::from);
    for rel in names.iter().chain([&part_name()]) {
        write(&old, rel, 100);
    }
    for rel in ["T/a", "T/c", &part_name()] {
        write(&new, rel, 101);
    }
    write(&new, "T/b", 100);
    let after = after_failed_move(
        &names,
        &[part_name()],
        &old,
        &new,
        "no".into(),
        &unclaimed,
        &|| false,
    );
    let StepFailure::Failed(why) = after else {
        panic!("{after:?}")
    };
    let at_new = format!("3 of its files could not be removed from {}", new.display());
    assert!(why.contains(&at_new), "{why}");
    for rel in ["T/a", "T/c", &part_name()] {
        let named = format!("{rel} (it is longer than the source's)");
        assert!(why.contains(&named), "{rel}: {why}");
        assert!(new.join(rel).exists());
    }
    assert!(!why.contains("T/b") && !new.join("T/b").exists(), "{why}");
    assert!(!why.contains("more, each"), "{why}");
}

/// A stop keeps every file not yet compared. Past [`KEPT_NAMED`] of them the
/// error counts the rest, so it is bounded and still accounts for them all.
#[test]
fn a_failed_move_cut_short_accounts_for_every_file_it_keeps() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (dir.path().join("old"), dir.path().join("new"));
    let names: Vec<String> = (0..KEPT_NAMED + 3).map(|n| format!("T/{n:03}")).collect();
    for rel in &names {
        write(&old, rel, 10);
        write(&new, rel, 10);
    }
    for (len, more) in [
        (KEPT_NAMED, None),
        (KEPT_NAMED + 1, Some(", and 1 more")),
        (KEPT_NAMED + 3, Some(", and 3 more")),
    ] {
        let after = after_failed_move(
            &names[..len],
            &[],
            &old,
            &new,
            "no".into(),
            &unclaimed,
            &|| true,
        );
        let StepFailure::Failed(why) = after else {
            panic!("{after:?}")
        };
        assert!(why.contains(&format!("{len} of its files")), "{why}");
        for (n, rel) in names.iter().enumerate() {
            assert_eq!(why.contains(rel.as_str()), n < KEPT_NAMED, "{rel}: {why}");
        }
        match more {
            Some(more) => assert!(why.contains(more), "{why}"),
            None => assert!(!why.contains("more, each"), "{why}"),
        }
    }
    assert!(names.iter().all(|rel| new.join(rel).exists()));
}

/// Past [`KEPT_NAMED`] the error sends the operator to the log, so the log is
/// the only place the rest are named: each kept file is a warning of its own,
/// naming it at the destination and why it was kept. The part file, which
/// comes after every payload file, is among them.
#[test]
fn a_failed_move_logs_every_file_it_keeps() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (dir.path().join("old"), dir.path().join("new"));
    let names: Vec<String> = (0..KEPT_NAMED + 3).map(|n| format!("T/{n:03}")).collect();
    for rel in names.iter().chain([&part_name()]) {
        write(&old, rel, 10);
        write(&new, rel, 10);
    }
    let log = crate::tracing_init::Buf::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let after = torrentd_engine::testing::with_subscriber(subscriber, || {
        after_failed_move(
            &names,
            &[part_name()],
            &old,
            &new,
            "no".into(),
            &unclaimed,
            &|| true,
        )
    });
    let StepFailure::Failed(why) = after else {
        panic!("{after:?}")
    };
    assert!(why.contains(", and 4 more, each named in the log"), "{why}");

    let text = log.text();
    let warned: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("could not remove what a failed move left at the destination"))
        .collect();
    assert_eq!(warned.len(), names.len() + 1, "{text}");
    for (n, rel) in names.iter().chain([&part_name()]).enumerate() {
        let path = format!("path={}", new.join(rel).display());
        let line = warned
            .iter()
            .find(|l| l.split_whitespace().any(|w| w == path))
            .unwrap_or_else(|| panic!("no warning names {rel}: {text}"));
        assert!(line.contains(" WARN "), "{line}");
        let cause = "error.cause=the daemon shut down before it was shown to be a copy";
        assert!(line.contains(cause), "{line}");
        assert_eq!(why.contains(rel.as_str()), n < KEPT_NAMED, "{rel}: {why}");
    }
}

/// A copy is told from another file wherever in it the two differ: past the
/// first read, at its edge, and in the zeros after the cut.
#[test]
fn a_cut_short_copy_is_compared_to_its_end() {
    let dir = tempfile::tempdir().unwrap();
    let (of, copy) = (dir.path().join("of"), dir.path().join("copy"));
    let len = (2 << 20) + 5;
    let source: Vec<u8> = (0..len).map(|i| (i % 251 + 1) as u8).collect();
    std::fs::write(&of, &source).unwrap();
    for cut in [0, 1, 1 << 20, (1 << 20) + 1, len - 1, len] {
        let mut left = source.clone();
        left[cut..].fill(0);
        std::fs::write(&copy, &left).unwrap();
        remove_copy(&of, &copy, &unclaimed, &|| false).unwrap();
        assert!(!copy.exists(), "kept a copy cut at {cut}");
        for at in [cut, len - 1] {
            if at == len {
                continue;
            }
            let mut other = left.clone();
            other[at] = 255;
            std::fs::write(&copy, &other).unwrap();
            remove_copy(&of, &copy, &unclaimed, &|| false).unwrap_err();
            assert!(copy.exists(), "removed what differs at {at}, cut at {cut}");
        }
    }
}

/// A shutdown ends the comparison, and what was not compared is kept.
#[test]
fn a_shutdown_keeps_what_a_failed_move_left() {
    let dir = tempfile::tempdir().unwrap();
    let of = write(dir.path(), "of", 100);
    let copy = write(dir.path(), "copy", 100);
    remove_copy(&of, &copy, &unclaimed, &|| true).unwrap_err();
    assert!(copy.exists() && of.exists());
}

/// The source is looked at again just before the copy's unlink: one removed,
/// replaced, truncated, written or touched once the comparison began keeps
/// the copy, whose bytes may then be the only ones left of what was
/// compared. So does one that cannot be looked at again at all, as when its
/// directory is replaced by a file (ENOTDIR) or its disk fails (EIO): what
/// the source now is, is unknown. Each change is made inside that window,
/// from the claim lookup, which runs after the comparison and before the last
/// looks. A source left alone lets the copy go.
#[test]
fn a_copy_is_kept_when_its_source_changes_before_the_unlink() {
    /// What is done to the source, how, and why the copy is kept for it.
    type Change = (&'static str, fn(&Path), &'static str);
    let changed = "the source's changed while it was being compared";
    let changes: [Change; 7] = [
        ("left alone", |_| {}, ""),
        (
            "removed",
            |of| std::fs::remove_file(of).unwrap(),
            "the source's is no longer at its path",
        ),
        (
            "replaced",
            |of| {
                let new = of.with_extension("new");
                std::fs::write(&new, [7; 100]).unwrap();
                std::fs::rename(&new, of).unwrap();
            },
            changed,
        ),
        (
            "truncated",
            |of| {
                let f = std::fs::OpenOptions::new().write(true).open(of).unwrap();
                f.set_len(40).unwrap();
            },
            changed,
        ),
        (
            "rewritten",
            |of| {
                std::os::unix::fs::FileExt::write_all_at(
                    &std::fs::OpenOptions::new().write(true).open(of).unwrap(),
                    &[8; 100],
                    0,
                )
                .unwrap()
            },
            changed,
        ),
        // Bytes and modification time as they were, as `touch -r` or
        // `cp -p` leave them: the change time alone says.
        (
            "rewritten, its mtime put back",
            |of| {
                let mtime = std::fs::metadata(of).unwrap().modified().unwrap();
                std::fs::write(of, [7; 100]).unwrap();
                let f = std::fs::File::options().write(true).open(of).unwrap();
                f.set_modified(mtime).unwrap();
            },
            changed,
        ),
        // Its directory moved aside and a file put at its name: the source's
        // path now leads through a file, and lstat(2) fails with ENOTDIR,
        // an error other than its absence.
        (
            "its directory replaced by a file",
            |of| {
                let parent = of.parent().unwrap();
                std::fs::rename(parent, parent.with_extension("aside")).unwrap();
                std::fs::write(parent, [9; 10]).unwrap();
            },
            "the source's could not be looked at again (Not a directory (os error 20))",
        ),
    ];
    for (what, change, why) in changes {
        let dir = tempfile::tempdir().unwrap();
        let of = write(dir.path(), "source/of", 100);
        let copy = write(dir.path(), "copy", 100);
        let changing = |at: &Path| -> Result<Option<String>, String> {
            assert_eq!(at, copy);
            // Past a tick of the clock the kernel stamps times from, which
            // may be coarse: a change inside the tick the source was looked
            // at in can carry the times it already had.
            std::thread::sleep(std::time::Duration::from_millis(50));
            change(&of);
            Ok(None)
        };
        let removed = remove_copy(&of, &copy, &changing, &|| false);
        if why.is_empty() {
            removed.unwrap();
            assert!(!copy.exists(), "{what}: the copy was kept");
            continue;
        }
        let e = removed.unwrap_err();
        assert_eq!(e.to_string(), why, "{what}");
        assert_eq!(std::fs::read(&copy).unwrap(), [7; 100], "{what}");
    }
}

/// libtorrent ignores a rename it cannot undo: a file that is no longer at
/// the source is an unknown outcome, never `failed`, and what is at the
/// destination may be all there is of it.
#[test]
fn a_failed_move_that_lost_a_source_file_is_an_unknown_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let (plan, step, why) =
        apply_a_failed_move(dir.path(), |old, new| std::fs::rename(old, new).unwrap());
    assert_eq!((plan.as_str(), step.as_str()), ("failed", "in_progress"));
    assert!(why.contains("no space"), "{why}");
    assert_names_the_unknown_outcome_remedy(&why);
    let kept = std::fs::read(dir.path().join("pool/new/T/a.bin")).unwrap();
    assert_eq!(kept, vec![7; 100]);
}

/// The move has already happened when `left_behind` looks, so a file list
/// it cannot read is an unknown outcome too, never `failed`: a retry would
/// move a payload that already moved.
#[test]
fn an_unreadable_file_list_after_a_move_is_an_unknown_outcome() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("pool")).unwrap();
    let pool = service(dir.path(), true);
    let ih = "ef".repeat(20);
    add_and_rematch(&pool, &ih, "T", None, &[("T/a.bin", 100)]);
    // A size that does not read back as a number, as a corrupt index
    // would hold: `torrent_files` fails on the row.
    rusqlite::Connection::open(Config::minimal_for_tests(dir.path(), true).pool_db_path())
        .unwrap()
        .execute(
            "UPDATE torrent_file SET size = 'corrupt' WHERE infohash = ?1",
            [&ih],
        )
        .unwrap();

    match left_behind(&pool, &ih, &dir.path().join("pool/old"), "/dst") {
        Err(StepFailure::Unknown(e)) => {
            assert!(e.contains("file list could not be read"), "{e}")
        }
        Err(StepFailure::Failed(e)) => panic!("recorded as failed: {e}"),
        Ok(()) => panic!("an unread file list was taken as nothing left behind"),
    }
}

/// A torrent removed mid-move gets no report: the wait ends at once, with
/// the outcome unknown.
#[test]
fn a_storage_move_whose_torrent_is_removed_is_unknown_not_failed() {
    let state = StateMap::new();
    let hash = libtorrent_safe::InfoHash([3; 20]);
    match await_storage_move(&state, &hash, "/w", "/x", &|| None, &|| false) {
        Err(MoveFailure::Step(StepFailure::Unknown(e))) => {
            assert!(e.contains("outcome unknown"), "{e}");
            assert_names_the_unknown_outcome_remedy(&e);
        }
        other => panic!("{other:?}"),
    }
}

/// A move that outlasts the deadline is waited for: one that lands after it
/// is confirmed like any other, rather than left with nothing recorded.
#[test]
fn a_storage_move_that_lands_after_the_deadline_is_confirmed() {
    let hash = libtorrent_safe::InfoHash([7; 20]);
    let state = state_with(hash);
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(600));
            state.update(&hash, |s| {
                s.storage_move = Some(StorageMove::Moved {
                    path: "/pool/new/T".into(),
                })
            });
        });
        let moved = await_storage_move_within(
            &state,
            &hash,
            "/pool/old/T",
            "/pool/new/T",
            std::time::Duration::ZERO,
            STORAGE_MOVE_STOP_GRACE,
            // Still where it was, as a session mid-move says.
            &|| held("/pool/old/T", Some(true)),
            &|| false,
        );
        assert!(
            matches!(moved, Ok(ref p) if p == "/pool/new/T"),
            "{moved:?}"
        );
    });
}

/// The report of a move can be dropped. Past the deadline the session is
/// asked, and its save path, which only a done move changes, is the verdict.
#[test]
fn a_storage_move_whose_report_was_dropped_is_confirmed_by_the_session() {
    let hash = libtorrent_safe::InfoHash([8; 20]);
    let state = state_with(hash);
    let moved = await_storage_move_within(
        &state,
        &hash,
        "/pool/old/T",
        "/pool/new/T",
        std::time::Duration::ZERO,
        STORAGE_MOVE_STOP_GRACE,
        &|| held("/pool/new/T/", Some(false)),
        &|| false,
    );
    assert!(
        matches!(moved, Ok(ref p) if p == "/pool/new/T/"),
        "{moved:?}"
    );
}

/// What a session asked about a move says: held at `save_path`, and moving
/// the storage still where `moving` says so.
fn held(save_path: &str, moving: Option<bool>) -> Option<Held> {
    Some(Held {
        save_path: save_path.to_owned(),
        moving,
    })
}

/// A failure whose report was dropped leaves the torrent at the source, as
/// a move still copying does; the session's flag says the move ended. The
/// wait ends at that ask as a move that did not land.
#[test]
fn a_storage_move_whose_failure_report_was_dropped_ends_as_one_that_did_not_land() {
    let hash = libtorrent_safe::InfoHash([9; 20]);
    let state = state_with(hash);
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let ended = await_storage_move_within(
        &state,
        &hash,
        "/pool/old/T",
        "/pool/new/T",
        std::time::Duration::ZERO,
        std::time::Duration::ZERO,
        &|| {
            asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            held("/pool/old/T", Some(false))
        },
        &|| false,
    );
    match ended {
        Err(MoveFailure::Step(StepFailure::Failed(why))) => {
            assert!(
                why.contains("/pool/new/T") && why.contains("/pool/old/T"),
                "{why}"
            );
            assert!(why.contains("lost to an alert queue overflow"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A move the session says it is still making, or cannot say of, is never
/// taken for one that ended: the wait goes on past any number of asks, a
/// lost report's mark included, and a shutdown is what ends it.
#[test]
fn a_storage_move_still_copying_is_never_taken_for_one_that_ended() {
    for moving in [Some(true), None] {
        let hash = libtorrent_safe::InfoHash([10; 20]);
        let state = state_with(hash);
        state.update(&hash, |s| {
            s.storage_move = Some(StorageMove::ReportMaybeDropped)
        });
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let asks = || asked.load(std::sync::atomic::Ordering::SeqCst);
        let ended = await_storage_move_within(
            &state,
            &hash,
            "/pool/old/T",
            "/pool/new/T",
            std::time::Duration::ZERO,
            std::time::Duration::ZERO,
            &|| {
                asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held("/pool/old/T", moving)
            },
            &|| asks() >= 3,
        );
        assert!(
            matches!(ended, Err(MoveFailure::CutOff(_))),
            "{moving:?}: {ended:?}"
        );
        assert_eq!(asks(), 3, "{moving:?}");
        // The mark was taken back, so a later overflow can set it again.
        assert_eq!(
            state.get(&hash).and_then(|t| t.storage_move),
            Some(StorageMove::Pending),
            "{moving:?}"
        );
    }
}

/// A move whose report an overflow may have dropped is asked about at once,
/// not at the next of the ten-minute asks.
#[test]
fn a_move_whose_report_may_be_lost_asks_the_session_at_once() {
    for (at, moving) in [("/pool/new/T", Some(false)), ("/pool/old/T", Some(false))] {
        let hash = libtorrent_safe::InfoHash([11; 20]);
        let state = state_with(hash);
        state.update(&hash, |s| {
            s.storage_move = Some(StorageMove::ReportMaybeDropped)
        });
        let started = std::time::Instant::now();
        let ended = await_storage_move_within(
            &state,
            &hash,
            "/pool/old/T",
            "/pool/new/T",
            STORAGE_MOVE_DEADLINE,
            STORAGE_MOVE_STOP_GRACE,
            &|| held(at, moving),
            &|| false,
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        if at == "/pool/new/T" {
            assert!(matches!(ended, Ok(ref p) if p == at), "{ended:?}");
        } else {
            assert!(
                matches!(ended, Err(MoveFailure::Step(StepFailure::Failed(_)))),
                "{ended:?}"
            );
        }
    }
}

/// The move as the step makes it: the overflow's mark, read from a session
/// that ended the move at the source, fails the step without a restart, and
/// what the move copied is removed as for any failed move.
#[test]
fn a_relocate_whose_failure_report_was_dropped_fails_and_removes_its_copies() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    write(&root, "old/T/a.bin", 100);
    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    let (plan_id, mock, source, state) = loaded_session(&pool, &root, &ih, &root.join("old"));
    let hash = libtorrent_safe::InfoHash::from_hex(&ih).unwrap();
    let handle = state.get(&hash).unwrap().handle;
    mock.set_moving_storage(handle, true);
    let out = std::thread::scope(|s| {
        s.spawn(|| {
            let give_up = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !matches!(
                state.get(&hash).and_then(|t| t.storage_move),
                Some(StorageMove::Pending)
            ) {
                assert!(
                    std::time::Instant::now() < give_up,
                    "the move was never asked for"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // libtorrent copied the file, then failed, and its report was
            // dropped: the session ends the move where it began.
            std::fs::create_dir_all(root.join("new/T")).unwrap();
            std::fs::copy(root.join("old/T/a.bin"), root.join("new/T/a.bin")).unwrap();
            mock.set_moving_storage(handle, false);
            state.update(&hash, |t| {
                t.storage_move = Some(StorageMove::ReportMaybeDropped)
            });
        });
        apply(&pool, &source, &state, plan_id, &|| false).unwrap()
    });
    let step = pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0].clone();
    assert_eq!(out.status, "failed");
    assert_eq!(step.status, step_status::FAILED);
    let why = step.error.unwrap_or_default();
    assert!(why.contains("lost to an alert queue overflow"), "{why}");
    assert!(root.join("old/T/a.bin").exists());
    assert!(!root.join("new/T/a.bin").exists(), "the copy is removed");
}

/// A state map holding one torrent, at `hash`, with no move reported.
fn state_with(hash: libtorrent_safe::InfoHash) -> StateMap {
    let state = StateMap::new();
    state.insert(
        hash,
        torrentd_engine::TorrentState::newly_added(
            torrentd_engine::TorrentHandle {
                id: 1,
                infohash: hash,
            },
            torrentd_engine::ProfileId::new("p"),
            std::time::Instant::now(),
        ),
    );
    state.update(&hash, |s| s.storage_move = Some(StorageMove::Pending));
    state
}

#[test]
fn a_shutdown_cuts_off_a_storage_move_still_copying_as_unknown() {
    // A cross-device copy outlasts the shutdown's pool drain. Waiting on
    // regardless left the step `in_progress` with nothing saying why;
    // the latch now cuts the wait off, long before the 600 s deadline,
    // with the reason recorded.
    let hash = libtorrent_safe::InfoHash([4; 20]);
    let state = state_with(hash);
    let started = std::time::Instant::now();
    match await_storage_move_within(
        &state,
        &hash,
        "/pool/old/T",
        "/pool/new/T",
        STORAGE_MOVE_DEADLINE,
        std::time::Duration::ZERO,
        &|| None,
        &|| true,
    ) {
        Err(MoveFailure::CutOff(e)) => {
            assert!(
                e.contains("shut down while libtorrent was still moving"),
                "{e}"
            );
            assert!(
                e.contains("/pool/old/T") && e.contains("/pool/new/T"),
                "{e}"
            );
            // The move may still finish after the cut-off and delete the
            // source, so nothing invites removing either copy.
            assert!(e.contains("leave both as they are"), "{e}");
        }
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn a_storage_move_that_landed_is_recorded_done_even_under_a_shutdown() {
    // The verdict is read before the latch: a move libtorrent finished is
    // done, and cutting it off would park a plan whose step happened.
    let hash = libtorrent_safe::InfoHash([5; 20]);
    let state = state_with(hash);
    state.update(&hash, |s| {
        s.storage_move = Some(StorageMove::Moved {
            path: "/pool/new/T".into(),
        })
    });
    let moved = await_storage_move_within(
        &state,
        &hash,
        "/pool/old/T",
        "/pool/new/T",
        STORAGE_MOVE_DEADLINE,
        std::time::Duration::ZERO,
        &|| None,
        &|| true,
    );
    assert!(matches!(moved, Ok(ref p) if p == "/pool/new/T"));
}

#[test]
fn a_shutdown_gives_a_storage_move_its_grace_before_cutting_it_off() {
    // The latch is set as the server sees the stop, well before teardown
    // closes the session: a move that lands inside the grace is done.
    let hash = libtorrent_safe::InfoHash([6; 20]);
    let state = std::sync::Arc::new(state_with(hash));
    let landing = {
        let state = state.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            state.update(&hash, |s| {
                s.storage_move = Some(StorageMove::Moved {
                    path: "/pool/new/T".into(),
                })
            });
        })
    };
    let moved = await_storage_move_within(
        &state,
        &hash,
        "/pool/old/T",
        "/pool/new/T",
        STORAGE_MOVE_DEADLINE,
        std::time::Duration::from_secs(30),
        &|| None,
        &|| true,
    );
    landing.join().unwrap();
    assert!(matches!(moved, Ok(ref p) if p == "/pool/new/T"));
}

/// A shutdown that cuts a move off leaves its plan `applying` and its step
/// `in_progress`: what the next boot's re-drive picks up.
#[test]
fn a_move_a_shutdown_cut_off_is_left_for_the_next_boot() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    write(&root, "old/T/a.bin", 100);
    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    let (plan_id, mock, source, state) = loaded_session(&pool, &root, &ih, &root.join("old"));
    // Latched once the move is asked for, and past its grace from the second
    // look on.
    let stop = || moved_storage(&mock);
    let out = apply(&pool, &source, &state, plan_id, &stop).unwrap();
    assert_eq!(
        (out.done, out.failed, out.status.as_str()),
        (0, 0, "applying"),
        "{out:?}"
    );
    let (status, steps) = plan_state(&pool, plan_id);
    assert_eq!(
        (status.as_str(), steps.as_slice()),
        ("applying", &["in_progress".to_owned()][..])
    );
    let why = pool.with_store(|st| st.plan_steps(plan_id)).unwrap()[0]
        .error
        .clone();
    assert!(why.unwrap().contains("The next boot"));
}

/// A relocate a dead process left `in_progress`, as the next boot's re-drive
/// finds it: the plan `applying`, `T` loaded at `held_at`, and the payload
/// wherever `place` puts it under the root.
struct Boot {
    pool: Arc<PoolService>,
    plan_id: i64,
    mock: Arc<torrentd_engine::MockEngine>,
    source: Arc<dyn AlertSource>,
    state: StateMap,
}

fn interrupted(dir: &Path, held_at: &str, place: impl FnOnce(&Path)) -> Boot {
    let root = dir.join("pool");
    write(&root, "old/T/a.bin", 100);
    let pool = service(dir, true);
    pool.scan().unwrap();
    let ih = "ab".repeat(20);
    let (plan_id, mock, source, state) = loaded_session(&pool, &root, &ih, &root.join(held_at));
    pool.with_store(|s| {
        s.claim_plan_for_apply(plan_id, false)?;
        s.set_step_status(plan_id, 0, step_status::IN_PROGRESS, None)
    })
    .unwrap();
    place(&root);
    Boot {
        pool,
        plan_id,
        mock,
        source,
        state,
    }
}

impl Boot {
    fn redrive(&self, stop: StopCheck<'_>) {
        let plans = crate::apply::unfinished_at_boot(&self.pool);
        crate::apply::recovery::resume_unfinished(
            &self.pool,
            &self.source,
            &self.state,
            &plans,
            stop,
        );
    }

    /// The plan is `status`, its step still `in_progress`, and `T` still
    /// based at the source.
    fn assert_unsettled(&self, status: &str) {
        let (plan, steps) = plan_state(&self.pool, self.plan_id);
        assert_eq!(
            (plan.as_str(), steps.as_slice()),
            (status, &["in_progress".to_owned()][..])
        );
        let base = self
            .pool
            .with_store(|s| s.adoption_base(&"ab".repeat(20)))
            .unwrap();
        assert_eq!(base.map(|(_, b)| b), Some("old".to_owned()));
    }
}

/// Re-drive [`interrupted`]'s plan, with a move it asks for landing at once.
fn redrive_interrupted(
    dir: &Path,
    held_at: &str,
    place: impl FnOnce(&Path),
) -> (Arc<PoolService>, i64, Arc<torrentd_engine::MockEngine>) {
    let boot = interrupted(dir, held_at, place);
    redrive_landing(&boot, dir);
    (boot.pool, boot.plan_id, boot.mock)
}

fn redrive_landing(boot: &Boot, dir: &Path) {
    let root = dir.join("pool");
    let hash = libtorrent_safe::InfoHash::from_hex(&"ab".repeat(20)).unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let (done, state, root) = (&done, &boot.state, &root);
        // Not the engine's recorded call, which an earlier re-drive may have
        // made: a report ahead of this move's `Pending` would be overwritten.
        state.update(&hash, |t| t.storage_move = None);
        s.spawn(move || {
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                if matches!(
                    state.get(&hash).and_then(|t| t.storage_move),
                    Some(StorageMove::Pending)
                ) {
                    std::fs::create_dir_all(root.join("new")).unwrap();
                    if root.join("old/T").exists() && !root.join("new/T").exists() {
                        std::fs::rename(root.join("old/T"), root.join("new/T")).unwrap();
                    }
                    state.update(&hash, |t| {
                        t.storage_move = Some(StorageMove::Moved {
                            path: root.join("new").to_string_lossy().into_owned(),
                        })
                    });
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });
        boot.redrive(&|| false);
        done.store(true, std::sync::atomic::Ordering::SeqCst);
    });
}

/// Rename the payload under `root` to the destination, as a move that landed.
fn land(root: &Path) {
    std::fs::create_dir_all(root.join("new")).unwrap();
    std::fs::rename(root.join("old/T"), root.join("new/T")).unwrap();
}

fn assert_settled(pool: &PoolService, plan_id: i64, dir: &Path) {
    let (status, steps) = plan_state(pool, plan_id);
    assert_eq!(
        (status.as_str(), steps.as_slice()),
        ("applied", &["done".to_owned()][..])
    );
    let base = pool
        .with_store(|s| s.adoption_base(&"ab".repeat(20)))
        .unwrap();
    assert_eq!(base.map(|(_, b)| b), Some("new".to_owned()));
    assert!(dir.join("pool/new/T/a.bin").exists());
}

/// A move that landed with nobody to record it is finished by the next boot:
/// base recorded, payload and directories fsynced, the step done. A session
/// still at the source is moved, which has libtorrent recheck what it finds.
#[test]
fn a_move_that_landed_across_a_restart_is_recorded_and_made_durable() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    fsat::FSYNCED.with_borrow_mut(Vec::clear);
    let (pool, plan_id, mock) = redrive_interrupted(dir.path(), "old", land);
    let synced = fsat::FSYNCED.take();
    assert_settled(&pool, plan_id, dir.path());
    assert!(moved_storage(&mock), "the session was left at the source");
    for p in ["new/T/a.bin", "new/T", "new", ""] {
        let md = std::fs::metadata(dir.path().join("pool").join(p)).unwrap();
        assert!(
            synced.contains(&(md.dev(), md.ino())),
            "{p} was not fsynced"
        );
    }
}

/// A session whose resume data already names the destination is not moved.
#[test]
fn a_landed_move_whose_session_followed_it_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, plan_id, mock) = redrive_interrupted(dir.path(), "new", land);
    assert_settled(&pool, plan_id, dir.path());
    assert!(!moved_storage(&mock), "{:?}", mock.calls());
}

/// A move that never started runs as if for the first time.
#[test]
fn an_interrupted_move_that_never_started_is_run() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, plan_id, mock) = redrive_interrupted(dir.path(), "old", |_| {});
    assert_settled(&pool, plan_id, dir.path());
    assert!(moved_storage(&mock));
}

/// A payload not whole in exactly one place is for a human: a partial copy
/// beside the source, a truncated file at the destination, or a file in both.
#[test]
fn an_interrupted_move_that_cannot_be_told_is_parked() {
    for (what, len, keep_source) in [
        ("a partial copy", 40, true),
        ("a truncated file", 40, false),
        ("a file in both", 100, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (pool, plan_id, mock) = redrive_interrupted(dir.path(), "old", |root| {
            write(root, "new/T/a.bin", len);
            if !keep_source {
                std::fs::remove_file(root.join("old/T/a.bin")).unwrap();
            }
        });
        let (status, steps) = plan_state(&pool, plan_id);
        assert_eq!(
            (status.as_str(), steps.as_slice()),
            ("failed", &["in_progress".to_owned()][..]),
            "{what}"
        );
        assert!(!moved_storage(&mock), "{what}: {:?}", mock.calls());
        let base = pool
            .with_store(|s| s.adoption_base(&"ab".repeat(20)))
            .unwrap();
        assert_eq!(base.map(|(_, b)| b), Some("old".to_owned()), "{what}");
    }
}

/// A landed move whose fsync fails is not journalled done.
#[test]
fn a_landed_move_that_cannot_be_made_durable_is_parked() {
    let dir = tempfile::tempdir().unwrap();
    fsat::FAIL_FSYNC.set(true);
    let (pool, plan_id, _) = redrive_interrupted(dir.path(), "new", land);
    fsat::FAIL_FSYNC.set(false);
    let (status, steps) = plan_state(&pool, plan_id);
    assert_eq!(
        (status.as_str(), steps.as_slice()),
        ("failed", &["in_progress".to_owned()][..])
    );
}

/// A landed move of a torrent added again since as a download is for a human:
/// settling it would record the download's payload as the library's.
#[test]
fn a_landed_move_of_a_torrent_now_downloading_is_parked() {
    let dir = tempfile::tempdir().unwrap();
    let boot = interrupted(dir.path(), "new", land);
    let now = Arc::new(StateMap::new());
    boot.pool.set_state(Arc::clone(&now));
    let engine = torrentd_engine::MockEngine::new();
    let p = torrentd_engine::ProfileId::new("p");
    let open = torrentd_engine::downloads::Gate::Open;
    torrentd_engine::downloads::set_gate(&engine, &now, &p, open);
    crate::pool_service::download_tests::download(
        &engine,
        &now,
        &p,
        libtorrent_safe::InfoHash::from_hex(&"ab".repeat(20)).unwrap(),
        &dir.path().join("downloads"),
    );
    boot.redrive(&|| false);
    boot.assert_unsettled("failed");
}

/// A session holding the torrent in neither place is not moved from there.
#[test]
fn a_landed_move_whose_session_is_elsewhere_is_parked() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, plan_id, mock) = redrive_interrupted(dir.path(), "elsewhere", land);
    assert_eq!(plan_state(&pool, plan_id).0, "failed");
    assert!(!moved_storage(&mock));
}

/// The process can also die between the base being recorded and the journal
/// write: the base names the destination already, and the step is finished.
#[test]
fn a_landed_move_whose_base_was_recorded_is_settled() {
    for held_at in ["old", "new"] {
        let dir = tempfile::tempdir().unwrap();
        let boot = interrupted(dir.path(), held_at, land);
        record_new_base(&boot.pool, &"ab".repeat(20), &dir.path().join("pool/new"));
        redrive_landing(&boot, dir.path());
        assert_settled(&boot.pool, boot.plan_id, dir.path());
        assert_eq!(moved_storage(&boot.mock), held_at == "old");
    }
}

/// Base another torrent, `U`, whose whole payload is there, at `at`.
fn another_based_at(pool: &PoolService, root: &Path, at: &str) -> String {
    let ih = "cd".repeat(20);
    write(root, &format!("{at}/U/b.bin"), 50);
    add_and_rematch(pool, &ih, "U", Some(&root.join(at)), &[("U/b.bin", 50)]);
    rebase(pool, &ih, Some(at));
    ih
}

/// Set where the index bases `ih`, or that it is based nowhere.
fn rebase(pool: &PoolService, ih: &str, at: Option<&str>) {
    let root_id = at.map(|_| pool.roots()[0].0);
    pool.with_store(|s| s.set_adoption(ih, AdoptionState::Matched, root_id, at, None, None, None))
        .unwrap();
    let base = pool.with_store(|s| s.adoption_base(ih)).unwrap();
    assert_eq!(base.map(|(_, b)| b).as_deref(), at);
}

/// A destination other torrents use is one the planner allows. Which torrent
/// landed there is read from the plan, not from who is based there.
#[test]
fn a_landed_move_into_a_directory_another_torrent_uses_is_settled() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let boot = interrupted(dir.path(), "new", land);
    let other = another_based_at(&boot.pool, &root, "new");
    record_new_base(&boot.pool, &"ab".repeat(20), &root.join("new"));
    redrive_landing(&boot, dir.path());
    assert_settled(&boot.pool, boot.plan_id, dir.path());
    let base = boot.pool.with_store(|s| s.adoption_base(&other)).unwrap();
    assert_eq!(base.map(|(_, b)| b), Some("new".to_owned()));
}

/// A plan whose torrent is in neither place is not settled by a whole torrent
/// that happens to be based at the destination.
#[test]
fn another_torrent_at_the_destination_does_not_settle_the_plan() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let boot = interrupted(dir.path(), "old", |root| {
        std::fs::remove_dir_all(root.join("old")).unwrap()
    });
    another_based_at(&boot.pool, &root, "new");
    rebase(&boot.pool, &"ab".repeat(20), None);
    redrive_landing(&boot, dir.path());
    let (status, steps) = plan_state(&boot.pool, boot.plan_id);
    assert_eq!(
        (status.as_str(), steps.as_slice()),
        ("failed", &["in_progress".to_owned()][..])
    );
    assert!(!moved_storage(&boot.mock), "{:?}", boot.mock.calls());
}

/// A step that never moved is not run again where the torrent based at its
/// source is another one, which is the one it would move.
#[test]
fn an_interrupted_move_is_not_run_on_another_torrent_at_its_source() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let boot = interrupted(dir.path(), "old", |_| {});
    another_based_at(&boot.pool, &root, "old");
    rebase(&boot.pool, &"ab".repeat(20), None);
    redrive_landing(&boot, dir.path());
    let (status, steps) = plan_state(&boot.pool, boot.plan_id);
    assert_eq!(
        (status.as_str(), steps.as_slice()),
        ("failed", &["in_progress".to_owned()][..])
    );
    assert!(!moved_storage(&boot.mock), "{:?}", boot.mock.calls());
}

/// A landed move of a torrent a profile owns but did not load is for a human:
/// its session's record of the source cannot be brought along from here.
#[test]
fn a_landed_move_whose_profile_did_not_load_is_parked() {
    let dir = tempfile::tempdir().unwrap();
    let mut boot = interrupted(dir.path(), "old", land);
    (boot.source, boot.state) = engine_and_state();
    assign(&boot.pool, dir.path(), &"ab".repeat(20));
    boot.redrive(&|| false);
    boot.assert_unsettled("failed");
}

/// A shutdown during the settle's own move, or before a step is looked at,
/// leaves the plan `applying` and unrecorded for the boot after.
#[test]
fn a_shutdown_leaves_an_interrupted_move_for_the_next_boot() {
    let dir = tempfile::tempdir().unwrap();
    let boot = interrupted(dir.path(), "old", land);

    // Latched after the re-drive's own look, so the step's is the one it meets.
    let looks = std::sync::atomic::AtomicUsize::new(0);
    boot.redrive(&|| looks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0);
    boot.assert_unsettled("applying");
    assert!(!moved_storage(&boot.mock), "{:?}", boot.mock.calls());

    // Latched once the settle asks for the move, whose report never comes.
    boot.redrive(&|| moved_storage(&boot.mock));
    assert!(moved_storage(&boot.mock));
    boot.assert_unsettled("applying");

    redrive_landing(&boot, dir.path());
    assert_settled(&boot.pool, boot.plan_id, dir.path());
}

/// A session libtorrent could not move onto the landed payload is parked with
/// nothing recorded: it still serves from the source.
#[test]
fn a_landed_move_whose_session_cannot_follow_it_is_parked() {
    let dir = tempfile::tempdir().unwrap();
    let boot = interrupted(dir.path(), "old", land);
    let hash = libtorrent_safe::InfoHash::from_hex(&"ab".repeat(20)).unwrap();
    // libtorrent's report, in place by the time the wait first looks again.
    boot.redrive(&|| {
        if moved_storage(&boot.mock) {
            boot.state.update(&hash, |t| {
                t.storage_move = Some(StorageMove::Failed {
                    message: "no space".into(),
                })
            });
        }
        false
    });
    assert!(moved_storage(&boot.mock));
    boot.assert_unsettled("failed");
}

/// An unowned directory's rename that outlived its process is recorded too.
#[test]
fn an_interrupted_rename_of_an_unowned_directory_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, plan_id, src) = unowned_relocate(dir.path());
    let dst = dir.path().join("pool/new");
    pool.with_store(|s| {
        s.claim_plan_for_apply(plan_id, false)?;
        s.set_step_status(plan_id, 0, step_status::IN_PROGRESS, None)
    })
    .unwrap();
    std::fs::rename(dir.path().join("pool/old"), &dst).unwrap();
    assert!(!src.exists());
    let (source, state) = engine_and_state();
    let plans = crate::apply::unfinished_at_boot(&pool);
    crate::apply::recovery::resume_unfinished(&pool, &source, &state, &plans, &|| false);
    let (status, steps) = plan_state(&pool, plan_id);
    assert_eq!(
        (status.as_str(), steps.as_slice()),
        ("applied", &["done".to_owned()][..])
    );
}

#[test]
fn a_relocated_torrent_is_based_where_its_payload_now_is() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    std::fs::create_dir_all(&root).unwrap();
    let pool = service(dir.path(), true);
    pool.scan().unwrap();
    let root_id = pool.roots()[0].0;
    let t = torrentd_pool::PoolTorrent {
        infohash: "ab".repeat(20),
        infohash_v1: None,
        infohash_v2: None,
        name: "T".into(),
        total_size: 1,
        num_files: 1,
        source_path: dir.path().join("t.torrent"),
        fastresume_path: None,
        declared_save_path: None,
        category: None,
        tags: vec![],
        profile: None,
    };
    pool.with_store(|s| {
        s.upsert_torrent(&t, 0)?;
        s.set_adoption(
            &t.infohash,
            AdoptionState::Adopted,
            Some(root_id),
            Some("old"),
            Some(1),
            None,
            None,
        )
    })
    .unwrap();

    record_new_base(&pool, &t.infohash, &root.join("new/place"));

    let base = pool.with_store(|s| s.adoption_base(&t.infohash)).unwrap();
    assert_eq!(base, Some((root_id, "new/place".to_owned())));

    // A destination past the 1 023 bytes the shim once cut a moved-to
    // path at is recorded whole, not as a prefix naming another
    // directory.
    let (deep, _) = long_rel_path();
    record_new_base(&pool, &t.infohash, &root.join(&deep));
    let base = pool.with_store(|s| s.adoption_base(&t.infohash)).unwrap();
    assert_eq!(base, Some((root_id, deep)));

    // Issue #543: a `\` in a directory's name is part of the name, as
    // the scan indexes it, not a separator to record as `/`.
    record_new_base(&pool, &t.infohash, &root.join("new\\place"));
    let base = pool.with_store(|s| s.adoption_base(&t.infohash)).unwrap();
    assert_eq!(base, Some((root_id, "new\\place".to_owned())));
}
