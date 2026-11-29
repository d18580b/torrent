//! Drift: the cheap sweep that compares claimed files with their recorded
//! snapshot.

use super::*;

#[test]
fn rewriting_a_claimed_file_marks_the_torrent_drifted() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    write_file(&root, "D/a.bin", 256);

    let mut store = PoolStore::open_in_memory().unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    add_torrent(&mut store, "5e", "D", None, &[("D/a.bin", 256)]);
    torrentd_pool::match_all(&mut store).unwrap();
    assert_eq!(state_of(&store, "5e"), AdoptionState::Matched);

    // Same size, new contents and mtime — the case a size-only check misses.
    std::thread::sleep(std::time::Duration::from_millis(10));
    std::fs::write(root.join("D/a.bin"), vec![b'y'; 256]).unwrap();

    let r = root.clone();
    let report = torrentd_pool::drift::detect(&mut store, |_| Some(r.clone())).unwrap();
    assert_eq!(report.drifted, vec!["5e".to_string()]);
    assert_eq!(state_of(&store, "5e"), AdoptionState::Drifted);
}

#[test]
fn an_untouched_pool_reports_no_drift() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    write_file(&root, "D/a.bin", 256);

    let mut store = PoolStore::open_in_memory().unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    add_torrent(&mut store, "6f", "D", None, &[("D/a.bin", 256)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let r = root.clone();
    let report = torrentd_pool::drift::detect(&mut store, |_| Some(r.clone())).unwrap();
    assert!(report.drifted.is_empty());
    assert_eq!(report.files_changed, 0);
    assert_eq!(state_of(&store, "6f"), AdoptionState::Matched);
}

/// Re-record every file in `rels` under `root_id` as a reboot or remount
/// leaves the index: on another device number, at another inode, with size
/// and mtime as they were.
fn renumber(store: &mut PoolStore, root_id: i64, rels: &[&str]) {
    let files: Vec<_> = rels
        .iter()
        .map(|rel| {
            let f = store.file(root_id, rel).unwrap().unwrap();
            torrentd_pool::model::PoolFile {
                dev: f.dev.wrapping_add(1),
                ino: f.ino.wrapping_add(1_000_000),
                ..f
            }
        })
        .collect();
    store.begin_staging().unwrap();
    store.stage_files(&files).unwrap();
    store.swap_staged_root(root_id, 0).unwrap();
}

/// Overwrite `rel` at `len` bytes, then restore the mtime it had: a change
/// only the size can show.
fn resize_keeping_mtime(root: &Path, rel: &str, len: u64) {
    let p = root.join(rel);
    let mtime = std::fs::metadata(&p).unwrap().modified().unwrap();
    let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.set_len(len).unwrap();
    f.set_modified(mtime).unwrap();
}

/// A reboot or remount that renumbers device and inode leaves size and mtime
/// alone, and is not drift; a changed size or mtime under the renumbered
/// stamp still is.
#[test]
fn a_changed_device_and_inode_alone_is_not_drift() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    for d in ["A", "B", "C"] {
        write_file(&root, &format!("{d}/a.bin"), 256);
    }

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(&root).unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    for (ih, d) in [("a1", "A"), ("b2", "B"), ("c3", "C")] {
        add_torrent(&mut store, ih, d, None, &[(&format!("{d}/a.bin"), 256)]);
    }
    torrentd_pool::match_all(&mut store).unwrap();
    renumber(&mut store, root_id, &["A/a.bin", "B/a.bin", "C/a.bin"]);

    let r = root.clone();
    let report = torrentd_pool::drift::detect(&mut store, |_| Some(r.clone())).unwrap();
    assert!(report.drifted.is_empty(), "{report:?}");
    assert_eq!(report.files_changed, 0);
    assert!(report.unchecked.is_empty(), "{report:?}");
    for ih in ["a1", "b2", "c3"] {
        assert_eq!(state_of(&store, ih), AdoptionState::Matched);
    }

    // The size alone, then the mtime alone.
    resize_keeping_mtime(&root, "B/a.bin", 128);
    std::thread::sleep(std::time::Duration::from_millis(10));
    std::fs::write(root.join("C/a.bin"), vec![b'y'; 256]).unwrap();

    let report = torrentd_pool::drift::detect(&mut store, |_| Some(r.clone())).unwrap();
    let mut drifted = report.drifted.clone();
    drifted.sort();
    assert_eq!(drifted, vec!["b2".to_string(), "c3".to_string()]);
    assert_eq!(report.files_changed, 2);
    assert_eq!(state_of(&store, "a1"), AdoptionState::Matched);
}

/// A file deleted after a reboot renumbered its filesystem is drift: its
/// nearest directory reads on another device than the index recorded, but
/// the unchanged files beside it show that device is the same filesystem
/// renumbered, not a disk unmounted under it.
#[test]
fn a_file_deleted_after_its_filesystem_was_renumbered_is_drift() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    write_file(&root, "A/a.bin", 256);
    write_file(&root, "B/a.bin", 256);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(&root).unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    // The deleted file's torrent is stated first, before any unchanged file
    // has shown what the device reads as now.
    add_torrent(&mut store, "a1", "A", None, &[("A/a.bin", 256)]);
    add_torrent(&mut store, "b2", "B", None, &[("B/a.bin", 256)]);
    torrentd_pool::match_all(&mut store).unwrap();
    renumber(&mut store, root_id, &["A/a.bin", "B/a.bin"]);
    std::fs::remove_file(root.join("A/a.bin")).unwrap();

    let r = root.clone();
    let report = torrentd_pool::drift::detect(&mut store, |_| Some(r.clone())).unwrap();
    assert_eq!(report.drifted, vec!["a1".to_string()]);
    assert_eq!(report.files_vanished, 1);
    assert!(report.unmounted_dirs.is_empty(), "{report:?}");
    assert!(report.unchecked.is_empty(), "{report:?}");
    assert_eq!(state_of(&store, "a1"), AdoptionState::Drifted);
    assert_eq!(state_of(&store, "b2"), AdoptionState::Matched);
}

#[test]
fn deleting_a_claimed_file_is_drift() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    write_file(&root, "D/a.bin", 256);

    let mut store = PoolStore::open_in_memory().unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    add_torrent(&mut store, "7g", "D", None, &[("D/a.bin", 256)]);
    torrentd_pool::match_all(&mut store).unwrap();

    std::fs::remove_file(root.join("D/a.bin")).unwrap();
    let r = root.clone();
    let report = torrentd_pool::drift::detect(&mut store, |_| Some(r.clone())).unwrap();
    assert_eq!(report.files_vanished, 1);
    assert_eq!(state_of(&store, "7g"), AdoptionState::Drifted);
}

/// An `adopted` torrent stays `adopted` through a rescan that finds it
/// incomplete, and a drift check can then mark it `drifted`. It keeps both
/// delete guards: nothing under its directory, and nothing elsewhere of a
/// missing file's size.
#[test]
fn a_drifted_torrent_with_unplaced_files_keeps_its_delete_guards() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    write_file(&root, "D/a.bin", 256);
    write_file(&root, "D/b.bin", 512);
    write_file(&root, "D/stray.bin", 7);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(&root).unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    add_torrent(
        &mut store,
        "9i",
        "D",
        None,
        &[("D/a.bin", 256), ("D/b.bin", 512)],
    );
    torrentd_pool::match_all(&mut store).unwrap();
    store
        .set_adoption(
            "9i",
            AdoptionState::Adopted,
            Some(root_id),
            Some(""),
            Some(1),
            None,
            None,
        )
        .unwrap();
    std::fs::create_dir(root.join("other")).unwrap();
    std::fs::rename(root.join("D/b.bin"), root.join("other/moved.bin")).unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    torrentd_pool::match_all(&mut store).unwrap();
    assert_eq!(state_of(&store, "9i"), AdoptionState::Adopted);
    write_file(&root, "D/a.bin", 300);

    let r = root.clone();
    let report = torrentd_pool::drift::detect(&mut store, |_| Some(r.clone())).unwrap();
    assert_eq!(report.drifted, vec!["9i".to_string()]);
    assert_eq!(state_of(&store, "9i"), AdoptionState::Drifted);

    assert_delete_guards_hold(&store, root_id, &root);
}

/// A torrent released while its payload was not all there reads `matched`,
/// which says no more about unplaced files than `drifted` does.
#[test]
fn a_released_torrent_with_unplaced_files_keeps_its_delete_guards() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    write_file(&root, "D/a.bin", 256);
    write_file(&root, "D/stray.bin", 7);
    write_file(&root, "other/moved.bin", 512);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(&root).unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    add_torrent(
        &mut store,
        "aj",
        "D",
        None,
        &[("D/a.bin", 256), ("D/b.bin", 512)],
    );
    torrentd_pool::match_all(&mut store).unwrap();
    for state in [AdoptionState::Matched, AdoptionState::Shared] {
        store
            .set_adoption("aj", state, Some(root_id), Some(""), None, None, None)
            .unwrap();
        assert_delete_guards_hold(&store, root_id, &root);
    }
}

/// `D/b.bin`, 512 bytes, is missing: a delete under `D` is refused for the
/// area, and `other/moved.bin` is held back for its size, at planning and at
/// apply.
fn assert_delete_guards_hold(store: &PoolStore, root_id: i64, root: &Path) {
    let refusal = |prefix: &str| {
        let spec = PlanSpec::DeleteOrphans {
            root_id,
            prefix: prefix.into(),
        };
        build_plan(store, &spec, root_id, root).unwrap_err()
    };
    let area = refusal("D");
    assert!(area.contains("not fully present"), "{area}");
    let size = refusal("other");
    assert!(size.contains("1 have the size"), "{size}");

    let guard = torrentd_pool::plan::DeleteGuard::load(store, root_id, root).unwrap();
    let area = guard.refusal("D/stray.bin", 7).unwrap();
    assert!(area.contains("not fully present"), "{area}");
    let size = guard.refusal("other/moved.bin", 512).unwrap();
    assert!(size.contains("has the size"), "{size}");
}

/// Files gone from one directory are held as that directory until the stats
/// are done, and each still counts.
#[test]
fn every_file_deleted_from_one_directory_counts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    for rel in ["D/a.bin", "D/b.bin", "D/c.bin", "D/s/d.bin"] {
        write_file(&root, rel, 256);
    }

    let mut store = PoolStore::open_in_memory().unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    add_torrent(
        &mut store,
        "8h",
        "D",
        None,
        &[
            ("D/a.bin", 256),
            ("D/b.bin", 256),
            ("D/c.bin", 256),
            ("D/s/d.bin", 256),
        ],
    );
    torrentd_pool::match_all(&mut store).unwrap();

    for rel in ["D/a.bin", "D/b.bin", "D/s/d.bin"] {
        std::fs::remove_file(root.join(rel)).unwrap();
    }
    let r = root.clone();
    let report = torrentd_pool::drift::detect(&mut store, |_| Some(r.clone())).unwrap();
    assert_eq!(report.files_vanished, 3);
    assert!(report.unmounted_dirs.is_empty(), "{report:?}");
    assert_eq!(report.drifted, vec!["8h".to_string()]);
}
