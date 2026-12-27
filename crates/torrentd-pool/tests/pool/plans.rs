//! Mutation plans: relocate and delete planning, the refusals that guard
//! them, and the step journal an apply writes.

use super::*;

#[test]
fn a_relocate_plan_is_one_move_and_touches_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "src/T/a.bin", 128);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "r1", "T", None, &[("T/a.bin", 128)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let steps = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "r1".into(),
            dest_root_id: root_id,
            dest_rel: "dest".into(),
        },
        root_id,
        root,
    )
    .unwrap();

    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].op, torrentd_pool::model::ops::MOVE_TORRENT);
    assert!(steps[0].dst.as_ref().unwrap().ends_with("dest"));
    // Planning must not have moved anything.
    assert!(root.join("src/T/a.bin").exists());
    assert!(!root.join("dest").exists());
}

#[test]
fn relocating_an_overlapping_torrent_is_refused() {
    // The rule that keeps full write authority survivable: these bytes belong
    // to two torrents, so moving them for one breaks the other.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "S/shared.bin", 64);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "o1", "S", None, &[("S/shared.bin", 64)]);
    add_torrent(&mut store, "o2", "S", None, &[("S/shared.bin", 64)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let e = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "o1".into(),
            dest_root_id: root_id,
            dest_rel: "elsewhere".into(),
        },
        root_id,
        root,
    )
    .unwrap_err();
    assert!(e.contains("another torrent"), "got {e}");
}

#[test]
fn relocating_a_drifted_torrent_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    write_file(&root, "D/a.bin", 256);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(&root).unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    add_torrent(&mut store, "d1", "D", None, &[("D/a.bin", 256)]);
    torrentd_pool::match_all(&mut store).unwrap();

    std::thread::sleep(std::time::Duration::from_millis(10));
    std::fs::write(root.join("D/a.bin"), vec![b'z'; 256]).unwrap();
    let r = root.clone();
    torrentd_pool::drift::detect(&mut store, |_| Some(r.clone())).unwrap();

    let e = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "d1".into(),
            dest_root_id: root_id,
            dest_rel: "dest".into(),
        },
        root_id,
        &root,
    )
    .unwrap_err();
    assert!(e.contains("changed since the last scan"), "got {e}");
}

#[test]
fn relocating_onto_existing_files_is_refused() {
    // Never merge, never overwrite: an occupied destination means stopping and
    // letting a person look at it.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // The payload sits in a subdirectory, not directly under the root: a
    // torrent matched at the root is refused earlier and for a different
    // reason (see `relocating_from_the_root_itself_is_refused`), which would
    // mask the destination check this test exists for.
    write_file(root, "src/T/a.bin", 128);
    write_file(root, "dest/T/a.bin", 999);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "x1", "T", Some("src"), &[("T/a.bin", 128)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let e = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "x1".into(),
            dest_root_id: root_id,
            dest_rel: "dest".into(),
        },
        root_id,
        root,
    )
    .unwrap_err();
    assert!(e.contains("already contains"), "got {e}");
}

/// A dangling symlink where a file of the torrent would land is still an
/// entry a move would replace. `Path::exists()` follows the link, finds
/// nothing, and calls the way clear; the destination check must not.
#[cfg(unix)]
#[test]
fn relocating_onto_a_dangling_symlink_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    write_file(&root, "src/T/a.bin", 128);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(&root).unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    add_torrent(&mut store, "x1", "T", Some("src"), &[("T/a.bin", 128)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let link = root.join("dest/T/a.bin");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).unwrap();
    assert!(
        !link.exists(),
        "the link must dangle for this test to mean anything"
    );

    let e = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "x1".into(),
            dest_root_id: root_id,
            dest_rel: "dest".into(),
        },
        root_id,
        &root,
    )
    .unwrap_err();
    assert!(e.contains("already contains T/a.bin"), "got {e}");
}

#[test]
fn relocating_from_the_root_itself_is_refused() {
    // The matcher admits the root as a placement candidate, so a torrent whose
    // files sit directly under a root records an empty base. A relocate step is
    // a directory rename, so honouring that would rename the managed root:
    // every other torrent in it, and everything that is not a torrent at all.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "T/a.bin", 128);
    write_file(root, "Unrelated/big.bin", 4096);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "x1", "T", None, &[("T/a.bin", 128)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let e = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "x1".into(),
            dest_root_id: root_id,
            dest_rel: "archive".into(),
        },
        root_id,
        root,
    )
    .unwrap_err();
    assert!(e.contains("matched at the root itself"), "got {e}");
    // And the bystander is still there, which is the whole point.
    assert!(root.join("Unrelated/big.bin").exists());
}

#[test]
fn relocating_a_shared_base_directory_is_refused() {
    // Two torrents under one base: renaming that directory for one of them
    // takes the other's payload along, and nothing in the plan would say so.
    // File-level `overlap` does not catch this — the torrents claim disjoint
    // files.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "Shows/A/a.bin", 128);
    write_file(root, "Shows/B/b.bin", 256);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "x1", "A", Some("Shows"), &[("A/a.bin", 128)]);
    add_torrent(&mut store, "x2", "B", Some("Shows"), &[("B/b.bin", 256)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let e = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "x1".into(),
            dest_root_id: root_id,
            dest_rel: "archive".into(),
        },
        root_id,
        root,
    )
    .unwrap_err();
    assert!(
        e.contains("not exclusively this torrent's payload"),
        "got {e}"
    );
}

#[test]
fn relocating_a_base_holding_unclaimed_files_is_refused() {
    // Same hazard, without a second torrent: a rename would silently carry
    // bytes no torrent protects, which then appear to have vanished.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "src/T/a.bin", 128);
    write_file(root, "src/notes.txt", 12);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "x1", "T", Some("src"), &[("T/a.bin", 128)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let e = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "x1".into(),
            dest_root_id: root_id,
            dest_rel: "archive".into(),
        },
        root_id,
        root,
    )
    .unwrap_err();
    assert!(e.contains("notes.txt"), "got {e}");
}

#[test]
fn relocating_a_torrent_with_its_own_empty_file_on_disk_is_planned() {
    // The matcher claims no file without bytes, so the torrent's own empty
    // file has no claim row; it is still the torrent's, in the index check
    // and in the walk of the disk alike.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "src/T/a.bin", 128);
    write_file(root, "src/T/empty.txt", 0);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(
        &mut store,
        "e1",
        "T",
        None,
        &[("T/a.bin", 128), ("T/empty.txt", 0)],
    );
    torrentd_pool::match_all(&mut store).unwrap();
    let spec = PlanSpec::Relocate {
        infohash: "e1".into(),
        dest_root_id: root_id,
        dest_rel: "dest".into(),
    };

    let steps = build_plan(&store, &spec, root_id, root).unwrap();
    assert_eq!(steps.len(), 1);

    // Bytes at that path are not the empty file the torrent declares.
    write_file(root, "src/T/empty.txt", 5);
    let e = build_plan(&store, &spec, root_id, root).unwrap_err();
    assert!(e.contains("empty.txt"), "got {e}");
}

#[test]
fn delete_orphans_targets_only_unclaimed_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "keep/claimed.bin", 100);
    write_file(root, "keep/loose.bin", 200);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "k1", "keep", None, &[("keep/claimed.bin", 100)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let steps = build_plan(
        &store,
        &PlanSpec::DeleteOrphans {
            root_id,
            prefix: String::new(),
        },
        root_id,
        root,
    )
    .unwrap();

    assert_eq!(steps.len(), 1, "only the unclaimed file may be targeted");
    assert!(steps[0].src.ends_with("keep/loose.bin"));
    // Both files must still be on disk: planning is not applying.
    assert!(root.join("keep/claimed.bin").exists());
    assert!(root.join("keep/loose.bin").exists());
}

/// Issue #657: the matcher claims no file without bytes, so a matched
/// torrent's declared empty file has no claim row; it is still the
/// torrent's, and a delete over its directory leaves it alone. An empty
/// file the torrent does not declare, or the declared path once it holds
/// bytes, is unclaimed as before.
#[test]
fn delete_orphans_leaves_a_matched_torrents_declared_empty_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "T/a.bin", 128);
    write_file(root, "T/empty.txt", 0);
    write_file(root, "T/stray.txt", 0);
    // A second torrent placed under a non-empty base: its declared path is
    // root-relative only once joined to that base.
    write_file(root, "sub/U/b.bin", 256);
    write_file(root, "sub/U/none.txt", 0);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(
        &mut store,
        "e1",
        "T",
        None,
        &[("T/a.bin", 128), ("T/empty.txt", 0), ("T/.pad/0", 0)],
    );
    add_torrent(
        &mut store,
        "e2",
        "U",
        None,
        &[("U/b.bin", 256), ("U/none.txt", 0)],
    );
    torrentd_pool::match_all(&mut store).unwrap();
    assert_eq!(state_of(&store, "e1"), AdoptionState::Matched);
    assert_eq!(state_of(&store, "e2"), AdoptionState::Matched);
    assert!(!store.is_orphan(root_id, "sub/U/none.txt").unwrap());
    assert!(store.orphan_files(root_id, "sub").unwrap().is_empty());
    // The directory rollups the listing reads agree with the file rows.
    assert_eq!(store.rollup(root_id, "T").unwrap().files_orphan, 1);
    assert_eq!(store.rollup(root_id, "sub").unwrap().files_orphan, 0);
    assert_eq!(store.rollup(root_id, "").unwrap().files_orphan, 1);
    let spec = PlanSpec::DeleteOrphans {
        root_id,
        prefix: "T".into(),
    };

    let steps = build_plan(&store, &spec, root_id, root).unwrap();
    let srcs: Vec<&str> = steps.iter().map(|s| s.src.as_str()).collect();
    assert_eq!(srcs.len(), 1, "{srcs:?}");
    assert!(srcs[0].ends_with("T/stray.txt"), "{srcs:?}");
    assert_eq!(store.orphan_files(root_id, "T").unwrap(), ["T/stray.txt"]);
    // The executor's last-moment re-check agrees with the planner.
    assert!(!store.is_orphan(root_id, "T/empty.txt").unwrap());
    assert!(store.is_orphan(root_id, "T/stray.txt").unwrap());

    // Bytes at the declared path are not the empty file the torrent declares.
    write_file(root, "T/empty.txt", 5);
    torrentd_pool::scan_root(&mut store, root).unwrap();
    assert!(store.is_orphan(root_id, "T/empty.txt").unwrap());
    assert_eq!(
        store.orphan_files(root_id, "T").unwrap(),
        ["T/empty.txt", "T/stray.txt"]
    );
    let rollup = store.rollup(root_id, "T").unwrap();
    assert_eq!((rollup.files_orphan, rollup.bytes_orphan), (2, 5));
}

#[test]
fn delete_orphans_is_scoped_to_the_named_subtree() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "a/loose1.bin", 10);
    write_file(root, "b/loose2.bin", 20);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();

    let steps = build_plan(
        &store,
        &PlanSpec::DeleteOrphans {
            root_id,
            prefix: "a".into(),
        },
        root_id,
        root,
    )
    .unwrap();
    assert_eq!(steps.len(), 1);
    assert!(
        steps[0].src.ends_with("a/loose1.bin"),
        "got {}",
        steps[0].src
    );
}

/// The acceptance case: a partial torrent's missing file may be lying right
/// there under another name, so nothing where it expects its payload is
/// offered up for deletion — at its own directory, above it, or inside it.
#[test]
fn a_delete_plan_under_a_partial_torrent_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "lib/P/a.bin", 100);
    write_file(root, "lib/P/b-renamed.bin", 300);
    write_file(root, "elsewhere/loose.bin", 5);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(
        &mut store,
        "p1",
        "P",
        Some(&root.join("lib").to_string_lossy()),
        &[("P/a.bin", 100), ("P/b.bin", 300)],
    );
    torrentd_pool::match_all(&mut store).unwrap();
    assert_eq!(state_of(&store, "p1"), AdoptionState::Partial);

    for prefix in ["", "lib", "lib/P"] {
        let e = build_plan(
            &store,
            &PlanSpec::DeleteOrphans {
                root_id,
                prefix: prefix.into(),
            },
            root_id,
            root,
        )
        .unwrap_err();
        assert!(e.contains("p1"), "{prefix:?}: got {e}");
    }
    // Somewhere it expects nothing is still fine.
    let steps = build_plan(
        &store,
        &PlanSpec::DeleteOrphans {
            root_id,
            prefix: "elsewhere".into(),
        },
        root_id,
        root,
    )
    .unwrap();
    assert_eq!(steps.len(), 1);
}

/// A missing torrent has no base the matcher found, so the save path the
/// previous client recorded is where its payload is expected.
#[test]
fn a_delete_plan_where_a_missing_torrent_was_saved_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "dl/Q/sample.txt", 5);
    write_file(root, "elsewhere/loose.bin", 6);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(
        &mut store,
        "q1",
        "Q",
        Some(&root.join("dl").to_string_lossy()),
        &[("Q/q.bin", 77)],
    );
    torrentd_pool::match_all(&mut store).unwrap();
    assert_eq!(state_of(&store, "q1"), AdoptionState::Missing);
    assert_eq!(store.adoption_base("q1").unwrap(), None);

    for prefix in ["dl", "dl/Q"] {
        let e = build_plan(
            &store,
            &PlanSpec::DeleteOrphans {
                root_id,
                prefix: prefix.into(),
            },
            root_id,
            root,
        )
        .unwrap_err();
        assert!(
            e.contains("q1") && e.contains("dl/Q"),
            "{prefix:?}: got {e}"
        );
    }
    let steps = build_plan(
        &store,
        &PlanSpec::DeleteOrphans {
            root_id,
            prefix: "elsewhere".into(),
        },
        root_id,
        root,
    )
    .unwrap();
    assert_eq!(steps.len(), 1);
}

#[test]
fn an_unclaimed_file_the_size_of_a_missing_one_is_held_back() {
    // A missing torrent with no recorded location: its file could be anywhere,
    // and a size match is how the matcher itself would recognise it.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "junk/maybe.mkv", 4321);
    write_file(root, "junk/really-junk.txt", 9);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "m1", "M", None, &[("M/film.mkv", 4321)]);
    torrentd_pool::match_all(&mut store).unwrap();
    assert_eq!(state_of(&store, "m1"), AdoptionState::Missing);

    let steps = build_plan(
        &store,
        &PlanSpec::DeleteOrphans {
            root_id,
            prefix: "junk".into(),
        },
        root_id,
        root,
    )
    .unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].src.ends_with("junk/really-junk.txt"));
}

#[test]
fn a_delete_plan_refuses_every_copy_of_a_torrent_complete_more_than_once() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (mut store, root_id) = adopted_at_the_second_copy(root);
    let loaded = std::collections::HashMap::from([("aa".to_owned(), None)]);
    torrentd_pool::match_all_serving(
        &mut store,
        &loaded,
        &Default::default(),
        &InProgress::none(),
    )
    .unwrap();

    // `T` holds the unclaimed copy, `seed` the claimed one; neither is
    // provably the one nobody reads.
    for prefix in ["", "T", "T/a.bin", "seed", "seed/T"] {
        let e = build_plan(
            &store,
            &PlanSpec::DeleteOrphans {
                root_id,
                prefix: prefix.into(),
            },
            root_id,
            root,
        )
        .unwrap_err();
        assert!(
            e.contains("aa") && e.contains("more than one complete copy"),
            "{prefix:?}: got {e}"
        );
    }
    // Somewhere no copy is is still fine.
    let steps = build_plan(
        &store,
        &PlanSpec::DeleteOrphans {
            root_id,
            prefix: "elsewhere".into(),
        },
        root_id,
        root,
    )
    .unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");

    // The executor's guard holds the copy too, and leaves the loose file.
    let guard = torrentd_pool::plan::DeleteGuard::load(&store, root_id, root).unwrap();
    let e = guard.refusal("T/a.bin", 64).expect("the copy is held back");
    assert!(e.contains("more than one complete copy"), "{e}");
    assert_eq!(guard.refusal("elsewhere/loose.bin", 5), None);

    // A matched torrent nothing serves is guarded the same way: which copy
    // it will be adopted from is the operator's call, not the planner's.
    torrentd_pool::match_all_serving(
        &mut store,
        &Default::default(),
        &Default::default(),
        &InProgress::none(),
    )
    .unwrap();
    assert_eq!(state_of(&store, "aa"), AdoptionState::Matched);
    let guard = torrentd_pool::plan::DeleteGuard::load(&store, root_id, root).unwrap();
    assert!(guard.refusal("T/a.bin", 64).is_some());
    assert!(guard.refusal("seed/T/a.bin", 64).is_some());

    // Once one copy is gone, the other is the only one and nothing near it
    // is refused for this reason.
    std::fs::remove_file(root.join("seed/T/a.bin")).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    torrentd_pool::match_all_serving(
        &mut store,
        &Default::default(),
        &Default::default(),
        &InProgress::none(),
    )
    .unwrap();
    let guard = torrentd_pool::plan::DeleteGuard::load(&store, root_id, root).unwrap();
    assert_eq!(guard.refusal("seed/other.bin", 3), None);
}

#[test]
fn is_orphan_refuses_paths_the_index_has_never_seen() {
    // The last-moment check before an irreversible delete. A path outside the
    // index was never sanctioned for deletion, even though nothing claims it.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "known.bin", 10);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();

    assert!(store.is_orphan(root_id, "known.bin").unwrap());
    assert!(!store.is_orphan(root_id, "never-indexed.bin").unwrap());

    // Once claimed, it stops being a deletion candidate.
    add_torrent(&mut store, "c1", "known", None, &[("known.bin", 10)]);
    torrentd_pool::match_all(&mut store).unwrap();
    assert!(!store.is_orphan(root_id, "known.bin").unwrap());
}

#[test]
fn the_confirm_token_changes_with_the_plan() {
    // A token from one plan must not authorise a different one.
    use torrentd_pool::model::PlanStepRow;
    let a = vec![PlanStepRow {
        seq: 0,
        op: "delete_file".into(),
        src: "/data/a".into(),
        dst: None,
        status: "pending".into(),
        error: None,
    }];
    let b = vec![PlanStepRow {
        seq: 0,
        op: "delete_file".into(),
        src: "/data/b".into(),
        dst: None,
        status: "pending".into(),
        error: None,
    }];
    assert_ne!(
        torrentd_pool::plan::confirm_token(1, 7, &a),
        torrentd_pool::plan::confirm_token(1, 7, &b),
        "different steps must not share a token",
    );
    assert_ne!(
        torrentd_pool::plan::confirm_token(1, 7, &a),
        torrentd_pool::plan::confirm_token(2, 7, &a),
        "different plan ids must not share a token",
    );
    assert_ne!(
        torrentd_pool::plan::confirm_token(1, 7, &a),
        torrentd_pool::plan::confirm_token(1, 8, &a),
        "a token read before a rescan must not apply after it",
    );
    assert_eq!(
        torrentd_pool::plan::confirm_token(1, 7, &a),
        torrentd_pool::plan::confirm_token(1, 7, &a),
        "the token must be stable for the same plan",
    );
    assert!(torrentd_pool::plan::is_destructive("delete_orphans"));
    assert!(!torrentd_pool::plan::is_destructive("relocate"));
}

#[test]
fn every_match_moves_the_index_generation() {
    let mut store = PoolStore::open_in_memory().unwrap();
    let before = store.index_generation().unwrap();
    torrentd_pool::match_all(&mut store).unwrap();
    let after = store.index_generation().unwrap();
    assert!(after > before, "{before} -> {after}");
    torrentd_pool::match_all(&mut store).unwrap();
    assert!(store.index_generation().unwrap() > after);
}

#[test]
fn plan_steps_are_journaled_before_they_run() {
    // The journal is what makes an interrupted apply resumable: the steps must
    // be durable, in order, and pending before anything executes.
    let mut store = PoolStore::open_in_memory().unwrap();
    let id = store.create_plan("relocate", "{}", 123).unwrap();
    store
        .add_plan_steps(
            id,
            &[
                torrentd_pool::model::PlanStep {
                    op: "move_file".into(),
                    src: "/a".into(),
                    dst: Some("/b".into()),
                },
                torrentd_pool::model::PlanStep {
                    op: "move_file".into(),
                    src: "/c".into(),
                    dst: Some("/d".into()),
                },
            ],
        )
        .unwrap();

    let steps = store.plan_steps(id).unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].seq, 0);
    assert_eq!(steps[1].seq, 1);
    assert!(steps.iter().all(|s| s.status == "pending"));

    // A plan mid-apply is discoverable after a restart.
    store.set_plan_status(id, "applying", None).unwrap();
    store.set_step_status(id, 0, "done", None).unwrap();
    let unfinished = store.unfinished_plans().unwrap();
    assert_eq!(unfinished.len(), 1);
    assert_eq!(unfinished[0].id, id);
    let steps = store.plan_steps(id).unwrap();
    assert_eq!(steps[0].status, "done");
    assert_eq!(steps[1].status, "pending");
}

#[test]
fn a_discarded_plans_id_is_never_handed_out_again() {
    // A delete plan's trash directory is named after its id. Before v7 the id
    // was `max(id) + 1`, so discarding the newest plan gave the next one the
    // same id, and the same directory.
    let mut store = PoolStore::open_in_memory().unwrap();
    let first = store.create_plan("delete_orphans", "{}", 100).unwrap();
    assert_eq!(store.delete_plan(first).unwrap(), PlanDelete::Deleted);
    let second = store.create_plan("delete_orphans", "{}", 100).unwrap();
    assert_ne!(first, second, "a discarded plan's id came back");
    assert!(second > first);
}

/// The status test is part of the delete: a plan an apply has claimed keeps
/// its row and its step journal, whatever a caller read before the claim, and
/// every other status deletes. Before, the store deleted whatever it was
/// asked to, and only the API's earlier, separate read refused `applying`.
#[test]
fn a_plan_mid_apply_is_never_deleted() {
    use torrentd_pool::model::plan_status as ps;
    let mut store = PoolStore::open_in_memory().unwrap();
    let step = torrentd_pool::model::PlanStep {
        op: "delete_file".into(),
        src: "/r/a".into(),
        dst: None,
    };

    let id = store.create_plan("delete_orphans", "{}", 100).unwrap();
    store
        .add_plan_steps(id, std::slice::from_ref(&step))
        .unwrap();
    // Read as `draft`, then claimed by an apply before the delete runs.
    assert_eq!(store.plan(id).unwrap().unwrap().status, ps::DRAFT);
    assert!(store.claim_plan_for_apply(id, false).unwrap());
    assert_eq!(store.delete_plan(id).unwrap(), PlanDelete::Applying);
    assert_eq!(store.plan(id).unwrap().unwrap().status, ps::APPLYING);
    assert_eq!(
        store.plan_steps(id).unwrap().len(),
        1,
        "the journal survives"
    );

    for status in [ps::DRAFT, ps::FAILED, ps::APPLIED, ps::CANCELLED] {
        let id = store.create_plan("delete_orphans", "{}", 100).unwrap();
        store
            .add_plan_steps(id, std::slice::from_ref(&step))
            .unwrap();
        store.set_plan_status(id, status, None).unwrap();
        assert_eq!(
            store.delete_plan(id).unwrap(),
            PlanDelete::Deleted,
            "{status}"
        );
        assert!(store.plan(id).unwrap().is_none(), "{status}");
        assert!(store.plan_steps(id).unwrap().is_empty(), "{status}");
        assert_eq!(
            store.delete_plan(id).unwrap(),
            PlanDelete::NotFound,
            "{status}"
        );
    }
}

/// A racing apply that finds a step `in_progress` — the running apply's own
/// journal — parks the plan `failed` only if it could have claimed it. The
/// running plan stays `applying`, so no third apply can claim it; the boot
/// re-drive, which owns an `applying` plan, still parks one.
#[test]
fn only_a_claimable_plan_is_parked_failed() {
    use torrentd_pool::model::plan_status as ps;
    let store = PoolStore::open_in_memory().unwrap();
    let id = store.create_plan("delete_orphans", "{}", 100).unwrap();

    assert!(store.claim_plan_for_apply(id, false).unwrap());
    assert!(!store.fail_unclaimed_plan(id, false).unwrap());
    assert_eq!(store.plan(id).unwrap().unwrap().status, ps::APPLYING);
    assert!(!store.claim_plan_for_apply(id, false).unwrap());

    assert!(store.fail_unclaimed_plan(id, true).unwrap());
    assert_eq!(store.plan(id).unwrap().unwrap().status, ps::FAILED);
    assert!(
        store.fail_unclaimed_plan(id, false).unwrap(),
        "failed stays parkable"
    );

    store.set_plan_status(id, ps::APPLIED, None).unwrap();
    assert!(!store.fail_unclaimed_plan(id, true).unwrap());
    assert_eq!(store.plan(id).unwrap().unwrap().status, ps::APPLIED);
}

#[test]
fn a_destination_behind_a_symlink_is_refused() {
    // `Path::starts_with` is lexical, so `root/tv/x` looks contained even when
    // `root/tv` points at another volume. Media pools symlink into other
    // volumes routinely, and the executor would happily `create_dir_all` and
    // move payload through one.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("pool");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("tv")).unwrap();

    write_file(&root, "src/T/a.bin", 128);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(&root).unwrap();
    torrentd_pool::scan_root(&mut store, &root).unwrap();
    add_torrent(&mut store, "x1", "T", Some("src"), &[("T/a.bin", 128)]);
    torrentd_pool::match_all(&mut store).unwrap();

    let e = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "x1".into(),
            dest_root_id: root_id,
            dest_rel: "tv/archive".into(),
        },
        root_id,
        &root,
    )
    .unwrap_err();
    assert!(e.contains("outside the managed root"), "got {e}");

    // A destination that stays inside is still accepted, so the check is not
    // simply refusing everything, and the plan moves to the destination
    // asked for.
    let steps = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "x1".into(),
            dest_root_id: root_id,
            dest_rel: "archive/T".into(),
        },
        root_id,
        &root,
    )
    .unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert_eq!(steps[0].op, torrentd_pool::model::ops::MOVE_TORRENT);
    assert_eq!(
        steps[0].dst.as_deref().map(Path::new),
        Some(root.join("archive/T").as_path()),
    );
}

#[test]
fn an_adopted_torrent_whose_payload_is_all_present_is_relocated() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "src/T/a.bin", 128);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "ad", "T", None, &[("T/a.bin", 128)]);
    torrentd_pool::match_all(&mut store).unwrap();
    let (rid, base) = store.adoption_base("ad").unwrap().unwrap();
    store
        .set_adoption(
            "ad",
            AdoptionState::Adopted,
            Some(rid),
            Some(&base),
            Some(1),
            None,
            None,
        )
        .unwrap();

    let steps = build_plan(
        &store,
        &PlanSpec::Relocate {
            infohash: "ad".into(),
            dest_root_id: root_id,
            dest_rel: "dest".into(),
        },
        root_id,
        root,
    )
    .unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert_eq!(steps[0].op, torrentd_pool::model::ops::MOVE_TORRENT);
}

#[test]
fn each_plan_names_its_kind() {
    let relocate = PlanSpec::Relocate {
        infohash: "ad".into(),
        dest_root_id: 1,
        dest_rel: "dest".into(),
    };
    let delete = PlanSpec::DeleteOrphans {
        root_id: 1,
        prefix: String::new(),
    };
    assert_eq!(
        [relocate.kind(), delete.kind()],
        ["relocate", "delete_orphans"]
    );
}

/// A delete plan with no file left to delete says which guard held each
/// one back, by count, or that there was nothing unclaimed to begin with.
#[test]
fn a_delete_plan_left_with_nothing_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "T/a.bin", 64);
    // The claimed file again under another name: unclaimed by path only.
    std::fs::create_dir_all(root.join("links")).unwrap();
    std::fs::hard_link(root.join("T/a.bin"), root.join("links/a.bin")).unwrap();
    // The size of a file a missing torrent has not found.
    write_file(root, "maybe/film.mkv", 4321);
    std::fs::create_dir_all(root.join("empty")).unwrap();

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "t1", "T", None, &[("T/a.bin", 64)]);
    add_torrent(&mut store, "m1", "M", None, &[("M/film.mkv", 4321)]);
    torrentd_pool::match_all(&mut store).unwrap();
    assert_eq!(state_of(&store, "m1"), AdoptionState::Missing);

    let refusal = |prefix: &str| {
        build_plan(
            &store,
            &PlanSpec::DeleteOrphans {
                root_id,
                prefix: prefix.into(),
            },
            root_id,
            root,
        )
        .unwrap_err()
    };
    let aliased = refusal("links");
    assert!(
        aliased.contains("0 have the size") && aliased.contains("1 are the same file"),
        "{aliased}"
    );
    let held_back = refusal("maybe");
    assert!(
        held_back.contains("1 have the size") && held_back.contains("0 are the same file"),
        "{held_back}"
    );
    assert_eq!(refusal("empty"), "no unclaimed files under that path");
}

/// A torrent's own empty files are the declared ones without bytes; a
/// padding entry is never one, whatever its size.
#[test]
fn a_padding_entry_is_never_a_torrents_own_empty_file() {
    let mut store = PoolStore::open_in_memory().unwrap();
    add_torrent(
        &mut store,
        "pe",
        "T",
        None,
        &[
            ("T/a.bin", 64),
            ("T/.pad/0", 0),
            ("T/.pad/7", 7),
            ("T/e", 0),
        ],
    );
    let listed = torrentd_pool::plan::listed_under(&store, "pe", 1, "base").unwrap();
    assert_eq!(
        listed.empty,
        std::collections::HashSet::from(["base/T/e".to_string()])
    );
}

#[test]
fn a_relocate_source_that_is_not_a_directory_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("T");
    std::fs::write(&file, b"x").unwrap();
    let why = torrentd_pool::plan::unlisted_entry(&file, "T", &Default::default()).unwrap();
    assert!(why.ends_with("itself, which is not a directory"), "{why}");
}

/// An index from before the trash was left unindexed may still list it;
/// a delete plan never takes a file from it.
#[test]
fn a_delete_plan_never_takes_a_file_from_the_trash() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "junk/x.bin", 9);

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    let junk = store.file(root_id, "junk/x.bin").unwrap().unwrap();
    let trashed = torrentd_pool::model::PoolFile {
        rel_path: format!("{}/old.bin", torrentd_pool::plan::TRASH_DIR),
        ino: junk.ino + 1,
        ..junk.clone()
    };
    store.begin_staging().unwrap();
    store.stage_files(&[junk, trashed]).unwrap();
    store.swap_staged_root(root_id, 0).unwrap();

    let steps = build_plan(
        &store,
        &PlanSpec::DeleteOrphans {
            root_id,
            prefix: String::new(),
        },
        root_id,
        root,
    )
    .unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].src.ends_with("junk/x.bin"));
}

/// Re-record the indexed `(dev, ino)` of each of `rels` under `root_id` as
/// `identity` gives it, size and mtime as they were: what a reboot or
/// remount that renumbers devices and inodes leaves in a row a rescan
/// carried forward. `rels` is every indexed file of the root, since the
/// staged set replaces the root's.
fn restamp(
    store: &mut PoolStore,
    root_id: i64,
    rels: &[&str],
    identity: impl Fn(&str, (u64, u64)) -> (u64, u64),
) {
    let files: Vec<_> = rels
        .iter()
        .map(|rel| {
            let f = store.file(root_id, rel).unwrap().unwrap();
            let (dev, ino) = identity(rel, (f.dev, f.ino));
            torrentd_pool::model::PoolFile { dev, ino, ..f }
        })
        .collect();
    store.begin_staging().unwrap();
    store.stage_files(&files).unwrap();
    store.swap_staged_root(root_id, 0).unwrap();
}

/// A claimed file's indexed identity can be stale: an unrelated orphan that
/// only collides with it stays in a delete plan, while a real hard link
/// whose rows were renumbered alike is still left out as the claimed file.
#[test]
fn a_stale_claimed_identity_leaves_no_valid_orphan_out_of_a_delete_plan() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "T/a.bin", 64);
    write_file(root, "junk/x.bin", 9);
    std::fs::create_dir_all(root.join("links")).unwrap();
    std::fs::hard_link(root.join("T/a.bin"), root.join("links/a.bin")).unwrap();
    let rels = ["T/a.bin", "junk/x.bin", "links/a.bin"];

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "t1", "T", None, &[("T/a.bin", 64)]);
    torrentd_pool::match_all(&mut store).unwrap();
    let delete = |store: &PoolStore, prefix: &str| {
        build_plan(
            store,
            &PlanSpec::DeleteOrphans {
                root_id,
                prefix: prefix.into(),
            },
            root_id,
            root,
        )
    };

    // The claimed file's row keeps numbers from before a reboot, which the
    // unrelated orphan now has.
    let junk = store.file(root_id, "junk/x.bin").unwrap().unwrap();
    let junk_id = (junk.dev, junk.ino);
    restamp(&mut store, root_id, &rels, |rel, id| {
        if rel == "T/a.bin" {
            junk_id
        } else {
            id
        }
    });
    assert!(!store.is_orphan(root_id, "T/a.bin").unwrap());
    assert!(store.claimed_identities().unwrap().contains(&junk_id));
    let steps = delete(&store, "junk").unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].src.ends_with("junk/x.bin"));

    // The claimed file and its hard link, renumbered alike: neither row
    // holds the live numbers, but the two are still one file.
    let link = store.file(root_id, "links/a.bin").unwrap().unwrap();
    let stale = (link.dev.wrapping_add(1), link.ino.wrapping_add(1_000_000));
    restamp(&mut store, root_id, &rels, |rel, id| {
        if rel == "junk/x.bin" {
            id
        } else {
            stale
        }
    });
    assert!(store.claimed_identities().unwrap().contains(&stale));
    let aliased = delete(&store, "links").unwrap_err();
    assert!(aliased.contains("1 are the same file"), "{aliased}");
}

/// An orphan's own indexed identity can be stale while the claimed file it
/// is a hard link to is indexed as it is now: the delete step finds the
/// claimed file through the orphan's live identity and refuses it, so the
/// planner leaves it out as the claimed file rather than emitting a step
/// that stops the plan.
#[test]
fn a_hard_link_with_a_stale_row_is_left_out_of_a_delete_plan() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "T/a.bin", 64);
    write_file(root, "junk/x.bin", 9);
    std::fs::create_dir_all(root.join("links")).unwrap();
    std::fs::hard_link(root.join("T/a.bin"), root.join("links/a.bin")).unwrap();
    let rels = ["T/a.bin", "junk/x.bin", "links/a.bin"];

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "t1", "T", None, &[("T/a.bin", 64)]);
    torrentd_pool::match_all(&mut store).unwrap();

    // Only the hard link's row keeps numbers from before a reboot; the
    // claimed file's row holds the live ones.
    let link = store.file(root_id, "links/a.bin").unwrap().unwrap();
    let live = (link.dev, link.ino);
    let stale = (link.dev.wrapping_add(1), link.ino.wrapping_add(1_000_000));
    restamp(&mut store, root_id, &rels, |rel, id| {
        if rel == "links/a.bin" {
            stale
        } else {
            id
        }
    });
    let claimed = store.claimed_identities().unwrap();
    assert!(claimed.contains(&live) && !claimed.contains(&stale));

    let steps = build_plan(
        &store,
        &PlanSpec::DeleteOrphans {
            root_id,
            prefix: String::new(),
        },
        root_id,
        root,
    )
    .unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].src.ends_with("junk/x.bin"), "{steps:?}");
    let aliased = build_plan(
        &store,
        &PlanSpec::DeleteOrphans {
            root_id,
            prefix: "links".into(),
        },
        root_id,
        root,
    )
    .unwrap_err();
    assert!(aliased.contains("1 are the same file"), "{aliased}");
}

/// An orphan gone from disk since the scan cannot be stat'd, so the planner
/// cannot tell whether it is a claimed file's twin from its live identity.
/// It is one exactly when its indexed identity is a claimed one: a gone hard
/// link to a claimed file is left out, and a gone unrelated file is planned.
#[test]
fn an_orphan_gone_since_the_scan_is_a_twin_only_by_a_claimed_indexed_identity() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_file(root, "T/a.bin", 64);
    write_file(root, "junk/x.bin", 9);
    std::fs::create_dir_all(root.join("links")).unwrap();
    std::fs::hard_link(root.join("T/a.bin"), root.join("links/a.bin")).unwrap();

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_torrent(&mut store, "t1", "T", None, &[("T/a.bin", 64)]);
    torrentd_pool::match_all(&mut store).unwrap();
    let claimed = store.claimed_identities().unwrap();
    let link = store.file(root_id, "links/a.bin").unwrap().unwrap();
    let junk = store.file(root_id, "junk/x.bin").unwrap().unwrap();
    assert!(claimed.contains(&(link.dev, link.ino)));
    assert!(!claimed.contains(&(junk.dev, junk.ino)));

    std::fs::remove_file(root.join("links/a.bin")).unwrap();
    std::fs::remove_file(root.join("junk/x.bin")).unwrap();

    let delete = |prefix: &str| {
        build_plan(
            &store,
            &PlanSpec::DeleteOrphans {
                root_id,
                prefix: prefix.into(),
            },
            root_id,
            root,
        )
    };
    let steps = delete("").unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].src.ends_with("junk/x.bin"), "{steps:?}");
    let aliased = delete("links").unwrap_err();
    assert!(aliased.contains("1 are the same file"), "{aliased}");
}

/// A hybrid torrent's key and the v2 hash beside it, as the library records
/// them.
fn add_hybrid(store: &mut PoolStore, v1: &str, v2: &str, files: &[(&str, u64)]) {
    add_torrent(store, v1, "T", None, files);
    let mut t = store.torrent(v1).unwrap().unwrap();
    t.infohash_v2 = Some(v2.to_owned());
    store.upsert_torrent(&t, 0).unwrap();
}

/// A torrent's part file beside its payload moves with it, under either
/// name, but not another torrent's, nor one below the save path, where
/// libtorrent never looks for it.
#[test]
fn a_relocate_takes_the_torrents_own_part_file_and_no_other() {
    let (v1, v2) = ("ab".repeat(20), "cd".repeat(32));
    let other = format!("seed/.{}.parts", "ef".repeat(20));
    let cases = [
        (format!("seed/.{v1}.parts"), true),
        (format!("seed/.{}.parts", &v2[..40]), true),
        (other, false),
        (format!("seed/T/.{v1}.parts"), false),
    ];
    for (rel, moves) in cases {
        for indexed in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            write_file(root, "seed/T/a.bin", 128);
            if indexed {
                write_file(root, &rel, 10);
            }
            let mut store = PoolStore::open_in_memory().unwrap();
            let root_id = store.upsert_root(root).unwrap();
            torrentd_pool::scan_root(&mut store, root).unwrap();
            add_hybrid(&mut store, &v1, &v2, &[("T/a.bin", 128)]);
            torrentd_pool::match_all(&mut store).unwrap();
            // Seen by the walk of the disk alone.
            write_file(root, &rel, 10);
            let spec = PlanSpec::Relocate {
                infohash: v1.clone(),
                dest_root_id: root_id,
                dest_rel: "new".into(),
            };
            let plan = build_plan(&store, &spec, root_id, root);
            assert_eq!(plan.is_ok(), moves, "{rel} indexed={indexed}: {plan:?}");

            // One already at the destination is never moved onto.
            if moves {
                let name = rel.strip_prefix("seed/").unwrap();
                write_file(root, &format!("new/{name}"), 3);
                let why = build_plan(&store, &spec, root_id, root).unwrap_err();
                assert_eq!(why, format!("destination already contains {name}"));
            }
        }
    }
}

/// The pieces of a torrent's unwanted files live in libtorrent's part file,
/// which no file list names. Under any directory, a library torrent's is
/// never an orphan; one named after no library torrent is.
#[test]
fn a_library_torrents_part_file_is_never_an_orphan() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (v1, v2) = ("ab".repeat(20), "cd".repeat(32));
    let missing = "12".repeat(20);
    let owned = [
        format!(".{v1}.parts"),
        format!("old/.{}.parts", &v2[..40]),
        format!("old/.{missing}.parts"),
    ];
    let strangers = [
        format!("old/.{}.parts", "ef".repeat(20)),
        format!("old/.{v1}.parts.bak"),
        format!("old/x.{v1}.parts"),
    ];
    write_file(root, "T/a.bin", 128);
    for rel in owned.iter().chain(&strangers) {
        write_file(root, rel, 10);
    }

    let mut store = PoolStore::open_in_memory().unwrap();
    let root_id = store.upsert_root(root).unwrap();
    torrentd_pool::scan_root(&mut store, root).unwrap();
    add_hybrid(&mut store, &v1, &v2, &[("T/a.bin", 128)]);
    add_torrent(&mut store, &missing, "M", None, &[("M/m.bin", 999)]);
    torrentd_pool::match_all(&mut store).unwrap();
    assert_eq!(state_of(&store, &missing), AdoptionState::Missing);

    let mut want: Vec<String> = strangers.to_vec();
    want.sort();
    assert_eq!(store.orphan_files(root_id, "").unwrap(), want);
    for rel in &owned {
        assert!(!store.is_orphan(root_id, rel).unwrap(), "{rel}");
    }
    for rel in &strangers {
        assert!(store.is_orphan(root_id, rel).unwrap(), "{rel}");
    }
    let rollup = store.rollup(root_id, "").unwrap();
    assert_eq!((rollup.files_orphan, rollup.bytes_orphan), (3, 30));
    let listed: Vec<String> = store
        .children_page(root_id, "old", None, 10, true)
        .unwrap()
        .into_iter()
        .map(|(rel, _)| rel)
        .collect();
    assert_eq!(listed, want);

    let spec = PlanSpec::DeleteOrphans {
        root_id,
        prefix: String::new(),
    };
    let steps = build_plan(&store, &spec, root_id, root).unwrap();
    let srcs: Vec<PathBuf> = steps.into_iter().map(|s| s.src.into()).collect();
    let want: Vec<PathBuf> = want.iter().map(|rel| root.join(rel)).collect();
    assert_eq!(srcs, want);
}
