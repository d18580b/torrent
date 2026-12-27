//! Downloads in progress: no operation places, adopts, moves, deletes or
//! faults one, nor any torrent one of whose files it is writing.

use std::collections::HashSet;

use torrentd_pool::adopt;
use torrentd_pool::plan;

use super::*;

/// A pool at `root` beside a directory outside it that a download `dd` writes
/// `film.bin` in, at its full size: what libtorrent leaves after one write.
struct Beside {
    dir: tempfile::TempDir,
    root: PathBuf,
    root_id: i64,
    store: PoolStore,
    downloads: InProgress,
}

impl Beside {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pool");
        std::fs::create_dir_all(&root).unwrap();
        write_file(dir.path(), "downloads/film.bin", 4096);
        let store = PoolStore::open_in_memory().unwrap();
        let root_id = store.upsert_root(&root).unwrap();
        let mut downloads = InProgress::none();
        downloads.add_file("dd", &dir.path().join("downloads/film.bin"));
        Self {
            dir,
            root,
            root_id,
            store,
            downloads,
        }
    }

    /// Hard-link the file being written to `rel` under the root.
    fn link(&self, rel: &str) {
        let to = self.root.join(rel);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::hard_link(self.dir.path().join("downloads/film.bin"), to).unwrap();
    }

    fn scan(&mut self) {
        torrentd_pool::scan_root(&mut self.store, &self.root).unwrap();
    }

    fn plan_of(&self, ih: &str, downloads: &InProgress) -> AdoptPlan {
        adopt::plan_beside(&self.store, ih, downloads, |_| Some(self.root.clone())).unwrap()
    }

    fn mutation(&self, spec: &PlanSpec, downloads: &InProgress) -> Result<Vec<String>, String> {
        plan::prepare(&self.store, spec, downloads, |_| Some(self.root.clone()))
            .unwrap()
            .and_then(|p| p.finish(&self.store, downloads).unwrap())
            .map(|steps| steps.into_iter().map(|s| s.src).collect())
            .map_err(|e| e.0)
    }

    fn relocate(&self, ih: &str) -> PlanSpec {
        PlanSpec::Relocate {
            infohash: ih.into(),
            dest_root_id: self.root_id,
            dest_rel: "new".into(),
        }
    }

    fn orphans(&self) -> PlanSpec {
        PlanSpec::DeleteOrphans {
            root_id: self.root_id,
            prefix: String::new(),
        }
    }
}

fn refused(plan: AdoptPlan) -> &'static str {
    match plan {
        AdoptPlan::Refuse { reason } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The library holds the `.torrent` of a torrent being downloaded, and a full
/// copy of its payload is under a root: the download is still not placed, and
/// the copy is not taken for an orphan nobody wants.
#[test]
fn a_download_in_the_library_is_not_matched_adopted_moved_or_drifted() {
    let mut b = Beside::new();
    write_file(&b.root, "A/film.bin", 4096);
    b.scan();
    add_torrent(&mut b.store, "dd", "A", None, &[("A/film.bin", 4096)]);
    // Matched before the download began, so every later state has a base.
    torrentd_pool::match_all(&mut b.store).unwrap();
    assert_eq!(state_of(&b.store, "dd"), AdoptionState::Matched);

    assert_eq!(
        refused(b.plan_of("dd", &b.downloads)),
        adopt::refusal::DOWNLOADING
    );
    let why = b.mutation(&b.relocate("dd"), &b.downloads).unwrap_err();
    assert!(why.contains("still downloading"), "{why}");
    std::fs::write(b.root.join("A/film.bin"), b"changed").unwrap();
    let root = b.root.clone();
    let report =
        torrentd_pool::drift::detect_beside(&mut b.store, &b.downloads, |_| Some(root.clone()))
            .unwrap();
    assert!(report.drifted.is_empty(), "{report:?}");

    write_file(&b.root, "A/film.bin", 4096);
    b.scan();
    let stats = torrentd_pool::match_all_beside(&mut b.store, &b.downloads).unwrap();
    assert_eq!((stats.matched, stats.missing), (0, 1));
    assert_eq!(state_of(&b.store, "dd"), AdoptionState::Missing);
    assert!(b.store.claims_of("dd").unwrap().is_empty());
    assert!(b.mutation(&b.orphans(), &b.downloads).is_err());

    // Completed: the next scan matches it.
    torrentd_pool::match_all(&mut b.store).unwrap();
    assert_eq!(state_of(&b.store, "dd"), AdoptionState::Matched);
}

/// A cross-seed over a hard link of a file being written: its size is right
/// and its bytes are not there.
#[test]
fn a_cross_seed_over_a_hard_link_of_a_downloads_file_is_refused() {
    let mut b = Beside::new();
    b.link("X/film.bin");
    b.scan();
    add_torrent(&mut b.store, "cc", "X", None, &[("X/film.bin", 4096)]);
    // By size alone it reads as complete, as it did to a scan from before the
    // download began.
    torrentd_pool::match_all(&mut b.store).unwrap();
    assert_eq!(state_of(&b.store, "cc"), AdoptionState::Matched);
    assert_eq!(
        refused(b.plan_of("cc", &b.downloads)),
        adopt::refusal::FILES_DOWNLOADING
    );
    let why = b.mutation(&b.relocate("cc"), &b.downloads).unwrap_err();
    assert!(why.contains("X/film.bin") && why.contains("dd"), "{why}");

    let stats = torrentd_pool::match_all_beside(&mut b.store, &b.downloads).unwrap();
    assert_eq!((stats.matched, stats.missing), (0, 1));
    assert_eq!(state_of(&b.store, "cc"), AdoptionState::Missing);
    assert!(b.store.claims_of("cc").unwrap().is_empty());
    assert_eq!(
        refused(b.plan_of("cc", &b.downloads)),
        adopt::refusal::FILES_DOWNLOADING
    );
    let preview = adopt::preview_beside(&b.store, b.root_id, "", &b.downloads, |_| {
        Some(b.root.clone())
    })
    .unwrap();
    assert!(
        preview.fast_path.is_empty() && preview.verify.is_empty(),
        "{preview:?}"
    );

    // Completed, and scanned again: an ordinary match.
    torrentd_pool::match_all(&mut b.store).unwrap();
    assert!(!b.plan_of("cc", &InProgress::none()).is_refusal());
}

/// A torrent with a file of its own beside a linked one is `partial`, and its
/// note says what is writing the rest.
#[test]
fn a_torrent_with_one_file_being_written_is_partial() {
    let mut b = Beside::new();
    b.link("X/film.bin");
    write_file(&b.root, "X/own.bin", 10);
    b.scan();
    let files = [("X/film.bin", 4096), ("X/own.bin", 10)];
    add_torrent(&mut b.store, "cc", "X", None, &files);
    torrentd_pool::match_all_beside(&mut b.store, &b.downloads).unwrap();
    assert_eq!(state_of(&b.store, "cc"), AdoptionState::Partial);
    assert_eq!(
        b.store.claims_of("cc").unwrap(),
        [(b.root_id, "X/own.bin".to_owned())]
    );
    assert_eq!(
        refused(b.plan_of("cc", &b.downloads)),
        adopt::refusal::FILES_DOWNLOADING
    );
}

/// The download is in no library, so its file under the root is claimed by
/// nothing. It is still not an orphan.
#[test]
fn a_delete_plan_leaves_out_a_file_being_written() {
    let mut b = Beside::new();
    b.link("junk/film.bin");
    b.scan();
    let why = b.mutation(&b.orphans(), &b.downloads).unwrap_err();
    assert!(
        why.contains("1 the same as one a download in progress is writing"),
        "{why}"
    );
    write_file(&b.root, "junk/old.bin", 5);
    b.scan();
    assert_eq!(
        b.mutation(&b.orphans(), &b.downloads).unwrap(),
        [b.root.join("junk/old.bin").to_string_lossy()]
    );
}

/// The download writes a file an earlier scan matched: its changes are not
/// drift, and an adoption is told the file was not vouched for.
#[test]
fn a_file_changed_by_a_download_is_unchecked_not_drifted() {
    let mut b = Beside::new();
    b.link("X/film.bin");
    b.scan();
    add_torrent(&mut b.store, "cc", "X", None, &[("X/film.bin", 4096)]);
    torrentd_pool::match_all(&mut b.store).unwrap();
    std::fs::write(b.root.join("X/film.bin"), vec![b'y'; 4000]).unwrap();
    let root = b.root.clone();
    let mut detect = |downloads: &InProgress| {
        torrentd_pool::drift::detect_beside(&mut b.store, downloads, |_| Some(root.clone()))
            .unwrap()
    };
    let report = detect(&b.downloads);
    assert!(report.drifted.is_empty(), "{report:?}");
    assert_eq!(report.unchecked, ["cc"]);
    assert_eq!(report.downloads_unknown, None);

    // Nor where the file may be one: which a download writes is not all known.
    let mut unknown = InProgress::none();
    unknown.set_unknown("its disk is missing".into());
    let report = detect(&unknown);
    assert!(report.drifted.is_empty(), "{report:?}");
    assert_eq!((report.files_changed, report.unchecked.len()), (0, 1));
    assert_eq!(
        report.downloads_unknown.as_deref(),
        Some("its disk is missing")
    );

    assert_eq!(detect(&InProgress::none()).drifted, ["cc"]);
}

/// A file not known to be a download's still vouches for itself unchanged, and
/// one that is gone is drift: no download is writing it.
#[test]
fn unknown_downloads_leave_an_unchanged_or_missing_file_judged() {
    let mut b = Beside::new();
    write_file(&b.root, "A/a.bin", 10);
    write_file(&b.root, "B/b.bin", 20);
    b.scan();
    add_torrent(&mut b.store, "aa", "A", None, &[("A/a.bin", 10)]);
    add_torrent(&mut b.store, "bb", "B", None, &[("B/b.bin", 20)]);
    torrentd_pool::match_all(&mut b.store).unwrap();
    std::fs::remove_file(b.root.join("B/b.bin")).unwrap();
    b.downloads.set_unknown("its disk is missing".into());
    let root = b.root.clone();
    let report =
        torrentd_pool::drift::detect_beside(&mut b.store, &b.downloads, |_| Some(root.clone()))
            .unwrap();
    assert_eq!(report.drifted, ["bb"]);
    assert!(report.unchecked.is_empty(), "{report:?}");
}

/// Where what a download writes cannot be told, nothing can be shown not to be
/// it: no adoption and no plan.
#[test]
fn unknown_downloads_refuse_every_adoption_and_plan() {
    let mut b = Beside::new();
    write_file(&b.root, "old/T/a.bin", 64);
    write_file(&b.root, "junk/old.bin", 5);
    b.scan();
    add_torrent(&mut b.store, "aa", "T", None, &[("T/a.bin", 64)]);
    torrentd_pool::match_all(&mut b.store).unwrap();
    assert!(!b.plan_of("aa", &b.downloads).is_refusal());
    assert!(b.mutation(&b.relocate("aa"), &b.downloads).is_ok());
    assert!(b.mutation(&b.orphans(), &b.downloads).is_ok());

    b.downloads.set_unknown("its disk is missing".into());
    assert_eq!(
        refused(b.plan_of("aa", &b.downloads)),
        adopt::refusal::DOWNLOADS_UNKNOWN
    );
    for spec in [b.relocate("aa"), b.orphans()] {
        let why = b.mutation(&spec, &b.downloads).unwrap_err();
        assert!(why.contains("its disk is missing"), "{why}");
    }
}

mod properties {
    use proptest::prelude::*;

    use super::*;

    /// What is on disk for one file of a library torrent.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum OnDisk {
        Own,
        /// A hard link of the file the download is writing.
        Written,
        Absent,
    }

    fn torrents() -> impl Strategy<Value = Vec<(bool, Vec<OnDisk>)>> {
        let file = prop_oneof![
            4 => Just(OnDisk::Own),
            2 => Just(OnDisk::Written),
            1 => Just(OnDisk::Absent),
        ];
        // Whether the torrent is itself a download, and its files.
        let torrent = (prop::bool::weighted(0.2), prop::collection::vec(file, 1..4));
        prop::collection::vec(torrent, 1..5)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Whatever mix of own, linked and absent files the library's torrents
        /// have, and whether or not the index saw the downloads: no file being
        /// written is claimed, moved or deleted, no torrent over one and no
        /// download is adoptable or drifted, and every other complete torrent
        /// can still be adopted and moved.
        #[test]
        fn nothing_a_download_writes_is_ever_acted_on(torrents in torrents()) {
            let mut b = Beside::new();
            let mut written = HashSet::new();
            for (i, (_, files)) in torrents.iter().enumerate() {
                for (j, on_disk) in files.iter().enumerate() {
                    let rel = format!("at{i}/T{i}/f{j}.bin");
                    match on_disk {
                        OnDisk::Own => write_file(&b.root, &rel, 100 + 10 * i + j),
                        OnDisk::Written => {
                            b.link(&rel);
                            written.insert(rel);
                        }
                        OnDisk::Absent => {}
                    }
                }
            }
            write_file(&b.root, "junk/old.bin", 7);
            b.link("junk/film.bin");
            written.insert("junk/film.bin".to_owned());
            b.scan();
            for (i, (downloading, files)) in torrents.iter().enumerate() {
                let rows: Vec<(String, u64)> = files
                    .iter()
                    .enumerate()
                    .map(|(j, on_disk)| {
                        let own = (100 + 10 * i + j) as u64;
                        let size = if *on_disk == OnDisk::Written { 4096 } else { own };
                        (format!("T{i}/f{j}.bin"), size)
                    })
                    .collect();
                let rows: Vec<(&str, u64)> = rows.iter().map(|(p, s)| (p.as_str(), *s)).collect();
                let ih = format!("{i:02x}");
                add_torrent(&mut b.store, &ih, &format!("T{i}"), None, &rows);
                if *downloading {
                    b.downloads.add(&ih);
                }
            }

            for saw_downloads in [false, true] {
                if saw_downloads {
                    torrentd_pool::match_all_beside(&mut b.store, &b.downloads).unwrap();
                } else {
                    torrentd_pool::match_all(&mut b.store).unwrap();
                }
                for (i, (downloading, files)) in torrents.iter().enumerate() {
                    let ih = format!("{i:02x}");
                    let free = !downloading && files.iter().all(|f| *f == OnDisk::Own);
                    prop_assert_eq!(!b.plan_of(&ih, &b.downloads).is_refusal(), free);
                    let moved = b.mutation(&b.relocate(&ih), &b.downloads);
                    prop_assert_eq!(moved.is_ok(), free, "{:?}", moved);
                    if saw_downloads {
                        let claims = b.store.claims_of(&ih).unwrap();
                        prop_assert!(claims.iter().all(|(_, rel)| !written.contains(rel)));
                        prop_assert!(!downloading || claims.is_empty());
                        prop_assert_eq!(state_of(&b.store, &ih) == AdoptionState::Matched, free);
                    }
                }
                for src in b.mutation(&b.orphans(), &b.downloads).unwrap_or_default() {
                    let rel = Path::new(&src).strip_prefix(&b.root).unwrap();
                    prop_assert!(!written.contains(rel.to_str().unwrap()), "{}", src);
                }
                let root = b.root.clone();
                let report = torrentd_pool::drift::detect_beside(
                    &mut b.store,
                    &b.downloads,
                    |_| Some(root.clone()),
                )
                .unwrap();
                prop_assert!(report.drifted.is_empty(), "{:?}", report);
            }
        }
    }
}
