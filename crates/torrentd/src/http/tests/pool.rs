//! `pool`: the index, adoption, verification and mutation plans.

use std::path::Path;
use std::sync::Arc;

use kynos::http::StatusCode;
use serde_json::json;
use serde_json::Value;
use torrentd_pool::model::TorrentFileRow;
use torrentd_pool::AdoptionState;
use torrentd_pool::PoolFile;
use torrentd_pool::PoolTorrent;

use super::support::assert_problem;
use super::support::assert_scope_refused;
use super::support::errors_at;
use super::support::profile_status;
use super::support::Coverage;
use super::support::Harness;
use crate::config::Config;
use crate::pool_service::PoolService;
use crate::profile_registry::test_entry;
use crate::profile_registry::test_failed_profile;
use crate::profile_registry::ProfileEntry;
use crate::profile_registry::ProfileRegistry;
use crate::profile_registry::ProfileStatus;

mod delete;

/// Matched under `movies/`, claiming both files there.
///
/// The infohash of every [`metainfo`] torrent, whatever its announce URL, so
/// the resume data [`fastresume`] writes for one names the key it is filed
/// under: a fast-path adoption reads the key its session would give the
/// torrent before the add, and refuses one filed under another (issue #412).
/// It sorts before [`IH_B`] and [`IH_C`].
pub(super) const IH_A: &str = "161198fb49b44a081ed02da0b8f4f036e5cab471";
/// Partial, based under `movies/`, claiming nothing.
const IH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
/// The note the match left on [`IH_B`].
const IH_B_NOTE: &str = "0 of 1 files present";
/// In the library, never matched.
const IH_C: &str = "cccccccccccccccccccccccccccccccccccccccc";

fn service(dir: &Path, allow_mutations: bool) -> Arc<PoolService> {
    PoolService::open(&Config::minimal_for_tests(dir, allow_mutations))
        .unwrap()
        .expect("the fixture configures [pool]")
}

fn write(root: &Path, rel: &str, len: usize) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, vec![7u8; len]).unwrap();
}

fn torrent(dir: &Path, infohash: &str, total_size: u64, num_files: usize) -> PoolTorrent {
    PoolTorrent {
        infohash: infohash.to_owned(),
        infohash_v1: None,
        infohash_v2: None,
        name: format!("t-{}", &infohash[..4]),
        total_size,
        num_files,
        source_path: dir.join("library").join(format!("{infohash}.torrent")),
        fastresume_path: None,
        declared_save_path: None,
        category: None,
        tags: vec![],
        profile: None,
    }
}

fn file_row(infohash: &str, idx: i64, rel_path: &str, size: u64) -> TorrentFileRow {
    TorrentFileRow {
        infohash: infohash.to_owned(),
        idx,
        rel_path: rel_path.to_owned(),
        size,
        pieces_root: None,
        pad_file: false,
    }
}

/// A pool whose one root holds
///
/// ```text
/// junk/orphan.bin   16  unclaimed
/// movies/a.bin      64  claimed by IH_A (matched)
/// movies/b.bin      32  claimed by IH_A
/// top.bin            8  unclaimed
/// ```
///
/// with IH_B partial and IH_C unmatched in the library. Written straight into
/// the index: a scan would need real `.torrent` files, and would rebuild the
/// claims this lays down.
pub(super) fn fixture(dir: &Path, allow_mutations: bool) -> (Arc<PoolService>, i64) {
    let root = dir.join("pool");
    write(&root, "junk/orphan.bin", 16);
    write(&root, "movies/a.bin", 64);
    write(&root, "movies/b.bin", 32);
    write(&root, "top.bin", 8);
    let pool = service(dir, allow_mutations);
    pool.scan().unwrap();
    let root_id = pool.roots()[0].0;
    pool.with_store_mut(|st| {
        st.upsert_torrent(&torrent(dir, IH_A, 96, 2), 0).unwrap();
        st.upsert_torrent(&torrent(dir, IH_B, 10, 1), 0).unwrap();
        st.upsert_torrent(&torrent(dir, IH_C, 5, 1), 0).unwrap();
        st.replace_torrent_files(
            IH_A,
            &[
                file_row(IH_A, 0, "a.bin", 64),
                file_row(IH_A, 1, "b.bin", 32),
            ],
        )
        .unwrap();
        st.set_adoption(
            IH_A,
            AdoptionState::Matched,
            Some(root_id),
            Some("movies"),
            None,
            None,
            None,
        )
        .unwrap();
        st.set_adoption(
            IH_B,
            AdoptionState::Partial,
            Some(root_id),
            Some("movies"),
            None,
            None,
            Some(IH_B_NOTE),
        )
        .unwrap();
        st.replace_claims(
            IH_A,
            &[
                (root_id, "movies/a.bin".to_owned()),
                (root_id, "movies/b.bin".to_owned()),
            ],
        )
        .unwrap();
        // What the matcher ends with, since this stands in for it: the
        // materialised tree is read off the claim set.
        st.rebuild_all_rollups().unwrap();
    });
    (pool, root_id)
}

/// Profiles `p` (live), `down` (live, fenced) and `acct_b` (failed at boot).
pub(super) fn profiles(s: &mut crate::app_state::AppState) {
    let reg = Arc::new(
        ProfileRegistry::new(vec![
            test_entry("p", ProfileStatus::Active),
            test_entry("down", ProfileStatus::VpnDown),
        ])
        .with_failed(vec![test_failed_profile(
            "acct_b",
            "wg-acct_b did not come up within 30s",
        )]),
    );
    *s = crate::app_state::build_test_state_with_sessions(Some(reg), &["p", "down"]);
}

/// Every pool operation, with a path that exists in the fixture.
const OPERATIONS: &[(&str, &str)] = &[
    ("GET", "/v1/pool"),
    ("GET", "/v1/pool/roots/1/tree"),
    ("GET", "/v1/pool/roots/1/orphans"),
    ("GET", "/v1/pool/torrents"),
    ("POST", "/v1/pool/scan"),
    ("POST", "/v1/pool/drift-check"),
    ("POST", "/v1/pool/adoptions"),
    ("POST", "/v1/pool/verifications"),
    ("GET", "/v1/pool/plans"),
    ("POST", "/v1/pool/plans"),
    ("GET", "/v1/pool/plans/1"),
    ("GET", "/v1/pool/plans/1/steps"),
    ("DELETE", "/v1/pool/plans/1"),
    ("POST", "/v1/pool/plans/1/apply"),
];

/// The body-taking operations mounted without `REQUEST_DEADLINE`, whose body
/// read alone is bounded, by `BODY_DEADLINE`.
const UNTIMED: &[(&str, &str)] = &[
    ("POST", "/v1/pool/adoptions"),
    ("POST", "/v1/pool/plans"),
    ("POST", "/v1/pool/plans/1/apply"),
];

/// A well-formed body for each body-taking operation.
fn body_for(method: &str, path: &str) -> Option<Value> {
    match (method, path) {
        ("POST", "/v1/pool/adoptions") => Some(json!({
            "profile_id": "p",
            "dry_run": true,
            "selector": {"kind": "infohashes", "infohashes": [IH_A]},
        })),
        ("POST", "/v1/pool/verifications") => Some(json!({"infohashes": [IH_A]})),
        ("POST", "/v1/pool/plans") => Some(json!({
            "kind": "delete_orphans", "root_id": 1, "prefix": "junk",
        })),
        ("POST", "/v1/pool/plans/1/apply") => Some(json!({"confirm_token": null})),
        _ => None,
    }
}

/// Every declared response of the `pool` tag.
pub(crate) async fn scenarios(cov: &Arc<Coverage>) {
    reads(cov).await;
    adoption(cov).await;
    verification(cov).await;
    plans(cov).await;
    large_plan(cov).await;
    unconfigured_and_unauthorised(cov).await;
    internal_failures(cov).await;
    malformed_requests(cov).await;
    // The fault build's one operation has no tag of its own to run it.
}

#[tokio::test]
async fn pool_behaves_as_documented() {
    scenarios(&Coverage::new()).await;
}

fn items(v: &Value) -> Vec<Value> {
    v["items"].as_array().cloned().unwrap_or_default()
}

/// One string member of every item of a page.
fn field(page: &Value, key: &str) -> Vec<String> {
    items(page)
        .iter()
        .map(|e| e[key].as_str().unwrap().to_owned())
        .collect()
}

async fn reads(cov: &Arc<Coverage>) {
    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), false);
    let h = Harness::authed(cov, |s| s.pool = Some(pool));

    // The overview: one root, its accounting, and closed state counts.
    let resp = h.read("/v1/pool").await;
    resp.assert_status(StatusCode::OK);
    let o: Value = resp.json();
    assert_eq!(o["roots"][0]["root_id"], root_id);
    assert_eq!(o["roots"][0]["bytes_total"], 120, "the rollup is flattened");
    assert_eq!(o["roots"][0]["bytes_matched"], 96);
    assert_eq!(o["roots"][0]["bytes_orphan"], 24);
    assert_eq!(o["torrents"], 3);
    assert_eq!(o["files"], 4);
    assert_eq!(
        o["states"],
        json!({"missing": 0, "partial": 1, "matched": 1, "adopted": 0, "drifted": 0, "overlap": 0,
               "shared": 0})
    );
    assert_eq!(o["verify_queue_depth"], 0);

    // The tree, paged: directories first, then files, and a cursor that
    // resumes exactly after the last entry.
    let tree = format!("/v1/pool/roots/{root_id}/tree");
    let first: Value = h.read(&format!("{tree}?limit=2")).await.json();
    let names = field(&first, "name");
    assert_eq!(names, ["junk", "movies"]);
    let movies = &first["items"][1];
    assert_eq!(movies["is_dir"], true);
    assert_eq!(movies["path"], "movies");
    assert_eq!(movies["bytes_matched"], 96);
    assert_eq!(movies["states"], json!(["matched"]));
    let cursor = first["next_cursor"].as_str().expect("a file follows");
    let second: Value = h
        .read(&format!("{tree}?limit=2&cursor={cursor}"))
        .await
        .json();
    assert_eq!(items(&second).len(), 1);
    assert_eq!(second["items"][0]["path"], "top.bin");
    assert_eq!(second["items"][0]["is_dir"], false);
    // A file row carries its own accounting, not the empty rollup of a
    // directory by that name.
    assert_eq!(second["items"][0]["bytes_total"], 8);
    assert_eq!(second["items"][0]["bytes_orphan"], 8);
    assert_eq!(second["items"][0]["files_total"], 1);
    assert_eq!(second["next_cursor"], Value::Null);
    // Inside a directory, with slashes forgiven.
    let inside: Value = h.read(&format!("{tree}?path=/movies/")).await.json();
    let paths = field(&inside, "path");
    assert_eq!(paths, ["movies/a.bin", "movies/b.bin"]);
    // Paged inside it: the cursor is a child of this directory, and it
    // resumes after the first entry.
    let first: Value = h.read(&format!("{tree}?path=movies&limit=1")).await.json();
    assert_eq!(field(&first, "path"), ["movies/a.bin"]);
    let cursor = first["next_cursor"].as_str().unwrap().to_owned();
    let rest: Value = h
        .read(&format!("{tree}?path=movies&limit=1&cursor={cursor}"))
        .await
        .json();
    assert_eq!(field(&rest, "path"), ["movies/b.bin"]);
    assert_eq!(rest["next_cursor"], Value::Null);
    // The same cursor is refused on the root listing.
    let resp = h.read(&format!("{tree}?cursor={cursor}")).await;
    assert_problem(&resp, 400, "invalid-cursor");
    assert_eq!(inside["items"][0]["bytes_matched"], 64);
    assert_eq!(inside["items"][0]["bytes_orphan"], 0);
    assert_eq!(inside["items"][0]["states"], json!(["matched"]));

    // Orphans: only what holds unclaimed bytes, with no states.
    let orphans = format!("/v1/pool/roots/{root_id}/orphans");
    let o: Value = h.read(&orphans).await.json();
    let paths = field(&o, "path");
    assert_eq!(paths, ["junk", "top.bin"]);
    assert_eq!(o["items"][0]["states"], json!([]));
    let o: Value = h.read(&format!("{orphans}?limit=1")).await.json();
    let cursor = o["next_cursor"].as_str().unwrap();
    let o: Value = h
        .read(&format!("{orphans}?limit=1&cursor={cursor}"))
        .await
        .json();
    assert_eq!(o["items"][0]["path"], "top.bin");
    assert_eq!(o["next_cursor"], Value::Null);

    // An unknown root, a garbled cursor, a cursor from another listing and an
    // out-of-range limit.
    for listing in ["tree", "orphans"] {
        let resp = h.read(&format!("/v1/pool/roots/999/{listing}")).await;
        assert_problem(&resp, 404, "root-not-found");
        let resp = h
            .read(&format!("/v1/pool/roots/{root_id}/{listing}?cursor=!!"))
            .await;
        assert_problem(&resp, 400, "invalid-cursor");
        let foreign = crate::http::page::encode("pool-torrents", IH_A);
        let resp = h
            .read(&format!(
                "/v1/pool/roots/{root_id}/{listing}?cursor={foreign}"
            ))
            .await;
        assert_problem(&resp, 400, "invalid-cursor");
        // A cursor for this listing of another directory — including one
        // whose path would make its name a prefix of this one's — or of
        // another root, and a key no child of this directory could have.
        let name = format!(
            "pool-{}",
            if listing == "tree" { "tree" } else { "orphans" }
        );
        for (listing_name, key) in [
            (format!("{name}:{root_id}:5:a:dfo"), "da:dfo/x".to_owned()),
            (format!("{name}:{}:0:", root_id + 1), "dx".to_owned()),
            (format!("{name}:{root_id}:0:"), "zzz".to_owned()),
            (format!("{name}:{root_id}:0:"), "fa/b".to_owned()),
        ] {
            let cursor = crate::http::page::encode(&listing_name, &key);
            let resp = h
                .read(&format!(
                    "/v1/pool/roots/{root_id}/{listing}?cursor={cursor}"
                ))
                .await;
            assert_problem(&resp, 400, "invalid-cursor");
        }
        let resp = h
            .read(&format!("/v1/pool/roots/{root_id}/{listing}?limit=0"))
            .await;
        assert_problem(&resp, 422, "validation-failed");
        assert_eq!(errors_at(&resp)[0], "#/query/limit");
        // A root id that is not a number never reaches the handler.
        let resp = h.read(&format!("/v1/pool/roots/abc/{listing}")).await;
        assert_eq!(resp.status().as_u16(), 400);
    }

    // The library, in infohash order, filtered and paged.
    let all: Value = h.read("/v1/pool/torrents").await.json();
    let ihs = field(&all, "infohash");
    assert_eq!(ihs, [IH_A, IH_B, IH_C]);
    assert_eq!(all["items"][0]["state"], "matched");
    assert_eq!(all["items"][0]["base_rel"], "movies");
    assert_eq!(all["items"][0]["num_files"], 2);
    // The note the match left, and `null` where it left none.
    assert_eq!(all["items"][0]["note"], Value::Null);
    assert_eq!(all["items"][1]["note"], IH_B_NOTE);
    assert_eq!(all["items"][2]["note"], Value::Null);
    assert_eq!(all["items"][2]["state"], Value::Null);
    let matched: Value = h.read("/v1/pool/torrents?state=matched").await.json();
    assert_eq!(items(&matched).len(), 1);
    assert_eq!(matched["items"][0]["infohash"], IH_A);
    let page: Value = h.read("/v1/pool/torrents?limit=2").await.json();
    let cursor = page["next_cursor"].as_str().unwrap();
    let page: Value = h
        .read(&format!("/v1/pool/torrents?limit=2&cursor={cursor}"))
        .await
        .json();
    assert_eq!(page["items"][0]["infohash"], IH_C);
    assert_eq!(page["next_cursor"], Value::Null);
    let resp = h.read("/v1/pool/torrents?state=bogus").await;
    assert_eq!(
        resp.status().as_u16(),
        400,
        "the state filter is a closed enum"
    );
    let resp = h.read("/v1/pool/torrents?cursor=!!").await;
    assert_problem(&resp, 400, "invalid-cursor");
    let resp = h.read("/v1/pool/torrents?limit=1001").await;
    assert_problem(&resp, 422, "validation-failed");

    // A scan re-indexes and reports what it found. The library is empty on
    // disk, so the hand-written torrents are gone afterwards.
    let resp = h.write("POST", "/v1/pool/scan").await;
    resp.assert_status(StatusCode::OK);
    let summary: Value = resp.json();
    assert_eq!(summary["files"], 4);
    assert_eq!(summary["bytes"], 120);

    // A drift check with nothing matched finds nothing.
    let resp = h.write("POST", "/v1/pool/drift-check").await;
    resp.assert_status(StatusCode::OK);
    let report: Value = resp.json();
    assert_eq!(report["drifted"], json!([]));

    h.assert_conformance();
}

#[tokio::test]
async fn a_drift_check_marks_a_torrent_whose_payload_vanished() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));
    std::fs::remove_file(dir.path().join("pool/movies/b.bin")).unwrap();
    let report: Value = h.write("POST", "/v1/pool/drift-check").await.json();
    assert_eq!(report["drifted"], json!([IH_A]));
    assert_eq!(report["files_vanished"], 1);
    let t: Value = h.read("/v1/pool/torrents?state=drifted").await.json();
    assert_eq!(t["items"][0]["infohash"], IH_A);
    // Nothing it could not see: the root read, and every file stated.
    assert_eq!(report["files_unreadable"], 0);
    assert_eq!(report["unreadable_roots"], json!([]));
    assert_eq!(report["unmounted_dirs"], json!([]));
    assert_eq!(report["unchecked"], json!([]));
}

#[tokio::test]
async fn a_drift_check_over_an_unmounted_root_reports_it_instead_of_no_drift() {
    // An unmounted mount point is an empty directory. Its files read as
    // not-found, which must surface as the root being unreadable, not as a
    // clean check, nor as every file vanished.
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let root = pool.roots()[0].1.clone();
    let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    let report: Value = h.write("POST", "/v1/pool/drift-check").await.json();
    assert_eq!(report["drifted"], json!([]));
    assert_eq!(report["files_vanished"], 0);
    assert_eq!(
        report["unreadable_roots"],
        json!([root.to_string_lossy()]),
        "{report}"
    );
    assert_eq!(report["unchecked"], json!([IH_A]));
    assert_eq!(report["unmounted_dirs"], json!([]));
}

#[tokio::test]
async fn a_scan_or_drift_check_holds_the_work_gate_after_its_request_is_gone() {
    // The teardown waits on the gate for the blocking task, not the request:
    // a drain that cut the request off, or a client that went away, used to
    // leave the task running while the sessions it works through closed.
    use std::time::Duration;

    for path in ["/v1/pool/scan", "/v1/pool/drift-check"] {
        let dir = tempfile::tempdir().unwrap();
        let (pool, _) = fixture(dir.path(), false);
        let held = Arc::clone(&pool);
        let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));

        // Block the task on the store, then abandon its request.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            held.with_store(|_| {
                locked_tx.send(()).unwrap();
                let _ = release_rx.recv();
            });
        });
        locked_rx.recv().unwrap();
        let abandoned =
            tokio::time::timeout(Duration::from_millis(300), h.write("POST", path)).await;
        assert!(abandoned.is_err(), "{path} finished with the store held");
        assert_eq!(
            h.state.work.in_flight(),
            1,
            "{path}'s blocking task no longer counts once its request is gone",
        );

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        assert!(
            h.state.work.wait_idle(Duration::from_secs(10)).await,
            "{path} released the gate when its task finished",
        );
    }
}

#[tokio::test]
async fn every_read_answers_while_a_scan_holds_the_writer() {
    // A scan holds the writer for its whole run — on a large pool, an hour.
    // Every read goes through the read connection, which sees the last
    // committed index meanwhile; before, each waited on the writer's mutex.
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), false);
    let held = Arc::clone(&pool);
    let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        held.with_store_mut(|st| {
            st.in_transaction(|_| {
                locked_tx.send(()).unwrap();
                let _ = release_rx.recv();
                Ok::<(), torrentd_pool::PoolError>(())
            })
        })
        .unwrap();
    });
    locked_rx.recv().unwrap();

    for path in [
        "/v1/pool".to_owned(),
        "/v1/pool/torrents".to_owned(),
        "/v1/pool/torrents?state=matched".to_owned(),
        format!("/v1/pool/roots/{root_id}/tree"),
        format!("/v1/pool/roots/{root_id}/tree?path=movies"),
        format!("/v1/pool/roots/{root_id}/orphans"),
        "/v1/pool/plans".to_owned(),
    ] {
        let resp = tokio::time::timeout(Duration::from_secs(5), h.read(&path))
            .await
            .unwrap_or_else(|_| panic!("{path} waited on the writer"));
        assert_eq!(resp.status(), 200, "{path}");
    }
    let t: Value = h.read("/v1/pool/torrents?state=matched").await.json();
    assert_eq!(
        field(&t, "infohash"),
        [IH_A],
        "the committed index, in full"
    );

    release_tx.send(()).unwrap();
    holder.join().unwrap();
}

#[tokio::test]
async fn an_adoption_or_plan_waiting_on_a_scan_answers_with_its_outcome_past_the_deadline() {
    // Adopting and creating a plan wait on the writer, which a scan holds
    // for its whole run. Under `REQUEST_DEADLINE` either answered `408`
    // after 30 s and then ran to completion all the same, so the client
    // never saw the outcome and torrentctl offered the adoption again.
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), true);
    let held = Arc::clone(&pool);
    let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));
    let w = h.tokens.write.clone();

    for (path, body) in [
        (
            "/v1/pool/adoptions",
            adopt(
                "p",
                false,
                json!({"kind": "infohashes", "infohashes": [IH_A]}),
            ),
        ),
        (
            "/v1/pool/plans",
            Some(json!({"kind": "delete_orphans", "root_id": root_id, "prefix": "junk"})),
        ),
    ] {
        // A scan in progress.
        let held = Arc::clone(&held);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            held.with_store_mut(|st| {
                st.in_transaction(|_| {
                    locked_tx.send(()).unwrap();
                    let _ = release_rx.recv();
                    Ok::<(), torrentd_pool::PoolError>(())
                })
            })
            .unwrap();
        });
        locked_rx.recv().unwrap();

        // Run the clock past the deadline while the request waits on the
        // writer, then let the scan finish.
        tokio::time::pause();
        let (resp, ()) = tokio::join!(h.send("POST", path, Some(&w), body), async {
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(crate::http::v1::REQUEST_DEADLINE + Duration::from_secs(1)).await;
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            release_tx.send(()).unwrap();
        });
        tokio::time::resume();
        holder.join().unwrap();

        assert!(
            resp.status().is_success(),
            "{path}: answered {} once the scan finished",
            resp.status()
        );
    }
    let a = libtorrent_safe::InfoHash::from_hex(IH_A).unwrap();
    assert_eq!(
        h.state.registry.lookup(&a),
        Some(torrentd_engine::ProfileId::new("p")),
        "adopted, and said so",
    );
}

#[tokio::test]
async fn a_token_read_before_a_scan_does_not_apply_after_it() {
    // The plan reads come from the read connection, which shows the index
    // as it was before a running scan. A confirm token taken from that view
    // binds the old generation; once the scan commits it must no longer
    // apply, or the plan deletes files the rescan may since have placed.
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), true);
    let held = Arc::clone(&pool);
    let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));
    let w = h.tokens.write.clone();
    let plan: Value = h
        .send(
            "POST",
            "/v1/pool/plans",
            Some(&w),
            Some(json!({"kind": "delete_orphans", "root_id": root_id, "prefix": "junk"})),
        )
        .await
        .json();
    let id = plan["id"].as_i64().unwrap();
    let token = plan["confirm_token"].as_str().unwrap().to_owned();

    // A scan in progress: the writer held, and the generation moved when it
    // commits.
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        held.with_store_mut(|st| {
            st.in_transaction(|st| {
                locked_tx.send(()).unwrap();
                let _ = release_rx.recv();
                torrentd_pool::match_all(st).map(|_| ())
            })
        })
        .unwrap();
    });
    locked_rx.recv().unwrap();

    // The token still reads as current while the scan runs.
    let during: Value = h.read(&format!("/v1/pool/plans/{id}")).await.json();
    assert_eq!(during["confirm_token"], token.as_str());

    let apply = format!("/v1/pool/plans/{id}/apply");
    let (resp, ()) = tokio::join!(
        h.send(
            "POST",
            &apply,
            Some(&w),
            Some(json!({"confirm_token": token})),
        ),
        async {
            // Let the apply read the plan from the pre-scan snapshot first.
            tokio::time::sleep(Duration::from_millis(200)).await;
            release_tx.send(()).unwrap();
        },
    );
    holder.join().unwrap();
    assert_problem(&resp, 422, "confirm-token-mismatch");
    assert!(dir.path().join("pool/junk/orphan.bin").exists());

    // The plan re-read against the rescanned index carries a token that
    // applies.
    let after: Value = h.read(&format!("/v1/pool/plans/{id}")).await.json();
    assert_ne!(after["confirm_token"], token.as_str());
    let resp = h
        .send(
            "POST",
            &apply,
            Some(&w),
            Some(json!({"confirm_token": after["confirm_token"]})),
        )
        .await;
    resp.assert_status(StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_store_call_waiting_on_the_writer_does_not_take_a_runtime_worker() {
    // Handlers outside the pool module, and the verify queue, still call the
    // writer from async code. Waiting there for a scan used to hold a worker
    // thread for the scan's whole run; with one worker, that was every task.
    use std::time::Duration;

    // The holder lets go on its own after `HOLD`, so a stalled runtime shows
    // up as a late answer rather than a test that never ends: with the one
    // worker blocked, not even a timer would fire.
    const HOLD: Duration = Duration::from_secs(5);
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let held = Arc::clone(&pool);
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        held.with_store(|_| {
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(HOLD);
        });
    });
    locked_rx.recv().unwrap();

    let waiter = tokio::spawn(async move { pool.with_store(|st| st.torrent_count().unwrap()) });
    // Let the waiter take the one worker, then ask that worker for something
    // else.
    std::thread::sleep(Duration::from_millis(100));
    let asked = std::time::Instant::now();
    assert_eq!(tokio::spawn(async { 7 }).await.unwrap(), 7);
    assert!(
        asked.elapsed() < HOLD / 2,
        "the runtime stalled behind a store call for {:?}",
        asked.elapsed(),
    );

    let _ = release_tx.send(());
    assert_eq!(waiter.await.unwrap(), 3);
    holder.join().unwrap();
}

pub(super) fn adopt(profile_id: &str, dry_run: bool, selector: Value) -> Option<Value> {
    Some(json!({"profile_id": profile_id, "dry_run": dry_run, "selector": selector}))
}

async fn adoption(cov: &Arc<Coverage>) {
    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), false);
    let h = Harness::authed(cov, |s| {
        profiles(s);
        s.pool = Some(pool);
    });
    let w = h.tokens.write.clone();
    let post = |body| h.send("POST", "/v1/pool/adoptions", Some(&w), body);

    // A dry run over the subtree: what would be verified, what is refused and
    // why, and nothing claimed.
    let resp = post(adopt(
        "p",
        true,
        json!({"kind": "subtree", "root_id": root_id, "path": ""}),
    ))
    .await;
    resp.assert_status(StatusCode::OK);
    let r: Value = resp.json();
    assert_eq!(r["dry_run"], true);
    assert_eq!(r["queued_for_verification"], json!([IH_A]));
    assert_eq!(r["verify_bytes"], 96);
    assert_eq!(r["refused"][0]["infohash"], IH_B);
    assert!(r["refused"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("incomplete"));
    assert_eq!(h.state.registry.len(), 0, "a dry run claims nothing");

    // By infohash, for real: the partial one is refused before the registry
    // is touched, the matched one is claimed for the profile and queued.
    let r: Value = post(adopt(
        "p",
        false,
        json!({"kind": "infohashes", "infohashes": [IH_B, IH_A]}),
    ))
    .await
    .json();
    assert_eq!(r["refused"][0]["infohash"], IH_B);
    assert_eq!(r["queued_for_verification"], json!([IH_A]));
    let a = libtorrent_safe::InfoHash::from_hex(IH_A).unwrap();
    assert_eq!(
        h.state.registry.lookup(&a),
        Some(torrentd_engine::ProfileId::new("p"))
    );
    // Adopting it again is refused by the registry, not by a session.
    let r: Value = post(adopt(
        "p",
        false,
        json!({"kind": "infohashes", "infohashes": [IH_A]}),
    ))
    .await
    .json();
    assert!(
        r["refused"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("already"),
        "{r}"
    );

    // Profiles: unknown, failed at boot (with the reason — the whole point),
    // and fenced.
    let resp = post(adopt(
        "nope",
        true,
        json!({"kind": "infohashes", "infohashes": [IH_A]}),
    ))
    .await;
    assert_problem(&resp, 404, "profile-not-found");
    let resp = post(adopt(
        "acct_b",
        true,
        json!({"kind": "infohashes", "infohashes": [IH_A]}),
    ))
    .await;
    assert_problem(&resp, 409, "profile-unavailable");
    assert_eq!(profile_status(&resp), "failed");
    assert!(
        resp.problem().detail.unwrap().contains("did not come up"),
        "{}",
        resp.text()
    );
    let resp = post(adopt(
        "down",
        true,
        json!({"kind": "infohashes", "infohashes": [IH_A]}),
    ))
    .await;
    assert_problem(&resp, 409, "profile-unavailable");
    assert_eq!(profile_status(&resp), "vpn_down");
    // And one the operator set offline, refused the same way and for the
    // same reason: nothing it claimed could seed.
    let set_p = |state| {
        h.state
            .profiles
            .change_states(
                |r| r.set(&torrentd_engine::ProfileId::new("p"), state),
                &torrentd_engine::NoopSink,
                &crate::profile_registry::NoTorrents,
            )
            .unwrap()
    };
    set_p(crate::profile_state::DesiredState::Offline);
    let claims = h.state.registry.len();
    let resp = post(adopt(
        "p",
        false,
        json!({"kind": "infohashes", "infohashes": [IH_C]}),
    ))
    .await;
    assert_problem(&resp, 409, "profile-unavailable");
    assert_eq!(profile_status(&resp), "offline");
    assert_eq!(h.state.registry.len(), claims, "nothing was claimed");
    set_p(crate::profile_state::DesiredState::Online);

    // An unknown root in the selector.
    let resp = post(adopt(
        "p",
        true,
        json!({"kind": "subtree", "root_id": 999, "path": ""}),
    ))
    .await;
    assert_problem(&resp, 404, "root-not-found");

    // The selector's bounds.
    let resp = post(adopt(
        "p",
        true,
        json!({"kind": "infohashes", "infohashes": []}),
    ))
    .await;
    assert_problem(&resp, 422, "validation-failed");
    assert_eq!(errors_at(&resp)[0], "/selector/infohashes");
    let many: Vec<String> = (0..1001).map(|i| format!("{i:040x}")).collect();
    let resp = post(adopt(
        "p",
        true,
        json!({"kind": "infohashes", "infohashes": many}),
    ))
    .await;
    assert_problem(&resp, 422, "validation-failed");

    // `profile_id` is required: a request without one does not parse. The
    // shipped web client once sent `{root_id, path}` and nothing else, and
    // every adopt it made was dead.
    let resp = post(Some(
        json!({"selector": {"kind": "subtree", "root_id": root_id, "path": ""}}),
    ))
    .await;
    assert_eq!(resp.status().as_u16(), 422);
    // The old either/or shape is gone.
    let resp = post(Some(
        json!({"profile_id": "p", "root_id": root_id, "path": ""}),
    ))
    .await;
    assert_eq!(resp.status().as_u16(), 422);
    let resp = post(adopt(
        "p",
        true,
        json!({"kind": "subtree", "root_id": root_id, "path": "", "x": 1}),
    ))
    .await;
    assert_eq!(resp.status().as_u16(), 422, "the selector is closed");

    h.assert_conformance();
}

#[tokio::test]
async fn adoption_ignores_allow_mutations() {
    // Adoption records an existing file's ownership; it is deliberately
    // outside the `allow_mutations` switch.
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    assert!(!pool.allow_mutations());
    let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));
    let resp = h
        .send(
            "POST",
            "/v1/pool/adoptions",
            Some(&h.tokens.write.clone()),
            adopt(
                "p",
                false,
                json!({"kind": "infohashes", "infohashes": [IH_A]}),
            ),
        )
        .await;
    resp.assert_status(StatusCode::OK);
    let r: Value = resp.json();
    assert_eq!(r["queued_for_verification"], json!([IH_A]));
}

/// Issue #703: under `BodySize::deadline` on the three untimed operations, a
/// read that failed part-way — a connection closed mid-message, a reset
/// stream, a `Content-Length` not met — is refused, not handed on as a whole
/// body. Every body here is complete JSON declared
/// one octet longer than what is sent, so a server that passed on what
/// arrived would parse it and run the operation.
#[tokio::test]
async fn an_untimed_operation_refuses_a_body_that_did_not_arrive_whole() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), true);
    let h = Harness::authed(&Coverage::new(), |s| {
        profiles(s);
        s.pool = Some(pool);
    });
    let w = h.tokens.write.clone();
    let short = |path: &str, body: &Value| {
        let body = serde_json::to_vec(body).unwrap();
        let declared = u64::try_from(body.len()).unwrap() + 1;
        h.client
            .post(path)
            .bearer(&w)
            .body("application/json", body)
            .content_length(declared)
            .send()
    };

    for (method, path) in UNTIMED {
        assert_eq!(*method, "POST");
        let resp = short(path, &body_for(method, path).unwrap()).await;
        assert_eq!(
            resp.status().as_u16(),
            400,
            "{method} {path}: {}",
            resp.text()
        );
        resp.assert_problem_type("about:blank");
        assert!(
            resp.problem().detail.unwrap().contains("1 octet(s) short"),
            "{method} {path}: {}",
            resp.text()
        );
    }

    // The adoption's handler never ran: nothing was claimed, where the same
    // body sent whole claims IH_A for the profile.
    let selector = json!({"kind": "infohashes", "infohashes": [IH_A]});
    let resp = short(
        "/v1/pool/adoptions",
        &adopt("p", false, selector.clone()).unwrap(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 400, "{}", resp.text());
    assert_eq!(
        h.state.registry.len(),
        0,
        "a refused adoption claims nothing"
    );
    let resp = h
        .send(
            "POST",
            "/v1/pool/adoptions",
            Some(&w),
            adopt("p", false, selector),
        )
        .await;
    resp.assert_status(StatusCode::OK);
    let a = libtorrent_safe::InfoHash::from_hex(IH_A).unwrap();
    assert_eq!(
        h.state.registry.lookup(&a),
        Some(torrentd_engine::ProfileId::new("p"))
    );
}

/// Issue #728: an adoption sent with a W3C `traceparent` runs in the
/// caller's trace all the way down: every log line it causes — on the
/// blocking pool, on the adopt workers, in the pool and the engine — carries
/// the caller's `trace_id`, and the response's `traceparent` names the same
/// trace and the request's own span.
#[tokio::test]
async fn an_adoption_runs_in_the_callers_trace_down_to_the_engine() {
    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const CALLER_SPAN: &str = "00f067aa0ba902b7";

    let log = crate::tracing_init::Buf::default();
    let (_reload, subscriber) =
        crate::tracing_init::for_tests(crate::config::LogLevel::Debug, log.clone());
    let _guard = torrentd_engine::testing::set_subscriber(subscriber);

    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));
    // The fixture's scan is a trace of its own (`pool.scan_root`), before
    // the request; only what the request logs is read below.
    let before = log.text().len();
    let resp = h
        .send_with(
            "POST",
            "/v1/pool/adoptions",
            Some(&h.tokens.write.clone()),
            adopt(
                "p",
                false,
                // Several targets, so they are adopted on worker threads.
                json!({"kind": "infohashes", "infohashes": [IH_C, IH_A, IH_B]}),
            ),
            &[("traceparent", &format!("00-{TRACE_ID}-{CALLER_SPAN}-01"))],
        )
        .await;
    resp.assert_status(StatusCode::OK);
    let request_id = resp
        .header("x-request-id")
        .expect("a request id")
        .to_owned();

    let returned = resp.header("traceparent").expect("a traceparent");
    let parts: Vec<&str> = returned.split('-').collect();
    assert_eq!(parts.len(), 4, "{returned}");
    assert_eq!(parts[0], "00", "{returned}");
    assert_eq!(parts[1], TRACE_ID, "the caller's trace: {returned}");
    assert_ne!(parts[2], CALLER_SPAN, "the request's own span: {returned}");

    let lines: Vec<Value> = log.text()[before..]
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // The lines inside the request: all of them but the observer's two,
    // which kynos emits outside every interceptor.
    let inside: Vec<&Value> = lines.iter().filter(|l| l["trace_id"].is_string()).collect();
    // Each carries the request's id as a key of its own, however deep the
    // span it was logged in: only the handler's line had it, under `span`.
    for line in &inside {
        assert_eq!(line["trace_id"], TRACE_ID, "{line}");
        assert_eq!(line["request_id"], request_id.as_str(), "{line}");
    }
    let targets: std::collections::BTreeSet<&str> =
        inside.iter().filter_map(|l| l["target"].as_str()).collect();
    // The handler's summary, written once the blocking pool hands back.
    assert!(
        inside
            .iter()
            .any(|l| l["message"] == "adopt" && l["target"] == "torrentd::http::pool"),
        "{targets:?}"
    );
    // Lines written below the handler, on the adopt workers.
    assert!(
        targets
            .iter()
            .any(|t| t.starts_with("torrentd_engine") || t.starts_with("torrentd_pool")),
        "no engine or pool line in the trace: {targets:?}\n{}",
        log.text()
    );
    // The request span itself: its id, route and principal.
    let handler = inside
        .iter()
        .find(|l| l["message"] == "adopt")
        .expect("the adopt line");
    assert_eq!(handler["span"]["name"], "request", "{handler}");
    assert_eq!(
        handler["span"]["request_id"],
        request_id.as_str(),
        "{handler}"
    );
    assert_eq!(handler["span"]["route"], "/v1/pool/adoptions", "{handler}");
    assert_eq!(handler["span"]["method"], "POST", "{handler}");
    assert_eq!(handler["span"]["principal"], "token", "{handler}");
    assert_eq!(handler["span"]["token_name"], "writer", "{handler}");
    assert!(
        !log.text().contains(&h.tokens.write),
        "the token itself is never logged"
    );
}

/// Issue #507: the targets of one request are adopted side by side, and the
/// response still lists each where it went in the order named. An infohash
/// named twice meets its first occurrence's claim exactly as one target at a
/// time did: refused by the registry, not raced for it.
#[tokio::test]
async fn a_parallel_adoption_answers_in_request_order_and_repeats_in_turn() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));
    let r: Value = h
        .send(
            "POST",
            "/v1/pool/adoptions",
            Some(&h.tokens.write.clone()),
            adopt(
                "p",
                false,
                json!({"kind": "infohashes", "infohashes": [IH_C, IH_A, IH_B, IH_A]}),
            ),
        )
        .await
        .json();
    assert_eq!(r["queued_for_verification"], json!([IH_A]), "{r}");
    assert_eq!(r["verify_bytes"], 96, "{r}");
    let refused: Vec<&str> = r["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["infohash"].as_str().unwrap())
        .collect();
    assert_eq!(refused, [IH_C, IH_B, IH_A], "{r}");
    assert_eq!(
        r["refused"][2]["reason"], "info-hash already loaded in profile p",
        "{r}"
    );
}

/// The drift check before an adopt leaves a torrent over an unmounted root
/// `matched`, since nothing it could see changed; adopting it anyway trusted
/// payload nobody looked at. Refused, dry run and adoption alike, and
/// nothing is claimed.
#[tokio::test]
async fn adoption_refuses_payload_the_drift_check_could_not_see() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    // Unmounted: an empty mount point where the root was.
    let root = dir.path().join("pool");
    std::fs::rename(&root, dir.path().join("away")).unwrap();
    std::fs::create_dir(&root).unwrap();
    let h = Harness::authed(&Coverage::new(), |s| {
        profiles(s);
        s.pool = Some(pool);
    });
    for dry_run in [true, false] {
        let resp = h
            .send(
                "POST",
                "/v1/pool/adoptions",
                Some(&h.tokens.write.clone()),
                adopt(
                    "p",
                    dry_run,
                    json!({"kind": "infohashes", "infohashes": [IH_A]}),
                ),
            )
            .await;
        resp.assert_status(StatusCode::OK);
        let r: Value = resp.json();
        assert_eq!(r["fast_path"], json!([]), "{r}");
        assert_eq!(r["queued_for_verification"], json!([]), "{r}");
        assert_eq!(r["refused"][0]["infohash"], IH_A, "{r}");
        assert!(
            r["refused"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("could not be checked"),
            "{r}"
        );
        // After each response, so a claim names the request that took it.
        let claims = h.state.registry.entries();
        assert!(
            claims.is_empty(),
            "nothing was claimed (dry_run: {dry_run}), yet {claims:?}: {r}"
        );
    }
}

/// A one-file `.torrent` announcing to `announce`.
fn metainfo(announce: &str) -> Vec<u8> {
    let mut t = format!(
        "d8:announce{}:{announce}4:infod6:lengthi1e4:name1:a12:piece lengthi16384e6:pieces20:",
        announce.len()
    )
    .into_bytes();
    t.extend_from_slice(&[0u8; 20]);
    t.extend_from_slice(b"ee");
    t
}

/// A complete torrent's `.fastresume` as libtorrent writes one, with a
/// `trackers` list naming `tracker` when given.
fn fastresume(torrent: &[u8], tracker: Option<&str>) -> Vec<u8> {
    let ih = libtorrent_safe::info_hash_from_torrent(torrent).unwrap();
    let mut r =
        b"d11:file-format22:libtorrent resume file12:file-versioni1e9:info-hash20:".to_vec();
    r.extend_from_slice(&ih.0);
    // Completion is the `pieces` bitfield with every piece had: `metainfo`
    // has one piece. `seed_mode 0`: libtorrent checked it (issue #652).
    r.extend_from_slice(b"6:pieces1:\x01");
    r.extend_from_slice(b"9:seed_modei0e");
    if let Some(url) = tracker {
        r.extend_from_slice(format!("8:trackersll{}:{url}ee", url.len()).as_bytes());
    }
    r.extend_from_slice(b"e");
    r
}

#[test]
fn ih_a_is_the_infohash_of_every_metainfo_torrent() {
    for announce in ["http://a.example/announce", "http://b.example/announce"] {
        assert_eq!(
            libtorrent_safe::info_hash_from_torrent(&metainfo(announce))
                .unwrap()
                .to_hex(),
            IH_A
        );
    }
}

/// Issue #412: resume data carrying an info dict of its own is keyed by it,
/// and libtorrent ignores the library's `.torrent` beside it. Where that key
/// is not the one the pool index records, the fast path does not add it, and
/// the `.torrent`, whose key is the index's, is verified instead.
#[tokio::test]
async fn resume_data_keyed_otherwise_than_the_index_is_verified_instead() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let index = Arc::clone(&pool);
    let library = dir.path().join("library");
    std::fs::create_dir_all(&library).unwrap();
    std::fs::write(
        library.join(format!("{IH_A}.torrent")),
        metainfo("http://tracker.example/announce"),
    )
    .unwrap();
    // Another torrent's info dict, and the hash it names.
    let info = b"d6:lengthi2e4:name1:b12:piece lengthi16384e6:pieces20:\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01e";
    let mut other = b"d4:info".to_vec();
    other.extend_from_slice(info);
    other.extend_from_slice(b"8:announce31:http://tracker.example/announcee");
    let other_ih = libtorrent_safe::info_hash_from_torrent(&other).unwrap();
    let mut r = b"d11:file-format22:libtorrent resume file12:file-versioni1e4:info".to_vec();
    r.extend_from_slice(info);
    r.extend_from_slice(b"9:info-hash20:");
    r.extend_from_slice(&other_ih.0);
    r.extend_from_slice(b"6:pieces1:\x019:seed_modei0e");
    r.extend_from_slice(b"8:trackersll31:http://tracker.example/announceeee");
    let read = libtorrent_safe::add_info_hashes(&torrentd_engine::AddParams::resume(r.clone()))
        .expect("the resume data reads");
    assert_eq!(
        (read.has_metadata, read.stable_key()),
        (true, Some(other_ih)),
        "the resume data is keyed by its own info dict"
    );
    let resume = library.join(format!("{IH_A}.fastresume"));
    std::fs::write(&resume, &r).unwrap();
    let mut row = torrent(dir.path(), IH_A, 96, 2);
    row.fastresume_path = Some(resume);
    index.with_store_mut(|st| st.upsert_torrent(&row, 0).unwrap());

    let engine = Arc::new(torrentd_engine::MockEngine::new());
    let h = Harness::authed(&Coverage::new(), |s| {
        let reg = Arc::new(ProfileRegistry::new(vec![test_entry(
            "p",
            ProfileStatus::Active,
        )]));
        *s = crate::app_state::build_test_state_with_sessions(Some(reg), &["p"]);
        s.source = Arc::new(torrentd_engine::ProfileSource::new(vec![(
            torrentd_engine::ProfileId::new("p"),
            engine.clone() as Arc<dyn torrentd_engine::TorrentEngine>,
        )]));
        s.pool = Some(pool);
    });
    let w = h.tokens.write.clone();
    for dry_run in [true, false] {
        let resp = h
            .send(
                "POST",
                "/v1/pool/adoptions",
                Some(&w),
                adopt(
                    "p",
                    dry_run,
                    json!({"kind": "infohashes", "infohashes": [IH_A]}),
                ),
            )
            .await;
        resp.assert_status(StatusCode::OK);
        let r = resp.json::<Value>();
        // Issue #454: reported where it went, not under the plan's fast
        // path, with its bytes counted as a verification's.
        assert_eq!(r["fast_path"], json!([]), "{r}");
        assert_eq!(r["queued_for_verification"], json!([IH_A]), "{r}");
        assert_eq!(r["verify_bytes"], json!(96), "{r}");
        let queue = index.verify_queue();
        let queued = queue.depth() + queue.in_flight();
        assert_eq!(queued, usize::from(!dry_run), "dry run {dry_run}: {r}");
    }
    assert!(
        !engine.calls().iter().any(|c| matches!(
            c,
            torrentd_engine::mock::RecordedCall::AddTorrent(
                torrentd_engine::mock::AddParamsSummary::Resume { .. }
            )
        )),
        "the resume data is not added: {:?}",
        engine.calls()
    );
}

/// Issue #72's adoption acceptance: a torrent adopted into a profile with
/// `allowed_tracker_domains` is held to it on both paths, through the
/// trackers libtorrent would announce to; and the pool index's own owner
/// refuses another profile.
#[tokio::test]
async fn adoption_holds_every_torrent_to_the_profiles_tracker_domains() {
    const ALLOWED: &str = "http://tracker.allowed.example/announce";
    const FOREIGN: &str = "http://tracker.foreign.example/announce";
    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), false);
    let index = Arc::clone(&pool);
    let library = dir.path().join("library");
    std::fs::create_dir_all(&library).unwrap();
    let source = library.join(format!("{IH_A}.torrent"));
    let h = Harness::authed(&Coverage::new(), |s| {
        let mut acct = test_entry("acct", ProfileStatus::Active).config;
        acct.allowed_tracker_domains = vec!["allowed.example".to_owned()];
        let reg = Arc::new(ProfileRegistry::new(vec![
            test_entry("p", ProfileStatus::Active),
            ProfileEntry::new(
                acct,
                Arc::new(torrentd_engine::MockEngine::new()),
                None,
                None,
                0,
            ),
        ]));
        *s = crate::app_state::build_test_state_with_sessions(Some(reg), &["p", "acct"]);
        s.pool = Some(pool);
    });
    let w = h.tokens.write.clone();
    let post = |dry_run, selector| {
        let w = w.clone();
        let h = &h;
        async move {
            let resp = h
                .send(
                    "POST",
                    "/v1/pool/adoptions",
                    Some(&w),
                    adopt("acct", dry_run, selector),
                )
                .await;
            resp.assert_status(StatusCode::OK);
            resp.json::<Value>()
        }
    };
    let subtree = json!({"kind": "subtree", "root_id": root_id, "path": ""});
    let just_a = json!({"kind": "infohashes", "infohashes": [IH_A]});
    let refused_for = |r: &Value, what: &str| {
        let refused = r["refused"].as_array().unwrap();
        assert!(
            refused
                .iter()
                .any(|t| t["infohash"] == IH_A && t["reason"].as_str().unwrap().contains(what)),
            "{IH_A} should be refused for {what:?}: {r}"
        );
        assert!(r["fast_path"].as_array().unwrap().is_empty(), "{r}");
        assert!(
            r["queued_for_verification"].as_array().unwrap().is_empty(),
            "{r}"
        );
    };

    // The verify path: a `.torrent` announcing outside the list is refused,
    // by a dry run as by the adoption, and nothing is claimed.
    std::fs::write(&source, metainfo(FOREIGN)).unwrap();
    refused_for(
        &post(true, subtree.clone()).await,
        "allowed_tracker_domains",
    );
    refused_for(
        &post(false, just_a.clone()).await,
        "allowed_tracker_domains",
    );
    assert_eq!(h.state.registry.len(), 0);
    // A `.torrent` whose trackers cannot be read is refused too, but it is
    // not an isolation refusal, so the count at the end leaves it out.
    std::fs::write(&source, b"not bencode").unwrap();
    refused_for(&post(false, just_a.clone()).await, "could not be read");
    assert_eq!(h.state.registry.len(), 0);
    std::fs::write(&source, metainfo(ALLOWED)).unwrap();
    let r = post(true, subtree.clone()).await;
    assert_eq!(r["queued_for_verification"], json!([IH_A]), "{r}");

    // The index's own owner: another profile's torrent is refused even with
    // no session holding it.
    index.with_store(|st| st.set_profile(IH_A, Some("p")).unwrap());
    refused_for(
        &post(false, just_a.clone()).await,
        "assigns this torrent to profile p",
    );
    assert_eq!(h.state.registry.len(), 0);
    index.with_store(|st| st.set_profile(IH_A, None).unwrap());

    // The fast path: resume data whose own tracker list names a foreign
    // tracker is refused behind an allowed `.torrent`, and does not fall back
    // to verifying it.
    let resume = library.join(format!("{IH_A}.fastresume"));
    let mut row = torrent(dir.path(), IH_A, 96, 2);
    row.fastresume_path = Some(resume.clone());
    index.with_store_mut(|st| st.upsert_torrent(&row, 0).unwrap());
    let allowed = metainfo(ALLOWED);
    std::fs::write(&resume, fastresume(&allowed, Some(FOREIGN))).unwrap();
    refused_for(&post(true, just_a.clone()).await, "allowed_tracker_domains");
    refused_for(
        &post(false, just_a.clone()).await,
        "allowed_tracker_domains",
    );
    assert_eq!(h.state.registry.len(), 0);

    // Without it, the `.torrent`'s allowed tracker is what is announced, and
    // the adoption goes through.
    std::fs::write(&resume, fastresume(&allowed, None)).unwrap();
    let r = post(false, just_a).await;
    assert_eq!(r["fast_path"], json!([IH_A]), "{r}");
    assert_eq!(
        h.state
            .registry
            .lookup(&libtorrent_safe::InfoHash::from_hex(IH_A).unwrap()),
        Some(torrentd_engine::ProfileId::new("acct"))
    );
    assert_eq!(
        index
            .with_store(|st| st.profile_of(IH_A).unwrap())
            .as_deref(),
        Some("acct")
    );
    // The three refusals by an adoption are counted with every add path's;
    // the dry runs, which change nothing, are not.
    let text = String::from_utf8(h.state.metrics.render()).unwrap();
    assert!(
        text.contains("profile_assignment_registry_errors_total{profile_id=\"acct\"} 3"),
        "{text}"
    );
}

/// Issue #115's acceptance: payload rewritten in place at the same size after
/// the scan is caught by the adopt itself, with no drift check run first. The
/// index's sizes still match, so without the adopt's own pass the previous
/// client's "complete" would seed bytes nobody verified.
#[tokio::test]
async fn an_adopt_checks_its_selection_for_drift_before_trusting_resume_data() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), false);
    let index = Arc::clone(&pool);
    let library = dir.path().join("library");
    std::fs::create_dir_all(&library).unwrap();
    let source = metainfo("http://tracker.example/announce");
    std::fs::write(library.join(format!("{IH_A}.torrent")), &source).unwrap();
    let resume = library.join(format!("{IH_A}.fastresume"));
    std::fs::write(&resume, fastresume(&source, None)).unwrap();
    let mut row = torrent(dir.path(), IH_A, 96, 2);
    row.fastresume_path = Some(resume);
    index.with_store_mut(|st| st.upsert_torrent(&row, 0).unwrap());

    let h = Harness::authed(&Coverage::new(), |s| s.pool = Some(pool));
    let w = h.tokens.write.clone();
    let post = |dry_run| {
        let w = w.clone();
        let h = &h;
        async move {
            let resp = h
                .send(
                    "POST",
                    "/v1/pool/adoptions",
                    Some(&w),
                    adopt(
                        "p",
                        dry_run,
                        json!({"kind": "subtree", "root_id": root_id, "path": "movies"}),
                    ),
                )
                .await;
            resp.assert_status(StatusCode::OK);
            resp.json::<Value>()
        }
    };

    // Untouched since the scan: the pass finds nothing, the fast path stands.
    let r = post(true).await;
    assert_eq!(r["fast_path"], json!([IH_A]), "{r}");
    assert_eq!(
        index.with_store(|st| st.adoption_state(IH_A).unwrap()),
        Some(AdoptionState::Matched)
    );

    // Re-encoded at the same size. The dry run already sees it: the pass
    // runs before its result is computed, and records what it found.
    std::thread::sleep(std::time::Duration::from_millis(10));
    write(&dir.path().join("pool"), "movies/a.bin", 64);
    let r = post(true).await;
    assert!(r["fast_path"].as_array().unwrap().is_empty(), "{r}");
    assert_eq!(r["queued_for_verification"], json!([IH_A]), "{r}");
    assert_eq!(
        index.with_store(|st| st.adoption_state(IH_A).unwrap()),
        Some(AdoptionState::Drifted)
    );
    assert_eq!(h.state.registry.len(), 0, "a dry run claims nothing");

    // And the adoption hashes it rather than seeding it on the old claim.
    let r = post(false).await;
    assert!(r["fast_path"].as_array().unwrap().is_empty(), "{r}");
    assert_eq!(r["queued_for_verification"], json!([IH_A]), "{r}");
}

/// Issue #111's acceptance: a torrent adopted into one profile, deleted
/// without its files, adopts into another. The delete used to leave the
/// index's `adopted` verdict behind, and adoption refuses `adopted` outright.
#[tokio::test]
async fn a_deleted_adoption_adopts_again_into_another_profile() {
    const TRACKER: &str = "http://tracker.example/announce";
    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), false);
    let index = Arc::clone(&pool);
    let library = dir.path().join("library");
    std::fs::create_dir_all(&library).unwrap();
    let source = metainfo(TRACKER);
    std::fs::write(library.join(format!("{IH_A}.torrent")), &source).unwrap();
    let resume = library.join(format!("{IH_A}.fastresume"));
    std::fs::write(&resume, fastresume(&source, None)).unwrap();
    let mut row = torrent(dir.path(), IH_A, 96, 2);
    row.fastresume_path = Some(resume);
    index.with_store_mut(|st| st.upsert_torrent(&row, 0).unwrap());
    let h = Harness::authed(&Coverage::new(), |s| {
        let reg = Arc::new(ProfileRegistry::new(vec![
            test_entry("p", ProfileStatus::Active),
            test_entry("q", ProfileStatus::Active),
        ]));
        *s = crate::app_state::build_test_state_with_sessions(Some(reg), &["p", "q"]);
        s.pool = Some(pool);
    });
    let w = h.tokens.write.clone();
    let just_a = json!({"kind": "infohashes", "infohashes": [IH_A]});
    let adopt_into = |profile: &'static str| {
        let (w, just_a, h) = (w.clone(), just_a.clone(), &h);
        async move {
            let resp = h
                .send(
                    "POST",
                    "/v1/pool/adoptions",
                    Some(&w),
                    adopt(profile, false, just_a),
                )
                .await;
            resp.assert_status(StatusCode::OK);
            resp.json::<Value>()
        }
    };
    let state = || index.with_store(|st| st.adoption_state(IH_A).unwrap());
    let owner = || index.with_store(|st| st.profile_of(IH_A).unwrap());

    let r = adopt_into("p").await;
    assert_eq!(r["fast_path"], json!([IH_A]), "{r}");
    assert_eq!(state(), Some(AdoptionState::Adopted));
    assert_eq!(owner().as_deref(), Some("p"));

    // The session reports it, as its add alert would.
    let hash = libtorrent_safe::InfoHash::from_hex(IH_A).unwrap();
    h.state.state.insert(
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
    h.write("DELETE", &format!("/v1/torrents/{IH_A}"))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert_eq!(state(), Some(AdoptionState::Matched));
    assert_eq!(owner(), None);
    assert_eq!(
        index.with_store(|st| st.adoption_base(IH_A).unwrap()),
        Some((root_id, "movies".to_owned())),
    );
    // And the session drops it, as its removal alert would.
    h.state
        .state
        .remove(&hash, &torrentd_engine::ProfileId::new("p"), None);

    let r = adopt_into("q").await;
    assert_eq!(r["fast_path"], json!([IH_A]), "{r}");
    assert_eq!(state(), Some(AdoptionState::Adopted));
    assert_eq!(owner().as_deref(), Some("q"));
    assert_eq!(
        h.state.registry.lookup(&hash),
        Some(torrentd_engine::ProfileId::new("q"))
    );
}

/// Issue #167, for adoption: an adoption into `p` whose lookup ran before a
/// concurrent add's claim into `p` was visible. The concurrent claim is
/// written through a second handle on the same database, which is what the
/// adoption's `assign` then finds.
///
/// The adoption used to take that claim as its own and hand the torrent to
/// the session, which refuses the duplicate. The fast path then falls back to
/// the verify queue, whose worker meets the same duplicate and releases the
/// claim as its own, so the torrent seeded in `p` with no owner and could be
/// adopted into `q`.
#[tokio::test]
async fn a_same_profile_adoption_that_loses_the_claim_race_is_refused_and_keeps_the_claim() {
    const TRACKER: &str = "http://tracker.example/announce";
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let index = Arc::clone(&pool);
    let library = dir.path().join("library");
    std::fs::create_dir_all(&library).unwrap();
    let source = metainfo(TRACKER);
    std::fs::write(library.join(format!("{IH_A}.torrent")), &source).unwrap();
    let resume = library.join(format!("{IH_A}.fastresume"));
    std::fs::write(&resume, fastresume(&source, None)).unwrap();
    let mut row = torrent(dir.path(), IH_A, 96, 2);
    row.fastresume_path = Some(resume);
    index.with_store_mut(|st| st.upsert_torrent(&row, 0).unwrap());
    let reg_path = dir.path().join("reg.db");
    let (p, q) = (
        Arc::new(torrentd_engine::MockEngine::new()),
        Arc::new(torrentd_engine::MockEngine::new()),
    );
    let h = Harness::authed(&Coverage::new(), |s| {
        let reg = Arc::new(ProfileRegistry::new(vec![
            test_entry("p", ProfileStatus::Active),
            test_entry("q", ProfileStatus::Active),
        ]));
        *s = crate::app_state::build_test_state_with_sessions(Some(reg), &["p", "q"]);
        s.source = Arc::new(torrentd_engine::ProfileSource::new(vec![
            (
                torrentd_engine::ProfileId::new("p"),
                p.clone() as Arc<dyn torrentd_engine::TorrentEngine>,
            ),
            (
                torrentd_engine::ProfileId::new("q"),
                q.clone() as Arc<dyn torrentd_engine::TorrentEngine>,
            ),
        ]));
        s.registry = Arc::new(crate::registry::AssignmentRegistry::new_empty(&reg_path));
        s.pool = Some(pool);
    });
    let hash = libtorrent_safe::InfoHash::from_hex(IH_A).unwrap();
    // The concurrent add's claim, and the duplicate the session would answer
    // the adoption with if it got that far.
    crate::registry::AssignmentRegistry::new_empty(&reg_path)
        .assign(hash, torrentd_engine::ProfileId::new("p"))
        .unwrap();
    p.inject_error(
        "add_torrent",
        torrentd_engine::EngineError::MockInjected {
            op: "add_torrent",
            message: "torrent already exists in session".into(),
        },
    );
    let w = h.tokens.write.clone();
    let just_a = json!({"kind": "infohashes", "infohashes": [IH_A]});
    let adopt_into = |profile: &'static str| {
        let (w, just_a, h) = (w.clone(), just_a.clone(), &h);
        async move {
            let resp = h
                .send(
                    "POST",
                    "/v1/pool/adoptions",
                    Some(&w),
                    adopt(profile, false, just_a),
                )
                .await;
            resp.assert_status(StatusCode::OK);
            resp.json::<Value>()
        }
    };

    for profile in ["p", "q"] {
        let r = adopt_into(profile).await;
        assert_eq!(r["fast_path"], json!([]), "into {profile}: {r}");
        assert_eq!(
            r["queued_for_verification"],
            json!([]),
            "into {profile}: {r}"
        );
        assert_eq!(
            r["refused"][0]["infohash"],
            json!(IH_A),
            "into {profile}: {r}"
        );
        assert_eq!(
            h.state.registry.lookup(&hash),
            Some(torrentd_engine::ProfileId::new("p")),
            "after adopting into {profile}",
        );
    }
    assert!(p.calls().is_empty(), "{:?}", p.calls());
    assert!(q.calls().is_empty(), "{:?}", q.calls());
}

/// Issue #656: an adoption whose pool-index records fail to commit is
/// refused, on either path, and leaves no registry claim, no verify-queue
/// item, in memory or in `pool.db`, and none of its records behind. It used
/// to be reported adopted, with the verify item only in memory.
///
/// `RAISE(ROLLBACK)` stands in for `SQLITE_FULL`/`SQLITE_IOERR`, which roll
/// back the whole shared transaction; `RAISE(ABORT)` fails only the statement,
/// after the target's first record is written, which its savepoint takes back.
#[tokio::test]
async fn an_adoption_whose_records_fail_to_commit_is_refused_and_leaves_nothing() {
    const TRACKER: &str = "http://tracker.example/announce";
    for fast_path in [true, false] {
        for raise in ["ROLLBACK", "ABORT"] {
            let what = format!("fast_path={fast_path} RAISE({raise})");
            let dir = tempfile::tempdir().unwrap();
            let (pool, _) = fixture(dir.path(), false);
            let index = Arc::clone(&pool);
            let library = dir.path().join("library");
            std::fs::create_dir_all(&library).unwrap();
            let source = metainfo(TRACKER);
            std::fs::write(library.join(format!("{IH_A}.torrent")), &source).unwrap();
            if fast_path {
                let resume = library.join(format!("{IH_A}.fastresume"));
                std::fs::write(&resume, fastresume(&source, None)).unwrap();
                let mut row = torrent(dir.path(), IH_A, 96, 2);
                row.fastresume_path = Some(resume);
                index.with_store_mut(|st| st.upsert_torrent(&row, 0).unwrap());
            }
            // The fast path writes its adoption record first, the verify path
            // its owner record: the second write of each fails.
            let trigger = if fast_path {
                "BEFORE UPDATE OF profile ON torrent"
            } else {
                "BEFORE INSERT ON verify_queue"
            };
            rusqlite::Connection::open(dir.path().join("pool.db"))
                .unwrap()
                .execute_batch(&format!(
                    "CREATE TRIGGER boom {trigger} BEGIN SELECT RAISE({raise}, 'disk full'); END;"
                ))
                .unwrap();
            // The profile's torrent_dir, which a restart's torrent-dir scan
            // re-adds from: a refused torrent must leave nothing in it.
            let torrents = Arc::new(torrentd_engine::FsTorrentStore::new(
                dir.path().join("torrents"),
            ));
            pool.set_torrent_store(torrents.clone());
            let engine = Arc::new(torrentd_engine::MockEngine::new());
            let h = Harness::authed(&Coverage::new(), |s| {
                let reg = Arc::new(ProfileRegistry::new(vec![test_entry(
                    "p",
                    ProfileStatus::Active,
                )]));
                *s = crate::app_state::build_test_state_with_sessions(Some(reg), &["p"]);
                pool.set_state(Arc::clone(&s.state));
                s.source = Arc::new(torrentd_engine::ProfileSource::new(vec![(
                    torrentd_engine::ProfileId::new("p"),
                    engine.clone() as Arc<dyn torrentd_engine::TorrentEngine>,
                )]));
                s.pool = Some(pool);
            });

            let resp = h
                .send(
                    "POST",
                    "/v1/pool/adoptions",
                    Some(&h.tokens.write),
                    adopt(
                        "p",
                        false,
                        json!({"kind": "infohashes", "infohashes": [IH_A]}),
                    ),
                )
                .await;
            resp.assert_status(StatusCode::OK);
            let r = resp.json::<Value>();

            assert_eq!(r["fast_path"], json!([]), "{what}: {r}");
            assert_eq!(r["queued_for_verification"], json!([]), "{what}: {r}");
            assert_eq!(r["refused"][0]["infohash"], json!(IH_A), "{what}: {r}");
            let reason = r["refused"][0]["reason"].as_str().unwrap();
            assert!(
                reason.starts_with("the pool index could not record the adoption: "),
                "{what}: {r}"
            );
            let hash = libtorrent_safe::InfoHash::from_hex(IH_A).unwrap();
            assert_eq!(h.state.registry.lookup(&hash), None, "{what}");
            let queue = index.verify_queue();
            assert_eq!((queue.depth(), queue.held()), (0, vec![]), "{what}");
            assert!(
                index.with_store(|st| st.verify_queue().unwrap()).is_empty(),
                "{what}"
            );
            assert_eq!(
                index.with_store(|st| st.adoption_state(IH_A).unwrap()),
                Some(AdoptionState::Matched),
                "{what}"
            );
            assert_eq!(
                index.with_store(|st| st.profile_of(IH_A).unwrap()),
                None,
                "{what}"
            );
            // The session that accepted the fast-path torrent gives it back.
            let calls = engine.calls();
            let removed = calls.iter().any(|c| {
                matches!(
                    c,
                    torrentd_engine::RecordedCall::RemoveTorrent {
                        delete_files: false,
                        ..
                    }
                )
            });
            assert_eq!(removed, fast_path, "{what}: {calls:?}");
            // That removal was recorded in the state map before the session
            // was asked, so its alert keeps what a re-add writes: settling
            // it reports the re-add only where a removal was pending.
            let p = torrentd_engine::ProfileId::new("p");
            h.state.state.note_readded(&p, &hash);
            let settled = h.state.state.settle_removal(&p, &hash, |_| {});
            assert_eq!(settled.readded, fast_path, "{what}");
            for path in [
                torrents.path_for(&p, &hash),
                torrents.save_path_path_for(&p, &hash),
                torrents.trackers_path_for(&p, &hash),
            ] {
                assert!(!path.exists(), "{what}: {} was written", path.display());
            }
        }
    }
}

async fn verification(cov: &Arc<Coverage>) {
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let watched = Arc::clone(&pool);
    let h = Harness::authed(cov, |s| s.pool = Some(pool));
    let loaded = |ih: &str, id: u64, phase: torrentd_engine::TorrentPhase| {
        let hash = libtorrent_safe::InfoHash::from_hex(ih).unwrap();
        let mut st = torrentd_engine::TorrentState::newly_added(
            torrentd_engine::TorrentHandle { id, infohash: hash },
            torrentd_engine::ProfileId::new("p"),
            std::time::Instant::now(),
        );
        st.phase = phase;
        h.state.state.insert(hash, st);
    };
    loaded(IH_A, 1, torrentd_engine::TorrentPhase::Seeding);
    // Loaded, but not a torrent the pool index holds.
    const IH_OUTSIDE: &str = "dddddddddddddddddddddddddddddddddddddddd";
    loaded(IH_OUTSIDE, 4, torrentd_engine::TorrentPhase::Seeding);
    // Paused, as a failed verification leaves it.
    loaded(IH_B, 2, torrentd_engine::TorrentPhase::Paused);
    let w = h.tokens.write.clone();
    let resp = h
        .send(
            "POST",
            "/v1/pool/verifications",
            Some(&w),
            Some(json!({"infohashes": [IH_A, IH_C, IH_OUTSIDE, IH_B]})),
        )
        .await;
    resp.assert_status(StatusCode::ACCEPTED);
    let r: Value = resp.json();
    assert_eq!(r["requested"], 4);
    assert_eq!(r["started"], json!([IH_A, IH_OUTSIDE]));
    assert_eq!(r["skipped"][0]["infohash"], IH_C);
    assert_eq!(r["skipped"][0]["reason"], "not loaded in any session");
    assert_eq!(r["skipped"][1]["infohash"], IH_B);
    let reason = r["skipped"][1]["reason"].as_str().unwrap();
    assert!(reason.contains("paused"), "{reason}");
    // Only the pool's own torrent has an outcome to record: the other is
    // re-hashed, and neither paused on a failure nor written to the index.
    let q = watched.verify_queue();
    assert!(q.tracks_recheck(IH_A));
    assert!(!q.tracks_recheck(IH_OUTSIDE));
    assert!(!q.tracks_recheck(IH_B));

    // The pool's torrent fails its check: the queue records why, and the
    // listing carries that reason as the torrent's note.
    let tick = || {
        crate::check_queue::admit_tick_for_tests(
            q,
            Some(&watched),
            &h.state.source,
            &h.state.state,
            &h.state.profiles,
            &h.state.registry,
        );
    };
    // Admitted, its check starts; it ends without seeding.
    tick();
    let hash = libtorrent_safe::InfoHash::from_hex(IH_A).unwrap();
    h.state.state.update(&hash, |st| {
        st.phase = torrentd_engine::TorrentPhase::Errored;
        st.phase_since_check = true;
        st.checked_at = Some(std::time::Instant::now());
    });
    tick();
    crate::check_queue::retire_rechecks_for_tests(
        &watched,
        &*h.state.source,
        &h.state.state,
        &h.state.profiles,
    );
    assert!(!q.tracks_recheck(IH_A));
    let listed: Value = h.read("/v1/pool/torrents").await.json();
    let row = items(&listed)
        .into_iter()
        .find(|t| t["infohash"] == IH_A)
        .unwrap();
    assert_eq!(row["state"], "drifted");
    assert_eq!(row["note"], "libtorrent reported an unrecoverable error");

    let resp = h
        .send(
            "POST",
            "/v1/pool/verifications",
            Some(&w),
            Some(json!({"infohashes": []})),
        )
        .await;
    assert_problem(&resp, 422, "validation-failed");
    assert_eq!(errors_at(&resp)[0], "/infohashes");
    // Not an infohash: refused where it is parsed.
    let resp = h
        .send(
            "POST",
            "/v1/pool/verifications",
            Some(&w),
            Some(json!({"infohashes": ["zz"]})),
        )
        .await;
    assert_eq!(resp.status().as_u16(), 422);
    h.assert_conformance();

    // A fenced profile's torrents are skipped, as resume-all skips them: a
    // recheck puts the torrent back on the network once it finishes.
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let h = Harness::authed(cov, |s| {
        profiles(s);
        s.pool = Some(pool);
    });
    for (ih, profile) in [(IH_A, "p"), (IH_C, "down")] {
        let hash = libtorrent_safe::InfoHash::from_hex(ih).unwrap();
        h.state.state.insert(
            hash,
            torrentd_engine::TorrentState::newly_added(
                torrentd_engine::TorrentHandle {
                    id: 1,
                    infohash: hash,
                },
                torrentd_engine::ProfileId::new(profile),
                std::time::Instant::now(),
            ),
        );
    }
    let resp = h
        .send(
            "POST",
            "/v1/pool/verifications",
            Some(&h.tokens.write.clone()),
            Some(json!({"infohashes": [IH_A, IH_C]})),
        )
        .await;
    resp.assert_status(StatusCode::ACCEPTED);
    let r: Value = resp.json();
    assert_eq!(r["started"], json!([IH_A]));
    assert_eq!(r["skipped"][0]["infohash"], IH_C);
    let reason = r["skipped"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("vpn_down"), "{reason}");
    h.assert_conformance();
}

async fn plans(cov: &Arc<Coverage>) {
    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), true);
    let store = Arc::clone(&pool);
    let h = Harness::authed(cov, |s| s.pool = Some(pool));
    let w = h.tokens.write.clone();

    // A delete plan: created, located, described with its confirm token.
    let resp = h
        .send(
            "POST",
            "/v1/pool/plans",
            Some(&w),
            Some(json!({"kind": "delete_orphans", "root_id": root_id, "prefix": "junk"})),
        )
        .await;
    resp.assert_status(StatusCode::CREATED);
    let plan: Value = resp.json();
    let id = plan["id"].as_i64().unwrap();
    resp.assert_header("location", &format!("/v1/pool/plans/{id}"));
    assert_eq!(plan["kind"], "delete_orphans");
    assert_eq!(plan["status"], "draft");
    assert!(plan["created_at"].is_string());
    assert_eq!(plan["applied_at"], Value::Null);
    assert_eq!(plan["steps"][0]["op"], "delete_file");
    assert_eq!(plan["steps"][0]["status"], "pending");
    assert_eq!(plan["steps"][0]["dst"], Value::Null);
    assert_eq!(
        plan["step_counts"],
        json!({"total": 1, "pending": 1, "in_progress": 0, "done": 0, "failed": 0, "skipped": 0})
    );
    assert_eq!(plan["steps_next_cursor"], Value::Null);
    let token = plan["confirm_token"].as_str().unwrap().to_owned();
    let fetched: Value = h.read(&format!("/v1/pool/plans/{id}")).await.json();
    assert_eq!(fetched, plan);
    let steps: Value = h.read(&format!("/v1/pool/plans/{id}/steps")).await.json();
    assert_eq!(steps["items"], plan["steps"]);
    assert_eq!(steps["next_cursor"], Value::Null);

    // The planner's refusal is a 409 with its reason.
    let resp = h
        .send(
            "POST",
            "/v1/pool/plans",
            Some(&w),
            Some(json!({"kind": "relocate", "infohash": IH_B, "dest_root_id": root_id, "dest_rel": "elsewhere"})),
        )
        .await;
    assert_problem(&resp, 409, "plan-refused");
    assert!(
        resp.problem().detail.unwrap().contains("partial"),
        "{}",
        resp.text()
    );

    // Applying a delete takes its token: absent, then wrong, then right.
    let apply = format!("/v1/pool/plans/{id}/apply");
    let resp = h
        .send(
            "POST",
            &apply,
            Some(&w),
            Some(json!({"confirm_token": null})),
        )
        .await;
    assert_problem(&resp, 422, "confirm-token-required");
    let resp = h.send("POST", &apply, Some(&w), Some(json!({}))).await;
    assert_problem(&resp, 422, "confirm-token-required");
    let resp = h
        .send(
            "POST",
            &apply,
            Some(&w),
            Some(json!({"confirm_token": "0000000000000000"})),
        )
        .await;
    assert_problem(&resp, 422, "confirm-token-mismatch");
    assert!(dir.path().join("pool/junk/orphan.bin").exists());
    let resp = h
        .send(
            "POST",
            &apply,
            Some(&w),
            Some(json!({"confirm_token": token})),
        )
        .await;
    resp.assert_status(StatusCode::OK);
    let outcome: Value = resp.json();
    assert_eq!(
        outcome,
        json!({"plan_id": id, "done": 1, "failed": 0, "skipped": 0, "status": "applied"})
    );
    assert!(!dir.path().join("pool/junk/orphan.bin").exists());
    // An applied plan is not applied twice.
    let resp = h
        .send(
            "POST",
            &apply,
            Some(&w),
            Some(json!({"confirm_token": token})),
        )
        .await;
    assert_problem(&resp, 409, "plan-not-draft");

    // The listing, oldest first, filtered and paged.
    let second: Value = h
        .send(
            "POST",
            "/v1/pool/plans",
            Some(&w),
            Some(json!({"kind": "delete_orphans", "root_id": root_id, "prefix": ""})),
        )
        .await
        .json();
    let id2 = second["id"].as_i64().unwrap();
    let list: Value = h.read("/v1/pool/plans").await.json();
    let ids: Vec<i64> = items(&list)
        .iter()
        .map(|p| p["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [id, id2]);
    assert!(
        list["items"][0].get("steps").is_none(),
        "a listing carries no steps"
    );
    let drafts: Value = h.read("/v1/pool/plans?status=draft").await.json();
    assert_eq!(drafts["items"][0]["id"], id2);
    assert_eq!(items(&drafts).len(), 1);
    let page: Value = h.read("/v1/pool/plans?limit=1").await.json();
    let cursor = page["next_cursor"].as_str().unwrap();
    let page: Value = h
        .read(&format!("/v1/pool/plans?limit=1&cursor={cursor}"))
        .await
        .json();
    assert_eq!(page["items"][0]["id"], id2);
    assert_eq!(page["next_cursor"], Value::Null);
    let resp = h.read("/v1/pool/plans?cursor=!!").await;
    assert_problem(&resp, 400, "invalid-cursor");
    let resp = h.read("/v1/pool/plans?limit=0").await;
    assert_problem(&resp, 422, "validation-failed");
    let resp = h.read("/v1/pool/plans?status=bogus").await;
    assert_eq!(resp.status().as_u16(), 400);

    // A plan a crash left mid-step: it is failed, and applying it again stops
    // on the unknown step rather than guessing.
    store.with_store(|st| {
        st.set_plan_status(id2, torrentd_pool::model::plan_status::FAILED, None)
            .unwrap();
        st.set_step_status(id2, 0, torrentd_pool::model::step_status::IN_PROGRESS, None)
            .unwrap();
    });
    let token2 = second["confirm_token"].as_str().unwrap();
    let resp = h
        .send(
            "POST",
            &format!("/v1/pool/plans/{id2}/apply"),
            Some(&w),
            Some(json!({"confirm_token": token2})),
        )
        .await;
    assert_problem(&resp, 409, "apply-failed");
    assert!(
        resp.problem().detail.unwrap().contains("interrupted"),
        "{}",
        resp.text()
    );

    // A plan mid-apply is neither discarded nor applied again.
    let third: Value = h
        .send(
            "POST",
            "/v1/pool/plans",
            Some(&w),
            Some(json!({"kind": "delete_orphans", "root_id": root_id, "prefix": ""})),
        )
        .await
        .json();
    let id3 = third["id"].as_i64().unwrap();
    assert!(store
        .with_store(|st| st.claim_plan_for_apply(id3, false))
        .unwrap());
    let resp = h
        .send("DELETE", &format!("/v1/pool/plans/{id3}"), Some(&w), None)
        .await;
    assert_problem(&resp, 409, "plan-applying");
    let resp = h
        .send(
            "POST",
            &format!("/v1/pool/plans/{id3}/apply"),
            Some(&w),
            Some(json!({"confirm_token": third["confirm_token"]})),
        )
        .await;
    assert_problem(&resp, 409, "plan-not-draft");

    // Discarding: gone, then not found.
    let resp = h
        .send("DELETE", &format!("/v1/pool/plans/{id}"), Some(&w), None)
        .await;
    resp.assert_status(StatusCode::NO_CONTENT);
    let resp = h.read(&format!("/v1/pool/plans/{id}")).await;
    assert_problem(&resp, 404, "plan-not-found");
    let resp = h
        .send("DELETE", &format!("/v1/pool/plans/{id}"), Some(&w), None)
        .await;
    assert_problem(&resp, 404, "plan-not-found");
    let resp = h
        .send(
            "POST",
            &format!("/v1/pool/plans/{id}/apply"),
            Some(&w),
            Some(json!({"confirm_token": null})),
        )
        .await;
    assert_problem(&resp, 404, "plan-not-found");
    for path in ["/v1/pool/plans/abc", "/v1/pool/plans/abc/apply"] {
        let method = if path.ends_with("apply") {
            "POST"
        } else {
            "DELETE"
        };
        let resp = h
            .send(method, path, Some(&w), Some(json!({"confirm_token": null})))
            .await;
        assert_eq!(resp.status().as_u16(), 400, "{method} {path}");
    }
    let resp = h.read("/v1/pool/plans/abc").await;
    assert_eq!(resp.status().as_u16(), 400);
    let resp = h.read(&format!("/v1/pool/plans/{id}/steps")).await;
    assert_problem(&resp, 404, "plan-not-found");

    // The body of an apply is required, and closed.
    let resp = h
        .send_with(
            "POST",
            &format!("/v1/pool/plans/{id2}/apply"),
            Some(&w),
            None,
            &[("content-type", "application/json")],
        )
        .await;
    assert_eq!(resp.status().as_u16(), 400);
    let resp = h
        .send(
            "POST",
            &format!("/v1/pool/plans/{id2}/apply"),
            Some(&w),
            Some(json!({"confirm": token2})),
        )
        .await;
    assert_eq!(resp.status().as_u16(), 422, "the old field name is refused");
    h.assert_conformance();

    // Without `allow_mutations`, neither creating nor applying a plan.
    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), false);
    let h = Harness::authed(cov, |s| s.pool = Some(pool));
    let w = h.tokens.write.clone();
    let resp = h
        .send(
            "POST",
            "/v1/pool/plans",
            Some(&w),
            Some(json!({"kind": "delete_orphans", "root_id": root_id, "prefix": ""})),
        )
        .await;
    assert_problem(&resp, 403, "mutations-disabled");
    let resp = h
        .send(
            "POST",
            "/v1/pool/plans/1/apply",
            Some(&w),
            Some(json!({"confirm_token": null})),
        )
        .await;
    assert_problem(&resp, 403, "mutations-disabled");
    h.assert_conformance();
}

/// A plan of 10,000 steps: reading it is a bounded body carrying its counts,
/// and its steps listing pages through every one exactly once.
async fn large_plan(cov: &Arc<Coverage>) {
    const STEPS: usize = 10_000;
    let dir = tempfile::tempdir().unwrap();
    let (pool, root_id) = fixture(dir.path(), true);
    let root = pool.root_path_of(root_id).unwrap();
    let (id, small) = pool.with_store_mut(|st| {
        let mut add = |n: usize| {
            let id = st.create_plan("delete_orphans", "{}", 0).unwrap();
            let steps: Vec<torrentd_pool::model::PlanStep> = (0..n)
                .map(|i| torrentd_pool::model::PlanStep {
                    op: "delete_file".into(),
                    src: root
                        .join(format!(
                            "orphans/a-fairly-long-directory-name/file-{i:05}.bin"
                        ))
                        .to_string_lossy()
                        .into_owned(),
                    dst: None,
                })
                .collect();
            st.add_plan_steps(id, &steps).unwrap();
            id
        };
        (add(STEPS), add(1))
    });
    pool.with_store_mut(|st| {
        st.set_steps_status(id, &[(0, "done", None), (1, "failed", Some("boom"))])
    })
    .unwrap();
    let h = Harness::authed(cov, |s| s.pool = Some(pool));

    let resp = h.read(&format!("/v1/pool/plans/{id}")).await;
    resp.assert_status(StatusCode::OK);
    let body = resp.text();
    assert!(
        body.len() < 64 * 1024,
        "a 10,000-step plan reads as {} bytes",
        body.len()
    );
    let plan: Value = serde_json::from_str(body).unwrap();
    assert_eq!(
        plan["step_counts"],
        json!({"total": STEPS, "pending": STEPS - 2, "in_progress": 0, "done": 1, "failed": 1, "skipped": 0})
    );
    assert_eq!(items_of(&plan["steps"]).len(), 100);
    assert!(plan["confirm_token"].is_string());

    // From the plan's own cursor, then a page at a time, every step once and
    // in order.
    let mut seqs: Vec<i64> = items_of(&plan["steps"])
        .iter()
        .map(|s| s["seq"].as_i64().unwrap())
        .collect();
    let mut cursor = plan["steps_next_cursor"].as_str().unwrap().to_owned();
    let mut pages = 0;
    loop {
        let page: Value = h
            .read(&format!(
                "/v1/pool/plans/{id}/steps?limit=1000&cursor={cursor}"
            ))
            .await
            .json();
        pages += 1;
        seqs.extend(items(&page).iter().map(|s| s["seq"].as_i64().unwrap()));
        match page["next_cursor"].as_str() {
            Some(next) => cursor = next.to_owned(),
            None => break,
        }
    }
    assert_eq!(seqs, (0..STEPS as i64).collect::<Vec<_>>());
    assert_eq!(pages, 10);
    let first: Value = h.read(&format!("/v1/pool/plans/{id}/steps")).await.json();
    assert_eq!(first["items"], plan["steps"]);
    assert_eq!(first["items"][1]["error"], "boom");

    // A cursor is bound to its plan, and a page to its documented size.
    let resp = h
        .read(&format!("/v1/pool/plans/{small}/steps?cursor={cursor}"))
        .await;
    assert_problem(&resp, 400, "invalid-cursor");
    let resp = h
        .read(&format!("/v1/pool/plans/{id}/steps?cursor=!!"))
        .await;
    assert_problem(&resp, 400, "invalid-cursor");
    let resp = h.read(&format!("/v1/pool/plans/{id}/steps?limit=0")).await;
    assert_problem(&resp, 422, "validation-failed");
    h.assert_conformance();
}

fn items_of(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap()
}

async fn unconfigured_and_unauthorised(cov: &Arc<Coverage>) {
    let h = Harness::authed(cov, |_| {});
    for (method, path) in OPERATIONS {
        let body = body_for(method, path);
        let token = if *method == "GET" {
            h.tokens.read.clone()
        } else {
            h.tokens.write.clone()
        };
        let resp = h.send(method, path, Some(&token), body.clone()).await;
        assert_problem(&resp, 404, "pool-not-configured");

        let resp = h.send(method, path, None, body.clone()).await;
        assert_eq!(resp.status().as_u16(), 401, "{method} {path}");
        let resp = h
            .send(method, path, Some(&h.tokens.metrics.clone()), body.clone())
            .await;
        assert_scope_refused(&resp);
        if *method != "GET" {
            let resp = h
                .send(method, path, Some(&h.tokens.read.clone()), body)
                .await;
            assert_scope_refused(&resp);
        }
    }
    h.assert_conformance();
}

async fn malformed_requests(cov: &Arc<Coverage>) {
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), true);
    let h = Harness::authed(cov, |s| s.pool = Some(pool));
    let w = h.tokens.write.clone();
    for (method, path) in OPERATIONS {
        if body_for(method, path).is_none() {
            continue;
        }
        let resp = h
            .send_with(
                method,
                path,
                Some(&w),
                None,
                &[("content-type", "application/json")],
            )
            .await;
        assert_eq!(resp.status().as_u16(), 400, "{method} {path}: no JSON");
        let resp = h
            .send_with(
                method,
                path,
                Some(&w),
                None,
                &[("content-type", "text/plain")],
            )
            .await;
        assert_eq!(resp.status().as_u16(), 415, "{method} {path}");
        let resp = h
            .send(method, path, Some(&w), Some(json!({"nope": 1})))
            .await;
        assert_eq!(
            resp.status().as_u16(),
            422,
            "{method} {path}: unknown member"
        );
        let huge = "x".repeat(crate::http::v1::MAX_BODY_BYTES + 1);
        let resp = h
            .send(method, path, Some(&w), Some(json!({"pad": huge})))
            .await;
        assert_eq!(resp.status().as_u16(), 413, "{method} {path}");
        // Applying a plan waits for every step, and adopting or creating a
        // plan waits on a scan, so the three bound their body read and not
        // their handler; a stalled body is cut off at the same 30 s either
        // way, whether it declared its length or not.
        let deadline = if UNTIMED.contains(&(*method, *path)) {
            crate::http::v1::BODY_DEADLINE
        } else {
            crate::http::v1::REQUEST_DEADLINE
        };
        for (framing, (status, waited)) in [
            ("declared", h.slow_body(method, path, Some(&w)).await),
            (
                "chunked",
                h.stalled_chunked_body(method, path, Some(&w)).await,
            ),
        ] {
            assert_eq!(
                status.as_u16(),
                408,
                "{method} {path}: stalled {framing} body"
            );
            assert!(
                waited + std::time::Duration::from_secs(1) > deadline
                    && waited <= deadline + std::time::Duration::from_secs(1),
                "{method} {path}: stalled {framing} body cut off at {waited:?}, not {deadline:?}",
            );
        }
        // Without a credential, a body that declares no length is refused
        // from the head: nothing reads it, so it can neither stall the
        // connection nor be buffered.
        let (status, waited) = h.stalled_chunked_body(method, path, None).await;
        assert_eq!(
            status.as_u16(),
            401,
            "{method} {path}: unauthenticated chunked body"
        );
        assert!(
            waited < std::time::Duration::from_secs(1),
            "{method} {path}: answered only after {waited:?}"
        );
        // A body that declares more than the limit is refused from the head,
        // before a byte of it is read: none is sent, so a server that read it
        // first would answer 408 at the deadline rather than 413 at once.
        // The in-process client's oversized body above declares no length,
        // so only this reaches `BodySize`'s check of the declared one.
        let declared = u64::try_from(crate::http::v1::MAX_BODY_BYTES).unwrap() + 1;
        let (status, waited) = h.oversized_body(method, path, Some(&w), declared).await;
        assert_eq!(
            status.as_u16(),
            413,
            "{method} {path}: declared oversized body"
        );
        assert!(
            waited < std::time::Duration::from_secs(1),
            "{method} {path}: declared oversized body answered only after {waited:?}"
        );
        crate::http::tests::support::assert_refused_before_body(&h, method, path).await;
    }
    h.assert_conformance();
}

/// Hold the pool index's write lock from a second connection until the
/// returned sender is dropped, as `torrentd pool scan` from the CLI would.
fn hold_write_lock(db: std::path::PathBuf) -> std::sync::mpsc::Sender<()> {
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let mut other = torrentd_pool::PoolStore::open(&db).unwrap();
        other
            .in_transaction(|_| {
                held_tx.send(()).unwrap();
                let _ = release_rx.recv();
                Ok::<(), torrentd_pool::PoolError>(())
            })
            .unwrap();
    });
    held_rx.recv().unwrap();
    release_tx
}

/// The pool index failing, one way per operation: every one of these is a
/// `500 internal` that names what was attempted and not why.
async fn internal_failures(cov: &Arc<Coverage>) {
    let dir = tempfile::tempdir().unwrap();
    let pool = service(dir.path(), true);
    let root_id = pool.roots()[0].0;
    // A root that is present and not empty, so the drift check trusts its
    // not-found for `big/x` rather than reading the root as unmounted.
    write(&dir.path().join("pool"), "present", 1);
    // On the root's own filesystem, so the not-found reads as the file gone
    // rather than a disk unmounted under the root.
    let dev =
        std::os::unix::fs::MetadataExt::dev(&std::fs::metadata(dir.path().join("pool")).unwrap());
    const BAD: &str = "not-an-infohash";
    let bogus_step_plan = pool.with_store_mut(|st| {
        // Two files whose sizes sum past `i64::MAX`. The materialised tree
        // saturates rather than failing the scan over them; the reads fail
        // on the corrupt rows written below.
        let huge = |rel: &str, ino| PoolFile {
            root_id,
            rel_path: rel.to_owned(),
            size: i64::MAX as u64,
            mtime_ns: 0,
            ino,
            dev,
            v2_root: None,
        };
        st.replace_root_files(root_id, &[huge("big/x", 1), huge("big/y", 2)], 0)
            .unwrap();
        // A library row that is not an infohash, matched and claimed under
        // `big/` with a file not on disk, so a drift check reports it.
        st.upsert_torrent(&torrent(dir.path(), BAD, 1, 1), 0)
            .and_then(|_| st.replace_torrent_files(BAD, &[file_row(BAD, 0, "x", 1)]))
            .and_then(|_| st.replace_claims(BAD, &[(root_id, "big/x".to_owned())]))
            .unwrap();
        st.set_adoption(
            BAD,
            AdoptionState::Matched,
            Some(root_id),
            Some("big"),
            None,
            None,
            None,
        )
        .unwrap();
        // A plan whose step is an operation this build has no name for.
        let bogus_step = st.create_plan("relocate", "{}", 0).unwrap();
        st.add_plan_steps(
            bogus_step,
            &[torrentd_pool::model::PlanStep {
                op: "bogus".into(),
                src: "/x".into(),
                dst: None,
            }],
        )
        .unwrap();
        // A plan of a kind this build has no name for.
        st.create_plan("bogus", "{}", 0).unwrap();
        bogus_step
    });
    // Directory rows whose byte total does not read back as a number, as a
    // corrupt index would hold: the overview and both listings fail to load
    // the accounting.
    rusqlite::Connection::open(dir.path().join("pool.db"))
        .unwrap()
        .execute(
            "UPDATE dir SET bytes_total = 'corrupt' WHERE root_id = ?1",
            [root_id],
        )
        .unwrap();
    let bogus_plan = pool
        .with_store(|st| st.plans())
        .unwrap()
        .first()
        .unwrap()
        .id;
    let h = Harness::authed(cov, |s| s.pool = Some(pool));
    let w = h.tokens.write.clone();
    let assert_internal = |resp: &kynos::test::TestResponse| {
        assert_problem(resp, 500, "internal");
        assert!(
            resp.problem()
                .detail
                .unwrap()
                .contains("the daemon's log has the cause"),
            "{}",
            resp.text()
        );
    };

    let log = crate::tracing_init::Buf::default();
    let (_reload, subscriber) =
        crate::tracing_init::for_tests(crate::config::LogLevel::Info, log.clone());
    let guard = torrentd_engine::testing::set_subscriber(subscriber);
    let overview = h.read("/v1/pool").await;
    drop(guard);
    assert_internal(&overview);
    crate::http::v1::common::assert_cause_only_logged(&overview, &log.text());
    assert_internal(&h.read(&format!("/v1/pool/roots/{root_id}/tree")).await);
    assert_internal(&h.read(&format!("/v1/pool/roots/{root_id}/orphans")).await);
    assert_internal(&h.read("/v1/pool/torrents").await);
    assert_internal(
        &h.send(
            "POST",
            "/v1/pool/adoptions",
            Some(&w),
            adopt(
                "p",
                true,
                json!({"kind": "subtree", "root_id": root_id, "path": ""}),
            ),
        )
        .await,
    );
    assert_internal(&h.write("POST", "/v1/pool/drift-check").await);
    assert_internal(&h.read("/v1/pool/plans").await);
    assert_internal(&h.read(&format!("/v1/pool/plans/{bogus_plan}")).await);
    assert_internal(
        &h.read(&format!("/v1/pool/plans/{bogus_step_plan}/steps"))
            .await,
    );
    assert_internal(
        &h.send(
            "POST",
            &format!("/v1/pool/plans/{bogus_plan}/apply"),
            Some(&w),
            Some(json!({"confirm_token": null})),
        )
        .await,
    );

    // Writers, while another process holds the index's write lock.
    let release = hold_write_lock(dir.path().join("pool.db"));
    assert_internal(&h.write("POST", "/v1/pool/scan").await);
    assert_internal(
        &h.send(
            "POST",
            "/v1/pool/plans",
            Some(&w),
            Some(json!({"kind": "delete_orphans", "root_id": root_id, "prefix": "big"})),
        )
        .await,
    );
    assert_internal(
        &h.send(
            "DELETE",
            &format!("/v1/pool/plans/{bogus_plan}"),
            Some(&w),
            None,
        )
        .await,
    );
    drop(release);
    h.assert_conformance();
}
