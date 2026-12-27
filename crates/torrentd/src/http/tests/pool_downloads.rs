//! `pool`, beside a download in progress.

use std::sync::Arc;

use kynos::http::StatusCode;
use serde_json::json;
use serde_json::Value;
use torrentd_engine::downloads;

use super::pool::adopt;
use super::pool::fixture;
use super::pool::profiles;
use super::pool::IH_A;
use super::support::Coverage;
use super::support::Harness;

/// Issue #828: a re-hash of a download is skipped, and an adoption of a
/// torrent over a hard link of the file it writes is refused with that reason,
/// dry run or not.
#[tokio::test]
async fn downloads_are_left_out_of_verifications_and_adoptions() {
    let dir = tempfile::tempdir().unwrap();
    let (pool, _) = fixture(dir.path(), false);
    let p = torrentd_engine::ProfileId::new("p");
    let engine = Arc::new(torrentd_engine::MockEngine::new());
    pool.set_source(Arc::new(torrentd_engine::ProfileSource::new(vec![(
        p.clone(),
        Arc::clone(&engine) as Arc<dyn torrentd_engine::TorrentEngine>,
    )])));
    let h = Harness::authed(&Coverage::new(), |s| {
        profiles(s);
        pool.set_state(Arc::clone(&s.state));
        s.pool = Some(pool);
    });
    // The download writes a file IH_A was matched over.
    let written = dir.path().join("downloads");
    std::fs::create_dir(&written).unwrap();
    std::fs::hard_link(dir.path().join("pool/movies/a.bin"), written.join("film")).unwrap();
    downloads::set_gate(&*engine, &h.state.state, &p, downloads::Gate::Open);
    let ih = libtorrent_safe::InfoHash([0xdd; 20]);
    crate::pool_service::download_tests::download(&engine, &h.state.state, &p, ih, &written);

    let w = h.tokens.write.clone();
    let resp = h
        .send(
            "POST",
            "/v1/pool/verifications",
            Some(&w),
            Some(json!({"infohashes": [ih.to_hex()]})),
        )
        .await;
    resp.assert_status(StatusCode::ACCEPTED);
    let r: Value = resp.json();
    assert_eq!(r["started"], json!([]), "{r}");
    assert_eq!(r["skipped"][0]["reason"], "still downloading", "{r}");

    for dry_run in [true, false] {
        let body = adopt(
            "p",
            dry_run,
            json!({"kind": "infohashes", "infohashes": [IH_A]}),
        );
        let resp = h.send("POST", "/v1/pool/adoptions", Some(&w), body).await;
        resp.assert_status(StatusCode::OK);
        let r: Value = resp.json();
        assert_eq!(
            r["refused"],
            json!([{
                "infohash": IH_A,
                "reason": torrentd_pool::adopt::refusal::FILES_DOWNLOADING,
            }]),
            "{r}"
        );
        assert!(h.state.registry.entries().is_empty(), "nothing is claimed");
    }

    // A drift check says why it could not tell what the download writes.
    let missing = downloads::Gate::Held(downloads::Hold::DirMissing);
    for (gate, unknown) in [(downloads::Gate::Open, false), (missing, true)] {
        downloads::set_gate(&*engine, &h.state.state, &p, gate);
        let resp = h.send("POST", "/v1/pool/drift-check", Some(&w), None).await;
        resp.assert_status(StatusCode::OK);
        let r: Value = resp.json();
        let why = r["downloads_unknown"].as_str();
        assert_eq!(why.is_some_and(|w| w.contains("missing")), unknown, "{r}");
        assert_eq!(why.is_some(), unknown, "{r}");
    }
}
