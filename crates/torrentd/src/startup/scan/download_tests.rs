use std::sync::Arc;

use libtorrent_safe::InfoHash;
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

/// Each of the boot's three adds (from resume data, from a `.torrent` with
/// none, from a recorded magnet) adds a recorded download as one, and the
/// torrent beside it that is none under upload mode.
#[tokio::test]
async fn every_boot_add_reads_the_recorded_intent() {
    let dir = tempfile::tempdir().unwrap();
    let p = ProfileId::new("p");
    let cfg = cfg_with(dir.path(), &[]);
    let entry = crate::profile_registry::test_entry("p", ProfileStatus::Active);
    let engine = Arc::new(MockEngine::new());
    let source = ProfileSource::new(vec![(p.clone(), engine.clone() as Arc<dyn TorrentEngine>)]);
    let profiles = ProfileRegistry::new(vec![entry]);
    let registry = AssignmentRegistry::new_empty(dir.path().join("reg.db"));
    let resume = MemoryResumeStore::new();
    let torrents = FsTorrentStore::new(dir.path().join("torrents"));
    let metrics = PromSink::new();
    let state = StateMap::new();
    torrentd_engine::downloads::set_gate(
        &*engine,
        &state,
        &p,
        torrentd_engine::downloads::Gate::Open,
    );
    let checks = crate::check_queue::VerifyQueue::for_daemon(None);
    let checked_hold = CheckedHold::new(&source, Arc::new(|_: &ProfileId, _: &str| Ok(())));
    let progress = sd_notify::Progress::new();
    let (_tx, mut shutdown) = broadcast::channel::<ShutdownReason>(1);
    let mut fence = ScanFence::new(None);

    // Two torrents per path, the first of each a download.
    let mut filed = Vec::new();
    for b in [1, 2] {
        let ih = InfoHash([b; 20]);
        let mut data =
            b"d11:file-format22:libtorrent resume file12:file-versioni1e9:info-hash20:".to_vec();
        data.extend_from_slice(&ih.0);
        data.extend_from_slice(b"e");
        resume.write(&p, &ih, &data).unwrap();
        filed.push(ih);
    }
    for name in ['a', 'b'] {
        let bytes = torrent(name);
        let ih = libtorrent_safe::info_hash_from_torrent(&bytes).unwrap();
        torrents.write(&p, &ih, &bytes).unwrap();
        filed.push(ih);
    }
    for b in [3, 4] {
        let ih = InfoHash([b; 20]);
        let uri = format!("magnet:?xt=urn:btih:{}", ih.to_hex());
        torrents.write_magnet(&p, &ih, &uri).unwrap();
        filed.push(ih);
    }
    for download in filed.chunks(2).map(|pair| pair[0]) {
        torrents.record_download(&p, &download).unwrap();
    }

    let mut tally = ScanTally::default();
    let inputs = ScanInputs {
        cfg: &cfg,
        source: &source,
        profile_registry: &profiles,
        resume_store: &resume,
        torrent_store: &torrents,
        registry: &registry,
        metrics: &metrics,
        state: &state,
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

    let (mut opted_in, mut upload_mode) = (0, 0);
    for call in engine.calls() {
        match call {
            RecordedCall::AddTorrentDownload(_) => opted_in += 1,
            RecordedCall::AddTorrent(a) => {
                assert!(a.forbids_downloading(), "{a:?}");
                upload_mode += 1;
            }
            _ => {}
        }
    }
    assert_eq!((opted_in, upload_mode), (3, 3));
    for (i, ih) in filed.iter().enumerate() {
        assert!(tally.loaded.contains(ih), "{i}");
        let h = engine.register_handle(*ih);
        assert_eq!(state.download(&p, h).is_some(), i % 2 == 0, "{i}");
    }
}
