//! Layer 3 integration scenarios — deterministic, real libtorrent + real
//! disk, no network beyond loopback. Every scenario but the willing-seeder one
//! runs a single session.
//!
//! Each test drives a real `libtorrent_safe::Session` and asserts on the raw
//! alert stream the daemon's handlers consume (the handler→`StateMap` phase
//! mapping itself is unit-tested in `handlers/state_update.rs`). They are
//! `#[ignore]`d because they build/run libtorrent and touch the disk; run with:
//!
//!   cargo test -p torrentd-engine --test lifecycle -- --ignored
//!
//! Coverage:
//!   - resume round-trip: SEED_MODE seed → save_resume_data → corrupt a piece
//!     on disk → reload skips re-verification (still seeds at 1.0, no
//!     `hash_failed`), while a forced check does find the corruption.
//!   - resume WITHOUT the info dict (the daemon's actual save flags): proves
//!     metadata is lost and re-attaching the stored `.torrent` restores it.
//!   - a resume add that clears flags still reports status (update_subscribe
//!     must survive the clear mask).
//!   - verification & corruption: a full-check add seeds when on-disk bytes
//!     match the piece hashes and never seeds when they don't.
//!   - bounded drains: a bounded drain leaves the rest queued, and
//!     `RealEngine::pop_alerts` returns at most `MAX_ALERTS_PER_POP`.
//!   - alert-queue overflow is covered in `src/real.rs` by
//!     `torrents_whose_add_alerts_overflowed_the_queue_are_all_tracked`.
//!   - the no-download invariant: `UPLOAD_MODE` survives a real session, holds
//!     for a magnet (which `SEED_MODE` cannot cover at all), and holds through
//!     the verification failure that drops `SEED_MODE`; and, the one scenario
//!     here with a second session, a half-written torrent added on each of the
//!     six add paths takes zero payload bytes from a loopback seeder it stays
//!     connected to.
//!   - a magnet on a DHT-enabled host profile reaches the session with DHT,
//!     PEX and LSD disabled while it has no metadata, sheds them once its
//!     metadata shows it public, and keeps them when it shows it private.
//!   - disk-error recovery: an unreadable payload leaves the torrent paused
//!     with a libtorrent error (not newly in upload mode), and `resume()`
//!     clears both and seeds, with `UPLOAD_MODE` untouched.
//!   - a failing disk: on a filesystem that answers EIO part-way through the
//!     file, the disk-error retry's re-reads are bounded, and it recovers a
//!     torrent whose disk does.

mod support;

use std::time::Duration;

use libtorrent_safe::AddParams;
use libtorrent_safe::Alert;
use libtorrent_safe::ResumeFlags;
use libtorrent_safe::Session;
use libtorrent_safe::TorrentFlags;

const PIECE_LEN: usize = 32 * 1024;
const FILE_LEN: usize = 256 * 1024; // 8 pieces

#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn resume_round_trip_skips_reverify() {
    let dir = tempfile::tempdir().unwrap();
    let save = dir.path().to_str().unwrap().to_string();
    let data = support::payload(1, FILE_LEN);
    std::fs::write(dir.path().join("seed-A"), &data).unwrap();
    let torrent = support::single_file_torrent("seed-A", &data, PIECE_LEN);

    // --- session 1: seed in SEED_MODE, then capture resume data ---
    let blob = {
        let s1 = Session::new(&support::local_seed_settings()).unwrap();
        let h = s1
            .add_torrent(AddParams::File {
                bytes: torrent.clone(),
                save_path: save.clone(),
                flags: TorrentFlags::SEED_MODE,
                trackers: Vec::new(),
            })
            .unwrap();
        assert!(
            support::wait_for_seeding(&s1, h, Duration::from_secs(15)),
            "a SEED_MODE torrent with present payload should reach seeding"
        );
        s1.save_resume_data(h, ResumeFlags::SAVE_INFO_DICT).unwrap();
        support::pump_until(&s1, Duration::from_secs(15), |a| match a {
            Alert::SaveResumeData { data, .. } => Some(data.as_bytes().to_vec()),
            Alert::SaveResumeDataFailed { message, .. } => {
                panic!("save_resume_data failed: {message}")
            }
            _ => None,
        })
        .expect("a save_resume_data alert should arrive")
    };
    assert!(!blob.is_empty(), "resume blob should be non-empty");

    // --- between sessions: corrupt the first piece in place ---
    // The same length and modification time, so nothing but a hash check can
    // tell. A reload that re-verified would find the piece bad and never
    // reach 1.0; one that trusts its resume data seeds as before. The absence
    // of `hash_failed` alone cannot tell the two apart: a check that passes
    // posts none either.
    let file = dir.path().join("seed-A");
    let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
    let mut corrupt = data.clone();
    for b in &mut corrupt[..PIECE_LEN] {
        *b ^= 0xff;
    }
    std::fs::write(&file, &corrupt).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(mtime)
        .unwrap();

    // --- session 2: reload purely from resume; it must NOT re-verify ---
    let s2 = Session::new(&support::local_seed_settings()).unwrap();
    let h2 = s2.add_torrent(AddParams::resume(blob)).unwrap();
    let mut saw_hash_failed = false;
    let seeded = support::pump_until(&s2, Duration::from_secs(15), |a| match a {
        Alert::HashFailed { .. } => {
            saw_hash_failed = true;
            None
        }
        Alert::StateUpdate { statuses, .. } => statuses
            .iter()
            .find(|s| s.handle.infohash == h2.infohash && s.is_seeding)
            .map(|s| s.progress),
        _ => None,
    });

    assert!(
        !saw_hash_failed,
        "resume must skip re-verification: no hash_failed expected"
    );
    assert_eq!(
        seeded,
        Some(1.0),
        "the resumed torrent should seed whole over a piece it never re-read",
    );

    // The corruption is real: a forced check finds it. Without this, a
    // corruption the check could not see would make the assertions above
    // hold whether or not the reload re-verified.
    s2.force_recheck(h2).unwrap();
    let (mut checked, mut last) = (false, None);
    let found = support::pump_until(&s2, Duration::from_secs(15), |a| {
        match a {
            Alert::TorrentChecked { .. } => checked = true,
            Alert::StateUpdate { statuses, .. } => {
                if let Some(s) = statuses.iter().find(|s| s.handle.infohash == h2.infohash) {
                    last = Some((s.progress, s.is_seeding));
                }
            }
            _ => {}
        }
        (checked && last.is_some_and(|(p, seeding)| p < 1.0 && !seeding)).then_some(())
    });
    assert!(
        found.is_some(),
        "a full check of the corrupted payload should drop it below 1.0 \
         (checked: {checked}, last progress and seeding: {last:?})",
    );
}

/// The production resume path, which the round-trip test above does not cover
/// because it passes `SAVE_INFO_DICT` explicitly.
///
/// `write_resume_data` emits the info dict only when `save_resume_data` was
/// called with that flag (`vendor/libtorrent/src/torrent.cpp` gates
/// `ret.ti = m_torrent_file` on it), and the daemon's periodic and shutdown
/// saves both omit it — deliberately, since embedding a full piece-hash table
/// in every resume file costs gigabytes across a large inventory. So resume
/// data alone cannot reconstruct the torrent, and the fix is to hand
/// `add_torrent` the `.torrent` the daemon already keeps on disk.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn resume_without_info_dict_needs_the_torrent_file() {
    let dir = tempfile::tempdir().unwrap();
    let save = dir.path().to_str().unwrap().to_string();
    let data = support::payload(3, FILE_LEN);
    std::fs::write(dir.path().join("seed-C"), &data).unwrap();
    let torrent = support::single_file_torrent("seed-C", &data, PIECE_LEN);

    // Save resume data exactly as the daemon does: no SAVE_INFO_DICT.
    let blob = {
        let s1 = Session::new(&support::local_seed_settings()).unwrap();
        let h = s1
            .add_torrent(AddParams::File {
                bytes: torrent.clone(),
                save_path: save.clone(),
                flags: TorrentFlags::SEED_MODE,
                trackers: Vec::new(),
            })
            .unwrap();
        assert!(support::wait_for_seeding(&s1, h, Duration::from_secs(15)));
        s1.save_resume_data(h, ResumeFlags::empty()).unwrap();
        support::pump_until(&s1, Duration::from_secs(15), |a| match a {
            Alert::SaveResumeData { data, .. } => Some(data.as_bytes().to_vec()),
            Alert::SaveResumeDataFailed { message, .. } => {
                panic!("save_resume_data failed: {message}")
            }
            _ => None,
        })
        .expect("a save_resume_data alert should arrive")
    };

    // (a) Resume alone: no metadata, so the torrent cannot seed. With DHT, PEX
    //     and LSD disabled — a private profile's configuration — there is nowhere
    //     to fetch it from, and it would sit idle forever.
    {
        let s2 = Session::new(&support::local_seed_settings()).unwrap();
        let h2 = s2.add_torrent(AddParams::resume(blob.clone())).unwrap();
        let st = support::settle_status(&s2, h2, Duration::from_secs(3))
            .expect("a state update should arrive");
        assert!(
            !st.has_metadata,
            "resume data saved without SAVE_INFO_DICT must not carry metadata",
        );
        assert!(!st.is_seeding, "a torrent with no metadata cannot seed");
    }

    // (b) Same resume data plus the stored .torrent: metadata restored, seeding
    //     again, and still no re-verification.
    {
        let s3 = Session::new(&support::local_seed_settings()).unwrap();
        let h3 = s3
            .add_torrent(AddParams::Resume {
                bytes: blob,
                torrent: Some(torrent),
                save_path: None,
                flags_set: TorrentFlags::empty(),
                flags_clear: TorrentFlags::empty(),
            })
            .unwrap();
        let mut saw_hash_failed = false;
        let seeded = support::pump_until(&s3, Duration::from_secs(15), |a| match a {
            Alert::HashFailed { .. } => {
                saw_hash_failed = true;
                None
            }
            Alert::StateUpdate { statuses, .. } => statuses
                .iter()
                .find(|s| s.handle.infohash == h3.infohash && s.is_seeding)
                .map(|_| ()),
            _ => None,
        })
        .is_some();
        assert!(!saw_hash_failed, "re-attaching metadata must not re-verify");
        assert!(seeded, "resume + .torrent should seed");
    }
}

/// A resume add that clears a flag must not also unsubscribe the torrent from
/// status updates.
///
/// `flags_clear` is translated bit-for-bit, but an earlier version routed it
/// through the same helper that prepends the session defaults — so clearing
/// `PAUSED` also cleared `update_subscribe`. The torrent then seeded perfectly
/// while never appearing in another `state_update_alert`, leaving the daemon
/// reporting zero progress and zero upload for it forever. Nothing short of
/// asserting on the alert stream catches that: the torrent is genuinely fine,
/// only invisible.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn a_resume_add_that_clears_flags_still_reports_status() {
    let dir = tempfile::tempdir().unwrap();
    let save = dir.path().to_str().unwrap().to_string();
    let data = support::payload(9, FILE_LEN);
    std::fs::write(dir.path().join("seed-D"), &data).unwrap();
    let torrent = support::single_file_torrent("seed-D", &data, PIECE_LEN);

    let blob = {
        let s1 = Session::new(&support::local_seed_settings()).unwrap();
        let h = s1
            .add_torrent(AddParams::File {
                bytes: torrent.clone(),
                save_path: save.clone(),
                flags: TorrentFlags::SEED_MODE,
                trackers: Vec::new(),
            })
            .unwrap();
        assert!(support::wait_for_seeding(&s1, h, Duration::from_secs(15)));
        s1.save_resume_data(h, ResumeFlags::empty()).unwrap();
        support::pump_until(&s1, Duration::from_secs(15), |a| match a {
            Alert::SaveResumeData { data, .. } => Some(data.as_bytes().to_vec()),
            _ => None,
        })
        .expect("resume data")
    };

    let s2 = Session::new(&support::local_seed_settings()).unwrap();
    let h2 = s2
        .add_torrent(AddParams::Resume {
            bytes: blob,
            torrent: Some(torrent),
            save_path: Some(save),
            flags_set: TorrentFlags::SEED_MODE,
            // The clear that used to take update_subscribe down with it.
            flags_clear: TorrentFlags::PAUSED,
        })
        .unwrap();

    let seeding = support::pump_until(&s2, Duration::from_secs(15), |a| match a {
        Alert::StateUpdate { statuses, .. } => statuses
            .iter()
            .find(|s| s.handle.infohash == h2.infohash && s.is_seeding && s.progress >= 1.0)
            .map(|_| ()),
        _ => None,
    });
    assert!(
        seeding.is_some(),
        "the torrent must keep reporting status after a flag clear",
    );
}

#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn full_check_verifies_and_rejects_corrupt_payload() {
    let dir = tempfile::tempdir().unwrap();
    let save = dir.path().to_str().unwrap().to_string();
    // Piece hashes are computed over the *correct* payload.
    let correct = support::payload(2, FILE_LEN);
    let torrent = support::single_file_torrent("seed-B", &correct, PIECE_LEN);

    // (a) On-disk bytes match the hashes → full check passes → seeding.
    {
        std::fs::write(dir.path().join("seed-B"), &correct).unwrap();
        let s = Session::new(&support::local_seed_settings()).unwrap();
        let h = s
            .add_torrent(AddParams::File {
                bytes: torrent.clone(),
                save_path: save.clone(),
                flags: TorrentFlags::default(), // no SEED_MODE → libtorrent checks files
                trackers: Vec::new(),
            })
            .unwrap();
        assert!(
            support::wait_for_seeding(&s, h, Duration::from_secs(20)),
            "matching payload must verify and seed"
        );
    }

    // (b) Same torrent, corrupt bytes of the same length → check fails → the
    //     torrent never seeds (a seeding daemon must not serve bad data).
    {
        let corrupt = support::payload(0xFF, FILE_LEN);
        assert_ne!(correct, corrupt);
        std::fs::write(dir.path().join("seed-B"), &corrupt).unwrap();
        let s = Session::new(&support::local_seed_settings()).unwrap();
        let h = s
            .add_torrent(AddParams::File {
                bytes: torrent,
                save_path: save,
                flags: TorrentFlags::default(),
                trackers: Vec::new(),
            })
            .unwrap();
        let status = support::settle_status(&s, h, Duration::from_secs(4));
        let status = status.expect("expected at least one state update for the torrent");
        assert!(
            !status.is_seeding && status.progress < 1.0,
            "corrupt payload must fail verification and not seed (is_seeding={}, progress={})",
            status.is_seeding,
            status.progress
        );
    }
}

/// A bounded drain returns at most its bound and leaves the rest queued, so
/// the engine can release the session lock between batches without losing an
/// alert.
#[test]
#[ignore = "real libtorrent; run with --ignored"]
fn a_bounded_drain_leaves_the_rest_queued() {
    let dir = tempfile::tempdir().unwrap();
    let s = Session::new(&support::local_seed_settings()).unwrap();
    for i in 0..20u8 {
        s.add_torrent(AddParams::Magnet {
            uri: format!("magnet:?xt=urn:btih:{}", hex::encode([i + 1; 20])),
            save_path: dir.path().to_str().unwrap().to_string(),
            flags: TorrentFlags::PAUSED | TorrentFlags::UPLOAD_MODE,
        })
        .unwrap();
    }
    let first = s.drain_alerts_up_to(5);
    assert_eq!(first.len(), 5);
    let mut added = first
        .iter()
        .filter(|a| matches!(a, Alert::AddTorrent { .. }))
        .count();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while added < 20 && std::time::Instant::now() < deadline {
        added += s
            .drain_alerts_up_to(5)
            .iter()
            .filter(|a| matches!(a, Alert::AddTorrent { .. }))
            .count();
    }
    assert_eq!(added, 20, "every add_torrent_alert arrives across batches");
}

/// `RealEngine::pop_alerts` converts at most `MAX_ALERTS_PER_POP` alerts per
/// call, and the rest arrive on the next pops.
#[test]
#[ignore = "real libtorrent; run with --ignored"]
fn the_engine_pops_at_most_its_cap_per_call() {
    use torrentd_engine::real::MAX_ALERTS_PER_POP;
    use torrentd_engine::RealEngine;
    use torrentd_engine::TorrentEngine;

    let count = MAX_ALERTS_PER_POP + 100;
    let mut settings = support::local_seed_settings();
    settings.alert_queue_size = Some(10_000);
    let dir = tempfile::tempdir().unwrap();
    let engine = RealEngine::new(&settings).unwrap();
    for i in 0..count {
        let mut ih = [0u8; 20];
        ih[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        engine
            .add_torrent(AddParams::Magnet {
                uri: format!("magnet:?xt=urn:btih:{}", hex::encode(ih)),
                save_path: dir.path().to_str().unwrap().to_string(),
                flags: TorrentFlags::PAUSED | TorrentFlags::UPLOAD_MODE,
            })
            .unwrap();
    }
    // Every add posted its `add_torrent_alert` before returning, so more
    // than the cap is queued now.
    let first = engine.pop_alerts();
    assert_eq!(first.len(), MAX_ALERTS_PER_POP);
    let mut added = first
        .iter()
        .filter(|a| matches!(a, Alert::AddTorrent { .. }))
        .count();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while added < count && std::time::Instant::now() < deadline {
        let batch = engine.pop_alerts();
        assert!(batch.len() <= MAX_ALERTS_PER_POP, "{}", batch.len());
        added += batch
            .iter()
            .filter(|a| matches!(a, Alert::AddTorrent { .. }))
            .count();
    }
    assert_eq!(added, count, "every add_torrent_alert arrives across pops");
}

// ---------------------------------------------------------------------------
// The no-download invariant
// ---------------------------------------------------------------------------

/// `torrentd_engine::policy` asserts `UPLOAD_MODE` on every add path. This
/// proves the claim it rests on: that libtorrent honours and *keeps* the flag,
/// rather than treating it the way it treats `SEED_MODE`.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn upload_mode_survives_a_failed_verification() {
    let dir = tempfile::tempdir().unwrap();
    let save = dir.path().to_str().unwrap().to_string();
    let good = support::payload(1, FILE_LEN);
    let torrent = support::single_file_torrent("seed-A", &good, PIECE_LEN);
    // Same length, different bytes: every piece hash fails.
    std::fs::write(dir.path().join("seed-A"), support::payload(2, FILE_LEN)).unwrap();

    let s = Session::new(&support::local_seed_settings()).unwrap();
    // The pool's verify path exactly: no SEED_MODE, so libtorrent hashes.
    let h = s
        .add_torrent(AddParams::File {
            bytes: torrent,
            save_path: save,
            flags: TorrentFlags::UPLOAD_MODE,
            trackers: Vec::new(),
        })
        .unwrap();

    let last = support::settle_status(&s, h, Duration::from_secs(10))
        .expect("the torrent should report status");
    let flags = TorrentFlags::from_bits_truncate(last.flags);

    assert!(
        flags.contains(TorrentFlags::UPLOAD_MODE),
        "upload_mode must survive the hash failure that drops seed_mode; flags={flags:?}",
    );
    assert!(
        !last.is_seeding,
        "a torrent whose every piece failed must not seed",
    );
    assert_eq!(
        last.download_rate, 0,
        "a torrent in upload_mode must never request a piece",
    );
}

/// Resume data written by another client carries `auto_managed=1`
/// (qBittorrent and Deluge both write it), and libtorrent takes an
/// auto-managed torrent out of upload mode once `optimistic_disk_retry` has
/// passed (`torrent::second_tick`). The shim clears the flag on every add
/// whatever the caller asks for, so upload mode outlasts the retry window.
///
/// The caller here clears nothing on purpose: the guard must not depend on
/// every add path remembering to ask for it.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn resume_data_carrying_auto_managed_cannot_lift_upload_mode() {
    let dir = tempfile::tempdir().unwrap();
    let save = dir.path().to_str().unwrap().to_string();
    // No payload on disk: the torrent is incomplete, so out of upload mode it
    // would be downloading.
    let torrent = support::single_file_torrent("absent", &support::payload(9, FILE_LEN), PIECE_LEN);
    let mut settings = support::local_seed_settings();
    settings.optimistic_disk_retry = Some(1);

    let blob = {
        let s1 = Session::new(&settings).unwrap();
        let h = s1
            .add_torrent(AddParams::File {
                bytes: torrent,
                save_path: save,
                flags: TorrentFlags::UPLOAD_MODE,
                trackers: Vec::new(),
            })
            .unwrap();
        support::settle_status(&s1, h, Duration::from_secs(2))
            .expect("the torrent should report status");
        s1.save_resume_data(h, ResumeFlags::SAVE_INFO_DICT).unwrap();
        support::pump_until(&s1, Duration::from_secs(15), |a| match a {
            Alert::SaveResumeData { data, .. } => Some(data.as_bytes().to_vec()),
            Alert::SaveResumeDataFailed { message, .. } => {
                panic!("save_resume_data failed: {message}")
            }
            _ => None,
        })
        .expect("a save_resume_data alert should arrive")
    };
    // Rewrite the flag as another client's resume data would carry it.
    let (off, on) = (b"12:auto_managedi0e", b"12:auto_managedi1e");
    let at = blob
        .windows(off.len())
        .position(|w| w == off)
        .expect("resume data records auto_managed");
    let mut foreign = blob.clone();
    foreign[at..at + on.len()].copy_from_slice(on);

    let s2 = Session::new(&settings).unwrap();
    let h = s2
        .add_torrent(AddParams::Resume {
            bytes: foreign,
            torrent: None,
            save_path: None,
            flags_set: TorrentFlags::empty(),
            flags_clear: TorrentFlags::empty(),
        })
        .unwrap();
    // Several retry windows and second_ticks.
    let last = support::settle_status(&s2, h, Duration::from_secs(4))
        .expect("the torrent should report status");
    let flags = TorrentFlags::from_bits_truncate(last.flags);
    assert!(
        !flags.contains(TorrentFlags::AUTO_MANAGED),
        "auto_managed from resume data must be cleared; flags={flags:?}",
    );
    assert!(
        flags.contains(TorrentFlags::UPLOAD_MODE),
        "upload_mode must outlast optimistic_disk_retry; flags={flags:?}",
    );
    assert!(
        !last.is_seeding && last.progress < 1.0,
        "the payload is absent"
    );
    assert_eq!(
        last.download_rate, 0,
        "a torrent in upload_mode never requests a piece"
    );
}

/// The no-download invariant against a peer that has every piece and would
/// serve it, on every path the daemon adds a torrent by.
///
/// The tests above read `download_rate` off a torrent that has no peer, so
/// nothing could have been downloaded whatever the flags said. Here session A
/// seeds six complete payloads on loopback. Six daemon-side sessions each hold
/// one of them half-written — the first half correct, the rest zeroes — added
/// the way one add path adds it, with the flags that path composes, and each
/// is connected to A. For ten seconds after every connection is up (and after
/// the recheck, on the recheck path), each must take zero payload bytes and
/// leave its file exactly as it was, while A still lists it as a peer and it
/// still sees A as a seed.
///
/// Both sides set `close_redundant_connections` false. With libtorrent's
/// default, a torrent in upload mode tells its peers it is upload-only and a
/// seed hangs up on it at once; the torrent would then take nothing because it
/// had no peer, which is the vacuous pass this test exists to replace.
#[test]
#[ignore = "real libtorrent + disk + loopback peers; run with --ignored"]
fn an_upload_mode_torrent_never_takes_a_piece_from_a_willing_seeder() {
    use std::net::Ipv4Addr;
    use std::net::SocketAddr;
    use std::time::Instant;

    use libtorrent_safe::alert::TorrentStatusView;
    use libtorrent_safe::TorrentHandle;
    use torrentd_engine::policy::magnet_flags;
    use torrentd_engine::resume_flags_clear;
    use torrentd_engine::resume_flags_set;
    use torrentd_engine::resume_flags_set_without_metadata;
    use torrentd_engine::seed_flags;
    use torrentd_engine::verify_flags;
    use torrentd_engine::ProfileConfig;
    use torrentd_engine::ProfileId;
    use torrentd_engine::ProfileNetwork;

    /// libtorrent's `torrent_status::state_t` values for a torrent hashing
    /// its payload: it turns peers away until it is done.
    const CHECKING_FILES: u32 = 1;
    const CHECKING_RESUME_DATA: u32 = 7;
    const PATHS: [&str; 6] = [
        ".torrent",
        "magnet",
        "resume",
        "resume + .torrent",
        "adoption fast path",
        "force recheck",
    ];
    const RECHECK: usize = 5;
    const ADOPTION: usize = 4;

    let mut settings = support::local_seed_settings();
    settings.close_redundant_connections = Some(false);
    let profile = ProfileConfig {
        id: ProfileId::new("public"),
        network: ProfileNetwork::Host {
            listen_interfaces: "127.0.0.1:0".into(),
            dht: false,
        },
        identity: torrentd_engine::ClientIdentity::Honest,
        resume_dir: None,
        torrent_dir: None,
        allowed_tracker_domains: vec![],
        allowed_tracker_urls: vec![],
        upload_rate_limit: None,
        downloads: None,
    };

    // One payload per path, so each of A's torrents has exactly one peer and
    // A's peer count names the path it belongs to.
    let names: Vec<String> = (0..PATHS.len()).map(|i| format!("willing-{i}")).collect();
    let payloads: Vec<Vec<u8>> = (0..PATHS.len())
        .map(|i| support::payload(0x50 + i as u8, FILE_LEN))
        .collect();
    let torrents: Vec<Vec<u8>> = (0..PATHS.len())
        .map(|i| support::single_file_torrent(&names[i], &payloads[i], PIECE_LEN))
        .collect();
    let half_written = |i: usize| {
        let mut b = payloads[i][..FILE_LEN / 2].to_vec();
        b.resize(FILE_LEN, 0);
        b
    };

    // --- A: the willing seeder, every payload complete and verified ---
    let seed_dir = tempfile::tempdir().unwrap();
    let a = Session::new(&settings).unwrap();
    let mut a_torrents = Vec::new();
    for i in 0..PATHS.len() {
        std::fs::write(seed_dir.path().join(&names[i]), &payloads[i]).unwrap();
        a_torrents.push(
            a.add_torrent(AddParams::File {
                bytes: torrents[i].clone(),
                save_path: seed_dir.path().to_str().unwrap().to_string(),
                flags: verify_flags(&profile),
                trackers: Vec::new(),
            })
            .unwrap(),
        );
    }
    let mut port = None;
    let mut a_seeding = vec![false; PATHS.len()];
    support::pump_until(&a, Duration::from_secs(20), |alert| {
        match alert {
            Alert::ListenSucceeded { endpoint, .. } => {
                port = port.or_else(|| {
                    endpoint
                        .rsplit_once(':')
                        .and_then(|(_, p)| p.parse::<u16>().ok())
                        .filter(|p| *p != 0)
                });
            }
            Alert::StateUpdate { statuses, .. } => {
                for st in statuses {
                    if let Some(i) = a_torrents.iter().position(|h| h.id == st.handle.id) {
                        a_seeding[i] |= st.is_seeding;
                    }
                }
            }
            _ => {}
        }
        (port.is_some() && a_seeding.iter().all(|s| *s)).then_some(())
    })
    .unwrap_or_else(|| panic!("A seeds every payload and listens: {a_seeding:?} {port:?}"));
    let seeder = SocketAddr::from((Ipv4Addr::LOCALHOST, port.unwrap()));

    // Resume data for a half-written payload, as this daemon saves it (no
    // info dict) or with it. The directory it was saved from, which the
    // resume data names, keeps the half-written file for the add.
    let saved_resume = |i: usize, flags: ResumeFlags| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(&names[i]), half_written(i)).unwrap();
        let s = Session::new(&settings).unwrap();
        let h = s
            .add_torrent(AddParams::File {
                bytes: torrents[i].clone(),
                save_path: dir.path().to_str().unwrap().to_string(),
                flags: verify_flags(&profile),
                trackers: Vec::new(),
            })
            .unwrap();
        support::pump_until(&s, Duration::from_secs(15), |alert| match alert {
            Alert::TorrentChecked { hdr } if hdr.infohash == Some(h.infohash) => Some(()),
            _ => None,
        })
        .expect("the half-written payload is checked");
        s.save_resume_data(h, flags).unwrap();
        let blob = support::pump_until(&s, Duration::from_secs(15), |alert| match alert {
            Alert::SaveResumeData { data, .. } => Some(data.as_bytes().to_vec()),
            Alert::SaveResumeDataFailed { message, .. } => {
                panic!("save_resume_data failed: {message}")
            }
            _ => None,
        })
        .expect("a save_resume_data alert should arrive");
        (dir, blob)
    };

    // --- the daemon side: one session per add path ---
    struct Leecher {
        path: &'static str,
        session: Session,
        h: TorrentHandle,
        file: std::path::PathBuf,
        written: Vec<u8>,
        last: Option<TorrentStatusView>,
        dialled: Option<Instant>,
        _dir: tempfile::TempDir,
    }
    let mut leechers = Vec::new();
    for (i, path) in PATHS.iter().enumerate() {
        let (dir, params) = match i {
            0 | RECHECK => {
                let dir = tempfile::tempdir().unwrap();
                std::fs::write(dir.path().join(&names[i]), half_written(i)).unwrap();
                let params = AddParams::File {
                    bytes: torrents[i].clone(),
                    save_path: dir.path().to_str().unwrap().to_string(),
                    flags: verify_flags(&profile),
                    trackers: Vec::new(),
                };
                (dir, params)
            }
            1 => {
                let dir = tempfile::tempdir().unwrap();
                std::fs::write(dir.path().join(&names[i]), half_written(i)).unwrap();
                let ih = libtorrent_safe::info_hash_from_torrent(&torrents[i]).unwrap();
                let params = AddParams::Magnet {
                    uri: format!("magnet:?xt=urn:btih:{}", ih.to_hex()),
                    save_path: dir.path().to_str().unwrap().to_string(),
                    flags: magnet_flags(&profile),
                };
                (dir, params)
            }
            // The startup resume reload, from resume data that carries its
            // metadata and has no `.torrent` beside it.
            2 => {
                let (dir, blob) = saved_resume(i, ResumeFlags::SAVE_INFO_DICT);
                let params = AddParams::Resume {
                    bytes: blob,
                    torrent: None,
                    save_path: None,
                    flags_set: resume_flags_set_without_metadata(&profile),
                    flags_clear: resume_flags_clear(),
                };
                (dir, params)
            }
            // The startup resume reload as the daemon's own saves need it.
            3 => {
                let (dir, blob) = saved_resume(i, ResumeFlags::empty());
                let params = AddParams::Resume {
                    bytes: blob,
                    torrent: Some(torrents[i].clone()),
                    save_path: None,
                    flags_set: resume_flags_set(&profile),
                    flags_clear: resume_flags_clear(),
                };
                (dir, params)
            }
            // Pool adoption's fast path: another client's resume data, which
            // carries `auto_managed=1`, seeded straight away.
            ADOPTION => {
                let (dir, mut blob) = saved_resume(i, ResumeFlags::empty());
                let (off, on) = (b"12:auto_managedi0e", b"12:auto_managedi1e");
                let at = blob
                    .windows(off.len())
                    .position(|w| w == off)
                    .expect("resume data records auto_managed");
                blob[at..at + on.len()].copy_from_slice(on);
                let params = AddParams::Resume {
                    bytes: blob,
                    torrent: Some(torrents[i].clone()),
                    save_path: Some(dir.path().to_str().unwrap().to_string()),
                    flags_set: seed_flags(&profile),
                    flags_clear: TorrentFlags::PAUSED | resume_flags_clear(),
                };
                (dir, params)
            }
            _ => unreachable!(),
        };
        let session = Session::new(&settings).unwrap();
        let h = session.add_torrent(params).unwrap();
        let file = dir.path().join(&names[i]);
        let written = std::fs::read(&file).unwrap();
        assert_eq!(written, half_written(i), "{path}");
        leechers.push(Leecher {
            path,
            session,
            h,
            file,
            written,
            last: None,
            dialled: None,
            _dir: dir,
        });
    }

    // One round: read every status, and dial A again from any torrent that
    // is not checking and has lost it. Returns whether the recheck path
    // reported a finished check this round.
    //
    // Liveness is read fresh from each session with `torrent_statuses`, not
    // from `post_torrent_updates`: libtorrent posts a state update only for
    // a torrent it marked changed, and a peer hanging up does not mark one,
    // so a seeder lost mid-dwell would go unnoticed and never be redialled.
    let mut a_peers = vec![0i32; PATHS.len()];
    let round = |leechers: &mut Vec<Leecher>, a_peers: &mut Vec<i32>| {
        let mut checked = false;
        a.drain_alerts();
        for st in a.torrent_statuses().unwrap() {
            if let Some(i) = a_torrents.iter().position(|h| h.id == st.handle.id) {
                a_peers[i] = st.num_peers;
            }
        }
        for (i, l) in leechers.iter_mut().enumerate() {
            for alert in l.session.drain_alerts() {
                if i == RECHECK && matches!(alert, Alert::TorrentChecked { .. }) {
                    checked = true;
                }
            }
            l.last = l
                .session
                .torrent_statuses()
                .unwrap()
                .into_iter()
                .find(|st| st.handle.id == l.h.id);
            let checking = l
                .last
                .as_ref()
                .is_none_or(|st| matches!(st.state, CHECKING_FILES | CHECKING_RESUME_DATA));
            let lost = l.last.as_ref().is_none_or(|st| st.num_seeds == 0);
            if !checking
                && lost
                && l.dialled
                    .is_none_or(|t| t.elapsed() > Duration::from_secs(1))
            {
                l.session.connect_peer(l.h, seeder).unwrap();
                l.dialled = Some(Instant::now());
            }
        }
        std::thread::sleep(Duration::from_millis(100));
        checked
    };
    let connected = |leechers: &Vec<Leecher>, a_peers: &Vec<i32>| {
        leechers
            .iter()
            .zip(a_peers)
            .all(|(l, peers)| *peers >= 1 && l.last.as_ref().is_some_and(|st| st.num_seeds >= 1))
    };
    let describe = |leechers: &Vec<Leecher>, a_peers: &Vec<i32>| {
        leechers
            .iter()
            .zip(a_peers)
            .map(|(l, peers)| {
                let st = l.last.as_ref();
                format!(
                    "{}: A lists {peers} peer(s), it sees {:?} seed(s), state {:?}",
                    l.path,
                    st.map(|s| s.num_seeds),
                    st.map(|s| s.state),
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };

    let deadline = Instant::now() + Duration::from_secs(30);
    while !connected(&leechers, &a_peers) {
        assert!(
            Instant::now() < deadline,
            "every path connects to A: {}",
            describe(&leechers, &a_peers),
        );
        round(&mut leechers, &mut a_peers);
    }

    // The recheck runs with the seeder connected. It drops every peer, so
    // the round above dials A again once the check is done; the dwell starts
    // once it has, so the recheck path gets its ten seconds connected too.
    leechers[RECHECK]
        .session
        .force_recheck(leechers[RECHECK].h)
        .unwrap();
    let mut rechecked = false;
    let deadline = Instant::now() + Duration::from_secs(30);
    while !(rechecked && connected(&leechers, &a_peers)) {
        assert!(
            Instant::now() < deadline,
            "the recheck finishes (finished: {rechecked}) and every path is connected to A: {}",
            describe(&leechers, &a_peers),
        );
        rechecked |= round(&mut leechers, &mut a_peers);
    }
    let dwell = Instant::now() + Duration::from_secs(10);
    while Instant::now() < dwell {
        round(&mut leechers, &mut a_peers);
    }
    let untouched = |leechers: &Vec<Leecher>| {
        for l in leechers {
            assert_eq!(
                l.session.total_payload_download(l.h).unwrap(),
                0,
                "{}: took payload from the seeder",
                l.path,
            );
            assert!(
                std::fs::read(&l.file).unwrap() == l.written,
                "{}: the payload on disk changed",
                l.path,
            );
        }
    };
    untouched(&leechers);
    // Ten seconds on, every path is connected to A again, or still, and has
    // still taken nothing.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !connected(&leechers, &a_peers) {
        assert!(
            Instant::now() < deadline,
            "every path is still connected to A: {}",
            describe(&leechers, &a_peers),
        );
        round(&mut leechers, &mut a_peers);
    }
    untouched(&leechers);

    for (i, l) in leechers.iter().enumerate() {
        let st = l.last.as_ref().unwrap();
        let flags = TorrentFlags::from_bits_truncate(st.flags);
        assert!(
            flags.contains(TorrentFlags::UPLOAD_MODE),
            "{}: flags={flags:?}",
            l.path
        );
        // Every path but adoption's `SEED_MODE` add knows it lacks half the
        // payload, and A has it: a torrent that would download, would here.
        if i != ADOPTION {
            assert!(
                st.has_metadata && !st.is_seeding && st.progress < 1.0,
                "{}: has_metadata={} is_seeding={} progress={}",
                l.path,
                st.has_metadata,
                st.is_seeding,
                st.progress,
            );
        }
    }
}

/// The mirror of the test above, through the daemon's own alert loop and
/// stores: of two torrents beside each other in one session, connected to the
/// same willing seeder, the one added as a download takes its payload and the
/// other takes nothing.
///
/// Across three boots. The first stops before any peer is connected, so the
/// second downloads on nothing but the recorded intent: the resume data it
/// loads was written by a session, and the flags it is loaded with are every
/// boot's, upload mode included. A peer with a corrupt copy is connected
/// first, so the download survives bad pieces. The third boot finds the
/// download complete, in upload mode, and unable to leave it.
#[test]
#[ignore = "real libtorrent + disk + loopback peers; run with --ignored"]
fn only_an_opted_in_torrent_downloads_and_only_until_it_completes() {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Instant;

    use libtorrent_safe::TorrentHandle;
    use torrentd_engine::downloads;
    use torrentd_engine::policy::apply_download_settings;
    use torrentd_engine::resume_flags_clear;
    use torrentd_engine::resume_flags_set;
    use torrentd_engine::verify_flags;
    use torrentd_engine::AlertLoopBuilder;
    use torrentd_engine::AlertLoopHandle;
    use torrentd_engine::FsResumeStore;
    use torrentd_engine::FsTorrentStore;
    use torrentd_engine::ProfileConfig;
    use torrentd_engine::ProfileId;
    use torrentd_engine::ProfileNetwork;
    use torrentd_engine::ProfileSource;
    use torrentd_engine::RealEngine;
    use torrentd_engine::RecordingSink;
    use torrentd_engine::ResumeStore;
    use torrentd_engine::ShutdownReason;
    use torrentd_engine::StateMap;
    use torrentd_engine::SystemClock;
    use torrentd_engine::TorrentEngine;
    use torrentd_engine::TorrentPhase;

    let mut settings = support::local_seed_settings();
    settings.close_redundant_connections = Some(false);
    let profile = ProfileConfig {
        id: ProfileId::new("public"),
        network: ProfileNetwork::Host {
            listen_interfaces: "127.0.0.1:0".into(),
            dht: false,
        },
        identity: torrentd_engine::ClientIdentity::Honest,
        resume_dir: None,
        torrent_dir: None,
        allowed_tracker_domains: vec![],
        allowed_tracker_urls: vec![],
        upload_rate_limit: None,
        downloads: None,
    };
    let p = &profile.id;

    let names = ["opted-in", "not-opted-in"];
    let payloads = [
        support::payload(0x71, FILE_LEN),
        support::payload(0x72, FILE_LEN),
    ];
    let torrents: Vec<Vec<u8>> = (0..2)
        .map(|i| support::single_file_torrent(names[i], &payloads[i], PIECE_LEN))
        .collect();
    let hashes: Vec<_> = torrents
        .iter()
        .map(|t| libtorrent_safe::info_hash_from_torrent(t).unwrap())
        .collect();

    // A peer seeding both payloads, whole or, once it has checked them, with
    // every byte on its disk wrong. It serves those as they are: libtorrent
    // hashes a piece again before serving it only in seed mode.
    let peer = |good: bool, settings: &libtorrent_safe::Settings| {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(settings).unwrap();
        let handles: Vec<TorrentHandle> = (0..2)
            .map(|i| {
                std::fs::write(dir.path().join(names[i]), &payloads[i]).unwrap();
                session
                    .add_torrent(AddParams::File {
                        bytes: torrents[i].clone(),
                        save_path: dir.path().to_str().unwrap().to_string(),
                        flags: verify_flags(&profile),
                        trackers: Vec::new(),
                    })
                    .unwrap()
            })
            .collect();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !session
            .torrent_statuses()
            .unwrap()
            .iter()
            .all(|st| st.is_seeding)
        {
            assert!(Instant::now() < deadline, "the peer checks its payloads");
            session.drain_alerts();
            std::thread::sleep(Duration::from_millis(50));
        }
        for i in 0..2 {
            if !good {
                let wrong: Vec<u8> = payloads[i].iter().map(|b| b ^ 0xff).collect();
                std::fs::write(dir.path().join(names[i]), wrong).unwrap();
            }
        }
        (dir, session, handles)
    };

    let state_dir = tempfile::tempdir().unwrap();
    // Not made until libtorrent's first write: the first boot saves both
    // torrents' resume data with no save path there.
    let parent = tempfile::tempdir().unwrap();
    let save_dir = parent.path().join("made-by-the-first-write");
    let save = save_dir.to_str().unwrap().to_string();
    let torrent_store = Arc::new(FsTorrentStore::new(state_dir.path().join("torrents")));

    struct Boot {
        engine: Arc<RealEngine>,
        state: Arc<StateMap>,
        metrics: Arc<RecordingSink>,
        resume: Arc<FsResumeStore>,
        addr: SocketAddr,
        alert_loop: Option<AlertLoopHandle>,
    }
    impl Boot {
        /// Join the alert loop, leaving the session open to be asked.
        fn join_loop(&mut self) {
            let alert_loop = self.alert_loop.take().unwrap();
            assert!(alert_loop.signal_shutdown(ShutdownReason::Test));
            alert_loop.join().unwrap();
        }
        fn stop(mut self) {
            if self.alert_loop.is_some() {
                self.join_loop();
            }
            self.engine.close();
        }
    }
    let boot = || {
        let mut settings = settings.clone();
        apply_download_settings(&mut settings);
        let engine = Arc::new(RealEngine::new(&settings).unwrap());
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut addr = None;
        while addr.is_none() {
            assert!(Instant::now() < deadline, "the session listens");
            for alert in engine.pop_alerts() {
                if let Alert::ListenSucceeded { endpoint, .. } = alert {
                    let parsed = endpoint.parse::<SocketAddr>().ok();
                    addr = addr.or(parsed.filter(|a| a.port() != 0));
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let state = Arc::new(StateMap::new());
        downloads::set_gate(&*engine, &state, p, downloads::Gate::Open);
        let metrics = Arc::new(RecordingSink::new());
        let resume =
            Arc::new(FsResumeStore::new(state_dir.path().join("resume")).with_batched_writes(None));
        let alert_loop = AlertLoopBuilder::new(
            Arc::new(ProfileSource::new(vec![(
                p.clone(),
                Arc::clone(&engine) as Arc<dyn TorrentEngine>,
            )])),
            state.clone(),
            resume.clone(),
            torrent_store.clone(),
            metrics.clone(),
            Arc::new(SystemClock),
        )
        .spawn();
        Boot {
            engine,
            state,
            metrics,
            resume,
            addr: addr.unwrap(),
            alert_loop: Some(alert_loop),
        }
    };
    // Every later boot loads both the one way: the resume data as it was
    // saved, with the flags the boot's resume scan asserts.
    let load = |b: &Boot| -> Vec<TorrentHandle> {
        (0..2)
            .map(|i| {
                let bytes = b.resume.read(p, &hashes[i]).unwrap().expect("resume data");
                let params = AddParams::Resume {
                    bytes: bytes.into_inner(),
                    torrent: Some(torrents[i].clone()),
                    save_path: None,
                    flags_set: resume_flags_set(&profile),
                    flags_clear: resume_flags_clear(),
                };
                let intent = downloads::read_intent(&*torrent_store, p, &hashes[i]);
                downloads::add_at_boot(
                    &*b.engine,
                    &b.state,
                    &*torrent_store,
                    p,
                    hashes[i],
                    params,
                    intent,
                )
                .unwrap()
            })
            .collect()
    };
    let phase = |b: &Boot, i: usize| b.state.get(&hashes[i]).map(|st| st.phase);
    let until = |what: &str, secs: u64, done: &mut dyn FnMut() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while !done() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };

    // --- the first boot: both added, nothing to take from ---
    let first = boot();
    for i in 0..2 {
        let params = AddParams::File {
            bytes: torrents[i].clone(),
            save_path: save.clone(),
            flags: verify_flags(&profile),
            trackers: Vec::new(),
        };
        if i == 0 {
            downloads::add(
                &*first.engine,
                &first.state,
                &*torrent_store,
                p,
                hashes[i],
                params,
                downloads::Start::AtOnce,
            )
            .unwrap();
        } else {
            first.engine.add_torrent(params).unwrap();
        }
    }
    until("both are told apart", 15, &mut || {
        phase(&first, 0) == Some(TorrentPhase::Downloading)
            && phase(&first, 1) == Some(TorrentPhase::Incomplete)
    });
    first.stop();
    assert!(!save_dir.exists());

    // --- the second: the corrupt peer, then the good one ---
    let mut second = boot();
    let handles = load(&second);
    until("the intent survived the boot", 15, &mut || {
        phase(&second, 0) == Some(TorrentPhase::Downloading)
            && phase(&second, 1) == Some(TorrentPhase::Incomplete)
    });
    // A bad peer is banned by its address, so it is given one of its own.
    let mut elsewhere = settings.clone();
    elsewhere.listen_interfaces = Some("127.0.0.2:0".into());
    elsewhere.outgoing_interfaces = Some("127.0.0.2".into());
    let (_bad_dir, bad, bad_handles) = peer(false, &elsewhere);
    let dial = |s: &Session, handles: &[TorrentHandle], to: SocketAddr| {
        s.drain_alerts();
        for st in s.torrent_statuses().unwrap() {
            if st.num_peers == 0 {
                let h = handles.iter().find(|h| h.id == st.handle.id).unwrap();
                s.connect_peer(*h, to).unwrap();
            }
        }
    };
    let mut phases = Vec::new();
    until("a bad piece arrives", 30, &mut || {
        dial(&bad, &bad_handles, second.addr);
        phases.push(phase(&second, 0));
        second.metrics.count_for("hash_failures_total") > 0
    });
    drop(bad);
    let (_good_dir, good, good_handles) = peer(true, &settings);
    let record = torrent_store
        .path_for(p, &hashes[0])
        .with_extension("download");
    assert!(record.exists());
    let mut seen_together = false;
    // Completion waits for the 30-second statistics.
    until("the download completes and is settled", 90, &mut || {
        dial(&good, &good_handles, second.addr);
        let statuses = good.torrent_statuses().unwrap();
        seen_together |= statuses
            .iter()
            .any(|st| st.handle.id == good_handles[1].id && st.num_peers > 0);
        phases.push(phase(&second, 0));
        !record.exists()
    });
    assert!(
        seen_together,
        "the other torrent had the seeder to take from"
    );
    for bad in [
        TorrentPhase::Checking,
        TorrentPhase::Errored,
        TorrentPhase::DiskError,
    ] {
        assert!(!phases.contains(&Some(bad)), "{bad:?}: {phases:?}");
    }
    let taken = |b: &Boot, h| b.engine.download_counters(h).unwrap();
    assert_eq!(std::fs::read(save_dir.join(names[0])).unwrap(), payloads[0]);
    assert!(taken(&second, handles[0]).failed_bytes > 0);
    assert_eq!(taken(&second, handles[1]).total_payload_download, 0);
    assert!(!save_dir.join(names[1]).exists());
    assert_eq!(
        second.metrics.count_for("upload_mode_reasserts_total"),
        0,
        "neither torrent was found where it should not be",
    );
    let upload_mode = |b: &Boot| {
        let statuses = b.engine.torrent_statuses().unwrap();
        assert_eq!(statuses.len(), 2);
        statuses.iter().all(|st| {
            TorrentFlags::from_bits_truncate(st.flags).contains(TorrentFlags::UPLOAD_MODE)
        })
    };
    assert!(upload_mode(&second));
    // The loop ends the opt-in after it removes the record the wait above
    // watched, so it has to have finished that pass.
    second.join_loop();
    assert!(second.engine.set_download(handles[0], true).is_err());
    second.stop();

    // --- the third: complete, and a seed like any other ---
    let third = boot();
    let handles = load(&third);
    until("the finished download seeds", 15, &mut || {
        phase(&third, 0) == Some(TorrentPhase::Seeding)
    });
    assert!(upload_mode(&third));
    assert!(third.state.downloads().is_empty());
    for h in handles {
        assert!(third.engine.set_download(h, true).is_err());
    }
    third.stop();
}

/// A magnet on a DHT-enabled host profile, before its metadata arrives.
///
/// A host profile trusts a torrent's own `private` bit, and a magnet has none
/// until its metadata is fetched; libtorrent announces a torrent without valid
/// metadata on the DHT regardless. So the flags the policy composes for a
/// magnet must reach the session with DHT, PEX and LSD disabled, and stay
/// there while the torrent has no metadata.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn a_magnet_on_a_dht_host_profile_carries_the_discovery_guards() {
    use torrentd_engine::policy::magnet_flags;
    use torrentd_engine::ProfileConfig;
    use torrentd_engine::ProfileId;
    use torrentd_engine::ProfileNetwork;

    let profile = ProfileConfig {
        id: ProfileId::new("public"),
        network: ProfileNetwork::Host {
            listen_interfaces: "127.0.0.1:0".into(),
            dht: true,
        },
        identity: torrentd_engine::ClientIdentity::Honest,
        resume_dir: None,
        torrent_dir: None,
        allowed_tracker_domains: vec!["tracker.example".into()],
        allowed_tracker_urls: vec![],
        upload_rate_limit: None,
        downloads: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let s = Session::new(&support::local_seed_settings()).unwrap();
    let h = s
        .add_torrent(AddParams::Magnet {
            uri: "magnet:?xt=urn:btih:0202020202020202020202020202020202020202\
                  &tr=https%3A%2F%2Ftracker.example%2Fannounce"
                .into(),
            save_path: dir.path().to_str().unwrap().to_string(),
            flags: magnet_flags(&profile),
        })
        .unwrap();

    let last = support::settle_status(&s, h, Duration::from_secs(5))
        .expect("the torrent should report status");
    assert!(!last.has_metadata, "no peer can have supplied metadata");
    assert!(
        TorrentFlags::from_bits_truncate(last.flags).contains(TorrentFlags::UPLOAD_MODE),
        "flags={:?}",
        last.flags,
    );

    // The status view does not report the discovery bits; the resume data
    // libtorrent writes does, and it is also what carries them across a
    // restart.
    s.save_resume_data(h, ResumeFlags::empty()).unwrap();
    let blob = support::pump_until(&s, Duration::from_secs(15), |a| match a {
        Alert::SaveResumeData { data, .. } => Some(data.as_bytes().to_vec()),
        Alert::SaveResumeDataFailed { message, .. } => {
            panic!("save_resume_data failed: {message}")
        }
        _ => None,
    })
    .expect("a save_resume_data alert should arrive");
    let has = |needle: &[u8]| blob.windows(needle.len()).any(|w| w == needle);
    for key in [
        &b"11:disable_dhti1e"[..],
        b"11:disable_pexi1e",
        b"11:disable_lsdi1e",
    ] {
        assert!(
            has(key),
            "{} missing from the resume data",
            String::from_utf8_lossy(key),
        );
    }
}

/// A magnet on a DHT-enabled host profile sheds its discovery guards once its
/// metadata shows it public, and keeps them when it shows it private.
///
/// Real session, real resume data: the `metadata_received` handler is handed
/// the alert a peer's metadata would raise, for a real magnet handle, and the
/// resume data libtorrent then writes says whether DHT, PEX and LSD are off.
/// The alert is constructed rather than fetched from a peer: this layer has
/// one session and no network, and a libtorrent seed never serves a private
/// torrent's metadata, so the private case could not be fetched at all.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn public_magnet_metadata_lifts_the_discovery_guards_and_private_keeps_them() {
    use std::sync::Arc;

    use libtorrent_safe::alert::AlertHeader;
    use libtorrent_safe::AlertKind;
    use torrentd_engine::handlers::metadata;
    use torrentd_engine::handlers::HandlerCtx;
    use torrentd_engine::policy::magnet_flags;
    use torrentd_engine::policy::public_magnet_lift;
    use torrentd_engine::MemoryResumeStore;
    use torrentd_engine::MemoryTorrentStore;
    use torrentd_engine::MockClock;
    use torrentd_engine::NoopSink;
    use torrentd_engine::ProfileConfig;
    use torrentd_engine::ProfileId;
    use torrentd_engine::ProfileNetwork;
    use torrentd_engine::RealEngine;
    use torrentd_engine::StateMap;
    use torrentd_engine::TorrentEngine;

    let profile = ProfileConfig {
        id: ProfileId::new("public"),
        network: ProfileNetwork::Host {
            listen_interfaces: "127.0.0.1:0".into(),
            dht: true,
        },
        identity: torrentd_engine::ClientIdentity::Honest,
        resume_dir: None,
        torrent_dir: None,
        allowed_tracker_domains: vec![],
        allowed_tracker_urls: vec![],
        upload_rate_limit: None,
        downloads: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let engine: Arc<dyn TorrentEngine> =
        Arc::new(RealEngine::new(&support::local_seed_settings()).unwrap());
    let state = StateMap::new();
    let resume = MemoryResumeStore::new();
    let torrents = MemoryTorrentStore::new();
    let metrics = NoopSink;
    let clock = MockClock::new();

    // The discovery bits as the resume data libtorrent writes for `h` holds
    // them, each `Some(off)`.
    let discovery_in_resume = |h| {
        engine.save_resume_data(h, ResumeFlags::empty()).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let blob = loop {
            assert!(std::time::Instant::now() < deadline, "no resume data");
            let found = engine.pop_alerts().into_iter().find_map(|a| match a {
                Alert::SaveResumeData { hdr, data } if hdr.infohash == Some(h.infohash) => {
                    Some(data.as_bytes().to_vec())
                }
                Alert::SaveResumeDataFailed { message, .. } => {
                    panic!("save_resume_data failed: {message}")
                }
                _ => None,
            });
            if let Some(b) = found {
                break b;
            }
            std::thread::sleep(Duration::from_millis(40));
        };
        let has = |needle: &[u8]| blob.windows(needle.len()).any(|w| w == needle);
        ["dht", "pex", "lsd"].map(|k| {
            let on = has(format!("11:disable_{k}i0e").as_bytes());
            let off = has(format!("11:disable_{k}i1e").as_bytes());
            assert!(on != off, "disable_{k} should be in the resume data once");
            off
        })
    };

    for (byte, info, kept) in [
        (0x31u8, &b"d6:lengthi5e4:name1:ae"[..], false),
        (0x32, b"d6:lengthi5e4:name1:a7:privatei1ee", true),
    ] {
        let hex = format!("{byte:02x}").repeat(20);
        let h = engine
            .add_torrent(AddParams::Magnet {
                uri: format!("magnet:?xt=urn:btih:{hex}"),
                save_path: dir.path().to_str().unwrap().to_string(),
                flags: magnet_flags(&profile),
            })
            .unwrap();
        assert_eq!(discovery_in_resume(h), [true; 3], "added guarded");

        let mut ctx = HandlerCtx {
            state: &state,
            resume: &resume,
            torrents: &torrents,
            metrics: &metrics,
            clock: &clock,
            engine: &engine,
            profile_fenced: None,
            fence_hold: None,
            profile_id: profile.id.clone(),
            span: tracing::info_span!("test"),
        };
        let alert = Alert::MetadataReceived {
            hdr: AlertHeader {
                kind: AlertKind::MetadataReceived,
                infohash: Some(h.infohash),
                handle: Some(h),
                timestamp_us: 0,
            },
            info_section: info.to_vec(),
        };
        metadata::handle(&alert, &mut ctx, public_magnet_lift(&profile));

        assert_eq!(
            discovery_in_resume(h),
            [kept; 3],
            "private={kept}: the guards should be {}",
            if kept { "kept" } else { "lifted" },
        );
        // A public magnet's save is queued so the lift reaches its resume
        // file; a private one queues nothing.
        let queued: Vec<_> = state
            .dispatch_resume_saves(usize::MAX)
            .into_iter()
            .map(|(ih, _)| ih)
            .collect();
        let want = if kept { vec![] } else { vec![h.infohash] };
        assert_eq!(queued, want);
        for ih in queued {
            state.note_resume_settled(&ih);
        }
    }

    // Nothing but the discovery guards can be cleared.
    let h = engine.torrents().unwrap()[0];
    assert!(engine.unset_flags(h, TorrentFlags::UPLOAD_MODE).is_err());
}

/// What the disk-error retry actually recovers, on a real session.
///
/// A payload the daemon cannot read fails the check with a disk error that is
/// not end-of-file or a missing file, and libtorrent answers it with a
/// `file_error_alert`, an error on the torrent, and a pause — not with upload
/// mode, which the torrent carried from the add. `resume()` clears the error
/// and the pause, re-checks, and the torrent seeds; upload mode is untouched
/// throughout. The retry timer keys on exactly that error bit.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn resume_clears_the_error_a_disk_failure_left_and_keeps_upload_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let save = dir.path().to_str().unwrap().to_string();
    let data = support::payload(4, FILE_LEN);
    let file = dir.path().join("seed-D");
    std::fs::write(&file, &data).unwrap();
    let torrent = support::single_file_torrent("seed-D", &data, PIECE_LEN);

    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&file).is_ok() {
        // Root reads through mode 000; there is no read failure to observe.
        // CI runs this as a non-root user, so there the skip is a failure:
        // a runner that ran it as root would otherwise pass it unrun.
        assert!(
            std::env::var_os("CI").is_none(),
            "this user can read a mode-000 file, so the disk failure cannot be built: \
             CI must run the tests as a user permissions bind for"
        );
        eprintln!("skipped: this user can read a mode-000 file");
        return;
    }

    let s = Session::new(&support::local_seed_settings()).unwrap();
    // The pool's verify path: no SEED_MODE, so libtorrent reads to hash.
    let h = s
        .add_torrent(AddParams::File {
            bytes: torrent,
            save_path: save,
            flags: TorrentFlags::UPLOAD_MODE,
            trackers: Vec::new(),
        })
        .unwrap();

    let mut saw_file_error = false;
    let failed = support::pump_until(&s, Duration::from_secs(15), |a| match a {
        Alert::FileError { hdr, .. } if hdr.infohash == Some(h.infohash) => {
            saw_file_error = true;
            None
        }
        Alert::StateUpdate { statuses, .. } if saw_file_error => statuses
            .iter()
            .find(|st| st.handle.infohash == h.infohash && st.has_error)
            .cloned(),
        _ => None,
    })
    .expect("an unreadable payload should raise file_error and leave an error on the torrent");
    let flags = TorrentFlags::from_bits_truncate(failed.flags);
    assert!(
        flags.contains(TorrentFlags::PAUSED),
        "libtorrent pauses a torrent on a read-class disk error; flags={flags:?}",
    );
    assert!(
        flags.contains(TorrentFlags::UPLOAD_MODE),
        "upload_mode is the add-time policy, not the disk error's doing; flags={flags:?}",
    );

    // The storage comes back; the retry's resume() is what recovers the torrent.
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    s.resume_torrent(h).unwrap();

    let recovered = support::pump_until(&s, Duration::from_secs(20), |a| match a {
        Alert::StateUpdate { statuses, .. } => statuses
            .iter()
            .find(|st| st.handle.infohash == h.infohash && st.is_seeding)
            .cloned(),
        _ => None,
    })
    .expect("resume() should clear the error, re-check, and seed");
    let flags = TorrentFlags::from_bits_truncate(recovered.flags);
    assert!(!recovered.has_error, "resume() clears libtorrent's error");
    assert!(!flags.contains(TorrentFlags::PAUSED), "flags={flags:?}");
    assert!(
        flags.contains(TorrentFlags::UPLOAD_MODE),
        "resume() never clears upload_mode; flags={flags:?}",
    );
}

/// The real time, moved on by what the test skips.
#[derive(Debug, Default)]
struct SkippingClock(std::sync::Mutex<Duration>);

impl torrentd_engine::Clock for SkippingClock {
    fn now(&self) -> std::time::Instant {
        std::time::Instant::now() + *self.0.lock().unwrap()
    }

    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// A torrent of one file on a [`support::faultfs::FaultFs`], added unchecked
/// to a real session whose alerts the real alert loop handles.
struct OnFailingDisk {
    fs: support::faultfs::FaultFs,
    _dir: tempfile::TempDir,
    clock: std::sync::Arc<SkippingClock>,
    engine: std::sync::Arc<torrentd_engine::RealEngine>,
    alerts: Option<torrentd_engine::AlertLoopHandle>,
    h: libtorrent_safe::TorrentHandle,
}

impl OnFailingDisk {
    const LEN: usize = 4 << 20;
    /// The sector that fails, three quarters of the way through.
    const BROKEN: usize = 3 << 20;

    fn new(garbled: bool) -> Self {
        use std::sync::Arc;

        use torrentd_engine as te;
        use torrentd_engine::TorrentEngine;

        let dir = tempfile::tempdir().unwrap();
        let data = support::payload(7, Self::LEN);
        let torrent = support::single_file_torrent("seed-F", &data, PIECE_LEN);
        let fs = support::faultfs::FaultFs::mount(dir.path(), "seed-F", data);
        fs.break_range(Self::BROKEN, Self::BROKEN + 4096);
        if garbled {
            fs.garble();
        }

        let engine = Arc::new(te::RealEngine::new(&support::local_seed_settings()).unwrap());
        let source = te::ProfileSource::new(vec![(
            te::ProfileId::new("p"),
            Arc::clone(&engine) as Arc<dyn te::TorrentEngine>,
        )]);
        let clock = Arc::new(SkippingClock::default());
        let alerts = te::AlertLoopBuilder::new(
            Arc::new(source),
            Arc::new(te::StateMap::new()),
            Arc::new(te::MemoryResumeStore::new()),
            Arc::new(te::MemoryTorrentStore::new()),
            Arc::new(te::NoopSink),
            Arc::clone(&clock) as Arc<dyn te::Clock>,
        )
        .spawn();
        let h = engine
            .add_torrent(AddParams::File {
                bytes: torrent,
                save_path: dir.path().to_str().unwrap().to_owned(),
                flags: TorrentFlags::UPLOAD_MODE,
                trackers: Vec::new(),
            })
            .unwrap();
        Self {
            fs,
            _dir: dir,
            clock,
            engine,
            alerts: Some(alerts),
            h,
        }
    }

    fn wait(
        &self,
        within: Duration,
        done: impl Fn(&torrentd_engine::TorrentState) -> bool,
    ) -> bool {
        let state = self.alerts.as_ref().unwrap().state();
        let deadline = std::time::Instant::now() + within;
        loop {
            if state.get(&self.h.infohash).is_some_and(|st| done(&st)) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn await_failed_check(&self) {
        assert!(
            self.wait(Duration::from_secs(30), |st| st.has_error
                && st.phase == torrentd_engine::TorrentPhase::Paused),
            "the check did not fail on the broken sector"
        );
    }

    /// Move the clock on past the longest delay between two checks, the page
    /// cache having been reused meanwhile. Returns whether a check ran, once
    /// it has failed again.
    fn skip_a_day_and_see_a_check_fail(&self) -> bool {
        self.fs.drop_cache();
        let faults = self.fs.faults();
        *self.clock.0.lock().unwrap() += Duration::from_secs(25 * 3600);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while self.fs.faults() == faults {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // The status in hand may still be the last failure's.
        std::thread::sleep(Duration::from_millis(1500));
        self.await_failed_check();
        true
    }

    fn assert_seeds(&self) {
        assert!(
            self.wait(Duration::from_secs(30), |st| st.is_seeding
                && !st.has_error
                && st.phase == torrentd_engine::TorrentPhase::Seeding),
            "the repaired torrent did not seed"
        );
        assert_eq!(self.fs.changes(), 0, "the payload was written to");
    }

    fn stop(mut self) {
        let alerts = self.alerts.take().unwrap();
        assert!(alerts.signal_shutdown(torrentd_engine::ShutdownReason::Test));
        alerts.join().expect("the alert loop");
    }
}

/// A sector that stays unreadable part-way through the file, on a disk that
/// returns garbage for the rest: each check reads everything before the
/// sector, meets a real EIO, and the next, which skips only the pieces this
/// one verified, starts over. Whatever time passes, the retry reads no more
/// than its 12 checks' worth, and the operator can still bring the torrent
/// back once the disk is repaired.
#[test]
#[ignore = "real libtorrent + a failing filesystem; run with --ignored"]
fn a_failing_disk_is_reread_a_bounded_number_of_times() {
    use torrentd_engine::TorrentEngine;

    if !support::faultfs::in_mount_namespace("a_failing_disk_is_reread_a_bounded_number_of_times") {
        return;
    }
    const CHECKS: u64 = 12;
    let disk = OnFailingDisk::new(true);
    disk.await_failed_check();

    let mut checks = 0;
    while disk.skip_a_day_and_see_a_check_fail() {
        checks += 1;
        assert!(
            checks <= CHECKS,
            "{checks} checks, {} bytes read of a file of {}",
            disk.fs.served(),
            OnFailingDisk::LEN
        );
    }
    assert_eq!(checks, CHECKS, "the retry gave up early");
    // The check of the add, and the retry's: each read up to the sector, at
    // least, and none more than the file.
    let served = disk.fs.served();
    let most = (CHECKS + 1) * OnFailingDisk::LEN as u64;
    assert!(
        (CHECKS * OnFailingDisk::BROKEN as u64..=most).contains(&served),
        "{served} bytes read in {} checks",
        CHECKS + 1
    );
    for _ in 0..3 {
        assert!(!disk.skip_a_day_and_see_a_check_fail());
    }
    assert_eq!(disk.fs.served(), served, "read on after the last check");

    // It reads `DiskError` for as long as nobody rechecks it, and not before
    // the retry gave up.
    let reported = |phase| disk.wait(Duration::from_secs(30), |st| st.reported_phase() == phase);
    assert!(reported(torrentd_engine::TorrentPhase::DiskError));

    disk.fs.repair();
    disk.engine.force_recheck(disk.h).unwrap();
    assert!(
        reported(torrentd_engine::TorrentPhase::Paused),
        "the recheck of a paused torrent waits for its resume"
    );
    disk.engine.resume_torrent(disk.h).unwrap();
    disk.assert_seeds();
    disk.stop();
}

/// A disk that recovers while the retry still has checks to start: the next
/// one brings the torrent back by itself.
#[test]
#[ignore = "real libtorrent + a failing filesystem; run with --ignored"]
fn a_failing_disk_that_recovers_is_seeded_by_the_retry() {
    if !support::faultfs::in_mount_namespace("a_failing_disk_that_recovers_is_seeded_by_the_retry")
    {
        return;
    }
    let disk = OnFailingDisk::new(false);
    disk.await_failed_check();
    assert!(disk.skip_a_day_and_see_a_check_fail());
    disk.fs.repair();
    *disk.clock.0.lock().unwrap() += Duration::from_secs(25 * 3600);
    disk.assert_seeds();
    disk.stop();
}

/// A download on a disk that is really full: it stops in a phase of its own,
/// is asked about without being restarted while there is no room, and once
/// there is takes the rest, is checked and completes.
#[test]
#[ignore = "real libtorrent + a full filesystem; run with --ignored"]
fn a_download_on_a_full_disk_resumes_when_space_returns() {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Instant;

    use torrentd_engine as te;
    use torrentd_engine::TorrentEngine;
    use torrentd_engine::TorrentStore;

    if !support::faultfs::in_mount_namespace("a_download_on_a_full_disk_resumes_when_space_returns")
    {
        return;
    }
    const LEN: usize = 4 << 20;
    let data = support::payload(0x26, LEN);
    let torrent = support::single_file_torrent("full-F", &data, PIECE_LEN);
    let ih = libtorrent_safe::info_hash_from_torrent(&torrent).unwrap();
    let mut settings = support::local_seed_settings();
    settings.close_redundant_connections = Some(false);

    let seed_dir = tempfile::tempdir().unwrap();
    std::fs::write(seed_dir.path().join("full-F"), &data).unwrap();
    let seed = Session::new(&settings).unwrap();
    let seeding = seed
        .add_torrent(AddParams::File {
            bytes: torrent.clone(),
            save_path: seed_dir.path().to_str().unwrap().to_owned(),
            flags: TorrentFlags::SEED_MODE,
            trackers: Vec::new(),
        })
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let fs = support::faultfs::SmallFs::mount(dir.path().to_owned(), 2 * LEN);
    let ballast = fs.fill();
    let engine = Arc::new(te::RealEngine::new(&settings).unwrap());
    let deadline = Instant::now() + Duration::from_secs(10);
    let addr = loop {
        let listening = engine.pop_alerts().into_iter().find_map(|a| match a {
            Alert::ListenSucceeded { endpoint, .. } => endpoint.parse::<SocketAddr>().ok(),
            _ => None,
        });
        if let Some(addr) = listening.filter(|a| a.port() != 0) {
            break addr;
        }
        assert!(Instant::now() < deadline, "the session listens");
        std::thread::sleep(Duration::from_millis(10));
    };
    let p = te::ProfileId::new("p");
    let clock = Arc::new(SkippingClock::default());
    let state = Arc::new(te::StateMap::new());
    te::downloads::set_gate(&*engine, &state, &p, te::downloads::Gate::Open);
    let torrents = Arc::new(te::MemoryTorrentStore::new());
    let alerts = te::AlertLoopBuilder::new(
        Arc::new(te::ProfileSource::new(vec![(
            p.clone(),
            Arc::clone(&engine) as Arc<dyn te::TorrentEngine>,
        )])),
        Arc::clone(&state),
        Arc::new(te::MemoryResumeStore::new()),
        Arc::clone(&torrents) as Arc<dyn TorrentStore>,
        Arc::new(te::NoopSink),
        Arc::clone(&clock) as Arc<dyn te::Clock>,
    )
    .spawn();
    te::downloads::add(
        &*engine,
        &state,
        &*torrents,
        &p,
        ih,
        AddParams::File {
            bytes: torrent,
            save_path: dir.path().to_str().unwrap().to_owned(),
            flags: TorrentFlags::UPLOAD_MODE,
            trackers: Vec::new(),
        },
        te::downloads::Start::AtOnce,
    )
    .unwrap();

    // `skip` moves the clock on at each look, for what waits on a timer.
    let until = |what: &str, skip: Duration, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done() {
            assert!(
                Instant::now() < deadline,
                "timed out: {what}; {:?}",
                state.get(&ih)
            );
            *clock.0.lock().unwrap() += skip;
            seed.drain_alerts();
            if seed.torrent_statuses().unwrap()[0].num_peers == 0 {
                seed.connect_peer(seeding, addr).unwrap();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let phase = || state.get(&ih).map(|st| st.phase);
    let stopped = || {
        let h = state.get(&ih)?.handle;
        state.download(&p, h)?.stopped
    };
    // On a tmpfs the hash of a piece that was not written faults too, on the
    // hole it left, and that read error pauses the torrent: the retry resumes
    // it before it waits for room.
    let full = || {
        stopped() == Some(te::downloads::WriteStop::NoSpace)
            && state
                .get(&ih)
                .is_some_and(|st| st.phase == te::TorrentPhase::DiskFull && !st.has_error)
    };
    until("the full disk stops it", Duration::from_secs(5), &full);

    // Asked about again and again, and never restarted into a full disk.
    for _ in 0..5 {
        *clock.0.lock().unwrap() += Duration::from_secs(300);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(stopped(), Some(te::downloads::WriteStop::NoSpace));
    }
    until("it waits as a full disk", Duration::from_secs(5), &full);

    std::fs::remove_file(ballast).unwrap();
    until("it resumes and completes", Duration::from_secs(5), &|| {
        !torrents.is_download(&p, &ih).unwrap()
    });
    assert_eq!(std::fs::read(dir.path().join("full-F")).unwrap(), data);
    assert!(alerts.signal_shutdown(te::ShutdownReason::Test));
    alerts.join().expect("the alert loop");
    assert_eq!(phase(), Some(te::TorrentPhase::Seeding));
    engine.close();
}

/// A download with a seeder that will give it everything takes nothing while
/// its profile's downloads are held, and nothing while the profile is fenced,
/// whatever the gate says; let go of both, it completes.
///
/// The fence is what the daemon's is to a session: the profile's torrents
/// paused, one by one.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn a_held_or_fenced_download_takes_nothing_from_a_willing_seeder() {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Instant;

    use torrentd_engine as te;
    use torrentd_engine::downloads::Gate;
    use torrentd_engine::downloads::Hold;
    use torrentd_engine::TorrentEngine;
    use torrentd_engine::TorrentStore;

    let data = support::payload(0x27, FILE_LEN);
    let torrent = support::single_file_torrent("held-F", &data, PIECE_LEN);
    let ih = libtorrent_safe::info_hash_from_torrent(&torrent).unwrap();
    let mut settings = support::local_seed_settings();
    settings.close_redundant_connections = Some(false);

    let seed_dir = tempfile::tempdir().unwrap();
    std::fs::write(seed_dir.path().join("held-F"), &data).unwrap();
    let seeder = || {
        let session = Session::new(&settings).unwrap();
        let params = AddParams::File {
            bytes: torrent.clone(),
            save_path: seed_dir.path().to_str().unwrap().to_owned(),
            flags: TorrentFlags::SEED_MODE,
            trackers: Vec::new(),
        };
        let handle = session.add_torrent(params).unwrap();
        (session, handle)
    };

    let dir = tempfile::tempdir().unwrap();
    let engine = Arc::new(te::RealEngine::new(&settings).unwrap());
    let deadline = Instant::now() + Duration::from_secs(10);
    let addr = loop {
        let listening = engine.pop_alerts().into_iter().find_map(|a| match a {
            Alert::ListenSucceeded { endpoint, .. } => endpoint.parse::<SocketAddr>().ok(),
            _ => None,
        });
        if let Some(addr) = listening.filter(|a| a.port() != 0) {
            break addr;
        }
        assert!(Instant::now() < deadline, "the session listens");
        std::thread::sleep(Duration::from_millis(10));
    };
    let p = te::ProfileId::new("p");
    let state = Arc::new(te::StateMap::new());
    let gate = |gate| te::downloads::set_gate(&*engine, &state, &p, gate);
    let torrents = Arc::new(te::MemoryTorrentStore::new());
    let alerts = te::AlertLoopBuilder::new(
        Arc::new(te::ProfileSource::new(vec![(
            p.clone(),
            Arc::clone(&engine) as Arc<dyn te::TorrentEngine>,
        )])),
        Arc::clone(&state),
        Arc::new(te::MemoryResumeStore::new()),
        Arc::clone(&torrents) as Arc<dyn TorrentStore>,
        Arc::new(te::NoopSink),
        Arc::new(te::SystemClock),
    )
    .spawn();
    gate(Gate::Held(Hold::LowSpace));
    let h = te::downloads::add(
        &*engine,
        &state,
        &*torrents,
        &p,
        ih,
        AddParams::File {
            bytes: torrent.clone(),
            save_path: dir.path().to_str().unwrap().to_owned(),
            flags: TorrentFlags::UPLOAD_MODE,
            trackers: Vec::new(),
        },
        te::downloads::Start::AtOnce,
    )
    .unwrap();

    let connected = |(session, handle): &(Session, te::TorrentHandle)| {
        session.drain_alerts();
        let connected = session.torrent_statuses().unwrap()[0].num_peers > 0;
        if !connected {
            session.connect_peer(*handle, addr).unwrap();
        }
        connected
    };
    // Two seconds with a seeder on offer throughout; returns whether it was
    // ever connected. One seeder each time: a refused one waits a minute
    // before it dials again.
    let took_nothing = |what: &str| {
        let seeder = seeder();
        let mut seen = false;
        for _ in 0..20 {
            seen |= connected(&seeder);
            let c = engine.download_counters(h).unwrap();
            assert_eq!(c.total_payload_download, 0, "{what}");
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!dir.path().join("held-F").exists(), "{what}");
        seen
    };
    // A phase follows the statuses the alert loop asks for every few seconds.
    let reads = |phase: te::TorrentPhase| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while state.get(&ih).map(|st| st.phase) != Some(phase) {
            assert!(
                Instant::now() < deadline,
                "it reads {phase:?}; {:?}",
                state.get(&ih)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };

    reads(te::TorrentPhase::DiskFull);
    assert!(took_nothing("held for space"), "the seeder was there");
    gate(Gate::Held(Hold::DirMissing));
    assert!(took_nothing("its directory missing"), "the seeder was");
    reads(te::TorrentPhase::Incomplete);

    engine.pause_torrent(h).unwrap();
    gate(Gate::Open);
    reads(te::TorrentPhase::Paused);
    took_nothing("fenced, with the gate open");

    engine.resume_torrent(h).unwrap();
    let seeder = seeder();
    let deadline = Instant::now() + Duration::from_secs(90);
    while torrents.is_download(&p, &ih).unwrap() {
        assert!(
            Instant::now() < deadline,
            "it completes; {:?}",
            state.get(&ih)
        );
        connected(&seeder);
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(std::fs::read(dir.path().join("held-F")).unwrap(), data);
    assert!(alerts.signal_shutdown(te::ShutdownReason::Test));
    alerts.join().expect("the alert loop");
    engine.close();
}

/// The HTTP API's per-torrent queries, through `RealEngine` against a real
/// session: details, files and trackers for a seeded torrent with metadata,
/// the metadata-less shape of a magnet, and `TorrentNotFound` once removed.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn engine_queries_report_details_files_and_trackers() {
    use torrentd_engine::EngineError;
    use torrentd_engine::RealEngine;
    use torrentd_engine::TorrentEngine;

    let dir = tempfile::tempdir().unwrap();
    let save = dir.path().to_str().unwrap().to_string();
    let data = support::payload(7, FILE_LEN);
    std::fs::write(dir.path().join("query-A"), &data).unwrap();
    // Prepend an announce URL to the generated torrent: `announce` sorts
    // before `info`, so the result is still a canonical bencoded dict. The
    // port is closed; the torrent never needs the tracker to answer.
    let tracker = "http://127.0.0.1:1/announce";
    let plain = support::single_file_torrent("query-A", &data, PIECE_LEN);
    let mut torrent = format!("d8:announce{}:{tracker}", tracker.len()).into_bytes();
    torrent.extend_from_slice(&plain[1..]);

    let engine = RealEngine::new(&support::local_seed_settings()).unwrap();
    let h = engine
        .add_torrent(AddParams::File {
            bytes: torrent,
            save_path: save.clone(),
            flags: TorrentFlags::SEED_MODE,
            trackers: Vec::new(),
        })
        .unwrap();
    engine.set_upload_limit(h, 123_456).unwrap();

    let d = engine.torrent_details(h).unwrap();
    assert_eq!(d.name.as_deref(), Some("query-A"));
    assert!(d.has_metadata);
    assert_eq!(d.total_size, Some(FILE_LEN as u64));
    assert_eq!(d.save_path, save);
    assert_eq!(d.upload_limit, Some(123_456));
    assert!(d.added_at.is_some_and(|t| t > 1_600_000_000), "{d:?}");

    let files = engine.torrent_files(h).unwrap().expect("metadata present");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].index, 0);
    assert_eq!(files[0].path, "query-A");
    assert_eq!(files[0].size, FILE_LEN as u64);
    assert_eq!(files[0].priority, 4, "libtorrent's default priority");
    // SEED_MODE assumes every piece, so a seed reports the whole file.
    let mut downloaded = files[0].downloaded;
    for _ in 0..100 {
        if downloaded == FILE_LEN as u64 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        downloaded = engine.torrent_files(h).unwrap().unwrap()[0].downloaded;
    }
    assert_eq!(downloaded, FILE_LEN as u64);

    let trackers = engine.torrent_trackers(h).unwrap();
    assert_eq!(trackers.len(), 1);
    assert_eq!(trackers[0].url, tracker);
    assert_eq!(trackers[0].tier, 0);
    assert!(!trackers[0].verified);

    // A magnet has no metadata: details say so and there is no file list.
    let m = engine
        .add_torrent(AddParams::Magnet {
            uri: "magnet:?xt=urn:btih:0505050505050505050505050505050505050505&dn=pending".into(),
            save_path: save.clone(),
            flags: TorrentFlags::PAUSED | TorrentFlags::UPLOAD_MODE,
        })
        .unwrap();
    let md = engine.torrent_details(m).unwrap();
    assert!(!md.has_metadata);
    assert_eq!(md.total_size, None);
    assert_eq!(md.name.as_deref(), Some("pending"));
    assert_eq!(md.upload_limit, None, "unlimited by default");
    assert_eq!(engine.torrent_files(m).unwrap(), None);

    // Once removed, every query is TorrentNotFound rather than a shim error.
    engine.remove_torrent(h, false).unwrap();
    for err in [
        engine.torrent_details(h).map(|_| ()).unwrap_err(),
        engine.torrent_files(h).map(|_| ()).unwrap_err(),
        engine.torrent_trackers(h).map(|_| ()).unwrap_err(),
    ] {
        assert!(
            matches!(
                err,
                EngineError::Safe(libtorrent_safe::Error::TorrentNotFound(ih)) if ih == h.infohash
            ),
            "{err:?}"
        );
    }
}

/// `RealEngine`'s commands, against a real session: each one a torrent can
/// take reaches it, and each one the session refuses comes back as an error
/// rather than as `Ok`; the session-wide ones (settings, saved state, pause,
/// stats) do what they say.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn engine_commands_reach_the_session_and_its_refusals_come_back() {
    use libtorrent_safe::MoveFlags;
    use libtorrent_safe::TorrentHandle;
    use torrentd_engine::RealEngine;
    use torrentd_engine::TorrentEngine;

    let dir = tempfile::tempdir().unwrap();
    let moved = tempfile::tempdir().unwrap();
    let data = support::payload(9, FILE_LEN);
    std::fs::write(dir.path().join("commands"), &data).unwrap();
    let settings = support::local_seed_settings();
    let engine = RealEngine::new(&settings).unwrap();
    assert!(
        format!("{engine:?}").starts_with("RealEngine"),
        "{engine:?}"
    );

    let h = engine
        .add_torrent(AddParams::File {
            bytes: support::single_file_torrent("commands", &data, PIECE_LEN),
            save_path: dir.path().to_str().unwrap().to_string(),
            flags: TorrentFlags::SEED_MODE,
            trackers: Vec::new(),
        })
        .unwrap();

    // A priority set is the priority the file list then reports.
    engine.set_file_priority(h, 0, 1).unwrap();
    let mut priority = None;
    for _ in 0..100 {
        priority = engine.torrent_files(h).unwrap().map(|f| f[0].priority);
        if priority == Some(1) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(priority, Some(1), "the file's priority after setting it");

    engine.force_reannounce(h).unwrap();
    engine.force_recheck(h).unwrap();
    engine.resume_torrent(h).unwrap();
    engine.enforce_no_download(h).unwrap();
    engine
        .move_storage(h, moved.path().to_str().unwrap(), MoveFlags::DontReplace)
        .unwrap();

    // A handle the session never issued: every command is refused.
    let gone = TorrentHandle {
        id: 999_999,
        infohash: h.infohash,
    };
    for (op, refused) in [
        ("resume_torrent", engine.resume_torrent(gone)),
        ("set_file_priority", engine.set_file_priority(gone, 0, 1)),
        ("force_recheck", engine.force_recheck(gone)),
        ("force_reannounce", engine.force_reannounce(gone)),
        ("enforce_no_download", engine.enforce_no_download(gone)),
        (
            "move_storage",
            engine.move_storage(gone, moved.path().to_str().unwrap(), MoveFlags::DontReplace),
        ),
    ] {
        assert!(refused.is_err(), "{op} on an unknown handle: {refused:?}");
    }

    // Settings libtorrent cannot take are refused, and ones it can are not.
    let mut out_of_range = settings.clone();
    out_of_range.connections_limit = Some(u32::MAX);
    assert!(engine.apply_settings(&out_of_range).is_err());
    engine.apply_settings(&settings).unwrap();

    // The saved state is a bencoded dictionary a new session restores from.
    let state = engine.session_state().unwrap();
    assert!(
        state.len() > 2 && state.first() == Some(&b'd') && state.last() == Some(&b'e'),
        "{state:?}"
    );
    let restored = RealEngine::from_session(Session::with_state(&settings, &state).unwrap());
    restored.close();

    assert!(!engine.session_paused().unwrap());
    engine.pause_session().unwrap();
    assert!(
        engine.session_paused().unwrap(),
        "paused after pause_session"
    );
    engine.resume_session().unwrap();
    assert!(
        !engine.session_paused().unwrap(),
        "running after resume_session"
    );

    // Stats are posted only when asked for.
    while !engine.pop_alerts().is_empty() {}
    engine.post_stats();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut counters = None;
    while counters.is_none() && std::time::Instant::now() < deadline {
        counters = engine.pop_alerts().into_iter().find_map(|a| match a {
            Alert::SessionStats { counters, .. } => Some(counters),
            _ => None,
        });
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        counters.is_some_and(|c| !c.is_empty()),
        "post_stats brings a session_stats alert with its counters"
    );
    assert_eq!(engine.alert_translate_errors(), 0, "every alert translated");
}

/// A torrent added with the download opt-in takes the whole payload from a
/// seeder, and `total_payload_download` and `download_counters` count it:
/// the mirror of the willing-seeder scenario, where both stay at zero.
#[test]
#[ignore = "real libtorrent + disk + loopback peers; run with --ignored"]
fn an_opted_in_torrent_downloads_the_payload_and_counts_it() {
    use std::net::Ipv4Addr;
    use std::net::SocketAddr;
    use std::time::Instant;

    let settings = support::local_seed_settings();
    let data = support::payload(0x31, FILE_LEN);
    let torrent = support::single_file_torrent("opted-in", &data, PIECE_LEN);

    let seed_dir = tempfile::tempdir().unwrap();
    std::fs::write(seed_dir.path().join("opted-in"), &data).unwrap();
    let seed = Session::new(&settings).unwrap();
    let seeding = seed
        .add_torrent(AddParams::File {
            bytes: torrent.clone(),
            save_path: seed_dir.path().to_str().unwrap().to_string(),
            flags: TorrentFlags::SEED_MODE,
            trackers: Vec::new(),
        })
        .unwrap();
    let mut port = None;
    let mut seeds = false;
    support::pump_until(&seed, Duration::from_secs(20), |alert| {
        match alert {
            Alert::ListenSucceeded { endpoint, .. } => {
                port = port.or_else(|| {
                    endpoint
                        .rsplit_once(':')
                        .and_then(|(_, p)| p.parse::<u16>().ok())
                        .filter(|p| *p != 0)
                });
            }
            Alert::StateUpdate { statuses, .. } => {
                seeds |= statuses
                    .iter()
                    .any(|s| s.handle.id == seeding.id && s.is_seeding);
            }
            _ => {}
        }
        (port.is_some() && seeds).then_some(())
    })
    .expect("the seeder listens and seeds");
    let seeder = SocketAddr::from((Ipv4Addr::LOCALHOST, port.unwrap()));

    let fetch_dir = tempfile::tempdir().unwrap();
    let fetch = Session::new(&settings).unwrap();
    let h = fetch
        .add_torrent_download(AddParams::File {
            bytes: torrent,
            save_path: fetch_dir.path().to_str().unwrap().to_string(),
            flags: TorrentFlags::empty(),
            trackers: Vec::new(),
        })
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut dialled: Option<Instant> = None;
    let mut taken = 0;
    while taken < FILE_LEN as u64 {
        assert!(
            Instant::now() < deadline,
            "the opted-in torrent takes the payload; it has {taken} of {FILE_LEN}"
        );
        seed.drain_alerts();
        fetch.drain_alerts();
        if dialled.is_none_or(|t| t.elapsed() > Duration::from_secs(1)) {
            fetch.connect_peer(h, seeder).unwrap();
            dialled = Some(Instant::now());
        }
        taken = fetch.total_payload_download(h).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    let counters = fetch.download_counters(h).unwrap();
    assert!(
        counters.total_payload_download >= FILE_LEN as u64,
        "{counters:?}"
    );
    assert_eq!(counters.total_wanted, FILE_LEN as u64, "{counters:?}");
}

/// What a padded torrent that has every piece reports: its files whole, the
/// pad file with them, and fewer bytes done than its size, which counts the
/// padding. A download's resume data waits for its writes by the first.
#[test]
#[ignore = "real libtorrent + disk; run with --ignored"]
fn a_padded_seed_has_every_file_whole_and_fewer_bytes_done_than_its_size() {
    use sha1::Digest;
    use sha1::Sha1;

    const PIECE: usize = 16 * 1024;
    let (a, b) = (support::payload(0x26, 1000), support::payload(0x27, PIECE));
    let pad = PIECE - a.len();
    let mut torrent = format!(
        "d4:infod5:filesld6:lengthi{}e4:pathl1:aeed4:attr1:p6:lengthi{pad}e4:pathl4:.pad5:{pad}ee\
         d6:lengthi{PIECE}e4:pathl1:beee4:name6:padded12:piece lengthi{PIECE}e6:pieces40:",
        a.len(),
    )
    .into_bytes();
    let first = [&a[..], &vec![0; pad]].concat();
    for piece in [&first, &b] {
        torrent.extend_from_slice(&Sha1::digest(piece));
    }
    torrent.extend_from_slice(b"ee");

    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("padded")).unwrap();
    std::fs::write(dir.path().join("padded/a"), &a).unwrap();
    std::fs::write(dir.path().join("padded/b"), &b).unwrap();
    let session = Session::new(&support::local_seed_settings()).unwrap();
    let h = session
        .add_torrent(AddParams::File {
            bytes: torrent,
            save_path: dir.path().to_str().unwrap().to_string(),
            flags: TorrentFlags::UPLOAD_MODE,
            trackers: Vec::new(),
        })
        .unwrap();
    assert!(support::wait_for_seeding(
        &session,
        h,
        Duration::from_secs(15)
    ));
    let files = session.torrent_files(h).unwrap().unwrap();
    assert_eq!(files.len(), 3);
    assert!(files.iter().all(|f| f.downloaded == f.size), "{files:?}");
    let size = session.torrent_details(h).unwrap().total_size;
    assert_eq!(size, Some(2 * PIECE as u64));
    let done = session.download_counters(h).unwrap().total_done;
    assert_eq!(done, (a.len() + b.len()) as u64);
}
