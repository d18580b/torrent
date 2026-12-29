//! The gate: what a profile's downloads do while they may not write.

use super::*;

const HELD: [Gate; 2] = [Gate::Held(Hold::LowSpace), Gate::Held(Hold::DirMissing)];

impl World {
    fn gate(&self, gate: Gate) {
        set_gate(&*self.mock, &self.state, &p(), gate);
    }

    /// Everything the session was told to start or stop, in order.
    fn told(&self) -> Vec<bool> {
        let calls = self.mock.calls();
        calls
            .iter()
            .filter_map(|c| match c {
                RecordedCall::SetDownload { enable, .. } => Some(*enable),
                _ => None,
            })
            .collect()
    }
}

/// A profile nobody opened the gate of takes no download, at any add, and
/// loses no record to the refusal.
#[test]
fn a_profile_that_does_not_download_is_refused_one() {
    let mock = MockEngine::new();
    let (state, torrents) = (StateMap::new(), MemoryTorrentStore::new());
    let (ih, params) = magnet(1);
    let r = add(&mock, &state, &torrents, &p(), ih, params, Start::AtOnce);
    assert!(matches!(r, Err(AddDownloadError::Off)), "{r:?}");
    assert!(!torrents.is_download(&p(), &ih).unwrap());

    torrents.record_download(&p(), &ih).unwrap();
    // Another profile's open gate opens nothing here.
    set_gate(&mock, &state, &ProfileId::new("q"), Gate::Open);
    let (_, params) = magnet(1);
    let r = boot_add(&mock, &state, &torrents, ih, params);
    assert!(matches!(r, Err(AddDownloadError::Off)), "{r:?}");
    assert!(torrents.is_download(&p(), &ih).unwrap());
    assert!(mock.calls().is_empty(), "nothing reached the session");
    assert!(state.downloads().is_empty());

    // What is no download loads whatever the gate says.
    let (seed, params) = magnet(2);
    boot_add(&mock, &state, &torrents, seed, params).unwrap();
}

#[test]
fn a_missing_directory_refuses_an_add_and_a_short_one_makes_it_wait() {
    let w = World::new();
    w.gate(Gate::Held(Hold::DirMissing));
    let (ih, params) = magnet(1);
    let r = add(
        &*w.mock,
        &w.state,
        &w.torrents,
        &p(),
        ih,
        params,
        Start::AtOnce,
    );
    assert!(matches!(r, Err(AddDownloadError::DirMissing)), "{r:?}");
    w.torrents.record_download(&p(), &ih).unwrap();
    let (_, params) = magnet(1);
    let r = boot_add(&w.mock, &w.state, &w.torrents, ih, params);
    assert!(matches!(r, Err(AddDownloadError::DirMissing)), "{r:?}");
    assert!(w.torrents.is_download(&p(), &ih).unwrap());
    assert!(w.mock.calls().is_empty());

    w.gate(Gate::Held(Hold::LowSpace));
    let h = w.add(1);
    assert_eq!(w.told(), [false], "stopped as it was added");
    w.status(h, 3, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.phase(h), TorrentPhase::DiskFull);
    w.gate(Gate::Open);
    assert_eq!(w.told(), [false, true]);
    assert_eq!(w.phase(h), TorrentPhase::Downloading);
}

/// Closing the gate stops a download, no status restarts it, and opening it
/// restarts it without taking a stale upload mode for a failed write.
#[test]
fn a_held_download_stays_stopped_until_the_gate_opens() {
    for (gate, phase) in [
        (HELD[0], TorrentPhase::DiskFull),
        (HELD[1], TorrentPhase::Incomplete),
    ] {
        let w = World::new();
        let h = w.add(1);
        w.status(h, 3, TorrentFlags::empty());
        w.gate(gate);
        assert_eq!(w.told(), [false], "{gate:?}");
        assert_eq!(w.phase(h), phase, "{gate:?}");
        w.gate(gate);
        assert_eq!(w.told(), [false], "{gate:?}: said once");
        w.status(h, 3, TorrentFlags::UPLOAD_MODE);
        assert_eq!(w.phase(h), phase, "{gate:?}");
        let d = w.download(h).unwrap();
        assert_eq!(d.stopped, None, "{gate:?}: no write failed");
        // Out of upload mode all the same: put back, never left taking.
        w.status(h, 3, TorrentFlags::empty());
        assert_eq!(w.told(), [false, false], "{gate:?}");
        // Nor does a forbidden flag's correction let it out.
        w.status(h, 3, TorrentFlags::AUTO_MANAGED);
        assert_eq!(w.last_set(), Some(false), "{gate:?}");

        w.gate(Gate::Open);
        assert_eq!(w.last_set(), Some(true), "{gate:?}");
        assert_eq!(w.phase(h), TorrentPhase::Downloading, "{gate:?}");
        // From before it opened.
        w.status(h, 3, TorrentFlags::UPLOAD_MODE);
        assert_eq!(w.download(h).unwrap().stopped, None, "{gate:?}");
        w.status(h, 3, TorrentFlags::empty());
        // And from here an upload mode nobody explains is a lost alert again.
        w.status(h, 3, TorrentFlags::UPLOAD_MODE);
        let stopped = w.download(h).unwrap().stopped;
        assert_eq!(stopped, Some(WriteStop::Refused), "{gate:?}");
    }
}

/// What the session refuses is asked of it again by the next call, in both
/// directions.
#[test]
fn a_stop_or_a_restart_that_failed_is_tried_again() {
    let w = World::new();
    w.add(1);
    w.mock.inject_error("set_download", injected());
    w.gate(HELD[0]);
    w.gate(HELD[0]);
    assert_eq!(w.told(), [false, false]);
    w.mock.inject_error("set_download", injected());
    w.gate(Gate::Open);
    w.gate(Gate::Open);
    assert_eq!(w.told(), [false, false, true, true]);
}

/// A gate that closes again before any status shows the restart stops the
/// download again: the disk went twice within one status interval. So does
/// one that closes after the retry restarted a download the gate had held.
#[test]
fn a_gate_that_closes_before_the_next_status_stops_the_download_again() {
    let w = World::new();
    let h = w.add(1);
    for _ in 0..2 {
        w.gate(HELD[1]);
        assert_eq!(w.last_set(), Some(false));
        w.gate(Gate::Open);
        assert_eq!(w.last_set(), Some(true));
        w.gate(Gate::Open);
    }
    assert_eq!(w.told(), [false, true, false, true], "each said once");

    w.status(h, 3, TorrentFlags::empty());
    w.file_error(h, libc::EDQUOT, "file_write");
    w.gate(HELD[0]);
    w.gate(Gate::Open);
    drive(&*w.mock, &w.state, &p(), h, true).unwrap();
    w.gate(HELD[1]);
    assert_eq!(w.last_set(), Some(false));
}

/// Only its own profile's downloads follow a gate, and one a failed write
/// stopped is left to the retry when it opens.
#[test]
fn a_gate_moves_only_the_downloads_that_are_its_own_to_move() {
    let w = World::new();
    let h = w.add(1);
    set_gate(&*w.mock, &w.state, &ProfileId::new("q"), HELD[1]);
    assert_eq!(w.told(), [false; 0]);

    w.status(h, 3, TorrentFlags::empty());
    w.file_error(h, libc::EDQUOT, "file_write");
    w.gate(HELD[0]);
    assert_eq!(w.told(), [false], "its pause may be resumed");
    w.gate(Gate::Open);
    assert_eq!(w.told(), [false]);
}

/// A finished download completes with the reserve gone, since completing
/// writes no payload, and not with its directory gone.
#[test]
fn a_download_finishes_short_of_space_and_not_without_its_directory() {
    let w = World::new();
    let h = w.add(1);
    w.gate(HELD[0]);
    w.has(h, SIZE);
    w.finished(h);
    assert_eq!(w.download(h).unwrap().stage, DownloadStage::Flushing);

    // Its last blocks may have gone with the disk: taken back, and nothing
    // saved, settled or checked until the directory is back.
    w.gate(HELD[1]);
    let d = w.download(h).unwrap();
    assert_eq!((d.stage, d.recheck), (DownloadStage::Fetching, true));
    on_queued_writes(0, &w.ctx());
    w.settle();
    w.finished(h);
    w.status(h, 5, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.rechecks(), 0);
    assert_eq!(w.download(h).unwrap().stage, DownloadStage::Fetching);
    assert!(w.recorded(h));

    w.gate(Gate::Open);
    w.status(h, 5, TorrentFlags::empty());
    assert_eq!(w.rechecks(), 1, "checked before it completes");
    w.status(h, 5, TorrentFlags::empty());
    assert_eq!(w.download(h).unwrap().stage, DownloadStage::Flushing);
}

/// Resume data saved while a check is due may claim what was lost. The next
/// boot checks the payload before it completes all the same.
#[test]
fn a_check_still_due_at_a_restart_is_made_by_the_next_boot() {
    let w = World::new();
    let h = w.add(1);
    w.has(h, SIZE / 2);
    w.save_answered(h);
    let due = || w.torrents.download_needs_check(&p(), &h.infohash).unwrap();
    assert!(!due(), "nothing was lost");
    w.gate(Gate::Held(Hold::DirMissing));
    w.gate(Gate::Open);
    w.save_answered(h);
    assert!(w.saved(h) && due());

    let next = World {
        torrents: w.torrents,
        ..World::new()
    };
    let (ih, params) = magnet(1);
    let h = boot_add(&next.mock, &next.state, &next.torrents, ih, params).unwrap();
    next.track(h);
    next.has(h, SIZE);
    next.status(h, 5, TorrentFlags::empty());
    assert_eq!(next.rechecks(), 1, "checked, not completed");
    assert_eq!(next.download(h).unwrap().stage, DownloadStage::Fetching);
    next.status(h, 5, TorrentFlags::empty());
    assert_eq!(next.download(h).unwrap().stage, DownloadStage::Flushing);
    assert_eq!(next.rechecks(), 1);
}
