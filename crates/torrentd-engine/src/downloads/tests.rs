use std::sync::Arc;

use libtorrent_safe::alert::AlertHeader;
use libtorrent_safe::Alert;
use libtorrent_safe::AlertKind;
use libtorrent_safe::DownloadCounters;
use libtorrent_safe::ResumeData;
use libtorrent_safe::TorrentDetails;
use libtorrent_safe::TorrentFile;

use super::*;
use crate::clock::Clock;
use crate::clock::MockClock;
use crate::handlers;
use crate::metrics::RecordingSink;
use crate::mock::MockEngine;
use crate::mock::RecordedCall;
use crate::resume_store::MemoryResumeStore;
use crate::resume_store::ResumeStoreError;
use crate::resume_store::Scan;
use crate::source::ProfileSource;
use crate::state::RetryState;
use crate::torrent_store::FsTorrentStore;
use crate::torrent_store::MemoryTorrentStore;

mod gate;
mod watch;

const SIZE: u64 = 4096;

fn magnet(b: u8) -> (InfoHash, AddParams) {
    let ih = InfoHash([b; 20]);
    let params = AddParams::Magnet {
        uri: format!("magnet:?xt=urn:btih:{}", ih.to_hex()),
        save_path: "/nowhere".into(),
        flags: TorrentFlags::UPLOAD_MODE,
    };
    (ih, params)
}

fn file(index: u32, path: &str, size: u64, downloaded: u64) -> TorrentFile {
    TorrentFile {
        index,
        path: path.into(),
        size,
        downloaded,
        priority: 4,
    }
}

fn p() -> ProfileId {
    ProfileId::new("p")
}

/// A state map in which `p`'s downloads may write.
fn downloading_state(mock: &MockEngine) -> StateMap {
    let state = StateMap::new();
    set_gate(mock, &state, &p(), Gate::Open);
    state
}

/// A daemon's alert-loop side over a mock session.
struct World {
    mock: Arc<MockEngine>,
    engine: Arc<dyn TorrentEngine>,
    state: StateMap,
    resume: MemoryResumeStore,
    torrents: MemoryTorrentStore,
    metrics: RecordingSink,
    clock: MockClock,
    dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let mock = Arc::new(MockEngine::new());
        Self {
            engine: Arc::clone(&mock) as Arc<dyn TorrentEngine>,
            state: downloading_state(&mock),
            mock,
            resume: MemoryResumeStore::new(),
            torrents: MemoryTorrentStore::new(),
            metrics: RecordingSink::new(),
            clock: MockClock::new(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn ctx(&self) -> HandlerCtx<'_> {
        HandlerCtx {
            state: &self.state,
            resume: &self.resume,
            torrents: &self.torrents,
            metrics: &self.metrics,
            clock: &self.clock,
            engine: &self.engine,
            profile_fenced: None,
            fence_hold: None,
            profile_id: p(),
            span: tracing::info_span!("test"),
        }
    }

    fn track(&self, h: TorrentHandle) {
        handlers::add::track_known(h, true, &self.ctx());
        // The add's own first save, answered.
        self.state.dispatch_resume_saves(10);
        self.state.note_resume_settled(&h.infohash);
    }

    fn add(&self, b: u8) -> TorrentHandle {
        let (ih, params) = magnet(b);
        let h = add(
            &*self.mock,
            &self.state,
            &self.torrents,
            &p(),
            ih,
            params,
            Start::AtOnce,
        )
        .unwrap();
        self.track(h);
        self.mock.set_torrent_details(
            h,
            TorrentDetails {
                has_metadata: true,
                total_size: Some(SIZE),
                save_path: self.dir.path().to_string_lossy().into_owned(),
                ..MockEngine::default_details()
            },
        );
        self.has(h, 0);
        h
    }

    /// The session has `done` bytes of `h`.
    fn has(&self, h: TorrentHandle, done: u64) {
        self.mock
            .set_torrent_files(h, Some(vec![file(0, "f", SIZE, done)]));
        self.mock.set_download_counters(
            h,
            DownloadCounters {
                total_done: done,
                total_wanted: SIZE,
                total_wanted_done: done,
                ..Default::default()
            },
        );
    }

    fn status(&self, h: TorrentHandle, state: u32, flags: TorrentFlags) {
        self.status_finished(h, state, flags, matches!(state, 4 | 5));
    }

    fn status_finished(
        &self,
        h: TorrentHandle,
        state: u32,
        flags: TorrentFlags,
        is_finished: bool,
    ) {
        self.apply(Self::view(h, state, flags, is_finished));
    }

    /// libtorrent has paused `h` with an error.
    fn status_error_paused(&self, h: TorrentHandle) {
        self.apply(TorrentStatusView {
            has_error: true,
            ..Self::view(h, 3, TorrentFlags::PAUSED, false)
        });
    }

    fn apply(&self, s: TorrentStatusView) {
        handlers::state_update::apply(&s, &self.ctx());
    }

    fn view(
        h: TorrentHandle,
        state: u32,
        flags: TorrentFlags,
        is_finished: bool,
    ) -> TorrentStatusView {
        TorrentStatusView {
            handle: h,
            state,
            flags: flags.bits(),
            total_uploaded: 0,
            total_payload_uploaded: 0,
            upload_rate: 0,
            download_rate: 0,
            num_peers: 0,
            num_seeds: 0,
            num_connections: 0,
            progress: 0.0,
            has_metadata: true,
            needs_save_resume: false,
            is_finished,
            is_seeding: state == 5,
            has_error: false,
        }
    }

    fn hdr(h: TorrentHandle, kind: AlertKind) -> AlertHeader {
        AlertHeader {
            kind,
            infohash: Some(h.infohash),
            handle: Some(h),
            timestamp_us: 0,
        }
    }

    fn finished(&self, h: TorrentHandle) {
        let hdr = Self::hdr(h, AlertKind::TorrentFinished);
        handlers::state_update::handle(&Alert::TorrentFinished { hdr }, &mut self.ctx());
    }

    fn file_error(&self, h: TorrentHandle, code: i32, operation: &str) {
        let alert = Alert::FileError {
            hdr: Self::hdr(h, AlertKind::FileError),
            error_code: code,
            filename: "f".into(),
            operation: operation.into(),
            message: String::new(),
        };
        handlers::error::handle(&alert, &mut self.ctx());
    }

    fn save_answered(&self, h: TorrentHandle) {
        self.save_answered_with(h, b"de".to_vec());
    }

    fn save_answered_with(&self, h: TorrentHandle, data: Vec<u8>) {
        let alert = Alert::SaveResumeData {
            hdr: Self::hdr(h, AlertKind::SaveResumeData),
            data: ResumeData::new(data),
        };
        handlers::resume::handle(&alert, &mut self.ctx());
    }

    fn saved(&self, h: TorrentHandle) -> bool {
        self.resume.exists(&p(), &h.infohash).unwrap()
    }

    fn settle(&self) {
        let source = ProfileSource::new(vec![(p(), Arc::clone(&self.engine))]);
        settle_completed(
            &source,
            &self.state,
            &self.resume,
            &self.torrents,
            &self.metrics,
        );
    }

    fn recorded(&self, h: TorrentHandle) -> bool {
        self.torrents.is_download(&p(), &h.infohash).unwrap()
    }

    fn download(&self, h: TorrentHandle) -> Option<Download> {
        self.state.download(&p(), h)
    }

    fn phase(&self, h: TorrentHandle) -> TorrentPhase {
        self.state.get(&h.infohash).unwrap().phase
    }

    /// The last thing the session was told about `h`'s downloading.
    fn last_set(&self) -> Option<bool> {
        self.mock.calls().iter().rev().find_map(|c| match c {
            RecordedCall::SetDownload { enable, .. } => Some(*enable),
            RecordedCall::EnforceNoDownload(_) => Some(false),
            _ => None,
        })
    }

    fn rechecks(&self) -> usize {
        let calls = self.mock.calls();
        calls
            .iter()
            .filter(|c| matches!(c, RecordedCall::ForceRecheck(_)))
            .count()
    }
}

/// Read `ih`'s record and add it by that, as a boot scan does.
fn boot_add(
    mock: &MockEngine,
    state: &StateMap,
    torrents: &dyn TorrentStore,
    ih: InfoHash,
    params: AddParams,
) -> Result<TorrentHandle, AddDownloadError> {
    let intent = read_intent(torrents, &p(), &ih);
    add_at_boot(mock, state, torrents, &p(), ih, params, intent)
}

fn injected() -> EngineError {
    EngineError::MockInjected {
        op: "op",
        message: "no".into(),
    }
}

#[test]
fn an_add_records_its_intent_and_the_next_boot_reads_it() {
    let w = World::new();
    let h = w.add(1);
    assert!(w.recorded(h));
    let d = w.download(h).unwrap();
    assert!(d.recorded && d.is_taking());
    assert_eq!(d.handle, Some(h));

    // The next boot: the same stores, another session and state map.
    let mock = MockEngine::new();
    let state = downloading_state(&mock);
    for b in [1, 2] {
        let (ih, params) = magnet(b);
        let h = boot_add(&mock, &state, &w.torrents, ih, params).unwrap();
        assert_eq!(state.download(&p(), h).is_some(), b == 1);
    }
    let calls = mock.calls();
    assert!(matches!(
        calls[..],
        [
            RecordedCall::AddTorrentDownload(_),
            RecordedCall::AddTorrent(_)
        ]
    ));
    // Another profile's torrent is not covered.
    let other = ProfileId::new("q");
    assert!(!w.torrents.is_download(&other, &h.infohash).unwrap());
    assert!(w.state.download(&other, h).is_none());
}

#[test]
fn a_loaded_torrent_never_gains_the_opt_in() {
    let w = World::new();
    let (ih, params) = magnet(1);
    let h = w.mock.add_torrent(params).unwrap();
    w.track(h);
    let (_, params) = magnet(1);
    let refused = add(
        &*w.mock,
        &w.state,
        &w.torrents,
        &p(),
        ih,
        params,
        Start::AtOnce,
    );
    assert!(matches!(refused, Err(AddDownloadError::AlreadyLoaded)));
    assert!(!w.recorded(h) && w.download(h).is_none());

    let h = w.add(2);
    let (ih, params) = magnet(2);
    let refused = add(
        &*w.mock,
        &w.state,
        &w.torrents,
        &p(),
        ih,
        params,
        Start::AtOnce,
    );
    assert!(matches!(refused, Err(AddDownloadError::AlreadyLoaded)));
    assert!(w.recorded(h) && w.download(h).is_some(), "the first stands");
}

#[test]
fn an_add_the_session_refuses_leaves_no_intent() {
    let w = World::new();
    let (ih, params) = magnet(1);
    w.mock.inject_error("add_torrent_download", injected());
    assert!(add(
        &*w.mock,
        &w.state,
        &w.torrents,
        &p(),
        ih,
        params,
        Start::AtOnce
    )
    .is_err());
    assert!(w.state.downloads().is_empty());
    assert!(!w.torrents.is_download(&p(), &ih).unwrap());

    w.torrents.record_download(&p(), &ih).unwrap();
    w.mock.inject_error("add_torrent_download", injected());
    let (_, params) = magnet(1);
    assert!(boot_add(&w.mock, &w.state, &w.torrents, ih, params).is_err());
    assert!(w.state.downloads().is_empty());
    assert!(
        w.torrents.is_download(&p(), &ih).unwrap(),
        "a boot's failed add keeps the record for the next",
    );
}

#[test]
fn an_intent_that_cannot_be_recorded_puts_the_torrent_under_upload_mode() {
    let w = World::new();
    // A store whose directory is a file: no record can be written to it.
    let blocked = w.dir.path().join("blocked");
    std::fs::write(&blocked, b"").unwrap();
    let torrents = FsTorrentStore::new(&blocked);
    let (ih, params) = magnet(1);
    let r = add(
        &*w.mock,
        &w.state,
        &torrents,
        &p(),
        ih,
        params,
        Start::AtOnce,
    );
    let Err(AddDownloadError::NotRecorded(h, _)) = r else {
        panic!("{r:?}");
    };
    assert!(w.download(h).is_none());
    assert!(
        w.mock.set_download(h, true).is_err(),
        "the opt-in was ended in the session",
    );
}

#[test]
fn a_torrent_keyed_otherwise_by_its_session_gets_no_opt_in() {
    let w = World::new();
    let (_, params) = magnet(1);
    let filed = InfoHash([9; 20]);
    let r = add(
        &*w.mock,
        &w.state,
        &w.torrents,
        &p(),
        filed,
        params,
        Start::AtOnce,
    );
    let Err(AddDownloadError::Rekeyed(h)) = r else {
        panic!("{r:?}");
    };
    assert!(w.mock.set_download(h, true).is_err());
    assert!(w.state.downloads().is_empty());
    assert!(!w.torrents.is_download(&p(), &filed).unwrap());
}

#[test]
fn a_record_no_opt_in_stands_behind_is_removed_with_the_add() {
    let w = World::new();
    let (ih, params) = magnet(1);
    w.torrents.record_download(&p(), &ih).unwrap();
    let h = w.mock.add_torrent(params).unwrap();
    w.track(h);
    assert!(!w.recorded(h));
    let opted = w.add(2);
    assert!(w.recorded(opted));
}

/// One failed read costs a download that boot, not its intent.
#[test]
fn a_record_that_could_not_be_read_is_kept_for_the_next_boot() {
    let w = World::new();
    let torrents = FsTorrentStore::new(w.dir.path());
    let ctx = || HandlerCtx {
        torrents: &torrents,
        ..w.ctx()
    };
    let (ih, params) = magnet(1);
    torrents.record_download(&p(), &ih).unwrap();
    let record = torrents.path_for(&p(), &ih).with_extension("download");
    // A link to itself: neither there nor missing.
    std::fs::remove_file(&record).unwrap();
    std::os::unix::fs::symlink(&record, &record).unwrap();
    assert!(torrents.is_download(&p(), &ih).is_err());

    w.mock.inject_error("add_torrent", injected());
    assert!(boot_add(&w.mock, &w.state, &torrents, ih, params.clone()).is_err());
    let failed = TorrentHandle {
        id: 99,
        infohash: ih,
    };
    assert!(!w.state.intent_unread(&p(), failed), "nothing was added");

    let h = boot_add(&w.mock, &w.state, &torrents, ih, params.clone()).unwrap();
    assert!(w.download(h).is_none());
    assert!(matches!(
        w.mock.calls().last(),
        Some(RecordedCall::AddTorrent(_))
    ));
    std::fs::remove_file(&record).unwrap();
    torrents.record_download(&p(), &ih).unwrap();
    // Its add alert, and an overflow's second look at it.
    for _ in 0..2 {
        handlers::add::track_known(h, true, &ctx());
        assert!(torrents.is_download(&p(), &ih).unwrap());
    }
    assert!(!w.state.intent_unread(&ProfileId::new("q"), h));

    // A torrent added in its place is not the one that was asked about.
    w.state.begin_removal(&p(), h);
    w.state.settle_removal(&p(), &ih, |_| {});
    assert!(!w.state.intent_unread(&p(), h));
    w.mock.remove_torrent(h, false).unwrap();
    let h = w.mock.add_torrent(params).unwrap();
    handlers::add::track_known(h, true, &ctx());
    assert!(!torrents.is_download(&p(), &ih).unwrap());
}

#[test]
fn a_removal_ends_the_opt_in_and_not_a_re_adds() {
    let w = World::new();
    let h = w.add(1);
    w.state.begin_removal(&p(), h);
    w.state.settle_removal(&p(), &h.infohash, |_| {});
    assert!(w.download(h).is_none());

    let h = w.add(2);
    w.state.begin_removal(&p(), h);
    // Added again before the removal's alert: begun, not yet bound.
    w.state.update_download(&p(), h, |d| d.handle = None);
    w.state.settle_removal(&p(), &h.infohash, |_| {});
    assert_eq!(w.state.downloads().len(), 1);
}

#[test]
fn a_stale_handle_is_not_covered() {
    let w = World::new();
    let h = w.add(1);
    let other = TorrentHandle { id: 99, ..h };
    assert!(w.download(other).is_none());
    w.status(other, 3, TorrentFlags::empty());
    assert!(w
        .mock
        .calls()
        .iter()
        .any(|c| matches!(c, RecordedCall::EnforceNoDownload(o) if *o == other)));
}

#[test]
fn a_download_reads_downloading_and_is_left_out_of_upload_mode() {
    let w = World::new();
    let h = w.add(1);
    w.status(h, 3, TorrentFlags::empty());
    assert_eq!(w.phase(h), TorrentPhase::Downloading);
    assert_eq!(w.last_set(), None);
    w.status(h, 3, TorrentFlags::PAUSED);
    assert_eq!(w.phase(h), TorrentPhase::Paused);
    assert_eq!(w.metrics.count_for("upload_mode_reasserts_total"), 0);

    // A forbidden flag is cleared, counted, and costs it nothing else.
    w.status(h, 3, TorrentFlags::AUTO_MANAGED);
    assert_eq!(w.last_set(), Some(true));
    assert_eq!(w.metrics.count_for("upload_mode_reasserts_total"), 1);
    assert!(w.download(h).unwrap().is_taking());
}

#[test]
fn a_bad_piece_from_a_peer_changes_no_phase() {
    let w = World::new();
    let h = w.add(1);
    w.status(h, 3, TorrentFlags::empty());
    let alert = Alert::HashFailed {
        hdr: World::hdr(h, AlertKind::HashFailed),
        piece_index: 0,
    };
    handlers::error::handle(&alert, &mut w.ctx());
    assert_eq!(w.phase(h), TorrentPhase::Downloading);
    assert_eq!(w.metrics.count_for("hash_failures_total"), 1);
}

#[test]
fn completion_waits_for_the_disk_and_then_ends_the_opt_in_for_good() {
    let w = World::new();
    let h = w.add(1);
    w.has(h, SIZE);
    w.finished(h);
    assert_eq!(w.last_set(), Some(false), "stopped at once");
    assert_eq!(w.download(h).unwrap().stage, DownloadStage::Flushing);

    // Resume data now may claim a block still queued for the disk.
    w.save_answered(h);
    assert!(!w.saved(h));
    assert!(w.state.get(&h.infohash).unwrap().resume_write_failed);
    on_queued_writes(1, &w.ctx());
    assert_eq!(w.download(h).unwrap().stage, DownloadStage::Flushing);

    on_queued_writes(0, &w.ctx());
    assert_eq!(
        w.download(h).unwrap().stage,
        DownloadStage::Saving { accepted: false }
    );
    let asked = w.state.dispatch_resume_saves(10);
    assert_eq!(asked, vec![(h.infohash, ResumeFlags::empty())]);
    w.settle();
    assert!(w.recorded(h), "nothing is saved yet");

    w.save_answered(h);
    assert!(w.saved(h));
    assert_eq!(w.metrics.count_for("downloads_completed_total"), 0);
    w.settle();
    assert!(!w.recorded(h) && w.download(h).is_none());
    w.settle();
    assert_eq!(w.metrics.count_for("downloads_completed_total"), 1);
    assert_eq!(w.metrics.count_for("upload_mode_reasserts_total"), 0);
    assert!(
        w.mock.set_download(h, true).is_err(),
        "nothing lifts upload mode again",
    );
    w.status(h, 5, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.phase(h), TorrentPhase::Seeding);
    // Nor does the next boot opt it in.
    let mock = MockEngine::new();
    let state = downloading_state(&mock);
    let (ih, params) = magnet(1);
    boot_add(&mock, &state, &w.torrents, ih, params).unwrap();
    assert!(matches!(mock.calls()[..], [RecordedCall::AddTorrent(_)]));
}

#[test]
fn another_profiles_quiet_disk_settles_nothing_here() {
    let w = World::new();
    let h = w.add(1);
    w.has(h, SIZE);
    w.finished(h);
    let mut other = w.ctx();
    other.profile_id = ProfileId::new("q");
    on_queued_writes(0, &other);
    assert_eq!(w.download(h).unwrap().stage, DownloadStage::Flushing);
}

/// The session's own statistics, by the index this libtorrent gives them:
/// only a finished download moves on, and only while nothing is queued.
#[test]
fn quiet_session_statistics_move_only_finished_downloads_on() {
    let w = World::new();
    let (done, fetching) = (w.add(1), w.add(2));
    w.has(done, SIZE);
    w.finished(done);
    let i = libtorrent_safe::session_stats_metric_index("disk.queued_write_bytes").unwrap();
    let mut counters = vec![0; i + 1];
    counters[i] = 1;
    on_session_stats(&counters, &w.ctx());
    assert_eq!(w.download(done).unwrap().stage, DownloadStage::Flushing);
    counters[i] = 0;
    on_session_stats(&counters, &w.ctx());
    assert_eq!(
        w.download(done).unwrap().stage,
        DownloadStage::Saving { accepted: false }
    );
    assert_eq!(w.download(fetching).unwrap().stage, DownloadStage::Fetching);
}

/// Missing pieces it is not taking read incomplete, as any torrent's do, and
/// only a torrent libtorrent reports downloading can have lost an alert.
#[test]
fn a_download_that_is_not_taking_reads_incomplete() {
    let w = World::new();
    let h = w.add(1);
    w.status(h, 1, TorrentFlags::UPLOAD_MODE);
    assert!(w.download(h).unwrap().is_taking());
    w.state
        .update_download(&p(), h, |d| d.stopped = Some(WriteStop::Refused));
    w.status(h, 3, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.phase(h), TorrentPhase::Incomplete);
}

/// Completion by its status alone, for a finished alert an overflow dropped.
#[test]
fn a_finished_status_completes_too() {
    let w = World::new();
    let h = w.add(1);
    w.has(h, SIZE);
    w.status(h, 5, TorrentFlags::empty());
    assert_eq!(w.download(h).unwrap().stage, DownloadStage::Flushing);
    w.status(h, 5, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.phase(h), TorrentPhase::Seeding);
    // Its upload mode lapsing is put right without ending the opt-in.
    w.status(h, 5, TorrentFlags::empty());
    assert_eq!(w.last_set(), Some(false));
    assert!(w.mock.set_download(h, true).is_ok());
}

/// A check takes a completion back even from a status that still says
/// finished, and a finished state alone, without that bit, completes nothing.
#[test]
fn only_a_finished_state_that_says_finished_completes() {
    let w = World::new();
    let (checked, unsure) = (w.add(1), w.add(2));
    w.has(checked, SIZE);
    w.finished(checked);
    assert_eq!(w.download(checked).unwrap().stage, DownloadStage::Flushing);
    w.status_finished(checked, 1, TorrentFlags::UPLOAD_MODE, true);
    assert_eq!(w.download(checked).unwrap().stage, DownloadStage::Fetching);

    w.has(unsure, SIZE);
    w.status_finished(unsure, 4, TorrentFlags::empty(), false);
    assert_eq!(w.download(unsure).unwrap().stage, DownloadStage::Fetching);
}

#[test]
fn a_torrent_that_wants_nothing_has_not_completed() {
    let w = World::new();
    let h = w.add(1);
    w.mock.set_download_counters(h, DownloadCounters::default());
    w.finished(h);
    assert!(w.download(h).unwrap().is_taking());
    // Nor one whose counters cannot be read, or that could not be stopped.
    w.has(h, SIZE);
    w.mock.inject_error("download_counters", injected());
    w.finished(h);
    assert!(w.download(h).unwrap().is_taking());
    w.mock.inject_error("set_download", injected());
    w.finished(h);
    assert!(w.download(h).unwrap().is_taking());
    w.finished(h);
    assert!(!w.download(h).unwrap().is_taking());
}

#[test]
fn a_completion_settles_only_over_a_save_that_landed() {
    let complete = |w: &World| {
        let h = w.add(1);
        w.has(h, SIZE);
        w.finished(h);
        on_queued_writes(0, &w.ctx());
        w.save_answered(h);
        h
    };
    type Spoil = fn(&World, TorrentHandle);
    let spoils: [(&str, Spoil); 3] = [
        ("its write failed", |w, h| {
            w.state.note_resume_write_failed(&h.infohash)
        }),
        ("its record is not written yet", |w, h| {
            w.state.update_download(&p(), h, |d| d.recorded = false);
        }),
        ("a write failed since", |w, h| {
            w.file_error(h, libc::ENOSPC, "file_write")
        }),
    ];
    for (what, spoil) in spoils {
        let w = World::new();
        let h = complete(&w);
        spoil(&w, h);
        w.settle();
        assert!(w.recorded(h) && w.download(h).is_some(), "{what}");
    }
    let w = World::new();
    let h = complete(&w);
    w.settle();
    assert!(w.download(h).is_none());
}

/// A write queued on the store's writer is not durable: the record stands
/// until the writer has performed it.
#[test]
fn a_completion_waits_for_the_batch_writer() {
    let w = World::new();
    let h = w.add(1);
    w.has(h, SIZE);
    w.finished(h);
    on_queued_writes(0, &w.ctx());
    note_saved(&h.infohash, b"de", &w.ctx());
    let source = ProfileSource::new(vec![(p(), Arc::clone(&w.engine))]);
    settle_completed(&source, &w.state, &Pending(true), &w.torrents, &w.metrics);
    assert!(w.recorded(h));
    settle_completed(&source, &w.state, &Pending(false), &w.torrents, &w.metrics);
    assert!(!w.recorded(h));
}

/// A resume store whose writer still holds every write, or none.
#[derive(Debug)]
struct Pending(bool);

impl ResumeStore for Pending {
    fn scan(&self, _: &ProfileId) -> Result<Scan<ResumeData>, ResumeStoreError> {
        Ok(Scan {
            entries: Vec::new(),
            unreadable: 0,
        })
    }
    fn write(&self, _: &ProfileId, _: &InfoHash, _: &[u8]) -> Result<(), ResumeStoreError> {
        Ok(())
    }
    fn delete(&self, _: &ProfileId, _: &InfoHash) -> Result<(), ResumeStoreError> {
        Ok(())
    }
    fn write_pending(&self, _: &ProfileId, _: &InfoHash) -> bool {
        self.0
    }
}

#[test]
fn a_recheck_takes_an_unsettled_completion_back() {
    let w = World::new();
    let h = w.add(1);
    w.has(h, SIZE);
    w.finished(h);
    on_queued_writes(0, &w.ctx());
    w.has(h, 0);
    w.status(h, 3, TorrentFlags::UPLOAD_MODE);
    assert!(w.download(h).unwrap().is_taking());
    assert_eq!(w.last_set(), Some(true));
}

#[test]
fn a_full_disk_is_its_own_phase_and_is_not_fought() {
    for code in [libc::ENOSPC, libc::EDQUOT] {
        let w = World::new();
        let h = w.add(1);
        w.status(h, 3, TorrentFlags::empty());
        w.file_error(h, code, "file_write");
        assert_eq!(w.phase(h), TorrentPhase::DiskFull, "{code}");
        assert!(w.state.get(&h.infohash).unwrap().retry.is_some());
        w.status(h, 3, TorrentFlags::UPLOAD_MODE);
        assert_eq!(w.phase(h), TorrentPhase::DiskFull, "{code}");
        w.status(h, 5, TorrentFlags::UPLOAD_MODE);
        assert_eq!(w.phase(h), TorrentPhase::DiskFull, "{code}");
        assert_eq!(w.last_set(), None, "{code}");
        // Restarted behind its back: it is downloading, and says so.
        w.status(h, 3, TorrentFlags::empty());
        w.status(h, 3, TorrentFlags::empty());
        assert_eq!(w.phase(h), TorrentPhase::Downloading, "{code}");
    }
    // A torrent that is no download has no such phase.
    let w = World::new();
    let (_, params) = magnet(1);
    let h = w.mock.add_torrent(params).unwrap();
    w.track(h);
    w.file_error(h, libc::ENOSPC, "file_write");
    assert_eq!(w.phase(h), TorrentPhase::DiskError);
}

#[test]
fn other_file_errors_are_told_apart() {
    for (code, operation, stopped) in [
        (libc::EROFS, "file_write", Some(WriteStop::Refused)),
        (libc::EACCES, "file_open", Some(WriteStop::Refused)),
        (libc::EPERM, "file_write", Some(WriteStop::Refused)),
        (libc::EFBIG, "file_write", Some(WriteStop::Refused)),
        (libc::EACCES, "file_read", None),
        (libc::EIO, "file_write", None),
    ] {
        let w = World::new();
        let h = w.add(1);
        w.file_error(h, code, operation);
        let d = w.download(h).unwrap();
        assert_eq!(d.stopped, stopped, "{code} {operation}");
        assert_eq!(d.recheck, operation != "file_read", "{code} {operation}");
        assert_eq!(w.phase(h), TorrentPhase::DiskError, "{code} {operation}");
    }
}

/// The last block of a finished download fails to write, for a reason that
/// stops nothing: the completion is taken back, and nothing settles it.
#[test]
fn a_failed_write_takes_an_unsettled_completion_back() {
    let w = World::new();
    let h = w.add(1);
    w.has(h, SIZE);
    w.finished(h);
    w.file_error(h, libc::EIO, "file_write");
    on_queued_writes(0, &w.ctx());
    let d = w.download(h).unwrap();
    assert_eq!((d.stage, d.recheck), (DownloadStage::Fetching, true));
    w.settle();
    assert!(w.recorded(h));
    // Resumed, it is checked rather than completed.
    w.status(h, 5, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.rechecks(), 1);
    assert!(w.recorded(h));
}

/// The retry gives up on a torrent whose checks are spent. A full disk is
/// waited out all the same.
#[test]
fn a_full_disk_is_retried_however_many_checks_were_spent() {
    let w = World::new();
    let h = w.add(1);
    w.status(h, 3, TorrentFlags::empty());
    w.state.update(&h.infohash, |st| {
        st.disk_errors.checks = RetryState::MAX_CHECKS;
        st.disk_errors.gave_up = true;
    });
    w.file_error(h, libc::ENOSPC, "file_write");
    let st = w.state.get(&h.infohash).unwrap();
    let due = w.clock.now() + RetryState::INITIAL_DELAY;
    assert_eq!(st.retry.unwrap().next_attempt, due);
    assert!(!st.disk_errors.gave_up);
}

/// A stopped download whose retry was disarmed gets it back with a status
/// that shows it running, and not while it is paused or checking.
#[test]
fn a_stopped_download_that_runs_again_has_its_retry_back() {
    let w = World::new();
    let h = w.add(1);
    w.file_error(h, libc::ENOSPC, "file_write");
    w.state.update(&h.infohash, |st| st.retry = None);
    let armed = || w.state.get(&h.infohash).unwrap().retry.is_some();
    w.status(h, 3, TorrentFlags::UPLOAD_MODE | TorrentFlags::PAUSED);
    assert!(!armed(), "paused");
    w.status(h, 1, TorrentFlags::UPLOAD_MODE);
    assert!(!armed(), "checking");
    w.status(h, 3, TorrentFlags::UPLOAD_MODE);
    assert!(armed());
}

#[test]
fn an_upload_mode_nobody_explains_is_retried() {
    let w = World::new();
    let h = w.add(1);
    w.status(h, 3, TorrentFlags::UPLOAD_MODE | TorrentFlags::PAUSED);
    assert!(w.download(h).unwrap().is_taking());
    w.status(h, 3, TorrentFlags::UPLOAD_MODE);
    let d = w.download(h).unwrap();
    assert_eq!((d.stopped, d.recheck), (Some(WriteStop::Refused), true));
    let retry = w.state.get(&h.infohash).unwrap().retry.unwrap();
    assert_eq!(
        retry.next_attempt,
        w.clock.now() + RetryState::INITIAL_DELAY
    );
}

#[test]
fn a_write_that_failed_has_the_payload_checked_before_it_completes() {
    let w = World::new();
    let h = w.add(1);
    w.file_error(h, libc::ENOSPC, "file_write");
    w.has(h, SIZE);
    w.status(h, 5, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.rechecks(), 0, "not while it is stopped");
    w.state.update_download(&p(), h, |d| d.stopped = None);

    w.state
        .update(&h.infohash, |st| st.phase = TorrentPhase::Paused);
    complete(h, &w.ctx());
    assert_eq!(w.rechecks(), 0, "not while it is paused");
    w.status(h, 5, TorrentFlags::empty());
    assert_eq!(w.rechecks(), 1);
    assert_eq!(w.phase(h), TorrentPhase::Checking);
    // The check took every piece back: a report from before it is not
    // believed.
    w.has(h, 0);
    w.status(h, 5, TorrentFlags::empty());
    assert!(w.download(h).unwrap().is_taking());
    assert_eq!(w.rechecks(), 1);

    // The check found them all, and its alert was dropped.
    w.has(h, SIZE);
    w.status(h, 5, TorrentFlags::empty());
    assert_eq!(w.download(h).unwrap().stage, DownloadStage::Flushing);
    assert_eq!(w.rechecks(), 1);
}

/// Neither resume data that may claim lost payload nor the check that would
/// take the claim back goes ahead of the record that a check is due.
#[test]
fn no_save_and_no_check_goes_ahead_of_the_record_that_one_is_due() {
    let w = World::new();
    let h = w.add(1);
    let blocked = w.dir.path().join("blocked");
    std::fs::write(&blocked, b"").unwrap();
    let torrents = FsTorrentStore::new(&blocked);
    let blocked = HandlerCtx {
        torrents: &torrents,
        ..w.ctx()
    };
    w.file_error(h, libc::EIO, "file_write");
    w.status(h, 3, TorrentFlags::empty());
    w.has(h, SIZE / 2);
    assert!(matches!(
        payload_behind(&h.infohash, &blocked),
        PayloadBehind::Unwritten
    ));
    w.has(h, SIZE);
    complete(h, &blocked);
    assert_eq!(w.rechecks(), 0);
    // Its add has yet to write the record.
    w.state.update_download(&p(), h, |d| d.recorded = false);
    complete(h, &w.ctx());
    assert_eq!(w.rechecks(), 0);
    w.state.update_download(&p(), h, |d| d.recorded = true);

    complete(h, &w.ctx());
    assert_eq!(w.rechecks(), 1);
    let due = w.torrents.download_needs_check(&p(), &h.infohash);
    assert!(due.unwrap(), "for resume data from before the check");
}

#[test]
fn progress_is_saved_unless_it_may_claim_unwritten_payload() {
    let w = World::new();
    let h = w.add(1);
    w.has(h, SIZE / 2);
    w.save_answered(h);
    assert!(w.saved(h));

    // Every byte is in, and the finish is not handled yet.
    let w = World::new();
    let h = w.add(1);
    w.has(h, SIZE);
    w.save_answered(h);
    assert!(!w.saved(h));
    w.has(h, 0);
    w.mock.inject_error("torrent_details", injected());
    w.save_answered(h);
    assert!(!w.saved(h), "its files could not be read");

    // The save path is gone: what it held cannot be flushed.
    let w = World::new();
    let h = w.add(1);
    let details = TorrentDetails {
        has_metadata: true,
        total_size: Some(SIZE),
        save_path: "/nonexistent/826".into(),
        ..MockEngine::default_details()
    };
    w.mock.set_torrent_details(h, details);
    w.has(h, SIZE / 2);
    w.save_answered(h);
    assert!(!w.saved(h));
    // Or it is not made yet, for a download that has nothing.
    w.has(h, 0);
    w.save_answered(h);
    assert!(w.saved(h));

    // A torrent that is no download waits for nothing.
    let (_, params) = magnet(2);
    let h = w.mock.add_torrent(params).unwrap();
    w.track(h);
    w.save_answered(h);
    assert!(w.saved(h));
}

/// libtorrent leaves pad files out of a torrent's done bytes and counts them
/// in its size, so the two never meet for a torrent that has any.
#[test]
fn a_padded_torrent_that_has_every_piece_is_not_saved_before_its_writes() {
    let w = World::new();
    let h = w.add(1);
    let details = TorrentDetails {
        total_size: Some(2 * SIZE),
        ..w.mock.torrent_details(h).unwrap()
    };
    w.mock.set_torrent_details(h, details);
    let has = |f, pad| {
        w.has(h, f);
        let files = vec![file(0, "f", SIZE, f), file(1, ".pad/1", SIZE, pad)];
        w.mock.set_torrent_files(h, Some(files));
        w.save_answered(h);
    };
    has(SIZE, SIZE);
    assert!(!w.saved(h));
    has(SIZE / 2, 0);
    assert!(w.saved(h));
}

#[test]
fn a_downloads_saves_are_queued_between_sweeps() {
    let w = World::new();
    let h = w.add(1);
    let (_, params) = magnet(2);
    let seed = w.mock.add_torrent(params).unwrap();
    w.track(seed);
    queue_saves(&w.state);
    assert!(w.state.dispatch_resume_saves(10).is_empty(), "unchanged");
    for ih in [h.infohash, seed.infohash] {
        w.state.update(&ih, |st| st.needs_save_resume = true);
    }
    queue_saves(&w.state);
    assert_eq!(
        w.state.dispatch_resume_saves(10),
        vec![(h.infohash, ResumeFlags::ONLY_IF_MODIFIED)]
    );
    w.state.note_resume_settled(&h.infohash);
    // A completion whose save went unanswered is asked for again.
    w.state
        .update(&h.infohash, |st| st.needs_save_resume = false);
    w.state.update_download(&p(), h, |d| {
        d.stage = DownloadStage::Saving { accepted: false }
    });
    queue_saves(&w.state);
    assert_eq!(
        w.state.dispatch_resume_saves(10),
        vec![(h.infohash, ResumeFlags::empty())]
    );
}

#[test]
fn the_record_goes_with_the_torrent_in_either_store() {
    let dir = tempfile::tempdir().unwrap();
    let (fs, memory) = (FsTorrentStore::new(dir.path()), MemoryTorrentStore::new());
    let ih = InfoHash([7; 20]);
    for store in [&fs as &dyn TorrentStore, &memory] {
        assert!(!store.is_download(&p(), &ih).unwrap());
        store.record_download(&p(), &ih).unwrap();
        assert!(store.is_download(&p(), &ih).unwrap());
        assert!(store.scan(&p()).unwrap().entries.is_empty());
        store.clear_download(&p(), &ih).unwrap();
        store.clear_download(&p(), &ih).unwrap();
        assert!(!store.is_download(&p(), &ih).unwrap());
        store.record_download(&p(), &ih).unwrap();
        store.delete(&p(), &ih).unwrap();
        assert!(!store.is_download(&p(), &ih).unwrap());
    }
    for store in [&fs as &dyn TorrentStore, &memory] {
        store.record_download_check(&p(), &ih).unwrap();
        assert!(!store.is_download(&p(), &ih).unwrap(), "no record made");
        store.record_download(&p(), &ih).unwrap();
        assert!(!store.download_needs_check(&p(), &ih).unwrap());
        store.record_download_check(&p(), &ih).unwrap();
        assert!(store.is_download(&p(), &ih).unwrap());
        assert!(store.download_needs_check(&p(), &ih).unwrap());
        store.clear_download(&p(), &ih).unwrap();
        assert!(!store.download_needs_check(&p(), &ih).unwrap());
    }
    fs.record_download(&p(), &ih).unwrap();
    let reopened = FsTorrentStore::new(dir.path());
    assert!(reopened.is_download(&p(), &ih).unwrap());
}

impl World {
    fn add_waiting(&self, b: u8) -> TorrentHandle {
        let (ih, params) = magnet(b);
        let when = Start::OnceSelected;
        let h = add(
            &*self.mock,
            &self.state,
            &self.torrents,
            &p(),
            ih,
            params,
            when,
        )
        .unwrap();
        self.track(h);
        h
    }

    fn start(&self, h: TorrentHandle) -> Result<(), StartError> {
        start(&*self.mock, &self.state, &p(), h)
    }

    fn selection(&self, h: TorrentHandle) -> Selection {
        self.torrents.download_selection(&p(), &h.infohash).unwrap()
    }
}

/// Resume data of `magnet(b)` with `priorities`, a `file_priority` entry or
/// nothing.
fn resume_data(b: u8, priorities: &str) -> Vec<u8> {
    let mut data = format!(
        "d11:file-format22:libtorrent resume file12:file-versioni1e{priorities}9:info-hash20:"
    )
    .into_bytes();
    data.extend_from_slice(&magnet(b).0 .0);
    data.push(b'e');
    data
}

fn resume_params(data: &[u8]) -> AddParams {
    AddParams::Resume {
        bytes: data.to_vec(),
        torrent: None,
        save_path: None,
        flags_set: TorrentFlags::empty(),
        flags_clear: TorrentFlags::empty(),
    }
}

/// How each opted-in add was asked to start: whether in upload mode.
fn waited(mock: &MockEngine) -> Vec<bool> {
    let calls = mock.calls();
    calls
        .iter()
        .filter_map(|c| match c {
            RecordedCall::AddTorrentDownload(params) => {
                Some(params.flags_set().contains(TorrentFlags::UPLOAD_MODE))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn a_download_that_waits_for_its_files_takes_nothing_until_it_is_started() {
    let w = World::new();
    let h = w.add_waiting(1);
    assert_eq!(w.selection(h), Selection::Pending);
    let d = w.download(h).unwrap();
    assert!(d.selecting && d.recorded && !d.is_taking());

    // Nothing its statuses show starts it, or completes it.
    w.status(h, 3, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.phase(h), TorrentPhase::Incomplete);
    assert_eq!(w.download(h).unwrap().stopped, None);
    w.has(h, SIZE);
    w.status(h, 4, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.phase(h), TorrentPhase::Incomplete);
    w.finished(h);
    assert_eq!(w.phase(h), TorrentPhase::Incomplete);
    assert_eq!(w.download(h).unwrap().stage, DownloadStage::Fetching);
    assert_eq!(w.last_set(), None);
    // Nor does the gate, however often it opens.
    set_gate(&*w.mock, &w.state, &p(), Gate::Held(Hold::LowSpace));
    set_gate(&*w.mock, &w.state, &p(), Gate::Open);
    assert_eq!(w.last_set(), Some(false));
    // Out of upload mode all the same: put back.
    w.has(h, 0);
    w.status(h, 3, TorrentFlags::empty());
    assert_eq!(w.last_set(), Some(false));

    w.start(h).unwrap();
    assert_eq!(w.last_set(), Some(true));
    assert!(w.download(h).unwrap().is_taking());
    // A status from before does not read as a write that failed.
    w.status(h, 3, TorrentFlags::UPLOAD_MODE);
    assert_eq!(w.download(h).unwrap().stopped, None);
    w.status(h, 3, TorrentFlags::empty());
    assert_eq!(w.phase(h), TorrentPhase::Downloading);
    // Which files were chosen is saved.
    let saves = w.state.dispatch_resume_saves(8);
    assert!(saves.iter().any(|(ih, _)| *ih == h.infohash), "{saves:?}");

    // Again, and for one that never waited: nothing more is asked.
    let at_once = w.add(2);
    assert_eq!(waited(&w.mock), [true, false]);
    let before = w.mock.calls().len();
    w.start(h).unwrap();
    w.start(at_once).unwrap();
    assert_eq!(w.mock.calls().len(), before);
}

/// A started download is recorded as one only once resume data naming the
/// files it was started with is on disk: a crash before that has it wait again,
/// where it would have gone on from the files chosen before.
#[test]
fn a_start_is_recorded_once_the_files_chosen_are_on_disk() {
    let w = World::new();
    let h = w.add_waiting(1);
    let chosen = |first, second| {
        let mut files = vec![file(0, "a", SIZE, 0), file(1, "b", SIZE, 0)];
        (files[0].priority, files[1].priority) = (first, second);
        w.mock.set_torrent_files(h, Some(files));
    };
    let saves = || w.state.dispatch_resume_saves(8);
    let answered = |priorities: &str| {
        w.save_answered_with(h, resume_data(1, priorities));
        w.settle();
    };
    let next_boot_waits = || {
        let mock = MockEngine::new();
        let state = downloading_state(&mock);
        let (ih, _) = magnet(1);
        // What the boot records is not this one's.
        let torrents = MemoryTorrentStore::new();
        torrents.record_download(&p(), &ih).unwrap();
        torrents
            .record_selection(&p(), &ih, w.selection(h))
            .unwrap();
        let resume = w.resume.snapshot(&p()).remove(0).1;
        boot_add(&mock, &state, &torrents, ih, resume_params(&resume)).unwrap();
        waited(&mock) == [true]
    };

    // Saved with its metadata, before any file was chosen.
    chosen(0, 0);
    answered("13:file_priorityli0ei0ee");
    chosen(4, 0);
    w.start(h).unwrap();
    w.settle();
    assert_eq!(w.selection(h), Selection::Pending);
    assert!(next_boot_waits());

    // Resume data from before the choice, or that names none, does not count,
    // and it is asked for again whether or not libtorrent calls it modified.
    for stale in ["13:file_priorityli0ei0ee", ""] {
        saves();
        answered(stale);
        assert_eq!(w.selection(h), Selection::Pending, "{stale}");
        assert!(next_boot_waits(), "{stale}");
        queue_saves(&w.state);
        assert_eq!(saves(), [(h.infohash, ResumeFlags::empty())], "{stale}");
    }

    // Nor does data whose write failed.
    w.save_answered_with(h, resume_data(1, "13:file_priorityli4ei0ee"));
    w.state.note_resume_write_failed(&h.infohash);
    w.settle();
    assert_eq!(w.selection(h), Selection::Pending);

    answered("13:file_priorityli4ei0ee");
    assert_eq!(w.selection(h), Selection::Made);
    assert!(!next_boot_waits());
    assert_eq!(w.download(h).unwrap().choice, Choice::Settled);
    // A later save is of what was chosen since, and changes nothing here.
    answered("");
    assert_eq!(w.selection(h), Selection::Made);
}

/// Files a list does not reach have libtorrent's default priority.
#[test]
fn a_short_list_of_priorities_names_the_default_for_the_rest() {
    for (priorities, named) in [("li0ee", true), ("li4ee", false), ("le", false)] {
        let w = World::new();
        let h = w.add_waiting(1);
        let mut files = vec![file(0, "a", SIZE, 0), file(1, "b", SIZE, 0)];
        files[0].priority = 0;
        w.mock.set_torrent_files(h, Some(files));
        let data = resume_data(1, &format!("13:file_priority{priorities}"));
        assert_eq!(names_choice(&data, h, &w.ctx()), named, "{priorities}");
    }
}

/// A download whose files were all skipped is started once more as one is
/// chosen: its session let go of every seed meanwhile. One that never stopped
/// wanting something is left alone.
#[test]
fn one_that_wants_a_file_again_is_started_again() {
    let w = World::new();
    let h = w.add(1);
    w.has(h, 0);
    w.status(h, 3, TorrentFlags::empty());
    w.status(h, 3, TorrentFlags::empty());
    assert_eq!(w.last_set(), None);
    w.status(h, 4, TorrentFlags::empty());
    assert_eq!(w.last_set(), None);
    w.status(h, 3, TorrentFlags::empty());
    assert_eq!(w.last_set(), Some(true));
    let before = w.mock.calls().len();
    w.status(h, 3, TorrentFlags::empty());
    assert_eq!(w.mock.calls().len(), before);
}

#[test]
fn what_is_no_download_cannot_be_started() {
    let w = World::new();
    let (_, params) = magnet(1);
    let h = w.mock.add_torrent(params).unwrap();
    w.track(h);
    assert!(matches!(w.start(h), Err(StartError::NotADownload)));
    assert!(!w.recorded(h));
    assert_eq!(w.last_set(), None);
}

/// Started while its profile's downloads may not write, it waits for them,
/// and no more for its files.
#[test]
fn one_started_behind_a_closed_gate_starts_as_it_opens() {
    let w = World::new();
    let h = w.add_waiting(1);
    set_gate(&*w.mock, &w.state, &p(), Gate::Held(Hold::LowSpace));
    w.start(h).unwrap();
    assert_ne!(w.last_set(), Some(true));
    assert!(w.download(h).unwrap().held);
    set_gate(&*w.mock, &w.state, &p(), Gate::Open);
    assert_eq!(w.last_set(), Some(true));
}

#[test]
fn one_the_session_would_not_start_can_be_started_again() {
    let w = World::new();
    let h = w.add_waiting(1);
    w.mock.inject_error("set_download", injected());
    assert!(matches!(w.start(h), Err(StartError::Engine(_))));
    assert!(w.download(h).unwrap().selecting);
    w.start(h).unwrap();
    assert!(w.download(h).unwrap().is_taking());
}

/// The next boot has it wait again, or start, by what was recorded; and wait
/// where nothing tells it which files were chosen.
#[test]
fn a_boot_keeps_to_the_selection_that_was_recorded() {
    let chosen = &*resume_data(1, "13:file_priorityli0ei4ee");
    let unsaid = &*resume_data(1, "");
    for (selection, params, waits) in [
        (Selection::NotAsked, None, false),
        (Selection::Pending, None, true),
        (Selection::Pending, Some(chosen), true),
        (Selection::Made, None, true),
        (Selection::Made, Some(unsaid), true),
        (Selection::Made, Some(chosen), false),
    ] {
        let w = World::new();
        let (ih, uri) = magnet(1);
        w.torrents.record_download(&p(), &ih).unwrap();
        w.torrents.record_selection(&p(), &ih, selection).unwrap();
        let params = params.map_or(uri, resume_params);
        let case = format!("{selection:?} {params:?}");
        let h = boot_add(&w.mock, &w.state, &w.torrents, ih, params).unwrap();
        assert_eq!(waited(&w.mock), [waits], "{case}");
        assert_eq!(w.download(h).unwrap().selecting, waits, "{case}");
        // A later boot, whose resume data names what this one skipped, does
        // not take that for a choice.
        let left = if waits { Selection::Pending } else { selection };
        assert_eq!(w.selection(h), left, "{case}");
    }
}

/// A removal still to be settled leaves the record of the torrent added since.
#[test]
fn an_add_after_a_removal_keeps_its_record() {
    let w = World::new();
    let h = w.add(1);
    w.state.begin_removal(&p(), h);
    w.state.remove(&h.infohash, &p(), Some(h));
    let h = w.add_waiting(1);
    let mut readded = None;
    w.state
        .settle_removal(&p(), &h.infohash, |r| readded = Some(r));
    assert_eq!(readded, Some(true));
}

/// Which files a magnet's download skips is known once its metadata is, and
/// nothing but resume data holds it.
#[test]
fn a_downloads_metadata_is_followed_by_a_save() {
    let w = World::new();
    let waiting = w.add_waiting(1);
    let (_, params) = magnet(2);
    let seed = w.mock.add_torrent(params).unwrap();
    w.track(seed);
    for h in [waiting, seed] {
        let alert = Alert::MetadataReceived {
            hdr: World::hdr(h, AlertKind::MetadataReceived),
            info_section: b"d6:lengthi5ee".to_vec(),
        };
        handlers::metadata::handle(&alert, &mut w.ctx(), TorrentFlags::empty());
    }
    let saves = w.state.dispatch_resume_saves(8);
    let saves: Vec<_> = saves.into_iter().map(|(ih, _)| ih).collect();
    assert_eq!(saves, [waiting.infohash]);
}
