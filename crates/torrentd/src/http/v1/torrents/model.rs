//! The wire types a torrent is reported in, and the paths that name one.

use kynos::prelude::*;
use libtorrent_safe::DownloadCounters;
use libtorrent_safe::InfoHash;
use serde::Serialize;
use torrentd_engine::downloads::Doing;
use torrentd_engine::downloads::Download;
use torrentd_engine::downloads::Gate;
use torrentd_engine::downloads::Hold;
use torrentd_engine::downloads::WriteStop;
use torrentd_engine::EngineError;
use torrentd_engine::ProfileId;
use torrentd_engine::TorrentDetails;
use torrentd_engine::TorrentEngine;
use torrentd_engine::TorrentHandle;
use torrentd_engine::TorrentState;
use tracing::warn;

use crate::app_state::AppState;
use crate::http::page::Page;
use crate::http::v1::common::unfenced_engine;
use crate::http::v1::common::InfoHashHex;

/// What a torrent is doing, as of the last state update libtorrent posted.
#[derive(Clone, Copy, Debug, Schema, Serialize, kynos::ParamValue, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TorrentPhase {
    /// libtorrent is hashing pieces; the torrent is not seeding yet.
    Checking,
    /// A magnet whose metadata has not arrived yet.
    AwaitingMetadata,
    /// Pieces are missing from the payload. Where `download` is `null` the
    /// torrent never fetches them: its check failed, or the payload was never
    /// there; supply the payload and recheck. Otherwise it is a download, and
    /// `download` says what it is doing.
    Incomplete,
    /// Has every file it is to have, and others that are skipped: it serves
    /// what it has. Also a torrent with metadata and no state yet.
    Idle,
    /// Seeding.
    Seeding,
    /// Paused, by an operator, by the VPN fence, or by libtorrent on an
    /// error, as a check that fails on a file error leaves it until the
    /// disk-error retry resumes it.
    Paused,
    /// libtorrent's last word was a file error, or a download has stopped for
    /// want of disk space and goes on once there is some. The disk-error
    /// retry works on it until it has started 12 checks, then gives up, and
    /// the torrent stays `disk_error`, paused or not: once its storage is
    /// repaired, recheck it, then resume it.
    DiskError,
    /// libtorrent set an error on the torrent.
    Errored,
    /// Removed from its session; about to disappear from the listing.
    Removed,
    /// No state update has arrived for it: it is still being added, or its
    /// profile's session did not load it at boot.
    Unknown,
}

impl TorrentPhase {
    pub(super) fn of(state: Option<&TorrentState>) -> Self {
        use torrentd_engine::TorrentPhase as P;
        match state.map(TorrentState::reported_phase) {
            Some(P::Checking) => Self::Checking,
            Some(P::AwaitingMetadata) => Self::AwaitingMetadata,
            // A new value here would break a client that knows only these,
            // so `TorrentSummary::download` is what tells a download's own
            // phases apart.
            Some(P::Incomplete | P::Downloading) => Self::Incomplete,
            Some(P::Idle) => Self::Idle,
            Some(P::Seeding) => Self::Seeding,
            Some(P::Paused) => Self::Paused,
            Some(P::DiskError | P::DiskFull) => Self::DiskError,
            Some(P::Errored) => Self::Errored,
            Some(P::Removed) => Self::Removed,
            None => Self::Unknown,
        }
    }
}

#[derive(Debug, Schema, Serialize)]
/// One torrent, as a listing reports it: what the daemon's own state map
/// knows, read without asking any session.
///
/// `GET /v1/torrents/{infohash}` returns the fuller [`Torrent`], which adds
/// what only the torrent's session can say.
pub struct TorrentSummary {
    /// The torrent's v1 infohash, or for a v2-only torrent its v2 infohash
    /// truncated to 20 bytes.
    pub infohash: InfoHashHex,
    /// The profile the torrent is assigned to. An infohash belongs to exactly
    /// one profile.
    pub profile_id: String,
    /// What the torrent is doing. `unknown` when no state update has arrived
    /// for it — it is still being added, or no session holds it.
    pub phase: TorrentPhase,
    /// Fraction of the payload present and verified, 0 to 1: of the files a
    /// download is to fetch, where some are skipped.
    pub progress: f32,
    /// Upload rate, in bytes per second.
    pub upload_rate: u64,
    /// Download rate, in bytes per second. Near zero for a torrent that is no
    /// download.
    pub download_rate: u64,
    /// Bytes uploaded this session, including protocol overhead.
    pub total_uploaded: u64,
    /// Payload bytes uploaded this session, the figure ratios are judged on.
    pub total_payload_uploaded: u64,
    /// Peers connected.
    pub num_peers: u32,
    /// Whether every wanted piece is present.
    pub is_finished: bool,
    /// Whether the torrent is seeding.
    pub is_seeding: bool,
    /// What a torrent added with `download` is doing about its payload. `null`
    /// for every other torrent, and once the download has completed: it seeds
    /// from then on like any other.
    pub download: Option<TorrentDownload>,
}

/// What a download is doing about its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Schema, Serialize)]
pub struct TorrentDownload {
    /// What it is doing.
    pub state: DownloadState,
    /// What keeps it from downloading. `null` while nothing does but its own
    /// `state`, a pause by the operator included.
    pub reason: Option<DownloadReason>,
}

/// What a download is doing. A client should take a value it does not know as
/// a download in progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Schema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadState {
    /// It is being added: no state update has arrived for it.
    Adding,
    /// A magnet fetching its metadata.
    AwaitingMetadata,
    /// Waiting for its files to be chosen and for
    /// `POST /v1/torrents/{infohash}/start`.
    AwaitingSelection,
    /// The payload on disk is being checked.
    Checking,
    /// Taking the pieces it is missing from its peers, or waiting for some
    /// peer to have them. With every file skipped it takes none.
    Downloading,
    /// It cannot go on, and `reason` says why. It goes on by itself once that
    /// has passed, except as `reason` says.
    Stopped,
    /// Paused: by the operator, by the fence (`reason` is
    /// `profile_unavailable`), or while its first check waits for a slot in
    /// the check queue.
    Paused,
    /// It has every file it was to fetch and takes no more. What it wrote is
    /// being made durable, after which it is no longer a download.
    Finishing,
}

impl From<Doing> for DownloadState {
    fn from(doing: Doing) -> Self {
        match doing {
            Doing::Adding => Self::Adding,
            Doing::AwaitingMetadata => Self::AwaitingMetadata,
            Doing::AwaitingSelection => Self::AwaitingSelection,
            Doing::Checking => Self::Checking,
            Doing::Downloading => Self::Downloading,
            Doing::Stopped => Self::Stopped,
            Doing::Paused => Self::Paused,
            Doing::Finishing => Self::Finishing,
        }
    }
}

/// What keeps a download from downloading. A client should show a value it
/// does not know as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Schema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadReason {
    /// A write failed for want of space on the disk.
    DiskFull,
    /// A write failed for want of quota.
    QuotaExceeded,
    /// A write was refused: a read-only filesystem, a permission, or a file
    /// too large for it. The daemon tries again at longer and longer
    /// intervals.
    WriteRefused,
    /// The disk has less free than the profile's
    /// `download_free_space_reserve`.
    LowSpace,
    /// The profile's `download_dir` is missing or is not marked as one: its
    /// disk may not be mounted.
    DirMissing,
    /// A file could not be read or written, as the `disk_error` phase says.
    DiskError,
    /// libtorrent set an error on the torrent, as the `errored` phase says.
    Error,
    /// The profile is fenced or offline, and the operator must set it online.
    ProfileUnavailable,
}

impl TorrentDownload {
    /// What `d`, a download of `profile` whose last state is `st`, is doing.
    fn of(s: &AppState, profile: &ProfileId, d: &Download, st: Option<&TorrentState>) -> Self {
        use torrentd_engine::TorrentPhase as P;
        let gate = s.state.download_gate(profile);
        let doing = Doing::of(d, st, gate);
        let write_stop = d.stopped.map(|stop| match stop {
            WriteStop::NoSpace => DownloadReason::DiskFull,
            WriteStop::Quota => DownloadReason::QuotaExceeded,
            WriteStop::Refused => DownloadReason::WriteRefused,
        });
        let reason = match (doing, st.map(TorrentState::reported_phase)) {
            // Paused by the operator or the fence, or by libtorrent with the
            // error that stopped it. The disk-error retry is armed for an
            // error of a file, and not for one of the torrent.
            (Doing::Paused | Doing::Stopped, Some(P::Paused)) => {
                let fenced = unfenced_engine(s, profile).is_err();
                let fenced = fenced.then_some(DownloadReason::ProfileUnavailable);
                let error = (doing == Doing::Stopped).then(|| match st {
                    Some(st) if st.retry.is_some() => DownloadReason::DiskError,
                    _ => DownloadReason::Error,
                });
                fenced.or(write_stop).or(error)
            }
            (Doing::Stopped, Some(P::Errored)) => Some(DownloadReason::Error),
            (Doing::Stopped, Some(P::DiskError)) => {
                Some(write_stop.unwrap_or(DownloadReason::DiskError))
            }
            (Doing::Stopped, _) => Some(write_stop.unwrap_or(match gate {
                Gate::Held(Hold::LowSpace) => DownloadReason::LowSpace,
                Gate::Off | Gate::Open | Gate::Held(Hold::DirMissing) => DownloadReason::DirMissing,
            })),
            _ => None,
        };
        Self {
            state: doing.into(),
            reason,
        }
    }

    /// What the torrent `ih` of `profile` is doing as a download, where it is
    /// one.
    pub(in crate::http::v1) fn read(
        s: &AppState,
        ih: &InfoHash,
        profile: &ProfileId,
        st: Option<&TorrentState>,
    ) -> Option<Self> {
        let d = s.state.download_of(profile, ih)?;
        Some(Self::of(s, profile, &d, st))
    }
}

impl TorrentSummary {
    /// The torrent `ih`, assigned to `profile`, from the state map.
    pub(super) fn build(s: &AppState, ih: &InfoHash, profile: &ProfileId) -> Self {
        let st = s.state.get(ih);
        let st = st.as_ref();
        Self {
            infohash: InfoHashHex::new(*ih),
            profile_id: profile.as_str().to_owned(),
            phase: TorrentPhase::of(st),
            progress: st.map_or(0.0, |s| s.progress),
            upload_rate: st.map_or(0, |s| s.upload_rate.max(0) as u64),
            download_rate: st.map_or(0, |s| s.download_rate.max(0) as u64),
            total_uploaded: st.map_or(0, |s| s.total_uploaded),
            total_payload_uploaded: st.map_or(0, |s| s.total_payload_uploaded),
            num_peers: st.map_or(0, |s| s.num_peers.max(0) as u32),
            is_finished: st.is_some_and(|s| s.is_finished),
            is_seeding: st.is_some_and(|s| s.is_seeding),
            download: TorrentDownload::read(s, ih, profile, st),
        }
    }
}

#[derive(Debug, Schema, Serialize)]
/// One torrent: its summary, and what its session reports.
pub struct Torrent {
    #[serde(flatten)]
    pub summary: TorrentSummary,
    /// What the torrent's session reports. `null` exactly when no session
    /// holds the torrent: it is still being added, its profile never came up,
    /// or the session could not be asked (the daemon logs why).
    pub session: Option<TorrentSession>,
}

#[derive(Debug, Schema, Serialize)]
/// What a torrent's session reports about it.
pub struct TorrentSession {
    /// The torrent's name. `null` while a magnet has no metadata.
    pub name: Option<String>,
    /// Total payload size in bytes. `null` while a magnet has no metadata.
    pub total_size: Option<u64>,
    /// Where the payload is stored.
    pub save_path: String,
    /// This torrent's own upload limit in bytes per second; `null` when it
    /// has none (the profile's and the daemon's limits still apply).
    pub upload_limit_bytes_per_sec: Option<u32>,
    /// When the torrent was first added; `null` when libtorrent does not know.
    pub added_at: Option<jiff::Timestamp>,
    /// What the torrent has taken from its peers, over its whole life where
    /// not said otherwise, and what it is still to take. `null` when its
    /// session could not say.
    pub download_totals: Option<DownloadTotals>,
}

#[derive(Debug, Schema, Serialize)]
/// What a torrent has downloaded, in bytes. A torrent that only ever seeded
/// has downloaded nothing, and one that has completed keeps its totals.
pub struct DownloadTotals {
    /// The size of the files that are not skipped, in whole pieces: a piece
    /// one of them shares with a skipped file counts in full.
    pub wanted: u64,
    /// How much of `wanted` is there.
    pub wanted_done: u64,
    /// Payload received from peers since the torrent was added.
    pub downloaded: u64,
    /// Received in pieces whose hash did not match, and thrown away. Starts
    /// again from zero whenever the torrent resumes or has been checked.
    pub failed: u64,
    /// Received though it was there already. Starts again from zero whenever
    /// `failed` does.
    pub redundant: u64,
    /// Payload received per second now, which `download_rate` counts together
    /// with the protocol's own bytes.
    pub payload_rate: u64,
}

impl From<DownloadCounters> for DownloadTotals {
    fn from(c: DownloadCounters) -> Self {
        Self {
            wanted: c.total_wanted,
            wanted_done: c.total_wanted_done,
            downloaded: c.all_time_download,
            failed: c.failed_bytes,
            redundant: c.redundant_bytes,
            payload_rate: c.download_payload_rate,
        }
    }
}

/// What a session answers about one torrent: what [`Torrent::build`] reports.
pub(super) struct SessionReport {
    details: TorrentDetails,
    /// `None` where the session could not say.
    counters: Option<DownloadCounters>,
}

impl SessionReport {
    /// Ask `engine` about `h`. Blocking.
    pub(super) fn read(engine: &dyn TorrentEngine, h: TorrentHandle) -> Result<Self, EngineError> {
        Ok(Self {
            details: engine.torrent_details(h)?,
            counters: engine
                .download_counters(h)
                .inspect_err(|e| {
                    warn!(
                        target: "torrentd::http",
                        infohash = %h.infohash,
                        error.cause = %e,
                        "could not read what a torrent has downloaded from its session",
                    );
                })
                .ok(),
        })
    }
}

impl Torrent {
    /// The torrent `ih`, assigned to `profile`, with `details` from its
    /// session when there are any.
    pub(super) fn build(
        s: &AppState,
        ih: &InfoHash,
        profile: &ProfileId,
        report: Option<SessionReport>,
    ) -> Self {
        Self {
            summary: TorrentSummary::build(s, ih, profile),
            session: report.map(
                |SessionReport {
                     details: d,
                     counters,
                 }| TorrentSession {
                    name: d.name,
                    total_size: d.total_size,
                    save_path: d.save_path,
                    upload_limit_bytes_per_sec: d.upload_limit,
                    added_at: d
                        .added_at
                        .and_then(|secs| jiff::Timestamp::from_second(secs).ok()),
                    download_totals: counters.map(DownloadTotals::from),
                },
            ),
        }
    }
}

kynos::name_instantiation! {
    /// One page of torrents, ordered by infohash.
    pub TorrentPage = Page<TorrentSummary>;
}

/// The torrent `/{infohash}` names.
#[derive(Schema, PathParams)]
pub struct TorrentPath {
    /// The torrent's v1 infohash (truncated v2 for a v2-only torrent), 40 hex
    /// digits in either case.
    pub infohash: InfoHashHex,
}

/// One file of a torrent, `/{infohash}/files/{index}`.
#[derive(Schema, PathParams)]
pub struct TorrentFilePath {
    /// The torrent's v1 infohash (truncated v2 for a v2-only torrent), 40 hex
    /// digits in either case.
    pub infohash: InfoHashHex,
    /// The file's index, as `GET /v1/torrents/{infohash}/files` reports it.
    pub index: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_phase_round_trips_through_its_query_form() {
        use TorrentPhase as P;
        for phase in [
            P::Checking,
            P::AwaitingMetadata,
            P::Incomplete,
            P::Idle,
            P::Seeding,
            P::Paused,
            P::DiskError,
            P::Errored,
            P::Removed,
            P::Unknown,
        ] {
            assert_eq!(phase.to_string().parse::<TorrentPhase>(), Ok(phase));
            let json = serde_json::to_value(phase).unwrap();
            assert_eq!(json, phase.to_string());
        }
        assert!("Seeding".parse::<TorrentPhase>().is_err());
    }

    /// The `state` label of `torrentd_downloads` is the API's word for it.
    #[test]
    fn the_metrics_name_a_downloads_state_as_the_api_does() {
        let all = [
            Doing::Adding,
            Doing::AwaitingMetadata,
            Doing::AwaitingSelection,
            Doing::Checking,
            Doing::Downloading,
            Doing::Stopped,
            Doing::Paused,
            Doing::Finishing,
        ];
        assert_eq!(all.len(), torrentd_engine::downloads::DOWNLOAD_STATES.len());
        for doing in all {
            assert_eq!(
                serde_json::to_value(DownloadState::from(doing)).unwrap(),
                torrentd_engine::downloads::DOWNLOAD_STATES[doing as usize],
            );
        }
    }
}
