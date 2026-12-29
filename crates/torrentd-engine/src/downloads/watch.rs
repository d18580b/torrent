//! What each download is doing, and which of them get nowhere: the
//! `downloads` and `downloads_stalled` series.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use libtorrent_safe::InfoHash;
use libtorrent_safe::TorrentHandle;

use super::Download;
use super::DownloadStage;
use super::Gate;
use crate::metrics::MetricsSink;
use crate::profile::ProfileId;
use crate::source::AlertSource;
use crate::state::StateMap;
use crate::state::TorrentPhase;
use crate::state::TorrentState;

/// What a download is doing, as the API's `download.state` names it. Its
/// discriminant is its place in [`DOWNLOAD_STATES`].
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
pub enum Doing {
    /// Being added: no state update has arrived for it.
    Adding,
    /// A magnet fetching its metadata.
    AwaitingMetadata,
    /// Waiting for its files to be chosen.
    AwaitingSelection,
    /// Its payload is being checked.
    Checking,
    /// Taking payload, or waiting for a peer that has some.
    Downloading,
    /// Kept from going on by its disk, its directory or an error.
    Stopped,
    Paused,
    /// Has all it wants, which is being made durable.
    Finishing,
}

impl Doing {
    /// What `d`, whose torrent is in state `st`, is doing under its profile's
    /// `gate`.
    pub fn of(d: &Download, st: Option<&TorrentState>, gate: Gate) -> Self {
        let Some(st) = st else {
            return Self::Adding;
        };
        match st.reported_phase() {
            // libtorrent pauses what it sets an error on, a used-up quota
            // among them. Nobody asked for that pause.
            TorrentPhase::Paused if st.has_error => Self::Stopped,
            TorrentPhase::Paused => Self::Paused,
            TorrentPhase::Checking => Self::Checking,
            TorrentPhase::Errored | TorrentPhase::DiskError => Self::Stopped,
            _ if d.stage != DownloadStage::Fetching => Self::Finishing,
            TorrentPhase::AwaitingMetadata => Self::AwaitingMetadata,
            _ if d.selecting => Self::AwaitingSelection,
            _ if d.stopped.is_some() || gate != Gate::Open => Self::Stopped,
            _ => Self::Downloading,
        }
    }
}

/// The `state` values of the `downloads` series, in [`Doing`]'s order.
pub const DOWNLOAD_STATES: &[&str] = &[
    "adding",
    "awaiting_metadata",
    "awaiting_selection",
    "checking",
    "downloading",
    "stopped",
    "paused",
    "finishing",
];

/// How long a download goes without a byte of what it wants, or a magnet
/// without its metadata, before it counts as stalled.
pub const STALLED_AFTER: Duration = Duration::from_secs(30 * 60);

/// How far a download had got when it last got further.
#[derive(Copy, Clone, Debug)]
struct Mark {
    handle: TorrentHandle,
    doing: Doing,
    progress: f32,
    since: Instant,
}

/// The downloads that are trying to get further, and since when each has not.
///
/// Kept here rather than in the state map: a peer that sends nothing causes no
/// status, so only a clock can tell.
#[derive(Debug, Default)]
pub(crate) struct Watch {
    marks: HashMap<InfoHash, Mark>,
}

impl Watch {
    /// Set each live profile's `downloads` and `downloads_stalled`.
    ///
    /// Counted afresh each time, so that no path that ends a download has a
    /// decrement to miss.
    pub(crate) fn publish(
        &mut self,
        source: &Arc<dyn AlertSource>,
        state: &StateMap,
        metrics: &Arc<dyn MetricsSink>,
        now: Instant,
    ) {
        let downloads = state.downloads();
        let mut marks = HashMap::new();
        for profile in source.profiles() {
            let gate = state.download_gate(&profile);
            let mut counts = [0_usize; DOWNLOAD_STATES.len()];
            let mut trying = Vec::new();
            for d in downloads.iter().filter(|d| d.profile_id == profile) {
                let st = d
                    .handle
                    .and_then(|h| state.get(&h.infohash).filter(|st| st.handle == h));
                let doing = Doing::of(d, st.as_ref(), gate);
                counts[doing as usize] += 1;
                // One with every file skipped is finished, and wants nothing.
                if let Some(st) = st.filter(|st| {
                    matches!(doing, Doing::AwaitingMetadata | Doing::Downloading) && !st.is_finished
                }) {
                    trying.push(Mark {
                        handle: st.handle,
                        doing,
                        progress: st.progress,
                        since: now,
                    });
                }
            }
            let mut stalled = 0_usize;
            // A torrent of a paused session does not say that it is paused.
            if !trying.is_empty() && on_the_network(source, &profile) {
                for mark in trying {
                    let mark = self.follow(mark);
                    if now.saturating_duration_since(mark.since) >= STALLED_AFTER {
                        stalled += 1;
                    }
                    marks.insert(mark.handle.infohash, mark);
                }
            }
            for (name, count) in DOWNLOAD_STATES.iter().zip(counts) {
                metrics.set_gauge(
                    "downloads",
                    count as f64,
                    &[("profile_id", profile.as_str()), ("state", name)],
                );
            }
            metrics.set_gauge(
                "downloads_stalled",
                stalled as f64,
                &[("profile_id", profile.as_str())],
            );
        }
        self.marks = marks;
    }

    /// `mark` as it is now, dated back to when the download last got further.
    fn follow(&self, mark: Mark) -> Mark {
        match self.marks.get(&mark.handle.infohash) {
            Some(last)
                if last.handle == mark.handle
                    && last.doing == mark.doing
                    && last.progress.to_bits() == mark.progress.to_bits() =>
            {
                *last
            }
            _ => mark,
        }
    }
}

/// Whether `profile`'s session is running. One that cannot be asked counts as
/// running.
fn on_the_network(source: &Arc<dyn AlertSource>, profile: &ProfileId) -> bool {
    source
        .engine_for(profile)
        .is_none_or(|engine| !engine.session_paused().unwrap_or(false))
}
