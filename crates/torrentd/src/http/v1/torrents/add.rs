//! Adding: `POST /v1/torrents`.

use std::path::Path as FsPath;
use std::path::PathBuf;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use kynos::extract::link::Link;
use kynos::prelude::*;
use kynos::security::auth::Scoped;
use libtorrent_safe::info_hashes_from_magnet;
use libtorrent_safe::info_hashes_from_torrent;
use libtorrent_safe::torrent_metadata;
use libtorrent_safe::AddParams;
use libtorrent_safe::InfoHash;
use serde::Deserialize;
use torrentd_engine::downloads::AddDownloadError;
use torrentd_engine::downloads::Gate;
use torrentd_engine::downloads::Hold;
use torrentd_engine::downloads::Start;
use torrentd_engine::torrent_store::TorrentStoreError;
use torrentd_engine::EngineError;
use torrentd_engine::MetricsSink;
use torrentd_engine::ProfileId;
use torrentd_engine::TorrentEngine;
use torrentd_engine::TrackerRefusal;
use tracing::error;
use tracing::warn;

use super::list::get_torrent;
use super::model::SessionReport;
use super::model::Torrent;
use super::model::TorrentPath;
use crate::app_state::AppState;
use crate::download_files::Files;
use crate::download_files::Refusal;
use crate::http::security::Bearer;
use crate::http::security::Write;
use crate::http::v1::common::blocking;
use crate::http::v1::common::unfenced_engine;
use crate::http::v1::common::InfoHashHex;
use crate::http::v1::common::Internal;
use crate::http::v1::common::ProfileNotFound;
use crate::http::v1::common::ProfileProblem;
use crate::http::v1::Torrents;
use crate::http::validate::Invalid;
use crate::http::validate::Unenforced;
use crate::http::validate::Validate;
use crate::http::validate::ValidationFailed;
use crate::registry::Claim;
use crate::registry::RegistryError;

/// Upper bound on a `.torrent`, read from the daemon's own filesystem or
/// decoded from a request.
///
/// A torrent file is metadata: even a multi-terabyte v1 torrent with 16 KiB
/// pieces is a few hundred MiB of piece hashes, and anything past this is not
/// a torrent worth parsing.
pub const MAX_TORRENT_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The longest base64 text that can encode [`MAX_TORRENT_FILE_BYTES`]
/// (standard alphabet, padded).
pub const MAX_METAINFO_BASE64_LEN: u64 = MAX_TORRENT_FILE_BYTES.div_ceil(3) * 4;

/// A torrent to add.
#[derive(Debug, Deserialize, Schema)]
#[serde(deny_unknown_fields)]
pub struct AddTorrentRequest {
    /// The profile the torrent is assigned to, and so the account that
    /// announces it. Required: there is no default profile to guess.
    pub profile_id: String,
    /// Where to store the payload. Must lie inside `default_save_path` or a
    /// managed root; `default_save_path` when absent. With `download`: an
    /// absolute path inside the profile's `download_dir`, and that directory
    /// when absent. A magnet's download needs a directory of its own below it,
    /// and is given one named by the infohash when absent.
    pub save_path: Option<String>,
    /// Whether to download the payload from peers into the profile's
    /// `download_dir`, which the profile must name. `false` when absent: the
    /// torrent only ever seeds a payload that is there. It cannot be changed
    /// once the torrent is added.
    pub download: Option<bool>,
    /// With `download`: whether to wait with every file skipped until the
    /// ones to download have been chosen, each by its priority, and the
    /// download started with `POST /v1/torrents/{infohash}/start`. A magnet
    /// fetches its metadata meanwhile, and nothing else. `false` when absent;
    /// `true` without `download` is refused.
    pub select_files: Option<bool>,
    /// Where the torrent's metadata comes from.
    pub source: TorrentSource,
}

/// Where a torrent's metadata comes from, tagged by `kind`.
#[derive(Debug, Deserialize, Schema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TorrentSource {
    /// A magnet URI. The torrent has no name, size or file list until its
    /// metadata arrives from peers. Whether it is private is unknown until
    /// then too, so a magnet is added with DHT, PEX and LSD disabled on every
    /// profile: until then its metadata and peers come from its trackers,
    /// and a magnet with no `tr=` only from a peer its `x.pe` names. On a
    /// `host` profile, metadata that is not private lifts that guard and the
    /// torrent takes the profile's own posture; private metadata keeps it,
    /// and a `vpn` profile keeps it whatever the metadata says.
    Magnet {
        /// The magnet URI, `magnet:?…`.
        #[schema(pattern = "^magnet:\\?")]
        uri: String,
    },
    /// A `.torrent` on the daemon's own filesystem, inside its `.torrent`
    /// store, the pool's library, or a managed root.
    ServerPath {
        /// Absolute path of the `.torrent`.
        path: String,
    },
    /// A `.torrent`, sent in the request.
    Metainfo {
        /// The `.torrent`'s bytes, base64 (standard alphabet, padded). At most
        /// 64 MiB decoded.
        #[schema(
            content_encoding = "base64",
            content_media_type = "application/x-bittorrent",
            max_length = MAX_METAINFO_BASE64_LEN
        )]
        data: String,
    },
}

impl Validate for AddTorrentRequest {
    fn validate(&self) -> Result<(), ValidationFailed> {
        let mut invalid = Invalid::new();
        match &self.source {
            TorrentSource::Magnet { uri } => {
                invalid.check(uri.starts_with("magnet:?"), "/source/uri", || {
                    "must be a magnet URI, `magnet:?…`".to_owned()
                })
            }
            TorrentSource::Metainfo { data } => invalid.check(
                data.len() as u64 <= MAX_METAINFO_BASE64_LEN,
                "/source/data",
                || format!("must be at most {MAX_METAINFO_BASE64_LEN} characters (64 MiB decoded)"),
            ),
            TorrentSource::ServerPath { .. } => {}
        }
        invalid.check(
            self.select_files != Some(true) || self.download == Some(true),
            "/select_files",
            || "needs `download`: only a download has files to choose".to_owned(),
        );
        invalid.finish()
    }
}

/// Why a torrent was not added.
#[derive(Debug, thiserror::Error, ApiError)]
#[problem(base = crate::http::security::PROBLEM_BASE)]
pub enum AddTorrentError {
    /// The session refused the torrent, or the assignment registry could
    /// not record it.
    #[error(transparent)]
    #[problem(transparent)]
    Internal(#[from] Internal),
    /// A member of the request breaks a constraint the schema declares.
    #[error(transparent)]
    #[problem(transparent)]
    ValidationFailed(#[from] ValidationFailed),
    /// No profile with this `profile_id` is configured; or it failed to
    /// come up, the VPN monitor fenced it, or the operator set it offline: a
    /// torrent added there would land paused and make the profile look
    /// healthy.
    #[error(transparent)]
    #[problem(transparent)]
    Profile(#[from] ProfileProblem),
    /// A path in the request is outside the directories the daemon may
    /// use. Never says whether the path exists.
    #[error("{0}")]
    #[problem(status = 422, title = "Path not confined")]
    PathNotConfined(String),
    /// The magnet URI or `.torrent` could not be parsed or read.
    #[error("{0}")]
    #[problem(status = 422, title = "Invalid metainfo")]
    InvalidMetainfo(String),
    /// The profile sets `allowed_tracker_domains`, and the torrent
    /// announces to a tracker outside them, to one under none of the
    /// profile's `allowed_tracker_urls` (another account's passkey), or
    /// to none. The detail says which.
    #[error("{0}")]
    #[problem(status = 422, title = "Tracker not allowed")]
    TrackerNotAllowed(String),
    /// A torrent with this infohash is already assigned, to this profile
    /// or another.
    #[error("{0}")]
    #[problem(status = 409, title = "Torrent exists")]
    TorrentExists(String),
    /// `download` on a profile that names no `download_dir`.
    #[error("the profile names no download_dir, so nothing may be downloaded into it")]
    #[problem(status = 403, title = "Downloads are not allowed")]
    DownloadsNotAllowed,
    /// `download` while the profile's `download_dir` is missing or is not the
    /// directory the operator marked: its disk may not be mounted. Nothing
    /// was added.
    #[error(
        "the profile's download_dir is missing or not marked as one; mount its disk, or create \
         the marker file in it, and retry"
    )]
    #[problem(status = 409, title = "The download directory is unavailable")]
    DownloadDirUnavailable,
    /// `download` over a file another torrent has, or may have, or one that is
    /// already there and is not a plain file of this torrent's own. The
    /// detail names it. Nothing was added.
    #[error("{0}")]
    #[problem(status = 409, title = "The download overlaps another torrent")]
    DownloadOverlap(String),
}

/// The add source once read: what the infohash is computed from, and what
/// the session is handed after the registry reservation succeeds.
enum AddSource {
    Magnet(String),
    File(Vec<u8>),
}

/// Add a torrent.
///
/// From a magnet URI, a `.torrent` on the daemon's filesystem, or a
/// `.torrent` in the request (base64). The infohash is computed before any
/// session sees the torrent, so an infohash already assigned anywhere is
/// `409 torrent-exists` and the session never receives a duplicate; a hybrid
/// torrent is checked under its truncated v2 infohash as well as its v1 one.
/// A magnet must carry the torrent's v1 infohash (`xt=urn:btih:`): one with
/// only `xt=urn:btmh:` is `422 invalid-metainfo`. When the
/// profile sets `allowed_tracker_domains`, every tracker the torrent announces
/// to — a `.torrent`'s announce list, a magnet's `tr=` — must be on it, and
/// there must be at least one; when it also sets `allowed_tracker_urls`, every
/// announce URL must fall under one of those account prefixes. A `.torrent`'s
/// payload is hashed before the torrent seeds, and a payload that is absent,
/// truncated or not yet fully written ends `incomplete` and never announces
/// itself complete. The torrent is added `paused` and waits for a slot in
/// the daemon's check queue, which starts it once fewer than
/// `[pool] max_concurrent_verify` checks (4 without `[pool]`) are running,
/// adoptions' and rechecks' included; it is `checking` from then until the
/// check ends. Pausing it while it waits leaves it paused, and resuming it
/// starts its check at once. The torrent never downloads, so supply the
/// payload, then recheck it with `POST /v1/torrents/{infohash}/recheck`. The
/// response is the torrent as its session first reports it; its `phase` is
/// `unknown` until the first state update.
///
/// `download` asks for the payload from peers instead. The profile must name
/// a `download_dir` (`403 downloads-not-allowed`), which must be in place
/// (`409 download-dir-unavailable`). The files it would write are compared
/// with those of every other torrent the daemon holds or has on record and
/// with the pool index's claims, and one another torrent has, or may have, is
/// `409 download-overlap`; while a magnet has no metadata, that is anything
/// in its directory. A file already there that belongs to no other torrent is
/// taken for this one's: it is checked, and what does not match is
/// downloaded over it. The download checks what is there, then starts, unless
/// `select_files` has it wait.
#[kynos::post("/torrents", tag = Torrents)]
pub async fn add_torrent(
    _caller: Scoped<Bearer, Write>,
    Inject(s): Inject<Arc<AppState>>,
    added: Link<get_torrent>,
    Json(Unenforced(body)): Json<Unenforced<AddTorrentRequest>>,
) -> Result<Created<Json<Torrent>>, AddTorrentError> {
    body.validate()?;
    let AddTorrentRequest {
        profile_id,
        save_path,
        download,
        select_files,
        source,
    } = body;
    // Decoded up front: a body that is not base64 is as malformed as one
    // breaking a declared constraint, and says nothing about the profile.
    let source = match source {
        TorrentSource::Metainfo { data } => {
            let bytes = STANDARD.decode(data.as_bytes()).map_err(|_| {
                ValidationFailed::at("/source/data", "must be base64 (standard alphabet, padded)")
            })?;
            Ok(bytes)
        }
        other => Err(other),
    };

    let profile_id = ProfileId::new(profile_id);
    // Refuses a fenced or offline profile too: a torrent added there would
    // land paused and mislead the operator into thinking it is seeding.
    let engine = unfenced_engine(&s, &profile_id)?;

    let Some(profile_cfg) = s.profile_config(&profile_id) else {
        return Err(ProfileProblem::from(ProfileNotFound).into());
    };
    let download_dir = match (download, &profile_cfg.downloads) {
        (None | Some(false), _) => None,
        (Some(true), None) => return Err(AddTorrentError::DownloadsNotAllowed),
        (Some(true), Some(downloads)) => {
            if matches!(
                s.state.download_gate(&profile_id),
                Gate::Off | Gate::Held(Hold::DirMissing)
            ) {
                return Err(AddTorrentError::DownloadDirUnavailable);
            }
            Some(downloads.dir.clone())
        }
    };

    // An unconstrained save_path points libtorrent at any directory the daemon
    // can write, so it must resolve inside default_save_path or a managed
    // root. A download's is held to its download_dir once its files are known.
    let save_path = match save_path {
        None => None,
        Some(p) if download_dir.is_some() => Some(p),
        Some(p) => {
            let candidate = FsPath::new(&p);
            let permitted = std::iter::once(s.default_save_path.clone())
                .chain(
                    s.pool
                        .iter()
                        .flat_map(|pool| pool.roots().iter().map(|(_, r)| r.clone())),
                )
                .any(|d| torrentd_pool::plan::contains(&d, candidate));
            if !permitted {
                return Err(AddTorrentError::PathNotConfined(
                    "save_path must be inside default_save_path or a managed root".to_owned(),
                ));
            }
            Some(p)
        }
    };

    let source = match source {
        Ok(bytes) => {
            if bytes.len() as u64 > MAX_TORRENT_FILE_BYTES {
                return Err(AddTorrentError::InvalidMetainfo(
                    "`.torrent` file is implausibly large".to_owned(),
                ));
            }
            AddSource::File(bytes)
        }
        Err(TorrentSource::Magnet { uri }) => AddSource::Magnet(uri),
        Err(TorrentSource::ServerPath { path }) => {
            // Filesystem I/O, up to 64 MiB of it: on the blocking pool, not
            // on the async worker serving every other request.
            let state = Arc::clone(&s);
            let read = crate::startup::tasks::spawn_blocking(move || {
                read_local_torrent(&state, FsPath::new(&path))
            })
            .await
            .map_err(|e| Internal::new("reading the server_path .torrent", e))?;
            AddSource::File(read?)
        }
        Err(TorrentSource::Metainfo { .. }) => unreachable!("decoded above"),
    };

    // Compute the info-hash WITHOUT touching any session: Safety Rule 4
    // (the session never receives an unverified torrent) and Rule 3 (global
    // info-hash uniqueness across profiles).
    let hashes = match &source {
        AddSource::Magnet(uri) => info_hashes_from_magnet(uri),
        AddSource::File(bytes) => info_hashes_from_torrent(bytes),
    }
    .map_err(|e| AddTorrentError::InvalidMetainfo(format!("invalid torrent: {e}")))?;
    // A magnet's torrent is keyed by its v1 hash, the one its metadata never
    // takes away. A btmh-only magnet has none until the metadata arrives, and
    // if that metadata is hybrid the torrent's key would change from the
    // truncated v2 hash to the v1 one under every record kept by the first.
    if matches!(source, AddSource::Magnet(_)) && hashes.v1.is_none() {
        return Err(AddTorrentError::InvalidMetainfo(
            "a magnet must name the torrent's v1 infohash (xt=urn:btih:...); \
             for a v2-only torrent, add its .torrent instead"
                .to_owned(),
        ));
    }
    let Some(infohash) = hashes.key() else {
        return Err(AddTorrentError::InvalidMetainfo(
            "the torrent names no infohash".to_owned(),
        ));
    };

    let save_path = save_path.unwrap_or_else(|| {
        let default = match (&download_dir, &source) {
            (None, _) => s.default_save_path.clone(),
            (Some(dir), AddSource::File(_)) => dir.clone(),
            // Its files are not known, so nothing else may be beside them.
            (Some(dir), AddSource::Magnet(_)) => dir.join(infohash.to_hex()),
        };
        default.to_string_lossy().into_owned()
    });
    let download = match download_dir {
        None => None,
        Some(dir) => Some(Download {
            dir,
            hashes: hashes.keys().collect(),
            files: match &source {
                AddSource::Magnet(_) => None,
                AddSource::File(bytes) => Some(written_files(bytes)?),
            },
            start: if select_files == Some(true) {
                Start::OnceSelected
            } else {
                Start::AtOnce
            },
        }),
    };

    let registry_error = || {
        s.metrics.inc_counter(
            "profile_assignment_registry_errors_total",
            &[("profile_id", profile_id.as_str())],
        );
    };

    // Recorded beside the `.torrent` once the add succeeds.
    let recorded_save_path = save_path.clone();
    // What the session will be handed, built before the guard so the guard
    // reads exactly that, and what is recorded for the boot to re-add it from.
    let (params, record) = match source {
        // A magnet's `private` bit is unknown until its metadata arrives, so
        // it touches no DHT, PEX or LSD before then, whatever the profile
        // allows; the metadata handler lifts that once it shows it public.
        AddSource::Magnet(uri) => (
            AddParams::Magnet {
                uri: uri.clone(),
                save_path,
                flags: torrentd_engine::policy::magnet_flags(profile_cfg),
            },
            AddRecord::Magnet(uri),
        ),
        // Nothing vouches for a payload named only by a `.torrent`: it may be
        // absent, still copying or truncated. Hash it before it seeds, as
        // pool adoption does without a complete `.fastresume`; `SEED_MODE`
        // would announce it complete (`left=0`) until a peer's request
        // failed a piece.
        AddSource::File(bytes) => (
            AddParams::File {
                bytes: bytes.clone(),
                save_path,
                flags: torrentd_engine::verify_flags(profile_cfg),
                trackers: Vec::new(),
            },
            AddRecord::Torrent(bytes),
        ),
    };

    // The account-isolation guard, the same one every add path runs (see
    // `torrentd_engine::policy::check_trackers`): on a profile with
    // `allowed_tracker_domains`, every tracker the torrent announces to — a
    // `.torrent`'s announce list, a magnet's `tr=` — must be on it, and
    // under one of its `allowed_tracker_urls` where it sets them.
    match torrentd_engine::check_trackers(profile_cfg, &params) {
        Ok(()) => {}
        // The problem type covers a foreign tracker, another account's, and
        // none at all; the detail tells them apart.
        Err(
            e @ (TrackerRefusal::NotAllowed
            | TrackerRefusal::ForeignAccount
            | TrackerRefusal::NoTrackers),
        ) => {
            registry_error();
            return Err(AddTorrentError::TrackerNotAllowed(e.to_string()));
        }
        Err(TrackerRefusal::Unreadable(e)) => {
            return Err(AddTorrentError::InvalidMetainfo(format!(
                "tracker check: {e}"
            )));
        }
    }

    // Reject duplicates before the session sees the torrent, under each hash
    // the torrent may be recorded by: a hybrid's truncated v2 hash too, which
    // is what an earlier build keyed hybrid torrents by.
    if hashes.keys().any(|k| s.registry.lookup(&k).is_some()) {
        registry_error();
        return Err(AddTorrentError::TorrentExists(
            "a torrent with this infohash is already assigned".to_owned(),
        ));
    }
    // Reserve the assignment; assign() re-checks uniqueness to close any race.
    //
    // A claim already naming this profile is a concurrent add of the same
    // info-hash that passed the lookup above first. It is that add's claim,
    // not this one's: going on would have the session refuse the duplicate
    // and the failure path below release the claim of the add that succeeded,
    // leaving its torrent seeding with no registry owner.
    match s.registry.assign(infohash, profile_id.clone()) {
        Ok(Claim::New) => {}
        Ok(Claim::AlreadyOurs) => {
            registry_error();
            return Err(AddTorrentError::TorrentExists(
                "a torrent with this infohash is already assigned".to_owned(),
            ));
        }
        Err(e @ RegistryError::Conflict { .. }) => {
            registry_error();
            return Err(AddTorrentError::TorrentExists(e.to_string()));
        }
        // The registry could not be written (a full or read-only state
        // directory, a lock held past the busy timeout) or holds a row it
        // cannot use. Nothing is assigned, so this is not a duplicate: a
        // client told `torrent-exists` would stop retrying an add that never
        // happened.
        Err(e) => {
            registry_error();
            return Err(
                Internal::new("writing the torrent's assignment to the registry", e).into(),
            );
        }
    }

    // Now hand the torrent to the session. Release the reservation if the add
    // fails so the info-hash can be retried.
    //
    // The await is a cancellation point: a client that disconnects drops this
    // handler while the blocking task runs on. What must follow the engine
    // call therefore runs inside that task, not after the await.
    let (adder, settler, owner) = (Arc::clone(&engine), Arc::clone(&s), profile_id.clone());
    let handle = blocking(move || {
        add_and_settle(
            &settler,
            adder.as_ref(),
            params,
            infohash,
            &owner,
            record,
            &recorded_save_path,
            download,
        )
    })
    .await?;

    // The state map learns of the torrent only with its `AddTorrent` alert,
    // so the details come from the handle the session just returned.
    let details = blocking(move || SessionReport::read(engine.as_ref(), handle))
        .await
        .inspect_err(|e| {
            warn!(
                target: "torrentd::http",
                infohash = %infohash,
                error.cause = %e,
                "could not read a newly added torrent's details",
            );
        })
        .ok();
    let torrent = Torrent::build(&s, &infohash, &profile_id, details);
    Ok(Created::at(
        added.uri(TorrentPath {
            infohash: InfoHashHex::new(infohash),
        }),
        Json(torrent),
    ))
}

/// Why [`add_and_settle`] added nothing.
#[derive(Debug, thiserror::Error)]
enum SettleError {
    /// The record of adds held for a check slot could not be written, so the
    /// `.torrent` was not added paused behind it.
    #[error("recording the torrent as held for its first check: {0}")]
    Hold(std::io::Error),
    /// The session refused the add.
    #[error("adding the torrent to its session: {0}")]
    Engine(EngineError),
    /// The download may not go where it was asked to.
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error("recording the download's save path: {0}")]
    SavePath(TorrentStoreError),
    #[error("adding the download to its session: {0}")]
    Download(AddDownloadError),
}

impl From<SettleError> for AddTorrentError {
    fn from(e: SettleError) -> Self {
        match e {
            SettleError::Refused(Refusal::NotConfined(why)) => Self::PathNotConfined(why),
            SettleError::Refused(Refusal::Overlap(why)) => Self::DownloadOverlap(why),
            // It went missing since the request was first looked at.
            SettleError::Download(AddDownloadError::Off | AddDownloadError::DirMissing) => {
                Self::DownloadDirUnavailable
            }
            SettleError::Download(AddDownloadError::AlreadyLoaded) => Self::TorrentExists(
                "a torrent with this infohash is still leaving the session; retry once it has"
                    .to_owned(),
            ),
            e => Internal::new("adding the torrent", e).into(),
        }
    }
}

/// What an add that asked to download brings to [`add_and_settle`].
struct Download {
    /// The profile's `download_dir`.
    dir: PathBuf,
    /// Every info-hash the torrent goes by.
    hashes: Vec<InfoHash>,
    /// The files it writes, or `None` for a magnet's.
    files: Option<Vec<String>>,
    start: Start,
}

/// The files of the `.torrent` in `bytes` that reach the disk.
fn written_files(bytes: &[u8]) -> Result<Vec<String>, AddTorrentError> {
    let meta = torrent_metadata(bytes)
        .map_err(|e| AddTorrentError::InvalidMetainfo(format!("invalid torrent: {e}")))?;
    let written = meta.files.into_iter().filter(|f| !f.pad_file);
    Ok(written.map(|f| f.path).collect())
}

/// What an add persists beside its save path once it succeeds, for the boot
/// to re-add the torrent from if no resume file is saved before it stops.
enum AddRecord {
    /// The `.torrent`.
    Torrent(Vec<u8>),
    /// The magnet URI: a magnet has no `.torrent` until its metadata
    /// arrives, and without this a daemon stopped before then and before its
    /// first resume save left its claim and nothing to load (issue #627).
    Magnet(String),
}

/// Hand `params` to the session, then settle the claim on `infohash` either
/// way: release it when the add failed, persist the `.torrent` or magnet URI
/// and the `save_path` it was added at when it succeeded.
///
/// A `.torrent` (`AddParams::File`) is added paused, and its first check
/// waits for a slot in the daemon's check queue, which resumes it:
/// libtorrent bounds checking only for auto-managed torrents, and a burst of
/// adds otherwise hashed every payload at once. Its entry in the record of
/// held adds is written before the add, so a restart before its check ends
/// loads it paused and queues it again rather than leaving it paused for
/// good. A magnet has nothing to check until its metadata arrives.
///
/// A `download` is added only once its files are shown to be no other
/// torrent's, and its save path is on record before it is in the session: no
/// boot loads a download without one.
///
/// Blocking, and called from inside the blocking task so that it completes
/// when the request that started it is dropped mid-add.
#[allow(clippy::too_many_arguments)]
fn add_and_settle(
    s: &AppState,
    engine: &dyn TorrentEngine,
    mut params: AddParams,
    infohash: InfoHash,
    profile_id: &ProfileId,
    record: AddRecord,
    save_path: &str,
    download: Option<Download>,
) -> Result<torrentd_engine::TorrentHandle, SettleError> {
    // Release the claim so the add can be retried. A release that fails to
    // persist comes back from the file at the next restart as a claim on a
    // torrent no session holds.
    let release_claim = || {
        if let Err(re) = s.registry.remove(&infohash) {
            warn!(
                infohash = %infohash,
                error.cause = %re,
                "could not release the claim of a torrent whose add failed",
            );
            s.metrics
                .inc_counter("store_write_errors_total", &[("store", "registry")]);
        }
    };
    let one_add = download
        .as_ref()
        .map(|_| crate::download_files::one_add_at_a_time());
    if let Some(download) = &download {
        if let Err(e) = prepare_download(s, infohash, profile_id, save_path, download) {
            release_claim();
            return Err(e);
        }
    }
    let held_for_check = matches!(params, AddParams::File { .. });
    if held_for_check {
        if let Err(e) = s.checks.hold_add(profile_id, infohash) {
            release_claim();
            return Err(SettleError::Hold(e));
        }
        if let AddParams::File { flags, .. } = &mut params {
            *flags |= torrentd_engine::TorrentFlags::PAUSED;
        }
    }
    let added = match &download {
        None => engine.add_torrent(params).map_err(SettleError::Engine),
        Some(download) => add_download(s, engine, params, infohash, profile_id, download.start),
    };
    // In the session, where the next add's comparison finds it.
    drop(one_add);
    let handle = match added {
        Ok(handle) => handle,
        Err(e) => {
            release_claim();
            if held_for_check {
                s.checks.abandon_add(profile_id, infohash);
            }
            return Err(e);
        }
    };
    if held_for_check {
        s.checks.enqueue_add(
            profile_id.clone(),
            infohash,
            crate::check_queue::CheckSource::Add,
        );
    }
    // `unfenced_engine` let this add through, but a fence can have landed
    // between that check and the add.
    crate::fence::hold_if_fenced(
        &s.profiles,
        s.kill_switch.as_deref(),
        profile_id,
        engine,
        handle,
        &*s.metrics,
    );

    // A `DELETE` of this info-hash whose removal alert is still queued would
    // otherwise delete the two files written below when it is handled.
    s.state.note_readded(profile_id, &infohash);

    // Persist the .torrent, or the magnet URI, so the startup inventory scan
    // can recover it if resume data is ever lost, and the save path first, so
    // that scan never finds the one without the other and re-adds the torrent
    // at `default_save_path`. A magnet's `.torrent` arrives with its
    // metadata; until then the scan re-adds it from its URI. A download's
    // save path was recorded before it was added.
    let recorded = match &download {
        None => s.torrents.write_save_path(profile_id, &infohash, save_path),
        Some(_) => Ok(()),
    };
    if let Err(e) = recorded {
        warn!(
            infohash = %infohash,
            error.cause = %e,
            "failed to persist the torrent's save path; if its resume file is lost, a restart \
             reloads it at default_save_path",
        );
        s.metrics.inc_counter(
            "torrent_file_persist_errors_total",
            &[("profile_id", profile_id.as_str()), ("source", "api")],
        );
    }
    let (written, what) = match &record {
        AddRecord::Torrent(bytes) => (
            s.torrents.write(profile_id, &infohash, bytes),
            ".torrent file",
        ),
        AddRecord::Magnet(uri) => (
            s.torrents.write_magnet(profile_id, &infohash, uri),
            "magnet URI",
        ),
    };
    if let Err(e) = written {
        warn!(
            infohash = %infohash,
            error.cause = %e,
            "failed to persist the torrent's {what}; if it stops before its first resume save, \
             a restart does not reload it",
        );
        s.metrics.inc_counter(
            "torrent_file_persist_errors_total",
            &[("profile_id", profile_id.as_str()), ("source", "api")],
        );
    }
    Ok(handle)
}

/// Refuse `download` where it may not write, and record its save path.
fn prepare_download(
    s: &AppState,
    infohash: InfoHash,
    profile_id: &ProfileId,
    save_path: &str,
    download: &Download,
) -> Result<(), SettleError> {
    // One leaving the session still has its files, and its removal still has
    // its records to delete.
    if s.state.contains(&infohash) {
        return Err(SettleError::Download(AddDownloadError::AlreadyLoaded));
    }
    let at = FsPath::new(save_path);
    let files = match &download.files {
        Some(rels) => Files::of_torrent(&download.dir, at, &download.hashes, rels),
        None => Files::of_magnet(&download.dir, at),
    }?;
    if let Some(why) = crate::download_files::conflict(s, &infohash, &files) {
        return Err(Refusal::Overlap(why).into());
    }
    s.torrents
        .write_save_path(profile_id, &infohash, save_path)
        .map_err(SettleError::SavePath)
}

/// Add a download that [`prepare_download`] let through. One the session took
/// and the daemon could not keep as a download is taken out again.
fn add_download(
    s: &AppState,
    engine: &dyn TorrentEngine,
    params: AddParams,
    infohash: InfoHash,
    profile_id: &ProfileId,
    start: Start,
) -> Result<torrentd_engine::TorrentHandle, SettleError> {
    let e = match torrentd_engine::downloads::add(
        engine,
        &s.state,
        &*s.torrents,
        profile_id,
        infohash,
        params,
        start,
    ) {
        Ok(h) => return Ok(h),
        Err(e) => e,
    };
    if let AddDownloadError::Rekeyed(h) | AddDownloadError::NotRecorded(h, _) = &e {
        s.state.begin_removal(profile_id, *h);
        if let Err(re) = engine.remove_torrent(*h, false) {
            s.state.abandon_removal(profile_id, *h);
            error!(
                target: "torrentd::http",
                infohash = %h.infohash,
                profile_id = %profile_id,
                error.cause = %re,
                "could not take a torrent out of its session whose add as a download failed; it \
                 stays there, assigned to no profile, until a restart",
            );
        }
    }
    if let Err(re) = s.torrents.delete(profile_id, &infohash) {
        warn!(
            infohash = %infohash,
            error.cause = %re,
            "could not remove the recorded save path of a download whose add failed",
        );
    }
    Err(SettleError::Download(e))
}

/// Read a `.torrent` the caller named by path on the daemon's own filesystem.
///
/// Handing the path straight to `std::fs::read` with the OS error echoed back
/// would make this an existence-and-permission oracle for every path the
/// daemon can reach, and an unbounded read — `/dev/zero` or a large sparse
/// file would allocate until the OOM killer arrived. The request body limit
/// does not apply, because the bytes never cross the HTTP boundary.
///
/// It is confined to the directories the daemon already owns: the torrent
/// store, the pool's torrent library, and the managed roots. That covers what
/// the feature is for — pointing at a file the daemon put there, or at a
/// library being migrated — without turning the operation into a file reader.
fn read_local_torrent(state: &AppState, path: &FsPath) -> Result<Vec<u8>, AddTorrentError> {
    let refused = |msg: &str| AddTorrentError::InvalidMetainfo(msg.to_owned());

    let allowed: Vec<PathBuf> = state.local_torrent_dirs();
    if !allowed
        .iter()
        .any(|d| torrentd_pool::plan::contains(d, path))
    {
        // Deliberately does not say whether the file exists.
        return Err(AddTorrentError::PathNotConfined(
            "the server_path must be inside the daemon's torrent directory, the pool library, \
             or a managed root"
                .to_owned(),
        ));
    }

    // One open, and every check after it made on that descriptor. Checking
    // the path and then reading it again was two lookups: a symlink or a
    // larger file swapped in between them was read as if it had passed.
    // `O_NOFOLLOW` refuses a symlink at the last component, `O_NONBLOCK`
    // keeps a FIFO from parking a blocking-pool thread in `open`, and the
    // read is capped whatever the file grows to after `fstat`.
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| refused("no readable .torrent at that path; symlinks are not followed"))?;
    let md = file
        .metadata()
        .map_err(|_| refused("could not read that .torrent"))?;
    if !md.is_file() {
        return Err(refused("the server_path is not a regular file"));
    }
    if md.len() > MAX_TORRENT_FILE_BYTES {
        return Err(refused("`.torrent` file is implausibly large"));
    }
    let mut bytes = Vec::with_capacity(md.len() as usize);
    file.take(MAX_TORRENT_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refused("could not read that .torrent"))?;
    if bytes.len() as u64 > MAX_TORRENT_FILE_BYTES {
        return Err(refused("`.torrent` file is implausibly large"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cap is what a file may be, not what it must stay under.
    #[test]
    fn a_torrent_of_exactly_the_cap_is_read_and_a_byte_more_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("big.torrent");
        let mut state = crate::app_state::build_test_state(None);
        state.torrent_dir = root;
        let read = |len: u64| {
            let file = std::fs::File::create(&path).unwrap();
            file.set_len(len).unwrap();
            read_local_torrent(&state, &path)
        };
        let whole = read(MAX_TORRENT_FILE_BYTES).unwrap();
        assert_eq!(whole.len() as u64, MAX_TORRENT_FILE_BYTES);
        assert!(read(MAX_TORRENT_FILE_BYTES + 1).is_err());
    }

    #[test]
    fn the_base64_bound_covers_exactly_a_64_mib_torrent() {
        let encoded = STANDARD.encode(vec![0u8; MAX_TORRENT_FILE_BYTES as usize]);
        assert_eq!(encoded.len() as u64, MAX_METAINFO_BASE64_LEN);
    }

    /// A download its session keys by another info-hash than it was filed
    /// under is taken out again, by the handle the session gave it, and leaves
    /// no claim and no record. No request brings that about over a mock
    /// session, which reads the same key as the route does.
    #[test]
    fn a_download_its_session_keys_otherwise_is_taken_out_again() {
        use torrentd_engine::downloads::set_gate;
        use torrentd_engine::MockEngine;
        use torrentd_engine::RecordedCall;

        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::app_state::build_test_state(None);
        s.registry = Arc::new(crate::registry::AssignmentRegistry::new_empty(
            dir.path().join("reg.db"),
        ));
        let (engine, p) = (MockEngine::new(), ProfileId::new("p"));
        set_gate(&engine, &s.state, &p, Gate::Open);
        let (filed, keyed) = (InfoHash([1; 20]), InfoHash([2; 20]));
        s.registry.assign(filed, p.clone()).unwrap();
        let uri = format!("magnet:?xt=urn:btih:{}", keyed.to_hex());
        let save_path = dir.path().join("own").to_str().unwrap().to_owned();
        let added = add_and_settle(
            &s,
            &engine,
            AddParams::Magnet {
                uri: uri.clone(),
                save_path: save_path.clone(),
                flags: torrentd_engine::TorrentFlags::empty(),
            },
            filed,
            &p,
            AddRecord::Magnet(uri),
            &save_path,
            Some(Download {
                dir: dir.path().to_owned(),
                hashes: vec![filed],
                files: None,
                start: Start::AtOnce,
            }),
        );
        assert!(
            matches!(
                added,
                Err(SettleError::Download(AddDownloadError::Rekeyed(h))) if h.infohash == keyed
            ),
            "{added:?}"
        );
        let removed = |c: &RecordedCall| {
            matches!(c, RecordedCall::RemoveTorrent { handle, delete_files: false }
                if handle.infohash == keyed)
        };
        assert!(engine.calls().iter().any(removed), "{:?}", engine.calls());
        assert_eq!(s.registry.lookup(&filed), None);
        assert_eq!(s.torrents.read_save_path(&p, &filed).unwrap(), None);
        assert!(s.state.downloads().is_empty());
    }
}
