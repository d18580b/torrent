//! Deciding *how* to bring a matched torrent into a session.
//!
//! The matcher only compared file sizes, so a `Matched` verdict says the
//! payload is plausibly there — not that the bytes are right. Something has to
//! close that gap before the torrent is advertised to a tracker, and the only
//! honest way to close it is to hash the payload.
//!
//! Hashing a petabyte is days of I/O, so this tiers:
//!
//! * **Fast path** — the previous client left a `.fastresume` saying the
//!   torrent was complete — a `pieces` bitfield with one entry for each of
//!   the `.torrent`'s pieces, every one had, from resume data not in
//!   libtorrent's `seed_mode` — and every file is still in the
//!   index at the size the torrent declares, at a placement that is
//!   unambiguous: the save path the sidecar declares, or the only complete
//!   copy under the managed roots. Payload rewritten in place at the same size is caught
//!   separately by the drift pass an adopt runs over its selection first,
//!   which marks the torrent `Drifted` and so sends it down the verify path
//!   instead. Given both, its piece state is as good as a verification
//!   we would have performed ourselves, so the torrent is added in seed mode
//!   and seeds immediately.
//! * **Verify path** — anything else. The torrent is added *without* seed mode,
//!   which makes libtorrent hash the payload against the piece hashes (v1
//!   SHA-1, v2 SHA-256 merkle) before it will seed. torrentd never reimplements
//!   that check.
//! * **Refuse** — a download still in progress, any torrent one of whose
//!   files one is writing ([`crate::downloads`]), and `partial`, `missing` and
//!   `overlap` torrents are not adoptable.
//!   Seeding a partial torrent advertises pieces the daemon cannot serve; an
//!   overlap means two torrents disagree about the same bytes. `shared`
//!   payload — the same files under another info-hash — adopts like a match,
//!   and `drifted` adopts only through the verify path, whose outcome is what
//!   clears the drift.
//!
//! The decision is pure so it can be tested without a session, and so the API
//! can show an operator exactly what a bulk adopt would do before it runs.

use std::path::Path;
use std::path::PathBuf;

use libtorrent_safe::TorrentMeta;
use tracing::warn;

use crate::downloads::InProgress;
use crate::model::AdoptionState;
use crate::model::PoolError;
use crate::model::PoolTorrent;
use crate::store::join_rel;
use crate::store::PoolStore;

/// What adopting one torrent would do.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdoptPlan {
    /// Trust the previous client's resume data; seeds without re-hashing.
    FastPath {
        resume_path: PathBuf,
        torrent_path: PathBuf,
        save_path: PathBuf,
        /// The previous client renamed files, and only the resume data tells
        /// libtorrent where they are: if that add is rejected, falling back
        /// to verifying from the `.torrent` would look in the wrong places.
        files_renamed: bool,
    },
    /// Hand it to libtorrent unverified and let it hash before seeding.
    Verify {
        torrent_path: PathBuf,
        save_path: PathBuf,
        /// The previous client's `.fastresume`, where it left one: not
        /// trusted for completion here, but its `trackers` are what the
        /// torrent announced to, which the `.torrent` may not carry.
        resume_path: Option<PathBuf>,
    },
    Refuse {
        reason: &'static str,
    },
}

/// Every `reason` [`plan`] refuses with, named so a caller or a test can tell
/// one refusal from another without restating its text.
pub mod refusal {
    pub const NOT_IN_LIBRARY: &str = "torrent is not in the library";
    pub const DOWNLOADING: &str =
        "still downloading; it can be adopted once it has completed, left its session and been \
         matched by a scan";
    pub const FILES_DOWNLOADING: &str =
        "a download in progress is writing one of its files (the same file on disk: a hard \
         link, or a bind mount); wait for the download to complete, then rescan";
    pub const DOWNLOADS_UNKNOWN: &str =
        "the files of a download in progress could not all be read, so whether one of them is \
         this torrent's is unknown (the log says why); try again";
    pub const ALREADY_ADOPTED: &str = "already adopted";
    pub const PARTIAL: &str = "payload is incomplete; seeding it would advertise pieces \
                               the daemon cannot serve";
    pub const OVERLAP: &str = "another torrent claims some of the same files but not the same set";
    pub const MISSING: &str = "no payload found under any managed root";
    pub const NO_BASE: &str = "matched but no base directory was recorded";
    pub const ROOT_GONE: &str = "matched against a root that is no longer configured";
    pub const MAPPED_OUTSIDE: &str =
        "the previous client's resume data maps a file outside the torrent's directory, or to a \
         name that is not UTF-8; where libtorrent would look for it is not where the pool found it";
    pub const LAYOUT_NOT_IN_RESUME: &str =
        "the previous client's content layout moved these files, and its resume data does not \
         tell libtorrent so; adopting would look for them in the wrong places";
    pub const RESUME_UNREADABLE: &str =
        "the previous client's resume data can no longer be read, and the index does not hold \
         these files at the .torrent's own paths, where verifying would look for them; recopy \
         the .fastresume and rescan";
    pub const RENAMED_INCOMPLETE: &str =
        "the previous client renamed these files, which only its resume data maps for \
         libtorrent, and that resume data does not mark every piece had";
}

impl AdoptPlan {
    pub fn kind(&self) -> &'static str {
        match self {
            AdoptPlan::FastPath { .. } => "fast_path",
            AdoptPlan::Verify { .. } => "verify",
            AdoptPlan::Refuse { .. } => "refuse",
        }
    }

    pub fn is_refusal(&self) -> bool {
        matches!(self, AdoptPlan::Refuse { .. })
    }
}

/// Decide how `infohash` should be adopted.
///
/// `root_path_of` resolves a root id to its absolute path; the caller owns that
/// mapping because roots come from config, not the index.
pub fn plan(
    store: &PoolStore,
    infohash: &str,
    root_path_of: impl Fn(i64) -> Option<PathBuf>,
) -> Result<AdoptPlan, PoolError> {
    plan_beside(store, infohash, &InProgress::none(), root_path_of)
}

/// [`plan`], beside `downloads`: one of them is refused, and so is a torrent
/// one of whose files, as they are on disk now, one of them is writing. The
/// index cannot say so: a download can have begun since the scan.
#[tracing::instrument(name = "pool.adopt_plan", level = "debug", skip_all, fields(infohash = infohash), err(level = "debug"))]
pub fn plan_beside(
    store: &PoolStore,
    infohash: &str,
    downloads: &InProgress,
    root_path_of: impl Fn(i64) -> Option<PathBuf>,
) -> Result<AdoptPlan, PoolError> {
    let Some(torrent) = store.torrent(infohash)? else {
        return Ok(AdoptPlan::Refuse {
            reason: refusal::NOT_IN_LIBRARY,
        });
    };
    let base = save_path_of(store, infohash, &root_path_of)?;
    if let Some(reason) = download_refusal(store, infohash, base.as_deref(), downloads)? {
        return Ok(AdoptPlan::Refuse { reason });
    }
    let state = store.adoption_state(infohash)?;
    // Whether the previous client's completion claim may stand in for a
    // verification at all. Drifted payload is exactly what it may not.
    let mut may_fast_path = true;
    match state {
        // Shared payload — the same files under another info-hash — seeds
        // from each torrent independently, so it adopts like any match, into
        // whichever profile the request names.
        Some(AdoptionState::Matched) | Some(AdoptionState::Shared) => {}
        // Adopting is how a drifted torrent that is not loaded gets the
        // verification that clears it: always the hashing path, whose outcome
        // records `adopted` or `drifted` again.
        Some(AdoptionState::Drifted) => may_fast_path = false,
        Some(AdoptionState::Adopted) => {
            return Ok(AdoptPlan::Refuse {
                reason: refusal::ALREADY_ADOPTED,
            })
        }
        Some(AdoptionState::Partial) => {
            return Ok(AdoptPlan::Refuse {
                reason: refusal::PARTIAL,
            })
        }
        Some(AdoptionState::Overlap) => {
            return Ok(AdoptPlan::Refuse {
                reason: refusal::OVERLAP,
            })
        }
        Some(AdoptionState::Missing) | None => {
            return Ok(AdoptPlan::Refuse {
                reason: refusal::MISSING,
            })
        }
    }

    let Some((root_id, base_rel)) = store.adoption_base(infohash)? else {
        return Ok(AdoptPlan::Refuse {
            reason: refusal::NO_BASE,
        });
    };
    let Some(root) = root_path_of(root_id) else {
        return Ok(AdoptPlan::Refuse {
            reason: refusal::ROOT_GONE,
        });
    };

    // libtorrent resolves each file as `save_path / <torrent-relative path>`,
    // so the save path is the base the matcher found, not the file's directory.
    let save_path = if base_rel.is_empty() {
        root
    } else {
        root.join(&base_rel)
    };

    // The `.torrent`'s own metadata, read at most once and only where a
    // decision below needs it.
    let meta = std::cell::OnceCell::new();
    let meta = || {
        meta.get_or_init(|| torrent_meta(&torrent.source_path))
            .as_ref()
    };

    // The sidecar the scan paired, read once for every decision below.
    let hints = match &torrent.fastresume_path {
        None => None,
        Some(fr) => match crate::fastresume::read_hints(fr) {
            Ok(h) => Some(h),
            Err(e) => {
                warn!(
                    target: "torrentd_pool::adopt",
                    infohash,
                    path = %fr.display(),
                    error.cause = %e,
                    "the previous client's resume data is unreadable; it vouches for nothing",
                );
                // No completion claim and no layout, so the fast path is
                // out. Verifying adds from the `.torrent`, which is right only
                // where the index placed the files at the `.torrent`'s own
                // paths: a rescan keeps the rows an earlier read of this
                // sidecar wrote, renamed files included.
                return Ok(if files_follow_the_torrent(store, infohash, meta())? {
                    AdoptPlan::Verify {
                        torrent_path: torrent.source_path.clone(),
                        save_path,
                        resume_path: torrent.fastresume_path.clone(),
                    }
                } else {
                    AdoptPlan::Refuse {
                        reason: refusal::RESUME_UNREADABLE,
                    }
                });
            }
        },
    };

    let can_fast_path = may_fast_path
        && match &hints {
            Some(h) => fastresume_is_trustworthy(store, &torrent, h, meta(), &save_path)?,
            None => false,
        };

    // The matcher placed the files where the previous client renamed them
    // to. Adding from the `.torrent` alone, as the verify path does, has
    // libtorrent look for them at the `.torrent`'s own paths instead.
    let relayout = hints.as_ref().and_then(|h| relayout_of(h, meta()));
    match (&relayout, can_fast_path) {
        // The index placed a file the resume data maps somewhere this
        // reader refused at the `.torrent`'s own path, and libtorrent, handed
        // that resume data, would look for it at the mapped one. Neither path
        // agrees with the other, so nothing here can be adopted.
        (Some(r), _) if r.rejected > 0 => {
            return Ok(AdoptPlan::Refuse {
                reason: refusal::MAPPED_OUTSIDE,
            })
        }
        (Some(r), true) if !r.in_resume_data => {
            return Ok(AdoptPlan::Refuse {
                reason: refusal::LAYOUT_NOT_IN_RESUME,
            })
        }
        (Some(_), false) => {
            return Ok(AdoptPlan::Refuse {
                reason: refusal::RENAMED_INCOMPLETE,
            })
        }
        _ => {}
    }

    Ok(match (&torrent.fastresume_path, can_fast_path) {
        (Some(resume_path), true) => AdoptPlan::FastPath {
            resume_path: resume_path.clone(),
            torrent_path: torrent.source_path.clone(),
            save_path,
            files_renamed: relayout.is_some(),
        },
        _ => AdoptPlan::Verify {
            torrent_path: torrent.source_path.clone(),
            save_path,
            resume_path: torrent.fastresume_path.clone(),
        },
    })
}

/// Why `downloads` keep `infohash`, whose payload is under `dir`, from being
/// adopted, if they do.
pub fn download_refusal(
    store: &PoolStore,
    infohash: &str,
    dir: Option<&Path>,
    downloads: &InProgress,
) -> Result<Option<&'static str>, PoolError> {
    if downloads.contains(infohash) {
        return Ok(Some(refusal::DOWNLOADING));
    }
    if downloads.unknown().is_some() {
        return Ok(Some(refusal::DOWNLOADS_UNKNOWN));
    }
    let Some(dir) = dir else {
        return Ok(None);
    };
    Ok(file_being_written(store, infohash, dir, downloads)?.map(|_| refusal::FILES_DOWNLOADING))
}

/// The first of `infohash`'s files under `dir` that one of `downloads` is
/// writing, torrent-relative, and the download's info-hash.
pub(crate) fn file_being_written(
    store: &PoolStore,
    infohash: &str,
    dir: &Path,
    downloads: &InProgress,
) -> Result<Option<(String, String)>, PoolError> {
    if downloads.is_empty() {
        return Ok(None);
    }
    Ok(store
        .torrent_files(infohash)?
        .into_iter()
        .filter(|f| f.is_on_disk())
        .find_map(|f| {
            let writer = downloads.writer_at(&dir.join(&f.rel_path))?.to_owned();
            Some((f.rel_path, writer))
        }))
}

/// The metadata of the `.torrent` at `path`, or `None` where it cannot be read
/// or parsed, or is larger than the library's read cap.
fn torrent_meta(path: &Path) -> Option<TorrentMeta> {
    let bytes = crate::scan::read_capped(path).ok()?;
    libtorrent_safe::torrent_metadata(&bytes).ok()
}

/// Each file's path as the `.torrent` gives it, `/`-separated: where the
/// scan places a file the previous client left where the `.torrent` says.
///
/// The one rewrite of a torrent's declared paths into the index's form: the
/// scan writes its file rows from it, and adoption compares those rows with
/// it.
pub(crate) fn torrent_paths(meta: &TorrentMeta) -> Vec<String> {
    meta.files
        .iter()
        .map(|f| f.path.replace('\\', "/"))
        .collect()
}

/// How the previous client laid this torrent's files out differently from
/// its `.torrent`, re-derived from the two files the scan read it from.
fn relayout_of(
    hints: &crate::fastresume::ResumeHints,
    meta: Option<&TorrentMeta>,
) -> Option<crate::fastresume::Relayout> {
    if hints.mapped_files.iter().all(Option::is_none)
        && hints.mapped_files_unreadable == 0
        && hints.content_layout.is_none()
    {
        return None;
    }
    let meta = meta?;
    hints.relayout(&torrent_paths(meta), &meta.name)
}

/// Whether the index holds every one of this torrent's files at the path
/// its `.torrent` gives, which is where verifying from that `.torrent` has
/// libtorrent look. `false` where the `.torrent` cannot be read.
fn files_follow_the_torrent(
    store: &PoolStore,
    infohash: &str,
    meta: Option<&TorrentMeta>,
) -> Result<bool, PoolError> {
    let Some(meta) = meta else {
        return Ok(false);
    };
    let indexed: Vec<String> = store
        .torrent_files(infohash)?
        .into_iter()
        .map(|f| f.rel_path)
        .collect();
    Ok(indexed == torrent_paths(meta))
}

/// Whether the previous client's completion claim can stand in for our own
/// verification.
///
/// Three conditions, all necessary. The sidecar has to say the torrent was
/// complete — a bitfield with one entry per piece of the `.torrent`, every
/// one had, outside `seed_mode` (see
/// [`ResumeHints::is_complete`](crate::fastresume::ResumeHints::is_complete));
/// an incomplete or mis-sized one has nothing useful to assert —
/// every file has to still be present in the index at the size the torrent
/// declares, and the placement at `save_path` has to be the one the sidecar
/// is about.
///
/// That last condition holds where the previous client's declared save path
/// is `save_path` itself, or where `save_path` holds the only complete copy
/// under the managed roots. Otherwise the matcher picked one of several
/// same-size copies — by the size anchor, typically, where the declared path
/// lies outside every root — and a stale or preallocated one would be
/// announced as complete, so the torrent is verified instead.
///
/// Note what that second condition does *not* cover: it compares the torrent
/// against the index, so it only rules out payload that changed size. Payload
/// rewritten in place at the same size is caught by [`crate::drift`], which
/// stats the live filesystem and marks the torrent `Drifted` — and a `Drifted`
/// torrent is always verified, never fast-pathed, by [`plan`]. The guarantee is therefore only as fresh as the last drift
/// pass, which is why `POST /v1/pool/adoptions` runs
/// [`crate::drift::detect_before_adopt`] over its selection before planning
/// any of it. A caller of this planner that skips that pass trusts whatever
/// the last scan or drift check saw.
fn fastresume_is_trustworthy(
    store: &PoolStore,
    torrent: &PoolTorrent,
    hints: &crate::fastresume::ResumeHints,
    meta: Option<&TorrentMeta>,
    save_path: &Path,
) -> Result<bool, PoolError> {
    let infohash = torrent.infohash.as_str();
    // The piece count is the `.torrent`'s; without it, no bitfield can be
    // held to it.
    let Some(meta) = meta else {
        return Ok(false);
    };
    let pieces = crate::fastresume::piece_count(meta.total_size, meta.piece_length);
    if !hints.is_complete(pieces) {
        return Ok(false);
    }
    let Some((root_id, base_rel)) = store.adoption_base(infohash)? else {
        return Ok(false);
    };

    let files = store.torrent_files(infohash)?;
    for f in &files {
        if !f.is_on_disk() {
            continue;
        }
        let rel = join_rel(&base_rel, &f.rel_path);
        match store.file(root_id, &rel)? {
            Some(on_disk) if on_disk.size == f.size => {}
            // Either the file is gone from the index or its size disagrees. In
            // both cases the sidecar is describing something else.
            _ => return Ok(false),
        }
    }

    // The previous client's bitfield is about the payload at the path it
    // declared, so where that is the base adopted from, the claim is about
    // these very files.
    if torrent
        .declared_save_path
        .as_deref()
        .is_some_and(|declared| Path::new(declared) == save_path)
    {
        return Ok(true);
    }
    // Otherwise only an unambiguous placement lets it stand: one complete
    // copy, the one adopted from. Two copies at the same sizes say nothing
    // about which one the bitfield described.
    let copies = crate::matcher::complete_copies(store, torrent, &files)?;
    Ok(copies == [(root_id, base_rel)])
}

/// Summary of what a bulk adopt over a subtree would do, without doing it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdoptPreview {
    pub fast_path: Vec<String>,
    pub verify: Vec<String>,
    pub refused: Vec<(String, &'static str)>,
    /// Bytes libtorrent would have to read to verify the `verify` set — the
    /// number that decides whether a bulk adopt takes minutes or days.
    pub verify_bytes: u64,
}

/// Plan an adopt for every torrent whose payload sits under `prefix` in
/// `root_id`. An empty prefix covers the whole root.
pub fn preview(
    store: &PoolStore,
    root_id: i64,
    prefix: &str,
    root_path_of: impl Fn(i64) -> Option<PathBuf> + Copy,
) -> Result<AdoptPreview, PoolError> {
    preview_beside(store, root_id, prefix, &InProgress::none(), root_path_of)
}

/// [`preview`], planning each torrent as [`plan_beside`] does.
pub fn preview_beside(
    store: &PoolStore,
    root_id: i64,
    prefix: &str,
    downloads: &InProgress,
    root_path_of: impl Fn(i64) -> Option<PathBuf> + Copy,
) -> Result<AdoptPreview, PoolError> {
    let mut out = AdoptPreview::default();
    let prefix = prefix.trim_matches('/');

    for t in store.torrents()? {
        let Some((tid, base)) = store.adoption_base(&t.infohash)? else {
            continue;
        };
        if tid != root_id || !under_prefix(&base, prefix) {
            continue;
        }
        match plan_beside(store, &t.infohash, downloads, root_path_of)? {
            AdoptPlan::FastPath { .. } => out.fast_path.push(t.infohash.clone()),
            AdoptPlan::Verify { .. } => {
                out.verify_bytes += t.total_size;
                out.verify.push(t.infohash.clone());
            }
            AdoptPlan::Refuse { reason } => out.refused.push((t.infohash.clone(), reason)),
        }
    }
    Ok(out)
}

fn under_prefix(base: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let base = base.trim_matches('/');
    base == prefix || base.starts_with(&format!("{prefix}/"))
}

/// Resolve `save_path` for an already-adopted torrent, for relocation and
/// re-verification.
pub fn save_path_of(
    store: &PoolStore,
    infohash: &str,
    root_path_of: impl Fn(i64) -> Option<PathBuf>,
) -> Result<Option<PathBuf>, PoolError> {
    let Some((root_id, base_rel)) = store.adoption_base(infohash)? else {
        return Ok(None);
    };
    let Some(root) = root_path_of(root_id) else {
        return Ok(None);
    };
    Ok(Some(if base_rel.is_empty() {
        root
    } else {
        root.join(base_rel)
    }))
}

/// Where a `.torrent` lives, for the add path.
pub fn torrent_path(store: &PoolStore, infohash: &str) -> Result<Option<PathBuf>, PoolError> {
    Ok(store.torrent(infohash)?.map(|t| t.source_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::MAX_LIBRARY_FILE_BYTES;

    /// Only a refusal is one, and each plan names its own kind.
    #[test]
    fn only_a_refusal_is_a_refusal() {
        let fast = AdoptPlan::FastPath {
            resume_path: PathBuf::from("/l/t.fastresume"),
            torrent_path: PathBuf::from("/l/t.torrent"),
            save_path: PathBuf::from("/d"),
            files_renamed: false,
        };
        let verify = AdoptPlan::Verify {
            torrent_path: PathBuf::from("/l/t.torrent"),
            save_path: PathBuf::from("/d"),
            resume_path: None,
        };
        let refuse = AdoptPlan::Refuse {
            reason: refusal::MISSING,
        };
        assert!(!fast.is_refusal());
        assert!(!verify.is_refusal());
        assert!(refuse.is_refusal());
        assert_eq!(
            [fast.kind(), verify.kind(), refuse.kind()],
            ["fast_path", "verify", "refuse"]
        );
    }

    /// Issue #543: the adoption's reads of a `.torrent` hold to the library
    /// read cap, as the scan's do. The file past it is still a torrent a
    /// parser accepts, so only the cap keeps it from being read whole.
    #[test]
    fn a_torrent_past_the_library_read_cap_is_not_read() {
        let fixture = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pad_file.torrent"),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("t.torrent");
        std::fs::write(&at, &fixture).unwrap();
        assert!(torrent_meta(&at).is_some());

        // An unknown top-level key holding a cap's worth of bytes.
        let pad = MAX_LIBRARY_FILE_BYTES as usize;
        let mut big = format!("d1:a{pad}:").into_bytes();
        big.resize(big.len() + pad, 0);
        big.extend_from_slice(&fixture[1..]);
        assert_eq!(
            libtorrent_safe::info_hash_from_torrent(&big).unwrap(),
            libtorrent_safe::info_hash_from_torrent(&fixture).unwrap(),
        );
        std::fs::write(&at, &big).unwrap();

        assert!(torrent_meta(&at).is_none());
    }
}
