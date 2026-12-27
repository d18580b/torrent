//! The managed pool: what is on disk, what torrents claim it, and what is
//! adopted.
//!
//! torrentd's original model was "the operator hands me torrents". That does not
//! survive contact with a library already sitting on disk, where the real
//! questions are which files are protected by a torrent, which are not, and
//! which torrents reference data that has moved or vanished. The scale this
//! crate is measured at — a million files, 5,000 torrents — is what
//! `torrentd-bench`'s `pool-scan`, `pool-match` and `pool-adopt-preview` time,
//! held to `crates/torrentd-bench/budgets.toml`.
//!
//! The pool answers those. It indexes **managed roots** (directories the daemon
//! owns) and a **torrent library** (a directory of `.torrent` files, which for a
//! qBittorrent migration is simply its `BT_backup`), matches one against the
//! other, and records an adoption state per torrent plus byte rollups per
//! directory. Migrating from another client is then not a special code path —
//! it is the first scan.
//!
//! ## Change detection is tiered
//!
//! Hashing reads every byte of the pool, so it cannot be the routine check:
//!
//! 1. **Cheap sweep** — `(size, mtime)` against the recorded snapshot.
//!    Catches essentially every real change and runs over a large pool
//!    routinely. Inode and device are not compared: a reboot or a remount
//!    renumbers them without touching a byte. See [`drift`].
//! 2. **Authoritative verify** — libtorrent re-hashes the payload (v1 SHA-1,
//!    v2 SHA-256 merkle). Triggered on drift, and on adopt for every torrent
//!    but the fast path's. torrentd never reimplements piece hashing.
//!
//! Matching itself is `(path, size)` for every torrent, v1, v2 and hybrid
//! alike: see [`matcher`]. A v2 torrent's per-file merkle root is recorded in
//! the index but no file's root is ever computed from disk — that would mean
//! reading the whole pool — so it plays no part in placing a file, and a
//! match is confirmed by step 2, with one exception: the [`adopt`] fast path
//! seeds a complete, unchanged torrent whose previous client's `.fastresume`
//! says so in seed mode, on the strength of that client's own check. This is
//! the authoritative statement of that split; the README links here.

pub mod adopt;
pub mod downloads;
pub mod drift;
pub mod fastresume;
pub mod matcher;
pub mod model;
pub mod plan;
pub mod scan;
pub mod store;

pub use adopt::AdoptPlan;
pub use adopt::AdoptPreview;
pub use downloads::InProgress;
pub use matcher::match_all;
pub use matcher::match_all_beside;
pub use matcher::match_all_serving;
pub use matcher::MatchStats;
pub use model::AdoptionState;
pub use model::DirRollup;
pub use model::PoolError;
pub use model::PoolFile;
pub use model::PoolTorrent;
pub use model::TorrentFileRow;
pub use model::VerifyQueueRow;
pub use plan::PlanSpec;
pub use scan::file_stamp;
pub use scan::scan_library;
pub use scan::scan_root;
pub use scan::ScanStats;
pub use store::PoolStore;

/// Seconds since the Unix epoch, as the index's timestamp columns store
/// them; 0 for a clock set before it.
pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
