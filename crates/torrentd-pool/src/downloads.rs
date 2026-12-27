//! The downloads still taking payload, which no pool operation may touch.
//!
//! The index knows a file by its size and modification time, and neither says
//! that a download is still writing it: libtorrent gives a file its full size
//! at its first write. A file a download is writing lies in its profile's
//! `download_dir`, outside every managed root, but the same file can be under
//! a root too, as a hard link or through a bind mount, and a torrent in the
//! library can be the download itself or a cross-seed of it.
//!
//! So whoever holds the sessions says what is in progress, as an
//! [`InProgress`]: the torrents by info-hash, and their files by the device
//! and inode each has now. What each operation does with one:
//!
//! * the [matcher](crate::matcher) places no download, and reads a file one is
//!   writing as not there;
//! * [adoption](crate::adopt) and [relocation](crate::plan) refuse a download,
//!   and any torrent one of whose files is being written;
//! * a [delete plan](crate::plan) leaves such a file out;
//! * the [drift pass](crate::drift) skips a download, and does not take such
//!   a file's changes for drift.

use std::collections::HashMap;
use std::collections::HashSet;
use std::path::Path;

/// `(dev, ino)`.
type Identity = (u64, u64);

/// Every download in progress, and the files they are writing.
///
/// A snapshot: a caller that acts later takes a new one first.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InProgress {
    infohashes: HashSet<String>,
    /// Each file, with the download writing it.
    files: HashMap<Identity, String>,
    unknown: Option<String>,
}

impl InProgress {
    /// Nothing in progress.
    pub fn none() -> Self {
        Self::default()
    }

    /// Add the download `infohash` (hex), with none of its files yet.
    pub fn add(&mut self, infohash: &str) {
        self.infohashes.insert(infohash.to_owned());
    }

    /// Add `path` as a file the download `infohash` writes. One not written
    /// yet has no identity, and nothing can be a link to it. One that cannot
    /// be examined makes what is in progress [unknown](Self::unknown).
    pub fn add_file(&mut self, infohash: &str, path: &Path) {
        self.add(infohash);
        match live_identity(path) {
            Ok(Some(id)) => {
                self.files.insert(id, infohash.to_owned());
            }
            Ok(None) => {}
            Err(e) => self.set_unknown(format!(
                "{}, which download {infohash} writes, cannot be examined ({e})",
                path.display(),
            )),
        }
    }

    /// Say that a download's files could not all be told, and why. The first
    /// reason is kept.
    pub fn set_unknown(&mut self, why: String) {
        self.unknown.get_or_insert(why);
    }

    /// Why some file being written may be missing here, if any may: nothing
    /// can then be shown not to be one.
    pub fn unknown(&self) -> Option<&str> {
        self.unknown.as_deref()
    }

    /// Whether no file is known to be being written.
    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Whether the torrent `infohash` is a download in progress.
    pub fn contains(&self, infohash: &str) -> bool {
        self.infohashes.contains(infohash)
    }

    /// The download writing the file that is `(dev, ino)` now, if one is.
    pub fn writer_of(&self, identity: Identity) -> Option<&str> {
        self.files.get(&identity).map(String::as_str)
    }

    /// [`Self::writer_of`] the file at `path`, following symlinks. `None` for
    /// one that is not there, and one that cannot be examined.
    pub fn writer_at(&self, path: &Path) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        self.writer_of(live_identity(path).ok().flatten()?)
    }
}

/// The device and inode of what is at `path`, following symlinks; `None` where
/// nothing is.
fn live_identity(path: &Path) -> std::io::Result<Option<Identity>> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(path) {
        Ok(md) => Ok(Some((md.dev(), md.ino()))),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_being_written_is_known_by_every_path_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::write(at("a"), b"x").unwrap();
        std::fs::write(at("same size"), b"x").unwrap();
        std::fs::hard_link(at("a"), at("link")).unwrap();

        let mut d = InProgress::none();
        assert_eq!(d.writer_at(&at("a")), None);
        d.add_file("aa", &at("a"));
        d.add_file("aa", &at("not written yet"));
        assert!(d.contains("aa") && !d.contains("bb"));
        assert_eq!(d.writer_at(&at("a")), Some("aa"));
        assert_eq!(d.writer_at(&at("link")), Some("aa"));
        assert_eq!(d.writer_at(&at("same size")), None);
        assert_eq!(d.writer_at(&at("not written yet")), None);
        assert_eq!(d.unknown(), None);
    }

    /// A symlink loop fails to resolve, for root as for anyone.
    #[test]
    fn a_file_that_cannot_be_examined_makes_the_rest_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let looped = dir.path().join("loop");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        let mut d = InProgress::none();
        d.add_file("aa", &looped);
        assert!(d.contains("aa"));
        assert!(d.unknown().unwrap().contains("download aa"), "{d:?}");
    }
}
