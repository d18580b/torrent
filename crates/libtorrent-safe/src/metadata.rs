//! Torrent metadata extraction, with no session involved.
//!
//! The pool library scanner runs this over every `.torrent` it indexes. Parsing
//! goes through libtorrent rather than a Rust bencode crate because libtorrent
//! already handles v1, v2, and hybrid torrents plus hostile input, and because
//! a second implementation would have to agree with it byte-for-byte on
//! info-hash computation — a disagreement would silently split the registry.

use libtorrent_sys as ffi;

use crate::error::Error;
use crate::error::Result;
use crate::ffi_util::fixed_c_str;
use crate::ffi_util::sized_str;
use crate::ffi_util::Timed;
use crate::handle::InfoHash;

/// A BitTorrent v2 info-hash (SHA-256 of the info dict).
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct InfoHashV2(pub [u8; 32]);

impl InfoHashV2 {
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).ok()?;
        Some(Self(out))
    }

    /// The v1-shaped truncation libtorrent uses when a v2 torrent needs to be
    /// named by a 20-byte hash.
    pub fn truncated(self) -> InfoHash {
        let mut out = [0u8; 20];
        out.copy_from_slice(&self.0[..20]);
        InfoHash(out)
    }
}

/// Every info-hash a torrent carries: a hybrid torrent has both.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct InfoHashes {
    pub v1: Option<InfoHash>,
    pub v2: Option<InfoHashV2>,
}

impl InfoHashes {
    /// The 20-byte hash the torrent is keyed by everywhere in the daemon: its
    /// v1 hash whenever it has one, else its v2 hash truncated.
    ///
    /// The shim's `torrent_key` applies the same rule to every hash it
    /// reports. It is not libtorrent's `info_hash_t::get_best()`, which
    /// prefers v2: a torrent added from a btih-only magnet gains a v2 hash
    /// when hybrid metadata arrives, and a key that followed `get_best()`
    /// would change under every record the daemon keeps.
    pub fn key(&self) -> Option<InfoHash> {
        match (self.v1, self.v2) {
            (Some(v1), _) => Some(v1),
            (None, Some(v2)) => Some(v2.truncated()),
            (None, None) => None,
        }
    }

    /// Every 20-byte hash the torrent could be keyed by: [`Self::key`], then
    /// the truncated v2 hash where that is a different one. A registry check
    /// that looked at the key alone would miss the same torrent recorded under
    /// the other.
    pub fn keys(&self) -> impl Iterator<Item = InfoHash> {
        let key = self.key();
        let alias = self
            .v2
            .map(InfoHashV2::truncated)
            .filter(|a| Some(*a) != key);
        key.into_iter().chain(alias)
    }

    pub(crate) fn from_raw(raw: &ffi::lt_info_hashes) -> Self {
        Self {
            v1: (raw.has_v1 != 0).then_some(InfoHash(raw.v1)),
            v2: (raw.has_v2 != 0).then_some(InfoHashV2(raw.v2)),
        }
    }
}

impl std::fmt::Display for InfoHashV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl std::fmt::Debug for InfoHashV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "InfoHashV2({})", self.to_hex())
    }
}

/// One file in a torrent's file list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TorrentMetaFile {
    /// Torrent-relative, `/`-separated.
    pub path: String,
    pub size: u64,
    /// BitTorrent v2 per-file merkle root (SHA-256 over 16 KiB leaves).
    ///
    /// Recorded by the pool index; nothing places a file by it, since that
    /// would mean hashing the file on disk. `None` for v1-only torrents, where pieces span file
    /// boundaries and no per-file digest exists, and for v2 padding files.
    pub pieces_root: Option<[u8; 32]>,
    /// A BEP 47 padding file: it aligns the next file to a piece boundary,
    /// has a non-zero size, and is never written to disk.
    pub pad_file: bool,
}

/// Parsed `.torrent` metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TorrentMeta {
    pub name: String,
    pub total_size: u64,
    pub piece_length: u32,
    pub infohash_v1: Option<InfoHash>,
    pub infohash_v2: Option<InfoHashV2>,
    pub files: Vec<TorrentMetaFile>,
}

impl TorrentMeta {
    /// Both of this torrent's info-hashes.
    pub fn info_hashes(&self) -> InfoHashes {
        InfoHashes {
            v1: self.infohash_v1,
            v2: self.infohash_v2,
        }
    }

    /// The 20-byte hash this torrent is keyed by everywhere in the daemon:
    /// [`InfoHashes::key`], v1 whenever there is one. `info_hash_from_torrent`
    /// and the assignment registry both depend on it, so a divergence here
    /// would key hybrid torrents under two different hashes.
    pub fn best_infohash(&self) -> Option<InfoHash> {
        self.info_hashes().key()
    }

    /// Whether this torrent carries v2 per-file merkle roots.
    pub fn has_v2(&self) -> bool {
        self.infohash_v2.is_some()
    }
}

/// Parse a `.torrent` buffer.
///
/// - An empty buffer is [`Error::InvalidInput`], refused before the shim.
/// - A buffer libtorrent cannot parse, or a manifest past the shim's bounds
///   (more than `LT_MAX_TORRENT_FILES` files, or names and paths together
///   over `LT_MAX_TORRENT_PATH_BYTES`), is [`Error::Shim`] carrying the
///   shim's message, cut to 511 bytes.
/// - Names and paths are never truncated. A name or path that is not UTF-8
///   comes back with each invalid sequence replaced by U+FFFD, so it may no
///   longer match the bytes on disk.
/// - `files` lists BEP 47 padding files alongside the real ones, flagged by
///   [`TorrentMetaFile::pad_file`]; a caller looking for files on disk skips
///   them.
#[tracing::instrument(name = "ffi.torrent_metadata", level = "debug", skip_all, fields(bytes = bytes.len(), duration_us = tracing::field::Empty), err(level = "debug"))]
pub fn torrent_metadata(bytes: &[u8]) -> Result<TorrentMeta> {
    let _timed = Timed::start();
    if bytes.is_empty() {
        return Err(Error::InvalidInput("empty .torrent buffer"));
    }
    let mut raw: ffi::lt_torrent_meta = unsafe { std::mem::zeroed() };
    let mut err = [0 as std::os::raw::c_char; 512];
    let rc = unsafe {
        ffi::lt_torrent_metadata(
            bytes.as_ptr(),
            bytes.len(),
            &mut raw,
            err.as_mut_ptr(),
            err.len() as i32,
        )
    };
    if rc != ffi::LT_OK as i32 {
        return Err(Error::Shim(err_to_string(&err)));
    }

    // From here every early return must still free `raw.files`, so build the
    // owned value first and free unconditionally at the end.
    let files = if raw.files.is_null() || raw.num_files == 0 {
        Vec::new()
    } else {
        let slice = unsafe { std::slice::from_raw_parts(raw.files, raw.num_files) };
        slice
            .iter()
            .map(|f| TorrentMetaFile {
                path: unsafe { sized_str(f.path, f.path_len) },
                size: f.size,
                pieces_root: (f.has_pieces_root != 0).then_some(f.pieces_root),
                pad_file: f.pad_file != 0,
            })
            .collect()
    };

    let meta = TorrentMeta {
        name: unsafe { sized_str(raw.name, raw.name_len) },
        total_size: raw.total_size,
        piece_length: raw.piece_length,
        infohash_v1: (raw.has_v1 != 0).then_some(InfoHash(raw.infohash_v1)),
        infohash_v2: (raw.has_v2 != 0).then_some(InfoHashV2(raw.infohash_v2)),
        files,
    };

    unsafe { ffi::lt_torrent_meta_free(&mut raw) };
    Ok(meta)
}

fn err_to_string(buf: &[std::os::raw::c_char]) -> String {
    let s = fixed_c_str(buf);
    if s.is_empty() {
        "unknown shim error".to_string()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_torrent_is_keyed_by_v1_whenever_it_has_one() {
        let (v1, v2) = (InfoHash([1; 20]), InfoHashV2([2; 32]));
        let hybrid = InfoHashes {
            v1: Some(v1),
            v2: Some(v2),
        };
        assert_eq!(hybrid.key(), Some(v1));
        assert_eq!(hybrid.keys().collect::<Vec<_>>(), [v1, v2.truncated()]);

        let v1_only = InfoHashes {
            v1: Some(v1),
            v2: None,
        };
        assert_eq!(v1_only.key(), Some(v1));
        assert_eq!(v1_only.keys().collect::<Vec<_>>(), [v1]);

        let v2_only = InfoHashes {
            v1: None,
            v2: Some(v2),
        };
        assert_eq!(v2_only.key(), Some(v2.truncated()));
        assert_eq!(v2_only.keys().collect::<Vec<_>>(), [v2.truncated()]);

        assert_eq!(InfoHashes::default().key(), None);
        assert_eq!(InfoHashes::default().keys().count(), 0);
    }

    #[test]
    fn a_v2_hash_shows_as_lowercase_hex() {
        let mut bytes = [0u8; 32];
        bytes[0] = 0xcd;
        let v2 = InfoHashV2(bytes);
        let hex = format!("cd{}", "0".repeat(62));
        assert_eq!(v2.to_string(), hex);
        assert_eq!(format!("{v2:?}"), format!("InfoHashV2({hex})"));
        assert_eq!(InfoHashV2::from_hex(&hex), Some(v2));
        assert_eq!(InfoHashV2::from_hex("cd"), None);
    }

    /// A hybrid torrent carries both hashes and a merkle root per file; a v1
    /// torrent carries neither the v2 hash nor any root, and no file of
    /// either is read as padding unless it is one.
    #[test]
    fn the_hashes_and_file_flags_are_read_from_the_metadata() {
        let hybrid = torrent_metadata(&crate::session::tests::hybrid_torrent()).expect("parses");
        let (v1, v2) = (
            hybrid.infohash_v1.expect("a v1 hash"),
            hybrid.infohash_v2.expect("a v2 hash"),
        );
        assert!(hybrid.has_v2());
        assert_eq!(
            hybrid.info_hashes(),
            InfoHashes {
                v1: Some(v1),
                v2: Some(v2)
            }
        );
        assert_eq!(hybrid.best_infohash(), Some(v1));
        let real: Vec<_> = hybrid.files.iter().filter(|f| !f.pad_file).collect();
        assert!(!real.is_empty());
        assert!(real.iter().all(|f| f.pieces_root.is_some()), "{real:?}");

        let plain = torrent_metadata(&crate::session::tests::single_file_torrent(
            "v1.bin",
            64 * 1024,
            16 * 1024,
        ))
        .expect("parses");
        assert!(!plain.has_v2());
        assert_eq!(plain.infohash_v2, None);
        let v1 = plain.infohash_v1.expect("a v1 hash");
        assert_eq!(plain.best_infohash(), Some(v1));
        assert_eq!(
            plain.files,
            [TorrentMetaFile {
                path: "v1.bin".into(),
                size: 64 * 1024,
                pieces_root: None,
                pad_file: false,
            }]
        );
    }

    /// libtorrent's own message for a buffer it cannot parse comes back.
    #[test]
    fn a_parse_failure_carries_libtorrents_message() {
        let Err(Error::Shim(message)) = torrent_metadata(b"not bencode") else {
            panic!("garbage parses");
        };
        assert!(message.contains("bdecode"), "{message}");
        let mut empty = [0 as std::os::raw::c_char; 4];
        assert_eq!(err_to_string(&empty), "unknown shim error");
        empty[0] = b'x' as std::os::raw::c_char;
        assert_eq!(err_to_string(&empty), "x");
    }

    fn bstr(out: &mut Vec<u8>, s: &[u8]) {
        out.extend_from_slice(format!("{}:", s.len()).as_bytes());
        out.extend_from_slice(s);
    }

    /// A v1 multi-file `.torrent` named `name`, one byte per file, each
    /// file's path given as its components. Keys are in bencode's sorted
    /// order, which libtorrent requires to compute the info-hash.
    fn multi_file_torrent(name: &str, files: &[Vec<String>]) -> Vec<u8> {
        let mut info = b"d5:filesl".to_vec();
        for components in files {
            info.extend_from_slice(b"d6:lengthi1e4:pathl");
            for c in components {
                bstr(&mut info, c.as_bytes());
            }
            info.extend_from_slice(b"ee");
        }
        info.extend_from_slice(b"e4:name");
        bstr(&mut info, name.as_bytes());
        info.extend_from_slice(b"12:piece lengthi16384e6:pieces");
        // Every file is one byte, so they all fit in a single piece.
        bstr(&mut info, &[0u8; 20]);
        info.push(b'e');

        let mut out = b"d4:info".to_vec();
        out.extend_from_slice(&info);
        out.push(b'e');
        out
    }

    /// Paths deeper than the 1023 bytes the shim's fixed buffers used to cut
    /// them to, differing only in their last component: each has to come
    /// back whole, and so distinct.
    fn assert_long_paths_round_trip(name: &str, component: &str) {
        let dirs: Vec<String> = std::iter::repeat_n(component.to_owned(), 6).collect();
        let leaves = ["first.flac", "second.flac"];
        let files: Vec<Vec<String>> = leaves
            .iter()
            .map(|leaf| {
                let mut c = dirs.clone();
                c.push((*leaf).to_owned());
                c
            })
            .collect();

        let meta = torrent_metadata(&multi_file_torrent(name, &files)).expect("parses");

        assert_eq!(meta.name, name, "the name must come back whole");
        let expected: Vec<String> = files
            .iter()
            .map(|c| format!("{name}/{}", c.join("/")))
            .collect();
        let got: Vec<&str> = meta.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(got, expected, "every path must come back whole");
        assert!(
            expected.iter().all(|p| p.len() > 1023),
            "the fixture must exceed the old 1023-byte limit",
        );
        assert_ne!(meta.files[0].path, meta.files[1].path);
    }

    #[test]
    fn ascii_paths_over_1023_bytes_are_not_truncated() {
        assert_long_paths_round_trip("library", &"a".repeat(200));
    }

    #[test]
    fn multi_byte_paths_over_1023_bytes_are_not_truncated() {
        // Three bytes per character: 198 bytes per component, a 240-byte
        // name, so the last characters sit far past byte 1023.
        let name = "アルバム".repeat(20);
        assert_long_paths_round_trip(&name, &"曲".repeat(66));
    }
}
