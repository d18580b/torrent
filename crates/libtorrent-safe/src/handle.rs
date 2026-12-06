//! `TorrentHandle` and the 20-byte `InfoHash` newtype.

use std::fmt;

use serde::Deserialize;
use serde::Serialize;

/// A 20-byte BitTorrent infohash. Always lowercase hex when displayed.
///
/// Where it names a torrent (a handle, an alert, an add's result) it is the
/// torrent's key, [`crate::InfoHashes::key`]: its v1 hash, or for a v2-only
/// torrent its v2 hash truncated to 20 bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InfoHash(#[serde(with = "hex::serde")] pub [u8; 20]);

impl InfoHash {
    pub const ZERO: Self = Self([0u8; 20]);

    #[inline]
    pub fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    #[inline]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let mut buf = [0u8; 20];
        hex::decode_to_slice(s, &mut buf).ok()?;
        Some(Self(buf))
    }
}

impl fmt::Debug for InfoHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InfoHash({})", self.to_hex())
    }
}

impl fmt::Display for InfoHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl From<[u8; 20]> for InfoHash {
    fn from(v: [u8; 20]) -> Self {
        Self(v)
    }
}

/// Stable, copyable handle into a session's torrent map.
///
/// `id` is the opaque integer issued by the shim (`lt_handle`). `infohash` is
/// cached so callers can route alerts and log without a round-trip into the
/// session.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct TorrentHandle {
    pub id: u64,
    pub infohash: InfoHash,
}

impl TorrentHandle {
    /// Construct from raw shim values. `id == 0` is the null sentinel.
    pub(crate) fn from_raw(id: u64, infohash: [u8; 20]) -> Option<Self> {
        if id == 0 {
            None
        } else {
            Some(Self {
                id,
                infohash: InfoHash(infohash),
            })
        }
    }

    pub fn raw_id(&self) -> u64 {
        self.id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_info_hash_shows_as_lowercase_hex() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0xab;
        bytes[19] = 0x01;
        let ih = InfoHash(bytes);
        assert_eq!(ih.as_bytes(), &bytes);
        let hex = "ab00000000000000000000000000000000000001";
        assert_eq!(ih.to_string(), hex);
        assert_eq!(format!("{ih:?}"), format!("InfoHash({hex})"));
        assert_eq!(InfoHash::from_hex(hex), Some(ih));
    }

    #[test]
    fn a_handle_is_its_shim_id() {
        let h = TorrentHandle::from_raw(42, [0; 20]).expect("a handle");
        assert_eq!(h.raw_id(), 42);
        assert!(TorrentHandle::from_raw(0, [0; 20]).is_none());
    }
}
