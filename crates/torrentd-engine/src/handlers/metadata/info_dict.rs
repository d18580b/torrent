//! What a magnet's info dict says of its own privacy.
//!
//! The dict comes from whichever peer served the magnet's metadata. This file
//! needs nothing but `std`, so the fuzz crate (`fuzz/`) compiles it by path.
//! `metadata.rs` reads resume data with the same splitters.

/// Whether the bencoded info dict `info` marks its torrent private, read as
/// libtorrent reads it: a top-level `private` key holding a non-zero integer.
///
/// `None` where that cannot be told — `info` is not one well-formed dict, or
/// its `private` key holds something other than an integer, which libtorrent
/// would read as public. The caller treats `None` as private.
///
/// Not a general bencode reader: it walks the top level of one dict and
/// skips every value but `private`'s, with no recursion, so a hostile dict
/// costs one pass over its bytes and nothing more.
pub(super) fn info_is_private(info: &[u8]) -> Option<bool> {
    let mut rest = info.strip_prefix(b"d")?;
    let mut private = false;
    loop {
        if let Some(after) = rest.strip_prefix(b"e") {
            return after.is_empty().then_some(private);
        }
        let (key, after_key) = split_string(rest)?;
        let (value, after_value) = split_value(after_key)?;
        if key == b"private" {
            // Every `private` key counts: a dict carrying it twice is read
            // as private if either says so.
            private |= int_value(value)? != 0;
        }
        rest = after_value;
    }
}

/// Split a bencoded string (`<len>:<bytes>`) off the front of `buf`: its
/// bytes, and what follows it.
pub(super) fn split_string(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = buf.iter().take(21).position(|&b| b == b':')?;
    let digits = &buf[..colon];
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let len: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
    let start = colon + 1;
    let end = start.checked_add(len)?;
    Some((buf.get(start..end)?, &buf[end..]))
}

/// Split one bencoded value off the front of `buf`: the value's bytes, and
/// what follows it. Nesting is counted, not recursed into.
pub(super) fn split_value(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut at = 0usize;
    let mut depth = 0usize;
    loop {
        match *buf.get(at)? {
            b'd' | b'l' => {
                depth += 1;
                at += 1;
            }
            b'e' => {
                depth = depth.checked_sub(1)?;
                at += 1;
            }
            b'i' => at += buf[at..].iter().position(|&b| b == b'e')? + 1,
            b'0'..=b'9' => {
                let (_, after) = split_string(&buf[at..])?;
                at = buf.len() - after.len();
            }
            _ => return None,
        }
        if depth == 0 {
            return Some((&buf[..at], &buf[at..]));
        }
    }
}

/// The integer a bencoded `i<n>e` value holds, or `None` for any other value.
pub(super) fn int_value(value: &[u8]) -> Option<i64> {
    let digits = value.strip_prefix(b"i")?.strip_suffix(b"e")?;
    std::str::from_utf8(digits).ok()?.parse().ok()
}
