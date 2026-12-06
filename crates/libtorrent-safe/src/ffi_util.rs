//! The crate's shared FFI plumbing: the one decoder for each shape of string
//! the shim hands back, the error buffer every fallible shim call fills, and
//! the guard for the status list the shim allocates.

use std::ffi::CStr;
use std::ffi::CString;
use std::os::raw::c_char;

use libtorrent_sys as ffi;

use crate::error::Error;
use crate::error::Result;

/// A NUL-terminated string the shim wrote into a fixed-size buffer (a
/// tracker entry's `[c_char; LT_PATH_MAX]` URL, an `err_out`), as an owned
/// `String`.
///
/// Reads up to the first NUL, or the whole buffer where it holds none, and
/// never past it. Invalid UTF-8 becomes U+FFFD: a stray byte from libtorrent
/// must not crash the daemon.
pub(crate) fn fixed_c_str(buf: &[c_char]) -> String {
    // SAFETY: `c_char` and `u8` have the same size and alignment, and the
    // slice is the caller's, borrowed for this call.
    let bytes: &[u8] = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len()) };
    let bytes = CStr::from_bytes_until_nul(bytes).map_or(bytes, CStr::to_bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// A shim string returned as a pointer and a byte length, read whole.
///
/// The length, not a NUL, bounds it, so nothing is cut short whatever its
/// size. A null pointer reads as empty.
///
/// # Safety
///
/// `ptr` is null, or points at `len` readable bytes that outlive the call.
pub(crate) unsafe fn sized_str(ptr: *const c_char, len: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    String::from_utf8_lossy(bytes).into_owned()
}

/// `s` as a C string, or [`Error::InteriorNul`] naming the argument `what`.
pub(crate) fn c_string(s: impl Into<Vec<u8>>, what: &str) -> Result<CString> {
    CString::new(s).map_err(|_| Error::InteriorNul(what.into()))
}

const ERR_BUF_LEN: usize = 512;

/// The `err_out` buffer a fallible shim call writes its reason into.
pub(crate) struct ErrBuf {
    buf: [c_char; ERR_BUF_LEN],
}

impl ErrBuf {
    pub(crate) fn new() -> Self {
        Self {
            buf: [0; ERR_BUF_LEN],
        }
    }

    pub(crate) fn ptr(&mut self) -> *mut c_char {
        self.buf.as_mut_ptr()
    }

    pub(crate) fn len(&self) -> usize {
        ERR_BUF_LEN
    }

    /// The reason the shim wrote; empty where it wrote none.
    pub(crate) fn into_string(self) -> String {
        fixed_c_str(&self.buf)
    }
}

/// Owns an `lt_status_list` the shim filled and frees it on drop.
pub(crate) struct StatusListGuard(pub(crate) ffi::lt_status_list);

impl StatusListGuard {
    pub(crate) fn new() -> Self {
        // SAFETY: a zeroed lt_status_list is the empty list the free
        // function accepts.
        Self(unsafe { std::mem::zeroed() })
    }

    pub(crate) fn statuses(&self) -> &[ffi::lt_torrent_status_view] {
        if self.0.statuses.is_null() || self.0.count == 0 {
            return &[];
        }
        // SAFETY: the shim allocated `count` initialised views at
        // `statuses`, which live until the guard drops.
        unsafe { std::slice::from_raw_parts(self.0.statuses, self.0.count) }
    }
}

impl Drop for StatusListGuard {
    fn drop(&mut self) {
        // SAFETY: idempotent; safe on a zeroed or already-freed struct.
        unsafe { ffi::lt_status_list_free(&mut self.0) };
    }
}

/// Records `duration_us`, the wall time from [`Timed::start`] to its drop, on
/// the span current at the start: the DEBUG `ffi.*` span each entry point
/// opens with `#[tracing::instrument]`, which declares the field empty.
///
/// Costs nothing past one check where that span is disabled, which is
/// whenever DEBUG is off for this crate.
pub(crate) struct Timed(Option<(tracing::Span, std::time::Instant)>);

impl Timed {
    pub(crate) fn start() -> Self {
        let span = tracing::Span::current();
        Self((!span.is_disabled()).then(|| (span, std::time::Instant::now())))
    }
}

impl Drop for Timed {
    fn drop(&mut self) {
        if let Some((span, started)) = self.0.take() {
            let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            span.record("duration_us", micros);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Set in the process
    /// [`a_shim_call_is_a_debug_span_with_its_duration_and_error`] starts, the
    /// only one in which [`a_shim_call_in_a_process_of_its_own`] runs.
    const OWN_PROCESS: &str = "LIBTORRENT_SAFE_TEST_SHIM_SPAN_OWN_PROCESS";

    /// A shim call runs in its DEBUG `ffi.*` span, which closes carrying the
    /// call's duration, with the error the call returned logged inside it.
    /// Drop `Timed` and the span closes without `duration_us`; drop the
    /// attribute's `err` and the refusal is never logged.
    ///
    /// The assertions run in a process of their own: this test binary again,
    /// filtered to [`a_shim_call_in_a_process_of_its_own`]. `tracing` caches
    /// each callsite's interest process-wide, and while one subscriber is
    /// alive it computes a newly registered callsite's interest from the
    /// registering thread's default. Another test calling the shim with no
    /// subscriber, after this one builds its own, would cache the
    /// `ffi.torrent_info_hashes` span as disabled for every thread, this
    /// one's included.
    #[test]
    fn a_shim_call_is_a_debug_span_with_its_duration_and_error() {
        let name = "ffi_util::tests::a_shim_call_in_a_process_of_its_own";
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                name,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(OWN_PROCESS, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("test result: ok. 1 passed"),
            "the filter ran no test: {stdout}"
        );
    }

    #[test]
    #[ignore = "run by a_shim_call_is_a_debug_span_with_its_duration_and_error"]
    fn a_shim_call_in_a_process_of_its_own() {
        // Outside the process its parent starts, other tests may share the
        // callsite cache, so it asserts nothing there.
        if std::env::var_os(OWN_PROCESS).is_none() {
            return;
        }
        use std::sync::Arc;
        use std::sync::Mutex;

        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buf = Buf::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            drop(Timed::start());
            crate::probe::info_hashes_from_torrent(b"not bencode").unwrap_err();
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert!(
            lines.iter().any(|l| l.contains("DEBUG")
                && l.contains("ffi.torrent_info_hashes")
                && l.contains("error")),
            "the refusal is logged in the span:\n{out}"
        );
        assert!(
            lines.iter().any(|l| l.contains("ffi.torrent_info_hashes")
                && l.contains("duration_us=")
                && l.contains("close")),
            "the span closes with its duration:\n{out}"
        );
    }

    fn buf<const N: usize>(bytes: &[u8]) -> [c_char; N] {
        let mut out = [0 as c_char; N];
        for (o, b) in out.iter_mut().zip(bytes) {
            *o = *b as c_char;
        }
        out
    }

    /// The string ends at its NUL; bytes after it are not part of it.
    #[test]
    fn a_fixed_buffer_reads_up_to_its_nul() {
        assert_eq!(fixed_c_str(&buf::<8>(b"abc\0def")), "abc");
        assert_eq!(fixed_c_str(&buf::<4>(b"")), "");
    }

    /// A list with no array reads as no statuses whatever its count says:
    /// a slice is never built from the null pointer.
    #[test]
    fn a_status_list_without_its_array_reads_as_none() {
        assert!(StatusListGuard::new().statuses().is_empty());
        let mut counted = StatusListGuard::new();
        counted.0.count = 3;
        assert!(counted.statuses().is_empty());
    }

    /// A buffer with no NUL is read whole and no further.
    #[test]
    fn a_fixed_buffer_without_a_nul_is_read_whole() {
        assert_eq!(fixed_c_str(&buf::<3>(b"abc")), "abc");
    }

    /// Bytes that are not UTF-8 become U+FFFD rather than an error.
    #[test]
    fn a_fixed_buffer_decodes_lossily() {
        assert_eq!(fixed_c_str(&buf::<4>(b"a\xffb")), "a\u{fffd}b");
    }

    proptest::proptest! {
        /// A fixed-size buffer is read up to its first NUL, or whole where
        /// it holds none, and never past its end: the bytes after it in
        /// memory, none of them NUL, are never part of the string.
        #[test]
        fn a_fixed_buffer_is_read_within_its_bounds(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            tail in 1usize..16,
        ) {
            let mut memory: Vec<c_char> = bytes.iter().map(|&b| b as c_char).collect();
            memory.extend(std::iter::repeat_n(b'Z' as c_char, tail));
            let text = fixed_c_str(&memory[..bytes.len()]);
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            proptest::prop_assert_eq!(text, String::from_utf8_lossy(&bytes[..end]).into_owned());
        }
    }
}
