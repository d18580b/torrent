//! SIGINT and SIGTERM during `vpn check --bring-up`.
//!
//! Their default is to end the process, which would leave the tunnel it raised
//! standing. Once caught they end nothing: the check asks, between its steps,
//! whether one has arrived, and cuts itself short to the teardown.

use std::sync::atomic::AtomicI32;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

/// How often a wait that a signal cuts short looks for one.
const POLL: Duration = Duration::from_millis(50);

/// The first signal caught, 0 before one is.
static RECEIVED: AtomicI32 = AtomicI32::new(0);

/// A signal that ends the check early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Int,
    Term,
}

impl Signal {
    pub fn name(self) -> &'static str {
        match self {
            Signal::Int => "SIGINT",
            Signal::Term => "SIGTERM",
        }
    }

    /// What a shell reports for a process the signal ended, which is what the
    /// check's caller would have seen had it not been caught.
    pub fn exit_code(self) -> i32 {
        128 + match self {
            Signal::Int => libc::SIGINT,
            Signal::Term => libc::SIGTERM,
        }
    }
}

extern "C" fn note(signal: libc::c_int) {
    // ignore-result: a second signal changes nothing about the first.
    let _ = RECEIVED.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
}

/// Catch both for the rest of this process. One it was started ignoring, as
/// `nohup` and a shell's `&` leave it, stays ignored.
pub fn catch() -> std::io::Result<()> {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: both structures are plain data that all-zeroes is a valid
        // value of, and outlive the calls given them. `note` only stores to an
        // atomic, which a signal handler may do.
        let rc = unsafe {
            let mut old: libc::sigaction = std::mem::zeroed();
            match libc::sigaction(signal, std::ptr::null(), &mut old) {
                0 if old.sa_sigaction == libc::SIG_IGN => 0,
                0 => {
                    let mut new: libc::sigaction = std::mem::zeroed();
                    new.sa_sigaction = note as extern "C" fn(libc::c_int) as libc::sighandler_t;
                    new.sa_flags = libc::SA_RESTART;
                    libc::sigaction(signal, &new, std::ptr::null_mut())
                }
                failed => failed,
            }
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The first signal caught so far.
pub fn received() -> Option<Signal> {
    match RECEIVED.load(Ordering::SeqCst) {
        libc::SIGINT => Some(Signal::Int),
        libc::SIGTERM => Some(Signal::Term),
        _ => None,
    }
}

/// `work`'s result, or `None` as soon as `interrupted` says so, `work` then
/// being left to end with the process. Only for work that changes nothing on
/// the host, and that sends nothing once it has begun to wait: the tunnel is
/// lowered while it still runs.
pub fn unless<T: Send + 'static>(
    interrupted: impl Fn() -> bool,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    if interrupted() {
        return None;
    }
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        // ignore-result: whoever was interrupted wants no result.
        let _ = tx.send(work());
    });
    loop {
        match rx.recv_timeout(POLL) {
            Ok(done) => return Some(done),
            Err(mpsc::RecvTimeoutError::Timeout) if interrupted() => return None,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => match worker.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(()) => return rx.try_recv().ok(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::Instant;

    use super::*;

    #[test]
    fn work_that_finishes_is_returned_and_none_is_begun_once_interrupted() {
        assert_eq!(unless(|| false, || 7), Some(7));
        let begun = Arc::new(AtomicBool::new(false));
        let flag = begun.clone();
        let work = move || flag.store(true, Ordering::SeqCst);
        assert_eq!(unless(|| true, work), None);
        assert!(!begun.load(Ordering::SeqCst));
    }

    #[test]
    fn a_signal_cuts_a_wait_short() {
        let began = Instant::now();
        let soon = move || began.elapsed() > Duration::from_millis(200);
        let work = || std::thread::sleep(Duration::from_secs(60));
        assert_eq!(unless(soon, work), None);
        assert!(began.elapsed() < Duration::from_secs(30));
    }

    #[test]
    #[should_panic(expected = "the work's own")]
    fn a_panic_is_the_callers() {
        unless(|| false, || panic!("the work's own"));
    }
}
