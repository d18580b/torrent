//! Dynamic listening-port forwarding.
//!
//! Some VPN providers (ProtonVPN) don't hand out a static forwarded
//! port — the port is negotiated at runtime against the tunnel gateway (over
//! NAT-PMP), is ephemeral, and its lease must be renewed continuously. This
//! module declares the provider-agnostic `PortForwarder` trait, the renewal
//! core below, the [`ListenEvents`] the renewal waits on, and a
//! `MockForwarder` test double (compiled only for tests and the
//! `test-support` feature). The real NAT-PMP client (`vpn::natpmp`) and the
//! renewal loop that drives this core (`port_forward_monitor`) live in the
//! `torrentd` binary, so nothing here opens a socket — the same split as
//! this crate's `vpn` module.
//!
//! The `renew_and_rebind` helper is the testable core of the renewal loop: it
//! renews a mapping and, if the port changed, rebinds the live libtorrent
//! session via `TorrentEngine::apply_settings` (which reopens the listen
//! sockets) and waits for the session to report a listen socket on the new
//! port. Only a confirmed rebind is reported as one, and the caller then
//! reannounces the torrents in paced batches (the daemon's `pacing` module).
//! It is pure with respect to
//! metrics and health state so it can be driven by `MockForwarder` +
//! `MockEngine` in unit tests.
//!
//! `apply_settings` returning `Ok` only means the new `listen_interfaces`
//! was handed to the session: libtorrent reopens the sockets on its network
//! thread and reports the result as a `listen_succeeded_alert` or a
//! `listen_failed_alert`. Those alerts reach only the alert loop, which
//! publishes each one into a [`ListenEvents`] the renewal waits on.

use std::collections::VecDeque;
use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use libtorrent_safe::Settings;
use parking_lot::Condvar;
use parking_lot::Mutex;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;

use crate::engine::TorrentEngine;
use crate::profile::ProfileId;

/// How a profile's listening port is determined.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortForwardMode {
    /// Operator-configured static `listen_port` — the default, matching the
    /// original "static IP, static port forwarding" deployment assumption.
    #[default]
    Static,
    /// Negotiate an ephemeral forwarded port from the VPN gateway via NAT-PMP
    /// and renew it continuously (e.g. ProtonVPN).
    Natpmp,
}

impl PortForwardMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            PortForwardMode::Static => "static",
            PortForwardMode::Natpmp => "natpmp",
        }
    }
}

/// A request to create or renew a port mapping. Renewing is just re-issuing the
/// same request — NAT-PMP mappings are idempotent per (client, internal port,
/// protocol).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortMapRequest {
    /// NAT-PMP gateway address (e.g. ProtonVPN's `10.2.0.1`).
    pub gateway: IpAddr,
    /// Local address the client socket must bind to — the VPN tunnel IP, so the
    /// request egresses *inside* the tunnel and never leaks over the bare
    /// interface.
    pub bind_ip: IpAddr,
    /// Internal port the mapping is keyed on, in the TCP and the UDP request
    /// alike and in the delete that releases them.
    pub internal_port: u16,
    /// External port to ask the gateway for. The gateway is free to assign a
    /// different one.
    pub suggested_port: u16,
    /// Requested lease lifetime, in seconds.
    pub lifetime_secs: u32,
    /// How long the whole exchange, TCP and UDP together, may take; `None`
    /// leaves it to the client's own retransmission schedule. A renewal sets
    /// it from what is left of the lease, so that an attempt that fails ends
    /// while there is still time for another.
    pub answer_within: Option<Duration>,
}

impl PortMapRequest {
    /// The internal port of the request Proton documents, `natpmpc -a 1 0 tcp
    /// 60 -g 10.2.0.1`: `-a` takes the *public* port first, so that is
    /// external 1, internal 0.
    ///
    /// RFC 6886 gives a mapping request for internal port 0 no meaning of its
    /// own; Proton's gateway answers it with a port it picks. With lifetime 0
    /// the request is §3.4's delete-all, so nothing sends that lifetime
    /// unless deleting is what it means to do.
    pub const PROTON_INTERNAL_PORT: u16 = 0;

    /// The external port of the request Proton documents.
    pub const PROTON_EXTERNAL_PORT: u16 = 1;

    /// Proton's request: the same bytes for the first negotiation and for
    /// every renewal, as its documented loop sends them.
    pub fn proton(gateway: IpAddr, bind_ip: IpAddr, lifetime_secs: u32) -> Self {
        Self {
            gateway,
            bind_ip,
            internal_port: Self::PROTON_INTERNAL_PORT,
            suggested_port: Self::PROTON_EXTERNAL_PORT,
            lifetime_secs,
            answer_within: None,
        }
    }

    /// The request for a standard RFC 6886 gateway, which forwards to the
    /// internal port it is asked for: `listen_port`, the port the session
    /// listens on, and asks to be reachable at.
    pub fn standard(
        gateway: IpAddr,
        bind_ip: IpAddr,
        listen_port: u16,
        lifetime_secs: u32,
    ) -> Self {
        Self {
            gateway,
            bind_ip,
            internal_port: listen_port,
            suggested_port: listen_port,
            lifetime_secs,
            answer_within: None,
        }
    }
}

/// Failure negotiating a forwarded port. `Clone` so test doubles can script a
/// sequence of results.
#[derive(Clone, Debug, Error)]
pub enum PortForwardError {
    #[error("port-forward request to {gateway} timed out")]
    Timeout { gateway: IpAddr },
    #[error("gateway returned NAT-PMP result code {0}")]
    Gateway(u16),
    #[error("malformed NAT-PMP response: {0}")]
    Parse(String),
    #[error("port-forward io error: {0}")]
    Io(String),
    /// A standard gateway forwards `mapped` to `internal`, but the session
    /// announces the port it listens on, so only a mapping of that same
    /// number reaches it.
    #[error(
        "gateway mapped external port {mapped} to listen port {internal}; the session announces \
         the port it listens on, so the two must be the same"
    )]
    ExternalPortDiffers { internal: u16, mapped: u16 },
    /// A lifetime of 0 makes a mapping request a delete (RFC 6886 §3.4), and
    /// the delete-all where its internal port is 0.
    #[error("a mapping request with a lifetime of 0 would delete mappings; not sent")]
    ZeroLifetime,
}

/// A gateway's epoch, the seconds since it last lost its mapping state (RFC
/// 6886 §3.6), and the two ends of when it can have been read off its clock:
/// the request first sent, and the response received. A slow response, or one
/// to an early attempt taken after a later one was sent, was read any time
/// between.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GatewayEpoch {
    pub secs: u32,
    pub asked: Instant,
    pub at: Instant,
}

impl GatewayEpoch {
    /// `secs`, in a response received now to a request sent now.
    pub fn now(secs: u32) -> Self {
        Self::answering(Instant::now(), secs)
    }

    /// `secs`, in a response received now to a request first sent at `asked`.
    pub fn answering(asked: Instant, secs: u32) -> Self {
        Self {
            secs,
            asked,
            at: Instant::now(),
        }
    }
}

/// A successful NAT-PMP mapping: the gateway-assigned public port plus the
/// gateway's epoch, from the last response of the exchange. What an epoch says
/// across calls is [`gateway_rebooted`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MapResult {
    pub port: u16,
    pub epoch: GatewayEpoch,
    /// Whether the UDP (uTP) mapping landed on `port` too. `false` means
    /// the session is reachable over TCP only: the UDP request failed, or
    /// the gateway put it on another port.
    pub udp_mapped: bool,
    /// Whether `udp_mapped` is false because the UDP request went unanswered,
    /// rather than refused or put on another port: the UDP mapping an earlier
    /// exchange made may then still stand, until its own lease ends.
    pub udp_unanswered: bool,
    /// The lease the gateway granted, in seconds — the shorter of the TCP and
    /// (when mapped) UDP leases. RFC 6886 §3.3 lets a gateway grant a lifetime
    /// other than the one requested, so the next renewal is scheduled from
    /// this ([`renew_after`]) and not from the request.
    pub lifetime_secs: u32,
}

/// When the next renewal of a lease granted for `granted_secs`, having asked
/// for `requested_secs`, is due: half the lease (RFC 6886 §3.3's
/// recommendation), so a renewal that fails still leaves room for retries
/// before it lapses.
///
/// Never sooner than [`MIN_RENEW_AFTER`], so a gateway granting a lease of a
/// second cannot turn the renewal loop into a busy loop; a lease that short
/// is not held between renewals. Never later
/// than half the *requested* lease either: the renewal is also how a gateway
/// reboot (its epoch reset) or a mapping it dropped is noticed, and a
/// gateway granting an hour would otherwise leave either unseen for half
/// of one.
pub fn renew_after(granted_secs: u32, requested_secs: u32) -> Duration {
    let lease = granted_secs.min(requested_secs);
    (Duration::from_secs(u64::from(lease)) / 2).max(MIN_RENEW_AFTER)
}

/// The floor [`renew_after`] applies.
pub const MIN_RENEW_AFTER: Duration = Duration::from_secs(1);

/// Negotiates a forwarded listening port against a VPN gateway.
pub trait PortForwarder: Send + Sync + std::fmt::Debug {
    /// Create or renew the mapping and return the public port (plus the gateway
    /// epoch) to bind libtorrent to. Idempotent: call repeatedly to keep the
    /// lease alive.
    fn map(&self, req: &PortMapRequest) -> Result<MapResult, PortForwardError>;
}

/// Whether the gateway lost its mapping state between two responses, by RFC
/// 6886 §3.6: the client expects the epoch to have advanced by at least 7/8 of
/// the time its own clock measured, so that a gateway clock up to an eighth slow
/// is no reboot, and one more than two seconds behind that expectation is. An
/// epoch that went backwards is only the plainest case; a gateway that restarted
/// and has since counted past the last epoch seen is behind it too.
///
/// The time measured is the least there can have been between the two clock
/// readings, from the first response's arrival to the second's request. Taken
/// from arrival to arrival, a response seconds late read as a restart.
///
/// `None` is no baseline yet, which is not a reboot.
pub fn gateway_rebooted(previous: Option<GatewayEpoch>, seen: GatewayEpoch) -> bool {
    const SLACK_MS: u128 = 2_000;
    let Some(previous) = previous else {
        return false;
    };
    let elapsed = seen.asked.saturating_duration_since(previous.at);
    let expected_ms = u128::from(previous.secs) * 1_000 + elapsed.as_millis() * 7 / 8;
    u128::from(seen.secs) * 1_000 + SLACK_MS < expected_ms
}

/// Outcome of a single renewal attempt. The monitor maps this onto metrics and
/// profile health; keeping it separate keeps `renew_and_rebind` pure. Successful
/// variants carry the gateway `epoch` (so the caller can persist it for the
/// next comparison) and `rebooted` (whether [`gateway_rebooted`] says so of it —
/// the mapping was already re-created by the same `map` call).
#[derive(Debug)]
pub enum RenewOutcome {
    /// Renewed; the mapped port is unchanged and the session listens on it.
    Unchanged {
        port: u16,
        epoch: GatewayEpoch,
        rebooted: bool,
        udp_mapped: bool,
        udp_unanswered: bool,
        lifetime_secs: u32,
    },
    /// Renewed with the port unchanged, which the session was not listening
    /// on and, its sockets reopened, now is. Its torrents are the caller's to
    /// reannounce, as for [`RenewOutcome::Rebound`]: a session with no listen
    /// socket announces nothing.
    Relistened {
        port: u16,
        epoch: GatewayEpoch,
        rebooted: bool,
        udp_mapped: bool,
        udp_unanswered: bool,
        lifetime_secs: u32,
        detected: Instant,
    },
    /// Renewed with a new port and the live session was rebound. Its torrents
    /// are the caller's to reannounce, paced (the daemon's `pacing` module);
    /// `detected` is when the gateway answered, for the latency the caller
    /// reports once the last batch is out.
    Rebound {
        previous: u16,
        new: u16,
        epoch: GatewayEpoch,
        rebooted: bool,
        udp_mapped: bool,
        lifetime_secs: u32,
        detected: Instant,
    },
    /// Renewed with a new port but the session was not confirmed listening
    /// on it, and nothing is to be reannounced. Where the listen interface
    /// was changed, the session is asked to go back to the old port, unless
    /// the alert loop closed the stream first ([`ListenEvents::close`]): the
    /// daemon is then stopping, and the old port is never asked for
    /// (`revert_skipped`). The stream is shared by every profile, so the
    /// profile whose sockets the alert loop found on the wrong device, and
    /// closed, need not be this one. Where `new` is
    /// `previous`, the session was not confirmed listening on the port it
    /// already had.
    ///
    /// The gateway did answer, so `epoch` and `rebooted` are its, as for
    /// [`RenewOutcome::PortTaken`]: dropped, a reboot goes unseen for as long as
    /// the rebinds keep failing.
    RebindFailed {
        previous: u16,
        new: u16,
        epoch: GatewayEpoch,
        rebooted: bool,
        lifetime_secs: u32,
        reason: RebindFailure,
        /// The new port was applied and not confirmed, and the revert to
        /// `previous` was not applied because the stream had been closed,
        /// on any profile's account: the daemon is stopping.
        /// `false` wherever a revert was asked for or nothing was changed.
        revert_skipped: bool,
    },
    /// Renewed onto a port that another profile already listens on. When
    /// `new` differs from `previous` the session was **not** rebound to it:
    /// two profiles announcing one port are correlatable by a tracker
    /// operator even from different addresses (profile Safety Rule 8), and
    /// the session stays on the old port. When they are equal, the session
    /// is already on it — two renewals raced onto one port — and this is
    /// the collision being reported rather than prevented.
    ///
    /// The gateway did answer, so `epoch` and `rebooted` are its, as for
    /// [`RenewOutcome::Unchanged`]: the next renewal's reboot check compares
    /// against this epoch.
    PortTaken {
        previous: u16,
        new: u16,
        epoch: GatewayEpoch,
        rebooted: bool,
        lifetime_secs: u32,
    },
    /// The renewal request itself failed; the previous mapping is kept.
    RenewFailed(PortForwardError),
}

impl RenewOutcome {
    /// The epoch the gateway answered with and whether it says the gateway
    /// rebooted, whatever became of the port; `None` when it did not answer.
    pub fn epoch(&self) -> Option<(GatewayEpoch, bool)> {
        match *self {
            RenewOutcome::Unchanged {
                epoch, rebooted, ..
            }
            | RenewOutcome::Relistened {
                epoch, rebooted, ..
            }
            | RenewOutcome::Rebound {
                epoch, rebooted, ..
            }
            | RenewOutcome::RebindFailed {
                epoch, rebooted, ..
            }
            | RenewOutcome::PortTaken {
                epoch, rebooted, ..
            } => Some((epoch, rebooted)),
            RenewOutcome::RenewFailed(_) => None,
        }
    }

    /// The lease the gateway granted, whatever became of the port; `None`
    /// when it granted none.
    pub fn lifetime_secs(&self) -> Option<u32> {
        match *self {
            RenewOutcome::Unchanged { lifetime_secs, .. }
            | RenewOutcome::Relistened { lifetime_secs, .. }
            | RenewOutcome::Rebound { lifetime_secs, .. }
            | RenewOutcome::RebindFailed { lifetime_secs, .. }
            | RenewOutcome::PortTaken { lifetime_secs, .. } => Some(lifetime_secs),
            RenewOutcome::RenewFailed(_) => None,
        }
    }
}

/// Why a rebind to a new port did not take.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RebindFailure {
    /// Nothing publishes the session's listen outcomes promptly yet (the
    /// alert loop has not cleared its boot backlog), so a rebind could not
    /// be confirmed. The session was left alone.
    Unobserved,
    /// The session refused the new `listen_interfaces`.
    Apply,
    /// The session reported a `listen_failed_alert` for the new endpoint;
    /// the message is libtorrent's.
    ListenFailed(String),
    /// No listen outcome for the new endpoint arrived within the bound.
    TimedOut,
    /// The profile was fenced while the gateway was answering, so the
    /// session was left alone: a fenced profile is not moved onto a new port
    /// or reannounced. Also the alert loop having closed the stream
    /// ([`ListenEvents::close`]) before the new listen interface was set.
    Fenced,
    /// Whether the session listens on the unchanged port could not be read;
    /// the message is the kernel's. The session was left alone.
    Unchecked(String),
}

impl std::fmt::Display for RebindFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RebindFailure::Unobserved => f.write_str("no listen outcome observer is running yet"),
            RebindFailure::Apply => f.write_str("the session refused the new listen interface"),
            RebindFailure::ListenFailed(msg) => write!(f, "listen failed: {msg}"),
            RebindFailure::TimedOut => f.write_str("no listen outcome for the new port in time"),
            RebindFailure::Fenced => f.write_str("the profile was fenced during the renewal"),
            RebindFailure::Unchecked(msg) => {
                write!(f, "could not read this process's sockets: {msg}")
            }
        }
    }
}

/// How long a rebind waits for the session to report a listen outcome on
/// the new port; a lapse is treated as a failed rebind.
///
/// Reopening a socket takes milliseconds on the session's network thread.
/// What the wait covers is the alert loop reaching the outcome: it sleeps
/// 100ms when idle and otherwise drains back to back, dispatching each
/// batch before popping the next, so an outcome waits behind whatever was
/// queued ahead of it. A rebind is not attempted until the loop has
/// cleared its boot backlog ([`ListenEvents::attach`]), so the wait is
/// against steady-state drain latency, for which 5s is generous. It is not
/// a guarantee: a burst queued ahead of the outcome, such as the periodic
/// resume-save walking every torrent, can still delay it past the bound.
/// That fails safe: the rebind is reverted, counted, and retried.
pub const LISTEN_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);

/// How many listen outcomes [`ListenEvents`] keeps. A waiter that falls
/// further behind than this misses its outcome and times out, which fails
/// safe: the rebind is retried rather than reported.
const LISTEN_EVENTS_KEPT: usize = 64;

/// What the session said about one listen socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ListenConfirmation {
    Succeeded,
    Failed(String),
    TimedOut,
}

#[derive(Debug)]
struct ListenEvent {
    seq: u64,
    profile: ProfileId,
    endpoint: Option<SocketAddr>,
    failure: Option<String>,
}

#[derive(Debug, Default)]
struct ListenLog {
    next_seq: u64,
    recent: VecDeque<ListenEvent>,
    /// The ports a rebind is moving a profile onto, one entry per
    /// [`RebindInProgress`] held.
    rebinding: Vec<(ProfileId, u16)>,
}

/// A rebind of `profile` onto `port`, in progress until dropped. While one
/// is held, a `listen_failed` on that port, at any address, belongs to the
/// rebind, which reverts to the previous port, and the alert loop does not
/// read it as the session losing its listener
/// ([`ListenEvents::rebind_in_progress`]). Any address, because the session
/// listens on every address the tunnel device holds
/// ([`crate::profile::bind_endpoint`]), IPv6 ones included, and each of
/// them reports its own outcome for the new port.
#[must_use = "the rebind is in progress only while this is held"]
#[derive(Debug)]
pub struct RebindInProgress<'a> {
    events: &'a ListenEvents,
    profile: ProfileId,
    port: u16,
}

impl Drop for RebindInProgress<'_> {
    fn drop(&mut self) {
        let mut log = self.events.log.lock();
        if let Some(i) = log
            .rebinding
            .iter()
            .position(|(p, port)| *p == self.profile && *port == self.port)
        {
            log.rebinding.swap_remove(i);
        }
    }
}

/// Every profile's listen outcomes, published by the alert loop (the only
/// consumer of `listen_succeeded_alert` and `listen_failed_alert`) and waited
/// on, bounded, by a rebind. Shared between the two as an `Arc`.
#[derive(Debug, Default)]
pub struct ListenEvents {
    attached: AtomicBool,
    log: Mutex<ListenLog>,
    published: Condvar,
    probe: ListenProbe,
    closed: Mutex<bool>,
}

type ListenProbeFn = dyn Fn(SocketAddr, &str) -> io::Result<bool> + Send + Sync;

/// How [`ListenEvents::listening`] asks; the kernel, outside tests.
struct ListenProbe(Box<ListenProbeFn>);

impl Default for ListenProbe {
    fn default() -> Self {
        Self(Box::new(crate::handlers::listen::listening_on))
    }
}

impl std::fmt::Debug for ListenProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ListenProbe")
    }
}

impl ListenEvents {
    pub fn new() -> Self {
        Self::default()
    }

    /// A stream whose [`ListenEvents::listening`] answers with `probe`, for a
    /// test whose session opens no sockets.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_probe(
        probe: impl Fn(SocketAddr, &str) -> io::Result<bool> + Send + Sync + 'static,
    ) -> Self {
        Self {
            probe: ListenProbe(Box::new(probe)),
            ..Self::default()
        }
    }

    /// Mark a publisher as running. The alert loop calls this once a drain
    /// first comes back empty, i.e. once its boot backlog is cleared; before
    /// then an outcome could queue behind thousands of alerts and a waiter
    /// would likely time out, so a rebind is deferred instead of attempted.
    pub fn attach(&self) {
        self.attached.store(true, Ordering::Release);
    }

    /// Whether a publisher is running and has cleared its boot backlog.
    pub fn is_attached(&self) -> bool {
        self.attached.load(Ordering::Acquire)
    }

    /// Mark the stream closed, for good: no renewal sets a listen interface
    /// from here on, a revert included. The alert loop calls this before it
    /// closes the sockets of a profile it found on the wrong device. The
    /// daemon is stopping by then, so nothing would check the device of a
    /// socket opened after it.
    pub fn close(&self) {
        *self.closed.lock() = true;
    }

    /// Set `engine`'s listen interface, unless the stream is closed. The lock
    /// is held across the set, so one that got in before [`ListenEvents::close`]
    /// is queued on the session ahead of the close that follows it.
    fn apply_unless_closed(
        &self,
        engine: &dyn TorrentEngine,
        listen_interfaces: String,
    ) -> Result<(), RebindFailure> {
        let closed = self.closed.lock();
        if *closed {
            return Err(RebindFailure::Fenced);
        }
        engine
            .apply_settings(&Settings {
                listen_interfaces: Some(listen_interfaces),
                ..Default::default()
            })
            .map_err(|_| RebindFailure::Apply)
    }

    /// Record a listen outcome for `profile`. `endpoint` is the alert's
    /// `address:port` text; `failure` is `None` for a success and the
    /// libtorrent message for a failure.
    pub fn publish(&self, profile: &ProfileId, endpoint: &str, failure: Option<String>) {
        let mut log = self.log.lock();
        let seq = log.next_seq;
        log.next_seq += 1;
        if log.recent.len() == LISTEN_EVENTS_KEPT {
            log.recent.pop_front();
        }
        log.recent.push_back(ListenEvent {
            seq,
            profile: profile.clone(),
            endpoint: parse_listen_endpoint(endpoint),
            failure,
        });
        drop(log);
        self.published.notify_all();
    }

    /// Mark a rebind of `profile` onto `port` as in progress, until the
    /// returned guard is dropped. Taken before the change is applied, so no
    /// outcome of it can reach the alert loop unmarked.
    pub fn begin_rebind(&self, profile: &ProfileId, port: u16) -> RebindInProgress<'_> {
        self.log.lock().rebinding.push((profile.clone(), port));
        RebindInProgress {
            events: self,
            profile: profile.clone(),
            port,
        }
    }

    /// Whether a rebind of `profile` onto the port of `endpoint` (a listen
    /// alert's `address:port` text) is in progress, whatever its address.
    /// An endpoint that does not parse is never one.
    pub fn rebind_in_progress(&self, profile: &ProfileId, endpoint: &str) -> bool {
        let Some(endpoint) = parse_listen_endpoint(endpoint) else {
            return false;
        };
        self.log
            .lock()
            .rebinding
            .iter()
            .any(|(p, port)| p == profile && *port == endpoint.port())
    }

    /// Whether the session listens on `endpoint` through the tunnel device
    /// `iface`, as the kernel holds it and whatever was published. A failed
    /// read is neither answer.
    pub fn listening(&self, endpoint: SocketAddr, iface: &str) -> io::Result<bool> {
        (self.probe.0)(endpoint, iface)
    }

    /// A position in the stream: [`ListenEvents::wait_for`] considers only
    /// outcomes published after it. Taken before the change it confirms.
    pub fn cursor(&self) -> u64 {
        self.log.lock().next_seq
    }

    /// Block until an outcome for `profile` on `endpoint` published after
    /// `after` arrives, or `timeout` elapses. The first such outcome
    /// decides: libtorrent posts a socket's failures while it sets the
    /// listener up and its successes only once every socket is set up, so a
    /// failure on either the TCP or the uTP socket arrives first.
    pub fn wait_for(
        &self,
        profile: &ProfileId,
        after: u64,
        endpoint: SocketAddr,
        timeout: Duration,
    ) -> ListenConfirmation {
        let deadline = Instant::now() + timeout;
        let mut log = self.log.lock();
        loop {
            let hit = log
                .recent
                .iter()
                .find(|e| e.seq >= after && &e.profile == profile && e.endpoint == Some(endpoint));
            if let Some(e) = hit {
                return match &e.failure {
                    None => ListenConfirmation::Succeeded,
                    Some(msg) => ListenConfirmation::Failed(msg.clone()),
                };
            }
            if self.published.wait_until(&mut log, deadline).timed_out() {
                return ListenConfirmation::TimedOut;
            }
        }
    }
}

/// Parse a listen alert's endpoint, which the shim formats as
/// `address:port` with no brackets around an IPv6 address. A link-local
/// IPv6 address carries its scope (`fe80::1%3`), which is dropped: the
/// address and port are what a listen socket is found by.
pub fn parse_listen_endpoint(s: &str) -> Option<SocketAddr> {
    let (host, port) = s.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = host.split_once('%').map_or(host, |(addr, _scope)| addr);
    Some(SocketAddr::new(host.parse().ok()?, port.parse().ok()?))
}

/// What a rebind needs besides the engine: where to bind, where to learn
/// whether the bind took, and whether the profile may still be rebound.
#[derive(Clone, Copy)]
pub struct RebindTarget<'a> {
    /// The profile's VPN tunnel address, which the session listens on.
    pub tunnel_ip: IpAddr,
    /// The profile's tunnel device, which the listen sockets are bound to
    /// ([`crate::profile::bind_endpoint`]).
    pub iface: &'a str,
    /// The profile whose listen outcomes to wait for.
    pub profile: &'a ProfileId,
    pub listen: &'a ListenEvents,
    /// Bound on the wait for a listen outcome; [`LISTEN_CONFIRM_TIMEOUT`]
    /// outside tests.
    pub timeout: Duration,
    /// Whether the profile has been fenced. Asked once the gateway has
    /// answered with a new port and before the session is touched: the
    /// exchange can take the best part of eight seconds, and a fence that
    /// lands in it must not be followed by a rebind.
    pub fenced: &'a dyn Fn() -> bool,
}

impl std::fmt::Debug for RebindTarget<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RebindTarget")
            .field("tunnel_ip", &self.tunnel_ip)
            .field("iface", &self.iface)
            .field("profile", &self.profile)
            .field("listen", &self.listen)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// What the reannounce after a rebind did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reannounce {
    /// Torrents whose reannounce was handed to the session.
    pub dispatched: usize,
    /// Torrents the session refused a reannounce for (a handle it no longer
    /// holds, typically one removed mid-renewal).
    pub failed: usize,
    /// From the moment the gateway answered with a new port to the moment
    /// the last reannounce was handed to the session.
    pub elapsed: Duration,
}

/// Renew a profile's NAT-PMP mapping and, if the negotiated port changed, rebind
/// the live libtorrent session by re-applying `listen_interfaces`
/// (`apply_settings` triggers libtorrent's `reopen_listen_sockets`), then wait
/// for the session to confirm a listen socket on `tunnel_ip:new`. Pure with
/// respect to metrics/health so it is unit-testable with mocks.
///
/// On [`RenewOutcome::Rebound`] the caller reannounces the profile's torrents,
/// which is what makes the new port reach trackers promptly:
/// `reopen_listen_sockets` re-enables the trackers but announces nothing, so
/// without it a private tracker keeps handing out the dead port until each
/// torrent's next scheduled announce, commonly 30–60 minutes away. `Rebound`
/// is returned only once the session reports `listen_succeeded` for the new
/// endpoint: advertising a port nothing listens on is worse than advertising
/// none. The reannounce is not done here because it is paced
/// (the daemon's `pacing` module), and pacing it here would hold the renewal — and the
/// lease it is renewing — for as long as the reannounce takes.
///
/// A rebind that is not confirmed — a `listen_failed` for the new endpoint,
/// or no outcome within `target.timeout` — puts `listen_interfaces` back on
/// `previous_port` and returns [`RenewOutcome::RebindFailed`]. The revert
/// matters beyond tidiness: libtorrent reopens its sockets only when
/// `listen_interfaces` changes, so a retry that re-applied the endpoint
/// already set would never produce an outcome to wait for. From before the
/// new port is applied until the revert's outcome arrives (or
/// `target.timeout` passes), the new port is marked as rebinding
/// ([`ListenEvents::begin_rebind`]), so the alert loop does not read a
/// `listen_failed` on it, at any of the device's addresses, as fatal and the
/// revert gets to run. A rebind is not
/// attempted at all while nothing publishes listen outcomes
/// ([`ListenEvents::is_attached`]), nor once the profile has been fenced
/// ([`RebindTarget::fenced`], [`RebindFailure::Fenced`]).
///
/// `port_taken` says whether another profile already listens on a port; a new
/// port it claims is not bound ([`RenewOutcome::PortTaken`]). Gateways assign
/// ports independently, so two profiles on two gateways can be handed the same
/// one. It is asked once the gateway has answered, so a caller that reads the
/// other profiles' ports live sees any rebind that landed during the
/// exchange; and it is asked of an unchanged port too, so two renewals that
/// both rebound onto one port before either saw the other are reported on
/// the next renewal instead of standing unseen.
///
/// An unchanged port is [`RenewOutcome::Unchanged`] only if the session
/// listens on it ([`ListenEvents::listening`]): what the kernel holds is
/// asked, since a revert that failed, a listen that failed at boot, and a
/// reopen that closed a socket unreported all look alike from here. Where it
/// does not, the sockets are reopened on that port and the outcome waited for
/// as for a rebind: [`RenewOutcome::Relistened`] once confirmed, else
/// [`RenewOutcome::RebindFailed`] with `new` equal to `previous`, which the
/// next renewal tries again. A listen failure of that reopen is not marked as
/// a rebind's, so with one live session it is fatal, as the revert's is.
///
/// The checks run in this order once the gateway answers: `port_taken`, then
/// whether the port changed and the session listens on it, then
/// `target.fenced`, then whether listen outcomes are published. So a taken
/// port is [`RenewOutcome::PortTaken`] even when it is the port already
/// bound, and a fenced or unobserved profile that listens on an unchanged
/// port is still [`RenewOutcome::Unchanged`].
///
/// Edge cases of an unconfirmed rebind:
///
/// - The session refusing the new `listen_interfaces`
///   ([`RebindFailure::Apply`]) changed nothing, so nothing is reverted; it
///   had at most been emptied first, where nothing listened anyway.
/// - The revert is best effort, and its outcome is not part of the result:
///   a revert the session refuses, or whose outcome does not arrive within
///   `target.timeout`, still returns `RebindFailed` with the rebind's own
///   reason. The session may then be listening on neither port, and the next
///   renewal, whichever port it is handed, finds that and reopens the
///   sockets.
/// - Once the alert loop has closed `target.listen` ([`ListenEvents::close`]),
///   neither the new port, the reopen nor the revert is applied. A rebind
///   whose new port was applied before the close returns `RebindFailed` with
///   `revert_skipped` set: the daemon is stopping and the old port is never
///   asked for. The close may be on another profile's account, since every
///   profile shares the stream, so this profile's sockets need not be closed.
///
/// A gateway reboot ([`gateway_rebooted`] against `previous_epoch`) needs no special
/// recovery here: the `map` call that observed it already re-created the
/// dropped mapping, so we only surface `rebooted` for the monitor to count
/// and log.
pub fn renew_and_rebind(
    forwarder: &dyn PortForwarder,
    engine: &dyn TorrentEngine,
    req: &PortMapRequest,
    previous_port: u16,
    previous_epoch: Option<GatewayEpoch>,
    target: RebindTarget<'_>,
    port_taken: impl Fn(u16) -> bool,
) -> RenewOutcome {
    let tunnel_ip = target.tunnel_ip;
    let iface = target.iface;
    match forwarder.map(req) {
        Ok(MapResult {
            port,
            epoch,
            udp_mapped,
            udp_unanswered,
            lifetime_secs,
        }) => {
            let detected = Instant::now();
            let rebooted = gateway_rebooted(previous_epoch, epoch);
            // Asked on the unchanged path too: a port bound already can have
            // become another profile's since, and a collision that got past
            // the rebind check is then still seen and counted.
            if port_taken(port) {
                return RenewOutcome::PortTaken {
                    previous: previous_port,
                    new: port,
                    epoch,
                    rebooted,
                    lifetime_secs,
                };
            }
            let failed_with = |reason, revert_skipped| RenewOutcome::RebindFailed {
                previous: previous_port,
                new: port,
                epoch,
                rebooted,
                lifetime_secs,
                reason,
                revert_skipped,
            };
            let failed = |reason| failed_with(reason, false);
            let listening = target
                .listen
                .listening(SocketAddr::new(tunnel_ip, previous_port), iface);
            if port == previous_port {
                match &listening {
                    Ok(true) => {
                        return RenewOutcome::Unchanged {
                            port,
                            epoch,
                            rebooted,
                            udp_mapped,
                            udp_unanswered,
                            lifetime_secs,
                        }
                    }
                    Ok(false) => {}
                    Err(e) => return failed(RebindFailure::Unchecked(e.to_string())),
                }
            }
            if (target.fenced)() {
                return failed(RebindFailure::Fenced);
            }
            if !target.listen.is_attached() {
                return failed(RebindFailure::Unobserved);
            }
            let listen_on = |p: u16| {
                let at = crate::profile::bind_endpoint(iface, p);
                target.listen.apply_unless_closed(engine, at)
            };
            let new_endpoint = SocketAddr::new(tunnel_ip, port);
            // Held until the rebind is settled, so a `listen_failed` for the
            // new port, on any of the device's addresses, is the rebind's to
            // revert, not a fatal loss of the session's listener. Dropping it
            // at the tunnel address's success leaves no failure of the reopen
            // unmarked: libtorrent's `reopen_listen_sockets` posts every
            // `listen_failed` while it sets the sockets up and its
            // `listen_succeeded` alerts only after, and the alert loop reads
            // them in order.
            //
            // Not held for the port already bound: its failure is the
            // session's listener failing, with nothing to revert to.
            let _rebinding =
                (port != previous_port).then(|| target.listen.begin_rebind(target.profile, port));
            let cursor = target.listen.cursor();
            // libtorrent reopens its sockets only when `listen_interfaces`
            // changes, and after a revert that did not take it may already
            // name this port. Emptied first, applying the port always
            // reopens it and posts an outcome to wait for.
            if matches!(listening, Ok(false)) {
                if let Err(reason) = target.listen.apply_unless_closed(engine, String::new()) {
                    return failed(reason);
                }
            }
            if let Err(reason) = listen_on(port) {
                return failed(reason);
            }
            let confirmation =
                target
                    .listen
                    .wait_for(target.profile, cursor, new_endpoint, target.timeout);
            let reason = match confirmation {
                ListenConfirmation::Succeeded => None,
                ListenConfirmation::Failed(msg) => Some(RebindFailure::ListenFailed(msg)),
                ListenConfirmation::TimedOut => Some(RebindFailure::TimedOut),
            };
            if let Some(reason) = reason {
                // Nothing to revert to: it was the previous port that was
                // reopened. The next renewal tries again.
                if port == previous_port {
                    return failed(reason);
                }
                // Best effort: were this refused too, the next renewal finds
                // no listener on the previous port and reopens the sockets.
                // A closed stream refuses it, since the daemon is stopping:
                // reported as `revert_skipped`, since the old port was then
                // never asked for.
                let cursor = target.listen.cursor();
                let revert = listen_on(previous_port);
                if revert.is_ok() {
                    // The rebind stays in progress until the revert's own
                    // outcome arrives, bounded like the rebind's. libtorrent
                    // posts every outcome of the reopen onto the new port
                    // before any of the revert's, so by then no failure for
                    // the new port is still queued for the alert loop to
                    // read as fatal. A revert that fails is published for the
                    // previous endpoint, which no rebind holds, so with one
                    // live session it is still fatal.
                    // ignore-result: the revert's outcome reaches the alert
                    // loop on its own; this wait only bounds the rebind.
                    let _ = target.listen.wait_for(
                        target.profile,
                        cursor,
                        SocketAddr::new(tunnel_ip, previous_port),
                        target.timeout,
                    );
                }
                return failed_with(reason, matches!(revert, Err(RebindFailure::Fenced)));
            }
            if port == previous_port {
                return RenewOutcome::Relistened {
                    port,
                    epoch,
                    rebooted,
                    udp_mapped,
                    udp_unanswered,
                    lifetime_secs,
                    detected,
                };
            }
            RenewOutcome::Rebound {
                previous: previous_port,
                new: port,
                epoch,
                rebooted,
                udp_mapped,
                lifetime_secs,
                detected,
            }
        }
        Err(e) => RenewOutcome::RenewFailed(e),
    }
}

#[cfg(any(test, feature = "test-support"))]
/// Test double for `PortForwarder`. Returns a scripted sequence of results and
/// records every request. When the script is exhausted it repeats the last
/// result, so a steady-state "always returns port N" needs only one entry.
#[derive(Debug, Default, Clone)]
pub struct MockForwarder {
    inner: Arc<Mutex<MockForwarderInner>>,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
struct MockForwarderInner {
    script: VecDeque<Result<MapResult, PortForwardError>>,
    last: Option<Result<MapResult, PortForwardError>>,
    calls: Vec<PortMapRequest>,
}

#[cfg(any(test, feature = "test-support"))]
impl MockForwarder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Script a fixed sequence of successful ports (in order), all at epoch 0.
    pub fn with_ports(ports: impl IntoIterator<Item = u16>) -> Self {
        let m = Self::new();
        for p in ports {
            m.push_ok(p);
        }
        m
    }

    /// Script a successful mapping at epoch 0 (the common case).
    pub fn push_ok(&self, port: u16) {
        self.push_ok_epoch(port, 0);
    }

    /// Script a successful mapping with an explicit gateway epoch.
    pub fn push_ok_epoch(&self, port: u16, epoch: u32) {
        self.push_result(Ok(MapResult {
            port,
            epoch: GatewayEpoch::now(epoch),
            udp_mapped: true,
            udp_unanswered: false,
            lifetime_secs: Self::LIFETIME_SECS,
        }));
    }

    /// Script a successful mapping granted for `lifetime_secs`.
    pub fn push_ok_lifetime(&self, port: u16, lifetime_secs: u32) {
        self.push_result(Ok(MapResult {
            port,
            epoch: GatewayEpoch::now(0),
            udp_mapped: true,
            udp_unanswered: false,
            lifetime_secs,
        }));
    }

    /// Script a mapping whose TCP half succeeded and whose UDP half did not.
    pub fn push_ok_tcp_only(&self, port: u16) {
        self.push_result(Ok(MapResult {
            port,
            epoch: GatewayEpoch::now(0),
            udp_mapped: false,
            udp_unanswered: false,
            lifetime_secs: Self::LIFETIME_SECS,
        }));
    }

    /// Script a mapping whose TCP half succeeded and whose UDP half the
    /// gateway did not answer.
    pub fn push_ok_udp_unanswered(&self, port: u16) {
        self.push_result(Ok(MapResult {
            port,
            epoch: GatewayEpoch::now(0),
            udp_mapped: false,
            udp_unanswered: true,
            lifetime_secs: Self::LIFETIME_SECS,
        }));
    }

    /// The lease every scripted success grants unless it says otherwise: the
    /// 60 seconds the daemon asks for.
    pub const LIFETIME_SECS: u32 = 60;

    pub fn push_err(&self, err: PortForwardError) {
        self.push_result(Err(err));
    }

    fn push_result(&self, r: Result<MapResult, PortForwardError>) {
        self.inner.lock().script.push_back(r);
    }

    pub fn calls(&self) -> Vec<PortMapRequest> {
        self.inner.lock().calls.clone()
    }

    pub fn call_count(&self) -> usize {
        self.inner.lock().calls.len()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PortForwarder for MockForwarder {
    fn map(&self, req: &PortMapRequest) -> Result<MapResult, PortForwardError> {
        let mut g = self.inner.lock();
        g.calls.push(*req);
        match g.script.pop_front() {
            Some(r) => {
                g.last = Some(r.clone());
                r
            }
            None => match g.last.clone() {
                Some(r) => r,
                None => Err(PortForwardError::Timeout {
                    gateway: req.gateway,
                }),
            },
        }
    }
}

#[cfg(test)]
mod tests;
