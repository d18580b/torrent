//! Native NAT-PMP client (RFC 6886) for VPN gateways that hand out an
//! ephemeral forwarded port (ProtonVPN).
//!
//! Unlike the VPN bring-up paths, this does **not** shell out — NAT-PMP is a
//! tiny fixed-layout UDP protocol, so an in-process client avoids a runtime
//! dependency on `libnatpmp`'s `natpmpc` binary.
//!
//! # No-leak guarantee
//! The request socket is bound to the **tunnel IP** (`PortMapRequest::bind_ip`)
//! and `connect()`ed to the gateway, so the negotiation egresses *inside* the
//! tunnel and can never leak over the bare interface.
//!
//! # Wire format (RFC 6886 §3.2)
//! Request (12 bytes): `ver=0, opcode, reserved=0u16, internal_port,
//! suggested_external_port, lifetime_secs`.
//! Response (16 bytes): `ver=0, opcode|0x80, result_code, epoch,
//! internal_port, mapped_external_port, lifetime_secs`.
//!
//! For BitTorrent we request a TCP (peer) and then a UDP (uTP) mapping, and
//! bind libtorrent to the returned public port. A `vpn` profile runs no DHT.

use std::io;
use std::net::UdpSocket;
use std::time::Duration;
use std::time::Instant;

use torrentd_engine::port_forward::gateway_rebooted;
use torrentd_engine::GatewayEpoch;
use torrentd_engine::MapResult;
use torrentd_engine::PortForwardError;
use torrentd_engine::PortForwarder;
use torrentd_engine::PortMapRequest;
use tracing::debug;
use tracing::warn;

/// Well-known NAT-PMP server port on the gateway.
const NATPMP_PORT: u16 = 5351;
const OP_MAP_UDP: u8 = 1;
const OP_MAP_TCP: u8 = 2;
/// Responses set the high bit of the request opcode.
const RESP_OPCODE_FLAG: u8 = 0x80;

/// Retransmission schedules (ms), one read timeout per attempt, spent in full
/// on each of TCP and UDP against a gateway that answers neither. RFC 6886
/// §3.1 doubles the timeout from 250ms; its full 9-retry/~128s schedule would
/// outlast the lease.
///
/// A renewal is bounded twice over: by this schedule, 3.75s per protocol, and
/// by [`PortMapRequest::answer_within`], which `port_forward_monitor` sets to
/// a quarter of what is left of the lease, so that a lost renewal is soft.
const RENEWAL_TIMEOUTS_MS: &[u64] = &[250, 500, 1000, 2000]; // 3.75s
/// A lost *startup* negotiate disables the profile, so it gets the longer
/// budget to ride out a lossy boot: up to 31.5s for the pair.
const STARTUP_TIMEOUTS_MS: &[u64] = &[250, 500, 1000, 2000, 4000, 8000]; // 15.75s
/// Teardown is best-effort on the shutdown path; keep it quick.
const TEARDOWN_TIMEOUTS_MS: &[u64] = &[250, 500];
/// How often a client that can be abandoned looks whether it was.
const ABANDON_POLL: Duration = Duration::from_millis(50);

/// Native RFC 6886 NAT-PMP client. Stateless; each `map` call opens a fresh
/// socket, so it is safe to renew from a background task on every tick.
#[derive(Debug, Clone)]
pub struct NatpmpForwarder {
    gateway_port: u16,
    /// Retransmission schedule: one read timeout per attempt.
    timeouts: Vec<Duration>,
    /// Whether `map` releases a UDP mapping the gateway put on a different
    /// port from the TCP one.
    ///
    /// That release is `delete_one`, which for Proton's request is RFC 6886
    /// §3.4's *wildcard* delete: internal port 0, lifetime 0, which removes
    /// **every** mapping the requesting address holds for the protocol. On the daemon's own paths
    /// that is what is wanted — the orphan is the daemon's and a UDP mapping
    /// on a port libtorrent cannot bind is useless to it. For a client that is
    /// only *asking what the gateway would do*, it is not: the socket is bound
    /// to the tunnel address, which is the daemon's NAT-PMP identity, so the
    /// wildcard delete destroys the running daemon's live UDP forward.
    ///
    /// A wrapper around `map` cannot prevent this, because the delete is
    /// inside `map`. It has to be a property of the client.
    release_divergent_udp: bool,
    /// Asked before each send and at least every [`ABANDON_POLL`] of a wait:
    /// once it says so, nothing more is sent and the exchange ends as one
    /// that was not answered. `None` for the daemon's own clients.
    abandoned: Option<fn() -> bool>,
}

impl Default for NatpmpForwarder {
    fn default() -> Self {
        Self::new()
    }
}

impl NatpmpForwarder {
    /// Client for steady-state renewals (snappy retransmit budget).
    pub fn new() -> Self {
        Self::with_timeouts_ms(RENEWAL_TIMEOUTS_MS, true)
    }

    /// Client for the one-shot startup negotiate (longer budget: failure here
    /// disables the profile).
    pub fn for_startup() -> Self {
        Self::with_timeouts_ms(STARTUP_TIMEOUTS_MS, true)
    }

    /// Client for a read-only pre-flight — `torrentd vpn check` — which must
    /// not delete anything on any branch.
    ///
    /// Same retransmit budget as [`Self::for_startup`], because it is asking
    /// the same one-shot question, but it leaves a divergent UDP mapping to
    /// expire with its lease instead of issuing the wildcard delete. A
    /// diagnostic that can take a running daemon's forward down is not a
    /// diagnostic.
    ///
    /// `abandoned` cuts it short: once it says so, `map` sends nothing more
    /// and returns within [`ABANDON_POLL`], so that whoever was asking can
    /// take down the tunnel it asked over.
    pub fn for_probe(abandoned: fn() -> bool) -> Self {
        Self {
            abandoned: Some(abandoned),
            ..Self::with_timeouts_ms(STARTUP_TIMEOUTS_MS, false)
        }
    }

    /// Whether this client will issue NAT-PMP's wildcard delete for a
    /// divergent UDP mapping. False for [`Self::for_probe`] and true for the
    /// two clients the daemon itself uses.
    ///
    /// Test-only: which client a call site picked is a property worth holding
    /// in place, and it is not one any caller should branch on at runtime.
    #[cfg(test)]
    pub fn deletes_divergent_udp(&self) -> bool {
        self.release_divergent_udp
    }

    /// The renewal client, pointed at a gateway on `gateway_port` instead of
    /// 5351 — a loopback fake, for a test elsewhere in the crate.
    #[cfg(test)]
    pub(crate) fn for_gateway_port(gateway_port: u16) -> Self {
        Self {
            gateway_port,
            ..Self::new()
        }
    }

    fn with_timeouts_ms(ms: &[u64], release_divergent_udp: bool) -> Self {
        Self {
            gateway_port: NATPMP_PORT,
            timeouts: ms.iter().map(|&m| Duration::from_millis(m)).collect(),
            release_divergent_udp,
            abandoned: None,
        }
    }

    /// How much of what is left of an exchange TCP may take.
    pub(crate) fn tcp_share(left: Duration) -> Duration {
        left / 2
    }

    /// The renewal client's retransmission schedule.
    #[cfg(test)]
    pub(crate) fn renewal_timeouts() -> Vec<Duration> {
        Self::new().timeouts
    }

    /// Issue one mapping request (single protocol) with retransmission, and
    /// return the gateway-assigned public port, epoch and granted lifetime.
    fn map_one(
        &self,
        sock: &UdpSocket,
        opcode: u8,
        req: &PortMapRequest,
        deadline: Option<Instant>,
    ) -> Result<(Mapped, GatewayEpoch), PortForwardError> {
        let msg = encode_request(
            opcode,
            req.internal_port,
            req.suggested_port,
            req.lifetime_secs,
        );
        let asked = Instant::now();
        let answer = exchange(sock, &msg, &self.timeouts, deadline, self.abandoned, |b| {
            answers(b, opcode)
        })?;
        match answer {
            Some(buf) => {
                let mapped = decode_response(&buf, opcode)?;
                Ok((mapped, GatewayEpoch::answering(asked, mapped.epoch)))
            }
            None => Err(PortForwardError::Timeout {
                gateway: req.gateway,
            }),
        }
    }

    /// Release the mappings `req` made, UDP and TCP. Best-effort, bound to
    /// the tunnel IP like `map`, and used on graceful shutdown so a stale
    /// mapping doesn't linger for the ~60s lease. Uses a short retransmit
    /// budget so it can't stall shutdown: a gateway that is silent, or
    /// unreachable, costs it 0.75s per protocol.
    pub fn unmap(&self, req: &PortMapRequest) -> Result<(), PortForwardError> {
        let sock = UdpSocket::bind((req.bind_ip, 0))
            .map_err(|e| PortForwardError::Io(format!("bind {}: {e}", req.bind_ip)))?;
        sock.connect((req.gateway, self.gateway_port))
            .map_err(|e| PortForwardError::Io(format!("connect {}: {e}", req.gateway)))?;
        // Both are sent whatever the first answered: an unacknowledged UDP
        // delete says nothing about the TCP mapping.
        let udp = self.delete_one(&sock, OP_MAP_UDP, req);
        let tcp = self.delete_one(&sock, OP_MAP_TCP, req);
        udp.and(tcp)
    }

    /// Delete `req`'s mapping for one protocol: its internal port, external
    /// 0, lifetime 0 (RFC 6886 §3.4). For a standard request that is the one
    /// mapping it made. Proton's is keyed on internal port 0, so its delete
    /// is the wildcard, every mapping this address holds for the protocol;
    /// Proton's form has no narrower one.
    fn delete_one(
        &self,
        sock: &UdpSocket,
        opcode: u8,
        req: &PortMapRequest,
    ) -> Result<(), PortForwardError> {
        let msg = encode_request(opcode, req.internal_port, 0, 0);
        let timeouts: Vec<Duration> = TEARDOWN_TIMEOUTS_MS
            .iter()
            .map(|&m| Duration::from_millis(m))
            .collect();
        match exchange(sock, &msg, &timeouts, None, None, |b| {
            answers_delete(b, opcode)
        })? {
            Some(buf) => decode_delete(&buf, opcode),
            None => Err(PortForwardError::Timeout {
                gateway: req.gateway,
            }),
        }
    }
}

/// A successful single-protocol mapping, as the gateway answered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mapped {
    port: u16,
    epoch: u32,
    /// The lifetime the gateway granted, which RFC 6886 §3.3 lets it set
    /// lower (or higher) than the one requested.
    lifetime_secs: u32,
}

/// Send `msg` on the retransmission schedule `timeouts` and return the first
/// datagram that answers it, or `None` when every attempt timed out. The
/// schedule is cut short at `deadline`: no attempt is sent after it, and none
/// waits past it. Once `abandoned` says so it ends the same way, within
/// [`ABANDON_POLL`].
///
/// **A datagram that does not answer this request is skipped, not returned.**
/// The socket is `connect`ed, so only the gateway's address reaches it, but
/// the gateway answers every request it was sent: a late reply to the
/// previous attempt, the TCP answer arriving while the UDP one is awaited, a
/// reply to an earlier call on a reused port. Any of those used to be decoded
/// as the answer — an opcode mismatch failed the whole call, and a short or
/// stray packet did too — so one retransmission race turned a working gateway
/// into a failed renewal. `is_answer` says which datagrams answer this
/// request ([`answers`], or [`answers_delete`] for a delete); anything else
/// is read past for the rest of the attempt's timeout.
///
/// **An ICMP unreachable ([`is_unreachable`]) loses an attempt, and not the
/// exchange.** It is what a gateway restarting answers with, and a path that
/// is not up yet. RFC 6886 §3.1 lets a client conclude from one that the
/// gateway does not speak NAT-PMP, but this one is configured as one that
/// does, and concluding it failed a boot within a round trip. It is the error
/// returned where the last attempt still ended in one.
fn exchange(
    sock: &UdpSocket,
    msg: &[u8; 12],
    timeouts: &[Duration],
    deadline: Option<Instant>,
    abandoned: Option<fn() -> bool>,
    is_answer: impl Fn(&[u8]) -> bool,
) -> Result<Option<[u8; 16]>, PortForwardError> {
    let given_up = || abandoned.is_some_and(|abandoned| abandoned());
    let mut unreachable = None;
    for &t in timeouts {
        let sent = Instant::now();
        if given_up() {
            return Ok(None);
        }
        if deadline.is_some_and(|d| d <= sent) {
            break;
        }
        let until = deadline.map_or(sent + t, |d| d.min(sent + t));
        unreachable = None;
        // An unreachable that arrived since the last receive is this send's
        // error, and the datagram is not sent; the error is cleared by it.
        let sending = match sock.send(msg) {
            Err(e) if is_unreachable(&e) => sock.send(msg),
            sending => sending,
        };
        match sending {
            Ok(_) => {}
            Err(e) if is_unreachable(&e) => unreachable = Some(e.to_string()),
            Err(e) => return Err(PortForwardError::Io(e.to_string())),
        }
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || given_up() {
                break;
            }
            let wait = abandoned.map_or(left, |_| left.min(ABANDON_POLL));
            sock.set_read_timeout(Some(wait))
                .map_err(|e| PortForwardError::Io(e.to_string()))?;
            let mut buf = [0u8; 16];
            match sock.recv(&mut buf) {
                Ok(n) if is_answer(&buf[..n]) => return Ok(Some(buf)),
                Ok(n) => {
                    debug!(
                        target: "torrentd::vpn::natpmp",
                        bytes = n,
                        opcode = msg[1],
                        "skipping a NAT-PMP datagram that does not answer this request",
                    );
                }
                // The attempt's, or one look at `abandoned`: `left` says which.
                Err(e) if is_timeout(&e) => {}
                // Read on: it may be to the attempt before, or to a retry.
                Err(e) if is_unreachable(&e) => unreachable = Some(e.to_string()),
                Err(e) => return Err(PortForwardError::Io(e.to_string())),
            }
        }
    }
    match unreachable {
        Some(e) => Err(PortForwardError::Io(e)),
        None => Ok(None),
    }
}

/// Whether `buf` is the gateway's answer to a request with `opcode`: a
/// full-length version-0 response to that opcode. The result code is not
/// checked here — a refusal is an answer.
///
/// The echoed internal port is deliberately not matched. RFC 6886 §3.3 says
/// the gateway echoes it, but Proton's request names internal port 0, and
/// nothing here has established what its gateway puts back for it; a match
/// on it would turn a gateway that answers correctly in every other respect
/// into one that never answers, and every renewal into a timeout.
fn answers(buf: &[u8], opcode: u8) -> bool {
    buf.len() >= 16 && buf[0] == 0 && buf[1] == opcode | RESP_OPCODE_FLAG
}

/// Whether `buf` is the gateway's answer to a *delete* with `opcode`: a
/// refusal, or the response RFC 6886 §3.4 requires, external port 0 and
/// lifetime 0. A mapping response carries the same opcode, and one the
/// gateway sent late, to a retransmission of the mapping request, can arrive
/// on this socket while the delete is awaited; it acknowledges nothing.
fn answers_delete(buf: &[u8], opcode: u8) -> bool {
    answers(buf, opcode) && (buf[2..4] != [0; 2] || grants_nothing(buf))
}

/// Whether a full-length response's external port and lifetime are both 0.
fn grants_nothing(buf: &[u8]) -> bool {
    buf[10..16] == [0; 6]
}

impl PortForwarder for NatpmpForwarder {
    fn map(&self, req: &PortMapRequest) -> Result<MapResult, PortForwardError> {
        if req.lifetime_secs == 0 {
            return Err(PortForwardError::ZeroLifetime);
        }
        // A gateway that restarted between the two answers holds only the
        // second mapping, and RFC 6886 §3.6 has the client renew both at
        // once. Asked again a second time at most: what a gateway that keeps
        // restarting holds is the next renewal's to find.
        let deadline = req.answer_within.map(|within| Instant::now() + within);
        if let Some(mapped) = self.map_pair(req, deadline, false)? {
            return Ok(mapped);
        }
        warn!(
            target: "torrentd::vpn::natpmp",
            gateway = %req.gateway,
            "NAT-PMP gateway restarted between the TCP and the UDP mapping; asking for both again",
        );
        self.map_pair(req, deadline, true)?
            .ok_or(PortForwardError::Timeout {
                gateway: req.gateway,
            })
    }
}

impl NatpmpForwarder {
    /// Map TCP, then UDP, on a socket of their own, so that no reply to an
    /// earlier pair can answer this one. `None` when the UDP answer's epoch
    /// says the gateway restarted after the TCP one, unless `settle`, which
    /// takes the pair as it is.
    ///
    /// TCP may take half of the time left until `deadline`, so that a gateway
    /// slow to answer it does not leave UDP none.
    fn map_pair(
        &self,
        req: &PortMapRequest,
        deadline: Option<Instant>,
        settle: bool,
    ) -> Result<Option<MapResult>, PortForwardError> {
        // Bind to the tunnel IP so the request never leaves the tunnel.
        let sock = UdpSocket::bind((req.bind_ip, 0))
            .map_err(|e| PortForwardError::Io(format!("bind {}: {e}", req.bind_ip)))?;
        sock.connect((req.gateway, self.gateway_port))
            .map_err(|e| PortForwardError::Io(format!("connect {}: {e}", req.gateway)))?;

        // TCP carries inbound BitTorrent peers, so map it first and let it be
        // authoritative. Then send the same request for UDP (uTP): libtorrent
        // binds both to one listen port, and Proton's gateway answers the
        // pair with one external port.
        let tcp_deadline = deadline.map(|d| {
            let now = Instant::now();
            now + Self::tcp_share(d.saturating_duration_since(now))
        });
        let asked = Instant::now();
        let (tcp, mut epoch) = self.map_one(&sock, OP_MAP_TCP, req, tcp_deadline)?;
        // UDP is waited for up to half the TCP lease, when that is due to be
        // renewed, or for one attempt where that is later. With an earlier
        // lease lapsed the deadline allows the whole schedule, and a 4s TCP
        // mapping lapsed while UDP went unanswered. A TCP lease that may be
        // over already has nothing to keep time for.
        let lease = Duration::from_secs(tcp.lifetime_secs.into());
        let now = Instant::now();
        let bound = (asked + lease > now).then(|| {
            let attempt = self.timeouts.first().copied().unwrap_or_default();
            (asked + lease / 2).max(now + attempt)
        });
        let udp_deadline = [deadline, bound].into_iter().flatten().min();
        let tcp_port = tcp.port;
        // A standard gateway forwards to the internal port, which the session
        // listens on and announces. Nothing is deleted here: the mapping
        // lapses with its lease.
        if req.internal_port != PortMapRequest::PROTON_INTERNAL_PORT
            && tcp_port != req.internal_port
        {
            return Err(PortForwardError::ExternalPortDiffers {
                internal: req.internal_port,
                mapped: tcp_port,
            });
        }
        let mut lifetime_secs = tcp.lifetime_secs;
        let udp = self.map_one(&sock, OP_MAP_UDP, req, udp_deadline);
        let udp_unanswered = matches!(
            udp,
            Err(PortForwardError::Timeout { .. } | PortForwardError::Io(_))
        );
        if let Ok((_, seen)) = udp {
            if gateway_rebooted(Some(epoch), seen) && !settle {
                return Ok(None);
            }
            epoch = seen;
        }
        let udp_mapped = match udp {
            Ok((udp, _)) if udp.port == tcp_port => {
                // The renewal is due when the first of the two leases is.
                lifetime_secs = lifetime_secs.min(udp.lifetime_secs);
                true
            }
            Ok((Mapped { port: udp_port, .. }, _)) => {
                // The gateway put it elsewhere. A UDP mapping on a different port is useless (we can't split the listen port), so
                // release it rather than leave it orphaned until the lease ends.
                //
                // Except for a probe client: the release is, in Proton's
                // form, the wildcard delete, and it is issued from the tunnel address, which is
                // the *daemon's* NAT-PMP identity. Tidying an orphan is worth
                // a wildcard delete on the paths that own the mapping; it is
                // never worth one on a path whose contract is that it changes
                // nothing.
                if self.release_divergent_udp {
                    warn!(
                        target: "torrentd::vpn::natpmp",
                        udp_port,
                        tcp_port,
                        "NAT-PMP gateway assigned divergent UDP/TCP ports; releasing the UDP mapping and binding TCP",
                    );
                    // ignore-result: tidying only; a mapping the delete
                    // misses lapses when its lease ends.
                    let _ = self.delete_one(&sock, OP_MAP_UDP, req);
                } else {
                    warn!(
                        target: "torrentd::vpn::natpmp",
                        udp_port,
                        tcp_port,
                        "NAT-PMP gateway assigned divergent UDP/TCP ports; leaving the UDP mapping to expire (this client deletes nothing)",
                    );
                }
                false
            }
            Err(e) => {
                // UDP is best-effort for a seeder; TCP already succeeded. The
                // caller reports `udp_mapped = false` as a metric, since uTP
                // peers cannot reach the session until a renewal maps it.
                warn!(
                    target: "torrentd::vpn::natpmp",
                    tcp_port,
                    error.cause = %e,
                    "NAT-PMP UDP mapping failed; proceeding with TCP only",
                );
                false
            }
        };
        Ok(Some(MapResult {
            port: tcp_port,
            epoch,
            udp_mapped,
            udp_unanswered,
            lifetime_secs,
        }))
    }
}

/// Encode a 12-byte NAT-PMP mapping request.
fn encode_request(opcode: u8, internal: u16, suggested_external: u16, lifetime: u32) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0] = 0; // version
    b[1] = opcode;
    // b[2..4] reserved = 0
    b[4..6].copy_from_slice(&internal.to_be_bytes());
    b[6..8].copy_from_slice(&suggested_external.to_be_bytes());
    b[8..12].copy_from_slice(&lifetime.to_be_bytes());
    b
}

/// Decode a NAT-PMP mapping response, returning the mapped public port, the
/// gateway epoch (`buf[4..8]`, seconds since the gateway booted) and the
/// granted lifetime (`buf[12..16]`) on success. `req_opcode` is the opcode we
/// sent (the response echoes it with the high bit set).
fn decode_response(buf: &[u8], req_opcode: u8) -> Result<Mapped, PortForwardError> {
    if buf.len() < 16 {
        return Err(PortForwardError::Parse(format!(
            "response too short: {} bytes",
            buf.len()
        )));
    }
    if buf[0] != 0 {
        return Err(PortForwardError::Parse(format!(
            "unexpected version {}",
            buf[0]
        )));
    }
    if buf[1] != req_opcode | RESP_OPCODE_FLAG {
        return Err(PortForwardError::Parse(format!(
            "unexpected opcode {} (wanted {})",
            buf[1],
            req_opcode | RESP_OPCODE_FLAG
        )));
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return Err(PortForwardError::Gateway(result_code));
    }
    let epoch = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let external = u16::from_be_bytes([buf[10], buf[11]]);
    if external == 0 {
        return Err(PortForwardError::Parse(
            "gateway mapped external port 0".to_string(),
        ));
    }
    let lifetime_secs = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if lifetime_secs == 0 {
        // A lifetime of 0 is a deletion (§3.4); as the answer to a mapping
        // request it grants nothing to renew.
        return Err(PortForwardError::Parse(
            "gateway granted a lifetime of 0 seconds".to_string(),
        ));
    }
    Ok(Mapped {
        port: external,
        epoch,
        lifetime_secs,
    })
}

/// Decode a NAT-PMP deletion response. A success carries external port 0 and
/// lifetime 0 (RFC 6886 §3.4); one that carries either is a mapping response,
/// not an acknowledgement.
fn decode_delete(buf: &[u8], req_opcode: u8) -> Result<(), PortForwardError> {
    if buf.len() < 16 {
        return Err(PortForwardError::Parse(format!(
            "delete response too short: {} bytes",
            buf.len()
        )));
    }
    if buf[0] != 0 {
        return Err(PortForwardError::Parse(format!(
            "unexpected version {}",
            buf[0]
        )));
    }
    if buf[1] != req_opcode | RESP_OPCODE_FLAG {
        return Err(PortForwardError::Parse(format!(
            "unexpected opcode {} (wanted {})",
            buf[1],
            req_opcode | RESP_OPCODE_FLAG
        )));
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return Err(PortForwardError::Gateway(result_code));
    }
    if !grants_nothing(buf) {
        return Err(PortForwardError::Parse(
            "a mapping response does not acknowledge a delete".to_string(),
        ));
    }
    Ok(())
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Whether `e` is an ICMP unreachable for an earlier datagram of the socket's,
/// or a send with no way to the gateway.
fn is_unreachable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::thread;

    use super::*;

    #[test]
    fn request_encoding_matches_rfc_layout() {
        let b = encode_request(OP_MAP_UDP, 0, 0, 60);
        assert_eq!(b[0], 0); // version
        assert_eq!(b[1], 1); // opcode UDP
        assert_eq!(&b[2..4], &[0, 0]); // reserved
        assert_eq!(&b[4..6], &0u16.to_be_bytes()); // internal
        assert_eq!(&b[6..8], &0u16.to_be_bytes()); // suggested external
        assert_eq!(&b[8..12], &60u32.to_be_bytes()); // lifetime
    }

    fn success_response(req_opcode: u8, external: u16) -> [u8; 16] {
        let mut r = [0u8; 16];
        r[0] = 0;
        r[1] = req_opcode | RESP_OPCODE_FLAG;
        // result_code = 0, epoch = 0, internal = 0
        r[10..12].copy_from_slice(&external.to_be_bytes());
        r[12..16].copy_from_slice(&60u32.to_be_bytes());
        r
    }

    /// RFC 6886 §3.4's answer to a delete: external port 0 and lifetime 0.
    fn delete_response(req_opcode: u8) -> [u8; 16] {
        let mut r = [0u8; 16];
        r[1] = req_opcode | RESP_OPCODE_FLAG;
        r
    }

    #[test]
    fn decode_success_returns_mapped_port() {
        let r = success_response(OP_MAP_TCP, 40001);
        assert_eq!(
            decode_response(&r, OP_MAP_TCP).unwrap(),
            Mapped {
                port: 40001,
                epoch: 0,
                lifetime_secs: 60
            }
        );
    }

    #[test]
    fn decode_parses_gateway_epoch_and_granted_lifetime() {
        let mut r = success_response(OP_MAP_TCP, 40001);
        r[4..8].copy_from_slice(&123_456u32.to_be_bytes());
        r[12..16].copy_from_slice(&45u32.to_be_bytes());
        assert_eq!(
            decode_response(&r, OP_MAP_TCP).unwrap(),
            Mapped {
                port: 40001,
                epoch: 123_456,
                lifetime_secs: 45
            }
        );
        r[12..16].copy_from_slice(&0u32.to_be_bytes());
        assert!(
            matches!(
                decode_response(&r, OP_MAP_TCP),
                Err(PortForwardError::Parse(_))
            ),
            "a mapping granted for 0 seconds is a deletion, not a lease"
        );
    }

    /// The gateway grants less than was asked, and the result carries what
    /// was granted — the shorter of the two leases — so the renewal is
    /// scheduled from it. At a9eb5a1 the lifetime field was never read and
    /// the renewal ran on a fixed 30s whatever the gateway granted.
    #[test]
    fn the_granted_lifetime_is_reported_and_the_shorter_lease_wins() {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for lifetime in [40u32, 20] {
                let mut buf = [0u8; 12];
                let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                let mut resp = success_response(buf[1], 40001);
                resp[12..16].copy_from_slice(&lifetime.to_be_bytes());
                gw.send_to(&resp, peer).unwrap();
            }
        });
        let m = test_forwarder(gw_port).map(&loopback_req()).unwrap();
        server.join().unwrap();
        assert_eq!(m.lifetime_secs, 20);
    }

    /// A datagram that does not answer the request in flight is read past.
    /// The race this is: the gateway's answer to the previous request (here
    /// a TCP answer) arrives while the UDP answer is awaited, followed by a
    /// short packet. At a9eb5a1 the first datagram was decoded as the answer,
    /// the opcode mismatch failed the call, and the UDP mapping was reported
    /// lost on a gateway that had granted it.
    #[test]
    fn a_datagram_that_does_not_answer_the_request_is_skipped() {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 12];
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            assert_eq!(buf[1], OP_MAP_TCP);
            gw.send_to(&success_response(OP_MAP_TCP, 40001), peer)
                .unwrap();
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            assert_eq!(buf[1], OP_MAP_UDP);
            // A stray TCP answer and a runt, then the real UDP answer.
            gw.send_to(&success_response(OP_MAP_TCP, 40001), peer)
                .unwrap();
            gw.send_to(&[0u8; 4], peer).unwrap();
            gw.send_to(&success_response(OP_MAP_UDP, 40001), peer)
                .unwrap();
        });
        let m = test_forwarder(gw_port).map(&loopback_req()).unwrap();
        server.join().unwrap();
        assert_eq!(m.port, 40001);
        assert!(m.udp_mapped, "the UDP answer after the strays was found");
    }

    #[test]
    fn only_a_full_version_0_response_to_the_opcode_answers() {
        assert!(answers(&success_response(OP_MAP_TCP, 1), OP_MAP_TCP));
        assert!(!answers(&success_response(OP_MAP_UDP, 1), OP_MAP_TCP));
        assert!(!answers(&success_response(OP_MAP_TCP, 1)[..12], OP_MAP_TCP));
        let mut v = success_response(OP_MAP_TCP, 1);
        v[0] = 2;
        assert!(!answers(&v, OP_MAP_TCP));
        let mut refused = success_response(OP_MAP_TCP, 1);
        refused[2..4].copy_from_slice(&2u16.to_be_bytes());
        assert!(answers(&refused, OP_MAP_TCP), "a refusal is an answer");
    }

    #[test]
    fn decode_rejects_short_wrong_version_opcode_and_zero_port() {
        assert!(matches!(
            decode_response(&[0u8; 8], OP_MAP_TCP),
            Err(PortForwardError::Parse(_))
        ));
        let mut bad_ver = success_response(OP_MAP_TCP, 40001);
        bad_ver[0] = 9;
        assert!(matches!(
            decode_response(&bad_ver, OP_MAP_TCP),
            Err(PortForwardError::Parse(_))
        ));
        // Response echoes UDP opcode but we asked for TCP.
        let mismatched = success_response(OP_MAP_UDP, 40001);
        assert!(matches!(
            decode_response(&mismatched, OP_MAP_TCP),
            Err(PortForwardError::Parse(_))
        ));
        let zero = success_response(OP_MAP_TCP, 0);
        assert!(matches!(
            decode_response(&zero, OP_MAP_TCP),
            Err(PortForwardError::Parse(_))
        ));
    }

    #[test]
    fn decode_surfaces_gateway_result_code() {
        let mut r = success_response(OP_MAP_TCP, 40001);
        r[2..4].copy_from_slice(&3u16.to_be_bytes()); // e.g. "network failure"
        assert!(matches!(
            decode_response(&r, OP_MAP_TCP),
            Err(PortForwardError::Gateway(3))
        ));
    }

    /// Fast test-only forwarder pointed at a loopback fake gateway.
    fn test_forwarder(gateway_port: u16) -> NatpmpForwarder {
        NatpmpForwarder {
            gateway_port,
            timeouts: vec![Duration::from_millis(500), Duration::from_millis(500)],
            release_divergent_udp: true,
            abandoned: None,
        }
    }

    /// The same fast client with the probe client's delete policy.
    fn test_probe_forwarder(gateway_port: u16) -> NatpmpForwarder {
        NatpmpForwarder {
            release_divergent_udp: false,
            ..test_forwarder(gateway_port)
        }
    }

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// Proton's request against a loopback fake gateway, as the daemon
    /// builds it.
    fn loopback_req() -> PortMapRequest {
        PortMapRequest::proton(LOOPBACK, LOOPBACK, 60)
    }

    /// Answer `n` requests with the external port `port` gives for their
    /// opcode, and return every request seen.
    fn fake_gateway(n: usize, port: fn(u8) -> u16) -> (u16, thread::JoinHandle<Vec<[u8; 12]>>) {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            (0..n)
                .map(|_| {
                    let mut buf = [0u8; 12];
                    let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                    let answer = match buf[8..12] {
                        [0, 0, 0, 0] => delete_response(buf[1]),
                        _ => success_response(buf[1], port(buf[1])),
                    };
                    gw.send_to(&answer, peer).unwrap();
                    buf
                })
                .collect()
        });
        (gw_port, server)
    }

    #[test]
    fn loopback_negotiates_port_over_udp_socket() {
        // Fake NAT-PMP gateway on localhost: answers UDP then TCP with 40001.
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let mut buf = [0u8; 12];
                let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                let resp = success_response(buf[1], 40001);
                gw.send_to(&resp, peer).unwrap();
            }
        });

        let fwd = test_forwarder(gw_port);
        let req = loopback_req();
        let m = fwd.map(&req).unwrap();
        assert_eq!(m.port, 40001);
        assert!(m.udp_mapped, "UDP landed on the TCP port");
        server.join().unwrap();
    }

    /// The bytes `natpmpc -a 1 0 tcp 60` and `… udp 60` send: libnatpmp reads
    /// `-a <public> <private>` and writes the private port at offset 4, the
    /// public one at offset 6. Proton documents that pair and repeats it
    /// unchanged to renew.
    #[test]
    fn proton_s_request_is_external_1_internal_0_for_tcp_and_udp() {
        let (gw_port, server) = fake_gateway(2, |_| 51413);
        let m = test_forwarder(gw_port).map(&loopback_req()).unwrap();
        assert_eq!(m.port, 51413);
        assert_eq!(
            server.join().unwrap(),
            [
                [0, OP_MAP_TCP, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60],
                [0, OP_MAP_UDP, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60],
            ],
        );
    }

    #[test]
    fn a_standard_request_is_the_listen_port_both_ways() {
        let (gw_port, server) = fake_gateway(2, |_| 6891);
        let req = PortMapRequest::standard(LOOPBACK, LOOPBACK, 6891, 60);
        let m = test_forwarder(gw_port).map(&req).unwrap();
        assert_eq!((m.port, m.udp_mapped), (6891, true));
        let [hi, lo] = 6891u16.to_be_bytes();
        assert_eq!(
            server.join().unwrap(),
            [
                [0, OP_MAP_TCP, 0, 0, hi, lo, hi, lo, 0, 0, 0, 60],
                [0, OP_MAP_UDP, 0, 0, hi, lo, hi, lo, 0, 0, 0, 60],
            ],
        );
    }

    /// The external port a standard gateway forwards to the listen port must
    /// be the one announced, which is the listen port itself.
    #[test]
    fn a_standard_gateway_that_maps_another_external_port_is_refused() {
        let (gw_port, server) = fake_gateway(1, |_| 40001);
        let req = PortMapRequest::standard(LOOPBACK, LOOPBACK, 6891, 60);
        assert!(matches!(
            test_forwarder(gw_port).map(&req),
            Err(PortForwardError::ExternalPortDiffers {
                internal: 6891,
                mapped: 40001
            })
        ));
        server.join().unwrap();
    }

    /// Every delete a standard request leads to names its own mapping: the
    /// divergent UDP release, and both halves of the shutdown release.
    #[test]
    fn a_standard_delete_is_never_the_wildcard() {
        let (gw_port, server) = fake_gateway(5, |op| match op {
            OP_MAP_TCP => 6891,
            _ => 40002,
        });
        let req = PortMapRequest::standard(LOOPBACK, LOOPBACK, 6891, 60);
        let fwd = test_forwarder(gw_port);
        assert!(!fwd.map(&req).unwrap().udp_mapped);
        fwd.unmap(&req).unwrap();
        let [hi, lo] = 6891u16.to_be_bytes();
        let delete = |op| [0, op, 0, 0, hi, lo, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            server.join().unwrap()[2..],
            [delete(OP_MAP_UDP), delete(OP_MAP_UDP), delete(OP_MAP_TCP)],
        );
    }

    /// With lifetime 0 Proton's request would be the delete-all, so nothing
    /// is sent at all, by the daemon's client or the probe's.
    #[test]
    fn a_mapping_request_with_lifetime_0_is_not_sent() {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gw.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        for fwd in [test_forwarder(gw_port), test_probe_forwarder(gw_port)] {
            assert!(matches!(
                fwd.map(&PortMapRequest::proton(LOOPBACK, LOOPBACK, 0)),
                Err(PortForwardError::ZeroLifetime)
            ));
        }
        assert!(gw.recv_from(&mut [0u8; 12]).is_err(), "nothing was sent");
    }

    #[test]
    fn a_failed_udp_mapping_is_reported_not_swallowed() {
        // TCP maps; the gateway refuses UDP. The TCP port is still the
        // answer, and the result says uTP peers cannot reach it.
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 12];
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            assert_eq!(buf[1], OP_MAP_TCP);
            gw.send_to(&success_response(buf[1], 40001), peer).unwrap();
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            assert_eq!(buf[1], OP_MAP_UDP);
            let mut refused = success_response(buf[1], 40001);
            refused[2..4].copy_from_slice(&4u16.to_be_bytes()); // out of resources
            gw.send_to(&refused, peer).unwrap();
        });

        let fwd = test_forwarder(gw_port);
        let m = fwd.map(&loopback_req()).unwrap();
        server.join().unwrap();
        assert_eq!(m.port, 40001);
        assert!(!m.udp_mapped);
        assert!(!m.udp_unanswered, "a refusal is an answer");
    }

    #[test]
    fn loopback_surfaces_gateway_error() {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 12];
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            let mut resp = success_response(buf[1], 40001);
            resp[2..4].copy_from_slice(&2u16.to_be_bytes()); // "not authorized"
            gw.send_to(&resp, peer).unwrap();
        });

        let fwd = test_forwarder(gw_port);
        let req = loopback_req();
        assert!(matches!(fwd.map(&req), Err(PortForwardError::Gateway(2))));
        server.join().unwrap();
    }

    #[test]
    fn loopback_divergent_udp_is_released_and_tcp_bound() {
        // Gateway maps TCP=40001 and hands UDP=40002.
        // map() must return the TCP port and release the orphan UDP mapping.
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let saw_udp_delete = Arc::new(AtomicBool::new(false));
        let flag = saw_udp_delete.clone();
        let server = thread::spawn(move || {
            // 1) TCP map → 40001
            let mut buf = [0u8; 12];
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            assert_eq!(buf[1], OP_MAP_TCP);
            gw.send_to(&success_response(buf[1], 40001), peer).unwrap();
            // 2) UDP map → 40002
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            assert_eq!(buf[1], OP_MAP_UDP);
            gw.send_to(&success_response(buf[1], 40002), peer).unwrap();
            // 3) UDP deletion (lifetime 0)
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            if buf[1] == OP_MAP_UDP && buf[8..12] == 0u32.to_be_bytes() {
                flag.store(true, Ordering::SeqCst);
            }
            gw.send_to(&delete_response(buf[1]), peer).unwrap();
        });

        let fwd = test_forwarder(gw_port);
        let req = loopback_req();
        let m = fwd.map(&req).unwrap();
        server.join().unwrap();
        assert_eq!(m.port, 40001);
        assert!(!m.udp_mapped);
        assert!(!m.udp_unanswered, "another port is an answer");
        assert!(
            saw_udp_delete.load(Ordering::SeqCst),
            "divergent UDP mapping should have been released",
        );
    }

    #[test]
    fn a_probe_client_issues_no_delete_on_the_divergent_udp_branch() {
        // The check's contract is that the flagless path deletes nothing. The
        // call site cannot hold that: the delete lives *inside* `map`, on the
        // branch where the gateway puts UDP on another port, and the
        // socket it is sent from is bound to the tunnel address — the running
        // daemon's own NAT-PMP identity. `delete_one` is the RFC 6886 §3.4
        // wildcard form, so what it removes is every mapping that address
        // holds, i.e. the daemon's live UDP (uTP) forward.
        //
        // Same gateway script as `loopback_divergent_udp_is_released_and_tcp_bound`,
        // which asserts the opposite for the daemon's own clients: TCP 40001,
        // UDP insists on 40002. The gateway then waits for a third datagram
        // that must not come.
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gw.set_read_timeout(Some(Duration::from_millis(750)))
            .unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let saw_a_third_request = Arc::new(AtomicBool::new(false));
        let flag = saw_a_third_request.clone();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 12];
            // 1) TCP map → 40001
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            assert_eq!(buf[1], OP_MAP_TCP);
            gw.send_to(&success_response(buf[1], 40001), peer).unwrap();
            // 2) UDP map → 40002
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            assert_eq!(buf[1], OP_MAP_UDP);
            gw.send_to(&success_response(buf[1], 40002), peer).unwrap();
            // 3) Nothing. A datagram here is the wildcard delete.
            if gw.recv_from(&mut buf).is_ok() {
                flag.store(true, Ordering::SeqCst);
            }
        });

        let fwd = test_probe_forwarder(gw_port);
        let req = loopback_req();
        // The TCP port is still what the caller gets: refusing to delete does
        // not cost the answer the check exists to obtain.
        assert_eq!(fwd.map(&req).unwrap().port, 40001);
        server.join().unwrap();
        assert!(
            !saw_a_third_request.load(Ordering::SeqCst),
            "a probe client sent a request after the two mappings; the only thing it could \
             be is the wildcard delete this client exists to not send",
        );
    }

    #[test]
    fn only_the_daemon_s_own_clients_delete_anything() {
        // Which client the check picks is the whole repair, so the property is
        // asserted on the constructors rather than inferred from a call site.
        assert!(NatpmpForwarder::new().deletes_divergent_udp());
        assert!(NatpmpForwarder::for_startup().deletes_divergent_udp());
        assert!(!NatpmpForwarder::for_probe(|| false).deletes_divergent_udp());
    }

    #[test]
    fn the_probe_client_keeps_the_startup_retransmit_budget() {
        assert_eq!(
            NatpmpForwarder::for_probe(|| false).timeouts,
            NatpmpForwarder::for_startup().timeouts,
        );
    }

    #[test]
    fn startup_profile_has_more_retransmits_than_renewal() {
        assert!(
            NatpmpForwarder::for_startup().timeouts.len() > NatpmpForwarder::new().timeouts.len()
        );
    }

    #[test]
    fn loopback_unmap_releases_mapping() {
        // Fake gateway answers the UDP then TCP deletion requests.
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let mut buf = [0u8; 12];
                let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                // Proton's mapping is keyed on internal port 0, whose delete
                // (lifetime 0, RFC 6886 §3.4) is the wildcard.
                assert_eq!(buf[4..], [0; 8]);
                gw.send_to(&delete_response(buf[1]), peer).unwrap();
            }
        });

        let fwd = test_forwarder(gw_port);
        fwd.unmap(&loopback_req()).unwrap();
        server.join().unwrap();
    }

    /// The exchange ends within what it was given, whatever the schedule has
    /// left, and TCP, answered by nobody, takes no more than half of it. The
    /// pair used to take as long as both schedules did, longer than what was
    /// left of a short lease.
    #[test]
    fn a_silent_gateway_is_given_up_on_within_the_budget() {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let req = PortMapRequest {
            answer_within: Some(Duration::from_millis(1200)),
            ..loopback_req()
        };
        let fwd = NatpmpForwarder::for_gateway_port(gw_port);
        let asked = Instant::now();
        assert!(matches!(
            fwd.map(&req),
            Err(PortForwardError::Timeout { .. })
        ));
        let took = asked.elapsed();
        assert!(took >= Duration::from_millis(600), "{took:?}");
        assert!(took < Duration::from_millis(1200), "{took:?}");
    }

    /// Inside a budget, a lost datagram is retransmitted for TCP and for UDP
    /// alike, and a UDP half that stays unanswered is told from a refused one.
    #[test]
    fn a_lost_datagram_is_retransmitted_within_the_budget() {
        for udp_answered in [true, false] {
            let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            gw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let gw_port = gw.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                for opcode in [OP_MAP_TCP, OP_MAP_UDP] {
                    for answered in [false, opcode == OP_MAP_TCP || udp_answered] {
                        let mut buf = [0u8; 12];
                        let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                        assert_eq!(buf[1], opcode);
                        if answered {
                            gw.send_to(&success_response(opcode, 40001), peer).unwrap();
                        }
                    }
                }
                // Held open, so a third attempt is lost and not refused.
                gw
            });
            let req = PortMapRequest {
                answer_within: Some(Duration::from_secs(2)),
                ..loopback_req()
            };
            let m = NatpmpForwarder::for_gateway_port(gw_port)
                .map(&req)
                .unwrap();
            server.join().unwrap();
            assert_eq!(m.port, 40001);
            assert_eq!(m.udp_mapped, udp_answered);
            assert_eq!(m.udp_unanswered, !udp_answered);
        }
    }

    /// `vpn check` lowers the tunnel it asked over once a signal cut it short,
    /// so nothing may be sent from that tunnel's address after `map` returns.
    #[test]
    fn an_abandoned_probe_sends_nothing_more_and_returns() {
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        static ABANDONED: AtomicBool = AtomicBool::new(false);
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gw.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let fwd = NatpmpForwarder {
            gateway_port: gw.local_addr().unwrap().port(),
            ..NatpmpForwarder::for_probe(|| ABANDONED.load(Ordering::SeqCst))
        };
        let probe = thread::spawn(move || fwd.map(&loopback_req()));
        // The third attempt: the wait it is in lasts another second, and three
        // more attempts, then UDP's, would follow it.
        let mut buf = [0u8; 12];
        for _ in 0..3 {
            gw.recv_from(&mut buf).unwrap();
        }
        ABANDONED.store(true, Ordering::SeqCst);
        let at = Instant::now();
        assert!(matches!(
            probe.join().unwrap(),
            Err(PortForwardError::Timeout { .. })
        ));
        assert!(at.elapsed() < Duration::from_millis(900), "not at once");
        gw.set_nonblocking(true).unwrap();
        assert!(gw.recv_from(&mut buf).is_err(), "sent once abandoned");
    }

    /// A gateway whose port is unbound for the first attempts answers those
    /// with port unreachable, and the later ones once it is bound: each
    /// refusal is an attempt lost. One never bound is the error it answers
    /// with, after the whole schedule.
    #[test]
    fn a_port_unreachable_loses_an_attempt_and_not_the_exchange() {
        let (gw_addr, gw_port) = unbound_gateway(15351);
        let forwarder = NatpmpForwarder::for_gateway_port(gw_port);
        let lasting = PortMapRequest::proton(gw_addr, LOOPBACK, 60);
        let req = PortMapRequest {
            answer_within: Some(Duration::from_millis(800)),
            ..lasting
        };
        let asked = Instant::now();
        let err = forwarder.map(&req).unwrap_err();
        assert!(matches!(err, PortForwardError::Io(_)), "{err:?}");
        assert!(asked.elapsed() >= Duration::from_millis(400));

        let server = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            let gw = UdpSocket::bind((gw_addr, gw_port)).unwrap();
            gw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            for opcode in [OP_MAP_TCP, OP_MAP_UDP] {
                let mut buf = [0u8; 12];
                let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                assert_eq!(buf[1], opcode);
                gw.send_to(&success_response(opcode, 40001), peer).unwrap();
            }
        });
        let m = forwarder.map(&lasting).unwrap();
        server.join().unwrap();
        assert!(m.udp_mapped);
    }

    /// An address and port nothing is bound to until the test binds it. The
    /// address is this process's own and the port, one for each test, is
    /// below the ephemeral range, so no other test's socket takes it.
    fn unbound_gateway(port: u16) -> (IpAddr, u16) {
        let [.., hi, lo] = std::process::id().to_be_bytes();
        (Ipv4Addr::new(127, 53, hi, lo).into(), port)
    }

    /// An unreachable that arrives after an exchange's last receive is the
    /// next send's error, and nothing is sent: the request goes out again
    /// within the attempt. Here the attempt is the only one, so a send lost
    /// to the error would be the exchange lost.
    #[test]
    fn a_pending_unreachable_does_not_cost_the_attempt_its_request() {
        let gateway = unbound_gateway(15352);
        let sock = UdpSocket::bind((LOOPBACK, 0)).unwrap();
        sock.connect(gateway).unwrap();
        let msg = encode_request(OP_MAP_TCP, 0, 1, 60);
        sock.send(&msg).unwrap();
        let pending = sock.send(&msg).unwrap_err();
        assert_eq!(pending.kind(), io::ErrorKind::ConnectionRefused);
        // That cleared it; leave another behind.
        sock.send(&msg).unwrap();

        let gw = UdpSocket::bind(gateway).unwrap();
        gw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 12];
            let (_n, peer) = gw.recv_from(&mut buf).unwrap();
            gw.send_to(&success_response(buf[1], 40001), peer).unwrap();
        });
        let attempt = [Duration::from_secs(2)];
        let answer = exchange(&sock, &msg, &attempt, None, None, |b| {
            answers(b, OP_MAP_TCP)
        });
        assert_eq!(answer.unwrap(), Some(success_response(OP_MAP_TCP, 40001)));
        server.join().unwrap();
    }

    /// What no route and no host report, with a refusal, is an unreachable;
    /// a timeout and a refusal of the kill switch's are not.
    #[test]
    fn an_unreachable_is_each_kind_the_network_reports_one_as() {
        for (errno, unreachable) in [
            (libc::ECONNREFUSED, true),
            (libc::EHOSTUNREACH, true),
            (libc::ENETUNREACH, true),
            (libc::EAGAIN, false),
            (libc::EPERM, false),
        ] {
            let e = io::Error::from_raw_os_error(errno);
            assert_eq!(is_unreachable(&e), unreachable, "{e}");
        }
    }

    /// `success_response` with the gateway epoch `epoch`.
    fn response_at(req_opcode: u8, external: u16, epoch: u32) -> [u8; 16] {
        let mut r = success_response(req_opcode, external);
        r[4..8].copy_from_slice(&epoch.to_be_bytes());
        r
    }

    /// Answer one request per epoch of `epochs`, and return their opcodes.
    fn gateway_with_epochs(epochs: &'static [u32]) -> (u16, thread::JoinHandle<Vec<u8>>) {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            epochs
                .iter()
                .map(|&epoch| {
                    let mut buf = [0u8; 12];
                    let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                    gw.send_to(&response_at(buf[1], 40001, epoch), peer)
                        .unwrap();
                    buf[1]
                })
                .collect()
        });
        (gw_port, server)
    }

    /// A gateway that restarts between the two answers lost the TCP mapping
    /// it had just granted, and its UDP answer's epoch says so: both are asked
    /// for again at once, and the epoch reported is the last answer's. Only
    /// the TCP answer's epoch was read, and the loss stood until the next
    /// renewal.
    #[test]
    fn a_gateway_restart_between_the_two_answers_maps_both_again() {
        let (gw_port, server) = gateway_with_epochs(&[5000, 1, 1, 2]);
        let m = test_forwarder(gw_port).map(&loopback_req()).unwrap();
        assert_eq!(
            server.join().unwrap(),
            [OP_MAP_TCP, OP_MAP_UDP, OP_MAP_TCP, OP_MAP_UDP]
        );
        assert!(m.udp_mapped);
        assert_eq!(m.epoch.secs, 2);
    }

    /// UDP goes unanswered, on a schedule of 7.5s: it is waited for until half
    /// the 2s TCP lease, and no longer, so that the mapping it was asked beside
    /// is renewed in time. It was waited for past the end of that.
    #[test]
    fn an_unanswered_udp_mapping_is_not_waited_for_past_half_the_tcp_lease() {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 12];
            let (_, peer) = gw.recv_from(&mut buf).unwrap();
            let mut resp = success_response(buf[1], 40001);
            resp[12..16].copy_from_slice(&2u32.to_be_bytes());
            gw.send_to(&resp, peer).unwrap();
            gw
        });
        let began = Instant::now();
        let m = NatpmpForwarder::for_gateway_port(gw_port)
            .map(&loopback_req())
            .unwrap();
        let took = began.elapsed();
        let _gw = server.join().unwrap();
        assert!(m.udp_unanswered && !m.udp_mapped);
        assert!(
            (Duration::from_millis(900)..Duration::from_millis(1900)).contains(&took),
            "took {took:?}"
        );
    }

    /// A gateway that answers TCP late in the 1s lease it grants, or after it,
    /// is still asked for UDP: once where some of the lease is left, and on
    /// the whole schedule where none is.
    #[test]
    fn a_tcp_answer_late_in_its_lease_still_has_udp_asked_for() {
        for (answered, udp_attempts) in [(3, 1), (4, 4)] {
            let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let gw_port = gw.local_addr().unwrap().port();
            let client = thread::spawn(move || {
                NatpmpForwarder::for_gateway_port(gw_port).map(&loopback_req())
            });
            gw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let (mut tcp, mut udp) = (0, 0);
            let mut buf = [0u8; 12];
            while let Ok((_, peer)) = gw.recv_from(&mut buf) {
                if buf[1] == OP_MAP_UDP {
                    udp += 1;
                    continue;
                }
                tcp += 1;
                if tcp == answered {
                    let mut resp = success_response(buf[1], 40001);
                    resp[12..16].copy_from_slice(&1u32.to_be_bytes());
                    gw.send_to(&resp, peer).unwrap();
                }
            }
            assert!(!client.join().unwrap().unwrap().udp_mapped);
            assert_eq!(udp, udp_attempts, "TCP answered at attempt {answered}");
        }
    }

    /// One that restarts every time is taken as it is after the second pair.
    #[test]
    fn a_gateway_that_keeps_restarting_is_asked_twice_and_no_more() {
        let (gw_port, server) = gateway_with_epochs(&[5000, 1, 5000, 1]);
        let m = test_forwarder(gw_port).map(&loopback_req()).unwrap();
        assert_eq!(server.join().unwrap().len(), 4);
        assert_eq!(m.epoch.secs, 1);
    }

    /// A late duplicate of the mapping's own answer, arriving while a delete
    /// is awaited, is read past. Taken for the acknowledgement, it ended the
    /// exchange before the delete's retransmission, so a delete whose first
    /// datagram was lost was reported done and never reached the gateway.
    #[test]
    fn a_late_mapping_reply_does_not_acknowledge_a_delete() {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut deletes = Vec::new();
            for opcode in [OP_MAP_UDP, OP_MAP_TCP] {
                let mut buf = [0u8; 12];
                // The first attempt is lost, and the late reply arrives.
                let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                gw.send_to(&success_response(opcode, 40001), peer).unwrap();
                deletes.push(buf[1]);
                let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                gw.send_to(&delete_response(opcode), peer).unwrap();
                deletes.push(buf[1]);
            }
            deletes
        });
        test_forwarder(gw_port).unmap(&loopback_req()).unwrap();
        assert_eq!(
            server.join().unwrap(),
            [OP_MAP_UDP, OP_MAP_UDP, OP_MAP_TCP, OP_MAP_TCP]
        );
    }

    /// A gateway that answers deletes only with mapping responses has
    /// acknowledged none, and the TCP delete goes out whatever became of the
    /// UDP one.
    #[test]
    fn a_delete_answered_only_by_mapping_replies_times_out() {
        let gw = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let gw_port = gw.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..2 * TEARDOWN_TIMEOUTS_MS.len() {
                let mut buf = [0u8; 12];
                let (_n, peer) = gw.recv_from(&mut buf).unwrap();
                gw.send_to(&success_response(buf[1], 40001), peer).unwrap();
                seen.push(buf[1]);
            }
            seen
        });
        assert!(matches!(
            test_forwarder(gw_port).unmap(&loopback_req()),
            Err(PortForwardError::Timeout { .. })
        ));
        assert_eq!(
            server.join().unwrap(),
            [OP_MAP_UDP, OP_MAP_UDP, OP_MAP_TCP, OP_MAP_TCP]
        );
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        /// A gateway's answer to `req` (RFC 6886 §3.3): the request's opcode
        /// with the response bit, `result`, the gateway's epoch, the
        /// request's internal port, and the external port and lifetime it
        /// granted.
        fn answer(
            req: &[u8; 12],
            result: u16,
            epoch: u32,
            external: u16,
            lifetime: u32,
        ) -> [u8; 16] {
            let mut r = [0u8; 16];
            r[1] = req[1] | RESP_OPCODE_FLAG;
            r[2..4].copy_from_slice(&result.to_be_bytes());
            r[4..8].copy_from_slice(&epoch.to_be_bytes());
            r[8..10].copy_from_slice(&req[4..6]);
            r[10..12].copy_from_slice(&external.to_be_bytes());
            r[12..16].copy_from_slice(&lifetime.to_be_bytes());
            r
        }

        fn opcode() -> impl Strategy<Value = u8> {
            prop_oneof![Just(OP_MAP_UDP), Just(OP_MAP_TCP)]
        }

        proptest! {
            /// Whatever datagram arrives, decoding it answers.
            #[test]
            fn decoding_never_panics(
                buf in prop::collection::vec(any::<u8>(), 0..40),
                op in any::<u8>(),
            ) {
                let _ = decode_response(&buf, op);
                let _ = decode_delete(&buf, op);
            }

            /// A request encodes its fields where RFC 6886 puts them, and a
            /// gateway's success answer to it decodes to what it granted;
            /// a port or lifetime of 0 grants nothing.
            #[test]
            fn an_answer_to_an_encoded_request_decodes_to_what_it_granted(
                op in opcode(),
                internal in any::<u16>(),
                suggested in any::<u16>(),
                lifetime in any::<u32>(),
                epoch in any::<u32>(),
                external in prop_oneof![Just(0u16), any::<u16>()],
                granted in prop_oneof![Just(0u32), any::<u32>()],
                trailing in prop::collection::vec(any::<u8>(), 0..4),
            ) {
                let req = encode_request(op, internal, suggested, lifetime);
                prop_assert_eq!(req[0], 0);
                prop_assert_eq!(req[1], op);
                prop_assert_eq!(u16::from_be_bytes([req[4], req[5]]), internal);
                prop_assert_eq!(u16::from_be_bytes([req[6], req[7]]), suggested);
                prop_assert_eq!(u32::from_be_bytes([req[8], req[9], req[10], req[11]]), lifetime);

                let mut buf = answer(&req, 0, epoch, external, granted).to_vec();
                buf.extend(trailing);
                let decoded = decode_response(&buf, op);
                if external == 0 || granted == 0 {
                    prop_assert!(matches!(decoded, Err(PortForwardError::Parse(_))), "{:?}", decoded);
                } else {
                    prop_assert_eq!(
                        decoded.unwrap(),
                        Mapped { port: external, epoch, lifetime_secs: granted }
                    );
                }
                // Only an answer granting neither acknowledges a delete.
                let deleted = external == 0 && granted == 0;
                prop_assert_eq!(decode_delete(&buf, op).is_ok(), deleted);
                prop_assert_eq!(answers_delete(&buf, op), deleted);
            }

            /// A gateway's refusal is its result code, for a mapping and a
            /// deletion alike, whatever else the answer holds.
            #[test]
            fn a_result_code_is_the_gateways_refusal(
                op in opcode(),
                result in 1u16..,
                epoch in any::<u32>(),
                external in any::<u16>(),
                granted in any::<u32>(),
            ) {
                let buf = answer(&encode_request(op, 1, 1, 60), result, epoch, external, granted);
                prop_assert!(matches!(
                    decode_response(&buf, op),
                    Err(PortForwardError::Gateway(code)) if code == result
                ));
                prop_assert!(matches!(
                    decode_delete(&buf, op),
                    Err(PortForwardError::Gateway(code)) if code == result
                ));
            }

            /// An answer to the other opcode, or a truncated one, is never
            /// read as this request's.
            #[test]
            fn a_short_or_mismatched_answer_is_not_this_requests(
                op in opcode(),
                cut in 0usize..16,
            ) {
                let other = if op == OP_MAP_UDP { OP_MAP_TCP } else { OP_MAP_UDP };
                let buf = answer(&encode_request(op, 1, 1, 60), 0, 7, 40_000, 60);
                prop_assert!(decode_response(&buf, other).is_err());
                prop_assert!(decode_delete(&buf, other).is_err());
                prop_assert!(decode_response(&buf[..cut], op).is_err());
                prop_assert!(decode_delete(&buf[..cut], op).is_err());
            }
        }
    }
}
