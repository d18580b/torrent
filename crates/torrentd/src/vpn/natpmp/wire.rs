//! The NAT-PMP wire format (RFC 6886 §3): requests encoded, and the
//! gateway's datagrams read.
//!
//! This file needs nothing but `std` and the `PortForwardError` its parent
//! module names, so the fuzz crate (`fuzz/`) compiles it by path.

use super::PortForwardError;

pub(super) const OP_MAP_UDP: u8 = 1;
pub(super) const OP_MAP_TCP: u8 = 2;
/// Responses set the high bit of the request opcode.
pub(super) const RESP_OPCODE_FLAG: u8 = 0x80;

/// A successful single-protocol mapping, as the gateway answered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Mapped {
    pub(super) port: u16,
    pub(super) epoch: u32,
    /// The lifetime the gateway granted, which RFC 6886 §3.3 lets it set
    /// lower (or higher) than the one requested.
    pub(super) lifetime_secs: u32,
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
pub(super) fn answers(buf: &[u8], opcode: u8) -> bool {
    buf.len() >= 16 && buf[0] == 0 && buf[1] == opcode | RESP_OPCODE_FLAG
}

/// Whether `buf` is the gateway's answer to a *delete* with `opcode`: a
/// refusal, or the response RFC 6886 §3.4 requires, external port 0 and
/// lifetime 0. A mapping response carries the same opcode, and one the
/// gateway sent late, to a retransmission of the mapping request, can arrive
/// on this socket while the delete is awaited; it acknowledges nothing.
pub(super) fn answers_delete(buf: &[u8], opcode: u8) -> bool {
    answers(buf, opcode) && (buf[2..4] != [0; 2] || grants_nothing(buf))
}

/// Whether a full-length response's external port and lifetime are both 0.
fn grants_nothing(buf: &[u8]) -> bool {
    buf[10..16] == [0; 6]
}

/// Encode a 12-byte NAT-PMP mapping request.
pub(super) fn encode_request(
    opcode: u8,
    internal: u16,
    suggested_external: u16,
    lifetime: u32,
) -> [u8; 12] {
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
pub(super) fn decode_response(buf: &[u8], req_opcode: u8) -> Result<Mapped, PortForwardError> {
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
pub(super) fn decode_delete(buf: &[u8], req_opcode: u8) -> Result<(), PortForwardError> {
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
