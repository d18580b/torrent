//! What each fuzz target runs: one parser of input the daemon did not write,
//! fed the fuzzer's bytes, and the properties its answer has to keep.
//!
//! Every parser is the daemon's own source file, compiled here by path. Each
//! needs nothing but `std`, the crates this one depends on, and the few names
//! of its parent module stood in for below, which is why they live in files of
//! their own; one that grows another dependency fails this build, and CI runs
//! it, so the two cannot drift apart unseen.
//!
//! A panic is a finding. So is a property below that does not hold: each is
//! an `assert!`, which libFuzzer reports as a crash with the input that
//! broke it.

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;

use kynos::http::HeaderMap;
use kynos::http::HeaderName;
use kynos::http::HeaderValue;

#[allow(dead_code)]
#[path = "../../crates/torrentd-pool/src/fastresume.rs"]
mod fastresume;

#[allow(dead_code)]
#[path = "../../crates/torrentd/src/vpn/tracker_dns/dns.rs"]
mod dns;

#[allow(dead_code)]
#[path = "../../crates/torrentd/src/http/forwarded.rs"]
mod forwarded;

#[allow(dead_code)]
#[path = "../../crates/torrentd/src/vpn/openvpn/directives.rs"]
mod openvpn_directives;

#[allow(dead_code)]
#[path = "../../crates/torrentd/src/vpn/wireguard/config.rs"]
mod wireguard_config;

#[allow(dead_code)]
#[path = "../../crates/torrentd/src/vpn/natpmp/wire.rs"]
mod natpmp_wire;

#[path = "../../crates/torrentd-engine/src/handlers/metadata/info_dict.rs"]
mod info_dict;

/// `fastresume::read_hints` reads its file through the pool scan's capped
/// reader. No target reads a file, so this stands in for it: the targets
/// drive `parse_hints`, which is everything after the read.
mod scan {
    pub(crate) fn read_capped(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        std::fs::read(path)
    }
}

/// The two destinations the WireGuard reader's routing check asks about,
/// which wireguard/config.rs names through its parent module; in the daemon
/// they are `vpn::route`'s. Their values decide which configs are refused,
/// not whether reading one can fail any other way.
const PROBE_DEST: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const PROBE_DEST_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

/// The two ways natpmp/wire.rs refuses a datagram, which it names through its
/// parent module; in the daemon they are variants of torrentd-engine's
/// `PortForwardError`, whose crate links libtorrent.
#[derive(Debug)]
enum PortForwardError {
    Gateway(u16),
    #[allow(dead_code)]
    Parse(String),
}

/// Another client's `.fastresume`, which the pool reads for migration hints.
pub fn resume_hints(data: &[u8]) {
    let Some(hints) = fastresume::parse_hints(data) else {
        return;
    };
    // Every string the reader returns is a slice of the input.
    let len = data.len();
    assert!(hints.save_path.as_ref().is_none_or(|s| s.len() <= len));
    assert!(hints.mapped_files.len() <= len);
    assert!(hints.trackers.iter().flatten().all(|u| !u.contains('\0')));
    if let Some(bits) = hints.bitfield {
        assert!(bits.len <= len);
        // A bitfield claims completion only for its own length, and never
        // under `seed_mode`.
        let had = bits.len as u64;
        assert_eq!(
            hints.is_complete(had),
            had > 0 && bits.all_had && !hints.seed_mode
        );
        assert!(!hints.is_complete(had + 1));
    }
    let paths = ["a".to_string(), "b/c".to_string()];
    let _ = hints.relayout(&paths, "name");
}

/// The name the DNS target asks for. A fixed name lets the structured half
/// of the target build a question that matches it.
const DNS_NAME: &str = "tracker.example.org";

/// A resolver's answer to the tunnel resolver's question: a datagram from
/// the network. The first byte picks the shape: an even one hands the rest
/// over whole, an odd one builds a response to the real question (flags,
/// counts and the answer records taken from the input), so the records are
/// reached without the fuzzer first having to spell the question out.
pub fn dns_answer(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let qtype = if mode & 2 == 0 {
        dns::TYPE_A
    } else {
        dns::TYPE_AAAA
    };
    let id = 0x1234;
    let msg = if mode & 1 == 0 {
        rest.to_vec()
    } else {
        let Some((head, records)) = rest.split_first_chunk::<3>() else {
            return;
        };
        let mut msg = dns::query(id, DNS_NAME, qtype).expect("a valid name encodes");
        // QR set; the opcode, AA, TC and RD bits, then RA, Z and the rcode,
        // from the input; and up to 31 answer records.
        msg[2] = 0x80 | (head[0] & 0x7f);
        msg[3] = head[1];
        msg[6] = 0;
        msg[7] = head[2] & 0x1f;
        msg.extend_from_slice(records);
        msg
    };
    if let Ok(answer) = dns::answer(&msg, id, DNS_NAME, qtype) {
        // Only addresses of the family asked for, and a TTL only with one.
        let v4 = qtype == dns::TYPE_A;
        assert!(answer.addrs.iter().all(|a| a.is_ipv4() == v4));
        if answer.addrs.is_empty() {
            assert_eq!(answer.ttl, 0);
        }
    }
}

/// The forwarding headers of a request, read when its peer is a trusted
/// proxy. The input is lines: the peer's address, the `trusted_proxies`
/// entries (comma separated), then one header per line, its first byte
/// picking the name and the rest its value.
pub fn forwarded(data: &[u8]) {
    let mut lines = data.split(|&b| b == b'\n');
    let peer = lines
        .next()
        .and_then(|l| std::str::from_utf8(l).ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok());
    let entries: Vec<String> = lines
        .next()
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let Ok(trusted) = forwarded::TrustedProxies::parse(&entries) else {
        return;
    };
    let names = ["x-forwarded-for", "forwarded", "x-forwarded-proto"];
    let mut headers = HeaderMap::new();
    for line in lines {
        let Some((&pick, value)) = line.split_first() else {
            continue;
        };
        let name = HeaderName::from_static(names[usize::from(pick) % names.len()]);
        if let Ok(value) = HeaderValue::from_bytes(value) {
            headers.append(name, value);
        }
    }
    let peer = peer.map(|ip| SocketAddr::new(ip, 4242));
    let client = forwarded::resolve(peer, &headers, &trusted);
    match peer {
        // No IP peer: no client, whatever the headers say.
        None => assert_eq!(client.ip, None),
        Some(peer) => {
            // One host is one address: never IPv4 in its mapped IPv6
            // spelling, whichever hop it came from.
            let ip = client.ip.expect("an IP peer resolves to a client");
            assert_eq!(ip, ip.to_canonical());
            // With nothing trusted, no header is read.
            if trusted.is_empty() {
                assert_eq!(ip, peer.ip().to_canonical());
                assert!(!client.secure);
            }
        }
    }
}

/// An `.ovpn`, from a provider's bundle or the operator. It is read
/// lossily, as `openvpn::config_refusal` reads the file.
pub fn openvpn_directives(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let verdict = openvpn_directives::refused_directive(&text);
    for line in text.lines() {
        let _ = openvpn_directives::tokens(line);
    }
    // A refusal names a line the file has.
    if let Err(why) = verdict {
        let n: usize = why
            .strip_prefix("line ")
            .and_then(|r| r.split_once(':'))
            .and_then(|(n, _)| n.parse().ok())
            .expect("a refusal opens with its line number");
        assert!(n >= 1 && n <= text.lines().count());
    }
}

/// A WireGuard `.conf`, from a provider or the operator.
pub fn wireguard_config(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(parsed) = wireguard_config::parse(text) else {
        return;
    };
    assert!(!parsed.addresses.is_empty());
    // What goes to `wg setconf` is the config's own lines, each as `lines`
    // gave it and ended with `\n`, never more. Split on `\n` alone, since
    // `lines` would take a last line's trailing `\r` for half a line end.
    let sent: Vec<&str> = parsed.wg_conf.split_terminator('\n').collect();
    assert!(parsed.wg_conf.is_empty() || parsed.wg_conf.ends_with('\n'));
    assert!(sent.len() <= text.lines().count());
    for line in sent {
        assert!(text.lines().any(|l| l == line));
    }
}

/// A datagram from the NAT-PMP gateway, or from whatever holds its address.
/// The first byte is the opcode of the request awaiting an answer, and the
/// rest is the datagram.
pub fn natpmp_response(data: &[u8]) {
    let Some((&opcode, datagram)) = data.split_first() else {
        return;
    };
    let answered = natpmp_wire::answers(datagram, opcode);
    let mapped = natpmp_wire::decode_response(datagram, opcode);
    let deleted = natpmp_wire::decode_delete(datagram, opcode);
    match &mapped {
        // A lease is what the datagram's own bytes grant, and never port 0
        // or no time at all.
        Ok(m) => {
            assert!(answered);
            assert!(m.port != 0 && m.lifetime_secs != 0);
            assert_eq!(datagram[4..8], m.epoch.to_be_bytes());
            assert_eq!(datagram[10..12], m.port.to_be_bytes());
            assert_eq!(datagram[12..16], m.lifetime_secs.to_be_bytes());
            assert!(deleted.is_err(), "a mapping acknowledged a delete");
        }
        // A refusal is an answer, to a mapping request and a delete alike.
        Err(PortForwardError::Gateway(code)) => {
            assert!(answered && *code != 0);
            assert!(matches!(&deleted, Err(PortForwardError::Gateway(c)) if c == code));
        }
        Err(PortForwardError::Parse(_)) => {}
    }
    // The client waits for exactly the datagrams its decoder then takes.
    assert_eq!(
        natpmp_wire::answers_delete(datagram, opcode),
        matches!(deleted, Ok(()) | Err(PortForwardError::Gateway(_)))
    );
}

/// A magnet's info dict, from whichever peer served its metadata. Read
/// wrongly as public, it puts a private torrent on the DHT.
pub fn magnet_info(data: &[u8]) {
    let answer = info_dict::info_is_private(data);
    let Some(body) = data.strip_prefix(b"d") else {
        assert_eq!(answer, None);
        return;
    };
    let with = |entry: &[u8]| info_dict::info_is_private(&[b"d", entry, body].concat());
    // One more `private` key: set, it makes any readable dict private; 0, it
    // changes nothing; and neither makes an unreadable dict readable.
    assert_eq!(with(b"7:privatei1e"), answer.map(|_| true));
    assert_eq!(with(b"7:privatei0e"), answer);
    // Inside another value, it is not the torrent's.
    assert_eq!(with(b"1:ad7:privatei1ee"), answer);
    if answer.is_some() {
        // Bytes past the dict, or a dict cut short, are not one dict.
        assert_eq!(info_dict::info_is_private(&[data, b"e"].concat()), None);
        assert_eq!(info_dict::info_is_private(&data[..data.len() - 1]), None);
    }
}
