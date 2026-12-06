//! The reading of a WireGuard `.conf`: what `wg setconf` takes, what
//! `wg-quick` would have done around it, and what the daemon refuses.
//!
//! A file of its own, needing nothing but `std` and the two probe
//! destinations its parent imports, because the fuzz targets in `fuzz/`
//! compile it as it is.

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use super::PROBE_DEST;
use super::PROBE_DEST_V6;

/// Whether the prefix `prefix` (`a.b.c.d[/len]` or `x:y::z[/len]`) holds
/// `addr`. A prefix that does not parse, or is of the other address
/// family, holds nothing.
pub(super) fn covers(prefix: &str, addr: IpAddr) -> bool {
    let (net, len) = match prefix.split_once('/') {
        Some((net, len)) => (net, len.parse::<u32>().ok()),
        None => (prefix, None),
    };
    let (bits, net, addr) = match (net.trim().parse::<IpAddr>(), addr) {
        (Ok(IpAddr::V4(net)), IpAddr::V4(addr)) => {
            (32, u128::from(u32::from(net)), u128::from(u32::from(addr)))
        }
        (Ok(IpAddr::V6(net)), IpAddr::V6(addr)) => (128, u128::from(net), u128::from(addr)),
        _ => return false,
    };
    let len = len.unwrap_or(bits);
    if len > bits {
        return false;
    }
    // The bits the prefix fixes are the top `len` of `bits`; a shift of
    // the whole width (`/0`) leaves nothing to differ.
    (net ^ addr).checked_shr(bits - len).unwrap_or(0) == 0
}

/// The first IPv4 `Address`, without its prefix length: the address the
/// bring-up waits for and the health monitor probes from.
pub(super) fn first_v4(addresses: &[String]) -> Option<Ipv4Addr> {
    addresses
        .iter()
        .find_map(|a| a.split('/').next().unwrap_or(a).trim().parse().ok())
}

/// The IPv6 `Address`es the health monitor probes from besides the IPv4
/// one, without their prefix lengths: those the kernel gives global
/// scope, which are the ones `ip -6 addr show scope global` lists
/// (`route::v6_sources`). That is every unicast address but loopback,
/// link-local (`fe80::/10`) and the deprecated site-local `fec0::/10`.
pub(super) fn probed_v6(addresses: &[String]) -> Vec<Ipv6Addr> {
    addresses
        .iter()
        .filter_map(|a| a.split('/').next().unwrap_or(a).trim().parse().ok())
        .filter(|a: &Ipv6Addr| {
            !a.is_unspecified()
                && !a.is_loopback()
                && !a.is_multicast()
                && !a.is_unicast_link_local()
                && a.segments()[0] & 0xffc0 != 0xfec0
        })
        .collect()
}

/// A WireGuard config split into what `wg` takes and what `wg-quick`
/// would have done around it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Parsed {
    pub(super) addresses: Vec<String>,
    pub(super) allowed_ips: Vec<String>,
    pub(super) mtu: Option<u32>,
    /// `false` for `Table = off`.
    pub(super) route: bool,
    /// Each `[Interface]` `DNS` line's value, as written. The link never
    /// applies it ([`Parsed::ignored`]); [`super::tunnel_holding`] and
    /// [`super::dns_servers`] read it.
    pub(super) dns: Vec<String>,
    /// `wg-quick`-only keys this path cannot honour and ignores.
    pub(super) ignored: Vec<String>,
    /// The config with every `wg-quick`-only line removed, for `wg setconf`.
    pub(super) wg_conf: String,
}

fn list(value: &str) -> impl Iterator<Item = String> + '_ {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Which section of the config a line is in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    /// Before the first section header.
    None,
    Interface,
    Peer,
}

/// The keys `wg setconf` reads in each section, lowercased. Anything
/// else it rejects by echoing the whole line, value included, on stderr.
const WG_INTERFACE_KEYS: &[&str] = &["privatekey", "listenport", "fwmark"];
const WG_PEER_KEYS: &[&str] = &[
    "publickey",
    "presharedkey",
    "allowedips",
    "endpoint",
    "persistentkeepalive",
];

/// How an error names the key on line `n`: by name where it reads as one
/// (letters only, no longer than any key `wg` knows), otherwise by line
/// number alone. A line such as `PrivateKey KCNt…=` splits on the key's
/// own padding, so what sits left of the `=` can be the secret itself.
fn named(key: &str, n: usize) -> String {
    if !key.is_empty() && key.len() <= 24 && key.bytes().all(|b| b.is_ascii_alphabetic()) {
        format!("line {n}: {key}")
    } else {
        format!("line {n}")
    }
}

/// Whether `value` is a key `wg` accepts: 44 characters of base64, the
/// last of them `=`, decoding to 32 bytes. Whitespace inside it is
/// ignored, as `wg` strips it. The 43rd character carries two bits past
/// the 32 bytes, and `wg`'s `key_from_base64` refuses a key where they
/// are not zero, so that character must be one of the sixteen whose low
/// two bits are clear.
fn is_wg_key(value: &str) -> bool {
    let key: Vec<u8> = value.bytes().filter(|&b| !is_wg_space(b.into())).collect();
    key.len() == 44
        && key[43] == b'='
        && key[..43]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && b"AEIMQUYcgkosw048".contains(&key[42])
}

/// Whether `wg` counts `c` as whitespace: C's `isspace` in the C locale,
/// which wireguard-tools' `config_read_line` uses. That is ASCII space,
/// `\t`, `\n`, `\v`, `\f` and `\r`, and nothing outside ASCII, so `wg`
/// reads `Private<U+00A0>Key` as a key it does not know. Rust's
/// `is_ascii_whitespace` leaves out `\v`, and `char::is_whitespace` takes
/// in Unicode spaces `wg` keeps.
fn is_wg_space(c: char) -> bool {
    c.is_ascii_whitespace() || c == '\x0b'
}

/// `s` with every whitespace character removed, as wireguard-tools'
/// `config_read_line` removes it from a line before reading it.
fn squeezed(s: &str) -> String {
    s.chars().filter(|&c| !is_wg_space(c)).collect()
}

/// Split a config the way `wg-quick`'s `parse_options` does: `#` starts a
/// comment, keys match case-insensitively, and the `wg-quick` keys are
/// taken only inside `[Interface]`. Section headers and key names match
/// with all whitespace removed, as `wg` matches them, so `[ Peer ]` and
/// `Private Key` are read as `[Peer]` and `PrivateKey`.
///
/// What is left for `wg setconf` is checked here too, because `wg`
/// reports a line it cannot read by echoing it on stderr, private key
/// and all. A `PrivateKey` or `PresharedKey` that is not a key, a key
/// `wg` does not read, a line outside any section and a line that is not
/// `Key = value` are each refused with an error that names the line and
/// the key, never the value.
pub(super) fn parse(text: &str) -> Result<Parsed, String> {
    let mut p = Parsed {
        route: true,
        ..Parsed::default()
    };
    let mut section = Section::None;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let stripped = line.split('#').next().unwrap_or_default();
        if stripped.chars().all(is_wg_space) {
            p.wg_conf.push_str(line);
            p.wg_conf.push('\n');
            continue;
        }
        let Some((key, value)) = stripped.split_once('=') else {
            section = match squeezed(stripped).to_ascii_lowercase().as_str() {
                "[interface]" => Section::Interface,
                "[peer]" => Section::Peer,
                _ => {
                    return Err(format!(
                        "line {n} is neither [Interface], [Peer] nor `Key = value`; \
                         its text is not shown, as it may hold a key"
                    ));
                }
            };
            p.wg_conf.push_str(line);
            p.wg_conf.push('\n');
            continue;
        };
        // `wg` reads `Private Key` as `PrivateKey`, so inner whitespace
        // goes before the key is matched. The value loses only the
        // whitespace `wg` strips, so a Unicode space around a key is
        // refused here rather than echoed by `wg setconf`.
        let (key, value) = (squeezed(key), value.trim_matches(is_wg_space));
        let key = key.as_str();
        let lower = key.to_ascii_lowercase();
        let known = match section {
            Section::None => {
                return Err(format!(
                    "{} comes before any [Interface] or [Peer] section",
                    named(key, n),
                ));
            }
            Section::Interface => WG_INTERFACE_KEYS,
            Section::Peer => WG_PEER_KEYS,
        };
        if matches!(lower.as_str(), "privatekey" | "presharedkey") && !is_wg_key(value) {
            return Err(format!(
                "{} is not a WireGuard key: it must be 44 characters of base64 \
                 encoding 32 bytes, with no quotes or other text around it; its value \
                 is not shown",
                named(key, n),
            ));
        }
        if section == Section::Peer && lower == "allowedips" {
            p.allowed_ips.extend(list(value));
        } else if section == Section::Interface {
            match lower.as_str() {
                "address" => {
                    p.addresses.extend(list(value));
                    continue;
                }
                "mtu" => {
                    p.mtu = Some(
                        value
                            .parse()
                            .map_err(|_| format!("MTU = {value:?} is not a number"))?,
                    );
                    continue;
                }
                "table" => {
                    match value.to_ascii_lowercase().as_str() {
                        "off" => p.route = false,
                        "auto" => p.route = true,
                        _ => {
                            return Err(format!(
                                "Table = {value:?} is not supported: the daemon raises the \
                                 link itself and routes it by source address; use auto or \
                                 off"
                            ));
                        }
                    }
                    continue;
                }
                "dns" | "saveconfig" => {
                    if lower == "dns" {
                        p.dns.push(value.to_string());
                    }
                    p.ignored.push(key.to_string());
                    continue;
                }
                "preup" | "postup" | "predown" | "postdown" => {
                    return Err(format!(
                        "{key} hooks are not run: the daemon raises the link itself with \
                         `ip` and `wg`; remove them, or raise the link as root before \
                         the daemon starts"
                    ));
                }
                _ => {}
            }
        }
        if !known.contains(&lower.as_str()) {
            return Err(format!(
                "{} is not a key `wg` reads in this section, so `wg setconf` would \
                 refuse it; its value is not shown",
                named(key, n),
            ));
        }
        p.wg_conf.push_str(line);
        p.wg_conf.push('\n');
    }
    if p.addresses.is_empty() {
        return Err("the config names no Address for the link".to_string());
    }
    // The health monitor checks the tunnel by asking where a packet from
    // its address to `PROBE_DEST` would go. The daemon routes only
    // `AllowedIPs` through the tunnel, so with a split `AllowedIPs` that
    // does not hold `PROBE_DEST` the answer is the main table, and the
    // profile would be fenced on its first poll. Refused here, before
    // anything is created. Only with an IPv4 address: the probe asks from
    // one, and a link without one never finishes coming up.
    if p.route
        && first_v4(&p.addresses).is_some()
        && !p
            .allowed_ips
            .iter()
            .any(|a| covers(a, IpAddr::V4(PROBE_DEST)))
    {
        return Err(format!(
            "AllowedIPs = {} does not cover {PROBE_DEST}: the daemon routes only AllowedIPs \
             through the tunnel, and the health monitor checks the tunnel by asking where a \
             packet from its address to {PROBE_DEST} would go, so this profile would be \
             fenced as route_mismatch on its first poll. Route the full IPv4 range \
             (AllowedIPs = 0.0.0.0/0, plus ::/0 for IPv6)",
            p.allowed_ips.join(", "),
        ));
    }
    // The monitor asks the same of each global IPv6 address, toward
    // `PROBE_DEST_V6`: a session listens on the device and so sends from
    // each of them. An IPv6 address whose `AllowedIPs` route no IPv6 to
    // the internet is routed by the main table, and fenced the same way.
    // Beside an IPv4 address only, as the monitor asks it.
    if p.route
        && first_v4(&p.addresses).is_some()
        && !p
            .allowed_ips
            .iter()
            .any(|a| covers(a, IpAddr::V6(PROBE_DEST_V6)))
    {
        if let Some(src) = probed_v6(&p.addresses).first() {
            return Err(format!(
                "AllowedIPs = {} does not cover {PROBE_DEST_V6}: the health monitor also \
                 asks where a packet from each IPv6 Address to {PROBE_DEST_V6} would go, \
                 and the daemon routes only AllowedIPs through the tunnel, so with Address \
                 {src} this profile would be fenced as route_mismatch on its first poll. \
                 Route the full IPv6 range (add ::/0 to AllowedIPs), or remove the IPv6 \
                 Address",
                p.allowed_ips.join(", "),
            ));
        }
    }
    Ok(p)
}
