//! VPN management — real implementations of `torrentd_engine::VpnManager`.
//!
//! For interface IP discovery we shell out to `ip -4 -o addr show dev
//! <iface>` rather than pulling in `rtnetlink` and its considerable
//! transitive dependency footprint. The same `VpnManager` trait can host
//! a netlink-based implementation later without changing any caller.
//!
//! Every host tool this subsystem runs goes through [`exec::run`]: one
//! timeout, one locale, one rule for interface names, and the one place
//! `CAP_NET_ADMIN` is handed to a child ([`caps`]). What the host must provide
//! is checked before any profile comes up ([`preflight`]).

pub mod caps;
pub(crate) mod exec;
mod ip_lookup;
pub mod killswitch;
mod natpmp;
mod openvpn;
pub mod preflight;
pub mod route;
mod shared_exit;
pub mod tracker_dns;
mod wireguard;

use std::path::Path;
use std::sync::Arc;

pub use ip_lookup::first_ipv4;
pub use ip_lookup::link_exists;
pub use ip_lookup::link_standing;
pub use ip_lookup::probe_ipv4;
pub use ip_lookup::AddrProbeUnavailable;
pub use natpmp::NatpmpForwarder;
pub use openvpn::config_refusal as openvpn_config_refusal;
pub use openvpn::session as openvpn_session;
pub use openvpn::OpenvpnManager;
pub use openvpn::Released as ReleasedOpenvpn;
pub use openvpn::Session as OpenvpnSession;
pub use openvpn::SessionProbeUnavailable;
pub use shared_exit::warn_if_exits_are_shared;
use torrentd_engine::VpnManager;
use torrentd_engine::VpnType;
pub use wireguard::dns_servers as wireguard_dns_servers;
pub use wireguard::latest_handshake_age as wireguard_handshake_age;
pub use wireguard::release_recorded as release_recorded_wireguard;
pub use wireguard::sweep_raised_records;
pub use wireguard::transfer as wireguard_transfer;
pub use wireguard::tunnel_holding as wireguard_tunnel_holding;
pub use wireguard::ProbeUnavailable as HandshakeProbeUnavailable;
pub use wireguard::Released as ReleasedWireguard;
pub use wireguard::Transfer as WireguardTransfer;
pub use wireguard::WireguardManager;

/// Build the matching real implementation for a `VpnType`.
///
/// `run_dir` is where a manager may keep the small amount of state it needs to
/// find again in a *later* process: OpenVPN's pid file, and WireGuard's record
/// of the interfaces this boot raised. It has to be passed in rather than
/// derived: tearing a tunnel down builds a fresh manager, so anything held in
/// memory by the one that brought the tunnel up is gone by then — which is
/// also why the WireGuard record is a file and not a field.
pub fn for_type(t: VpnType, run_dir: &Path) -> Arc<dyn VpnManager> {
    match t {
        VpnType::Wireguard => Arc::new(WireguardManager::new(run_dir.to_path_buf())),
        VpnType::Openvpn => Arc::new(OpenvpnManager::new(run_dir.to_path_buf())),
    }
}
