//! `ProfileConfig` — operator-supplied (TOML): the `[[profile]]` shape, its
//! on-disk form, and the accessors the daemon reads it through.

use std::path::PathBuf;

use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::Serializer;

use super::ProfileId;
use crate::port_forward::PortForwardMode;
use crate::port_forward::PortMapRequest;
use crate::vpn::VpnTunnel;
use crate::vpn::VpnType;

/// How a profile reaches the network.
///
/// Written out in every profile, never inferred. The daemon used to decide
/// this by counting tables: no `[[slot]]` meant one session on the host's own
/// interfaces with DHT enabled, which is the least private posture it has, and
/// it was what an operator got by writing nothing at all. A posture with these
/// consequences is one the config has to state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileNetwork {
    /// Binds the host's own interfaces. Peers and trackers see the host's
    /// address; nothing is hidden. Appropriate for public trackers and DHT
    /// content, and for nothing that must not be traced to this machine.
    Host {
        /// e.g. `"0.0.0.0:6881,[::]:6881"`.
        listen_interfaces: String,
        /// Off unless written. DHT is a public, global announcement of what
        /// this host holds, so an operator who wants it says so.
        dht: bool,
    },
    /// Binds a VPN tunnel. Every socket in the profile is source-bound to the
    /// tunnel address, and DHT, PEX and LSD are disabled unconditionally —
    /// there is no key here that can turn them on.
    Vpn {
        vpn_type: VpnType,
        /// Path to the WireGuard/OpenVPN profile for the tunnel.
        vpn_config: PathBuf,
        vpn_interface: String,
        /// Listening port. Required for `port_forward = "static"`. Under
        /// `natpmp` it is present exactly when `port_forward_mapping` is
        /// `"listen_port"`, and is then the port asked for and bound;
        /// without it the gateway assigns one at runtime (Proton's form).
        listen_port: Option<u16>,
        /// How this profile's listening port is chosen (default: static).
        port_forward: PortForwardMode,
        /// NAT-PMP gateway to negotiate against. Defaults to `10.2.0.1`, the
        /// ProtonVPN WireGuard gateway.
        port_forward_gateway: Option<String>,
        /// Which resolver this profile's tracker hostnames are looked up
        /// through (default: the host's).
        tracker_dns: TrackerDns,
    },
}

/// Where a vpn profile's tracker hostnames are resolved.
///
/// libtorrent resolves a hostname with libc, through the process's one
/// `/etc/resolv.conf`, so whichever tunnel a session sends from, the
/// question of which trackers it uses goes to the host's resolver and on to
/// that resolver's upstream. `Tunnel` takes the lookup away from libc: the
/// daemon puts a SOCKS5 proxy for the profile's tracker connections on the
/// tunnel address, which resolves each tracker's name by asking `servers`
/// from that address, through that tunnel, and connects from there too.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum TrackerDns {
    /// The host's resolver, as libc reads it.
    #[default]
    Host,
    /// Resolvers reached through the profile's own tunnel. Empty means the
    /// WireGuard config's `[Interface]` `DNS =` lines, read when the tunnel
    /// comes up; an OpenVPN profile, whose resolver is pushed at runtime,
    /// must name them.
    Tunnel { servers: Vec<std::net::IpAddr> },
}

/// `port_forward_mapping` as written: which request a natpmp profile sends.
///
/// Held in `ProfileNetwork::Vpn` as whether a natpmp profile has a
/// `listen_port`, which each value requires or refuses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PortForwardMapping {
    /// Proton's form: external 1, internal 0, and the gateway picks the port.
    Proton,
    /// RFC 6886: `listen_port` as both the internal and the external port.
    ListenPort,
}

/// `tracker_dns` as written.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum TrackerDnsMode {
    Host,
    Tunnel,
}

/// What a profile's session calls itself to peers and trackers.
///
/// Exactly one of two things, and a vpn profile states which. A profile does
/// not need an identity of its own to be kept apart from another: the tunnel,
/// the listen port, the stores and the tracker binding do that. An identity
/// that is unique to one account is, on the contrary, what lets a tracker tell
/// that account's client from every other one running the same software, so
/// nothing here asks two profiles to differ.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientIdentity {
    /// The labels of what actually runs: the peer-id prefix and user agent of
    /// the libtorrent this daemon is built on, which a session that overrides
    /// neither announces (`-LT20E0-` and `libtorrent/2.0.14.0` for 2.0.14).
    Honest,
    /// Another client's labels: `peer_fingerprint`, the eight-character
    /// peer-id prefix, handed to libtorrent verbatim, and `user_agent`, sent
    /// as the HTTP user agent and the extension handshake's client version.
    ///
    /// Only the labels change. Everything else a peer or tracker can observe —
    /// the extensions offered, the request pipeline, the choker, the announce
    /// parameters — stays libtorrent's, and some trackers prohibit a client
    /// that reports itself as another.
    Custom {
        peer_fingerprint: String,
        user_agent: String,
    },
}

impl ClientIdentity {
    /// The peer-id prefix a custom identity sets; `None` under the honest
    /// one, which leaves libtorrent's in place.
    pub fn peer_fingerprint(&self) -> Option<&str> {
        match self {
            ClientIdentity::Honest => None,
            ClientIdentity::Custom {
                peer_fingerprint, ..
            } => Some(peer_fingerprint),
        }
    }

    /// The user agent a custom identity sets; `None` under the honest one.
    pub fn user_agent(&self) -> Option<&str> {
        match self {
            ClientIdentity::Honest => None,
            ClientIdentity::Custom { user_agent, .. } => Some(user_agent),
        }
    }

    /// `"honest"` or `"custom"`, as the `identity` key spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            ClientIdentity::Honest => "honest",
            ClientIdentity::Custom { .. } => "custom",
        }
    }
}

/// `identity` as written.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum IdentityKind {
    Honest,
    Custom,
}

/// Per-profile configuration, mirroring one `[[profile]]` table.
///
/// Uniqueness and cross-field rules are enforced by
/// [`ProfileConfig::validate_set`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileConfig {
    pub id: ProfileId,
    pub network: ProfileNetwork,
    /// What the session calls itself. A vpn profile must write `identity`;
    /// a host profile that does not is [`ClientIdentity::Honest`], which is
    /// what an unconfigured libtorrent session announces anyway.
    pub identity: ClientIdentity,
    /// Overrides the top-level directory, which is otherwise partitioned by
    /// profile id.
    pub resume_dir: Option<PathBuf>,
    pub torrent_dir: Option<PathBuf>,
    pub allowed_tracker_domains: Vec<String>,
    /// The account binding: announce-URL prefixes, each carrying this
    /// account's passkey, that every tracker the profile announces to must
    /// fall under, beside being on `allowed_tracker_domains`. Empty unless
    /// written; required on two profiles whose domain lists overlap, since
    /// the host alone cannot tell two accounts on one tracker apart.
    ///
    /// Each entry holds a passkey, so it is never reported by the API nor
    /// named in an error: refusals cite the entry's index.
    pub allowed_tracker_urls: Vec<String>,
    /// Per-profile upload cap in bytes/sec, overriding the daemon-wide key.
    ///
    /// `Option`, not a plain `u32`, because `0` means *unlimited* — the
    /// top-level key's own comment says so — and a plain `u32` made it mean
    /// "unset" as well. A profile writing `upload_rate_limit = 0` to say "this
    /// account is uncapped" was silently given the daemon-wide cap at boot and
    /// again on every reload, with nothing logged and nothing in
    /// `diff_profiles` to report it, because the two values compare equal.
    /// Both shipped samples use exactly that line as the illustration of the
    /// override.
    pub upload_rate_limit: Option<u32>,
    /// Whether this profile may download, and where to. `None` unless the
    /// profile writes `download_dir`: without it the daemon only seeds.
    pub downloads: Option<DownloadConfig>,
}

/// What a profile that may download states about it, all restart-only.
///
/// Three flat `[[profile]]` keys rather than a table of their own, beside
/// `resume_dir` and `upload_rate_limit`. Only `download_dir` turns downloads
/// on; the other two are refused without it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownloadConfig {
    /// `download_dir`: the one directory this profile's downloads are
    /// written in. The operator marks it, and the daemon writes nothing to it
    /// while the mark is missing.
    pub dir: PathBuf,
    /// `download_rate_limit`, in bytes/sec. `0` and `None` are both
    /// unlimited: there is no daemon-wide key for a profile to inherit.
    pub rate_limit: Option<u32>,
    /// `download_free_space_reserve`, in bytes: how much of the directory's
    /// filesystem downloads leave free. `0` turns the check off.
    pub free_space_reserve: u64,
}

impl DownloadConfig {
    /// The reserve of a profile that states none: 5 GiB.
    pub const DEFAULT_FREE_SPACE_RESERVE: u64 = 5 << 30;
}

/// Which posture a `[[profile]]` declares.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum NetworkKind {
    Host,
    Vpn,
}

/// The flat shape a `[[profile]]` table actually has on disk.
///
/// `ProfileConfig` holds a `ProfileNetwork` enum, whose variants have
/// different keys; serde cannot express that *and* keep
/// `deny_unknown_fields`, because `flatten` disables it. Since "unknown keys
/// are a fatal startup error" is a property this config is supposed to have —
/// and `[[profile]]` is the table where a silently-ignored typo does the most
/// damage — the flat shape is parsed strictly and then converted.
///
/// The conversion also rejects keys that belong to the *other* posture, which
/// flattening could not have caught at all: a `vpn_interface` on a host
/// profile is not an unknown key, it is a key that will never be read.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    id: ProfileId,
    network: NetworkKind,

    // host
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listen_interfaces: Option<String>,
    /// `Option`, not `bool`, so the vpn arm can reject it **on presence**.
    ///
    /// As a `#[serde(default)] bool` it was indistinguishable from absent when
    /// written `dht = false`, so that spelling was silently accepted on a vpn
    /// profile — alone among the wrong-posture keys, every one of which is an
    /// `Option` rejected on presence. It reads to an operator as a setting
    /// that took.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dht: Option<bool>,

    // vpn
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vpn_type: Option<VpnType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vpn_config: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vpn_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port_forward: Option<PortForwardMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port_forward_gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port_forward_mapping: Option<PortForwardMapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tracker_dns: Option<TrackerDnsMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tracker_dns_servers: Option<Vec<std::net::IpAddr>>,

    // either
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<IdentityKind>,
    // identity = "custom"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer_fingerprint: Option<String>,
    /// The key `peer_fingerprint` replaced, parsed only so that it can be
    /// refused by name.
    ///
    /// It documented its value as sixteen hex characters, and nothing decoded
    /// them: the string reached libtorrent as sixteen ASCII characters, not
    /// the eight bytes it spelled. Left to `deny_unknown_fields` it would be
    /// refused as an unknown field with no word of what replaced it; accepted
    /// under either meaning it would change what a tracker sees without the
    /// operator changing anything.
    #[serde(default, skip_serializing)]
    peer_fingerprint_hex: Option<serde::de::IgnoredAny>,
    // identity = "custom"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_agent: Option<String>,
    // either
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resume_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    torrent_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_tracker_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_tracker_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upload_rate_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    download_dir: Option<PathBuf>,
    // download_dir
    #[serde(default, skip_serializing_if = "Option::is_none")]
    download_rate_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    download_free_space_reserve: Option<u64>,
}

impl RawProfile {
    /// Reject a key that belongs to the posture this profile is not.
    fn reject(&self, id: &ProfileId, present: bool, key: &str, wanted: &str) -> Result<(), String> {
        if present {
            return Err(format!(
                "profile {:?} declares network = \"{}\" but sets {key}, which only applies to \
                 network = \"{wanted}\"",
                id.as_str(),
                match self.network {
                    NetworkKind::Host => "host",
                    NetworkKind::Vpn => "vpn",
                },
            ));
        }
        Ok(())
    }
}

impl TryFrom<RawProfile> for ProfileConfig {
    type Error = String;

    fn try_from(r: RawProfile) -> Result<Self, Self::Error> {
        let id = r.id.clone();
        if r.peer_fingerprint_hex.is_some() {
            return Err(format!(
                "profile {:?} sets peer_fingerprint_hex, which is no longer read. Write \
                 identity = \"honest\", or identity = \"custom\" with the eight-character \
                 peer-id prefix itself as peer_fingerprint (for example \
                 peer_fingerprint = \"-qB5310-\") beside a user_agent. \
                 The old key's sixteen hex characters were passed to libtorrent undecoded, so \
                 the prefix a tracker saw was never the eight bytes they spelled",
                id.as_str(),
            ));
        }
        let network = match r.network {
            NetworkKind::Host => {
                r.reject(&id, r.vpn_type.is_some(), "vpn_type", "vpn")?;
                r.reject(&id, r.vpn_config.is_some(), "vpn_config", "vpn")?;
                r.reject(&id, r.vpn_interface.is_some(), "vpn_interface", "vpn")?;
                r.reject(&id, r.listen_port.is_some(), "listen_port", "vpn")?;
                r.reject(&id, r.port_forward.is_some(), "port_forward", "vpn")?;
                r.reject(
                    &id,
                    r.port_forward_gateway.is_some(),
                    "port_forward_gateway",
                    "vpn",
                )?;
                r.reject(
                    &id,
                    r.port_forward_mapping.is_some(),
                    "port_forward_mapping",
                    "vpn",
                )?;
                r.reject(&id, r.tracker_dns.is_some(), "tracker_dns", "vpn")?;
                r.reject(
                    &id,
                    r.tracker_dns_servers.is_some(),
                    "tracker_dns_servers",
                    "vpn",
                )?;
                ProfileNetwork::Host {
                    listen_interfaces: r.listen_interfaces.clone().ok_or_else(|| {
                        format!(
                            "profile {:?} declares network = \"host\" and must set \
                             listen_interfaces",
                            id.as_str()
                        )
                    })?,
                    dht: r.dht.unwrap_or(false),
                }
            }
            NetworkKind::Vpn => {
                r.reject(
                    &id,
                    r.listen_interfaces.is_some(),
                    "listen_interfaces",
                    "host",
                )?;
                r.reject(&id, r.dht.is_some(), "dht", "host")?;
                let missing = |key: &str| {
                    format!(
                        "profile {:?} declares network = \"vpn\" and must set {key}",
                        id.as_str()
                    )
                };
                Self::check_port_forward_mapping(&id, &r)?;
                let vpn_type = r.vpn_type.ok_or_else(|| missing("vpn_type"))?;
                let tracker_dns = Self::read_tracker_dns(&id, vpn_type, &r)?;
                ProfileNetwork::Vpn {
                    vpn_type,
                    vpn_config: r.vpn_config.clone().ok_or_else(|| missing("vpn_config"))?,
                    vpn_interface: r
                        .vpn_interface
                        .clone()
                        .ok_or_else(|| missing("vpn_interface"))?,
                    listen_port: r.listen_port,
                    port_forward: r.port_forward.unwrap_or_default(),
                    port_forward_gateway: r.port_forward_gateway.clone(),
                    tracker_dns,
                }
            }
        };
        let identity = Self::read_identity(&id, &r)?;
        let downloads = Self::read_downloads(&id, &r)?;
        Ok(ProfileConfig {
            id,
            network,
            identity,
            resume_dir: r.resume_dir,
            torrent_dir: r.torrent_dir,
            allowed_tracker_domains: r.allowed_tracker_domains,
            allowed_tracker_urls: r.allowed_tracker_urls,
            upload_rate_limit: r.upload_rate_limit,
            downloads,
        })
    }
}

impl ProfileConfig {
    /// `download_dir` and the two keys that qualify it, read together. The
    /// two are refused without it rather than ignored: on their own they read
    /// as a profile that downloads, and it would not.
    fn read_downloads(id: &ProfileId, r: &RawProfile) -> Result<Option<DownloadConfig>, String> {
        let Some(dir) = r.download_dir.clone() else {
            for (key, set) in [
                ("download_rate_limit", r.download_rate_limit.is_some()),
                (
                    "download_free_space_reserve",
                    r.download_free_space_reserve.is_some(),
                ),
            ] {
                if set {
                    return Err(format!(
                        "profile {:?} sets {key} without download_dir. A profile downloads only \
                         where it names a download_dir, so {key} would change nothing: set \
                         download_dir, or delete {key}",
                        id.as_str(),
                    ));
                }
            }
            return Ok(None);
        };
        Ok(Some(DownloadConfig {
            dir,
            rate_limit: r.download_rate_limit,
            free_space_reserve: r
                .download_free_space_reserve
                .unwrap_or(DownloadConfig::DEFAULT_FREE_SPACE_RESERVE),
        }))
    }

    /// `identity`, `peer_fingerprint` and `user_agent`, read together.
    ///
    /// A vpn profile must write `identity`: which client a tracker account
    /// reports is the operator's choice, and some trackers prohibit one of
    /// the two. A host profile that writes none is honest. `peer_fingerprint`
    /// and `user_agent` are read only under `identity = "custom"`, which needs
    /// both, and are refused anywhere else rather than ignored; written with
    /// no `identity`, they are the keys an earlier release read on their own,
    /// and the refusal names what replaced them.
    fn read_identity(id: &ProfileId, r: &RawProfile) -> Result<ClientIdentity, String> {
        let id = id.as_str();
        let labels = match (&r.peer_fingerprint, &r.user_agent) {
            (Some(_), _) => Some("peer_fingerprint"),
            (None, Some(_)) => Some("user_agent"),
            (None, None) => None,
        };
        match r.identity {
            None => {
                if let Some(key) = labels {
                    return Err(format!(
                        "profile {id:?} sets {key} without identity. The two keys are read \
                         only beside identity = \"custom\", which replaced setting them on \
                         their own: write identity = \"custom\" with both peer_fingerprint and \
                         user_agent, or identity = \"honest\" and delete them to announce the \
                         libtorrent this daemon runs on"
                    ));
                }
                match r.network {
                    NetworkKind::Host => Ok(ClientIdentity::Honest),
                    NetworkKind::Vpn => Err(format!(
                        "profile {id:?} declares network = \"vpn\" and must set identity: \
                         \"honest\" announces the libtorrent this daemon runs on, and \
                         \"custom\" announces the peer_fingerprint and user_agent written \
                         beside it, which changes those labels and nothing else a tracker \
                         can observe. Some trackers prohibit a custom identity; check the \
                         tracker's rules before choosing one"
                    )),
                }
            }
            Some(IdentityKind::Honest) => match labels {
                Some(key) => Err(format!(
                    "profile {id:?} sets identity = \"honest\" and {key}, which only applies \
                     to identity = \"custom\""
                )),
                None => Ok(ClientIdentity::Honest),
            },
            Some(IdentityKind::Custom) => {
                let missing = |key: &str| {
                    format!(
                        "profile {id:?} sets identity = \"custom\" and must set {key}: a custom \
                         identity is a peer_fingerprint and a user_agent, such as \
                         peer_fingerprint = \"-qB5310-\" with user_agent = \"qBittorrent/5.3.1\""
                    )
                };
                Ok(ClientIdentity::Custom {
                    peer_fingerprint: r
                        .peer_fingerprint
                        .clone()
                        .ok_or_else(|| missing("peer_fingerprint"))?,
                    user_agent: r.user_agent.clone().ok_or_else(|| missing("user_agent"))?,
                })
            }
        }
    }

    /// `port_forward_mapping` and `listen_port`, read together on a vpn
    /// profile.
    ///
    /// Proton's request names no port, so a `listen_port` beside it is a
    /// value nothing reads: refused, like every other key that would be
    /// accepted and ignored, rather than taken as a wish for the standard
    /// request, which Proton's gateway is not known to honour.
    fn check_port_forward_mapping(id: &ProfileId, r: &RawProfile) -> Result<(), String> {
        let id = id.as_str();
        let natpmp = r.port_forward == Some(PortForwardMode::Natpmp);
        match (natpmp, r.port_forward_mapping, r.listen_port) {
            (false, Some(_), _) => Err(format!(
                "profile {id:?} sets port_forward_mapping, which only applies to \
                 port_forward = \"natpmp\""
            )),
            (true, Some(PortForwardMapping::ListenPort), None | Some(0)) => Err(format!(
                "profile {id:?} sets port_forward_mapping = \"listen_port\" and must set a \
                 listen_port other than 0: it is the port the gateway is asked to forward to"
            )),
            (true, None | Some(PortForwardMapping::Proton), Some(_)) => Err(format!(
                "profile {id:?} sets port_forward = \"natpmp\" and listen_port. Proton's \
                 gateway assigns the port at runtime and the daemon renews its lease, so nothing \
                 binds the configured one; read the negotiated port from GET /v1/profiles/{id} \
                 instead. For a standard RFC 6886 gateway, set port_forward_mapping = \"listen_port\"."
            )),
            _ => Ok(()),
        }
    }

    /// A vpn profile's `tracker_dns` and `tracker_dns_servers`, read
    /// together: the servers only mean anything with `tracker_dns =
    /// "tunnel"`, and each one is a resolver the tunnel reaches.
    fn read_tracker_dns(
        id: &ProfileId,
        vpn_type: VpnType,
        r: &RawProfile,
    ) -> Result<TrackerDns, String> {
        let id = id.as_str();
        match (r.tracker_dns, &r.tracker_dns_servers) {
            (None | Some(TrackerDnsMode::Host), None) => Ok(TrackerDns::Host),
            (None | Some(TrackerDnsMode::Host), Some(_)) => Err(format!(
                "profile {id:?} sets tracker_dns_servers without tracker_dns = \"tunnel\"; \
                 the servers are only asked when the lookups go through the tunnel"
            )),
            (Some(TrackerDnsMode::Tunnel), servers) => {
                let servers = servers.clone().unwrap_or_default();
                if let Some(bad) = servers
                    .iter()
                    .find(|s| s.is_unspecified() || s.is_loopback() || s.is_multicast())
                {
                    return Err(format!(
                        "profile {id:?}: tracker_dns_servers names {bad}, which no tunnel \
                         reaches; name the provider's resolver inside the tunnel"
                    ));
                }
                if servers.is_empty() && vpn_type == VpnType::Openvpn {
                    return Err(format!(
                        "profile {id:?} sets tracker_dns = \"tunnel\" on an OpenVPN tunnel \
                         without tracker_dns_servers; OpenVPN's server pushes its resolver \
                         at runtime, so name it here"
                    ));
                }
                Ok(TrackerDns::Tunnel { servers })
            }
        }
    }

    /// The flat TOML shape this profile deserialized from.
    ///
    /// Private, and reachable only through `Serialize` below. It shipped as a
    /// public `From<&ProfileConfig> for RawProfile` with no caller at all:
    /// `/v1/profiles` builds its own wire structs, and nothing serializes a
    /// `Config`. A public conversion direction nobody exercises is how a
    /// serializer and a deserializer stop agreeing without anything saying so.
    fn to_raw(&self) -> RawProfile {
        let c = self;
        let mut raw = RawProfile {
            id: c.id.clone(),
            network: NetworkKind::Host,
            listen_interfaces: None,
            dht: None,
            vpn_type: None,
            vpn_config: None,
            vpn_interface: None,
            listen_port: None,
            port_forward: None,
            port_forward_gateway: None,
            port_forward_mapping: None,
            tracker_dns: None,
            tracker_dns_servers: None,
            identity: Some(match c.identity {
                ClientIdentity::Honest => IdentityKind::Honest,
                ClientIdentity::Custom { .. } => IdentityKind::Custom,
            }),
            peer_fingerprint: c.identity.peer_fingerprint().map(str::to_owned),
            peer_fingerprint_hex: None,
            user_agent: c.identity.user_agent().map(str::to_owned),
            resume_dir: c.resume_dir.clone(),
            torrent_dir: c.torrent_dir.clone(),
            allowed_tracker_domains: c.allowed_tracker_domains.clone(),
            allowed_tracker_urls: c.allowed_tracker_urls.clone(),
            upload_rate_limit: c.upload_rate_limit,
            download_dir: c.downloads.as_ref().map(|d| d.dir.clone()),
            download_rate_limit: c.downloads.as_ref().and_then(|d| d.rate_limit),
            download_free_space_reserve: c.downloads.as_ref().map(|d| d.free_space_reserve),
        };
        match &c.network {
            ProfileNetwork::Host {
                listen_interfaces,
                dht,
            } => {
                raw.listen_interfaces = Some(listen_interfaces.clone());
                raw.dht = Some(*dht);
            }
            ProfileNetwork::Vpn {
                vpn_type,
                vpn_config,
                vpn_interface,
                listen_port,
                port_forward,
                port_forward_gateway,
                tracker_dns,
            } => {
                raw.network = NetworkKind::Vpn;
                if let TrackerDns::Tunnel { servers } = tracker_dns {
                    raw.tracker_dns = Some(TrackerDnsMode::Tunnel);
                    raw.tracker_dns_servers = (!servers.is_empty()).then(|| servers.clone());
                }
                raw.vpn_type = Some(*vpn_type);
                raw.vpn_config = Some(vpn_config.clone());
                raw.vpn_interface = Some(vpn_interface.clone());
                raw.listen_port = *listen_port;
                raw.port_forward = Some(*port_forward);
                raw.port_forward_gateway = port_forward_gateway.clone();
                if *port_forward == PortForwardMode::Natpmp && listen_port.is_some() {
                    raw.port_forward_mapping = Some(PortForwardMapping::ListenPort);
                }
            }
        }
        raw
    }
}

impl<'de> Deserialize<'de> for ProfileConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = RawProfile::deserialize(d)?;
        ProfileConfig::try_from(raw).map_err(serde::de::Error::custom)
    }
}

impl Serialize for ProfileConfig {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.to_raw().serialize(s)
    }
}

impl ProfileConfig {
    /// The NAT-PMP gateway for this profile, defaulting to ProtonVPN's
    /// WireGuard gateway. Only meaningful for a VPN profile in natpmp mode.
    pub const DEFAULT_NATPMP_GATEWAY: &'static str = "10.2.0.1";

    /// The largest `upload_rate_limit` a profile may state, in bytes/sec.
    ///
    /// Not a policy about bandwidth — a profile may legally exceed the
    /// top-level `upload_rate_limit`, which is a default rather than a cap —
    /// but the point past which the number stops meaning what it says.
    /// Settings reach libtorrent's `settings_pack` through a
    /// `static_cast<int>`, so a value above `i32::MAX` arrives as a *negative*
    /// rate limit: the profile is configured for 3 GB/s and seeds at whatever
    /// libtorrent makes of a negative cap. Refused at validation, where the
    /// operator can still read what they typed.
    pub const MAX_UPLOAD_RATE_LIMIT: u32 = i32::MAX as u32;

    /// The largest `download_rate_limit` a profile may state, in bytes/sec:
    /// the bound of [`ProfileConfig::MAX_UPLOAD_RATE_LIMIT`], for its reason.
    pub const MAX_DOWNLOAD_RATE_LIMIT: u32 = i32::MAX as u32;

    /// The only directory a WireGuard `vpn_config` may live in.
    ///
    /// `wg-quick`'s own default: `wg-quick up <iface>` and `wg-quick@<iface>`
    /// read `/etc/wireguard/<iface>.conf`, which is how root raises a link
    /// before the daemon starts for the daemon to adopt. The daemon never runs
    /// `wg-quick` itself; pinning the profile's config to this one path keeps
    /// it the same file root raises that interface from.
    pub const WG_CONFIG_DIR: &'static str = "/etc/wireguard";

    /// Whether this profile's traffic leaves through a tunnel.
    ///
    /// This is what the discovery guards branch on. It replaces branching on
    /// whether the profile happened to be *named* `default`, which a config
    /// could satisfy by accident.
    pub fn is_vpn(&self) -> bool {
        matches!(self.network, ProfileNetwork::Vpn { .. })
    }

    /// Whether DHT may run in this profile's session. Never true for a VPN
    /// profile: BEP 42 derives part of a node id from the external address, so
    /// a tunnelled profile running DHT leaves a correlatable id in other
    /// peers' routing tables.
    pub fn dht_enabled(&self) -> bool {
        match &self.network {
            ProfileNetwork::Host { dht, .. } => *dht,
            ProfileNetwork::Vpn { .. } => false,
        }
    }

    /// The tunnel interface, for a VPN profile.
    pub fn vpn_interface(&self) -> Option<&str> {
        match &self.network {
            ProfileNetwork::Vpn { vpn_interface, .. } => Some(vpn_interface),
            ProfileNetwork::Host { .. } => None,
        }
    }

    /// The VPN type, for a VPN profile.
    pub fn vpn_type(&self) -> Option<VpnType> {
        match &self.network {
            ProfileNetwork::Vpn { vpn_type, .. } => Some(*vpn_type),
            ProfileNetwork::Host { .. } => None,
        }
    }

    /// How this profile chooses its listening port.
    pub fn port_forward(&self) -> PortForwardMode {
        match &self.network {
            ProfileNetwork::Vpn { port_forward, .. } => *port_forward,
            ProfileNetwork::Host { .. } => PortForwardMode::Static,
        }
    }

    pub fn listen_port(&self) -> Option<u16> {
        match &self.network {
            ProfileNetwork::Vpn { listen_port, .. } => *listen_port,
            ProfileNetwork::Host { .. } => None,
        }
    }

    /// Every port this profile's session is configured to listen on: each
    /// port a host profile's `listen_interfaces` names, or a vpn profile's
    /// `listen_port`. Empty for a NAT-PMP profile without one, whose port
    /// the gateway assigns at runtime.
    pub fn configured_listen_ports(&self) -> std::collections::BTreeSet<u16> {
        match &self.network {
            ProfileNetwork::Host {
                listen_interfaces, ..
            } => Self::listen_ports(listen_interfaces),
            ProfileNetwork::Vpn { listen_port, .. } => listen_port.iter().copied().collect(),
        }
    }

    /// The `listen_interfaces` string for a host profile.
    pub fn host_listen_interfaces(&self) -> Option<&str> {
        match &self.network {
            ProfileNetwork::Host {
                listen_interfaces, ..
            } => Some(listen_interfaces),
            ProfileNetwork::Vpn { .. } => None,
        }
    }

    pub fn port_forward_gateway_or_default(&self) -> &str {
        match &self.network {
            ProfileNetwork::Vpn {
                port_forward_gateway,
                ..
            } => port_forward_gateway
                .as_deref()
                .unwrap_or(Self::DEFAULT_NATPMP_GATEWAY),
            ProfileNetwork::Host { .. } => Self::DEFAULT_NATPMP_GATEWAY,
        }
    }

    /// The NAT-PMP request a natpmp profile negotiates, renews and releases
    /// its mapping with.
    pub fn port_map_request(
        &self,
        gateway: std::net::IpAddr,
        bind_ip: std::net::IpAddr,
        lifetime_secs: u32,
    ) -> PortMapRequest {
        match self.listen_port() {
            Some(port) => PortMapRequest::standard(gateway, bind_ip, port, lifetime_secs),
            None => PortMapRequest::proton(gateway, bind_ip, lifetime_secs),
        }
    }

    /// Where this profile's tracker hostnames are resolved: `Host` for a
    /// host profile, which has no tunnel to resolve through.
    pub fn tracker_dns(&self) -> &TrackerDns {
        static HOST: TrackerDns = TrackerDns::Host;
        match &self.network {
            ProfileNetwork::Vpn { tracker_dns, .. } => tracker_dns,
            ProfileNetwork::Host { .. } => &HOST,
        }
    }

    /// Build a `VpnTunnel` from this profile's VPN fields, if it has any.
    pub fn vpn_tunnel(&self) -> Option<VpnTunnel> {
        match &self.network {
            ProfileNetwork::Vpn {
                vpn_type,
                vpn_config,
                vpn_interface,
                ..
            } => Some(VpnTunnel {
                r#type: *vpn_type,
                config_path: vpn_config.clone(),
                interface: vpn_interface.clone(),
            }),
            ProfileNetwork::Host { .. } => None,
        }
    }
}

/// The `listen_interfaces` entry for a vpn session: the tunnel **device**
/// and the port, `wg0:6881`.
///
/// Naming the device, not the tunnel address, is what holds the listen
/// sockets in the tunnel. libtorrent binds every listen socket to a device
/// (`SO_BINDTODEVICE`). Given a device name it binds each address that device
/// holds to that device. Given an address, it picks the first interface whose
/// network contains the address, and a physical interface whose network
/// covers the tunnel address (a `10.0.0.0/8` LAN beside Proton's
/// `10.2.0.2/32`) comes first. A socket bound to a device skips policy
/// routing, so the listen sockets, which also send uTP and UDP tracker
/// traffic and whose device HTTP tracker connections reuse, then left by the
/// LAN with the tunnel's address, and no route probe could see it.
///
/// The cost is that the session listens on every address the device holds,
/// an IPv6 `Address` in a WireGuard config included. Every one of those
/// sockets is held to the device just the same.
pub fn bind_endpoint(iface: &str, port: u16) -> String {
    format!("{iface}:{port}")
}
