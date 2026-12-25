//! An OpenVPN profile over a real `openvpn` client and server.
//!
//! ```text
//!   this namespace ("host")                  the peer namespace ("provider")
//!   veth-ks 10.9.0.1/24 ------------------- veth-peer 10.9.0.2/24
//!   tun-e2e 10.8.0.2/24 (the daemon's)       tun-srv 10.8.0.1/24, openvpn udp 1194
//! ```
//!
//! The server is `openvpn` in server mode in the peer namespace, pushing
//! `ping 2` and `ping-restart 10`, as a provider's `keepalive` does. The
//! daemon raises its own `openvpn` client from a profile file holding a
//! self-signed certificate each way, pinned by fingerprint, so no CA is
//! needed. Both run with data-channel offload off: the kernel's `ovpn`
//! module refuses a user namespace's peers. The leak counters are
//! [`topology`]'s, with the tunnel's transport on UDP 1194.
//!
//! Needs `openvpn` 2.6 or later and `openssl` beside what the rest of the
//! suite needs, and a `/dev/net/tun` this user may open.

use super::check_beside_daemon::check;
use super::check_beside_daemon::ended;
use super::check_beside_daemon::signal_group;
use super::check_beside_daemon::verdict;
use super::*;

/// The daemon's OpenVPN device.
const OVPN: &str = "tun-e2e";
/// The address the server hands the daemon's client.
const OVPN_TUNNEL: &str = "10.8.0.2";
/// The server's address inside the tunnel, where its tracker listens.
const OVPN_SERVER: &str = "10.8.0.1";
const OVPN_PORT: u16 = 1194;
/// The server's `ping-restart`, pushed to the client.
const PING_RESTART: Duration = Duration::from_secs(10);
/// `vpn_handshake_max_age_secs` in these tests.
const MAX_AGE: Duration = Duration::from_secs(1);
/// How long a dead server may take to be fenced, as docs/running.md states
/// it: `ping-restart`, the threshold, two of the monitor's 30 s polls and
/// its 20 s probe timeout, and a few seconds for the poll's own work.
const DISCONNECT_BOUND: Duration = Duration::from_secs(10 + 1 + 60 + 20 + 9);

/// The info-hash of the magnet these tests add.
const OVPN_IH: &str = "5f3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e";

/// The SHA-256 fingerprint of the certificate at `cert`, as
/// `peer-fingerprint` takes it.
fn fingerprint(cert: &std::path::Path) -> String {
    let out = sh(&format!(
        "openssl x509 -in {} -noout -fingerprint -sha256",
        cert.display()
    ));
    out.split_once('=')
        .unwrap_or_else(|| panic!("no fingerprint in {out}"))
        .1
        .to_string()
}

/// A self-signed P-256 certificate and key named `name` in `dir`.
fn self_signed(dir: &std::path::Path, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let (cert, key) = (
        dir.join(format!("{name}.crt")),
        dir.join(format!("{name}.key")),
    );
    sh(&format!(
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
         -keyout {} -out {} -days 2 -subj /CN={name} 2>/dev/null",
        key.display(),
        cert.display(),
    ));
    (cert, key)
}

/// The provider's `openvpn` server in the peer namespace.
struct Server {
    peer_pid: u32,
    config: std::path::PathBuf,
    pid_file: std::path::PathBuf,
}

impl Server {
    /// Start the server and wait for its tunnel address.
    fn start(peer: &Peer, config: &std::path::Path, pid_file: &std::path::Path) -> Self {
        let server = Self {
            peer_pid: peer.pid,
            config: config.to_path_buf(),
            pid_file: pid_file.to_path_buf(),
        };
        server.run();
        server
    }

    fn run(&self) {
        let out = Command::new("nsenter")
            .args([
                "-t",
                &self.peer_pid.to_string(),
                "-n",
                "openvpn",
                "--daemon",
            ])
            .arg("--config")
            .arg(&self.config)
            .arg("--writepid")
            .arg(&self.pid_file)
            .output()
            .expect("run openvpn");
        assert!(
            out.status.success(),
            "the openvpn server: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let peer_pid = self.peer_pid.to_string();
        poll(
            "the server's tunnel address",
            Duration::from_secs(15),
            || {
                let shown = Command::new("nsenter")
                    .args([
                        "-t", &peer_pid, "-n", "ip", "-4", "addr", "show", "dev", "tun-srv",
                    ])
                    .output()
                    .ok()?;
                String::from_utf8_lossy(&shown.stdout)
                    .contains(OVPN_SERVER)
                    .then_some(())
            },
        );
    }

    fn pid(&self) -> Option<u32> {
        let pid: u32 = std::fs::read_to_string(&self.pid_file)
            .ok()?
            .trim()
            .parse()
            .ok()?;
        std::path::Path::new(&format!("/proc/{pid}"))
            .exists()
            .then_some(pid)
    }

    /// SIGTERM the server, as a provider's server that goes away, and wait
    /// for it to exit.
    fn stop(&self) {
        let pid = self.pid().expect("the server is running");
        sh(&format!("kill -TERM {pid}"));
        poll("the server to exit", Duration::from_secs(15), || {
            self.pid().is_none().then_some(())
        });
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(pid) = self.pid() {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
        }
    }
}

/// The topology in the module documentation, the server running and the
/// daemon's client file written to `dir/client.ovpn`. Returns the peer
/// namespace and the server.
fn openvpn_topology(dir: &std::path::Path) -> (Peer, Server) {
    let peer = Peer::new();
    sh("ip link set lo up");
    sh(&format!(
        "ip link add veth-ks type veth peer name veth-peer netns {}",
        peer.pid
    ));
    sh(&format!(
        "ip addr add {HOST_V4}/24 dev veth-ks && ip link set veth-ks up && \
         ip route add default via {PEER_V4}"
    ));
    peer.sh(&format!(
        "ip link set lo up; ip addr add {PEER_V4}/24 dev veth-peer; ip link set veth-peer up"
    ));
    // As `topology`'s, with the tunnel's transport on UDP 1194.
    peer.sh(
        "nft -f - <<'EOF'
table inet leak {
	counter v4 {
	}
	counter v6 {
	}
	chain watch {
		type filter hook prerouting priority -300; policy accept;
		iifname != \"veth-peer\" return
		udp dport 1194 return
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-report, mld2-listener-report } return
		icmp type destination-unreachable icmp code port-unreachable @th,224,16 1194 return
		meta nfproto ipv4 counter name \"v4\"
		meta nfproto ipv6 counter name \"v6\"
	}
}
EOF",
    );

    let (server_cert, server_key) = self_signed(dir, "server");
    let (client_cert, client_key) = self_signed(dir, "client");
    let server_conf = dir.join("server.conf");
    std::fs::write(
        &server_conf,
        format!(
            "mode server\ntls-server\nproto udp\nlocal {PEER_V4}\nport {OVPN_PORT}\n\
             dev tun-srv\ntopology subnet\nifconfig {OVPN_SERVER} 255.255.255.0\n\
             ifconfig-pool {OVPN_TUNNEL} 10.8.0.3\npush \"topology subnet\"\n\
             push \"route-gateway {OVPN_SERVER}\"\n\
             keepalive 2 {}\ndh none\ndisable-dco\ncert {}\nkey {}\npeer-fingerprint {}\n\
             verb 3\nlog {}\n",
            PING_RESTART.as_secs(),
            server_cert.display(),
            server_key.display(),
            fingerprint(&client_cert),
            dir.join("server.log").display(),
        ),
    )
    .unwrap();
    // The client's own retry settings keep a reconnect to the restarted
    // server inside seconds rather than a minute: the profile file is the
    // provider's, and these are lines a provider's file may carry.
    std::fs::write(
        dir.join("client.ovpn"),
        format!(
            "client\nproto udp\nremote {PEER_V4} {OVPN_PORT}\nnobind\ndisable-dco\n\
             connect-retry 1 2\nserver-poll-timeout 5\nhand-window 5\n\
             cert {}\nkey {}\npeer-fingerprint {}\nverb 3\n",
            client_cert.display(),
            client_key.display(),
            fingerprint(&server_cert),
        ),
    )
    .unwrap();
    let server = Server::start(&peer, &server_conf, &dir.join("server.pid"));
    (peer, server)
}

/// Write `dir/cfg.toml`: one OpenVPN profile on [`OVPN`], with the kill
/// switch `kill_switch`.
fn openvpn_config(dir: &std::path::Path, kill_switch: bool) -> std::path::PathBuf {
    for sub in ["data", "resume", "torrents"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    let cfg = dir.join("cfg.toml");
    std::fs::write(
        &cfg,
        format!(
            "default_save_path = \"{d}/data\"\n\
             resume_dir = \"{d}/resume\"\n\
             torrent_dir = \"{d}/torrents\"\n\
             log_level = \"info\"\n\
             network_kill_switch = {kill_switch}\n\
             http_listen = \"{HTTP}\"\n\
             allow_unauthenticated = true\n\
             vpn_handshake_max_age_secs = {max_age}\n\
             \n\
             [[profile]]\n\
             id = \"{PROFILE}\"\n\
             network = \"vpn\"\n\
             vpn_type = \"openvpn\"\n\
             vpn_config = \"{d}/client.ovpn\"\n\
             vpn_interface = \"{OVPN}\"\n\
             listen_port = {LISTEN_PORT}\n\
             identity = \"custom\"\n\
             peer_fingerprint = \"-qB5310-\"\n\
             user_agent = \"qBittorrent/5.3.1\"\n\
             allowed_tracker_domains = [\"{OVPN_SERVER}\"]\n",
            d = dir.display(),
            max_age = MAX_AGE.as_secs(),
        ),
    )
    .unwrap();
    cfg
}

/// A tracker on the server's tunnel address, recording where each announce
/// came from and answering it with no peers.
fn tunnel_tracker(peer: &Peer) -> Arc<Mutex<Vec<SocketAddr>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    let body = b"d8:intervali30e12:min intervali5e5:peers0:e";
    peer.serve_tcp(
        format!("{OVPN_SERVER}:{TRACKER_PORT}").parse().unwrap(),
        move |mut conn| {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            if let Ok(from) = conn.peer_addr() {
                recorded.lock().unwrap().push(from);
            }
            let _ = conn.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = conn.write_all(body);
        },
    );
    seen
}

/// What the daemon's `openvpn` says of its connection, asked the way the
/// monitor asks it: the state field of its answer to `state`.
fn client_state(dir: &std::path::Path) -> Option<String> {
    let mut conn =
        std::os::unix::net::UnixStream::connect(dir.join(format!("openvpn-{OVPN}.mgmt"))).ok()?;
    conn.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    conn.write_all(b"state\n").ok()?;
    // Up to the answer's `END` before `quit`, which would cut it short.
    let state = std::io::BufRead::lines(std::io::BufReader::new(&conn))
        .map_while(Result::ok)
        .take_while(|l| l.trim() != "END")
        .filter(|l| !l.starts_with('>'))
        .find_map(|l| Some(l.split(',').nth(1)?.to_string()));
    let _ = conn.write_all(b"quit\n");
    state
}

/// Whether [`OVPN`] still holds the address the server handed it.
fn holds_tunnel_address() -> bool {
    Command::new("ip")
        .args(["-4", "addr", "show", "dev", OVPN])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(OVPN_TUNNEL))
}

/// Poll until the profile is fenced, and return its `fence_reason`.
fn fenced_within(what: &str, within: Duration) -> String {
    poll(what, within, || {
        let p = profile();
        (p["status"] == "vpn_down").then(|| p["fence_reason"].as_str().unwrap_or("").to_string())
    })
}

/// The daemon on a real OpenVPN tunnel, from refusal to death:
///
/// 1. **Kill switch.** With `network_kill_switch = true` the daemon refuses
///    the OpenVPN profile at load, naming why, and raises no tunnel: the
///    nftables kill switch would drop openvpn's own connection to the
///    provider, so for an OpenVPN profile the fence is the only stop.
/// 2. **Bring-up.** Without it the profile comes up on the address the
///    server handed out, routed by source address, and openvpn answers the
///    monitor's socket `CONNECTED`.
/// 3. **Traffic.** A torrent announces through the tunnel, from its address.
/// 4. **Server death.** The server goes away. openvpn's `ping-restart` takes
///    it out of `CONNECTED` while its device keeps the address and the route,
///    and the monitor fences the profile `disconnected` within
///    [`DISCONNECT_BOUND`]. Before openvpn's state was read this profile was
///    never fenced.
/// 5. **Restart.** The server comes back, openvpn reconnects on the device it
///    kept, setting the profile online lifts the fence, the torrent announces
///    through the tunnel again, and the next poll leaves the profile up.
/// 6. **Client death.** openvpn itself is killed outright: its device goes
///    with it, and the monitor fences the profile `ip_lost_or_changed`.
///
/// Nothing reaches the physical link outside openvpn's own transport at any
/// step, and the daemon still exits cleanly on SIGTERM.
#[test]
#[ignore = "needs ip, nft, openvpn, openssl, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_openvpn_dead_tunnel_is_fenced_and_lifts_once_it_reconnects() {
    if !in_own_namespace(
        "openvpn::vpn_netns_e2e_openvpn_dead_tunnel_is_fenced_and_lifts_once_it_reconnects",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let (peer, server) = openvpn_topology(p);
    let base = peer.leaks();
    let announces = tunnel_tracker(&peer);

    // 1. The kill switch is refused beside an OpenVPN profile.
    let out = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(openvpn_config(p, true))
        .output()
        .expect("run the daemon");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains("cannot be used with an OpenVPN profile"),
        "{text}"
    );
    assert!(!holds_tunnel_address(), "no tunnel was raised: {text}");

    // 2. Bring-up.
    let cfg = openvpn_config(p, false);
    let mut daemon = Daemon::spawn(
        std::path::Path::new(env!("CARGO_BIN_EXE_torrentd")),
        p,
        &cfg,
    );
    poll(
        "the profile to come up on its tunnel",
        Duration::from_secs(60),
        || {
            if let Some(status) = daemon.child.try_wait().unwrap() {
                panic!("the daemon exited {status} before its profile came up");
            }
            let (code, body) = try_http("GET", &format!("/v1/profiles/{PROFILE}"), None).ok()?;
            let v: serde_json::Value = serde_json::from_str(&body).ok()?;
            (code == 200 && v["status"] == "active" && v["tunnel_ip"] == OVPN_TUNNEL).then_some(())
        },
    );
    assert!(
        !sh(&format!("ip rule show from {OVPN_TUNNEL}")).is_empty(),
        "the tunnel's address is routed by source"
    );
    // The address is assigned a moment before openvpn calls itself connected.
    poll(
        "openvpn to answer the monitor's socket CONNECTED",
        Duration::from_secs(10),
        || (client_state(p).as_deref() == Some("CONNECTED")).then_some(()),
    );

    // 3. Traffic through the tunnel.
    let (code, body) = add_magnet_to(
        OVPN_IH,
        &format!("http://{OVPN_SERVER}:{TRACKER_PORT}/announce"),
    );
    assert_eq!(code, 201, "add the torrent: {body}");
    poll(
        "an announce through the tunnel",
        Duration::from_secs(30),
        || (from(&announces, OVPN_TUNNEL) > 0).then_some(()),
    );
    peer.assert_no_leak(base, "with the tunnel up");

    // 4. The server dies; the client's device keeps its address.
    let died = Instant::now();
    server.stop();
    poll(
        "openvpn to leave CONNECTED on its ping-restart",
        PING_RESTART + Duration::from_secs(10),
        || client_state(p).filter(|s| s != "CONNECTED"),
    );
    let reason = fenced_within(
        "the dead tunnel to be fenced",
        DISCONNECT_BOUND.saturating_sub(died.elapsed()),
    );
    assert_eq!(reason, "disconnected", "{}", profile());
    assert!(
        holds_tunnel_address(),
        "the device kept its address, so the address check alone passed"
    );
    assert!(
        !sh(&format!("ip rule show from {OVPN_TUNNEL}")).is_empty(),
        "and its route"
    );
    let fenced = format!(
        "torrentd_profile_vpn_fenced_total{{profile_id=\"{PROFILE}\",reason=\"disconnected\"}}"
    );
    assert_eq!(metric(&fenced), Some(1.0));
    prompt(OVPN_IH);
    peer.assert_no_leak(base, "with the server gone");

    // 5. The server comes back, and openvpn reconnects on the device it kept.
    server.run();
    poll("openvpn to reconnect", Duration::from_secs(60), || {
        (client_state(p).as_deref() == Some("CONNECTED")).then_some(())
    });
    let (code, body) = http(
        "PATCH",
        &format!("/v1/profiles/{PROFILE}"),
        Some("{\"state\":\"online\"}"),
    );
    assert_eq!(code, 200, "the fence lifts once openvpn is back: {body}");
    poll("the fence to lift", Duration::from_secs(10), || {
        (listed_status() == "active").then_some(())
    });
    let before = from(&announces, OVPN_TUNNEL);
    let mut asked = 0;
    poll(
        "an announce through the reconnected tunnel",
        Duration::from_secs(30),
        || {
            if asked % 10 == 0 {
                prompt(OVPN_IH);
            }
            asked += 1;
            (from(&announces, OVPN_TUNNEL) > before).then_some(())
        },
    );
    // Past the monitor's next poll, the connected tunnel is still up.
    let lifted = Instant::now();
    while lifted.elapsed() < Duration::from_secs(35) {
        assert_eq!(listed_status(), "active", "{}", profile());
        thread::sleep(Duration::from_secs(1));
    }
    assert_eq!(metric(&fenced), Some(1.0));
    peer.assert_no_leak(base, "after the reconnect");

    // 6. openvpn itself dies, and takes its device with it.
    let client_pid = std::fs::read_to_string(p.join(format!("openvpn-{OVPN}.pid")))
        .expect("the client's pid file");
    sh(&format!("kill -KILL {}", client_pid.trim()));
    poll("the device to go", Duration::from_secs(10), || {
        (!holds_tunnel_address()).then_some(())
    });
    let reason = fenced_within(
        "the lost device to be fenced",
        MONITOR_BOUND + Duration::from_secs(20),
    );
    assert_eq!(reason, "ip_lost_or_changed", "{}", profile());
    prompt(OVPN_IH);
    peer.assert_no_leak(base, "with openvpn gone");

    daemon.stop();
}

/// `vpn check --bring-up` against a server that does not answer, interrupted
/// while openvpn tries it: openvpn makes no link, and is stopped once the
/// bring-up times out. Left running, it raised the tunnel when the server
/// came back.
#[test]
#[ignore = "needs ip, nft, openvpn, openssl, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_an_interrupted_check_stops_an_openvpn_with_no_link() {
    if !in_own_namespace(
        "openvpn::vpn_netns_e2e_an_interrupted_check_stops_an_openvpn_with_no_link",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let (_peer, server) = openvpn_topology(p);
    openvpn_config(p, false);
    server.stop();

    let mut child = check(p, &["--json", "--bring-up"]).spawn().unwrap();
    poll(
        "openvpn to be trying its server",
        Duration::from_secs(20),
        || client_state(p),
    );
    let pid = std::fs::read_to_string(p.join(format!("openvpn-{OVPN}.pid"))).unwrap();
    let running = || std::path::Path::new(&format!("/proc/{}", pid.trim())).exists();
    assert!(running());
    signal_group(&child, libc::SIGTERM);
    poll("the bring-up to time out", Duration::from_secs(60), || {
        child.try_wait().unwrap()
    });
    let out = ended(child, "the check to end on the signal");
    assert_eq!(out.status.code(), Some(143), "{:?}", out.status);
    assert_eq!(verdict(&out, "bring_up"), "fail");
    assert_eq!(verdict(&out, "bring_down"), "pass");
    assert_eq!(verdict(&out, "interrupted"), "unknown");
    assert!(!running(), "openvpn was left running");
}

/// A daemon that starts its openvpn while a check waits for one of its own
/// takes the pid file and the management socket over. The check stops its own
/// and leaves the daemon's, and does not claim that nothing was left. The
/// daemon's is stood in for by the same command line, which is what it runs.
#[test]
#[ignore = "needs ip, nft, openvpn, openssl, unshare and nsenter, and user namespaces; run by mise run test-netns"]
fn vpn_netns_e2e_a_check_leaves_an_openvpn_started_since_its_own() {
    if !in_own_namespace("openvpn::vpn_netns_e2e_a_check_leaves_an_openvpn_started_since_its_own") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let (_peer, server) = openvpn_topology(p);
    openvpn_config(p, false);
    server.stop();
    let pid_file = p.join(format!("openvpn-{OVPN}.pid"));
    let recorded = || {
        std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .to_string()
    };
    let running = |pid: &str| std::path::Path::new(&format!("/proc/{pid}")).exists();

    let mut check = check(p, &["--json", "--bring-up"]).spawn().unwrap();
    poll(
        "openvpn to be trying its server",
        Duration::from_secs(20),
        || client_state(p),
    );
    let own = recorded();
    let line = std::fs::read(format!("/proc/{own}/cmdline")).unwrap();
    let args: Vec<_> = line
        .strip_suffix(&[0])
        .unwrap()
        .split(|b| *b == 0)
        .map(|a| std::str::from_utf8(a).unwrap())
        .collect();
    std::fs::remove_file(p.join(format!("openvpn-{OVPN}.mgmt"))).unwrap();
    let started = Command::new(args[0]).args(&args[1..]).status().unwrap();
    assert!(started.success(), "{started}");
    poll(
        "the second openvpn to take the pid file over",
        Duration::from_secs(10),
        || (recorded() != own).then_some(()),
    );
    let other = recorded();

    poll("the bring-up to time out", Duration::from_secs(60), || {
        check.try_wait().unwrap()
    });
    let out = ended(check, "the check to end");
    assert_eq!(out.status.code(), Some(1), "{:?}", out.status);
    assert_eq!(verdict(&out, "bring_up"), "fail");
    assert_eq!(verdict(&out, "bring_down"), "fail");
    assert!(!running(&own), "the check's own was left running");
    assert!(running(&other), "the daemon's was stopped");
    assert_eq!(recorded(), other, "its pid file");
    assert!(client_state(p).is_some(), "and its management socket");
    sh(&format!("kill -KILL {other}"));
}
