//! Downloads through the API: added, chosen from, downloaded and removed.

use super::tracker::Answer;
use super::tracker::Tracker;
use super::*;

const PIECE: usize = 16384;
/// Not a multiple of a piece: the two files share one, so skipping the second
/// leaves libtorrent a part file.
const LEN: usize = 5 * PIECE / 2 + 1;

/// A `.torrent` of `film/a` and `film/b`, and its info-hash.
fn film(a: &[u8], b: &[u8]) -> (Vec<u8>, String) {
    use sha1::Digest;
    let whole = [a, b].concat();
    let pieces: Vec<u8> = whole
        .chunks(PIECE)
        .flat_map(|p| sha1::Sha1::digest(p).to_vec())
        .collect();
    let mut t = format!(
        "d4:infod5:filesld6:lengthi{}e4:pathl1:aeed6:lengthi{}e4:pathl1:beee4:name4:film\
         12:piece lengthi{PIECE}e6:pieces{}:",
        a.len(),
        b.len(),
        pieces.len()
    )
    .into_bytes();
    t.extend_from_slice(&pieces);
    t.extend_from_slice(b"ee");
    let ih = libtorrent_safe::info_hash_from_torrent(&t).unwrap();
    (t, ih.to_hex())
}

/// A session seeding `torrent` from `dir` over loopback, and its port.
fn seeder(torrent: &[u8], dir: &std::path::Path) -> (libtorrent_safe::Session, u16) {
    use libtorrent_safe::Alert;
    let mut settings = libtorrent_safe::Settings::server_seed_overrides();
    settings.enable_dht = Some(false);
    settings.enable_lsd = Some(false);
    settings.enable_upnp = Some(false);
    settings.enable_natpmp = Some(false);
    settings.listen_interfaces = Some("127.0.0.1:0".into());
    let seed = libtorrent_safe::Session::new(&settings).expect("seed session");
    seed.add_torrent(libtorrent_safe::AddParams::File {
        bytes: torrent.to_vec(),
        save_path: dir.to_string_lossy().into_owned(),
        flags: libtorrent_safe::TorrentFlags::empty(),
        trackers: Vec::new(),
    })
    .expect("seed add");
    let (mut port, mut checked) = (None, false);
    poll("the seeder", Duration::from_secs(10), || {
        for a in seed.drain_alerts() {
            match a {
                Alert::ListenSucceeded { endpoint, .. } => {
                    let named = endpoint.rsplit_once(':').and_then(|(_, p)| p.parse().ok());
                    port = port.or(named.filter(|p| *p != 0));
                }
                Alert::TorrentChecked { .. } => checked = true,
                _ => {}
            }
        }
        port.filter(|_| checked)
    });
    (seed, port.unwrap())
}

/// A tracker's reply that names the peer on `port`.
fn names(port: u16) -> Answer {
    let mut reply = b"d8:intervali1800e5:peers6:\x7f\0\0\x01".to_vec();
    reply.extend_from_slice(&port.to_be_bytes());
    reply.push(b'e');
    Answer::Body(reply)
}

/// Issue #829: a magnet added to download fetches its metadata and waits,
/// across a SIGKILL too; downloads the one file chosen once started; seeds it
/// when done; and takes that file and its part file, and nothing else, with it
/// when it is removed with its files.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_magnet_downloads_the_files_chosen_and_is_removed_with_them_alone() {
    let (a, b) = (support::payload(1, LEN), support::payload(2, LEN));
    let (torrent, ih) = film(&a, &b);
    let seed_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(seed_dir.path().join("film")).unwrap();
    std::fs::write(seed_dir.path().join("film/a"), &a).unwrap();
    std::fs::write(seed_dir.path().join("film/b"), &b).unwrap();
    let (_seed, port) = seeder(&torrent, seed_dir.path());
    let tracker = Tracker::new(move |_| names(port));

    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    // Apart from the state directory, which the config is held to.
    let disk = tempfile::tempdir_in(p.parent().unwrap()).unwrap();
    let downloads = disk.path();
    let marker = downloads.join(".torrentd-download-dir");
    std::fs::write(&marker, b"").unwrap();
    let addr = &free_http();
    let cfg = write_config(p, free_port(), addr);
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "download_dir = \"{}\"\ndownload_free_space_reserve = 0\n",
        downloads.display()
    ));
    std::fs::write(&cfg, text).unwrap();
    let boot = || {
        let daemon = Running(spawn_config(&cfg));
        wait_healthy(addr);
        daemon
    };
    let one = format!("/v1/torrents/{ih}");
    let get = || -> serde_json::Value {
        let (code, body) = http(addr, "GET", &one, None);
        assert_eq!(code, 200, "{body}");
        serde_json::from_str(&body).unwrap()
    };
    let waits = || {
        poll("the metadata", Duration::from_secs(60), || {
            (get()["download"]["state"] == "awaiting_selection").then_some(())
        });
        let t = get();
        assert_eq!(t["phase"], "incomplete", "{t}");
        assert_eq!(t["session"]["download_totals"]["wanted"], 0, "{t}");
        assert_eq!(t["session"]["download_totals"]["downloaded"], 0, "{t}");
    };

    let mut daemon = boot();
    let body = serde_json::json!({
        "profile_id": PROFILE, "download": true, "select_files": true,
        "source": {
            "kind": "magnet",
            "uri": format!("magnet:?xt=urn:btih:{ih}&tr={}", tracker.url()),
        },
    });
    let (code, body) = http(addr, "POST", "/v1/torrents", Some(&body.to_string()));
    assert_eq!(code, 201, "{body}");
    waits();
    // Once its resume data has the metadata too, and with it the tracker.
    let resume = p.join("resume").join(PROFILE).join(format!("{ih}.resume"));
    poll("the resume data", Duration::from_secs(10), || {
        let data = std::fs::read(&resume).ok()?;
        let key = b"13:file_priority";
        data.windows(key.len()).any(|w| w == key).then_some(())
    });
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();
    let mut daemon = boot();
    waits();

    let (code, body) = http(
        addr,
        "PUT",
        &format!("{one}/files/0/priority"),
        Some("{\"priority\":4}"),
    );
    assert_eq!(code, 204, "{body}");
    let own = downloads.join(&ih);
    // libtorrent makes a file as it is chosen, at its full length and all a
    // hole.
    let made = std::fs::read(own.join("film/a")).unwrap_or_default();
    assert!(made.iter().all(|b| *b == 0), "chosen, and not started");
    let (code, body) = http(addr, "POST", &format!("{one}/start"), None);
    assert_eq!(code, 204, "{body}");
    // From the seed that gave it the metadata, which it had let go of; the
    // tracker is not asked again.
    poll("the chosen file", Duration::from_secs(60), || {
        let got = std::fs::read(own.join("film/a")).unwrap_or_default();
        (got == a).then_some(())
    });
    // Its start is on record once the file chosen is, well before the 30-second
    // statistics that its completion waits for, and a crash then starts it
    // again.
    let record = p.join("torrents").join(PROFILE);
    let record = record.join(format!("{ih}.download"));
    poll("the start on record", Duration::from_secs(10), || {
        let said = std::fs::read(&record).unwrap_or_default();
        (said == b"selected\n").then_some(())
    });
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();
    let daemon = boot();
    poll("the download", Duration::from_secs(60), || {
        let t = get();
        // Not `seeding`: it has all it wanted, and not every file.
        (t["download"].is_null() && t["phase"] == "idle").then_some(())
    });
    assert!(std::fs::read(own.join("film/a")).unwrap() == a);
    assert!(!own.join("film/b").exists(), "skipped");
    let part = own.join(format!(".{ih}.parts"));
    assert!(part.exists(), "libtorrent keeps the shared piece's rest");
    let totals = get()["session"]["download_totals"].clone();
    // Whole pieces: the one the files share counts in full.
    assert_eq!(totals["wanted"], 3 * PIECE, "{totals}");
    assert_eq!(totals["wanted_done"], 3 * PIECE, "{totals}");
    assert!(
        totals["downloaded"].as_u64() >= Some(LEN as u64),
        "{totals}"
    );

    // It took its payload out of upload mode, and that is no breach.
    let series = |name: &str| {
        metric(
            addr,
            &format!("torrentd_{name}{{profile_id=\"{PROFILE}\"}}"),
        )
    };
    assert_eq!(series("downloads_completed_total"), 1.0);
    assert_eq!(series("upload_mode_reasserts_total"), 0.0);
    assert_eq!(series("boot_upload_mode_reasserts"), 0.0);
    // Its completion came with the session's statistics, so these are there.
    let (_, text) = http(addr, "GET", "/metrics", None);
    for what in ["payload", "failed", "redundant"] {
        let name = format!("torrentd_libtorrent_net_recv_{what}_bytes_total{{");
        assert!(text.contains(&name), "{name}: {text}");
    }

    let theirs = downloads.join("theirs");
    std::fs::write(&theirs, b"theirs").unwrap();
    let query = format!("{one}?delete_files=true&confirm={ih}");
    let (code, body) = http_within(addr, "DELETE", &query, Duration::from_secs(40));
    assert_eq!(code, 204, "{body}");
    assert!(!own.exists(), "its directory was its own, and is empty");
    let trash = downloads.join(".torrentd-trash");
    let bucket = std::fs::read_dir(&trash).unwrap().next().unwrap();
    let kept = bucket.unwrap().path().join(&ih);
    assert!(std::fs::read(kept.join("film/a")).unwrap() == a);
    assert!(kept.join(format!(".{ih}.parts")).exists());
    assert!(theirs.exists() && marker.exists());
    assert_eq!(http(addr, "GET", &one, None).0, 404);
    daemon.stop();
}
