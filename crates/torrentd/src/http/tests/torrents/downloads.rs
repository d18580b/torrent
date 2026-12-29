//! Downloads: what an add may write, choosing files, what a download reports,
//! and taking its payload away.

use libtorrent_safe::alert::AlertHeader;
use libtorrent_safe::Alert;
use libtorrent_safe::AlertKind;
use libtorrent_safe::DownloadCounters;
use torrentd_engine::downloads::set_gate;
use torrentd_engine::downloads::Gate;
use torrentd_engine::downloads::Hold;
use torrentd_engine::DownloadConfig;

use super::*;

/// A daemon whose profile `d` downloads into `<dir>/downloads`, and whose `p`
/// does not download.
struct World {
    h: Harness,
    /// `d`'s session.
    d: Arc<MockEngine>,
    p: Arc<MockEngine>,
    dir: tempfile::TempDir,
}

fn d() -> ProfileId {
    ProfileId::new("d")
}

/// A `.torrent` with `files`, each one byte long, under a directory `name`.
fn many_files(name: &str, files: &[&str]) -> Vec<u8> {
    let mut t = b"d4:infod5:filesl".to_vec();
    for file in files {
        t.extend_from_slice(b"d6:lengthi1e4:pathl");
        for part in file.split('/') {
            t.extend_from_slice(format!("{}:{part}", part.len()).as_bytes());
        }
        t.extend_from_slice(b"ee");
    }
    t.extend_from_slice(
        format!(
            "e4:name{}:{name}12:piece lengthi16384e6:pieces20:",
            name.len()
        )
        .as_bytes(),
    );
    t.extend_from_slice(&[0u8; 20]);
    t.extend_from_slice(b"ee");
    t
}

fn magnet_uri(ih: InfoHash) -> String {
    format!("magnet:?xt=urn:btih:{}", hex(ih))
}

fn magnet_download(ih: InfoHash) -> Value {
    json!({
        "profile_id": "d",
        "download": true,
        "source": {"kind": "magnet", "uri": magnet_uri(ih)},
    })
}

fn torrent_download(torrent: &[u8]) -> Value {
    json!({
        "profile_id": "d",
        "download": true,
        "source": {"kind": "metainfo", "data": STANDARD.encode(torrent)},
    })
}

fn infohash_of(torrent: &[u8]) -> InfoHash {
    libtorrent_safe::info_hashes_from_torrent(torrent)
        .unwrap()
        .key()
        .unwrap()
}

impl World {
    fn new(cov: &Arc<Coverage>) -> Self {
        Self::with(cov, |_, _| {})
    }

    /// One `setup` changes, given the directory all of it is in.
    fn with(cov: &Arc<Coverage>, setup: impl FnOnce(&mut AppState, &Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (d_engine, p) = (Arc::new(MockEngine::new()), Arc::new(MockEngine::new()));
        std::fs::create_dir(dir.path().join("downloads")).unwrap();
        std::fs::create_dir(dir.path().join("library")).unwrap();
        let h = Harness::authed(cov, |s| {
            let mut config = test_host_entry("d").config;
            config.downloads = Some(DownloadConfig {
                dir: dir.path().join("downloads"),
                rate_limit: None,
                free_space_reserve: 0,
            });
            s.profiles = Arc::new(ProfileRegistry::new(vec![
                ProfileEntry::new(config, d_engine.clone(), None, None, 0),
                ProfileEntry::new(test_host_entry("p").config, p.clone(), None, None, 0),
            ]));
            s.source = Arc::new(ProfileSource::new(vec![
                (d(), d_engine.clone() as Arc<dyn TorrentEngine>),
                (ProfileId::new("p"), p.clone() as Arc<dyn TorrentEngine>),
            ]));
            s.registry = Arc::new(AssignmentRegistry::new_empty(dir.path().join("reg.db")));
            s.default_save_path = dir.path().join("library");
            setup(s, dir.path());
        });
        let w = Self {
            h,
            d: d_engine,
            p,
            dir,
        };
        w.gate(Gate::Open);
        w
    }

    fn gate(&self, gate: Gate) {
        set_gate(&*self.d, &self.h.state.state, &d(), gate);
    }

    fn downloads(&self) -> std::path::PathBuf {
        self.dir.path().join("downloads")
    }

    async fn add(&self, body: Value) -> TestResponse {
        self.h.write_json("POST", "/v1/torrents", body).await
    }

    /// What the session says of `ih`: where it saves, and its files.
    fn session_has(
        &self,
        engine: &MockEngine,
        ih: InfoHash,
        save_path: &Path,
        files: Option<&[&str]>,
    ) {
        let h = engine.register_handle(ih);
        engine.set_torrent_details(
            h,
            TorrentDetails {
                save_path: save_path.to_string_lossy().into_owned(),
                has_metadata: files.is_some(),
                ..MockEngine::default_details()
            },
        );
        let files = files.map(|fs| (0..).zip(fs).map(|(i, f)| file(i, f)).collect());
        engine.set_torrent_files(h, files);
    }

    /// A loaded torrent of `p` that is no download.
    fn seed(&self, ih: InfoHash, save_path: &Path, files: Option<&[&str]>) {
        load(&self.h.state, &self.p, ih, "p", TorrentPhase::Seeding);
        self.session_has(&self.p, ih, save_path, files);
    }

    /// What `ih`'s add alert does, and its first status.
    fn track(&self, ih: InfoHash, phase: TorrentPhase) {
        let h = handle(&self.d, ih);
        let mut st = TorrentState::newly_added(h, d(), Instant::now());
        st.phase = phase;
        self.h.state.state.insert(ih, st);
    }

    /// Add `torrent` as a download of `files`, and load it.
    async fn downloading(&self, torrent: &[u8], files: &[&str]) -> InfoHash {
        let ih = infohash_of(torrent);
        let resp = self.add(torrent_download(torrent)).await;
        resp.assert_status(StatusCode::CREATED);
        self.session_has(&self.d, ih, &self.downloads(), Some(files));
        self.track(ih, TorrentPhase::Downloading);
        ih
    }

    /// `d`'s alert loop handling `alert`.
    fn on_alert(&self, alert: &Alert) {
        let s = &self.h.state;
        let engine = self.d.clone() as Arc<dyn TorrentEngine>;
        let mut ctx = torrentd_engine::handlers::HandlerCtx {
            state: &s.state,
            resume: &*s.resume,
            torrents: &*s.torrents,
            metrics: &*s.metrics,
            clock: &torrentd_engine::SystemClock,
            engine: &engine,
            profile_fenced: None,
            fence_hold: None,
            profile_id: d(),
            span: tracing::info_span!("test"),
        };
        match alert {
            Alert::FileError { .. } => torrentd_engine::handlers::error::handle(alert, &mut ctx),
            Alert::TorrentFinished { .. } => {
                torrentd_engine::handlers::state_update::handle(alert, &mut ctx);
            }
            other => panic!("{other:?}"),
        }
    }

    fn hdr(&self, ih: InfoHash, kind: AlertKind) -> AlertHeader {
        AlertHeader {
            kind,
            infohash: Some(ih),
            handle: Some(handle(&self.d, ih)),
            timestamp_us: 0,
        }
    }

    async fn summary(&self, ih: InfoHash) -> Value {
        let resp = self.h.read(&format!("/v1/torrents/{}", hex(ih))).await;
        resp.assert_status(StatusCode::OK);
        resp.json()
    }

    async fn delete_files(&self, ih: InfoHash) -> TestResponse {
        let hex = hex(ih);
        let path = format!("/v1/torrents/{hex}?delete_files=true&confirm={hex}");
        self.h.write("DELETE", &path).await
    }

    /// Delete `ih` with its files, settling its removal as its alert does.
    async fn delete_files_settled(&self, ih: InfoHash) -> TestResponse {
        let removed = async {
            let gone = || {
                let calls = self.d.calls();
                calls.iter().any(
                    |c| matches!(c, RecordedCall::RemoveTorrent { handle, .. } if handle.infohash == ih),
                )
            };
            for _ in 0..1_000 {
                if gone() {
                    self.h.state.state.settle_removal(&d(), &ih, |_| {});
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::join!(self.delete_files(ih), removed).0
    }

    /// The flags `ih`'s opted-in add was handed to its session with.
    fn added_with(&self, ih: InfoHash) -> Option<TorrentFlags> {
        let calls = self.d.calls();
        let mut adds = calls.iter().filter_map(|c| match c {
            RecordedCall::AddTorrentDownload(params) => Some(params.flags_set()),
            _ => None,
        });
        let last = adds.next_back();
        last.filter(|_| self.h.state.registry.lookup(&ih) == Some(d()))
    }
}

/// Everything the `torrents` tag declares for a download.
pub(super) async fn downloads(cov: &Arc<Coverage>) {
    let w = World::new(cov);

    // Only a profile that names a directory, and only while it is there.
    let mut body = magnet_download(LOADED);
    body["profile_id"] = json!("p");
    assert_problem(&w.add(body).await, 403, "downloads-not-allowed");
    w.gate(Gate::Held(Hold::DirMissing));
    let resp = w.add(magnet_download(LOADED)).await;
    assert_problem(&resp, 409, "download-dir-unavailable");
    w.gate(Gate::Open);
    let mut body = magnet_download(LOADED);
    body["download"] = json!(false);
    body["select_files"] = json!(true);
    let resp = w.add(body).await;
    assert_problem(&resp, 422, "validation-failed");
    assert_eq!(errors_at(&resp), ["/select_files"]);
    assert!(w.d.calls().is_empty() && w.p.calls().is_empty());

    // Where it may go.
    for outside in [
        w.dir.path().join("library"),
        w.downloads().join("../library"),
        w.downloads().join(".torrentd-trash/x"),
        "relative".into(),
        // A magnet's files are unknown: the directory itself is not its own.
        w.downloads(),
    ] {
        let mut body = magnet_download(LOADED);
        body["save_path"] = json!(outside);
        let resp = w.add(body).await;
        assert_problem(&resp, 422, "path-not-confined");
    }
    assert_eq!(w.h.state.registry.lookup(&LOADED), None, "nothing claimed");

    // A magnet that waits for its files, in a directory of its own.
    let mut body = magnet_download(LOADED);
    body["select_files"] = json!(true);
    let resp = w.add(body).await;
    resp.assert_status(StatusCode::CREATED);
    let added: Value = resp.json();
    assert_eq!(
        added["download"],
        json!({"state": "adding", "reason": null})
    );
    let own_dir = w.downloads().join(hex(LOADED));
    let calls = w.d.calls();
    assert!(
        calls
            .iter()
            .any(|c| format!("{c:?}").contains(own_dir.to_str().unwrap())),
        "{calls:?}"
    );
    let flags = w.added_with(LOADED).unwrap();
    assert!(flags.contains(TorrentFlags::UPLOAD_MODE), "{flags:?}");
    let resp = w.add(magnet_download(LOADED)).await;
    assert_problem(&resp, 409, "torrent-exists");

    let start = format!("/v1/torrents/{}/start", hex(LOADED));
    assert_problem(&w.h.write("POST", &start).await, 404, "torrent-not-found");
    w.session_has(&w.d, LOADED, &own_dir, None);
    w.track(LOADED, TorrentPhase::AwaitingMetadata);
    let state = w.summary(LOADED).await;
    assert_eq!(state["download"]["state"], "awaiting_metadata");
    let resp = w.h.write("POST", &start).await;
    assert_problem(&resp, 409, "metadata-pending");

    w.session_has(&w.d, LOADED, &own_dir, Some(&["m/a", "m/b"]));
    w.track(LOADED, TorrentPhase::Incomplete);
    let state = w.summary(LOADED).await;
    assert_eq!(state["phase"], "incomplete");
    assert_eq!(state["download"]["state"], "awaiting_selection");
    let priority = format!("/v1/torrents/{}/files/1/priority", hex(LOADED));
    w.h.write_json("PUT", &priority, json!({"priority": 4}))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let saves = w.h.state.state.dispatch_resume_saves(8);
    assert_eq!(saves.len(), 1, "a choice a crash must not lose is saved");

    w.d.inject_error("set_download", injected("set_download"));
    assert_problem(&w.h.write("POST", &start).await, 500, "internal");
    // A started one is left as it is.
    for _ in 0..2 {
        let resp = w.h.write("POST", &start).await;
        resp.assert_status(StatusCode::NO_CONTENT);
    }
    let started = w.d.calls().into_iter().filter(|c| {
        matches!(c, RecordedCall::SetDownload { enable: true, handle } if handle.infohash == LOADED)
    });
    assert_eq!(started.count(), 2, "refused once, then taken once");
    assert_eq!(w.summary(LOADED).await["download"]["state"], "downloading");

    // A torrent that is no download is not made one.
    w.seed(FENCED, &w.dir.path().join("library"), Some(&["s"]));
    let resp =
        w.h.write("POST", &format!("/v1/torrents/{}/start", hex(FENCED)))
            .await;
    assert_problem(&resp, 409, "not-a-download");
    let seed = w.summary(FENCED).await;
    assert_eq!(seed["download"], Value::Null);

    // One started where the VPN fence holds the profile.
    let entry = w.h.state.profiles.resolve(&d()).active().unwrap();
    entry.update_health(|h| h.status = ProfileStatus::VpnDown);
    let resp = w.h.write("POST", &start).await;
    assert_problem(&resp, 409, "profile-unavailable");
    w.track(LOADED, TorrentPhase::Paused);
    assert_eq!(
        w.summary(LOADED).await["download"],
        json!({"state": "paused", "reason": "profile_unavailable"})
    );
    entry.update_health(|h| h.status = ProfileStatus::Active);

    // Over its files, or in its directory.
    let over = many_files("m", &["b"]);
    let mut body = torrent_download(&over);
    body["save_path"] = json!(own_dir);
    let resp = w.add(body).await;
    assert_problem(&resp, 409, "download-overlap");
    let detail = resp.problem().detail.unwrap();
    assert!(detail.contains(&hex(LOADED)), "{detail}");
    assert_eq!(w.h.state.registry.lookup(&infohash_of(&over)), None);
    w.h.assert_conformance();
}

/// What a download reports, for each thing that may stop it.
#[tokio::test]
async fn a_download_says_what_it_is_doing_and_why_it_is_not() {
    let w = World::new(&Coverage::new());
    let torrent = many_files("t", &["a", "b"]);
    let ih = w.downloading(&torrent, &["t/a", "t/b"]).await;
    let doing = |phase, gate| {
        w.gate(gate);
        w.track(ih, phase);
        let w = &w;
        async move {
            let torrent = w.summary(ih).await;
            let d = &torrent["download"];
            (
                torrent["phase"].as_str().unwrap().to_owned(),
                d["state"].as_str().unwrap().to_owned(),
                d["reason"].as_str().map(str::to_owned),
            )
        }
    };
    use TorrentPhase as P;
    let (space, missing) = (Gate::Held(Hold::LowSpace), Gate::Held(Hold::DirMissing));
    for (phase, gate, wire, state, reason) in [
        (P::Checking, Gate::Open, "checking", "checking", None),
        (
            P::Downloading,
            Gate::Open,
            "incomplete",
            "downloading",
            None,
        ),
        (P::Paused, Gate::Open, "paused", "paused", None),
        (P::Errored, Gate::Open, "errored", "stopped", Some("error")),
        (
            P::DiskError,
            Gate::Open,
            "disk_error",
            "stopped",
            Some("disk_error"),
        ),
        (
            P::DiskFull,
            space,
            "disk_error",
            "stopped",
            Some("low_space"),
        ),
        (
            P::Incomplete,
            missing,
            "incomplete",
            "stopped",
            Some("dir_missing"),
        ),
    ] {
        let got = doing(phase, gate).await;
        let want = (wire.to_owned(), state.to_owned(), reason.map(str::to_owned));
        assert_eq!(got, want, "{phase:?} {gate:?}");
    }

    // Its totals, and the feed's fingerprint moving with a reason alone.
    w.gate(Gate::Open);
    w.track(ih, P::Incomplete);
    let before = crate::http::v1::server::fingerprint(&w.h.state);
    w.gate(missing);
    w.track(ih, P::Incomplete);
    assert_ne!(before, crate::http::v1::server::fingerprint(&w.h.state));
    let h = handle(&w.d, ih);
    w.d.set_download_counters(
        h,
        DownloadCounters {
            total_wanted: 2,
            total_wanted_done: 1,
            all_time_download: 5,
            failed_bytes: 3,
            redundant_bytes: 4,
            download_payload_rate: 6,
            ..Default::default()
        },
    );
    assert_eq!(
        w.summary(ih).await["session"]["download_totals"],
        json!({
            "wanted": 2, "wanted_done": 1, "downloaded": 5,
            "failed": 3, "redundant": 4, "payload_rate": 6,
        })
    );
    w.d.inject_error("download_counters", injected("download_counters"));
    let torrent = w.summary(ih).await;
    assert_eq!(torrent["session"]["download_totals"], Value::Null);
    assert!(torrent["session"]["save_path"].is_string());

    // One that has all it wants, and then has a write fail after all.
    w.gate(Gate::Open);
    let ih = w.downloading(&many_files("u", &["a"]), &["u/a"]).await;
    w.d.set_download_counters(
        handle(&w.d, ih),
        DownloadCounters {
            total_wanted: 1,
            total_wanted_done: 1,
            ..Default::default()
        },
    );
    let hdr = w.hdr(ih, AlertKind::TorrentFinished);
    w.on_alert(&Alert::TorrentFinished { hdr });
    w.track(ih, P::Idle);
    assert_eq!(
        w.summary(ih).await["download"],
        json!({"state": "finishing", "reason": null})
    );
    for (error_code, reason) in [
        (libc::ENOSPC, "disk_full"),
        (libc::EDQUOT, "quota_exceeded"),
        (libc::EROFS, "write_refused"),
    ] {
        w.on_alert(&Alert::FileError {
            hdr: w.hdr(ih, AlertKind::FileError),
            error_code,
            filename: "u/a".into(),
            operation: "file_write".into(),
            message: String::new(),
        });
        for (phase, state) in [
            (P::Incomplete, "stopped"),
            (P::DiskError, "stopped"),
            (P::Paused, "paused"),
        ] {
            w.track(ih, phase);
            assert_eq!(
                w.summary(ih).await["download"],
                json!({"state": state, "reason": reason}),
                "{phase:?}"
            );
        }
        // Paused by libtorrent, with its error, and not by the operator.
        w.h.state.state.update(&ih, |st| st.has_error = true);
        assert_eq!(
            w.summary(ih).await["download"],
            json!({"state": "stopped", "reason": reason})
        );
    }

    // An error that stops no write as such, of a file and of the torrent.
    let ih = w.downloading(&many_files("v", &["a"]), &["v/a"]).await;
    let error_paused = json!({"state": "stopped", "reason": "error"});
    w.track(ih, P::Paused);
    w.h.state.state.update(&ih, |st| st.has_error = true);
    assert_eq!(w.summary(ih).await["download"], error_paused);
    w.track(ih, P::Downloading);
    w.on_alert(&Alert::FileError {
        hdr: w.hdr(ih, AlertKind::FileError),
        error_code: libc::EIO,
        filename: "v/a".into(),
        operation: "file_write".into(),
        message: String::new(),
    });
    w.h.state.state.update(&ih, |st| st.phase = P::Paused);
    assert_eq!(
        w.summary(ih).await["download"],
        json!({"state": "stopped", "reason": "disk_error"})
    );
}

#[tokio::test]
async fn a_torrents_download_is_added_paused_for_its_check_and_recorded() {
    let w = World::new(&Coverage::new());
    let torrent = many_files("t", &["a"]);
    let ih = w.downloading(&torrent, &["t/a"]).await;
    let flags = w.added_with(ih).unwrap();
    assert!(flags.contains(TorrentFlags::PAUSED), "{flags:?}");
    assert!(!flags.contains(TorrentFlags::UPLOAD_MODE), "{flags:?}");
    assert_eq!(w.h.state.checks.depth(), 1);
    let store = &w.h.state.torrents;
    assert!(store.is_download(&d(), &ih).unwrap());
    let at = store.read_save_path(&d(), &ih).unwrap();
    assert_eq!(at.as_deref(), w.downloads().to_str());
    assert!(store.exists(&d(), &ih));

    // The session refusing one leaves nothing of it behind.
    let refused = many_files("r", &["a"]);
    let error = injected("add_torrent_download");
    w.d.inject_error("add_torrent_download", error);
    let resp = w.add(torrent_download(&refused)).await;
    assert_problem(&resp, 500, "internal");
    let ih = infohash_of(&refused);
    assert_eq!(w.h.state.registry.lookup(&ih), None);
    assert_eq!(store.read_save_path(&d(), &ih).unwrap(), None);
    assert_eq!(w.h.state.checks.depth(), 1);
    w.add(torrent_download(&refused))
        .await
        .assert_status(StatusCode::CREATED);
}

/// Every way two torrents come to share a file, and the ones that do not.
#[tokio::test]
async fn a_download_over_another_torrents_files_is_refused() {
    let w = World::new(&Coverage::new());
    let (library, downloads) = (w.dir.path().join("library"), w.downloads());
    let refused = |body: Value| {
        let w = &w;
        async move {
            let resp = w.add(body).await;
            assert_problem(&resp, 409, "download-overlap");
            resp.problem().detail.unwrap()
        }
    };

    // In progress, by a file, by a directory where it has a file, and by one
    // just added whose alert is still to come.
    let first = w.downloading(&many_files("t", &["a/x"]), &["t/a/x"]).await;
    for files in [&["a/x"][..], &["b", "a/x"], &["a"], &["a/x/y"]] {
        let mut torrent = many_files("t", files);
        // Another info-hash for the same names.
        torrent.splice(1..1, b"7:comment1:c".iter().copied());
        let at = torrent.len() - 5;
        torrent[at] = b'!';
        let detail = refused(torrent_download(&torrent)).await;
        assert!(detail.contains(&hex(first)), "{files:?}: {detail}");
    }
    w.h.state.state.settle_removal(&d(), &first, |_| {});
    assert!(w.h.state.state.get(&first).is_none());

    // A completed one, whose save path is still there.
    let done = InfoHash([0x21; 20]);
    w.seed(done, &downloads, Some(&["done/f"]));
    let detail = refused(torrent_download(&many_files("done", &["f"]))).await;
    assert!(detail.contains(&hex(done)), "{detail}");
    // A magnet given its directory, and one above it.
    let mut body = magnet_download(ADDING);
    body["save_path"] = json!(downloads.join("done"));
    refused(body.clone()).await;
    // Whose own files are unknown.
    let unknown = InfoHash([0x22; 20]);
    w.seed(unknown, &downloads.join("u"), None);
    refused(torrent_download(&many_files("u", &["f"]))).await;
    body["save_path"] = json!(downloads.join("u/deeper"));
    refused(body.clone()).await;

    // Reached through a symlink from outside.
    std::os::unix::fs::symlink(&downloads, library.join("link")).unwrap();
    let linked = InfoHash([0x23; 20]);
    w.seed(linked, &library.join("link"), Some(&["l/f"]));
    refused(torrent_download(&many_files("l", &["f"]))).await;

    // No session holds it: by what is recorded for it, and refused where
    // nothing is.
    let unloaded = many_files("n", &["f"]);
    let ih = infohash_of(&unloaded);
    let s = &w.h.state;
    s.registry.assign(ih, d()).unwrap();
    let detail = refused(torrent_download(&many_files("z", &["f"]))).await;
    assert!(detail.contains("cannot be told"), "{detail}");
    let at = downloads.to_str().unwrap();
    s.torrents.write_save_path(&d(), &ih, at).unwrap();
    s.torrents.write(&d(), &ih, &unloaded).unwrap();
    let mut other = many_files("n", &["f", "g"]);
    refused(torrent_download(&other)).await;

    // Somewhere else altogether, by the same names; and beside them all.
    w.seed(InfoHash([0x24; 20]), &library, Some(&["free/f"]));
    other = many_files("free", &["f"]);
    w.add(torrent_download(&other))
        .await
        .assert_status(StatusCode::CREATED);
    w.session_has(&w.d, infohash_of(&other), &downloads, Some(&["free/f"]));
    body["save_path"] = json!(downloads.join("own"));
    w.add(body).await.assert_status(StatusCode::CREATED);
}

/// A download the session took and that could not be recorded as one is taken
/// out again, and nothing of it is left.
#[tokio::test]
async fn a_download_that_cannot_be_recorded_is_taken_out_again() {
    let w = World::with(&Coverage::new(), |s, dir| {
        s.torrents = Arc::new(torrentd_engine::FsTorrentStore::new(dir.join("torrents")));
    });
    let torrent = many_files("t", &["a"]);
    let ih = infohash_of(&torrent);
    let store = &w.h.state.torrents;
    // A directory where the record is written before it is renamed.
    let of_d = w.dir.path().join("torrents").join("d");
    let in_the_way = of_d.join(format!("{}.download.tmp", hex(ih)));
    std::fs::create_dir_all(&in_the_way).unwrap();

    let resp = w.add(torrent_download(&torrent)).await;
    assert_problem(&resp, 500, "internal");
    let removed = |c: &RecordedCall| matches!(c, RecordedCall::RemoveTorrent { handle, delete_files: false } if handle.infohash == ih);
    assert!(w.d.calls().iter().any(removed), "{:?}", w.d.calls());
    assert_eq!(w.h.state.registry.lookup(&ih), None, "its claim");
    assert_eq!(store.read_save_path(&d(), &ih).unwrap(), None);
    assert!(!store.is_download(&d(), &ih).unwrap());
    assert!(w.h.state.state.downloads().is_empty());
    assert_eq!(w.h.state.checks.depth(), 0, "its first check");

    // So that it can be added once that has passed.
    std::fs::remove_dir(&in_the_way).unwrap();
    w.h.state.state.settle_removal(&d(), &ih, |_| {});
    let resp = w.add(torrent_download(&torrent)).await;
    resp.assert_status(StatusCode::CREATED);
    assert!(store.is_download(&d(), &ih).unwrap());
}

/// A file the pool index has a torrent claiming is not a download's to write,
/// though no torrent the daemon has is at it; and where the index cannot say,
/// nothing already on disk is.
#[tokio::test]
async fn a_download_over_a_file_the_pool_index_claims_is_refused() {
    let w = World::with(&Coverage::new(), |s, dir| {
        let cfg = crate::config::Config::minimal_for_tests(dir, false);
        s.pool = crate::pool_service::PoolService::open(&cfg).unwrap();
    });
    let (root, downloads) = (w.dir.path().join("pool"), w.downloads());
    std::fs::create_dir(downloads.join("t")).unwrap();
    std::fs::write(downloads.join("t/a"), b"x").unwrap();
    // The root reaches it by another path: it has one name all the same.
    std::os::unix::fs::symlink(downloads.join("t"), root.join("t")).unwrap();
    let on_disk = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(downloads.join("t/a"))
            .map(|m| (m.dev(), m.ino()))
            .unwrap()
    };
    let claimant = "ab".repeat(20);
    let pool = w.h.state.pool.clone().unwrap();
    let claim = |rel: &str| {
        let root_id = pool.roots()[0].0;
        pool.with_store_mut(|st| {
            st.upsert_torrent(
                &torrentd_pool::PoolTorrent {
                    infohash: claimant.clone(),
                    infohash_v1: None,
                    infohash_v2: None,
                    name: "t".into(),
                    total_size: 1,
                    num_files: 1,
                    source_path: w.dir.path().join("library/t.torrent"),
                    fastresume_path: None,
                    declared_save_path: None,
                    category: None,
                    tags: vec![],
                    profile: None,
                },
                0,
            )?;
            let file = torrentd_pool::PoolFile {
                root_id,
                rel_path: rel.to_owned(),
                size: 1,
                mtime_ns: 0,
                dev: on_disk.0,
                ino: on_disk.1,
                v2_root: None,
            };
            st.replace_root_files(root_id, &[file], 0)?;
            st.replace_claims(&claimant, &[(root_id, rel.to_owned())])
        })
        .unwrap();
    };
    let torrent = many_files("t", &["a"]);
    let mut magnet = magnet_download(ADDING);
    magnet["save_path"] = json!(downloads.join("t"));

    claim("t/a");
    for body in [torrent_download(&torrent), magnet] {
        let resp = w.add(body).await;
        assert_problem(&resp, 409, "download-overlap");
        let detail = resp.problem().detail.unwrap();
        let claimed = root.join("t/a");
        assert!(detail.contains(claimed.to_str().unwrap()), "{detail}");
    }
    assert!(w.d.calls().is_empty());

    let index = rusqlite::Connection::open(w.dir.path().join("pool.db")).unwrap();
    index
        .execute_batch("ALTER TABLE claim RENAME TO hidden;")
        .unwrap();
    let resp = w.add(torrent_download(&torrent)).await;
    assert_problem(&resp, 409, "download-overlap");
    let detail = resp.problem().detail.unwrap();
    assert!(detail.contains("index could not be read"), "{detail}");
    // One with nothing on disk yet has nothing to ask it of.
    let resp = w.add(torrent_download(&many_files("new", &["a"]))).await;
    resp.assert_status(StatusCode::CREATED);
    w.session_has(
        &w.d,
        infohash_of(&many_files("new", &["a"])),
        &downloads,
        Some(&["new/a"]),
    );
    index
        .execute_batch("ALTER TABLE hidden RENAME TO claim;")
        .unwrap();

    // Indexed by an identity that is another file's by now.
    claim("gone/a");
    let resp = w.add(torrent_download(&torrent)).await;
    resp.assert_status(StatusCode::CREATED);
}

/// What is on disk already is written to only where it is a plain file with
/// one name.
#[tokio::test]
async fn a_download_is_not_written_through_what_leads_elsewhere() {
    let w = World::new(&Coverage::new());
    let (library, downloads) = (w.dir.path().join("library"), w.downloads());
    std::fs::write(library.join("precious"), b"x").unwrap();
    let dir = |name: &str| {
        let dir = downloads.join(name);
        std::fs::create_dir(&dir).unwrap();
        dir
    };
    std::os::unix::fs::symlink(library.join("precious"), dir("sym").join("f")).unwrap();
    std::fs::hard_link(library.join("precious"), dir("hard").join("f")).unwrap();
    std::fs::create_dir(dir("dir").join("f")).unwrap();
    std::fs::write(dir("plain").join("f"), b"y").unwrap();
    std::os::unix::fs::symlink(&library, downloads.join("away")).unwrap();

    for (name, slug) in [
        ("sym", "path-not-confined"),
        ("hard", "download-overlap"),
        ("dir", "download-overlap"),
        ("away", "path-not-confined"),
        (".torrentd-trash", "path-not-confined"),
    ] {
        let status = if slug == "download-overlap" { 409 } else { 422 };
        let resp = w.add(torrent_download(&many_files(name, &["f"]))).await;
        assert_problem(&resp, status, slug);
    }
    // The marker, which a torrent of one file may be named as.
    let marker = crate::download_dir::MARKER;
    let named = format!(
        "d4:infod6:lengthi1e4:name{}:{marker}12:piece lengthi16384e6:pieces20:{}ee",
        marker.len(),
        "x".repeat(20)
    );
    let resp = w.add(torrent_download(named.as_bytes())).await;
    assert_problem(&resp, 422, "path-not-confined");

    for (n, (name, taken)) in [("sym", false), ("hard", false), ("plain", true)]
        .into_iter()
        .enumerate()
    {
        let mut body = magnet_download(InfoHash([0x30 + n as u8; 20]));
        body["save_path"] = json!(downloads.join(name));
        let resp = w.add(body).await;
        if taken {
            resp.assert_status(StatusCode::CREATED);
        } else {
            assert_problem(&resp, 409, "download-overlap");
        }
    }
    assert_eq!(std::fs::read(library.join("precious")).unwrap(), b"x");
}

/// `delete_files` on a download takes its files, what it has of them, and its
/// part file, and nothing else; with no pool and no `allow_mutations`.
#[tokio::test]
async fn deleting_a_download_with_its_files_moves_only_its_own() {
    let w = World::new(&Coverage::new());
    let downloads = w.downloads();
    let torrent = many_files("t", &["a/x", "b/y", "never"]);
    let ih = w
        .downloading(&torrent, &["t/a/x", "t/b/y", "t/never"])
        .await;
    let part = format!(".{}.parts", hex(ih));
    std::fs::create_dir_all(downloads.join("t/a")).unwrap();
    std::fs::create_dir_all(downloads.join("t/b")).unwrap();
    for ours in ["t/a/x", "t/b/y", &part] {
        std::fs::write(downloads.join(ours), ours).unwrap();
    }
    let theirs = [
        "t/b/notes".to_owned(),
        "other".to_owned(),
        crate::download_dir::MARKER.to_owned(),
        format!(".{}.parts", hex(LOADED)),
    ];
    for theirs in &theirs {
        std::fs::write(downloads.join(theirs), theirs).unwrap();
    }

    // Unconfirmed, it is refused as every other is.
    let bare = format!("/v1/torrents/{}?delete_files=true", hex(ih));
    let resp = w.h.write("DELETE", &bare).await;
    assert_problem(&resp, 422, "delete-unconfirmed");
    // Another has one of the files, or may; or one is no plain file; or the
    // disk is away.
    let other = InfoHash([0x41; 20]);
    w.seed(other, &downloads, Some(&["t/a/x"]));
    assert_problem(&w.delete_files(ih).await, 409, "payload-shared");
    w.session_has(&w.p, other, &downloads, Some(&["elsewhere"]));
    std::os::unix::fs::symlink("/etc/passwd", downloads.join("t/never")).unwrap();
    assert_problem(&w.delete_files(ih).await, 409, "payload-untrashable");
    std::fs::remove_file(downloads.join("t/never")).unwrap();
    w.gate(Gate::Held(Hold::DirMissing));
    assert_problem(&w.delete_files(ih).await, 409, "payload-untrashable");
    w.gate(Gate::Open);
    let removes = |w: &World| {
        let calls = w.d.calls();
        calls
            .iter()
            .any(|c| matches!(c, RecordedCall::RemoveTorrent { .. }))
    };
    assert!(!removes(&w), "a refusal changes nothing");

    let resp = w.delete_files_settled(ih).await;
    resp.assert_status(StatusCode::NO_CONTENT);
    let buckets: Vec<_> = std::fs::read_dir(downloads.join(".torrentd-trash"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(buckets.len(), 1, "{buckets:?}");
    for ours in ["t/a/x", "t/b/y", &part] {
        assert!(!downloads.join(ours).exists(), "{ours}");
        let kept = std::fs::read(buckets[0].join(ours)).unwrap();
        assert_eq!(kept, ours.as_bytes());
    }
    for theirs in &theirs {
        let kept = std::fs::read(downloads.join(theirs)).unwrap();
        assert_eq!(kept, theirs.as_bytes());
    }
    assert!(!downloads.join("t/a").exists(), "left empty, and removed");
    assert_eq!(w.h.state.registry.lookup(&ih), None);
    assert!(!w.h.state.torrents.is_download(&d(), &ih).unwrap());
}

/// A session that does not confirm the removal may still write the files: none
/// is moved, and the answer says so of a torrent that is gone all the same.
#[tokio::test]
async fn a_download_its_session_does_not_let_go_of_keeps_its_files() {
    let w = World::new(&Coverage::new());
    let ih = w.downloading(&many_files("t", &["a"]), &["t/a"]).await;
    let at = w.downloads().join("t/a");
    std::fs::create_dir(w.downloads().join("t")).unwrap();
    std::fs::write(&at, b"half").unwrap();

    let resp = w.delete_files(ih).await;
    assert_problem(&resp, 500, "internal");
    let detail = resp.problem().detail.unwrap();
    assert!(detail.contains("none was moved to the trash"), "{detail}");
    assert!(detail.contains(w.downloads().to_str().unwrap()), "{detail}");
    assert_eq!(std::fs::read(&at).unwrap(), b"half");
    assert!(!w.downloads().join(".torrentd-trash").exists());
    assert_eq!(w.h.state.registry.lookup(&ih), None);
    let removes = w.d.calls().into_iter();
    let removes = removes.filter(|c| matches!(c, RecordedCall::RemoveTorrent { .. }));
    assert_eq!(removes.count(), 1);
}

/// A plain delete leaves the files, and the torrent added again goes on from
/// them.
#[tokio::test]
async fn a_removed_download_can_be_added_over_its_own_files_again() {
    let w = World::new(&Coverage::new());
    let torrent = many_files("t", &["a"]);
    let ih = w.downloading(&torrent, &["t/a"]).await;
    std::fs::create_dir(w.downloads().join("t")).unwrap();
    std::fs::write(w.downloads().join("t/a"), b"half").unwrap();
    let path = format!("/v1/torrents/{}", hex(ih));
    let resp = w.h.write("DELETE", &path).await;
    resp.assert_status(StatusCode::NO_CONTENT);
    assert_eq!(std::fs::read(w.downloads().join("t/a")).unwrap(), b"half");

    // Not before its session has let it go.
    let resp = w.add(torrent_download(&torrent)).await;
    assert_problem(&resp, 409, "torrent-exists");
    assert_eq!(w.h.state.registry.lookup(&ih), None);
    w.h.state.state.settle_removal(&d(), &ih, |_| {});
    let resp = w.add(torrent_download(&torrent)).await;
    resp.assert_status(StatusCode::CREATED);
}

#[test]
fn a_removal_that_is_not_confirmed_is_not_waited_for_forever() {
    let state = torrentd_engine::StateMap::new();
    let h = TorrentHandle {
        id: 1,
        infohash: LOADED,
    };
    let short = Duration::from_millis(30);
    assert!(crate::download_files::settled(&state, &d(), h, short));
    state.insert(LOADED, TorrentState::newly_added(h, d(), Instant::now()));
    assert!(!crate::download_files::settled(&state, &d(), h, short));
}
