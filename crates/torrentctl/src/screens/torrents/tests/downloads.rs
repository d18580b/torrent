//! Downloads: how the screen adds, shows and controls them.

use super::*;

/// Torrent `n` as a download, `state` for `reason`.
fn download(n: u8, state: &str, reason: Option<&str>) -> serde_json::Value {
    let mut value = summary(n, "acct_a", "incomplete");
    value["progress"] = json!(0.25);
    value["is_finished"] = json!(false);
    value["download_rate"] = json!(if state == "downloading" { 3_145_728 } else { 0 });
    value["download"] = json!({"state": state, "reason": reason});
    value
}

/// The list holding `items`.
fn listing(items: Vec<serde_json::Value>) -> State {
    let mut state = loaded(1..2, None);
    testing::with_ctx(None, |ctx| {
        refresh(&mut state, ctx);
        let page = testing::from_json(json!({"items": items, "next_cursor": null}));
        let msg = page_msg(&state, true, Ok(page));
        update(&mut state, msg, ctx);
    });
    state
}

/// `value`, open, its session counting `downloaded` bytes from peers.
fn open(value: serde_json::Value, downloaded: u64) -> State {
    let mut state = listing(vec![value.clone()]);
    let mut record = value;
    record["session"] = json!({
        "name": "debian-13.1.0-amd64-netinst.iso", "total_size": 792_723_456,
        "save_path": "/srv/downloads/acct_a", "upload_limit_bytes_per_sec": null,
        "added_at": "2026-09-01T08:30:00Z",
        "download_totals": {
            "wanted": 792_723_456, "wanted_done": 198_180_864, "downloaded": downloaded,
            "failed": 1_048_576, "redundant": 16_384, "payload_rate": 3_000_000,
        },
    });
    testing::with_ctx(None, |ctx| {
        update(&mut state, Msg::Open, ctx);
        let hash = state.detail.as_ref().unwrap().hash.clone();
        let result = Ok(testing::from_json(record));
        update(&mut state, Msg::Torrent { hash, result }, ctx);
    });
    state
}

fn screen(state: &State, w: u16, h: u16) -> String {
    testing::render(w, h, None, |ctx, frame, area| view(state, ctx, frame, area))
}

#[test]
fn the_list_shows_what_a_download_does_and_not_that_it_is_incomplete() {
    let state = listing(vec![
        download(1, "downloading", None),
        download(2, "stopped", Some("low_space")),
        download(3, "awaiting_selection", None),
        download(4, "awaiting_metadata", None),
        // Not a download: nothing will ever fetch what it lacks.
        summary(5, "acct_a", "incomplete"),
        summary(6, "acct_a", "seeding"),
    ]);
    snapshot("downloads_list", &state, &[(80, 24), (160, 48)], true);
    let screen = screen(&state, 80, 24);
    assert_eq!(screen.matches("incomplete").count(), 1, "{screen}");
    assert!(screen.contains("↓ rate"), "even on 80 columns:\n{screen}");
}

#[test]
fn a_download_shows_how_far_it_is() {
    let state = open(download(1, "downloading", None), 199_229_440);
    snapshot("downloads_overview", &state, &[(80, 24), (160, 48)], true);
}

#[test]
fn every_reason_is_said_whole() {
    for reason in types::TorrentDownloadReason::ALL {
        let name = reason.to_string();
        let state = open(download(1, "stopped", Some(&name)), 0);
        for (w, h) in [(80, 24), (160, 48)] {
            let screen = screen(&state, w, h);
            let row = screen.lines().find(|l| l.contains("because")).unwrap();
            let said = detail::reason_text(*reason);
            assert!(row.contains(said), "{name} at {w}:\n{screen}");
            assert!(screen.contains("added"), "the last row fits:\n{screen}");
        }
    }
}

#[test]
fn a_completed_download_is_shown_as_a_seed_that_came_from_peers() {
    let state = open(summary(1, "acct_a", "seeding"), 792_723_456);
    let screen = screen(&state, 80, 24);
    assert!(screen.contains("● seeding"), "{screen}");
    assert!(screen.contains("downloaded  756.0 MiB"), "{screen}");
    assert!(!screen.contains("wanted"), "{screen}");
}

#[test]
fn files_are_chosen_and_the_download_started() {
    let daemon = testing::Recorder::start("204 No Content", "");
    let mut state = open(download(1, "awaiting_selection", None), 0);
    assert!(screen(&state, 80, 24).contains("choose its files"));
    with_files(&mut state);
    state.detail.as_mut().unwrap().files_selected = 2;
    assert!(screen(&state, 80, 24).contains("then s starts it"));

    let effects = testing::with_api(&daemon.api(), None, |ctx| {
        let mut effects = Vec::new();
        for c in ['+', 's'] {
            let msg = on_key(&state, testing::key(KeyCode::Char(c))).unwrap();
            effects.extend(update(&mut state, msg, ctx));
        }
        effects
    });
    testing::run(effects);
    let h = hash(1);
    assert_eq!(
        daemon.lines(),
        [
            format!("PUT /v1/torrents/{h}/files/2/priority"),
            format!("POST /v1/torrents/{h}/start"),
        ]
    );
}

/// The daemon needs `[pool] allow_mutations` only for what is outside a
/// `download_dir`.
#[test]
fn a_downloads_files_are_deleted_without_pool_mutations() {
    let mut states = [
        listing(vec![download(1, "downloading", None)]),
        open(download(1, "stopped", Some("disk_full")), 0),
        open(summary(1, "acct_a", "seeding"), 792_723_456),
    ];
    let server = testing::server(true, false);
    for state in &mut states {
        testing::with_ctx(Some(&server), |ctx| {
            let msg = on_key(state, testing::key(KeyCode::Char('D'))).unwrap();
            assert!(update(state, msg, ctx).is_empty(), "no refusal");
        });
        assert!(matches!(
            state.confirm,
            Some((_, Pending::Act(Action::RemoveFiles, _)))
        ));
        // Its files may have been moved into the pool since.
        let screen = screen(state, 80, 24);
        assert!(screen.contains("download_dir"), "{screen}");
        assert!(screen.contains("or pool"), "{screen}");
    }

    let mut seed = open(summary(1, "acct_a", "seeding"), 0);
    testing::with_ctx(Some(&server), |ctx| {
        update(&mut seed, Msg::Act(Action::RemoveFiles), ctx);
    });
    assert!(seed.confirm.is_none(), "it was never a download");
}

#[test]
fn the_dialog_offers_a_download_and_shows_its_refusal() {
    let mut state = loaded(1..8, None);
    testing::with_ctx(None, |ctx| {
        dialog(&mut state, ctx);
        let press = |state: &mut State, code| {
            update(state, Msg::AddKey(testing::key(code)), ctx);
        };
        let chosen = |state: &State| state.add.as_ref().unwrap().download;
        assert_eq!(chosen(&state), add::Download::No, "never by default");
        press(&mut state, KeyCode::Down);
        press(&mut state, KeyCode::Right);
        press(&mut state, KeyCode::Down);
        press(&mut state, KeyCode::Right);
        assert_eq!(chosen(&state), add::Download::All);
        press(&mut state, KeyCode::Right);
        assert_eq!(chosen(&state), add::Download::Choose);

        let add = state.add.as_mut().unwrap();
        add.source = Input::new("magnet:?xt=urn:btih:abc".into());
        add.submitting = Some(1);
        let refusal = api(
            "downloads-not-allowed",
            "the profile names no download_dir, so nothing may be downloaded into it",
        );
        let msg = Msg::Added {
            request: 1,
            result: Err(refusal),
        };
        update(&mut state, msg, ctx);
    });
    snapshot("downloads_add", &state, &[(80, 24)], true);

    let e = refused(
        add::SourceKind::Magnet,
        "",
        api("download-dir-unavailable", "missing"),
    );
    assert!(e.download.is_some());
    let e = refused(
        add::SourceKind::Magnet,
        "",
        api("download-overlap", "acct_b has data/a"),
    );
    assert_eq!(e.general.as_deref(), Some("Refused: acct_b has data/a"));
}

#[test]
fn an_add_that_waits_for_its_files_says_what_to_do_next() {
    for (choice, told) in [(add::Download::All, false), (add::Download::Choose, true)] {
        let mut state = loaded(1..4, None);
        let effects = testing::with_ctx(None, |ctx| {
            update(&mut state, Msg::OpenAdd, ctx);
            let add = state.add.as_mut().unwrap();
            add.submitting = Some(1);
            add.download = choice;
            let msg = Msg::Added {
                request: 1,
                result: Ok(torrent(2, true)),
            };
            update(&mut state, msg, ctx)
        });
        let msgs = testing::run(effects);
        let Some(crate::app::Msg::Toast(toast)) = msgs.first() else {
            panic!("a toast: {msgs:?}");
        };
        assert_eq!(toast.text.contains("`s` starts it"), told, "{}", toast.text);
    }
}
