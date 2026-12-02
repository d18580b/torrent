//! Adoption: the dry run, applying what it previewed, and its refusals.

use super::*;

#[test]
fn adopting_previews_a_dry_run_then_applies_the_same_request() {
    let mut state = with_library(6, None);
    press(&mut state, KeyCode::Char(' '), true);
    press(&mut state, KeyCode::Char(' '), true);
    assert_eq!(
        press(&mut state, KeyCode::Char('a'), true),
        1,
        "the profiles are fetched"
    );
    assert!(capturing(&state));
    let serial = state.adopt.as_ref().unwrap().serial;
    let dialog = state.adopt.as_ref().unwrap();
    assert_eq!(
        dialog.selector,
        adopt::Selector::Infohashes(vec![hash(1), hash(2)])
    );

    send(
        &mut state,
        Msg::Adopt(adopt::Msg::Profiles {
            serial,
            result: Ok(profiles()),
        }),
        true,
    );
    let dialog = state.adopt.as_ref().unwrap();
    assert_eq!(
        dialog.profiles.as_deref(),
        Some(&["acct_a".to_owned(), "acct_c".to_owned()][..]),
        "active only"
    );

    assert_eq!(
        press(&mut state, KeyCode::Enter, true),
        0,
        "no profile is chosen for the operator"
    );
    assert!(state.adopt.as_ref().unwrap().profile.is_none());
    press(&mut state, KeyCode::Char('j'), true);
    press(&mut state, KeyCode::Char('j'), true);
    press(&mut state, KeyCode::Char('k'), true);
    assert_eq!(state.adopt.as_ref().unwrap().profile, Some(0));
    assert_eq!(press(&mut state, KeyCode::Enter, true), 1, "the dry run");
    assert!(matches!(
        state.adopt.as_ref().unwrap().stage,
        adopt::Stage::Previewing
    ));

    let stale = adopt::Msg::Answered {
        serial: serial - 1,
        dry_run: true,
        result: Ok(adoption(true)),
    };
    send(&mut state, Msg::Adopt(stale), true);
    assert!(
        matches!(
            state.adopt.as_ref().unwrap().stage,
            adopt::Stage::Previewing
        ),
        "another dialog's answer"
    );

    let answer = adopt::Msg::Answered {
        serial,
        dry_run: true,
        result: Ok(adoption(true)),
    };
    send(&mut state, Msg::Adopt(answer), true);
    assert!(matches!(
        state.adopt.as_ref().unwrap().stage,
        adopt::Stage::Preview(_)
    ));

    assert_eq!(
        press(&mut state, KeyCode::Enter, true),
        1,
        "the real request"
    );
    assert!(matches!(
        state.adopt.as_ref().unwrap().stage,
        adopt::Stage::Applying(_)
    ));
    assert_eq!(press(&mut state, KeyCode::Esc, true), 0);
    assert!(
        state.adopt.is_some(),
        "the real request cannot be walked away from"
    );

    let answer = adopt::Msg::Answered {
        serial,
        dry_run: false,
        result: Ok(adoption(false)),
    };
    assert_eq!(
        send(&mut state, Msg::Adopt(answer), true),
        2,
        "a toast and a library reload"
    );
    assert!(matches!(
        state.adopt.as_ref().unwrap().stage,
        adopt::Stage::Done(_)
    ));
    assert!(state.library.marks.is_empty());
    press(&mut state, KeyCode::Enter, true);
    assert!(state.adopt.is_none());
}

/// The preview of a large adoption can take longer than the 15s request
/// timeout; it is not given up on, any more than the adoption itself.
#[test]
fn the_adoption_preview_outlasts_the_request_timeout() {
    let mut state = with_library(1, None);
    press(&mut state, KeyCode::Char('a'), true);
    let serial = state.adopt.as_ref().unwrap().serial;
    send(
        &mut state,
        Msg::Adopt(adopt::Msg::Profiles {
            serial,
            result: Ok(profiles()),
        }),
        true,
    );
    press(&mut state, KeyCode::Char('j'), true);

    // A daemon that takes the request and is still working on it.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", busy.local_addr().expect("an address"));
    let api = crate::api::Api::new(&url, Some("tdp_test")).expect("a valid URL");
    let msg = on_key(&state, testing::key(KeyCode::Enter)).expect("the dry run");
    let server = testing::server(true, true);
    let mut effects = testing::with_api(&api, Some(&server), |ctx| update(&mut state, msg, ctx));
    assert_eq!(effects.len(), 1, "the dry run");

    // The clock is paused: it moves only to the next deadline, so past the
    // request timeout the preview is still waiting for its answer.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a test runtime");
    let past_the_timeout = crate::api::REQUEST_TIMEOUT * 4;
    let effect = effects.remove(0).0;
    let answered = runtime.block_on(async { tokio::time::timeout(past_the_timeout, effect).await });
    assert!(
        answered.is_err(),
        "the preview gave up on a daemon still working: {answered:?}"
    );
    drop(busy);
}

#[test]
fn a_refused_dry_run_returns_to_the_profile_and_says_why() {
    let mut state = with_library(1, None);
    press(&mut state, KeyCode::Char('a'), true);
    let serial = state.adopt.as_ref().unwrap().serial;
    send(
        &mut state,
        Msg::Adopt(adopt::Msg::Profiles {
            serial,
            result: Ok(profiles()),
        }),
        true,
    );
    press(&mut state, KeyCode::Char('j'), true);
    press(&mut state, KeyCode::Enter, true);
    let failure = problem(409, "profile-unavailable", Some("acct_a is vpn_down"));
    let answer = adopt::Msg::Answered {
        serial,
        dry_run: true,
        result: Err(failure),
    };
    assert_eq!(send(&mut state, Msg::Adopt(answer), true), 1, "a toast");
    let dialog = state.adopt.as_ref().unwrap();
    assert!(matches!(dialog.stage, adopt::Stage::Pick));
    assert_eq!(dialog.error.as_deref(), Some("Refused: acct_a is vpn_down"));
}

#[test]
fn an_adoption_lost_in_transit_is_not_offered_again() {
    let mut state = with_library(1, None);
    press(&mut state, KeyCode::Char('a'), true);
    let serial = state.adopt.as_ref().unwrap().serial;
    send(
        &mut state,
        Msg::Adopt(adopt::Msg::Profiles {
            serial,
            result: Ok(profiles()),
        }),
        true,
    );
    press(&mut state, KeyCode::Char('j'), true);
    press(&mut state, KeyCode::Enter, true);
    let preview = adopt::Msg::Answered {
        serial,
        dry_run: true,
        result: Ok(adoption(true)),
    };
    send(&mut state, Msg::Adopt(preview), true);
    press(&mut state, KeyCode::Enter, true);
    assert!(matches!(
        state.adopt.as_ref().unwrap().stage,
        adopt::Stage::Applying(_)
    ));

    // No answer: the daemon may have adopted them all the same.
    let failure = Failure::local("Cannot reach the daemon", None);
    let answer = adopt::Msg::Answered {
        serial,
        dry_run: false,
        result: Err(failure),
    };
    assert_eq!(send(&mut state, Msg::Adopt(answer), true), 1, "a toast");
    assert!(state.adopt.is_none(), "nothing left to send again");

    // A proxy's timeout is just as unclear.
    let mut state = with_library(1, None);
    press(&mut state, KeyCode::Char('a'), true);
    let serial = state.adopt.as_ref().unwrap().serial;
    send(
        &mut state,
        Msg::Adopt(adopt::Msg::Profiles {
            serial,
            result: Ok(profiles()),
        }),
        true,
    );
    press(&mut state, KeyCode::Char('j'), true);
    press(&mut state, KeyCode::Enter, true);
    let preview = adopt::Msg::Answered {
        serial,
        dry_run: true,
        result: Ok(adoption(true)),
    };
    send(&mut state, Msg::Adopt(preview), true);
    press(&mut state, KeyCode::Enter, true);
    let answer = adopt::Msg::Answered {
        serial,
        dry_run: false,
        result: Err(problem(504, "gateway-timeout", None)),
    };
    send(&mut state, Msg::Adopt(answer), true);
    assert!(state.adopt.is_none());

    // And so is a `408`: a deadline cut the request off, not the work. The
    // daemon's own carries `about:blank`.
    let mut state = with_library(1, None);
    press(&mut state, KeyCode::Char('a'), true);
    let serial = state.adopt.as_ref().unwrap().serial;
    send(
        &mut state,
        Msg::Adopt(adopt::Msg::Profiles {
            serial,
            result: Ok(profiles()),
        }),
        true,
    );
    press(&mut state, KeyCode::Char('j'), true);
    press(&mut state, KeyCode::Enter, true);
    let preview = adopt::Msg::Answered {
        serial,
        dry_run: true,
        result: Ok(adoption(true)),
    };
    send(&mut state, Msg::Adopt(preview), true);
    press(&mut state, KeyCode::Enter, true);
    let answer = adopt::Msg::Answered {
        serial,
        dry_run: false,
        result: Err(problem(408, "about:blank", None)),
    };
    assert_eq!(send(&mut state, Msg::Adopt(answer), true), 1, "a toast");
    assert!(
        state.adopt.is_none(),
        "a 408 is not offered again as a refusal"
    );
}

#[test]
fn a_preview_with_nothing_to_adopt_cannot_be_applied() {
    let mut state = with_library(1, None);
    press(&mut state, KeyCode::Char('a'), true);
    let serial = state.adopt.as_ref().unwrap().serial;
    send(
        &mut state,
        Msg::Adopt(adopt::Msg::Profiles {
            serial,
            result: Ok(profiles()),
        }),
        true,
    );
    press(&mut state, KeyCode::Char('j'), true);
    press(&mut state, KeyCode::Enter, true);
    let mut nothing = adoption(true);
    nothing.fast_path.clear();
    nothing.queued_for_verification.clear();
    send(
        &mut state,
        Msg::Adopt(adopt::Msg::Answered {
            serial,
            dry_run: true,
            result: Ok(nothing),
        }),
        true,
    );
    assert_eq!(press(&mut state, KeyCode::Enter, true), 0);
    assert_eq!(press(&mut state, KeyCode::Backspace, true), 0);
    assert!(
        matches!(state.adopt.as_ref().unwrap().stage, adopt::Stage::Pick),
        "back to the profile"
    );
}

/// The adopt dialog over the selected torrent, with `profiles` to choose
/// from.
fn picking(profiles: Vec<types::Profile>) -> State {
    let mut state = with_library(1, None);
    press(&mut state, KeyCode::Char('a'), true);
    let serial = state.adopt.as_ref().unwrap().serial;
    let msg = adopt::Msg::Profiles {
        serial,
        result: Ok(profiles),
    };
    send(&mut state, Msg::Adopt(msg), true);
    state
}

/// The daemon's answer to the open dialog's request.
fn answer(
    state: &mut State,
    dry_run: bool,
    result: Result<types::AdoptionResult, Failure>,
) -> usize {
    let serial = state.adopt.as_ref().unwrap().serial;
    let msg = adopt::Msg::Answered {
        serial,
        dry_run,
        result,
    };
    send(state, Msg::Adopt(msg), true)
}

/// The dialog previewing `result` for `acct_a`.
fn previewing(result: types::AdoptionResult) -> State {
    let mut state = picking(profiles());
    press(&mut state, KeyCode::Char('j'), true);
    assert_eq!(press(&mut state, KeyCode::Enter, true), 1, "the dry run");
    answer(&mut state, true, Ok(result));
    state
}

fn stage(state: &State) -> &adopt::Stage {
    &state.adopt.as_ref().expect("the dialog is open").stage
}

/// A dry run changes nothing, so however it failed there is nothing to
/// warn about: the dialog stays, to be asked again.
#[test]
fn a_failed_dry_run_keeps_the_dialog_whatever_the_failure() {
    let failures = [
        Failure::local("Cannot reach the daemon", None),
        problem(408, "about:blank", None),
        problem(500, "internal", None),
        problem(504, "gateway-timeout", None),
    ];
    for failure in failures {
        let shown = failure.message();
        let mut state = picking(profiles());
        press(&mut state, KeyCode::Char('j'), true);
        press(&mut state, KeyCode::Enter, true);
        assert_eq!(answer(&mut state, true, Err(failure)), 1, "a toast");
        assert!(matches!(stage(&state), adopt::Stage::Pick), "{shown}");
        let dialog = state.adopt.as_ref().unwrap();
        assert_eq!(dialog.error.as_deref(), Some(shown.as_str()));
        assert_eq!(dialog.profile, Some(0), "{shown}: the choice is kept");
    }
}

/// A refusal before anything changed goes back to the preview it refused,
/// to be sent again.
#[test]
fn a_refused_adoption_returns_to_its_preview() {
    let mut state = previewing(adoption(true));
    press(&mut state, KeyCode::Enter, true);
    let refusal = problem(409, "profile-unavailable", Some("acct_a is vpn_down"));
    assert_eq!(answer(&mut state, false, Err(refusal)), 1, "a toast");
    let adopt::Stage::Preview(preview) = stage(&state) else {
        panic!("the preview: {:?}", stage(&state));
    };
    assert_eq!(preview.fast_path, [hash(1), hash(3)]);
    let screen = shot(&state, 160, 48, true);
    assert!(screen.contains("✖ Refused: acct_a is vpn_down"), "{screen}");
    assert_eq!(
        press(&mut state, KeyCode::Enter, true),
        1,
        "it can be sent again"
    );
}

#[test]
fn choosing_a_profile_stays_within_the_ones_offered() {
    let mut state = picking(Vec::new());
    for code in [KeyCode::Char('j'), KeyCode::Char('k')] {
        press(&mut state, code, true);
        assert_eq!(
            state.adopt.as_ref().unwrap().profile,
            None,
            "nothing to choose"
        );
    }

    // Two take torrents: acct_a and acct_c.
    let mut state = picking(profiles());
    for expected in [0, 1, 1, 1] {
        press(&mut state, KeyCode::Char('j'), true);
        assert_eq!(state.adopt.as_ref().unwrap().profile, Some(expected));
    }
    for expected in [0, 0] {
        press(&mut state, KeyCode::Char('k'), true);
        assert_eq!(state.adopt.as_ref().unwrap().profile, Some(expected));
    }
}

/// One torrent to hand over is enough, however it would be handed over.
#[test]
fn a_preview_with_anything_to_adopt_can_be_applied() {
    for (fast_path, queued) in [(1, 0), (0, 1), (1, 1), (1, 2)] {
        let mut result = adoption(true);
        result.fast_path = (0..fast_path).map(|i| hash(i + 1)).collect();
        result.queued_for_verification = (0..queued).map(|i| hash(i + 5)).collect();
        let mut state = previewing(result);
        let screen = shot(&state, 160, 48, true);
        assert!(screen.contains("Enter adopt"), "{screen}");
        assert!(!screen.contains("nothing to adopt"), "{screen}");
        assert_eq!(
            press(&mut state, KeyCode::Enter, true),
            1,
            "{fast_path} at once and {queued} hashed first"
        );
        assert!(matches!(stage(&state), adopt::Stage::Applying(_)));
    }
}

#[test]
fn a_preview_with_nothing_to_adopt_offers_no_adoption() {
    let mut nothing = adoption(true);
    nothing.fast_path.clear();
    nothing.queued_for_verification.clear();
    let screen = shot(&previewing(nothing), 160, 48, true);
    assert!(!screen.contains("Enter adopt"), "{screen}");
    assert!(screen.contains("Esc close"), "{screen}");
    assert!(screen.contains("nothing to adopt"), "{screen}");
}

#[test]
fn the_dialog_shows_the_profiles_that_can_take_torrents_and_the_one_chosen() {
    let mut state = picking(profiles());
    let screen = shot(&state, 100, 30, true);
    assert!(!screen.contains("› acct"), "none is chosen yet: {screen}");
    assert!(screen.contains("  acct_a") && screen.contains("  acct_c"));
    assert!(!screen.contains("no active profile"), "{screen}");
    assert!(
        screen.contains("j/k choose a profile  Esc cancel"),
        "nothing to preview without a profile: {screen}"
    );

    press(&mut state, KeyCode::Char('j'), true);
    let screen = shot(&state, 100, 30, true);
    assert!(screen.contains("› acct_a"), "{screen}");
    assert!(screen.contains("  acct_c"), "{screen}");
    assert!(
        screen.contains("j/k profile  Enter preview  Esc cancel"),
        "{screen}"
    );

    let screen = shot(&picking(Vec::new()), 100, 30, true);
    assert!(
        screen.contains("no active profile can take torrents"),
        "{screen}"
    );
}

#[test]
fn a_finished_adoption_says_so_rather_than_showing_a_dry_run() {
    let mut state = previewing(adoption(true));
    press(&mut state, KeyCode::Enter, true);
    answer(&mut state, false, Ok(adoption(false)));
    let screen = shot(&state, 160, 48, true);
    assert!(screen.contains("Done:"), "{screen}");
    assert!(!screen.contains("Preview"), "{screen}");
    assert!(screen.contains("Enter close"), "{screen}");
}

#[test]
fn one_torrent_is_named_and_several_are_counted() {
    let state = picking(profiles());
    let screen = shot(&state, 100, 30, true);
    assert!(screen.contains("what  torrent 010101010101"), "{screen}");

    let mut state = with_library(2, None);
    press(&mut state, KeyCode::Char(' '), true);
    press(&mut state, KeyCode::Char(' '), true);
    press(&mut state, KeyCode::Char('a'), true);
    let screen = shot(&state, 100, 30, true);
    assert!(screen.contains("what  2 marked torrents"), "{screen}");
}

/// The hashes beside a count are the ones that fit the dialog, and an
/// ellipsis stands for the rest.
#[test]
fn an_adoption_lists_the_hashes_that_fit_and_marks_the_rest() {
    let listed = |width: u16, n: u8| {
        let mut result = adoption(true);
        result.fast_path = (1..=n).map(hash).collect();
        result.queued_for_verification.clear();
        let screen = shot(&previewing(result), width, 40, true);
        let row = screen
            .lines()
            .find_map(|l| l.split_once("seed at once (fast path)"))
            .unwrap_or_else(|| panic!("the fast path's row: {screen}"));
        let row = row.1.trim_end_matches([' ', '│']).trim().to_owned();
        row
    };
    // 86 columns leave the dialog 82 and the hashes 26: two of 13.
    assert_eq!(listed(86, 1), "010101010101");
    assert_eq!(listed(86, 2), "010101010101 020202020202");
    assert_eq!(listed(86, 3), "010101010101 020202020202 …");
    // One column fewer has room for one.
    assert_eq!(listed(85, 3), "010101010101 …");
}

#[test]
fn six_refusals_are_listed_and_the_rest_counted() {
    for (refused, listed, more) in [
        (5, 5, None),
        (6, 6, None),
        (7, 6, Some("… and 1 more")),
        (9, 6, Some("… and 3 more")),
    ] {
        let mut result = adoption(true);
        result.refused = testing::from_json(
            (0..refused)
                .map(|i| json!({"infohash": hash(i + 1), "reason": "already claimed"}))
                .collect(),
        );
        let screen = shot(&previewing(result), 160, 48, true);
        assert_eq!(
            screen.matches("already claimed").count(),
            listed,
            "{refused}: {screen}"
        );
        match more {
            Some(more) => assert!(screen.contains(more), "{refused}: {screen}"),
            None => assert!(!screen.contains("… and"), "{refused}: {screen}"),
        }
    }
}

#[test]
fn the_tree_adopts_the_directory_it_shows_whatever_mutations_allow() {
    let mut state = with_tree();
    press(&mut state, KeyCode::Enter, true);
    assert_eq!(press(&mut state, KeyCode::Char('A'), false), 1);
    let selector = &state.adopt.as_ref().unwrap().selector;
    assert_eq!(
        *selector,
        adopt::Selector::Subtree {
            root_id: 1,
            root_path: "/srv/pool/a".to_owned(),
            path: "movies".to_owned()
        }
    );
}
