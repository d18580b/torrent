//! Signing in, with the operator password or the daemon's OpenID Connect
//! provider ([`oidc`]), whichever `GET /v1/sign-in` says are on.
//!
//! Shown when there is no token, or when the daemon refused the one in use.
//! The session token a sign-in returns is held in memory only and revoked
//! however the client exits (see `runtime`).

pub mod oidc;

use crossterm::event::KeyCode;
use crossterm::event::KeyEvent;
use crossterm::event::KeyModifiers;
use ratatui::layout::Rect;
use ratatui::text::Line;
use ratatui::text::Span;
use ratatui::widgets::Paragraph;
use ratatui::widgets::Wrap;
use ratatui::Frame;
use tui_input::backend::crossterm::EventHandler as _;
use tui_input::Input;

use crate::api::types;
use crate::api::Failure;
use crate::app::Refusal;
use crate::app::Session;
use crate::screens::contract::Ctx;
use crate::screens::contract::Effect;
use crate::theme::Tone;
use crate::ui::widgets::centered;
use crate::ui::widgets::key_hints;
use crate::ui::widgets::panel;
use crate::ui::widgets::spinner;

#[derive(Debug, Default)]
pub struct State {
    pub password: Input,
    /// A sign-in is under way, and ends in [`Msg::Answered`].
    pub busy: bool,
    pub error: Option<String>,
    /// What the daemon has on; `None` until it says, or where it is too old
    /// to: the password, then.
    pub methods: Option<types::SignInMethods>,
    /// What a provider sign-in under way needs the person to do.
    pub prompt: Option<oidc::Prompt>,
    /// Whether a browser opened on this machine is in front of the person.
    /// `runtime::run` sets it; without it nothing is ever opened.
    pub local_browser: bool,
    /// Held while a provider sign-in is under way; dropping it cancels it.
    cancel: Option<tokio::sync::watch::Sender<()>>,
}

impl State {
    fn password_on(&self) -> bool {
        self.methods.as_ref().is_none_or(|m| m.password)
    }

    fn oidc_on(&self) -> bool {
        self.methods.as_ref().is_some_and(|m| m.oidc.is_value())
    }

    /// Give up waiting for the person, if a provider sign-in is. Its
    /// [`Msg::Answered`] still comes, at once, unless a token is already on
    /// its way.
    pub fn cancel(&mut self) {
        self.cancel = None;
        self.prompt = None;
    }
}

#[derive(Debug)]
pub enum Msg {
    Key(KeyEvent),
    Submit,
    /// The daemon said which ways to sign in it has on.
    Methods(Result<types::SignInMethods, Failure>),
    /// Sign in with the provider.
    Oidc(oidc::Way),
    /// A provider sign-in began; the person has to finish it.
    Waiting(oidc::Begun),
    Cancel,
    /// The daemon answered the sign-in.
    Answered(Result<String, Failure>),
}

/// Ask the daemon which ways to sign in it has on.
pub fn load(api: &crate::api::Api) -> Effect {
    let api = api.clone();
    Effect::new(async move {
        let methods = crate::api::call(api.client.get_sign_in()).await;
        crate::app::Msg::Login(Msg::Methods(methods))
    })
}

pub fn on_key(state: &State, key: KeyEvent) -> Option<Msg> {
    if state.busy {
        // `None` for Esc is a quit, for once there is nothing to cancel.
        return (key.code == KeyCode::Esc && state.cancel.is_some()).then_some(Msg::Cancel);
    }
    if state.oidc_on() && key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('o') => return Some(Msg::Oidc(oidc::Way::Browser)),
            KeyCode::Char('d') => return Some(Msg::Oidc(oidc::Way::Device)),
            _ => {}
        }
    }
    match key.code {
        KeyCode::Esc => None,
        KeyCode::Enter if state.password_on() => Some(Msg::Submit),
        // The provider is the only way in: Enter takes the likelier one.
        KeyCode::Enter if state.oidc_on() => Some(Msg::Oidc(if state.local_browser {
            oidc::Way::Browser
        } else {
            oidc::Way::Device
        })),
        _ if state.password_on() => Some(Msg::Key(key)),
        _ => None,
    }
}

pub fn update(state: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Vec<Effect> {
    match msg {
        Msg::Key(key) => {
            state
                .password
                .handle_event(&crossterm::event::Event::Key(key));
            Vec::new()
        }
        Msg::Methods(methods) => {
            // A daemon that cannot say has only the password, or will refuse
            // it with the reason.
            state.methods = methods.ok();
            Vec::new()
        }
        Msg::Oidc(way) => {
            state.busy = true;
            state.error = None;
            state.password.reset();
            let (cancel, cancelled) = tokio::sync::watch::channel(());
            state.cancel = Some(cancel);
            vec![oidc::start(ctx.api.clone(), way, cancelled)]
        }
        Msg::Waiting(begun) => {
            // Cancelled as this was on its way: nothing was minted. Answered
            // all the same, since a quit under way waits for it.
            let Some(cancel) = &state.cancel else {
                let answer = Msg::Answered(Err(oidc::cancelled()));
                return vec![Effect::now(crate::app::Msg::Login(answer))];
            };
            state.prompt = Some(begun.prompt.clone());
            vec![oidc::wait(
                ctx.api.clone(),
                begun,
                state.local_browser,
                cancel.subscribe(),
            )]
        }
        Msg::Cancel => {
            state.cancel();
            Vec::new()
        }
        Msg::Submit if state.password.value().is_empty() => {
            state.error = Some("enter the operator password".to_owned());
            Vec::new()
        }
        Msg::Submit => {
            state.busy = true;
            state.error = None;
            let api = ctx.api.clone();
            let body = types::CreateSession {
                password: state.password.value().to_owned(),
            };
            vec![Effect::new(async move {
                let grant = crate::api::call(api.client.create_session(body)).await;
                crate::app::Msg::Login(Msg::Answered(grant.map(|g| g.token)))
            })]
        }
        Msg::Answered(Ok(token)) => {
            state.cancel();
            state.password.reset();
            match ctx.api.with_token(&token) {
                // Still busy until `SignedIn` lands and clears it: a quit in
                // between must know a token is on its way, to revoke it.
                Ok(api) => vec![Effect::now(crate::app::Msg::SignedIn(api))],
                Err(e) => {
                    state.busy = false;
                    state.error = Some(e);
                    Vec::new()
                }
            }
        }
        Msg::Answered(Err(failure)) => {
            state.busy = false;
            state.cancel();
            state.password.reset();
            state.error = if failure.is("invalid-credentials") {
                Some("wrong password".to_owned())
            } else if oidc::is_cancelled(&failure) {
                None
            } else {
                Some(failure.message())
            };
            Vec::new()
        }
    }
}

pub fn view(state: &State, session: &Session, ctx: &Ctx<'_>, frame: &mut Frame, area: Rect) {
    let theme = ctx.theme;
    // Taller with a provider, whose refusals and pages take more lines.
    let rect = centered(area, 58, if state.oidc_on() { 14 } else { 11 });
    let block = panel(theme, " torrentd ", true);
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    let mut lines = vec![
        Line::from(Span::styled(
            ctx.api.base_url.clone(),
            theme.fg(Tone::Accent),
        ))
        .centered(),
        Line::from(""),
    ];
    match session {
        Session::Checking => lines.push(
            Line::from(Span::styled(
                format!("{} connecting…", spinner(ctx.tick)),
                theme.fg(Tone::Muted),
            ))
            .centered(),
        ),
        Session::Unreachable {
            reason,
            since,
            refused,
        } => {
            let wait = crate::app::RETRY_INTERVAL.saturating_sub(since.elapsed());
            lines.push(Line::from(Span::styled(
                format!("✖ {reason}"),
                theme.fg(Tone::Bad),
            )));
            lines.push(Line::from(""));
            let note = match refused {
                None => format!("retrying in {}s", wait.as_secs() + 1),
                Some(Refusal::Scope) => "this token lacks the read scope; not retried".to_owned(),
                Some(Refusal::Forbidden) => {
                    "add this host to the daemon's allowed_hosts; not retried".to_owned()
                }
            };
            lines.push(Line::from(Span::styled(note, theme.fg(Tone::Muted))).centered());
            lines.push(Line::from(""));
            lines.push(key_hints(theme, &[("r", "retry now"), ("Esc", "quit")]).centered());
        }
        _ if state.prompt.is_some() => waiting(state, ctx, &mut lines),
        _ => {
            let busy = if state.busy {
                Span::styled(format!("  {}", spinner(ctx.tick)), theme.fg(Tone::Warn))
            } else {
                Span::raw("")
            };
            if state.password_on() {
                let masked = "•".repeat(state.password.value().chars().count());
                lines.push(Line::from(vec![
                    Span::styled("password ", theme.fg(Tone::Muted)),
                    Span::styled(format!("› {masked}"), theme.fg(Tone::Plain)),
                    busy,
                ]));
            } else {
                lines.push(Line::from(vec![
                    Span::styled("sign in with your identity provider", theme.fg(Tone::Plain)),
                    busy,
                ]));
            }
            lines.push(Line::from(""));
            if let Some(error) = &state.error {
                lines.push(Line::from(Span::styled(
                    format!("✖ {error}"),
                    theme.fg(Tone::Bad),
                )));
            }
            lines.push(Line::from(""));
            if state.oidc_on() {
                let ways = [("Ctrl-O", "browser"), ("Ctrl-D", "another device")];
                lines.push(key_hints(theme, &ways).centered());
            }
            lines.push(key_hints(theme, &[("Enter", "sign in"), ("Esc", "quit")]).centered());
        }
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

/// What the person has to do to finish a provider sign-in.
fn waiting(state: &State, ctx: &Ctx<'_>, lines: &mut Vec<Line<'_>>) {
    let theme = ctx.theme;
    let say = |text: &str| Line::from(Span::styled(text.to_owned(), theme.fg(Tone::Muted)));
    let show = |text: &str| Line::from(Span::styled(text.to_owned(), theme.fg(Tone::Accent)));
    match &state.prompt {
        Some(oidc::Prompt::Browser { url }) => lines.extend([
            say(if state.local_browser {
                "finish signing in in your browser, or open"
            } else {
                "open this in a browser on this machine"
            }),
            show(url),
        ]),
        Some(oidc::Prompt::Device { url, code }) => lines.extend([
            say("on any device, open"),
            show(url),
            say("and enter the code"),
            show(code),
        ]),
        None => {}
    }
    lines.push(Line::from(""));
    lines.push(
        Line::from(Span::styled(
            format!("{} waiting for you to finish", spinner(ctx.tick)),
            theme.fg(Tone::Warn),
        ))
        .centered(),
    );
    lines.push(Line::from(""));
    lines.push(key_hints(theme, &[("Esc", "cancel")]).centered());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    fn typed(password: &str) -> State {
        let mut state = State::default();
        testing::with_ctx(None, |ctx| {
            for c in password.chars() {
                let msg = on_key(&state, testing::key(KeyCode::Char(c))).unwrap();
                update(&mut state, msg, ctx);
            }
        });
        state
    }

    #[test]
    fn the_password_is_masked_and_an_empty_one_is_not_sent() {
        let mut state = State::default();
        testing::with_ctx(None, |ctx| {
            assert!(update(&mut state, Msg::Submit, ctx).is_empty());
        });
        assert_eq!(state.error.as_deref(), Some("enter the operator password"));

        let state = typed("hunter2");
        for (w, h) in [(80, 24), (160, 48)] {
            let screen = testing::render(w, h, None, |ctx, frame, area| {
                view(&state, &Session::SignedOut, ctx, frame, area)
            });
            assert!(!screen.contains("hunter2"), "the password never renders");
            assert!(screen.contains("•••••••"));
            insta::assert_snapshot!(format!("login_{w}x{h}"), screen);
        }
    }

    #[test]
    fn a_refusal_names_its_cause_and_only_a_scope_denial_blames_the_token() {
        let scope = "this token lacks the read scope";
        let hosts = "allowed_hosts";
        for (name, refusal, title, detail, shows, hides) in [
            (
                "scope",
                Refusal::Scope,
                "Insufficient scope",
                "the token lacks a required scope",
                scope,
                hosts,
            ),
            (
                "forbidden",
                Refusal::Forbidden,
                "Forbidden",
                "host not allowed",
                hosts,
                scope,
            ),
        ] {
            let failure = Failure {
                status: Some(403),
                ..Failure::local(title, Some(detail.to_owned()))
            };
            let session = Session::Unreachable {
                reason: failure.message(),
                since: std::time::Instant::now(),
                refused: Some(refusal),
            };
            let screen = testing::render(80, 24, None, |ctx, frame, area| {
                view(&State::default(), &session, ctx, frame, area)
            });
            assert!(screen.contains(title), "{name}: the daemon's title");
            assert!(screen.contains(detail), "{name}: the daemon's detail");
            assert!(screen.contains(shows), "{name}");
            assert!(!screen.contains(hides), "{name}");
            assert!(!screen.contains("retrying"), "{name}: not retried");
            insta::assert_snapshot!(format!("login_refused_{name}"), screen);
        }
    }

    #[test]
    fn submitting_sends_once_and_ignores_keys_until_answered() {
        let daemon = testing::Recorder::start("500 Internal Server Error", "{}");
        let mut state = typed("pw");
        let effects = testing::with_api(&daemon.api(), None, |ctx| {
            update(&mut state, Msg::Submit, ctx)
        });
        assert!(state.busy);
        assert!(on_key(&state, testing::key(KeyCode::Enter)).is_none());
        testing::run(effects);
        assert_eq!(daemon.lines(), ["POST /v1/sessions"]);
    }

    fn methods(password: bool, oidc: bool) -> Option<types::SignInMethods> {
        let oidc = oidc
            .then(|| serde_json::json!({"issuer": "https://id.example", "session_ttl_secs": 3600}));
        Some(testing::from_json(
            serde_json::json!({"password": password, "oidc": oidc}),
        ))
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    fn screen_of(state: &State) -> String {
        testing::render(80, 24, None, |ctx, frame, area| {
            view(state, &Session::SignedOut, ctx, frame, area)
        })
    }

    #[test]
    fn the_keys_offered_are_the_ways_the_daemon_has_on() {
        let way = |state: &State, key| match on_key(state, key) {
            Some(Msg::Oidc(way)) => Some(way),
            _ => None,
        };
        let enter = || testing::key(KeyCode::Enter);
        let mut state = State {
            methods: methods(true, false),
            ..State::default()
        };
        assert_eq!(way(&state, ctrl('o')), None, "no provider, no shortcut");
        assert!(!screen_of(&state).contains("Ctrl-O"));

        state.methods = methods(true, true);
        assert_eq!(way(&state, ctrl('o')), Some(oidc::Way::Browser));
        assert_eq!(way(&state, ctrl('d')), Some(oidc::Way::Device));
        assert!(matches!(on_key(&state, enter()), Some(Msg::Submit)));
        insta::assert_snapshot!("login_password_and_oidc", screen_of(&state));

        // The provider alone: Enter takes the way that fits the terminal,
        // and nothing typed goes into a password nobody asks for.
        state.methods = methods(false, true);
        assert_eq!(way(&state, enter()), Some(oidc::Way::Device));
        state.local_browser = true;
        assert_eq!(way(&state, enter()), Some(oidc::Way::Browser));
        assert!(on_key(&state, testing::key(KeyCode::Char('x'))).is_none());
        insta::assert_snapshot!("login_oidc_only", screen_of(&state));
    }

    /// A daemon too old to say what it has on has the password.
    #[test]
    fn a_daemon_that_does_not_say_gets_the_password_prompt() {
        let daemon = testing::Recorder::start("404 Not Found", "{}");
        let msgs = testing::run(vec![load(&daemon.api())]);
        assert_eq!(daemon.lines(), ["GET /v1/sign-in"]);
        let mut state = State::default();
        for msg in msgs {
            let crate::app::Msg::Login(msg) = msg else {
                panic!("a login message: {msg:?}")
            };
            testing::with_ctx(None, |ctx| update(&mut state, msg, ctx));
        }
        assert!(state.password_on() && !state.oidc_on());
        assert!(screen_of(&state).contains("password"));
    }

    #[test]
    fn a_wait_says_what_to_do() {
        let mut state = State {
            methods: methods(true, true),
            busy: true,
            ..State::default()
        };
        for (name, prompt, local) in [
            (
                "browser",
                oidc::Prompt::Browser {
                    url: "http://127.0.0.1:41234/0badcafe".into(),
                },
                true,
            ),
            (
                "browser_elsewhere",
                oidc::Prompt::Browser {
                    url: "http://127.0.0.1:41234/0badcafe".into(),
                },
                false,
            ),
            (
                "device",
                oidc::Prompt::Device {
                    url: "https://id.example/activate".into(),
                    code: "ABCD-EFGH".into(),
                },
                true,
            ),
        ] {
            state.prompt = Some(prompt);
            state.local_browser = local;
            insta::assert_snapshot!(format!("login_waiting_{name}"), screen_of(&state));
        }
    }

    /// Esc while a provider sign-in waits cancels it and stays on the
    /// screen, with no error for what the person asked for.
    #[test]
    fn esc_cancels_a_provider_sign_in_and_the_next_one_quits() {
        let daemon = testing::Recorder::start("500 Internal Server Error", "{}");
        let mut state = State {
            methods: methods(true, true),
            ..State::default()
        };
        let effects = testing::with_api(&daemon.api(), None, |ctx| {
            update(&mut state, Msg::Oidc(oidc::Way::Device), ctx)
        });
        assert!(state.busy);
        let esc = || testing::key(KeyCode::Esc);
        assert!(matches!(on_key(&state, esc()), Some(Msg::Cancel)));
        testing::with_ctx(None, |ctx| update(&mut state, Msg::Cancel, ctx));
        assert!(on_key(&state, esc()).is_none(), "left to the root: a quit");

        let msgs = testing::run(effects);
        let Ok([crate::app::Msg::Login(answer)]) = <[_; 1]>::try_from(msgs) else {
            panic!("one login message");
        };
        testing::with_ctx(None, |ctx| update(&mut state, answer, ctx));
        assert!(!state.busy);
        assert_eq!(state.error, None);
    }

    #[test]
    fn a_wrong_password_says_so_and_clears_the_field() {
        let mut state = typed("pw");
        state.busy = true;
        let failure = Failure {
            status: Some(401),
            slug: Some("invalid-credentials".into()),
            title: "Invalid credentials".into(),
            detail: Some("invalid password".into()),
            request_id: None,
            ..Default::default()
        };
        testing::with_ctx(None, |ctx| {
            assert!(update(&mut state, Msg::Answered(Err(failure)), ctx).is_empty());
        });
        assert!(!state.busy);
        assert_eq!(state.error.as_deref(), Some("wrong password"));
        assert!(state.password.value().is_empty());
    }

    #[test]
    fn a_granted_token_signs_the_app_in() {
        let daemon = testing::Recorder::start("500 Internal Server Error", "{}");
        let mut state = typed("pw");
        state.busy = true;
        let effects = testing::with_api(&daemon.api(), None, |ctx| {
            update(&mut state, Msg::Answered(Ok("tds_abc".into())), ctx)
        });
        assert!(
            state.password.value().is_empty(),
            "the password is not kept"
        );
        assert!(state.busy, "busy until SignedIn lands and clears it");
        let msgs = testing::run(effects);
        let [crate::app::Msg::SignedIn(api)] = &msgs[..] else {
            panic!("SignedIn with the new credential: {msgs:?}");
        };
        // Nothing sent yet; what the new handle sends presents the token.
        assert!(daemon.requests().is_empty());
        testing::run(vec![crate::app::check_session(api)]);
        let bearers: Vec<_> = daemon.requests().into_iter().map(|r| r.bearer).collect();
        assert_eq!(
            bearers,
            [Some("tds_abc".to_owned()), Some("tds_abc".to_owned())]
        );
    }
}
