//! The operator subcommands that mint credentials: what `hash-password` and
//! `new-token` print is what a daemon configured with it accepts, and
//! `hash-password` on a terminal leaves the terminal as it found it.

use std::os::unix::fs::OpenOptionsExt as _;
use std::process::Stdio;

use super::*;

/// Run `torrentd --config <cfg> <args>` to its exit with `stdin` written to
/// its standard input, returning the exit code, stdout and stderr.
fn run_tool(cfg: &std::path::Path, args: &[&str], stdin: &str) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(cfg)
        .args(args)
        .env_remove("RUST_LOG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn torrentd");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(stdin.as_bytes())
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait for torrentd");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `method path` on `addr`, with `Authorization: Bearer <token>` where a
/// token is given. Returns `(status, body)`.
fn request_as(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    bearer: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let body = body.unwrap_or("");
    let auth = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{auth}\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).unwrap();
    let resp = String::from_utf8_lossy(&buf);
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

/// The password `hash-password` hashes and the token `new-token` mints, each
/// put in a config as the tool says to, are what the daemon then accepts:
/// the password for a session token, the token as a bearer of the scope it
/// was minted with. A tool that printed nothing, or the hash of anything but
/// what it read, or refused a scope it lists, fails here.
#[test]
#[ignore = "spawns the real daemon; run with --ignored"]
fn the_credentials_the_tools_print_are_the_ones_a_daemon_accepts() {
    const PASSWORD: &str = "correct horse battery staple";
    let addr = free_http();
    let addr = addr.as_str();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let cfg = write_config(p, free_port(), addr);

    // Piped, it reads one line and prints the hash alone on stdout.
    let (code, hash, err) = run_tool(&cfg, &["hash-password"], &format!("{PASSWORD}\n"));
    assert_eq!(code, Some(0), "hash-password: {err}");
    let hash = hash.trim_end().to_owned();
    assert!(
        hash.starts_with("$argon2id$") && !hash.contains('\n'),
        "stdout is one Argon2id hash: {hash:?}"
    );
    assert!(err.contains("password_hash = "), "the stanza to add: {err}");

    // An empty line is no password.
    let (code, out, err) = run_tool(&cfg, &["hash-password"], "\n");
    assert_ne!(code, Some(0), "an empty password was hashed: {out}");
    assert!(err.contains("empty password"), "{err}");

    let (code, token, err) = run_tool(&cfg, &["new-token", "--name", "ci", "--scopes", "read"], "");
    assert_eq!(code, Some(0), "new-token: {err}");
    let token = token.trim_end().to_owned();
    assert!(token.starts_with("tdp_"), "stdout is the token: {token:?}");
    let stanza = err
        .split_once("[[auth.token]]")
        .map(|(_, rest)| format!("[[auth.token]]{rest}"))
        .unwrap_or_else(|| panic!("no [[auth.token]] stanza on stderr: {err}"));
    assert!(stanza.contains("name   = \"ci\""), "{stanza}");
    assert!(stanza.contains("scopes = [\"read\"]"), "{stanza}");

    // Every scope it lists is one it mints, and one it does not is refused.
    let (code, out, err) = run_tool(
        &cfg,
        &[
            "new-token",
            "--name",
            "all",
            "--scopes",
            "read,write,metrics",
        ],
        "",
    );
    assert_eq!(code, Some(0), "new-token with every scope: {err}");
    assert!(out.starts_with("tdp_"), "{out}");
    let (code, out, err) = run_tool(&cfg, &["new-token", "--name", "x", "--scopes", "admin"], "");
    assert_ne!(code, Some(0), "an unknown scope was minted: {out}");
    assert!(err.contains("unknown scope \"admin\""), "{err}");
    assert!(out.is_empty(), "no token for a refused scope: {out}");

    // The config as the tools said to write it.
    let text = std::fs::read_to_string(&cfg).unwrap();
    let authed = text.replace("allow_unauthenticated = true\n", "");
    assert_ne!(authed, text, "write_config allows unauthenticated access");
    std::fs::write(
        &cfg,
        format!("{authed}\n[auth]\npassword_hash = \"{hash}\"\n\n{stanza}\n"),
    )
    .unwrap();
    let daemon = Running(spawn_config(&cfg));
    wait_healthy(addr);

    let login = |password: &str| {
        request_as(
            addr,
            "POST",
            "/v1/sessions",
            Some(&serde_json::json!({ "password": password }).to_string()),
            None,
        )
    };
    let (code, body) = login(PASSWORD);
    assert_eq!(code, 201, "the password hashed logs in: {body}");
    let (code, body) = login("xyzzy");
    assert_eq!(code, 401, "another password does not: {body}");

    let (code, body) = request_as(addr, "GET", "/v1/torrents", None, Some(&token));
    assert_eq!(code, 200, "the minted token reads: {body}");
    let (code, body) = request_as(addr, "POST", "/v1/torrents/pause-all", None, Some(&token));
    assert_eq!(
        code, 403,
        "and has only the scope it was minted with: {body}"
    );
    let (code, body) = request_as(addr, "GET", "/v1/torrents", None, None);
    assert_eq!(code, 401, "nothing reads without a credential: {body}");

    daemon.stop();
}

/// A pseudo-terminal pair: the controller this test types into, and the
/// path of the terminal the tool runs on.
struct Pty {
    controller: std::fs::File,
    terminal: std::path::PathBuf,
}

impl Pty {
    fn open() -> Self {
        let controller = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open("/dev/ptmx")
            .expect("open /dev/ptmx");
        let fd = std::os::fd::AsRawFd::as_raw_fd(&controller);
        let mut name = [0 as libc::c_char; 128];
        // SAFETY: `fd` is the open controller above, and `ptsname_r` writes
        // at most `name.len()` bytes into `name`, which it NUL-terminates.
        unsafe {
            assert_eq!(libc::grantpt(fd), 0, "grantpt");
            assert_eq!(libc::unlockpt(fd), 0, "unlockpt");
            assert_eq!(libc::ptsname_r(fd, name.as_mut_ptr(), name.len()), 0);
        }
        // SAFETY: `ptsname_r` succeeded, so `name` holds a NUL-terminated
        // string within its bounds.
        let terminal = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
        Self {
            controller,
            terminal: std::path::PathBuf::from(terminal.to_str().unwrap()),
        }
    }

    /// The terminal, opened afresh, for a child's stdin.
    fn stdin(&self) -> Stdio {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(&self.terminal)
            .expect("open the terminal")
            .into()
    }

    /// Whether the terminal echoes what is typed, as `stty` reads it.
    fn echoes(&self) -> bool {
        let out = Command::new("stty")
            .arg("-a")
            .stdin(self.stdin())
            .output()
            .expect("run stty -a");
        assert!(out.status.success(), "stty -a: {out:?}");
        let modes = String::from_utf8_lossy(&out.stdout);
        let words: Vec<&str> = modes.split([' ', ';', '\n']).collect();
        match (words.contains(&"echo"), words.contains(&"-echo")) {
            (true, false) => true,
            (false, true) => false,
            _ => panic!("stty -a names echo neither on nor off: {modes}"),
        }
    }
}

/// `hash-password` on a terminal, given `typed` at its prompts. Returns its
/// exit code, stdout and stderr once it has exited.
fn hash_password_on(
    pty: &Pty,
    cfg: &std::path::Path,
    typed: &str,
) -> (Option<i32>, String, String) {
    let child = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(cfg)
        .arg("hash-password")
        .env_remove("RUST_LOG")
        .stdin(pty.stdin())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn torrentd hash-password");
    // Typed ahead: the terminal holds the lines until the prompts read them.
    (&pty.controller)
        .write_all(typed.as_bytes())
        .expect("type at the terminal");
    let out = child.wait_with_output().expect("wait for hash-password");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// On a terminal `hash-password` prompts twice with echo off, hashes the
/// password once both agree, refuses two that differ, and switches echo back
/// on whichever way it ends: a tool that left it off would leave the
/// operator's shell printing nothing they type.
#[test]
#[ignore = "spawns the real daemon binary on a pseudo-terminal; run with --ignored"]
fn hash_password_on_a_terminal_confirms_the_password_and_restores_echo() {
    use argon2::PasswordVerifier as _;

    let dir = tempfile::tempdir().unwrap();
    let cfg = write_config(dir.path(), free_port(), &free_http());
    let pty = Pty::open();
    assert!(pty.echoes(), "a new terminal echoes");

    let (code, out, err) = hash_password_on(&pty, &cfg, "hunter2\nhunter2\n");
    assert_eq!(code, Some(0), "two matching passwords: {err}");
    assert!(err.contains("confirm"), "it asked twice: {err}");
    let hash = argon2::PasswordHash::new(out.trim_end())
        .unwrap_or_else(|e| panic!("stdout is not a PHC hash ({e}): {out:?}"));
    assert!(
        argon2::Argon2::default()
            .verify_password(b"hunter2", &hash)
            .is_ok(),
        "the hash is of the password typed: {out}"
    );
    assert!(pty.echoes(), "echo is back on once it has hashed");

    let (code, out, err) = hash_password_on(&pty, &cfg, "hunter2\nhunter3\n");
    assert_ne!(code, Some(0), "two different passwords were hashed: {out}");
    assert!(err.contains("passwords do not match"), "{err}");
    assert!(out.is_empty(), "nothing hashed: {out}");
    assert!(pty.echoes(), "echo is back on after the refusal too");
}
