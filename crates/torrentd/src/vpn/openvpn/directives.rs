//! The scan of an `.ovpn` for the directives the daemon refuses to let
//! openvpn run.
//!
//! A file of its own, needing nothing but `std`, because the fuzz targets in
//! `fuzz/` compile it as it is: a provider's bundle is text the daemon did
//! not write, and this is what stands between it and an openvpn that runs
//! its programs.

/// Why `name`, the directive an `.ovpn` line gives, is refused, or `None`
/// for one the daemon lets openvpn read. `args` are the line's tokens after
/// the directive.
///
/// The `*-verify` directives refused are the three that name a program;
/// `crl-verify` names a revocation list, which provider bundles carry, and
/// `verify-x509-name` a certificate name, so neither is refused.
fn refusal_reason(name: &str, args: &[String]) -> Option<&'static str> {
    match name {
        "up"
        | "down"
        | "route-up"
        | "route-pre-down"
        | "ipchange"
        | "tls-verify"
        | "auth-user-pass-verify"
        | "tls-crypt-v2-verify"
        | "client-connect"
        | "client-disconnect"
        | "learn-address" => Some("runs an external program as the daemon's user"),
        // A command other than `disable` names a program. `--script-security
        // 1` already keeps it from running, but refusing it here fails the
        // file at load with its line rather than at runtime with a warning.
        "dns-updown" => match args.first().map(String::as_str) {
            Some("disable") => None,
            _ => Some("runs an external program as the daemon's user"),
        },
        "iproute" => Some("replaces the `ip` program openvpn runs as the daemon's user"),
        // `--script-security` gates none of these: pkcs11-helper loads each
        // `pkcs11-providers` library at option post-processing, a config
        // file's `show-pkcs11-ids` loads its provider before listing, and
        // `engine` falls back to loading its name as an OpenSSL `dynamic`
        // engine's `SO_PATH`. A headless daemon has no smartcard PIN flow,
        // so none has a use here.
        "plugin" | "pkcs11-providers" | "show-pkcs11-ids" | "engine" => {
            Some("loads a shared library into openvpn")
        }
        // OpenSSL loads a provider name holding a `/` as a module file, and
        // the library's constructors run before it looks for
        // `OSSL_provider_init`. A bare name (`providers legacy default`, which
        // bundles with old ciphers carry) loads only from OpenSSL's installed
        // module directory, so it stays allowed.
        "providers" if args.iter().any(|a| a.contains('/')) => {
            Some("loads a shared library into openvpn from a path the file chooses")
        }
        "management" => Some("opens a control interface that can drive openvpn"),
        // openvpn rejects every `management-*` directive unless `management`
        // is set, and the daemon always sets it, so here each one would take
        // effect on the daemon's own socket: `management-hold` and
        // `management-query-passwords` stall the bring-up waiting on a client
        // that never answers, `management-client` turns the socket into an
        // outbound connection, and `management-external-key` hands signing to
        // that socket.
        n if n.starts_with("management-") => {
            Some("changes the daemon's management interface, which the file may not configure")
        }
        "script-security" => match args.first().map(String::as_str) {
            Some("0" | "1") => None,
            _ => Some("above 1 lets the file run external programs"),
        },
        "daemon" | "chroot" | "cd" => {
            Some("changes how openvpn runs its own process, which is the daemon's to decide")
        }
        "config" => Some("includes another file, which this check does not read"),
        "log"
        | "log-append"
        | "status"
        | "replay-persist"
        | "ifconfig-pool-persist"
        | "tls-export-cert"
        | "genkey" => {
            Some("makes openvpn create or overwrite a path the file chooses, as the daemon's user")
        }
        _ => None,
    }
}

/// The tokens of one `.ovpn` line, split the way openvpn's `parse_line`
/// splits them. A word that starts with `"` or `'` is quoted, and it ends
/// at its closing quote: `"plugin"/x.so` is the two words `plugin` and
/// `/x.so`. A quote anywhere else in a word is an ordinary character.
/// Whitespace (C's `isspace`) ends an unquoted word, a `\` outside single
/// quotes makes the next character literal, and a `#` or `;` where a word
/// would start ends the line.
///
/// Where openvpn rejects a line instead (an unclosed quote, a `\` before a
/// character it may not escape), the words read so far are returned all
/// the same, so such a line is scanned rather than skipped.
pub(super) fn tokens(line: &str) -> Vec<String> {
    #[derive(PartialEq)]
    enum State {
        Initial,
        Unquoted,
        Quoted,
        SingleQuoted,
    }
    let space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r');
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut state = State::Initial;
    let mut backslash = false;
    for c in line.chars() {
        if !backslash && c == '\\' && state != State::SingleQuoted {
            backslash = true;
            continue;
        }
        let mut done = false;
        let mut keep = None;
        match state {
            State::Initial if c == '#' || c == ';' => return out,
            State::Initial if space(c) => {}
            State::Initial if !backslash && c == '"' => state = State::Quoted,
            State::Initial if !backslash && c == '\'' => state = State::SingleQuoted,
            State::Initial => {
                keep = Some(c);
                state = State::Unquoted;
            }
            State::Unquoted if !backslash && space(c) => done = true,
            State::Quoted if !backslash && c == '"' => done = true,
            State::SingleQuoted if c == '\'' => done = true,
            State::Unquoted | State::Quoted | State::SingleQuoted => keep = Some(c),
        }
        if let Some(c) = keep {
            cur.push(c);
        }
        if done {
            out.push(std::mem::take(&mut cur));
            state = State::Initial;
        }
        backslash = false;
    }
    if state != State::Initial {
        out.push(cur);
    }
    out
}

/// The first directive in `text`, an `.ovpn`'s contents, that the daemon
/// refuses, as an error naming its line and the directive. `Ok` when it
/// names none.
///
/// Read the way openvpn reads it: a leading `--` on a directive is dropped,
/// `setenv opt <directive> …` is that directive, and the body of an inline
/// `<ca>`, `<key>` or other file block is data, not directives — except a
/// `<connection>` block, which holds directives and is read like the rest.
/// A block's end is matched with leading whitespace ignored, so a block
/// never hides a line openvpn would read as a directive.
pub(super) fn refused_directive(text: &str) -> Result<(), String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut inline: Option<String> = None;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if let Some(close) = &inline {
            if line.trim_start().starts_with(close.as_str()) {
                inline = None;
            }
            continue;
        }
        let toks = tokens(line);
        let Some(first) = toks.first() else {
            continue;
        };
        // openvpn opens a block only on a line that is the tag alone; a tag
        // with anything after it is read as a directive, and is here too.
        if let Some(tag) = first
            .strip_prefix('<')
            .and_then(|t| t.strip_suffix('>'))
            .filter(|_| toks.len() == 1)
        {
            if tag != "connection" && !tag.starts_with('/') {
                inline = Some(format!("</{tag}>"));
            }
            continue;
        }
        let mut words = toks.as_slice();
        while words.len() >= 2 && words[0].trim_start_matches("--") == "setenv" && words[1] == "opt"
        {
            words = &words[2..];
        }
        let Some((name, args)) = words.split_first() else {
            continue;
        };
        let name = name.strip_prefix("--").unwrap_or(name);
        if let Some(reason) = refusal_reason(name, args) {
            return Err(format!(
                "line {n}: `{name}` is refused: it {reason}. An .ovpn is executable \
                 configuration, and the daemon runs openvpn with --script-security 1 and \
                 none of the hooks, shared libraries or management interface a profile's file \
                 names; remove the line"
            ));
        }
    }
    Ok(())
}
