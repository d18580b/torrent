//! Boot refusals, config loading, and reloads.

use super::*;

/// The upgrade every pre-profiles deployment takes.
///
/// A single-session deployment's `slot_assignments.json` maps every info-hash
/// to `default`. The operator writes a `[[profile]]` table with some other id
/// and starts the daemon. The registry migration carries those entries over
/// verbatim, and nothing reconciles them: the per-profile resume and torrent
/// scans never look at the old un-partitioned paths, so nothing loads; the
/// registry says every one of those info-hashes is taken, so re-adding answers
/// 409; and `DELETE` cannot clear an entry whose profile has no session
/// either. The daemon serves `/healthz` 200 throughout, seeding nothing.
///
/// Without the reconciliation this test fails by timing out on a daemon that
/// came up perfectly happy.
#[test]
#[ignore = "spawns the real daemon; run with --ignored"]
fn a_migrated_registry_naming_an_unconfigured_profile_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let cfg = write_config(p, free_port(), &free_http());
    // The DHT profile's session state is what says the daemon got as far as
    // its drain.
    enable_dht(&cfg);

    // The pre-profiles registry, under its pre-profiles name. `write_config`
    // puts `resume_dir` at `p/resume`, so the state dir is `p`.
    std::fs::write(
        p.join("slot_assignments.json"),
        br#"{"0101010101010101010101010101010101010101":"default",
             "0202020202020202020202020202020202020202":"default"}"#,
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(&cfg)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn daemon");

    let exited = wait_exit(&mut child, Duration::from_secs(30));
    // The refusal is a tracing ERROR, which this daemon writes to stdout as
    // JSON; read both streams so the assertions below do not depend on which.
    let mut err = String::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut err)
        .unwrap();
    child
        .stderr
        .take()
        .expect("piped stderr")
        .read_to_string(&mut err)
        .unwrap();

    let exited = exited.unwrap_or_else(|| {
        panic!("the daemon started against a registry it cannot serve; stderr: {err}")
    });
    assert_eq!(
        exited.code(),
        Some(78),
        "a refusal no restart can fix exits EX_CONFIG, which the unit does not restart; \
         stderr: {err}"
    );

    // The refusal has to be actionable: it names the id it does not recognise,
    // the ids it does, and both ways out.
    assert!(err.contains("default"), "must name the unknown id: {err}");
    assert!(
        err.contains(PROFILE),
        "must name the configured profiles: {err}"
    );
    assert!(
        err.contains("[[profile]]"),
        "must say what declares a profile: {err}"
    );
    assert!(
        err.contains("registry.db"),
        "must name the database to edit: {err}"
    );
    assert!(
        err.contains("DELETE FROM assignment WHERE profile_id IN ('default')"),
        "and the statement that clears those rows: {err}"
    );
    // These entries came from the JSON file, which the import renamed: it
    // is named as where they came from, and as the file not to edit.
    assert!(
        err.contains("they were imported from")
            && err.contains("slot_assignments.json.imported")
            && err.contains("editing that file will not help"),
        "must say the entries were imported, and from which file: {err}"
    );

    // And it must not have been a silent success followed by a crash: nothing
    // should have been loaded.
    assert!(
        !p.join(format!("session_state-{PROFILE}.dat")).exists(),
        "the daemon got far enough to persist session state"
    );
}

/// A resume file and a torrent-dir `.torrent` the boot scans cannot read are
/// skipped, the daemon comes up anyway, and boot exports each under its own
/// `source` of `boot_torrent_load_failures`. A directory stands where each
/// file goes, which no uid can read as a file.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn unreadable_scan_files_are_exported_by_source_at_boot() {
    let addr = free_http();
    let addr = addr.as_str();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let cfg = write_config(p, free_port(), addr);
    let ih = "ab".repeat(20);
    std::fs::create_dir_all(p.join("resume").join(PROFILE).join(format!("{ih}.resume"))).unwrap();
    std::fs::create_dir_all(
        p.join("torrents")
            .join(PROFILE)
            .join(format!("{ih}.torrent")),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(&cfg)
        .spawn()
        .expect("spawn daemon");
    wait_healthy(addr);

    let (code, metrics) = http(addr, "GET", "/metrics", None);
    assert_eq!(code, 200);
    for source in ["resume_file", "torrent_file"] {
        assert!(
            metrics.lines().any(|l| {
                l.starts_with("torrentd_boot_torrent_load_failures{")
                    && l.contains(&format!("profile_id=\"{PROFILE}\""))
                    && l.contains(&format!("source=\"{source}\""))
                    && l.ends_with(" 1")
            }),
            "boot_torrent_load_failures{{source={source}}} should read 1:\n{metrics}"
        );
    }

    sigterm(&child);
    assert_exits_zero(&mut child, Duration::from_secs(30));
}

/// A booted daemon answers all three probes: `/livez` live with no failed
/// check, and `/readyz` ready with `/healthz` giving the same report, once
/// the boot is no longer `starting`.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_booted_daemon_is_live_and_ready_on_every_probe() {
    let addr = free_http();
    let addr = addr.as_str();
    let dir = tempfile::tempdir().unwrap();
    let daemon = Running(spawn_daemon(dir.path(), free_port(), addr));
    wait_healthy(addr);

    let (code, body) = http(addr, "GET", "/livez", None);
    assert_eq!(code, 200, "{body}");
    let live: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(live["ok"], true, "{body}");
    assert_eq!(live["failed"], serde_json::Value::Null, "{body}");
    assert_eq!(live["batch_writer_deaths"], 0, "{body}");

    let (code, body) = http(addr, "GET", "/readyz", None);
    assert_eq!(code, 200, "{body}");
    let ready: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(ready["reason"], serde_json::Value::Null, "{body}");
    let (_, body) = http(addr, "GET", "/healthz", None);
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    let keys = |v: &serde_json::Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&health), keys(&ready), "one report under both names");
    assert_eq!(health["ok"], ready["ok"]);

    daemon.stop();
}

/// A config that does not load exits 78 (`EX_CONFIG`), from the daemon and
/// from `--check-config` alike, which is what `RestartPreventExitStatus=78`
/// reads to leave the unit stopped.
#[test]
#[ignore = "spawns the real daemon; run with --ignored"]
fn a_config_that_fails_to_load_exits_ex_config() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let cfg = write_config(p, free_port(), &free_http());
    let text = std::fs::read_to_string(&cfg).unwrap();
    // Out of `shutdown_drain_secs`'s `1..=3600`: parses, then fails validation.
    std::fs::write(&cfg, format!("shutdown_drain_secs = 0\n{text}")).unwrap();

    for check in [false, true] {
        let (code, out) = run_to_exit(&cfg, check, None);
        assert_eq!(code, 78, "--check-config: {check}; output: {out}");
        assert!(
            out.contains("shutdown_drain_secs"),
            "the refusal names the key: {out}"
        );
    }

    let (code, out) = run_to_exit(&p.join("missing.toml"), false, None);
    assert_eq!(code, 78, "a config file that is not there: {out}");

    // An operator subcommand is not the daemon: `vpn check` documents only
    // 0/1/2, and a config it cannot load is its 1.
    let out = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(&cfg)
        .args(["vpn", "check"])
        .output()
        .expect("spawn torrentd vpn check");
    assert_eq!(
        out.status.code(),
        Some(1),
        "vpn check on a config that fails to load; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `vpn check --json` writes one JSON document to stdout and nothing else, so
/// a script can parse it at the default log level: its log lines go to
/// stderr. `RUST_LOG` is removed so that the config's level is what applies,
/// and the `capabilities` line is looked for so that a run which logged
/// nothing proves nothing.
#[test]
#[ignore = "spawns the real daemon; run with --ignored"]
fn vpn_check_json_writes_one_document_to_stdout_and_logs_to_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = write_config(dir.path(), free_port(), &free_http());
    let text = std::fs::read_to_string(&cfg).unwrap();
    let info = text.replace("log_level = \"warn\"", "log_level = \"info\"");
    assert_ne!(info, text, "write_config sets log_level");
    std::fs::write(&cfg, info).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(&cfg)
        .args(["vpn", "check", "--json"])
        .env_remove("RUST_LOG")
        .output()
        .expect("spawn torrentd vpn check");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    let report: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {stdout}"));
    for key in ["host", "profiles"] {
        assert!(report[key].is_array(), "no `{key}`: {stdout}");
    }
    assert!(
        stderr.contains("\"message\":\"capabilities\""),
        "the log line is on stderr: {stderr}"
    );
}

/// `pool scan`, `pool check` and `net-cleanup` log to stderr as well, and write
/// no log line to stdout. Each is made to log a line of its own, looked for on
/// stderr: the scan its totals, the check the file changed since the scan.
///
/// The test holds the state directory's instance lock over `net-cleanup`, so a
/// run with CAP_NET_ADMIN refuses before it touches the host's network; what
/// it logs either way is `capabilities`.
#[test]
#[ignore = "spawns the real daemon; run with --ignored"]
fn the_pool_tools_and_net_cleanup_log_to_stderr_alone() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let (root, library) = (p.join("pool"), p.join("library"));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&library).unwrap();
    std::fs::write(root.join("payload"), [0u8; 1]).unwrap();
    std::fs::write(
        library.join("a.torrent"),
        metainfo("payload", "http://tracker.example/announce"),
    )
    .unwrap();
    let cfg = write_config(p, free_port(), &free_http());
    let text = std::fs::read_to_string(&cfg).unwrap();
    let mut info = text.replace("log_level = \"warn\"", "log_level = \"info\"");
    assert_ne!(info, text, "write_config sets log_level");
    info.push_str(&format!(
        "\n[pool]\nroots = [\"{}\"]\nlibrary_dir = \"{}\"\n",
        root.display(),
        library.display()
    ));
    std::fs::write(&cfg, info).unwrap();

    // `logged` on stderr, and no JSON line on stdout, which is returned.
    let run = |args: &[&str], logged: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .arg("--config")
            .arg(&cfg)
            .args(args)
            .env_remove("RUST_LOG")
            .output()
            .expect("spawn torrentd");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.lines().any(|l| l.starts_with('{')),
            "{args:?} logged to stdout: {stdout}"
        );
        assert!(
            stderr.lines().any(|l| l.contains(logged)),
            "{args:?} did not log {logged:?} to stderr: {stderr}; stdout: {stdout}"
        );
        stdout
    };

    let stdout = run(&["pool", "scan"], "\"target\":\"torrentd_pool::scan\"");
    assert!(stdout.starts_with("index: "), "{stdout}");

    std::fs::write(root.join("payload"), [0u8; 2]).unwrap();
    let stdout = run(&["pool", "check"], "drift detected");
    assert!(stdout.contains("1 torrent(s) drifted"), "{stdout}");

    let lock = std::fs::File::create(p.join("torrentd.lock")).unwrap();
    lock.lock().unwrap();
    let stdout = run(&["net-cleanup"], "\"message\":\"capabilities\"");
    assert_eq!(stdout, "", "net-cleanup's result is its exit status");
}

/// The JSON lines on `stdout`, each parsed, with the keys every one carries
/// checked: the shape the daemon's subscriber writes, so a log pipeline reads
/// a refusal raised before the subscriber existed like any later line.
fn json_lines(stdout: &[u8]) -> Vec<serde_json::Value> {
    let text = String::from_utf8_lossy(stdout);
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not a JSON line ({e}): {l}")))
        .collect();
    assert!(!lines.is_empty(), "no line on stdout");
    for line in &lines {
        for key in ["timestamp", "level", "message", "target", "error.kind"] {
            assert!(line.get(key).is_some(), "no `{key}`: {line}");
        }
        assert_eq!(line["level"], "ERROR", "{line}");
        assert_eq!(line["target"], "torrentd", "{line}");
    }
    lines
}

/// A refusal made before tracing starts is a JSON line on stdout, as every
/// later log line is, with nothing on stderr; the exit statuses are those the
/// unit reads. The operator subcommands keep their human stderr.
#[test]
#[ignore = "spawns the real daemon; run with --ignored"]
fn early_refusals_are_json_lines_on_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let cfg = write_config(p, free_port(), &free_http());
    let text = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(&cfg, format!("shutdown_drain_secs = 0\n{text}")).unwrap();
    let run = |args: &[&std::ffi::OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .args(args)
            .output()
            .expect("spawn torrentd")
    };
    let flag = |s: &'static str| std::ffi::OsStr::new(s);

    // The daemon and its pre-flight, refusing the config: 78.
    for args in [
        vec![flag("--config"), cfg.as_os_str()],
        vec![flag("--config"), cfg.as_os_str(), flag("--check-config")],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(78), "{args:?}");
        assert!(
            out.stderr.is_empty(),
            "{args:?}: stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines = json_lines(&out.stdout);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["error.kind"], "config_refused");
        let msg = lines[0]["message"].as_str().expect("message");
        assert!(msg.contains("shutdown_drain_secs"), "names the key: {msg}");
    }

    // The daemon's usage errors: 2.
    for args in [
        vec![],
        vec![
            flag("--config"),
            cfg.as_os_str(),
            flag("--check-config"),
            flag("hash-password"),
        ],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            out.stderr.is_empty(),
            "{args:?}: stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines = json_lines(&out.stdout);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["error.kind"], "usage");
    }

    // An operator subcommand without `--config` is still told so in prose.
    let out = run(&[flag("hash-password")]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        out.stdout.is_empty(),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "error: --config <PATH> is required\n"
    );
}

/// `--check-config`'s host probe (`nft` present under
/// `network_kill_switch = true`) exits 78 when it fails, and so does the
/// daemon, which makes the same probe itself before it raises anything. `nft`
/// is made absent by running with a `PATH` holding nothing.
#[test]
#[ignore = "spawns the real daemon; run with --ignored"]
fn a_kill_switch_with_no_nft_exits_ex_config() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    for sub in ["data", "resume", "torrents", "empty-path"] {
        std::fs::create_dir_all(p.join(sub)).unwrap();
    }
    let cfg = p.join("cfg.toml");
    std::fs::write(
        &cfg,
        format!(
            "default_save_path = \"{d}/data\"\n\
             resume_dir = \"{d}/resume\"\n\
             torrent_dir = \"{d}/torrents\"\n\
             http_listen = \"{http}\"\n\
             log_level = \"warn\"\n\
             allow_unauthenticated = true\n\
             network_kill_switch = true\n\
             \n\
             [[profile]]\n\
             id = \"acct_a\"\n\
             network = \"vpn\"\n\
             vpn_type = \"wireguard\"\n\
             vpn_config = \"{d}/wg0.conf\"\n\
             vpn_interface = \"wg-nonft\"\n\
             listen_port = {listen_port}\n\
             identity = \"custom\"\npeer_fingerprint = \"-AA1000-\"\n\
             user_agent = \"ua-a\"\n\
             allowed_tracker_domains = [\"t.example\"]\n",
            d = p.display(),
            http = free_http(),
            listen_port = free_port(),
        ),
    )
    .unwrap();

    for check in [true, false] {
        let (code, out) = run_to_exit(&cfg, check, Some(&p.join("empty-path")));
        assert_eq!(code, 78, "--check-config: {check}; output: {out}");
        assert!(out.contains("nft"), "the refusal names `nft`: {out}");
    }
}

/// The reconciliation warning on an import boot names the database to edit,
/// not only the file the entries came from.
///
/// A registry that survives the boot check — every id it names is configured —
/// can still claim torrents no scan loaded, which is the silent total outage
/// that warning exists to catch. On this one boot the entries were imported
/// from the pre-rename `slot_assignments.json`, and editing that file changes
/// nothing: the daemon imports it into `registry.db` on the same boot, renames
/// it, and reads only the database from here on. Naming the old file alone sent them to the
/// wrong one.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn the_reconciliation_warning_names_both_registry_files() {
    let addr = free_http();
    let addr = addr.as_str();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let cfg = write_config(p, free_port(), addr);

    // Assignments for the profile that *is* configured, so the boot check
    // passes and the reconciliation below is reached — and no resume file for
    // either, so the scan loads none of them.
    std::fs::write(
        p.join("slot_assignments.json"),
        format!(
            "{{\"0101010101010101010101010101010101010101\":\"{PROFILE}\",
               \"0202020202020202020202020202020202020202\":\"{PROFILE}\"}}"
        ),
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(&cfg)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn daemon");

    wait_healthy(addr);
    sigterm(&child);
    assert_exits_zero(&mut child, Duration::from_secs(30));
    let mut out = String::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut out)
        .unwrap();

    let warning = out
        .lines()
        .find(|l| l.contains("the assignment registry claims more torrents"))
        .unwrap_or_else(|| panic!("the reconciliation warning did not fire; output: {out}"));

    assert!(
        warning.contains("\"registry_path\":\"") && warning.contains("registry.db"),
        "must name the database the operator edits from here on: {warning}",
    );
    assert!(
        warning.contains("\"registry_read_from\":\"")
            && warning.contains("slot_assignments.json.imported"),
        "and the file these entries were imported from, where it now is: {warning}",
    );
    // And the directories the profile's scans searched, which are its own
    // partitions of the shared roots, not the roots: pointing an override at
    // the old files is the remedy, so a wrong directory sends the operator
    // to the wrong place.
    for (key, root) in [("resume_dir", "resume"), ("torrent_dir", "torrents")] {
        let searched = p.join(root).join(PROFILE);
        let searched = searched.canonicalize().unwrap_or(searched);
        assert!(
            warning.contains(&format!("\"{key}\":\"{}\"", searched.display())),
            "must name the {key} the scan searched, {}: {warning}",
            searched.display()
        );
    }

    // The import happened once: the JSON is moved aside and a second boot
    // reads the database alone, still holding both entries — which is why
    // the same warning fires again, counting the same two.
    assert!(!p.join("slot_assignments.json").exists());
    assert!(p.join("slot_assignments.json.imported").exists());
    let mut child = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(&cfg)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn daemon");
    wait_healthy(addr);
    sigterm(&child);
    assert_exits_zero(&mut child, Duration::from_secs(30));
    let mut out = String::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut out)
        .unwrap();
    let warning = out
        .lines()
        .find(|l| l.contains("the assignment registry claims more torrents"))
        .unwrap_or_else(|| panic!("the second boot lost the imported entries; output: {out}"));
    assert!(
        warning.contains("\"registry_torrents\":2"),
        "both entries survive into the second boot: {warning}",
    );
}

/// A non-reloadable edit is reported on every reload until a restart takes
/// it, not only on the first.
///
/// The reload pump used to record the whole new file as the running config
/// after each reload, so the second reload of the same edit answered
/// `SIGHUP: config unchanged` about a `file_pool_size` the daemon was still
/// not running.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_non_reloadable_change_is_reported_on_the_second_reload_too() {
    const WARNING: &str = "non-reloadable field requires daemon restart";
    let addr = free_http();
    let addr = addr.as_str();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let cfg = write_config(p, free_port(), addr);
    // Killed if an assertion below panics, rather than left running and
    // holding the test runner's stderr open.
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .arg("--config")
            .arg(&cfg)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn daemon"),
    );
    // The daemon logs JSON lines to stdout; a reader thread keeps the pipe
    // drained and hands each line over as it arrives.
    let (tx, lines) = std::sync::mpsc::channel::<String>();
    let stdout = child.0.stdout.take().expect("piped stdout");
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    wait_healthy(addr);

    // A top-level key, so it goes above the `[[profile]]` table.
    let body = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(
        &cfg,
        body.replace(
            "enable_lsd = false\n",
            "enable_lsd = false\nfile_pool_size = 2000\n",
        ),
    )
    .unwrap();

    // Wait for the next reload's verdict: the restart warning naming the key,
    // or `config unchanged`.
    let verdict = |seen: &mut Vec<String>| -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match lines.recv_timeout(left) {
                Ok(line) => {
                    seen.push(line.clone());
                    if (line.contains(WARNING) && line.contains("file_pool_size"))
                        || line.contains("SIGHUP: config unchanged")
                    {
                        return line;
                    }
                }
                Err(_) => panic!("no reload verdict within 10s; output:\n{}", seen.join("\n")),
            }
        }
    };
    let mut seen = Vec::new();
    for reload in ["first", "second"] {
        let (code, body) = http(addr, "POST", "/v1/config/reload", None);
        assert!((200..300).contains(&code), "reload trigger: {code} {body}");
        let line = verdict(&mut seen);
        assert!(
            line.contains(WARNING),
            "the {reload} reload must still report the restart it needs: {line}",
        );
    }

    sigterm(&child.0);
    assert_exits_zero(&mut child.0, Duration::from_secs(30));
}

/// A real `SIGHUP`, not `POST /v1/config/reload`, reaches the reload pump,
/// and a `connections_limit` edit is applied to the profile's live libtorrent
/// session: `SIGHUP: settings applied` is logged only once that session's
/// `apply_settings` has returned, and nothing is counted as a failed reload.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_sighup_applies_connections_limit_to_the_live_session() {
    let addr = free_http();
    let addr = addr.as_str();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let cfg = write_config(p, free_port(), addr);
    // `settings applied` is an info line.
    let body = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(
        &cfg,
        body.replace("log_level = \"warn\"\n", "log_level = \"info\"\n"),
    )
    .unwrap();
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .arg("--config")
            .arg(&cfg)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn daemon"),
    );
    let (tx, lines) = std::sync::mpsc::channel::<String>();
    let stdout = child.0.stdout.take().expect("piped stdout");
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    wait_healthy(addr);

    let body = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(
        &cfg,
        body.replace(
            "enable_lsd = false\n",
            "enable_lsd = false\nconnections_limit = 321\n",
        ),
    )
    .unwrap();
    Command::new("kill")
        .args(["-HUP", &child.0.id().to_string()])
        .status()
        .expect("send SIGHUP");

    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let applied = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(line) = lines.recv_timeout(left) else {
            panic!("no reload verdict within 10s; output:\n{}", seen.join("\n"));
        };
        seen.push(line.clone());
        if line.contains("SIGHUP: settings applied")
            || line.contains("SIGHUP: apply_settings failed")
            || line.contains("SIGHUP: config unchanged")
            || line.contains("connections_limit refused")
        {
            break line;
        }
    };
    assert!(
        seen.iter().any(|l| l.contains("received SIGHUP")),
        "the signal, not the HTTP trigger, started this reload: {}",
        seen.join("\n"),
    );
    assert!(
        applied.contains("SIGHUP: settings applied")
            && applied.contains(&format!("\"profile_id\":\"{PROFILE}\"")),
        "the edit reached the profile's session: {applied}",
    );
    assert_eq!(
        metric(
            addr,
            "torrentd_config_reload_failures_total{stage=\"apply_settings\"}"
        ),
        0.0,
    );

    sigterm(&child.0);
    assert_exits_zero(&mut child.0, Duration::from_secs(30));
}

/// Set in the re-run that is inside the namespace.
const IN_NET_NAMESPACE: &str = "TORRENTD_TEST_BOOT_NET_NAMESPACE";
/// Set to `1` where a host that cannot make the namespace fails the test, as
/// it does for the relocate suite's mount namespace.
const REQUIRE_USERNS: &str = "TORRENTD_REQUIRE_USERNS";

/// Re-run `test` as root of a new user and network namespace, where it may
/// change nftables and nothing outside sees it, and fail with its output if it
/// fails. Returns `true` in the re-run, where the test body runs, with the
/// namespace's loopback up.
///
/// Where AppArmor denies an unprivileged namespace its capabilities, or there
/// is no `unshare` or no `nft`, the test is skipped, saying so; with
/// `TORRENTD_REQUIRE_USERNS=1`, which CI sets, it fails there instead.
fn in_net_namespace(test: &str) -> bool {
    if std::env::var_os(IN_NET_NAMESPACE).is_some() {
        let up = Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .expect("run ip");
        assert!(up.success(), "could not bring the namespace's loopback up");
        return true;
    }
    let required = std::env::var(REQUIRE_USERNS).as_deref() == Ok("1");
    let restricted =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let usable = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--", "true"])
        .status()
        .is_ok_and(|s| s.success());
    if restricted.is_ok_and(|v| v.trim() == "1") || !usable {
        assert!(
            !required,
            "{test}: {REQUIRE_USERNS}=1, and this host cannot make a user and network namespace \
             (no unshare, or `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`)"
        );
        eprintln!("{test}: SKIPPED, this host cannot make a user and network namespace");
        return false;
    }
    let has_nft = Command::new("nft")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_nft {
        assert!(
            !required,
            "{test}: {REQUIRE_USERNS}=1, and this host has no `nft` (install nftables)"
        );
        eprintln!("{test}: SKIPPED, this host has no `nft`");
        return false;
    }
    let out = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            test,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(IN_NET_NAMESPACE, "1")
        .output()
        .expect("run unshare");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("1 passed"),
        "{test} failed in its namespace:\n{said}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    false
}

/// The tables `nft list tables` names.
fn nft_tables() -> String {
    let out = Command::new("nft")
        .args(["list", "tables"])
        .output()
        .expect("run nft");
    assert!(out.status.success(), "nft list tables: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A kill-switch table an earlier run left behind is removed by a boot with
/// `network_kill_switch` off, before the session opens a socket: with the
/// switch off nothing else would ever remove it, and it goes on dropping this
/// uid's traffic outside the tunnels, which here is all of it. A table of
/// another uid's is not this daemon's to touch and stays.
#[test]
#[ignore = "spawns the real daemon in a user and network namespace; run with --ignored"]
fn a_boot_without_the_kill_switch_removes_a_stale_kill_switch_table() {
    if !in_net_namespace("boot::a_boot_without_the_kill_switch_removes_a_stale_kill_switch_table") {
        return;
    }
    // Root of the namespace, so the daemon's table is `torrentd_ks_0`.
    for table in ["torrentd_ks_0", "torrentd_ks_4242"] {
        let added = Command::new("nft")
            .args(["add", "table", "inet", table])
            .status()
            .expect("run nft");
        assert!(added.success(), "could not add table {table}");
    }

    let addr = free_http();
    let addr = addr.as_str();
    let dir = tempfile::tempdir().unwrap();
    let log = DaemonLog::new(dir.path());
    let cfg = write_config(dir.path(), free_port(), addr);
    let daemon = Running(
        Command::new(env!("CARGO_BIN_EXE_torrentd"))
            .arg("--config")
            .arg(&cfg)
            .stdout(log.stdio())
            .stderr(log.stdio())
            .spawn()
            .expect("spawn daemon"),
    );
    wait_healthy(addr);
    let tables = nft_tables();
    daemon.stop();

    assert!(
        !tables.contains("torrentd_ks_0\n"),
        "the stale table outlived the boot:\n{tables}"
    );
    assert!(
        tables.contains("torrentd_ks_4242\n"),
        "another uid's table was removed:\n{tables}"
    );
    let said = std::fs::read_to_string(dir.path().join("daemon.log")).unwrap();
    assert!(
        said.contains("removed a stale network kill-switch table"),
        "the removal is reported: {said}"
    );
}

/// Boots a daemon whose only profile listens on `listen`, where no socket can
/// be opened, and requires it to stop with exit 70 and say why. That leaves
/// nothing listening, so it stops, non-zero, for the unit to restart, rather
/// than staying up and healthy and seeding nothing. Returns what it logged.
fn stops_with_exit_70_unable_to_listen_on(listen: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let log = DaemonLog::new(dir.path());
    let port = free_port();
    let cfg = write_config(dir.path(), port, &free_http());
    let text = std::fs::read_to_string(&cfg).unwrap();
    let unopenable = text.replace(&format!("\"127.0.0.1:{port}\""), &format!("\"{listen}\""));
    assert_ne!(unopenable, text, "write_config listens on loopback");
    std::fs::write(&cfg, unopenable).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_torrentd"))
        .arg("--config")
        .arg(&cfg)
        .stdout(log.stdio())
        .stderr(log.stdio())
        .spawn()
        .expect("spawn daemon");
    let status = wait_exit(&mut child, Duration::from_secs(60))
        .expect("the daemon kept running with no listen socket");
    assert_eq!(
        status.code(),
        Some(70),
        "a listen failure that leaves nothing listening exits 70"
    );
    let said = std::fs::read_to_string(dir.path().join("daemon.log")).unwrap();
    assert!(
        said.contains("exiting non-zero: listen socket failed"),
        "and says why: {said}"
    );
    said
}

/// The address is one of TEST-NET-1, which no interface here holds.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_sole_profile_that_cannot_listen_stops_the_daemon_with_exit_70() {
    stops_with_exit_70_unable_to_listen_on(&format!("192.0.2.1:{}", free_port()));
}

/// A configured port another process holds is the same failure, reported for
/// that port. Left to its defaults, libtorrent would listen on the next port
/// up, which no port forward or firewall rule names, and the daemon would
/// serve there reading healthy.
#[test]
#[ignore = "spawns the real daemon + libtorrent; run with --ignored"]
fn a_sole_profile_whose_listen_port_is_taken_stops_the_daemon_with_exit_70() {
    let taken = format!("127.0.0.1:{}", free_port());
    let _tcp = std::net::TcpListener::bind(&taken).expect("hold the port for TCP");
    let _udp = std::net::UdpSocket::bind(&taken).expect("hold the port for UDP");
    let said = stops_with_exit_70_unable_to_listen_on(&taken);
    assert!(
        said.contains(&format!("\"endpoint\":\"{taken}\"")),
        "the failure names the configured port: {said}"
    );
    assert!(
        !said.contains("listen socket up"),
        "and no other port was listened on: {said}"
    );
}
