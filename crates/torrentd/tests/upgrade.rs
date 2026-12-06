//! Upgrading from v0.2.0: the released binary makes real state, and this
//! build boots on it.
//!
//! The pool's migrations are tested from schemas built in code; nothing else
//! was. Here the v0.2.0 release, as its tarball shipped it, adds and adopts
//! torrents across two profiles, pauses one, and creates and applies plans.
//! Then this build boots on the same state directory and must report the same
//! torrents, in the same profiles and phases (the resume data and the
//! assignment registry), the same pool index, and the same plans, and must
//! apply the plan v0.2.0 left in draft. A second boot shows the state this
//! build wrote back reads as well.
//!
//! Where this build refuses what v0.2.0 ran on, the refusal names its fix:
//! v0.2.0's sample configs, and state on overlayfs, which v0.2.0 kept and this
//! build refuses unless `allow_unsupported_state_fs` is set.
//!
//! Ignored by default (it spawns daemons and binds ports). Run with
//! `mise run test-upgrade`, which fetches the release, checks its digest,
//! and sets `TORRENTD_UPGRADE_FROM`.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use base64::Engine as _;
use serde_json::json;
use serde_json::Value;

#[path = "upgrade/harness.rs"]
mod harness;

use harness::poll;
use harness::Build;
use harness::Daemon;
use harness::State;

/// Every torrent `GET /v1/torrents` lists, by infohash: its profile and
/// phase.
fn torrents(d: &Daemon) -> BTreeMap<String, (String, String)> {
    let page = d.ok("GET", "/v1/torrents?limit=1000", None);
    assert!(page["next_cursor"].is_null(), "one page: {page}");
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["infohash"].as_str().unwrap().to_owned(),
                (
                    t["profile_id"].as_str().unwrap().to_owned(),
                    t["phase"].as_str().unwrap().to_owned(),
                ),
            )
        })
        .collect()
}

/// Poll [`torrents`] until it equals `want`.
fn torrents_settle(d: &Daemon, want: &BTreeMap<String, (String, String)>) {
    poll("the torrents to settle", Duration::from_secs(60), || {
        let got = torrents(d);
        if &got == want {
            Ok(())
        } else {
            Err(format!("{got:?}, want {want:?}"))
        }
    });
}

/// The pool index's view of every torrent it knows, by infohash.
fn pool_torrents(d: &Daemon) -> BTreeMap<String, Value> {
    let page = d.ok("GET", "/v1/pool/torrents?limit=1000", None);
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let keep = [
                "name",
                "total_size",
                "num_files",
                "state",
                "base_rel",
                "profile_id",
            ];
            let v: serde_json::Map<String, Value> = keep
                .iter()
                .map(|k| ((*k).to_owned(), t[*k].clone()))
                .collect();
            (t["infohash"].as_str().unwrap().to_owned(), Value::Object(v))
        })
        .collect()
}

/// Every plan, by id, with each of its steps: what v0.2.0 recorded of it.
fn plans(d: &Daemon) -> BTreeMap<i64, Value> {
    let page = d.ok("GET", "/v1/pool/plans?limit=1000", None);
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let id = p["id"].as_i64().unwrap();
            let mut plan = d.ok("GET", &format!("/v1/pool/plans/{id}"), None);
            assert!(plan["steps_next_cursor"].is_null(), "one page: {plan}");
            let keep = [
                "id",
                "kind",
                "status",
                "created_at",
                "applied_at",
                "step_counts",
                "steps",
                "confirm_token",
            ];
            let obj = plan.as_object_mut().unwrap();
            obj.retain(|k, _| keep.contains(&k.as_str()));
            (id, plan)
        })
        .collect()
}

/// Create a `delete_orphans` plan over `prefix` of root `root_id`; its id
/// and confirm token.
fn plan_orphans(d: &Daemon, root_id: i64, prefix: &str) -> (i64, String) {
    let body = json!({"kind": "delete_orphans", "root_id": root_id, "prefix": prefix});
    let plan = d.ok("POST", "/v1/pool/plans", Some(&body.to_string()));
    assert_eq!(plan["status"], "draft", "{plan}");
    (
        plan["id"].as_i64().unwrap(),
        plan["confirm_token"].as_str().unwrap().to_owned(),
    )
}

/// Apply plan `id` with `token`, which must leave it `applied`.
fn apply(d: &Daemon, id: i64, token: &str) {
    let body = json!({"confirm_token": token}).to_string();
    d.ok("POST", &format!("/v1/pool/plans/{id}/apply"), Some(&body));
    poll("the plan to apply", Duration::from_secs(60), || {
        let plan = d.ok("GET", &format!("/v1/pool/plans/{id}"), None);
        if plan["status"] == "applied" {
            Ok(())
        } else {
            Err(plan.to_string())
        }
    });
}

/// What v0.2.0 left: the state, and what it reported of it before it
/// stopped.
struct Made {
    torrents: BTreeMap<String, (String, String)>,
    pool: BTreeMap<String, Value>,
    plans: BTreeMap<i64, Value>,
    /// The assignment registry's rows.
    registry: BTreeMap<String, String>,
    /// The draft plan, its token, and the file it deletes.
    draft: (i64, String, std::path::PathBuf),
}

/// The assignment registry's rows, infohash to profile, read from its
/// database directly: the resume scan rewrites the registry from the resume
/// directories, so the API alone cannot tell a registry kept from one rebuilt.
fn registry(s: &State) -> BTreeMap<String, String> {
    let db = rusqlite::Connection::open_with_flags(
        s.dir.join("registry.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut q = db
        .prepare("SELECT infohash, profile_id FROM assignment")
        .unwrap();
    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// With v0.2.0: index a pool, adopt a torrent from it into profile `a`, add
/// another over the API into `b` and pause it, leave a third matched but not
/// adopted, apply one `delete_orphans` plan and leave a second in draft.
fn make_state(s: &State) -> Made {
    let pool = s.dir.join("pool");
    let library = s.dir.join("library");
    let payloads: [(&str, &str, &[u8]); 2] =
        [("adopt", "A.bin", b"alpha"), ("match", "C.bin", b"gamma")];
    let mut ih = Vec::new();
    for (dir, name, bytes) in payloads {
        std::fs::create_dir_all(pool.join(dir)).unwrap();
        std::fs::write(pool.join(dir).join(name), bytes).unwrap();
        let (t, h) = harness::metainfo(name, bytes);
        std::fs::write(library.join(format!("{name}.torrent")), t).unwrap();
        ih.push(h);
    }
    let (adopted, matched) = (ih[0].clone(), ih[1].clone());
    std::fs::write(s.dir.join("data/B.bin"), b"beta").unwrap();
    let (b_torrent, added) = harness::metainfo("B.bin", b"beta");
    for prefix in ["junk/applied", "junk/draft"] {
        std::fs::create_dir_all(pool.join(prefix)).unwrap();
        std::fs::write(pool.join(prefix).join("orphan"), b"x").unwrap();
    }

    let d = s.boot(Build::Released);
    d.ok("POST", "/v1/pool/scan", None);
    let body = json!({
        "profile_id": "a",
        "selector": {"kind": "infohashes", "infohashes": [adopted]},
    });
    d.ok("POST", "/v1/pool/adoptions", Some(&body.to_string()));
    let body = json!({
        "profile_id": "b",
        "source": {
            "kind": "metainfo",
            "data": base64::engine::general_purpose::STANDARD.encode(&b_torrent),
        },
    });
    d.ok("POST", "/v1/torrents", Some(&body.to_string()));
    let want_seeding = BTreeMap::from([
        (adopted.clone(), ("a".to_owned(), "seeding".to_owned())),
        (added.clone(), ("b".to_owned(), "seeding".to_owned())),
    ]);
    torrents_settle(&d, &want_seeding);
    d.ok("POST", &format!("/v1/torrents/{added}/pause"), None);
    let mut want = want_seeding;
    want.get_mut(&added).unwrap().1 = "paused".to_owned();
    torrents_settle(&d, &want);

    let root_id = d.ok("GET", "/v1/pool", None)["roots"][0]["root_id"]
        .as_i64()
        .unwrap();
    let (applied, token) = plan_orphans(&d, root_id, "junk/applied");
    apply(&d, applied, &token);
    assert!(!pool.join("junk/applied/orphan").exists());
    let (draft, token) = plan_orphans(&d, root_id, "junk/draft");

    let pool_index = pool_torrents(&d);
    let all_plans = plans(&d);
    d.stop();
    let made = Made {
        torrents: want,
        pool: pool_index,
        plans: all_plans,
        registry: registry(s),
        draft: (draft, token, pool.join("junk/draft/orphan")),
    };

    // What the comparison below rests on, so a v0.2.0 that recorded less
    // cannot pass it vacuously.
    assert_eq!(made.pool[&adopted]["state"], "adopted", "{:?}", made.pool);
    assert_eq!(made.pool[&adopted]["profile_id"], "a", "{:?}", made.pool);
    assert_eq!(made.pool[&matched]["state"], "matched", "{:?}", made.pool);
    assert_eq!(made.plans[&applied]["status"], "applied");
    assert_eq!(made.plans[&draft]["status"], "draft");
    assert!(made.draft.2.exists());
    assert_eq!(
        made.registry,
        BTreeMap::from([(adopted, "a".to_owned()), (added, "b".to_owned())])
    );
    made
}

/// The state v0.2.0 made reads back whole in this build: the torrents in
/// their profiles and phases, the pool index and the plans; the draft plan
/// applies; and a second boot reads what this build wrote back.
#[test]
#[ignore = "spawns the v0.2.0 release and this build's daemon; run with mise run test-upgrade"]
fn state_made_by_v0_2_0_survives_the_upgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let s = State::new(tmp.path());
    let made = make_state(&s);

    let (code, out) = s.run(Build::Head, &["--check-config"]);
    assert_eq!(code, 0, "this build refuses v0.2.0's config:\n{out}");

    let d = s.boot(Build::Head);
    torrents_settle(&d, &made.torrents);
    // Read, not rebuilt: the registry as v0.2.0 left it, and each torrent
    // from its profile's resume data.
    let loaded = d.logged("registry loaded");
    assert_eq!(loaded.len(), 1, "{loaded:?}");
    assert_eq!(loaded[0]["entries"], made.registry.len(), "{loaded:?}");
    let scans = d.logged("resume scan complete");
    for profile in harness::PROFILES {
        let n = scans
            .iter()
            .filter(|l| l["profile_id"] == profile)
            .map(|l| l["torrent_count"].clone())
            .collect::<Vec<_>>();
        assert_eq!(n, [json!(1)], "{profile}: {scans:?}");
    }
    assert_eq!(pool_torrents(&d), made.pool, "the pool index changed");
    assert_eq!(plans(&d), made.plans, "the plans changed");

    let (id, token, orphan) = &made.draft;
    apply(&d, *id, token);
    assert!(
        !orphan.exists(),
        "the draft plan applied but left its orphan"
    );
    let after = plans(&d);
    d.stop();
    assert_eq!(registry(&s), made.registry, "the registry changed");

    let d = s.boot(Build::Head);
    torrents_settle(&d, &made.torrents);
    assert_eq!(pool_torrents(&d), made.pool, "a second boot lost the index");
    assert_eq!(plans(&d), after, "a second boot lost the plans");
    d.stop();
}

/// v0.2.0's shipped sample configs pass this build's `--check-config`, or
/// are refused naming their fix. The multi-account sample's vpn profiles
/// write `peer_fingerprint` and `user_agent` without the `identity` that
/// replaced them, and need `CAP_NET_ADMIN`, which this build checks for and
/// v0.2.0 did not: each refusal must say what to write or grant.
#[test]
#[ignore = "runs the v0.2.0 release's sample configs; run with mise run test-upgrade"]
fn v0_2_0_sample_configs_pass_or_name_their_fix() {
    let release = harness::release_dir();
    for sample in ["torrentd.sample.toml", "torrentd.multi-account.sample.toml"] {
        let cfg = release.join(sample);
        let (code, out) = harness::run_to_exit(
            Command::new(Build::Released.path())
                .arg("--config")
                .arg(&cfg)
                .arg("--check-config"),
        );
        assert_eq!(code, 0, "v0.2.0 refuses its own {sample}:\n{out}");

        let (code, out) = harness::run_to_exit(
            Command::new(Build::Head.path())
                .arg("--config")
                .arg(&cfg)
                .arg("--check-config"),
        );
        match code {
            0 => assert!(out.contains("config OK"), "{sample}:\n{out}"),
            // v0.2.0's vpn profiles set peer_fingerprint and user_agent on
            // their own, which `identity` replaced: refused, naming it.
            // The log line is JSON, so the quotes in the message are escaped.
            78 if out.contains("without identity") => assert!(
                out.contains(r#"identity = \"custom\""#)
                    && out.contains(r#"identity = \"honest\""#),
                "{sample} is refused for its identity keys without naming the fix:\n{out}"
            ),
            78 => assert!(
                out.contains("refused for want of CAP_NET_ADMIN")
                    && out.contains("AmbientCapabilities=CAP_NET_ADMIN")
                    && out.contains("docs/running.md"),
                "{sample} is refused for a reason other than this process's missing \
                 CAP_NET_ADMIN, or without naming the fix:\n{out}"
            ),
            _ => panic!("{sample}: exit {code}:\n{out}"),
        }
    }
}

/// Set in the re-run inside the user and mount namespace.
const IN_NAMESPACE: &str = "TORRENTD_TEST_UPGRADE_USERNS";
/// Set to `1` where a host that cannot make the namespace fails the test.
const REQUIRE_USERNS: &str = "TORRENTD_REQUIRE_USERNS";

/// State v0.2.0 kept on overlayfs (a container's writable layer, with no
/// volume mounted) is refused by this build with exit 78, in a message that
/// names the fix; with `allow_unsupported_state_fs = true`, the fix's escape
/// hatch, it boots and the state is all there.
///
/// Mounting overlayfs takes a user and mount namespace: the test re-runs
/// itself under `unshare --user --map-root-user --mount`. Where that cannot
/// be made it says so and passes without having run, unless
/// `TORRENTD_REQUIRE_USERNS=1`.
#[test]
#[ignore = "spawns the v0.2.0 release and this build's daemon; run with mise run test-upgrade"]
fn state_v0_2_0_kept_on_overlayfs_is_refused_naming_the_fix() {
    if std::env::var_os(IN_NAMESPACE).is_some() {
        on_overlayfs();
        return;
    }
    let (code, out) = harness::run_to_exit(
        Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "--"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "state_v0_2_0_kept_on_overlayfs_is_refused_naming_the_fix",
                "--ignored",
                "--nocapture",
            ])
            .env(IN_NAMESPACE, "1"),
    );
    // `unshare` exits 1 when it cannot make the namespace; the re-run's
    // harness reports a failed test as 101.
    if code != 0 && !out.contains("running 1 test") {
        assert!(
            std::env::var(REQUIRE_USERNS).as_deref() != Ok("1"),
            "{REQUIRE_USERNS}=1 and no user namespace could be made:\n{out}"
        );
        eprintln!("skipped: no user and mount namespace here:\n{out}");
        return;
    }
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 passed"), "{out}");
}

/// Inside the namespace: overlayfs over a tmpfs of the namespace's own, so
/// nothing is mounted where the host sees it.
fn on_overlayfs() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    mount(&["-t", "tmpfs", "tmpfs"], base);
    for sub in ["lower", "upper", "work", "merged"] {
        std::fs::create_dir(base.join(sub)).unwrap();
    }
    let opts = format!(
        "lowerdir={0}/lower,upperdir={0}/upper,workdir={0}/work",
        base.display()
    );
    mount(
        &["-t", "overlay", "overlay", "-o", &opts],
        &base.join("merged"),
    );
    let s = State::new(&base.join("merged"));

    // v0.2.0 keeps its state here without a word.
    let d = s.boot(Build::Released);
    let (t, ih) = harness::metainfo("B.bin", b"beta");
    std::fs::write(s.dir.join("data/B.bin"), b"beta").unwrap();
    let body = json!({
        "profile_id": "b",
        "source": {"kind": "metainfo", "data": base64::engine::general_purpose::STANDARD.encode(&t)},
    });
    d.ok("POST", "/v1/torrents", Some(&body.to_string()));
    let want = BTreeMap::from([(ih, ("b".to_owned(), "seeding".to_owned()))]);
    torrents_settle(&d, &want);
    d.stop();

    for args in [&["--check-config"][..], &[]] {
        let (code, out) = s.run(Build::Head, args);
        if args.is_empty() {
            assert_eq!(code, 78, "the boot must refuse state on overlayfs:\n{out}");
            for fix in [
                &format!("{} is on overlayfs", s.dir.display())[..],
                "Mount a volume with a local filesystem",
                "docs/operations.md",
                "allow_unsupported_state_fs = true",
            ] {
                assert!(
                    out.contains(fix),
                    "the refusal does not name {fix:?}:\n{out}"
                );
            }
        } else {
            // `--check-config` reads no state directory, so it cannot see this.
            assert_eq!(code, 0, "{out}");
        }
    }

    s.configure("allow_unsupported_state_fs = true");
    let d = s.boot(Build::Head);
    torrents_settle(&d, &want);
    d.stop();
}

/// `mount ARGS... target`, which must succeed.
fn mount(args: &[&str], target: &Path) {
    let (code, out) = harness::run_to_exit(Command::new("mount").args(args).arg(target));
    assert_eq!(code, 0, "mount {args:?} {}: {out}", target.display());
}
