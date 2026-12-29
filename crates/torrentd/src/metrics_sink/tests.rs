//! The catalogue against its readers, and what the sink exports.

mod process_values;

use std::collections::BTreeSet;
use std::path::Path;

use super::*;

/// This test thread's `external_command_*` vectors, for `vpn::exec`'s
/// test of what a run records.
pub(crate) fn external_command_series() -> &'static (CounterVec, HistogramVec) {
    external_commands()
}

/// Every sink exports the process-wide vectors: the failure counter at
/// zero for every program from the seed, the histogram from creation.
#[test]
fn every_sink_exports_the_external_command_series_from_boot() {
    let sink = PromSink::new();
    sink.seed(&[]);
    let text = String::from_utf8(sink.render()).unwrap();
    for program in crate::vpn::exec::PROGRAMS {
        assert!(
            text.contains(&format!(
                "torrentd_external_command_failures_total{{program=\"{program}\"}}"
            )),
            "{program}: {text}"
        );
        assert!(
            text.contains(&format!(
                "torrentd_external_command_duration_seconds_count{{program=\"{program}\"}}"
            )),
            "{program}"
        );
    }
    // A second sink in the same process registers the same vectors in
    // its own registry rather than failing.
    let again = PromSink::new();
    assert!(String::from_utf8(again.render())
        .unwrap()
        .contains("torrentd_external_command_duration_seconds_count"));
}

fn deploy(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The row `deploy/metrics.md` must hold for `s`.
fn reference_row(s: &Series) -> String {
    let mut labels: Vec<String> = Vec::new();
    if s.scope != Scope::Daemon {
        labels.push("`profile_id`".to_string());
    }
    labels.extend(s.keys.iter().map(|key| format!("`{key}`")));
    for (name, values) in s.labels {
        if values.is_empty() {
            labels.push(format!("`{name}`"));
        } else {
            let values: Vec<String> = values.iter().map(|v| format!("`{v}`")).collect();
            labels.push(format!("`{name}`: {}", values.join(", ")));
        }
    }
    let labels = if labels.is_empty() {
        "—".to_string()
    } else {
        labels.join("; ")
    };
    let instances = match s.scope {
        Scope::Daemon => "daemon",
        Scope::Profile => "each profile",
        Scope::VpnProfile => "each vpn profile",
        Scope::NatpmpProfile => "each natpmp profile",
    };
    let present = match s.seed {
        Seed::Zero => "from boot, at 0".to_string(),
        Seed::Owner(when) => format!("from boot: {when}"),
        Seed::OnFirstEvent => "on first event".to_string(),
    };
    let kind = match s.kind {
        MetricType::Counter => "counter",
        MetricType::Gauge => "gauge",
        MetricType::Histogram => "histogram",
    };
    format!(
        "| `torrentd_{}` | {kind} | {labels} | {instances} | {present} | {} |",
        s.name, s.help
    )
}

#[test]
fn the_reference_table_is_the_catalogue() {
    let doc = deploy("metrics.md");
    let rows: Vec<&str> = doc
        .lines()
        .filter(|l| l.starts_with("| `torrentd_"))
        .collect();
    let expected: Vec<String> = CATALOGUE.iter().map(reference_row).collect();
    assert!(
        rows == expected,
        "deploy/metrics.md has drifted from metrics_sink::CATALOGUE. \
             The table rows it should hold, in order:\n\n{}\n",
        expected.join("\n"),
    );
}

#[test]
fn names_are_unique_and_types_match_their_suffix() {
    let mut seen = BTreeSet::new();
    for s in CATALOGUE {
        assert!(seen.insert(s.name), "{} is catalogued twice", s.name);
        assert_eq!(
            s.name.ends_with("_total"),
            s.kind == MetricType::Counter,
            "{}: counters and only counters end in _total",
            s.name,
        );
    }
}

/// Every `torrentd_*` name in `text`, a catalogued histogram's
/// `_bucket`, `_sum` and `_count` series read as the histogram itself.
fn referenced(text: &str) -> BTreeSet<String> {
    named(text)
        .into_iter()
        .map(|name| {
            ["_bucket", "_sum", "_count"]
                .iter()
                .filter_map(|suffix| name.strip_suffix(suffix))
                .find(|base| catalogued(base).is_some_and(|s| s.kind == MetricType::Histogram))
                .map_or(name.clone(), str::to_string)
        })
        .collect()
}

/// Every `torrentd_*` name in `text`, as written.
fn named(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(off) = text[i..].find("torrentd_") {
        let start = i + off;
        let mut end = start + "torrentd_".len();
        while end < bytes.len() && (bytes[end].is_ascii_lowercase() || bytes[end] == b'_') {
            end += 1;
        }
        let prefixed = start == 0 || !(bytes[start - 1].is_ascii_alphanumeric());
        if prefixed {
            out.insert(text[start + "torrentd_".len()..end].to_string());
        }
        i = end;
    }
    out
}

#[test]
fn every_series_the_alert_rules_read_is_catalogued() {
    let rules = deploy("prometheus/torrentd.rules.yml");
    let names = referenced(&rules);
    assert!(!names.is_empty());
    for name in names {
        // Rule-group names are not series.
        if name == "runtime" {
            continue;
        }
        assert!(
            catalogued(&name).is_some(),
            "the alert rules read torrentd_{name}, which the daemon does not export",
        );
    }
}

#[test]
fn every_series_the_dashboard_reads_is_catalogued() {
    let dashboard = deploy("dashboard.json");
    let names = referenced(&dashboard);
    assert!(!names.is_empty());
    for name in names {
        assert!(
            catalogued(&name).is_some(),
            "deploy/dashboard.json reads torrentd_{name}, which the daemon does not export",
        );
    }
}

#[test]
fn no_rule_or_panel_says_a_fence_lasts_until_the_daemon_restarts() {
    // Setting a fenced profile online lifts the fence live
    // (`PATCH /v1/profiles/{id}`); text that sends the operator to a
    // restart takes every other profile off the network for nothing.
    for file in [
        "prometheus/torrentd.rules.yml",
        "prometheus/torrentd.rules.test.yml",
        "dashboard.json",
    ] {
        let text = deploy(file).to_lowercase();
        for stale in ["until the daemon restarts", "until a restart"] {
            assert!(
                !text.contains(stale),
                "deploy/{file} says a fence lasts \"{stale}\", though setting the \
                     profile online lifts it without one",
            );
        }
    }
}

#[test]
fn a_rule_reading_a_first_event_series_also_matches_its_appearance() {
    // `increase()` needs a sample before the event; a series that only
    // appears with its first event has none. Any rule reading one must
    // also fire on the series being new (`unless ... offset`).
    let rules = deploy("prometheus/torrentd.rules.yml");
    for s in CATALOGUE.iter().filter(|s| s.seed == Seed::OnFirstEvent) {
        let needle = format!("torrentd_{}", s.name);
        for line in rules.lines().filter(|l| l.contains(&needle)) {
            if line.contains("increase(") {
                assert!(
                    rules.contains(&format!("unless {needle} offset")),
                    "{needle} appears with its first event, so increase() alone never \
                         sees that event",
                );
            }
        }
    }
}

/// `alert:` names in the rules file.
fn alert_names(rules: &str) -> BTreeSet<String> {
    rules
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- alert:"))
        .map(|n| n.trim().to_string())
        .collect()
}

#[test]
fn every_alert_has_a_promtool_fixture_that_expects_it_to_fire() {
    let rules = deploy("prometheus/torrentd.rules.yml");
    let tests = deploy("prometheus/torrentd.rules.test.yml");
    let alerts = alert_names(&rules);
    assert!(!alerts.is_empty());
    for alert in &alerts {
        // A fixture that expects the alert to fire lists it under
        // `alertname:` with a non-empty `exp_alerts`; promtool checks the
        // rest.
        let expected_to_fire =
            tests.lines().collect::<Vec<_>>().windows(2).any(|w| {
                w[0].trim() == format!("alertname: {alert}") && w[1].trim() == "exp_alerts:"
            });
        assert!(
            expected_to_fire,
            "{alert} has no promtool fixture expecting it to fire",
        );
    }
}

#[test]
fn every_alert_carries_a_severity() {
    let rules = deploy("prometheus/torrentd.rules.yml");
    let blocks: Vec<&str> = rules.split("- alert:").skip(1).collect();
    assert_eq!(blocks.len(), alert_names(&rules).len());
    for b in blocks {
        let name = b.lines().next().unwrap_or("").trim();
        assert!(
            ["severity: critical", "severity: warning", "severity: info"]
                .iter()
                .any(|s| b.contains(s)),
            "{name} has no severity",
        );
    }
}

#[test]
fn seeding_writes_every_zero_series_for_every_profile_and_label() {
    let sink = PromSink::new();
    sink.seed(&["a", "b"]);
    let text = String::from_utf8(sink.render()).unwrap();
    for s in CATALOGUE.iter().filter(|s| s.seed == Seed::Zero) {
        assert!(
            text.contains(&format!(
                "# TYPE torrentd_{} {}",
                s.name,
                match s.kind {
                    MetricType::Counter => "counter",
                    MetricType::Gauge => "gauge",
                    MetricType::Histogram => "histogram",
                }
            )),
            "{} is not exported with its type after seeding",
            s.name,
        );
        let profiles: &[&str] = if s.scope == Scope::Daemon {
            &[""]
        } else {
            &["a", "b"]
        };
        for p in profiles {
            for set in label_sets(s.labels) {
                let sample = text.lines().any(|l| {
                    l.starts_with(&format!("torrentd_{}", s.name))
                        && (p.is_empty() || l.contains(&format!("profile_id=\"{p}\"")))
                        && set.iter().all(|(k, v)| l.contains(&format!("{k}=\"{v}\"")))
                        && l.ends_with(" 0")
                });
                assert!(
                    sample,
                    "{} has no zero sample for {p:?}/{set:?}:\n{text}",
                    s.name
                );
            }
        }
    }
}

#[test]
fn dir_fsync_errors_are_exported_by_the_failures_since_the_last_scrape() {
    let sink = PromSink::new();
    sink.seed(&[]);
    // Above anything this process has really counted, so the scrape's own
    // read of the engine's count does not move it.
    let total = torrentd_engine::batch_writer::dir_fsync_errors() + 3;
    let sample = |n: u64| format!("torrentd_dir_fsync_errors_total {n}\n");
    sink.export_dir_fsync_errors(total);
    let text = String::from_utf8(sink.render()).unwrap();
    assert!(text.contains(&sample(total)), "{text}");
    sink.export_dir_fsync_errors(total);
    sink.export_dir_fsync_errors(total + 2);
    let text = String::from_utf8(sink.render()).unwrap();
    assert!(text.contains(&sample(total + 2)), "counted once: {text}");
}

#[test]
fn pool_rollback_failures_are_exported_as_pool_index_write_errors() {
    let sink = PromSink::new();
    sink.seed(&[]);
    let total = torrentd_pool::PoolStore::rollback_errors() + 2;
    let sample =
        |n: u64| format!("torrentd_store_write_errors_total{{store=\"pool_index\"}} {n}\n");
    sink.export_pool_rollback_errors(total);
    let text = String::from_utf8(sink.render()).unwrap();
    assert!(text.contains(&sample(total)), "{text}");
    sink.export_pool_rollback_errors(total);
    sink.export_pool_rollback_errors(total + 1);
    let text = String::from_utf8(sink.render()).unwrap();
    assert!(text.contains(&sample(total + 1)), "counted once: {text}");
}

#[test]
fn swallowed_ffi_exceptions_are_exported_by_call_since_the_last_scrape() {
    use libtorrent_safe::ffi_errors::Swallowed;
    let log = crate::tracing_init::Buf::default();
    let (_reload, subscriber) =
        crate::tracing_init::for_tests(crate::config::LogLevel::Info, log.clone());
    let _guard = torrentd_engine::testing::set_subscriber(subscriber);
    let sink = PromSink::new();
    sink.seed(&[]);
    // Above anything this process has really counted, as the fsync test
    // does, so the scrape's own read of the shim does not move it.
    let real = libtorrent_safe::ffi_errors::swallowed();
    let at = |n: u64| -> Vec<Swallowed> {
        real.iter()
            .map(|s| {
                if s.call == "post_session_stats" {
                    Swallowed {
                        count: s.count + n,
                        last_what: format!("injected throw {n}"),
                        ..s.clone()
                    }
                } else {
                    s.clone()
                }
            })
            .collect()
    };
    // The WARN lines for `post_session_stats`; the other calls' counts
    // never move here, so they log nothing.
    let warned = || -> Vec<serde_json::Value> {
        log.text()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|l| l["level"] == "WARN" && l["target"] == "torrentd::metrics")
            .collect()
    };
    let sample = |call: &str, n: u64| format!("torrentd_ffi_errors_total{{call=\"{call}\"}} {n}\n");
    let base = real
        .iter()
        .find(|s| s.call == "post_session_stats")
        .unwrap()
        .count;
    sink.export_ffi_errors(&at(100));
    let text = String::from_utf8(sink.render()).unwrap();
    assert!(
        text.contains(&sample("post_session_stats", base + 100)),
        "{text}"
    );
    for s in &real {
        if s.call != "post_session_stats" {
            assert!(text.contains(&sample(s.call, s.count)), "{text}");
        }
    }
    let lines = warned();
    assert_eq!(lines.len(), 1, "one line for the rise: {lines:?}");
    assert_eq!(lines[0]["call"], "post_session_stats", "{lines:?}");
    assert_eq!(lines[0]["new"], 100, "{lines:?}");
    assert_eq!(lines[0]["total"], base + 100, "{lines:?}");
    assert_eq!(lines[0]["error.cause"], "injected throw 100", "{lines:?}");
    sink.export_ffi_errors(&at(100));
    assert_eq!(warned().len(), 1, "no rise, no line: {:?}", warned());
    sink.export_ffi_errors(&at(101));
    let text = String::from_utf8(sink.render()).unwrap();
    assert!(
        text.contains(&sample("post_session_stats", base + 101)),
        "counted once: {text}"
    );
    let lines = warned();
    assert_eq!(lines.len(), 2, "one line per rise: {lines:?}");
    assert_eq!(lines[1]["new"], 1, "{lines:?}");
    assert_eq!(lines[1]["error.cause"], "injected throw 101", "{lines:?}");
}

#[test]
fn a_scrape_that_cannot_be_encoded_is_an_error_and_counted() {
    let sink = PromSink::new();
    let dropped = |sink: &PromSink| sink.dropped.with_label_values(&["encode"]).get();
    assert_eq!(dropped(&sink), 0.0);
    // A family with no name and no metric, which the encoder refuses.
    let bad = prometheus::proto::MetricFamily::default();
    assert!(sink.encode(&[bad]).is_err());
    assert_eq!(dropped(&sink), 1.0);
    let text = String::from_utf8(sink.render()).unwrap();
    assert!(
        text.contains("torrentd_metrics_dropped_samples_total{reason=\"encode\"} 1\n"),
        "{text}"
    );
}

#[test]
fn every_boot_count_mirrors_a_catalogued_counter_with_a_gauge_present_as_it_is() {
    for b in BOOT_COUNTS {
        let counter = catalogued(b.counter).expect("counter catalogued");
        let gauge = catalogued(b.gauge).expect("gauge catalogued");
        assert_eq!(counter.kind, MetricType::Counter, "{}", b.counter);
        assert_eq!(gauge.kind, MetricType::Gauge, "{}", b.gauge);
        // Present from boot where the counter is seeded; where it appears
        // with its first event, so does the gauge; where its owner writes
        // it, the gauge is present where the counter is.
        let present = match counter.seed {
            Seed::Zero => Seed::Owner("always"),
            Seed::OnFirstEvent => Seed::OnFirstEvent,
            Seed::Owner(when) => Seed::Owner(when),
        };
        assert_eq!(gauge.seed, present, "{}", b.gauge);
        assert_eq!(gauge.scope, counter.scope, "{}", b.gauge);
        // The gauge carries the counter's labels, with the values `only`
        // keeps of the one it filters.
        if let Some((only, _)) = b.only {
            assert!(
                counter.labels.iter().any(|(name, _)| *name == only),
                "{} filters a label {} lacks",
                b.gauge,
                b.counter
            );
        }
        let expected: Vec<Label> = counter
            .labels
            .iter()
            .map(|&(name, values)| match b.only {
                Some((only, kept)) if only == name => (name, kept),
                _ => (name, values),
            })
            .collect();
        assert_eq!(gauge.labels, expected.as_slice(), "{}", b.gauge);
    }
}

/// The `torrentd_<name>` sample with exactly `labels`, as rendered.
fn sample(text: &str, name: &str, labels: &str) -> Option<String> {
    let prefix = format!("torrentd_{name}{labels} ");
    text.lines()
        .find_map(|l| l.strip_prefix(&prefix).map(str::to_string))
}

#[test]
fn the_first_render_exports_what_the_boot_counted_and_later_ones_leave_it() {
    let sink = PromSink::new();
    sink.seed(&["a", "b"]);
    let p = [("profile_id", "a")];
    sink.add_counter("profile_assignment_registry_errors_total", 2, &p);
    sink.inc_counter("alert_queue_overflows_total", &p);
    sink.add_counter("alert_translate_errors_total", 2, &p);
    let kind = |k| [("profile_id", "a"), ("kind", k)];
    sink.add_counter("session_alerts_total", 3, &kind("fastresume_rejected"));
    sink.inc_counter("session_alerts_total", &kind("performance_warning"));
    sink.inc_counter("store_write_errors_total", &[("store", "registry")]);
    // Above anything this process has really counted, as in the fsync
    // test above.
    let fsyncs = torrentd_engine::batch_writer::dir_fsync_errors() + 4;
    sink.export_dir_fsync_errors(fsyncs);
    sink.inc_counter("torrent_add_errors_total", &p);
    sink.add_counter("torrent_errors_total", 3, &p);
    sink.add_counter("upload_mode_reasserts_total", 6, &p);
    sink.add_counter("resume_write_errors_total", 2, &p);
    let tracker = |k| [("profile_id", "a"), ("kind", k)];
    sink.add_counter("tracker_alerts_total", 4, &tracker("warning"));
    sink.inc_counter("tracker_alerts_total", &tracker("scrape_failed"));
    sink.add_counter("tracker_alerts_total", 9, &tracker("error"));
    let disk = |op| [("profile_id", "a"), ("op", op)];
    sink.add_counter("disk_errors_total", 2, &disk("file_open"));
    sink.inc_counter("resume_save_failures_total", &p);
    sink.add_counter("resume_save_dispatch_errors_total", 2, &p);
    sink.inc_counter(
        "torrent_file_persist_errors_total",
        &[("profile_id", "a"), ("source", "api")],
    );
    sink.add_counter("profile_fence_pause_errors_total", 3, &p);
    sink.inc_counter("disk_error_retry_errors_total", &p);
    sink.add_counter("storage_move_failures_total", 2, &p);
    sink.inc_counter("pool_plan_failures_total", &[("kind", "resume_failed")]);
    sink.add_counter(
        "torrent_remove_cleanup_errors_total",
        2,
        &[("profile_id", "a"), ("store", "tombstone")],
    );
    sink.inc_counter("pool_verify_failed_total", &[]);
    sink.add_counter(
        "listen_accept_errors_total",
        3,
        &[("profile_id", "a"), ("errno", "EMFILE")],
    );
    // The port-forward monitor's own zeros for natpmp profile a, then a
    // rebind and a port_taken counted during the boot.
    let stage = |s| [("profile_id", "a"), ("stage", s)];
    for s in ["renew", "rebind", "port_taken"] {
        sink.add_counter("profile_port_forward_failures_total", 0, &stage(s));
    }
    sink.inc_counter("profile_port_forward_failures_total", &stage("rebind"));
    sink.inc_counter("profile_port_forward_failures_total", &stage("port_taken"));
    sink.inc_counter("kill_switch_lost_total", &[("outcome", "reinstalled")]);
    sink.add_counter("kill_switch_probe_errors_total", 2, &[]);
    // A label mismatch, as an emission at boot could make.
    sink.inc_counter("pool_plan_failures_total", &[("phase", "redrive")]);

    let first = String::from_utf8(sink.render()).unwrap();
    let a = "{profile_id=\"a\"}";
    let b = "{profile_id=\"b\"}";
    let session = |p: &str, k: &str| format!("{{kind=\"{k}\",profile_id=\"{p}\"}}");
    let expected = [
        ("boot_registry_errors", a.to_string(), "2"),
        ("boot_registry_errors", b.to_string(), "0"),
        ("boot_alert_queue_overflows", a.to_string(), "1"),
        ("boot_alert_queue_overflows", b.to_string(), "0"),
        ("boot_alert_translate_errors", a.to_string(), "2"),
        ("boot_alert_translate_errors", b.to_string(), "0"),
        (
            "boot_session_alerts",
            session("a", "fastresume_rejected"),
            "3",
        ),
        ("boot_session_alerts", session("a", "portmap_error"), "0"),
        ("boot_session_alerts", session("b", "udp_error"), "0"),
        (
            "boot_store_write_errors",
            "{store=\"registry\"}".to_string(),
            "1",
        ),
        (
            "boot_store_write_errors",
            "{store=\"pool_index\"}".to_string(),
            "0",
        ),
        ("boot_dir_fsync_errors", String::new(), &fsyncs.to_string()),
        ("boot_torrent_add_errors", a.to_string(), "1"),
        ("boot_torrent_add_errors", b.to_string(), "0"),
        ("boot_torrent_errors", a.to_string(), "3"),
        ("boot_torrent_errors", b.to_string(), "0"),
        ("boot_upload_mode_reasserts", a.to_string(), "6"),
        ("boot_upload_mode_reasserts", b.to_string(), "0"),
        ("boot_resume_write_errors", a.to_string(), "2"),
        ("boot_resume_write_errors", b.to_string(), "0"),
        ("boot_tracker_alerts", session("a", "warning"), "4"),
        ("boot_tracker_alerts", session("a", "scrape_failed"), "1"),
        ("boot_tracker_alerts", session("b", "warning"), "0"),
        (
            "boot_disk_errors",
            "{op=\"file_open\",profile_id=\"a\"}".to_string(),
            "2",
        ),
        ("boot_resume_save_failures", a.to_string(), "1"),
        ("boot_resume_save_failures", b.to_string(), "0"),
        ("boot_resume_save_dispatch_errors", a.to_string(), "2"),
        ("boot_resume_save_dispatch_errors", b.to_string(), "0"),
        (
            "boot_torrent_file_persist_errors",
            "{profile_id=\"a\",source=\"api\"}".to_string(),
            "1",
        ),
        (
            "boot_torrent_file_persist_errors",
            "{profile_id=\"a\",source=\"metadata\"}".to_string(),
            "0",
        ),
        ("boot_fence_pause_errors", a.to_string(), "3"),
        ("boot_fence_pause_errors", b.to_string(), "0"),
        ("boot_disk_error_retry_errors", a.to_string(), "1"),
        ("boot_disk_error_retry_errors", b.to_string(), "0"),
        ("boot_storage_move_failures", a.to_string(), "2"),
        ("boot_storage_move_failures", b.to_string(), "0"),
        (
            "boot_pool_plan_failures",
            "{kind=\"resume_failed\"}".to_string(),
            "1",
        ),
        (
            "boot_pool_plan_failures",
            "{kind=\"step_failed\"}".to_string(),
            "0",
        ),
        (
            "boot_pool_plan_failures",
            "{kind=\"redrive_timed_out\"}".to_string(),
            "0",
        ),
        (
            "boot_torrent_remove_cleanup_errors",
            "{profile_id=\"a\",store=\"tombstone\"}".to_string(),
            "2",
        ),
        (
            "boot_torrent_remove_cleanup_errors",
            "{profile_id=\"a\",store=\"resume\"}".to_string(),
            "0",
        ),
        (
            "boot_torrent_remove_cleanup_errors",
            "{profile_id=\"b\",store=\"torrent\"}".to_string(),
            "0",
        ),
        ("boot_pool_verify_failed", String::new(), "1"),
        (
            "boot_listen_accept_errors",
            "{errno=\"EMFILE\",profile_id=\"a\"}".to_string(),
            "3",
        ),
        (
            "boot_listen_accept_errors",
            "{errno=\"EMFILE\",profile_id=\"b\"}".to_string(),
            "0",
        ),
        (
            "boot_port_forward_failures",
            "{profile_id=\"a\",stage=\"rebind\"}".to_string(),
            "1",
        ),
        (
            "boot_port_forward_failures",
            "{profile_id=\"a\",stage=\"renew\"}".to_string(),
            "0",
        ),
        (
            "boot_kill_switch_lost",
            "{outcome=\"reinstalled\"}".to_string(),
            "1",
        ),
        (
            "boot_kill_switch_lost",
            "{outcome=\"lost\"}".to_string(),
            "0",
        ),
        ("boot_kill_switch_probe_errors", String::new(), "2"),
        (
            "boot_metrics_dropped_samples",
            "{reason=\"labels\"}".to_string(),
            "1",
        ),
        (
            "boot_metrics_dropped_samples",
            "{reason=\"registration\"}".to_string(),
            "0",
        ),
    ];
    for (name, labels, value) in &expected {
        assert_eq!(
            sample(&first, name, labels).as_deref(),
            Some(*value),
            "{name}{labels}:\n{first}"
        );
    }
    // Not a kind the session-errors alert reads.
    assert_eq!(
        sample(
            &first,
            "boot_session_alerts",
            &session("a", "performance_warning")
        ),
        None,
        "{first}"
    );
    // Nor one the tracker-warnings alert reads.
    assert_eq!(
        sample(&first, "boot_tracker_alerts", &session("a", "error")),
        None,
        "{first}"
    );
    // Nor a stage the port-forward alerts read, nor a profile the
    // port-forward monitor did not write.
    assert_eq!(
        sample(
            &first,
            "boot_port_forward_failures",
            "{profile_id=\"a\",stage=\"port_taken\"}"
        ),
        None,
        "{first}"
    );
    assert!(
        !first.contains("torrentd_boot_port_forward_failures{profile_id=\"b\""),
        "{first}"
    );
    // A first-event counter's gauge exists only where it counted.
    assert!(
        !first.contains("torrentd_boot_disk_errors{op=\"file_open\",profile_id=\"b\"}"),
        "{first}"
    );

    // What is counted after the first scrape rises from its sample, where
    // increase() sees it; the boot gauges stay as they were.
    sink.add_counter("profile_assignment_registry_errors_total", 5, &p);
    sink.add_counter("session_alerts_total", 5, &kind("fastresume_rejected"));
    sink.export_dir_fsync_errors(fsyncs + 1);
    sink.inc_counter("resume_write_errors_total", &p);
    sink.inc_counter("disk_errors_total", &disk("file_write"));
    sink.inc_counter("pool_plan_failures_total", &[("kind", "resume_failed")]);
    sink.inc_counter("pool_plan_failures_total", &[("phase", "redrive")]);
    sink.inc_counter(
        "torrent_remove_cleanup_errors_total",
        &[("profile_id", "a"), ("store", "tombstone")],
    );
    sink.inc_counter("pool_verify_failed_total", &[]);
    sink.inc_counter("kill_switch_lost_total", &[("outcome", "reinstalled")]);
    sink.inc_counter("profile_port_forward_failures_total", &stage("renew"));
    let later = String::from_utf8(sink.render()).unwrap();
    assert_eq!(
        sample(
            &later,
            "boot_disk_errors",
            "{op=\"file_write\",profile_id=\"a\"}"
        ),
        None,
        "a first event after the first scrape is increase()'s to see:\n{later}"
    );
    for (name, labels, value) in &expected {
        assert_eq!(
            sample(&later, name, labels).as_deref(),
            Some(*value),
            "{name}{labels}:\n{later}"
        );
    }
    assert_eq!(
        sample(&later, "profile_assignment_registry_errors_total", a).as_deref(),
        Some("7"),
        "{later}"
    );
}

#[test]
fn the_sink_exports_whether_this_is_a_fault_injection_build() {
    // Run in both builds: `mise run test` sees 0, `mise run
    // test-fault-injection` sees 1.
    let text = String::from_utf8(PromSink::new().render()).unwrap();
    let expected = if cfg!(feature = "fault-injection") {
        "1"
    } else {
        "0"
    };
    assert_eq!(
        sample(&text, "build_fault_injection", "").as_deref(),
        Some(expected),
        "{text}"
    );
}

#[test]
fn the_sink_exports_which_build_this_is() {
    // Run in both builds: only the drill's names a feature.
    let text = String::from_utf8(PromSink::new().render()).unwrap();
    let features = if cfg!(feature = "fault-injection") {
        "fault-injection"
    } else {
        ""
    };
    let labels = format!(
        "{{arch=\"{}\",features=\"{features}\",revision=\"{BUILD_REVISION}\",version=\"{}\"}}",
        std::env::consts::ARCH,
        env!("CARGO_PKG_VERSION"),
    );
    assert_eq!(
        sample(&text, "build_info", &labels).as_deref(),
        Some("1"),
        "{text}"
    );
    assert!(!BUILD_REVISION.is_empty());
}

#[test]
fn every_sink_exports_the_one_process_start_time() {
    let start = process_start_time();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    assert!(start > 0.0 && start <= now, "{start} vs {now}");
    for _ in 0..2 {
        let text = String::from_utf8(PromSink::new().render()).unwrap();
        let exported: f64 = sample(&text, "process_start_time_seconds", "")
            .expect("exported")
            .parse()
            .unwrap();
        assert_eq!(exported, start, "{text}");
    }
}

#[test]
fn a_catalogued_series_is_exported_with_its_help() {
    let sink = PromSink::new();
    sink.inc_counter("config_reload_failures_total", &[("stage", "load")]);
    let text = String::from_utf8(sink.render()).unwrap();
    let help = catalogued("config_reload_failures_total").unwrap().help;
    assert!(text.contains(&format!(
        "# HELP torrentd_config_reload_failures_total {help}"
    )));
}

#[test]
fn a_series_with_keys_is_seeded_by_its_owner() {
    for s in CATALOGUE.iter().filter(|s| !s.keys.is_empty()) {
        assert!(
            matches!(s.seed, Seed::Owner(_)),
            "{}: its keys' values are its owner's, so the owner seeds it",
            s.name,
        );
    }
}

#[test]
fn a_seeded_histogram_is_exported_empty_and_then_counts() {
    let sink = PromSink::new();
    let labels = [("route", "/v1/status"), ("method", "GET")];
    sink.seed_histogram("http_request_duration_seconds", &labels);
    let series = "{method=\"GET\",route=\"/v1/status\"}";
    let text = String::from_utf8(sink.render()).unwrap();
    assert_eq!(
        sample(&text, "http_request_duration_seconds_count", series).as_deref(),
        Some("0"),
        "{text}"
    );
    sink.observe_histogram("http_request_duration_seconds", 0.2, &labels);
    let text = String::from_utf8(sink.render()).unwrap();
    assert_eq!(
        sample(&text, "http_request_duration_seconds_count", series).as_deref(),
        Some("1"),
        "{text}"
    );
}

#[test]
fn a_rule_reading_a_histogram_bucket_reads_the_histogram() {
    let names = referenced(
        "torrentd_http_request_duration_seconds_bucket torrentd_task_up_count \
             torrentd_auth_rejections_total",
    );
    assert_eq!(
        names.into_iter().collect::<Vec<_>>(),
        [
            "auth_rejections_total",
            "http_request_duration_seconds",
            "task_up_count"
        ],
        "only a catalogued histogram's suffix is stripped",
    );
}

#[test]
fn a_label_mismatch_is_counted_as_a_dropped_sample() {
    let sink = PromSink::new();
    sink.inc_counter("config_reload_failures_total", &[("stage", "load")]);
    sink.inc_counter(
        "config_reload_failures_total",
        &[("stage", "load"), ("extra", "x")],
    );
    sink.inc_counter("config_reload_failures_total", &[("phase", "load")]);
    let text = String::from_utf8(sink.render()).unwrap();
    assert!(
        text.contains("torrentd_metrics_dropped_samples_total{reason=\"labels\"} 2"),
        "{text}"
    );
}

#[test]
fn labels_are_matched_by_name_not_position() {
    let sink = PromSink::new();
    sink.set_gauge("g", 1.0, &[("profile_id", "a"), ("task", "t")]);
    sink.set_gauge("g", 2.0, &[("task", "t"), ("profile_id", "b")]);
    let text = String::from_utf8(sink.render()).unwrap();
    assert!(
        text.contains("torrentd_g{profile_id=\"a\",task=\"t\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("torrentd_g{profile_id=\"b\",task=\"t\"} 2"),
        "{text}"
    );
    assert!(!text.contains("profile_id=\"t\""), "{text}");
}

#[test]
fn label_sets_are_every_combination_of_the_labels_values() {
    assert_eq!(label_sets(&[]), vec![Vec::<(&str, &str)>::new()]);
    assert!(label_sets(&[("op", &[])]).is_empty());
    assert_eq!(
        label_sets(&[("level", &["warn", "error"]), ("target", &["a", "b"])]),
        vec![
            vec![("level", "warn"), ("target", "a")],
            vec![("level", "warn"), ("target", "b")],
            vec![("level", "error"), ("target", "a")],
            vec![("level", "error"), ("target", "b")],
        ]
    );
}

#[test]
fn log_events_are_exported_by_the_events_since_the_last_scrape() {
    let sink = PromSink::new();
    sink.seed(&[]);
    // Above anything this process has really counted, as in the fsync
    // test above, so the scrape's own read of the counts does not move
    // them.
    let base = crate::tracing_init::log_events().snapshot();
    let with = |level: &str, target: &str, extra: u64| {
        base.iter()
            .map(|&(l, t, n)| {
                let add = if l == level && t == target { extra } else { 0 };
                (l, t, n + 100 + add)
            })
            .collect::<Vec<_>>()
    };
    let labels = "{level=\"error\",target=\"torrentd::vpn\"}";
    let was = |level: &str| {
        base.iter()
            .find(|(l, t, _)| *l == level && *t == "torrentd::vpn")
            .map(|(_, _, n)| *n)
            .expect("torrentd::vpn is a target")
    };
    sink.export_log_events(&with("error", "torrentd::vpn", 2));
    let first = String::from_utf8(sink.render()).unwrap();
    let expected = (was("error") + 102).to_string();
    assert_eq!(
        sample(&first, LOG_EVENTS, labels).as_deref(),
        Some(expected.as_str()),
        "{first}"
    );
    // The first render's count is the boot's, for ERROR only.
    assert_eq!(
        sample(&first, "boot_log_events", labels).as_deref(),
        Some(expected.as_str()),
        "{first}"
    );
    assert_eq!(
        sample(
            &first,
            "boot_log_events",
            "{level=\"warn\",target=\"torrentd::vpn\"}"
        ),
        None,
        "{first}"
    );
    sink.export_log_events(&with("error", "torrentd::vpn", 2));
    sink.export_log_events(&with("error", "torrentd::vpn", 5));
    let later = String::from_utf8(sink.render()).unwrap();
    let expected_later = (was("error") + 105).to_string();
    assert_eq!(
        sample(&later, LOG_EVENTS, labels).as_deref(),
        Some(expected_later.as_str()),
        "counted once: {later}"
    );
    assert_eq!(
        sample(&later, "boot_log_events", labels).as_deref(),
        Some(expected.as_str()),
        "{later}"
    );
}

/// The crates whose log lines the daemon writes: source directory and
/// crate name.
const DAEMON_CRATES: &[(&str, &str)] = &[
    ("torrentd", "torrentd"),
    ("torrentd-engine", "torrentd_engine"),
    ("torrentd-pool", "torrentd_pool"),
    ("libtorrent-safe", "libtorrent_safe"),
];

/// Every non-test source file of [`DAEMON_CRATES`]: its file, the
/// module path its untargeted events log under cut to the crate and
/// top-level module, and its code up to an inline `#[cfg(test)] mod`,
/// comment lines left out.
pub(crate) fn daemon_sources() -> Vec<(String, String, String)> {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{dir:?}: {e}"));
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let is_test = |stem: &str| {
        stem == "tests" || stem == "testing" || stem == "test_support" || stem.ends_with("_tests")
    };
    let mut out = Vec::new();
    for (dir, krate) in DAEMON_CRATES {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(dir)
            .join("src");
        let mut files = Vec::new();
        walk(&src, &mut files);
        for file in files {
            let rel = file.strip_prefix(&src).expect("under src");
            let parts: Vec<String> = rel
                .iter()
                .map(|p| {
                    Path::new(p)
                        .file_stem()
                        .expect("a name")
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            if parts.iter().any(|p| is_test(p)) {
                continue;
            }
            let module = match parts.first().map(String::as_str) {
                None | Some("main" | "lib") => (*krate).to_string(),
                Some(top) => format!("{krate}::{top}"),
            };
            let text = std::fs::read_to_string(&file).expect("readable");
            let lines: Vec<&str> = text.lines().collect();
            let cut = (0..lines.len())
                .find(|&i| {
                    lines[i].trim() == "#[cfg(test)]"
                        && lines.get(i + 1).is_some_and(|next| {
                            let next = next.trim();
                            (next.starts_with("mod ") || next.starts_with("pub(crate) mod "))
                                && next.ends_with('{')
                        })
                })
                .unwrap_or(lines.len());
            // Comment lines quote macro calls the code does not make.
            let code: Vec<&str> = lines[..cut]
                .iter()
                .copied()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect();
            out.push((rel.display().to_string(), module, code.join("\n")));
        }
    }
    out
}

/// Each WARN or ERROR macro call in `text`: its level and what follows
/// its opening parenthesis.
fn warn_and_error_calls(text: &str) -> Vec<(&'static str, &str)> {
    let mut calls = Vec::new();
    for (level, mac) in [("warn", "warn!("), ("error", "error!(")] {
        for (at, _) in text.match_indices(mac) {
            let ident = text[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !ident {
                calls.push((level, text[at + mac.len()..].trim_start()));
            }
        }
    }
    calls
}

/// The string literal `rest` opens with.
pub(crate) fn literal(rest: &str) -> Option<&str> {
    let rest = rest.trim_start().strip_prefix('"')?;
    rest.find('"').map(|end| &rest[..end])
}

#[test]
fn the_log_event_targets_are_what_the_daemon_logs_under() {
    let mut wanted = BTreeSet::new();
    for (_, module, text) in daemon_sources() {
        for (_, args) in warn_and_error_calls(&text) {
            match args.strip_prefix("target:") {
                Some(rest) => {
                    let target = literal(rest).expect("a target is a string literal");
                    wanted.insert(crate::tracing_init::log_event_module(target).to_string());
                }
                None => {
                    wanted.insert(module.clone());
                }
            }
        }
    }
    wanted.insert("other".to_string());
    let listed: BTreeSet<String> = crate::tracing_init::LOG_EVENT_TARGETS
        .iter()
        .map(|t| (*t).to_string())
        .collect();
    assert!(
        listed == wanted,
        "LOG_EVENT_TARGETS has drifted from what the daemon logs under. It should be:\n{}",
        wanted
            .iter()
            .map(|t| format!("    {t:?},"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
}

/// What reports the events of one `error.kind`.
enum Coverage {
    /// A catalogued series present from boot that counts each one.
    Series(&'static str),
    /// Only `log_events_total`: every site logs it at WARN or ERROR.
    LogEvents,
}

/// Every `error.kind` the daemon logs, and what counts it.
const ERROR_KINDS: &[(&str, Coverage)] = &[
    ("alert_loop_panic", Coverage::LogEvents),
    ("enforce_no_download", Coverage::LogEvents),
    // disk_errors_total appears with its first event, so it is no
    // seeded series.
    ("file_error", Coverage::LogEvents),
    (
        "listen_accept_emfile",
        Coverage::Series("listen_accept_errors_total"),
    ),
    ("listen_close_failed", Coverage::LogEvents),
    ("listen_failed", Coverage::Series("listen_failures_total")),
    ("listen_wrong_device", Coverage::LogEvents),
    ("metadata_no_handle", Coverage::LogEvents),
    ("metadata_private_unreadable", Coverage::LogEvents),
    (
        "resume_write",
        Coverage::Series("resume_write_errors_total"),
    ),
    ("session_pause_failed", Coverage::LogEvents),
    (
        "span_export_failed",
        Coverage::Series("telemetry_export_errors_total"),
    ),
    ("span_flush_failed", Coverage::LogEvents),
    (
        "storage_moved_failed",
        Coverage::Series("storage_move_failures_total"),
    ),
    ("torrent_error", Coverage::Series("torrent_errors_total")),
    (
        "torrent_write",
        Coverage::Series("torrent_file_persist_errors_total"),
    ),
    ("unset_flags", Coverage::LogEvents),
];

#[test]
fn every_error_kind_is_counted_by_a_seeded_series_or_log_events() {
    // Each `error.kind = "..."` in the daemon's code, with the level of
    // the macro call it is in: the nearest WARN or ERROR call before it,
    // unless an INFO, DEBUG or TRACE call is nearer.
    let mut found: Vec<(String, &'static str, String)> = Vec::new();
    for (file, _, text) in daemon_sources() {
        for (at, _) in text.match_indices("error.kind = \"") {
            let kind = literal(&text[at + "error.kind = ".len()..])
                .expect("a literal")
                .to_string();
            let before = &text[..at];
            let level = [
                ("warn", "warn!("),
                ("error", "error!("),
                ("info", "info!("),
                ("debug", "debug!("),
                ("trace", "trace!("),
            ]
            .iter()
            .filter_map(|(level, mac)| before.rfind(mac).map(|i| (i, *level)))
            .max()
            .map(|(_, level)| level)
            .unwrap_or_else(|| panic!("{file}: error.kind {kind:?} outside a macro call"));
            found.push((kind, level, file.clone()));
        }
    }
    assert!(!found.is_empty());
    for (kind, level, file) in &found {
        let coverage = ERROR_KINDS
            .iter()
            .find(|(k, _)| k == kind)
            .map(|(_, c)| c)
            .unwrap_or_else(|| {
                panic!(
                    "{file} logs error.kind {kind:?}, which ERROR_KINDS does not list: \
                         name the seeded series that counts it, or log it at WARN or ERROR \
                         and list it as covered by log_events_total"
                )
            });
        match coverage {
            Coverage::Series(name) => {
                let s = catalogued(name).unwrap_or_else(|| panic!("{name} not catalogued"));
                assert_ne!(
                    s.seed,
                    Seed::OnFirstEvent,
                    "{kind}: {name} is not present from boot"
                );
            }
            Coverage::LogEvents => assert!(
                ["warn", "error"].contains(level),
                "{file} logs error.kind {kind:?} at {level}, which log_events_total \
                     does not count"
            ),
        }
    }
    for (kind, _) in ERROR_KINDS {
        assert!(
            found.iter().any(|(k, _, _)| k == kind),
            "ERROR_KINDS lists {kind:?}, which the daemon no longer logs"
        );
    }
}
