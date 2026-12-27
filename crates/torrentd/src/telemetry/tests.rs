use std::collections::BTreeMap;
use std::io::Read as _;
use std::io::Write as _;
use std::net::TcpListener;
use std::sync::mpsc;

use opentelemetry_sdk::error::OTelSdkError;
use opentelemetry_sdk::trace::InMemorySpanExporter;

use super::*;
use crate::config::LogLevel;
use crate::redact::test_support::PASSKEY;
use crate::tracing_init::for_tests_traced;
use crate::tracing_init::Buf;

fn cfg() -> TelemetryConfig {
    TelemetryConfig {
        otlp_endpoint: None,
        protocol: None,
        sample_ratio: None,
        resource_attributes: BTreeMap::new(),
        headers_file: None,
    }
}

fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |k| {
        vars.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| (*v).to_owned())
    }
}

fn lines(buf: &Buf) -> Vec<serde_json::Value> {
    buf.text()
        .lines()
        .map(|l| serde_json::from_str(l).expect("a JSON line"))
        .collect()
}

fn is_hex(v: &serde_json::Value, len: usize) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0')
    })
}

#[test]
fn a_line_inside_a_span_carries_its_trace_and_span_id_with_nothing_exported() {
    let buf = Buf::default();
    let (_handle, subscriber) = crate::tracing_init::for_tests(LogLevel::Info, buf.clone());
    torrentd_engine::testing::with_subscriber(subscriber, || {
        tracing::info!("outside");
        let outer = tracing::info_span!("outer", op = "x");
        let _outer = outer.enter();
        tracing::info!("in outer");
        let inner = tracing::info_span!("inner");
        let _inner = inner.enter();
        tracing::info!("in inner");
        // A span below the OpenTelemetry layer's INFO floor has no ids of
        // its own: its lines carry the nearest span's.
        let debug = tracing::debug_span!("debug");
        let _debug = debug.enter();
        tracing::info!("in debug");
    });
    let l = lines(&buf);
    assert_eq!(l.len(), 4, "{}", buf.text());
    assert!(l[0].get("trace_id").is_none(), "{}", l[0]);
    assert!(l[0].get("span_id").is_none(), "{}", l[0]);
    for line in &l[1..] {
        assert!(is_hex(&line["trace_id"], 32), "{line}");
        assert!(is_hex(&line["span_id"], 16), "{line}");
        assert_eq!(line["trace_id"], l[1]["trace_id"], "one trace");
    }
    assert_ne!(l[1]["span_id"], l[2]["span_id"]);
    assert_eq!(l[2]["span_id"], l[3]["span_id"]);
    // Still the JSON layer's shape: the ids are added at the top level,
    // after everything it writes.
    assert_eq!(l[1]["span"]["op"], "x");
    assert_eq!(l[1]["message"], "in outer");
}

#[test]
fn a_warn_line_carries_the_ids_of_spans_its_log_level_hides() {
    let buf = Buf::default();
    let (handle, subscriber) = crate::tracing_init::for_tests(LogLevel::Warn, buf.clone());
    torrentd_engine::testing::with_subscriber(subscriber, || {
        // `log_level` = warn keeps these INFO spans out of the JSON layer;
        // their ids must still reach the lines inside them.
        let outer = tracing::info_span!(target: "torrentd", "outer");
        let _outer = outer.enter();
        tracing::warn!(target: "torrentd", "warn in outer");
        let inner = tracing::info_span!(target: "torrentd", "inner");
        let _inner = inner.enter();
        tracing::error!(target: "torrentd", "error in inner");
        // As after a SIGHUP raising it from info.
        handle.set_filter(LogLevel::Error, None).expect("reload");
        tracing::warn!(target: "torrentd", "held back");
        tracing::error!(target: "torrentd", "error after reload");
    });
    let l = lines(&buf);
    assert_eq!(l.len(), 3, "{}", buf.text());
    for line in &l {
        assert!(is_hex(&line["trace_id"], 32), "{line}");
        assert!(is_hex(&line["span_id"], 16), "{line}");
        assert_eq!(line["trace_id"], l[0]["trace_id"], "one trace");
    }
    assert_ne!(l[0]["span_id"], l[1]["span_id"]);
    assert_eq!(l[1]["span_id"], l[2]["span_id"]);
    assert_eq!(l[2]["message"], "error after reload");
}

/// Every line inside a request carries its `request_id` as a key of its own,
/// however deep the span it was logged in, and at a `log_level` that hides
/// the spans. A line with a `request_id` field of its own keeps that one
/// alone; a line outside every request has none.
#[test]
fn a_line_inside_a_request_carries_its_request_id_however_deep() {
    let buf = Buf::default();
    let (_handle, subscriber) = crate::tracing_init::for_tests(LogLevel::Warn, buf.clone());
    torrentd_engine::testing::with_subscriber(subscriber, || {
        tracing::warn!(target: "torrentd", "outside");
        let request = tracing::info_span!(target: "torrentd", "request", request_id = "r-1");
        let _request = request.enter();
        tracing::warn!(target: "torrentd", "in the request");
        let pool = tracing::info_span!(target: "torrentd_pool", "pool.scan_root");
        let _pool = pool.enter();
        let sqlite = tracing::debug_span!(target: "torrentd_pool", "sqlite");
        let _sqlite = sqlite.enter();
        tracing::warn!(target: "torrentd_pool", "two spans down");
        tracing::warn!(target: "torrentd", request_id = "own", "with an id of its own");
    });
    let l = lines(&buf);
    assert_eq!(l.len(), 4, "{}", buf.text());
    assert!(l[0].get("request_id").is_none(), "{}", l[0]);
    assert_eq!(l[1]["request_id"], "r-1", "{}", l[1]);
    assert_eq!(l[2]["request_id"], "r-1", "{}", l[2]);
    assert!(is_hex(&l[2]["trace_id"], 32), "{}", l[2]);
    let own = buf.text().lines().nth(3).unwrap().to_owned();
    assert_eq!(own.matches("\"request_id\"").count(), 1, "{own}");
    assert_eq!(l[3]["request_id"], "own", "{own}");
}

/// A line naming its own `trace_id` (the 5xx line, inside the API socket's
/// connection span but outside the request's) keeps it, and is given neither
/// the enclosing span's `trace_id` nor its `span_id`: a duplicate key the
/// last-wins JSON readers would have resolved to the connection's trace.
#[test]
fn a_line_with_its_own_trace_id_is_given_no_second() {
    let buf = Buf::default();
    let (_handle, subscriber) = crate::tracing_init::for_tests(LogLevel::Info, buf.clone());
    torrentd_engine::testing::with_subscriber(subscriber, || {
        let connection = tracing::info_span!("api_socket");
        let _connection = connection.enter();
        tracing::error!(
            trace_id = "4bf92f3577b34da6a3ce929d0e0e4736",
            request_id = "r-3",
            "server error response"
        );
        tracing::error!(trace_id = Option::<&str>::None, "no trace of its own");
    });
    let text = buf.text();
    let raw: Vec<&str> = text.lines().collect();
    assert_eq!(raw.len(), 2, "{text}");
    assert_eq!(raw[0].matches("\"trace_id\"").count(), 1, "{text}");
    assert!(!raw[0].contains("\"span_id\""), "{text}");
    let l = lines(&buf);
    assert_eq!(l[0]["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
    // A `None` field is not written, so the span's ids are.
    assert!(is_hex(&l[1]["trace_id"], 32), "{}", l[1]);
    assert!(is_hex(&l[1]["span_id"], 16), "{}", l[1]);
}

/// A root span linked to a request, as work that outlives the request runs
/// in, takes on the request's `request_id`: its lines are in a trace of
/// their own, and still found by the id the client quotes. A request whose
/// id is empty (no `x-request-id`) gives its lines none.
#[test]
fn a_span_that_follows_from_a_request_takes_its_request_id() {
    let buf = Buf::default();
    let (_handle, subscriber) = crate::tracing_init::for_tests(LogLevel::Info, buf.clone());
    torrentd_engine::testing::with_subscriber(subscriber, || {
        let request = tracing::info_span!("request", request_id = "r-2");
        let later = request.in_scope(|| {
            let handler = tracing::info_span!("handler");
            handler.in_scope(|| {
                let later = tracing::info_span!(parent: None, "later");
                later.follows_from(tracing::Span::current());
                later
            })
        });
        drop(request);
        later.in_scope(|| tracing::info!("after the request"));
        let unnamed = tracing::info_span!("request", request_id = "");
        unnamed.in_scope(|| tracing::info!("no id"));
    });
    let l = lines(&buf);
    assert_eq!(l.len(), 2, "{}", buf.text());
    assert_eq!(l[0]["request_id"], "r-2", "{}", l[0]);
    assert!(l[1].get("request_id").is_none(), "{}", l[1]);
}

/// Every credential shape `crate::redact`'s tests hold the log to: the
/// shapes it recognises anywhere, and those it cuts only under a
/// `HOST_ONLY_TARGETS` target.
fn corpus() -> (Vec<String>, Vec<String>) {
    let anywhere = vec![
        format!("https://t.example/announce?passkey={PASSKEY}"),
        format!("http://t.example/{PASSKEY}/announce"),
        format!("udp://t.example:6969/announce/{PASSKEY}"),
        format!("https://user:{PASSKEY}@t.example/announce"),
        format!("https%3A%2F%2Ft.example%2Fannounce%3Fpasskey%3D{PASSKEY}"),
    ];
    let host_only = vec![
        "https://t.example/announce/2f1c9a3e-6b1d-4c1e-9f0a-1234567890ab".to_owned(),
        "https://t.example/announce?uk=Ab-_x9Qz".to_owned(),
        "https://t.example/a1b2c3d4e5/announce".to_owned(),
    ];
    (anywhere, host_only)
}

const HOST_ONLY_LEAKS: &[&str] = &["2f1c9a3e", "Ab-_x9Qz", "a1b2c3d4e5"];

#[test]
fn no_credential_reaches_an_exported_span() {
    static ERRORS: ExportErrors = ExportErrors::new();
    let exporter = InMemorySpanExporter::default();
    let telemetry = Telemetry::for_tests(exporter.clone(), &ERRORS);
    let buf = Buf::default();
    let (_handle, subscriber) = for_tests_traced(LogLevel::Info, buf.clone(), &telemetry);
    let (anywhere, host_only) = corpus();
    torrentd_engine::testing::with_subscriber(subscriber, || {
        for url in &anywhere {
            // The name, a field, a field recorded later, an event's message
            // and fields, and the error status.
            let span = tracing::info_span!(
                target: "torrentd::http",
                "announce",
                otel.name = %format!("announce {url}"),
                tracker = %url,
                late = tracing::field::Empty,
                otel.status_code = "error",
                otel.status_description = %format!("failed: {url}"),
            );
            span.record("late", url.as_str());
            let _e = span.enter();
            tracing::info!(target: "torrentd::http", tracker = %url, "==> {url}");
            tracing::event!(
                target: "torrentd::http",
                tracing::Level::ERROR,
                error.cause = %url,
                "announce failed",
            );
        }
        for url in &host_only {
            let span = tracing::info_span!(
                target: "torrentd_engine::handler::tracker",
                "tracker",
                tracker = %url,
            );
            let _e = span.enter();
            tracing::event!(
                target: "torrentd_engine::handler::tracker",
                tracing::Level::INFO,
                error.cause = %format!("{url} warning: slow down"),
                "tracker warning {url}",
            );
        }
        // An event under a host-only target inside a span under another.
        let span = tracing::info_span!(target: "torrentd::http", "outer");
        let _e = span.enter();
        tracing::info!(
            target: "torrentd_engine::handler::log",
            "==> TRACKER_REQUEST [ url: {} ]",
            host_only[1],
        );
    });
    let spans = exporter.get_finished_spans().expect("the exported spans");
    assert_eq!(spans.len(), anywhere.len() + host_only.len() + 1);
    let dump = format!("{spans:?}");
    assert!(!dump.contains(PASSKEY), "{dump}");
    for leak in HOST_ONLY_LEAKS {
        assert!(!dump.contains(leak), "{leak} in {dump}");
    }
    // Redacted, not dropped: the marker the log writes is there instead.
    assert!(dump.contains("https://t.example/[redacted:"), "{dump}");
    assert!(spans
        .iter()
        .any(|s| s.name.starts_with("announce https://t.example/[redacted:")));
    assert_eq!(ERRORS.total(), 0);

    // A log line inside a span names the trace that span was exported in.
    let exported: Vec<String> = spans
        .iter()
        .map(|s| s.span_context.trace_id().to_string())
        .collect();
    let logged = lines(&buf);
    assert!(!logged.is_empty());
    for line in &logged {
        let trace_id = line["trace_id"].as_str().expect("a trace_id");
        assert!(exported.iter().any(|t| t == trace_id), "{line}");
    }
}

/// An exporter whose every export fails.
#[derive(Debug)]
struct Refusing;

impl SpanExporter for Refusing {
    async fn export(&self, _batch: Vec<SpanData>) -> OTelSdkResult {
        Err(OTelSdkError::InternalFailure("collector refused".into()))
    }
}

#[test]
fn a_failed_export_is_counted_and_never_reaches_the_caller() {
    static ERRORS: ExportErrors = ExportErrors::new();
    let telemetry = Telemetry::for_tests(Refusing, &ERRORS);
    let (_handle, subscriber) = for_tests_traced(LogLevel::Info, Buf::default(), &telemetry);
    torrentd_engine::testing::with_subscriber(subscriber, || {
        for _ in 0..3 {
            let span = tracing::info_span!("work");
            let _e = span.enter();
            tracing::info!("done");
        }
    });
    assert_eq!(ERRORS.total(), 3);
}

#[test]
fn failed_exports_are_logged_at_most_once_a_minute() {
    let errors = ExportErrors::new();
    let buf = Buf::default();
    let (_handle, subscriber) = crate::tracing_init::for_tests(LogLevel::Info, buf.clone());
    torrentd_engine::testing::with_subscriber(subscriber, || {
        for _ in 0..4 {
            errors.record(&"connection refused");
        }
        // As if the interval had passed: the next failure is logged, with
        // the count of those held back.
        *errors.last_warn.lock().expect("lock") = Instant::now().checked_sub(EXPORT_WARN_INTERVAL);
        errors.record(&"connection refused");
    });
    assert_eq!(errors.total(), 5);
    let l = lines(&buf);
    assert_eq!(l.len(), 2, "{}", buf.text());
    for line in &l {
        assert_eq!(line["level"], "WARN");
        assert_eq!(line["target"], "torrentd::telemetry");
        assert_eq!(line["error.kind"], "span_export_failed");
    }
    assert_eq!(l[0]["held_back"], 0);
    assert_eq!(l[1]["held_back"], 3);
}

/// What an exporter's `Debug` shows of its failures.
#[test]
fn the_failed_exports_debug_shows_their_count() {
    let errors = ExportErrors::new();
    errors.count.store(7, Ordering::Relaxed);
    assert_eq!(format!("{errors:?}"), "ExportErrors { count: 7 }");
}

/// Each string of an array attribute is held to the same rules as a string
/// attribute, though no span the daemon opens carries one today.
#[test]
fn a_credential_in_an_array_attribute_is_redacted() {
    let url = format!("https://t.example/announce?passkey={PASSKEY}");
    let items = vec![StringValue::from("udp://t.example"), StringValue::from(url)];
    let mut attributes = [KeyValue::new(
        "trackers",
        Value::Array(Array::String(items)),
    )];
    redact_attributes(&mut attributes, "torrentd::http");
    let Value::Array(Array::String(items)) = &attributes[0].value else {
        panic!("still an array of strings: {attributes:?}");
    };
    assert_eq!(items[0].as_str(), "udp://t.example");
    assert!(
        items[1]
            .as_str()
            .starts_with("https://t.example/[redacted:"),
        "{items:?}"
    );
}

/// A collector on loopback that answers one HTTP request with a `202` and
/// `body`. Gives its base URL, and the request once it has been read whole,
/// which is before it is answered.
fn http_collector(body: Vec<u8>) -> (String, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("a connection");
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = conn.read(&mut buf).expect("read");
            assert_ne!(n, 0, "the client closed mid-request");
            request.extend_from_slice(&buf[..n]);
            let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |v| v.parse().expect("a length"));
            if request.len() >= end + 4 + length {
                break;
            }
        }
        tx.send(request).expect("the test is waiting");
        let head = format!(
            "HTTP/1.1 202 Accepted\r\nx-collector: here\r\ncontent-length: {}\r\n\r\n",
            body.len()
        );
        conn.write_all(head.as_bytes()).expect("write");
        // The client may stop reading a body it refuses.
        let _ = conn.write_all(&body);
    });
    (url, rx)
}

/// Whether `needle` is in `haystack`.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The whole http/protobuf path, against a collector that answers: shutdown
/// sends the span still queued, with the headers file's headers and the
/// resource, before it returns.
#[test]
fn shutdown_sends_the_queued_spans_with_their_headers_and_resource() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let headers = dir.path().join("otlp-headers");
    std::fs::write(&headers, "x-scope-orgid = tenant-1\n").expect("write");
    let (url, requests) = http_collector(Vec::new());
    let telemetry = Telemetry::new(Some(&TelemetryConfig {
        otlp_endpoint: Some(url),
        headers_file: Some(headers),
        resource_attributes: BTreeMap::from([(
            "deployment.environment".to_owned(),
            "staging-7".to_owned(),
        )]),
        ..cfg()
    }))
    .expect("an exporter");
    let (_handle, subscriber) = for_tests_traced(LogLevel::Info, Buf::default(), &telemetry);
    torrentd_engine::testing::with_subscriber(subscriber, || {
        drop(tracing::info_span!("queued-at-shutdown").entered());
    });
    telemetry.shutdown(SHUTDOWN_FLUSH);
    let request = requests.try_recv().expect("sent before shutdown returned");
    for part in [
        "POST /v1/traces HTTP/1.1",
        "x-scope-orgid: tenant-1",
        "queued-at-shutdown",
        "service.name",
        "staging-7",
    ] {
        assert!(
            holds(&request, part.as_bytes()),
            "no {part} in {}",
            String::from_utf8_lossy(&request)
        );
    }
}

/// The gRPC exporter sends the headers file's headers as metadata. The
/// collector here speaks no HTTP/2: it only reads what the client opens with.
#[test]
fn the_grpc_exporter_sends_the_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let export = Export {
        protocol: OtlpProtocol::Grpc,
        endpoint: format!("http://{}", listener.local_addr().expect("an address")),
        headers: vec![("authorization".to_owned(), "a".repeat(40))],
        sample_ratio: 1.0,
        resource_attributes: Vec::new(),
    };
    // HTTP/2 Huffman-codes a header value, `a` as the five bits 00011, so
    // forty of them are these five bytes five times over.
    let coded = [0x18, 0xC6, 0x31, 0x8C, 0x63].repeat(5);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let exporter = {
        let _entered = runtime.enter();
        export.exporter().expect("an exporter")
    };
    // Never answered, so never awaited: it ends with the runtime.
    runtime.spawn(async move { exporter.export(Vec::new()).await });
    let (mut conn, _) = listener.accept().expect("a connection");
    conn.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a timeout");
    let mut sent = Vec::new();
    let mut buf = [0u8; 4096];
    while !holds(&sent, &coded) {
        match conn.read(&mut buf) {
            Ok(n) if n > 0 => sent.extend_from_slice(&buf[..n]),
            end => panic!("{end:?} before the header came, after {sent:02x?}"),
        }
    }
}

/// A collector's answer is read whole up to 4 MiB and refused past it.
#[test]
fn a_collectors_response_is_read_up_to_four_mebibytes() {
    const LIMIT: usize = 4_194_304;
    let send = |len: usize| {
        let (url, _requests) = http_collector(vec![b'x'; len]);
        let client = BlockingHttp::new(&url).expect("a client");
        let request = Request::post(&url).body(Bytes::new()).expect("a request");
        client.send(request)
    };
    let response = send(LIMIT).expect("a response at the limit");
    assert_eq!(response.status(), 202);
    assert_eq!(response.headers()["x-collector"], "here");
    assert_eq!(response.body().len(), LIMIT);
    let err = send(LIMIT + 1).expect_err("a response past the limit");
    assert!(err.to_string().contains("over 4 MiB"), "{err}");
}

#[test]
fn an_unreachable_collector_is_counted_and_never_blocks_the_daemon() {
    // Port 1 on loopback: refused at once. Both transports, the gRPC one
    // built inside a runtime as `main` builds it.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let before = export_errors().total();
    for protocol in [OtlpProtocol::HttpProtobuf, OtlpProtocol::Grpc] {
        let cfg = TelemetryConfig {
            otlp_endpoint: Some("http://127.0.0.1:1".to_owned()),
            protocol: Some(protocol),
            ..cfg()
        };
        let telemetry = {
            let _entered = runtime.enter();
            Telemetry::new(Some(&cfg)).expect("an exporter")
        };
        assert!(telemetry.is_exporting());
        let (_handle, subscriber) = for_tests_traced(LogLevel::Info, Buf::default(), &telemetry);
        let started = Instant::now();
        torrentd_engine::testing::with_subscriber(subscriber, || {
            let span = tracing::info_span!("work");
            let _e = span.enter();
            tracing::info!("done");
        });
        assert!(started.elapsed() < Duration::from_secs(1), "{protocol:?}");
        telemetry.shutdown(SHUTDOWN_FLUSH);
    }
    assert!(
        export_errors().total() >= before + 2,
        "{} -> {}",
        before,
        export_errors().total()
    );
}

#[test]
fn without_telemetry_nothing_is_exported() {
    let telemetry = Telemetry::new(None).expect("ids only");
    assert!(!telemetry.is_exporting());
}

#[test]
fn the_endpoint_falls_back_to_the_environment_then_the_default() {
    let resolve = |cfg: &TelemetryConfig, vars: &[(&str, &str)]| {
        Export::resolve(cfg, env(vars)).expect("resolves")
    };
    // Defaults: http/protobuf, the specification's.
    let e = resolve(&cfg(), &[]);
    assert_eq!(e.protocol, OtlpProtocol::HttpProtobuf);
    assert_eq!(e.endpoint, "http://localhost:4318/v1/traces");
    assert_eq!(e.sample_ratio, 1.0);
    let grpc = TelemetryConfig {
        protocol: Some(OtlpProtocol::Grpc),
        ..cfg()
    };
    assert_eq!(resolve(&grpc, &[]).endpoint, "http://localhost:4317");
    // Each protocol by the name the environment gives it, which is also the
    // one messages show.
    for protocol in [OtlpProtocol::Grpc, OtlpProtocol::HttpProtobuf] {
        let named = match protocol {
            OtlpProtocol::Grpc => "grpc",
            OtlpProtocol::HttpProtobuf => "http/protobuf",
        };
        assert_eq!(protocol.as_str(), named);
        assert_eq!(resolve(&cfg(), &[(ENV_PROTOCOL, named)]).protocol, protocol);
    }

    // A base endpoint gets the traces path for http/protobuf, and only a base
    // endpoint.
    let base = TelemetryConfig {
        otlp_endpoint: Some("http://alloy:4318/".to_owned()),
        ..cfg()
    };
    assert_eq!(resolve(&base, &[]).endpoint, "http://alloy:4318/v1/traces");
    assert_eq!(
        resolve(&cfg(), &[(ENV_ENDPOINT, "https://tempo:4318")]).endpoint,
        "https://tempo:4318/v1/traces"
    );
    assert_eq!(
        resolve(
            &cfg(),
            &[
                (ENV_TRACES_ENDPOINT, "http://a:9/custom"),
                (ENV_ENDPOINT, "http://b:4318")
            ]
        )
        .endpoint,
        "http://a:9/custom"
    );
    // The key wins over the environment.
    assert_eq!(
        resolve(&base, &[(ENV_TRACES_ENDPOINT, "http://a:9/custom")]).endpoint,
        "http://alloy:4318/v1/traces"
    );
    let grpc_base = TelemetryConfig {
        otlp_endpoint: Some("http://alloy:4317".to_owned()),
        ..grpc
    };
    assert_eq!(resolve(&grpc_base, &[]).endpoint, "http://alloy:4317");

    // The protocol, from the signal's variable before the general one.
    assert_eq!(
        resolve(
            &cfg(),
            &[
                (ENV_TRACES_PROTOCOL, "grpc"),
                (ENV_PROTOCOL, "http/protobuf")
            ]
        )
        .protocol,
        OtlpProtocol::Grpc
    );
    assert_eq!(
        resolve(&cfg(), &[(ENV_PROTOCOL, "grpc")]).protocol,
        OtlpProtocol::Grpc
    );
    let http = TelemetryConfig {
        protocol: Some(OtlpProtocol::HttpProtobuf),
        ..cfg()
    };
    assert_eq!(
        resolve(&http, &[(ENV_PROTOCOL, "grpc")]).protocol,
        OtlpProtocol::HttpProtobuf
    );
}

#[test]
fn what_cannot_be_exported_with_is_refused() {
    let refusal = |cfg: &TelemetryConfig, vars: &[(&str, &str)]| {
        format!(
            "{:#}",
            Export::resolve(cfg, env(vars)).expect_err("refused")
        )
    };
    assert!(refusal(&cfg(), &[(ENV_PROTOCOL, "http/json")]).contains(ENV_PROTOCOL));
    let not_http = TelemetryConfig {
        otlp_endpoint: Some("alloy:4317".to_owned()),
        ..cfg()
    };
    assert!(refusal(&not_http, &[]).contains("otlp_endpoint"));
    for ratio in [-0.1, 1.5, f64::NAN] {
        let c = TelemetryConfig {
            sample_ratio: Some(ratio),
            ..cfg()
        };
        assert!(refusal(&c, &[]).contains("sample_ratio"), "{ratio}");
    }
    for key in ["service.name", "service.version", ""] {
        let c = TelemetryConfig {
            resource_attributes: BTreeMap::from([(key.to_owned(), "x".to_owned())]),
            ..cfg()
        };
        assert!(refusal(&c, &[]).contains("resource_attributes"), "{key:?}");
    }
}

#[test]
fn an_endpoint_that_does_not_parse_is_refused_and_redacted() {
    let refusal = |cfg: &TelemetryConfig, vars: &[(&str, &str)]| {
        format!(
            "{:#}",
            Export::resolve(cfg, env(vars)).expect_err("refused")
        )
    };
    for bad in ["http://bad host", "http://", "https://[::1:4318/"] {
        let in_config = TelemetryConfig {
            otlp_endpoint: Some(bad.to_owned()),
            ..cfg()
        };
        let err = refusal(&in_config, &[]);
        assert!(
            err.contains("otlp_endpoint") && err.contains("not a valid URL"),
            "{err}"
        );
        let err = refusal(&cfg(), &[(ENV_ENDPOINT, bad)]);
        assert!(
            err.contains(ENV_ENDPOINT) && err.contains("not a valid URL"),
            "{err}"
        );
        let err = refusal(&cfg(), &[(ENV_TRACES_ENDPOINT, bad)]);
        assert!(
            err.contains(ENV_TRACES_ENDPOINT) && err.contains("not a valid URL"),
            "{err}"
        );
    }
    let leaky = TelemetryConfig {
        otlp_endpoint: Some(format!("https://user:{PASSKEY}@bad host/")),
        ..cfg()
    };
    let err = refusal(&leaky, &[]);
    assert!(err.contains("not a valid URL"), "{err}");
    assert!(!err.contains(PASSKEY), "{err}");
}

#[test]
fn a_headers_file_is_read_and_never_echoed() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let path = dir.path().join("otlp-headers");
    std::fs::write(
        &path,
        "# for Grafana Cloud\n\nAuthorization = Basic dXNlcjpwYXNz==\nx-scope-orgid=tenant-1\n",
    )
    .expect("write");
    let with_file = TelemetryConfig {
        headers_file: Some(path.clone()),
        ..cfg()
    };
    let e = Export::resolve(&with_file, env(&[])).expect("resolves");
    assert_eq!(
        e.headers,
        [
            (
                "authorization".to_owned(),
                "Basic dXNlcjpwYXNz==".to_owned()
            ),
            ("x-scope-orgid".to_owned(), "tenant-1".to_owned()),
        ]
    );

    // Beside a headers variable: refused, not merged.
    let err = Export::resolve(&with_file, env(&[(ENV_HEADERS, "a=b")])).expect_err("refused");
    assert!(format!("{err:#}").contains(ENV_HEADERS), "{err:#}");

    // A malformed line is named by number; its value is never shown.
    std::fs::write(&path, "authorization=ok\nsecret-without-equals\n").expect("write");
    let err = format!(
        "{:#}",
        Export::resolve(&with_file, env(&[])).expect_err("refused")
    );
    assert!(err.contains("line 2"), "{err}");
    assert!(!err.contains("secret-without-equals"), "{err}");
    std::fs::write(&path, "authorization=bad\u{7}value\n").expect("write");
    let err = format!(
        "{:#}",
        Export::resolve(&with_file, env(&[])).expect_err("refused")
    );
    assert!(!err.contains("bad"), "{err}");
    // A name that is missing, or that no header can have.
    for line in ["=value", "two words=value"] {
        std::fs::write(&path, line).expect("write");
        let err = format!(
            "{:#}",
            Export::resolve(&with_file, env(&[])).expect_err("refused")
        );
        assert!(err.contains("line 1: the header name"), "{line}: {err}");
    }

    let missing = TelemetryConfig {
        headers_file: Some(dir.path().join("absent")),
        ..cfg()
    };
    assert!(Export::resolve(&missing, env(&[])).is_err());
}

/// A minimal valid config, with `telemetry` as its `[telemetry]` body.
fn config_with(telemetry: &str) -> Result<crate::config::Config, toml::de::Error> {
    toml::from_str(&format!(
        r#"
default_save_path = "/data/torrents"
resume_dir = "/var/lib/torrentd/resume"
torrent_dir = "/var/lib/torrentd/torrents"
allow_unauthenticated = true

[[profile]]
id = "public"
network = "host"
listen_interfaces = "0.0.0.0:6881"

[telemetry]
{telemetry}
"#
    ))
}

#[test]
fn the_section_parses_validates_and_is_restart_only() {
    let parsed = config_with(
        "otlp_endpoint = \"http://alloy:4317\"\nprotocol = \"grpc\"\nsample_ratio = 0.25\n\
         resource_attributes = { \"deployment.environment\" = \"prod\" }\n",
    )
    .expect("parses");
    let t = parsed.telemetry.clone().expect("[telemetry]");
    assert_eq!(t.protocol, Some(OtlpProtocol::Grpc));
    assert_eq!(t.sample_ratio, Some(0.25));
    assert_eq!(t.resource_attributes["deployment.environment"], "prod");
    parsed.validate().expect("valid");

    let mut without = parsed.clone();
    without.telemetry = None;
    let d = crate::config::Config::diff(&without, &parsed);
    assert_eq!(d.non_reloadable_changes, ["telemetry"]);

    // An empty section exports, to the defaults.
    assert!(config_with("").expect("parses").telemetry.is_some());

    assert!(config_with("protocol = \"http/json\"").is_err());
    assert!(config_with("endpoint = \"http://alloy:4317\"").is_err());
    let refused = config_with("sample_ratio = 2.0")
        .expect("parses")
        .validate()
        .expect_err("refused");
    let refused = format!("{refused:#}");
    assert!(refused.contains("[telemetry]"), "{refused}");
    assert!(refused.contains("sample_ratio"), "{refused}");
}

/// Set in the process [`only_an_https_endpoint_needs_ca_certificates`]
/// starts, the only one in which its half that empties the store runs.
const NO_CA: &str = "TORRENTD_TEST_NO_CA";

/// `SSL_CERT_FILE` and `SSL_CERT_DIR` are process-wide, so the half that
/// empties the certificate store runs in a process of its own: this test
/// binary again, filtered to that one test. `cargo test` itself exports
/// `SSL_CERT_DIR` (cargo probes for OpenSSL's certificates), so it is
/// removed, not inherited.
#[test]
fn only_an_https_endpoint_needs_ca_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let name = "telemetry::tests::builds_the_http_client_with_an_empty_store";
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            name,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(NO_CA, "1")
        .env("SSL_CERT_FILE", &empty)
        .env_remove("SSL_CERT_DIR")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "the filter ran no test: {stdout}"
    );
}

#[test]
#[ignore = "run by only_an_https_endpoint_needs_ca_certificates"]
fn builds_the_http_client_with_an_empty_store() {
    // The netns tasks run every ignored test in this binary; outside the
    // process its parent starts, the store is the host's, so it passes.
    if std::env::var_os(NO_CA).is_none() {
        return;
    }
    // A plain http:// collector never reaches TLS.
    BlockingHttp::new("http://localhost:4318/v1/traces").expect("http:// needs no CA certificates");
    // An https:// one does, and the error says what to do about it.
    let err = format!(
        "{:#}",
        BlockingHttp::new("https://otlp.example/v1/traces").unwrap_err()
    );
    assert!(err.contains("No CA certificates"), "got {err}");
    assert!(err.contains("ca-certificates"), "got {err}");
    assert!(err.contains("SSL_CERT_FILE"), "got {err}");
}
