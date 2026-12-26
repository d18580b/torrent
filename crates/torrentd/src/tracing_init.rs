//! Structured-logging bring-up.
//!
//! JSON lines, the daemon's on stdout and an operator subcommand's on stderr
//! (its stdout is its result), one object per event, keys in this order:
//! `timestamp` (RFC3339), `level`, the event's own fields (including
//! `message`) flat at the top (`flatten_event`), `target`, then `span`.
//! An error-typed field (`error = &e as &dyn Error`) is written as its own
//! message, and its `source()` chain, where it has one, follows the event's
//! fields as `<field>.sources`: an array of each source's message, nearest
//! first ([`ErrorSources`]).
//! `span` is an object holding the current span's `name` and fields, e.g. the
//! `op`/`infohash` an `#[instrument]` attaches; those are nested there, not
//! flat at the top (`with_current_span`). `with_span_list(false)` suppresses
//! the separate `spans` array. Events outside any span have no `span` key.
//! A line inside a span ends with `trace_id` and `span_id`, the
//! OpenTelemetry ids of the innermost span at INFO or above, so it can be
//! joined to its trace; they are there whether or not `[telemetry]` exports
//! anything (`crate::telemetry`).
//!
//! # The log filter
//!
//! Three sources of `EnvFilter` directives, each layered over the one
//! before it, so a later source wins on a target both name and a more
//! specific target wins over a less specific one ([`build_filter`]):
//!
//! 1. `log_level`: `info` for every target, and the level for every crate of
//!    the workspace ([`WORKSPACE_TARGETS`]).
//! 2. `log_filter`: the operator's own directives, e.g.
//!    `torrentd::pool::apply=debug,torrentd::vpn=trace`.
//! 3. `RUST_LOG`, read once at startup. Where it is set, it stands in for
//!    `log_level`, as it always has, and its directives win over
//!    `log_filter`'s on any target both name.
//!
//! The filter is wrapped in a `reload::Layer` so a reload rebuilds it from
//! all three without restarting the daemon: `log_level` and `log_filter` are
//! reloadable, and the `RUST_LOG` directives the daemon started with are kept
//! across every reload rather than replaced by the first one.
//!
//! # Credential redaction
//!
//! Every line passes through [`Redacting`] before it is written, so a URL
//! carrying a tracker credential never reaches the log, whichever field,
//! span, crate, or libtorrent log message it arrived in. A URL is
//! credential-carrying when it has userinfo (`user:pass@`), a query parameter
//! named in `redact::CREDENTIAL_KEYS`, or a path segment of 32 or more ASCII
//! alphanumerics (the shape of a passkey embedded in the path), or when a URL
//! nested unencoded after its host is itself credential-carrying, or when it
//! nests URLs more than `redact::MAX_URL_NESTING` deep. Keys are compared after
//! percent-decoding, and a URL percent-encoded once or twice (`https%3A%2F%2F…`,
//! alone or nested in another URL) is judged by what it decodes to. Such a URL
//! is replaced by its scheme and host plus a marker holding a short hash of
//! the whole URL:
//!
//! ```text
//! https://tracker.example/announce?passkey=0123…  ->  https://tracker.example/[redacted:1a2b3c4d]
//! ```
//!
//! The hash is stable across runs, so two announce URLs on one host stay
//! distinguishable in a log without the secret. URLs that carry none of these
//! pass through unchanged — except under the targets in `HOST_ONLY_TARGETS`:
//! libtorrent's own log messages, and the tracker warning, scrape-failed and
//! announce-failed lines under `torrentd_engine::handler::tracker`, whose
//! messages libtorrent builds from the announce URL. These quote tracker URLs
//! in every shape a tracker invents, so there every URL is cut at its host
//! unless it is a bare `scheme://host[:port]/announce`-style URL, the same
//! fail-closed rule the API applies to announce URLs. [`crate::redact`]
//! implements both rules, for this layer and for the API.
//! `CONTRIBUTING.md` § Reporting bugs promises this to bug reporters; change
//! the two together.
//!
//! # Counting WARN and ERROR events
//!
//! Beside the JSON layer, [`init`] installs a layer that counts every event
//! at `WARN` and `ERROR` into [`LogEventCounts`], a process-wide store the
//! metrics sink reads at scrape time as `torrentd_log_events_total{level,
//! target}`. The subscriber is installed before the sink exists, which is why
//! the counts live here rather than in it. The log filter is the JSON layer's
//! own (a per-layer filter), so an event is counted whatever `log_level` or
//! `RUST_LOG` lets through to the log. `target` is the event's target cut to
//! its first two `::` segments (the crate and its top-level module), and one
//! [`LOG_EVENT_TARGETS`] does not list is counted as `other`, so the series'
//! cardinality is fixed.
//!
//! # Before the subscriber exists
//!
//! The daemon refuses a config (exit 78), a usage error (exit 2) and a failed
//! subscriber install (exit 70) before [`init`] has installed anything, and
//! those are the lines that explain a crash loop. [`early_error`] writes each
//! as one JSON line on stdout with the subscriber's own keys, in its order:
//! `timestamp` (the same RFC3339 timer), `level`, `message`, `error.kind`,
//! then `target`, and the message passes through the same redaction. The
//! operator subcommands do not use it; they keep their human stderr.

use std::borrow::Cow;
use std::fmt;
use std::io::Write as _;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;

use opentelemetry::trace::SpanId;
use opentelemetry::trace::TraceContextExt as _;
use opentelemetry::trace::TraceId;
use opentelemetry_sdk::trace::SdkTracer;
use tracing::dispatcher::WeakDispatch;
use tracing::span;
use tracing::subscriber::Interest;
use tracing::Dispatch;
use tracing::Event;
use tracing::Level;
use tracing::Metadata;
use tracing::Subscriber;
use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::FormatEvent;
use tracing_subscriber::fmt::FormatFields;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::Context;
use tracing_subscriber::prelude::*;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::reload;
use tracing_subscriber::Layer;
use tracing_subscriber::Registry;

use crate::config::LogLevel;
use crate::redact::redact_urls;
use crate::redact::redact_urls_host_only;
use crate::telemetry::Telemetry;

/// The target of libtorrent's own log messages, which
/// `torrentd_engine::handlers::log_msg` logs at debug.
const LIBTORRENT_LOG_TARGET: &str = "torrentd_engine::handler::log";

/// The targets whose lines quote tracker URLs verbatim, in whatever shape the
/// tracker uses: libtorrent's own log messages
/// (`torrentd_engine::handlers::log_msg`), and the tracker alert lines
/// (`torrentd_engine::handlers::warning`), whose `message()` libtorrent builds
/// from the announce URL. Every URL in them is held to the fail-closed rule
/// the API uses ([`display_announce_url`](crate::redact::display_announce_url))
/// rather than to the credential shapes [`redact_urls`] recognises, so a
/// passkey of any shape (a UUID, a short key, a base64url key) stays out of
/// the log.
const HOST_ONLY_TARGETS: &[&str] = &[LIBTORRENT_LOG_TARGET, "torrentd_engine::handler::tracker"];

/// Wraps an event formatter and redacts credential-carrying URLs from the
/// complete formatted line, so event fields and the span fields the JSON
/// formatter nests under `span` are covered alike.
struct Redacting<F>(F);

impl<S, N, F> FormatEvent<S, N> for Redacting<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut line = String::new();
        self.0.format_event(ctx, Writer::new(&mut line), event)?;
        let mut sources = ErrorSources::default();
        event.record(&mut sources);
        sources.splice_into(&mut line);
        // Not `ctx.event_scope()`: that scope is behind this layer's own
        // `log_level` filter, which hides the INFO spans of a WARN line once
        // `log_level` is warn or error. `EventTraceIds` reads the whole scope.
        let found = EVENT_TRACE_IDS.take().unwrap_or_default();
        if let Some(request_id) = found.request_id {
            request_id.splice_into(&mut line);
        }
        if let Some(ids) = found.trace {
            ids.splice_into(&mut line);
        }
        writer.write_str(&redact_for_target(event.metadata().target(), &line))
    }
}

/// The `source()` chain of each error-typed field of an event, which the JSON
/// formatter does not write: it records an error field as its own message
/// alone (`tracing::field::Visit::record_error`'s default).
#[derive(Default)]
struct ErrorSources {
    /// Each error field with at least one source, as the field's name and
    /// the messages of its sources, nearest first.
    fields: Vec<(&'static str, Vec<String>)>,
}

impl ErrorSources {
    /// Add `<field>.sources`, an array of the source messages, for each error
    /// field that has any, after the event's own fields and before `target`,
    /// where the JSON formatter ends the fields `flatten_event` writes.
    /// Nothing is added to a line with no error field that has a source.
    fn splice_into(self, line: &mut String) {
        if self.fields.is_empty() {
            return;
        }
        // A string value escapes its quotes, so `,"target":` is matched only
        // by the top-level key, which precedes the `span` object.
        let Some(at) = line.find(",\"target\":") else {
            return;
        };
        let mut keys = String::new();
        for (name, sources) in self.fields {
            let key = serde_json::Value::from(format!("{name}.sources"));
            let value = serde_json::Value::from(sources);
            keys.push_str(&format!(",{key}:{value}"));
        }
        line.insert_str(at, &keys);
    }
}

impl tracing::field::Visit for ErrorSources {
    fn record_error(
        &mut self,
        field: &tracing::field::Field,
        value: &(dyn std::error::Error + 'static),
    ) {
        let mut sources = Vec::new();
        let mut next = value.source();
        while let Some(source) = next {
            sources.push(source.to_string());
            next = source.source();
        }
        if !sources.is_empty() {
            self.fields.push((field.name(), sources));
        }
    }

    fn record_debug(&mut self, _field: &tracing::field::Field, _value: &dyn fmt::Debug) {}
}

/// `text` held to the redaction rule for lines under `target`: the
/// fail-closed host-only rule for a [`HOST_ONLY_TARGETS`] target, the
/// credential shapes for every other. The span exporter holds spans to it
/// too (`crate::telemetry`).
pub(crate) fn redact_for_target<'a>(target: &str, text: &'a str) -> Cow<'a, str> {
    if HOST_ONLY_TARGETS.contains(&target) {
        redact_urls_host_only(text)
    } else {
        redact_urls(text)
    }
}

/// A span's OpenTelemetry trace and span id, kept in its extensions by
/// [`RecordTraceIds`] so the formatter reads them without a dispatcher.
#[derive(Clone, Copy, Debug)]
struct TraceIds {
    trace_id: TraceId,
    span_id: SpanId,
}

impl TraceIds {
    /// Add `trace_id` and `span_id` as the last two keys of `line`, one JSON
    /// object and its newline as the JSON formatter writes it.
    fn splice_into(self, line: &mut String) {
        if let Some(close) = line.rfind('}') {
            line.insert_str(
                close,
                &format!(
                    ",\"trace_id\":\"{}\",\"span_id\":\"{}\"",
                    self.trace_id, self.span_id
                ),
            );
        }
    }
}

/// Records each new span's OpenTelemetry ids into its extensions as
/// [`TraceIds`], once the OpenTelemetry layer beneath it has given the span
/// a context. That context is reachable only through the dispatcher, which
/// an event's formatter cannot reach: `tracing` lends no dispatcher out
/// while it dispatches the event.
#[derive(Default)]
struct RecordTraceIds {
    dispatch: OnceLock<WeakDispatch>,
}

impl<S> Layer<S> for RecordTraceIds
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_register_dispatch(&self, subscriber: &Dispatch) {
        // ignore-result: a layer registered with a second dispatcher keeps
        // the first, which is the one `subscriber` installs.
        let _ = self.dispatch.set(subscriber.downgrade());
    }

    fn on_new_span(&self, _attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        let Some(dispatch) = self.dispatch.get().and_then(WeakDispatch::upgrade) else {
            return;
        };
        // Starts the OpenTelemetry span now rather than at its first use,
        // which is when its ids are drawn.
        let Some(cx) = tracing_opentelemetry::get_otel_context(id, &dispatch) else {
            return;
        };
        let span_context = cx.span().span_context().clone();
        if !span_context.is_valid() {
            return;
        }
        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(TraceIds {
                trace_id: span_context.trace_id(),
                span_id: span_context.span_id(),
            });
        }
    }
}

/// The `request_id` of the API request a span runs in, kept in its
/// extensions by [`RecordRequestIds`].
///
/// A JSON line names only its innermost span, under `span`, so only a line
/// logged in the request's own span had its id: one logged deeper, in a
/// pool, engine or SQLite span the request entered, had a `trace_id` (with
/// export on) but no `request_id`, which is the id a client holds and
/// quotes. The formatter writes it as a key of every line logged inside the
/// request.
#[derive(Clone, Debug)]
struct RequestId(String);

impl RequestId {
    /// The field a span or event carries the id in.
    const FIELD: &'static str = "request_id";

    /// Add `request_id` as the last key of `line`, as
    /// [`TraceIds::splice_into`] adds its own.
    fn splice_into(&self, line: &mut String) {
        if let Some(close) = line.rfind('}') {
            let value = serde_json::Value::from(self.0.as_str());
            line.insert_str(close, &format!(",\"{}\":{value}", Self::FIELD));
        }
    }
}

/// Finds a `request_id` field among the fields visited: its value, where it
/// has one that is not empty, and whether it was there at all. Notes a
/// `trace_id` field too: an event naming its own (the 5xx line, written
/// outside the request's span) is given no second from its scope, which on
/// the API socket is the connection's span and may be another trace.
#[derive(Default)]
struct FindRequestId {
    present: bool,
    value: Option<String>,
    trace_id: bool,
}

impl FindRequestId {
    fn note(&mut self, value: String) {
        self.present = true;
        if !value.is_empty() {
            self.value = Some(value);
        }
    }
}

impl tracing::field::Visit for FindRequestId {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            RequestId::FIELD => self.note(value.to_owned()),
            "trace_id" => self.trace_id = true,
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        match field.name() {
            RequestId::FIELD => self.note(format!("{value:?}")),
            "trace_id" => self.trace_id = true,
            _ => {}
        }
    }
}

/// Records the `request_id` a span is given, at its creation or later, into
/// its extensions as [`RequestId`]. A span that follows from another (a
/// root span linked to the request that started its work, rather than a
/// child of it) takes on the `request_id` of the scope it follows, so its
/// lines are found by the id the client quotes too. Needs no OpenTelemetry
/// context, so it records with export off as well as on.
struct RecordRequestIds;

impl RecordRequestIds {
    fn record<S>(span: &tracing_subscriber::registry::SpanRef<'_, S>, found: FindRequestId)
    where
        S: for<'a> LookupSpan<'a>,
    {
        if let Some(value) = found.value {
            span.extensions_mut().replace(RequestId(value));
        }
    }
}

impl<S> Layer<S> for RecordRequestIds
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        let mut found = FindRequestId::default();
        attrs.record(&mut found);
        if let Some(span) = ctx.span(id) {
            Self::record(&span, found);
        }
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, S>) {
        let mut found = FindRequestId::default();
        values.record(&mut found);
        if let Some(span) = ctx.span(id) {
            Self::record(&span, found);
        }
    }

    fn on_follows_from(&self, id: &span::Id, follows: &span::Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        if span.extensions().get::<RequestId>().is_some() {
            return;
        }
        let inherited = ctx.span(follows).and_then(|follows| {
            follows
                .scope()
                .find_map(|s| s.extensions().get::<RequestId>().cloned())
        });
        if let Some(request_id) = inherited {
            span.extensions_mut().insert(request_id);
        }
    }
}

/// What [`EventTraceIds`] found for one event.
#[derive(Debug, Default)]
struct EventIds {
    /// The ids of the innermost span in the event's scope that has them,
    /// unless the event carries a `trace_id` of its own.
    trace: Option<TraceIds>,
    /// The `request_id` of the innermost span in the event's scope that has
    /// one, unless the event carries a `request_id` of its own.
    request_id: Option<RequestId>,
}

thread_local! {
    /// The ids [`EventTraceIds`] found for the event this thread is
    /// dispatching, for [`Redacting`] to take when it formats that event.
    static EVENT_TRACE_IDS: std::cell::Cell<Option<EventIds>> = const { std::cell::Cell::new(None) };
}

/// Finds each event's ids, those of the innermost span in its scope that has
/// [`TraceIds`] and of the innermost that has a [`RequestId`], and leaves
/// them in [`EVENT_TRACE_IDS`] for the JSON layer. An event with a
/// `request_id` or `trace_id` field of its own keeps it, and is given no
/// second (nor, for a `trace_id`, a `span_id` beside it). It has
/// no filter of its own, so its scope holds every span, including the INFO
/// spans the JSON layer's `log_level` filter hides at warn or error. It
/// runs before the JSON layer only because [`subscriber`] composes the two
/// with `and_then`, which calls it first.
struct EventTraceIds;

impl<S> Layer<S> for EventTraceIds
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut own = FindRequestId::default();
        event.record(&mut own);
        let mut found = EventIds::default();
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope {
                let extensions = span.extensions();
                if found.trace.is_none() && !own.trace_id {
                    found.trace = extensions.get::<TraceIds>().copied();
                }
                if found.request_id.is_none() && !own.present {
                    found.request_id = extensions.get::<RequestId>().cloned();
                }
                if (found.trace.is_some() || own.trace_id)
                    && (found.request_id.is_some() || own.present)
                {
                    break;
                }
            }
        }
        EVENT_TRACE_IDS.set(Some(found));
    }
}

/// Handle that lets the SIGHUP pump swap the global log filter at runtime.
/// Cheap to clone (it wraps an `Arc<RwLock<…>>` internally).
#[derive(Clone)]
pub struct LogReloadHandle {
    inner: reload::Handle<EnvFilter, Registry>,
    /// The `RUST_LOG` directives the daemon started with, laid over every
    /// filter a reload builds.
    rust_log: Option<String>,
}

/// Why [`LogReloadHandle::set_filter`] kept the filter it had.
#[derive(Debug)]
pub enum LogFilterError {
    /// `log_filter` holds a directive `EnvFilter` does not parse.
    Invalid(String),
    /// The filter was built and could not be swapped in.
    Reload(String),
}

impl LogFilterError {
    /// The `stage` of `config_reload_failures_total` this failure counts as.
    pub fn stage(&self) -> &'static str {
        match self {
            LogFilterError::Invalid(_) => "log_filter",
            LogFilterError::Reload(_) => "log_level",
        }
    }
}

impl std::fmt::Display for LogFilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogFilterError::Invalid(e) => write!(f, "invalid log_filter: {e}"),
            LogFilterError::Reload(e) => write!(f, "reload log filter: {e}"),
        }
    }
}

impl std::error::Error for LogFilterError {}

impl LogReloadHandle {
    /// Replace the global filter with one built from `level` and
    /// `log_filter`, under the `RUST_LOG` directives the daemon started with
    /// ([`build_filter`]). On an error the filter in place stays.
    pub fn set_filter(
        &self,
        level: LogLevel,
        log_filter: Option<&str>,
    ) -> Result<(), LogFilterError> {
        let filter = build_filter(level, log_filter, self.rust_log.as_deref())?;
        self.inner
            .reload(filter)
            .map_err(|e| LogFilterError::Reload(e.to_string()))
    }

    /// Whether `RUST_LOG` was set at startup, and so stands in for
    /// `log_level`.
    pub fn rust_log_is_set(&self) -> bool {
        self.rust_log.is_some()
    }

    /// Whether the log filter `level` and `log_filter` make, under the
    /// `RUST_LOG` directives the daemon started with ([`build_filter`]),
    /// writes libtorrent's own log messages: their target at debug.
    ///
    /// Asked of a subscriber holding that filter alone. The installed one
    /// cannot answer: its filters are per-layer, and for those
    /// tracing-subscriber's `Registry` answers `tracing::enabled!` with
    /// `true` while any of its 64 filter slots has not refused, which with
    /// fewer than 64 filters is always.
    ///
    /// A directive scoped to a span (`[alert]=debug`) does not count, as the
    /// question is asked outside any span.
    pub fn writes_libtorrent_log(&self, level: LogLevel, log_filter: Option<&str>) -> bool {
        build_filter(level, log_filter, self.rust_log.as_deref()).is_ok_and(|filter| {
            tracing::subscriber::with_default(
                tracing_subscriber::registry().with(filter),
                || tracing::enabled!(target: LIBTORRENT_LOG_TARGET, Level::DEBUG),
            )
        })
    }
}

/// The tracing target of every crate in the workspace, each of which
/// `log_level` sets. A test holds it equal to the workspace's members.
const WORKSPACE_TARGETS: &[&str] = &[
    "libtorrent_sys",
    "libtorrent_safe",
    "torrentd_engine",
    "torrentd_pool",
    "torrentd",
    "torrentd_bench",
    "torrentctl",
];

/// `log_level`'s directives: `info` for every target, and `level` for every
/// crate of the workspace.
fn level_directives(level: LogLevel) -> String {
    let mut dirs = String::from("info");
    for target in WORKSPACE_TARGETS {
        dirs.push_str(&format!(",{target}={}", level.as_str()));
    }
    dirs
}

/// Check that `log_filter` holds only directives `EnvFilter` parses. A
/// blank or whitespace-only `log_filter` passes: it is unset, as
/// [`build_filter`] treats it.
pub fn check_log_filter(log_filter: &str) -> Result<(), LogFilterError> {
    if log_filter.trim().is_empty() {
        return Ok(());
    }
    EnvFilter::builder()
        .parse(log_filter)
        .map(drop)
        .map_err(|e| LogFilterError::Invalid(format!("{e} in {log_filter:?}")))
}

/// The filter `level`, `log_filter` and `rust_log` make, each source's
/// directives laid over the one before it: `log_level`'s, unless `rust_log`
/// is set and stands in for them, then `log_filter`'s, then `rust_log`'s.
/// `EnvFilter` keeps the last directive for a target named twice, and a more
/// specific target wins over a less specific one whatever their order.
fn build_filter(
    level: LogLevel,
    log_filter: Option<&str>,
    rust_log: Option<&str>,
) -> Result<EnvFilter, LogFilterError> {
    let mut dirs = Vec::new();
    if rust_log.is_none() {
        dirs.push(level_directives(level));
    }
    if let Some(f) = log_filter.filter(|f| !f.trim().is_empty()) {
        check_log_filter(f)?;
        dirs.push(f.to_owned());
    }
    if let Some(r) = rust_log {
        dirs.push(r.to_owned());
    }
    EnvFilter::builder()
        .parse(dirs.join(","))
        .map_err(|e| LogFilterError::Reload(e.to_string()))
}

/// `RUST_LOG`, where it is set to directives that parse. One that does not
/// parse is ignored, as `EnvFilter::try_from_default_env` ignored it.
fn rust_log_from_env() -> Option<String> {
    std::env::var("RUST_LOG")
        .ok()
        .filter(|s| !s.trim().is_empty() && EnvFilter::builder().parse(s).is_ok())
}

/// Install the global subscriber, writing to `writer`, its spans traced by
/// `telemetry`'s tracer. An install that fails (a global subscriber or `log`
/// logger already set) is an error rather than ignored: ignoring it lost
/// every later log line without a word. So is a `log_filter` that does not
/// parse.
pub fn init<W>(
    level: LogLevel,
    log_filter: Option<&str>,
    telemetry: &Telemetry,
    writer: W,
) -> anyhow::Result<LogReloadHandle>
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let rust_log = rust_log_from_env();
    let filter = build_filter(level, log_filter, rust_log.as_deref())?;
    let (handle, subscriber) =
        subscriber(filter, rust_log, writer, &LOG_EVENTS, telemetry.tracer());
    subscriber
        .try_init()
        .map_err(|e| anyhow::anyhow!("install the tracing subscriber: {e}"))?;
    Ok(handle)
}

/// Gives every callsite the interest `sometimes`, so each event and span is
/// put to the layers' own filters before it is dispatched, never only when
/// one of them refuses its callsite.
///
/// A per-layer filter's verdict is per-thread state that tracing-subscriber
/// keeps from the filtering of an event to its dispatch: each filter records
/// whether it passes the event, and its layer reads that record, and clears
/// it, when the event is dispatched. A callsite every filter passes would
/// have the interest `always`, and tracing dispatches such a callsite
/// without filtering it, so its layers read the record the thread's last
/// filtering left. A `tracing::enabled!` check filters and dispatches
/// nothing, and the record it leaves stands. Every WARN and ERROR callsite
/// is one every filter passes at the default level, so one that followed a
/// check its thread made was dropped by each layer whose filter had refused
/// the check: from the log, the count and the trace at once. One such check
/// at boot, of a DEBUG target all three refuse at `info`, lost the ERROR line
/// naming why a VPN profile did not come up.
///
/// Spans and events at INFO and below already had `sometimes`, as some layer
/// refuses each of them, so this costs the WARN and ERROR ones a filter pass
/// each and no others.
struct FilterEveryCallsite;

impl<S: Subscriber> Layer<S> for FilterEveryCallsite {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }
}

/// The daemon's subscriber: the OpenTelemetry layer giving spans at INFO
/// and above their ids (and exporting them, where `tracer`'s provider
/// does), the JSON layer behind the reloadable `filter` writing those ids
/// into each line, and beside them the layer counting WARN and ERROR events
/// into `counts`, which `filter` does not hold back. Every event and span
/// is filtered afresh ([`FilterEveryCallsite`]).
fn subscriber<W>(
    filter: EnvFilter,
    rust_log: Option<String>,
    writer: W,
    counts: &'static LogEventCounts,
    tracer: SdkTracer,
) -> (LogReloadHandle, impl Subscriber + Send + Sync + 'static)
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let (filter, handle) = reload::Layer::new(filter);
    // `RecordTraceIds` above the OpenTelemetry layer, whose `on_new_span`
    // runs first and gives the span the context it reads. The JSON layer
    // reads what it recorded only when an event is formatted, through
    // `EventTraceIds`, which `and_then` runs before it on every event.
    let subscriber = tracing_subscriber::registry()
        .with(EventTraceIds.and_then(fmt_layer(writer).with_filter(filter)))
        .with(
            tracing_opentelemetry::layer()
                .with_tracer(tracer)
                .with_tracked_inactivity(false)
                .with_filter(LevelFilter::INFO),
        )
        .with(RecordTraceIds::default())
        .with(RecordRequestIds)
        .with(CountLogEvents(counts).with_filter(LevelFilter::WARN))
        .with(FilterEveryCallsite);
    (
        LogReloadHandle {
            inner: handle,
            rust_log,
        },
        subscriber,
    )
}

/// The `level` values of `torrentd_log_events_total`, in the order
/// [`LogEventCounts`] holds them.
pub const LOG_EVENT_LEVELS: &[&str] = &["warn", "error"];

/// The `target` values of `torrentd_log_events_total`: every crate and
/// top-level module of the daemon that logs at WARN or ERROR, by explicit
/// target or by its module path, then `other` for any target outside them
/// (a dependency's, or a module added since). A test in `metrics_sink` holds
/// this list equal to what the daemon's source logs under.
pub const LOG_EVENT_TARGETS: &[&str] = &[
    "torrentd",
    "torrentd::api_socket",
    "torrentd::auth",
    "torrentd::download_dir",
    "torrentd::http",
    "torrentd::metrics",
    "torrentd::panic_hook",
    "torrentd::pool",
    "torrentd::port_forward_monitor",
    "torrentd::profile_registry",
    "torrentd::reload",
    "torrentd::sd_notify",
    "torrentd::signals",
    "torrentd::startup",
    "torrentd::telemetry",
    "torrentd::vpn",
    "torrentd::vpn_monitor",
    "torrentd_engine::alert_loop",
    "torrentd_engine::batch_writer",
    "torrentd_engine::downloads",
    "torrentd_engine::handler",
    "torrentd_engine::registry",
    "torrentd_engine::store",
    "torrentd_pool::adopt",
    "torrentd_pool::drift",
    "torrentd_pool::plan",
    "torrentd_pool::scan",
    "torrentd_pool::store",
    "other",
];

const LOG_EVENT_TARGET_COUNT: usize = LOG_EVENT_TARGETS.len();

/// WARN and ERROR events counted since the process started, by level and
/// target. Process-wide because [`init`] installs the layer that writes it
/// before the metrics sink that reads it exists.
pub struct LogEventCounts([[AtomicU64; LOG_EVENT_TARGET_COUNT]; 2]);

static LOG_EVENTS: LogEventCounts = LogEventCounts::new();

/// The counts the subscriber [`init`] installs writes.
pub fn log_events() -> &'static LogEventCounts {
    &LOG_EVENTS
}

impl LogEventCounts {
    const fn new() -> Self {
        Self([const { [const { AtomicU64::new(0) }; LOG_EVENT_TARGET_COUNT] }; 2])
    }

    fn count(&self, level: &Level, target: &str) {
        let row = match *level {
            Level::WARN => 0,
            Level::ERROR => 1,
            _ => return,
        };
        self.0[row][log_event_target_index(target)].fetch_add(1, Ordering::Relaxed);
    }

    /// Every `(level, target, count)`, each level's targets in
    /// [`LOG_EVENT_TARGETS`]' order, levels in [`LOG_EVENT_LEVELS`]'.
    pub fn snapshot(&self) -> Vec<(&'static str, &'static str, u64)> {
        LOG_EVENT_LEVELS
            .iter()
            .zip(&self.0)
            .flat_map(|(level, row)| {
                LOG_EVENT_TARGETS
                    .iter()
                    .zip(row)
                    .map(move |(target, n)| (*level, *target, n.load(Ordering::Relaxed)))
            })
            .collect()
    }
}

/// `target` cut to its first two `::` segments.
pub(crate) fn log_event_module(target: &str) -> &str {
    match target.match_indices("::").nth(1) {
        Some((at, _)) => &target[..at],
        None => target,
    }
}

/// The index in [`LOG_EVENT_TARGETS`] `target` is counted under.
fn log_event_target_index(target: &str) -> usize {
    let module = log_event_module(target);
    LOG_EVENT_TARGETS
        .iter()
        .position(|t| *t == module)
        .unwrap_or(LOG_EVENT_TARGET_COUNT - 1)
}

/// Counts each event it sees into its [`LogEventCounts`].
struct CountLogEvents(&'static LogEventCounts);

impl<S: Subscriber> Layer<S> for CountLogEvents {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        self.0.count(meta.level(), meta.target());
    }
}

/// The `error.kind` of a line [`early_error`] writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EarlyErrorKind {
    /// A configuration the daemon or `--check-config` refuses (exit 78).
    ConfigRefused,
    /// An invocation the daemon cannot run as given (exit 2).
    Usage,
    /// The subscriber [`init`] installs could not be installed (exit 70).
    TracingInitFailed,
    /// The tokio runtime, built before the subscriber, could not be built
    /// (exit 70).
    RuntimeBuildFailed,
}

impl EarlyErrorKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::ConfigRefused => "config_refused",
            Self::Usage => "usage",
            Self::TracingInitFailed => "tracing_init_failed",
            Self::RuntimeBuildFailed => "runtime_build_failed",
        }
    }
}

/// Write `message` to stdout as one ERROR line in the subscriber's JSON shape,
/// for an error raised before [`init`] installed it, or because it could not.
/// A failed write is ignored: the caller is about to exit with the status that
/// carries the outcome, and there is nowhere left to report it.
pub fn early_error(kind: EarlyErrorKind, message: &str) {
    let line = early_line(kind, message);
    let mut out = std::io::stdout().lock();
    // ignore-result: there is nowhere left to report it (see above).
    let _ = writeln!(out, "{line}");
    // ignore-result: as above.
    let _ = out.flush();
}

/// The line [`early_error`] writes, without the newline.
fn early_line(kind: EarlyErrorKind, message: &str) -> String {
    let mut timestamp = String::new();
    // ignore-result: `write_timestamp` only fails where its writer does, and a
    // `String` does not.
    let _ = write_timestamp(&mut timestamp, jiff::Timestamp::now());
    let json = |s: &str| serde_json::Value::from(s).to_string();
    // Built by hand rather than from a `serde_json::Map`, which sorts its keys
    // without the `preserve_order` feature. The order is the subscriber's for
    // `error!(error.kind = .., "..")`: `flatten_event` writes the event's
    // fields, `message` first, before `target`.
    let line = format!(
        "{{\"timestamp\":{},\"level\":\"ERROR\",\"message\":{},\"error.kind\":{},\"target\":{}}}",
        json(&timestamp),
        json(message),
        json(kind.as_str()),
        json(env!("CARGO_CRATE_NAME")),
    );
    redact_urls(&line).into_owned()
}

/// `init`'s subscriber, reloadable filter and daemon layer included, writing
/// to `writer` and installed nowhere, so a test can scope it with
/// `tracing::subscriber::set_default` and drive a real `LogReloadHandle`.
/// It counts into counts of its own, not the process-wide ones.
#[cfg(test)]
pub(crate) fn for_tests<W>(
    level: LogLevel,
    writer: W,
) -> (LogReloadHandle, impl Subscriber + Send + Sync)
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    for_tests_traced(level, writer, &Telemetry::ids_only())
}

/// [`for_tests`], its spans traced by `telemetry`'s tracer.
#[cfg(test)]
pub(crate) fn for_tests_traced<W>(
    level: LogLevel,
    writer: W,
    telemetry: &Telemetry,
) -> (LogReloadHandle, impl Subscriber + Send + Sync)
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let counts: &'static LogEventCounts = Box::leak(Box::new(LogEventCounts::new()));
    let filter = build_filter(level, None, None).expect("log_level's directives parse");
    subscriber(filter, None, writer, counts, telemetry.tracer())
}

/// [`for_tests`], with a `log_filter`, and `rust_log` standing in for the
/// `RUST_LOG` the daemon read at startup.
#[cfg(test)]
pub(crate) fn for_tests_filtered<W>(
    level: LogLevel,
    log_filter: Option<&str>,
    rust_log: Option<&str>,
    writer: W,
) -> (LogReloadHandle, impl Subscriber + Send + Sync)
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let counts: &'static LogEventCounts = Box::leak(Box::new(LogEventCounts::new()));
    let filter = build_filter(level, log_filter, rust_log).expect("the test's filter parses");
    subscriber(
        filter,
        rust_log.map(str::to_owned),
        writer,
        counts,
        Telemetry::ids_only().tracer(),
    )
}

/// Set, to the value [`run_in_a_process_of_its_own`] was given, in the process
/// it starts, the only one in which the ignored test it names does anything.
#[cfg(test)]
pub(crate) const OWN_PROCESS: &str = "TORRENTD_TEST_TRACING_OWN_PROCESS";

/// Run the ignored test `name` in a process of its own, this test binary
/// again, where it can install the global subscriber as [`init`] does, with
/// [`OWN_PROCESS`] set to `value` and no `RUST_LOG`. Panics unless it passes.
#[cfg(test)]
pub(crate) fn run_in_a_process_of_its_own(name: &str, value: &str) {
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args([
            name,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(OWN_PROCESS, value)
        .env_remove("RUST_LOG")
        .output()
        .expect("run this test binary");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{value}: {stdout}\n{stderr}");
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "the filter ran no test: {stdout}"
    );
}

/// An in-memory log a test hands to `fmt_layer` and reads back.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

#[cfg(test)]
impl Buf {
    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("buffer lock").clone()).expect("utf8")
    }
}

#[cfg(test)]
impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("buffer lock").extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
impl<'w> MakeWriter<'w> for Buf {
    type Writer = Buf;
    fn make_writer(&'w self) -> Self::Writer {
        self.clone()
    }
}

/// The subscriber's timer: [`write_timestamp`] of the current time.
struct UtcTimer;

impl FormatTime for UtcTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> fmt::Result {
        write_timestamp(w, jiff::Timestamp::now())
    }
}

/// Write `t` as every log line's `timestamp`: RFC 3339 in UTC, always with
/// nine fractional digits and a `Z`, as in `2026-11-20T12:34:56.123456789Z`.
/// A fixed width keeps lines in time order when sorted as plain text, which a
/// trimmed fraction does not (`…56.12Z` sorts after `…56.123Z`), and `Z` is
/// how the API's `date-time` fields write UTC too.
pub(crate) fn write_timestamp(w: &mut impl fmt::Write, t: jiff::Timestamp) -> fmt::Result {
    write!(w, "{t:.9}")
}

/// The JSON formatting layer, redaction included, writing to `writer`.
fn fmt_layer<S, W>(writer: W) -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let format = tracing_subscriber::fmt::format()
        .json()
        .with_timer(UtcTimer)
        .with_current_span(true)
        .with_span_list(false)
        .with_target(true)
        .flatten_event(true);

    tracing_subscriber::fmt::layer()
        .fmt_fields(tracing_subscriber::fmt::format::JsonFields::new())
        .event_format(Redacting(format))
        .with_writer(writer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::test_support::redacted;
    use crate::redact::test_support::PASSKEY;

    #[test]
    fn an_early_error_has_the_subscribers_keys_in_its_order() {
        let msg = "failed to load config: \"x\"\nsecond line";
        let line = early_line(EarlyErrorKind::ConfigRefused, msg);
        assert!(!line.contains('\n'), "{line}");
        // The order the subscriber itself writes for the same event.
        let buf = Buf::default();
        let subscriber = tracing_subscriber::registry().with(fmt_layer(buf.clone()));
        torrentd_engine::testing::with_subscriber(subscriber, || {
            tracing::event!(
                target: "torrentd",
                tracing::Level::ERROR,
                error.kind = "config_refused",
                "x"
            );
        });
        let real = buf.text();
        let key_order = |l: &str, keys: &[&str]| -> Vec<String> {
            let mut found: Vec<(usize, String)> = keys
                .iter()
                .map(|k| (l.find(&format!("\"{k}\":")).expect(k), (*k).to_owned()))
                .collect();
            found.sort();
            found.into_iter().map(|(_, k)| k).collect()
        };
        let keys = ["timestamp", "level", "message", "target", "error.kind"];
        assert_eq!(
            key_order(&line, &keys),
            key_order(&real, &keys),
            "{line}\n{real}"
        );
        assert_eq!(
            key_order(&line, &keys),
            ["timestamp", "level", "message", "error.kind", "target"],
            "{line}"
        );
        let v: serde_json::Value = serde_json::from_str(&line).expect("one JSON object");
        assert_eq!(
            v.as_object().expect("an object").len(),
            keys.len(),
            "{line}"
        );
        assert_eq!(v["level"], "ERROR");
        assert_eq!(v["message"], msg);
        assert_eq!(v["target"], "torrentd");
        assert_eq!(v["error.kind"], "config_refused");
        // RFC 3339 in UTC, `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`, as the
        // subscriber's own timer writes it.
        let ts = v["timestamp"].as_str().expect("timestamp");
        let b = ts.as_bytes();
        assert!(
            b.len() == 30
                && b[4] == b'-'
                && b[7] == b'-'
                && b[10] == b'T'
                && b[13] == b':'
                && b[16] == b':'
                && b[19] == b'.'
                && ts.ends_with('Z'),
            "{ts}"
        );
        let real: serde_json::Value = serde_json::from_str(&real).expect("one JSON object");
        let real_ts = real["timestamp"].as_str().expect("timestamp");
        assert_eq!(real_ts.len(), ts.len(), "{real_ts}");
        assert!(real_ts.ends_with('Z'), "{real_ts}");
    }

    #[test]
    fn a_timestamp_is_rfc_3339_utc_with_nine_fractional_digits() {
        let at = |s: &str| -> String {
            let mut out = String::new();
            write_timestamp(&mut out, s.parse().expect("a timestamp")).expect("a String");
            out
        };
        assert_eq!(at("2026-11-20T12:34:56Z"), "2026-11-20T12:34:56.000000000Z");
        assert_eq!(
            at("2026-11-20T12:34:56.12Z"),
            "2026-11-20T12:34:56.120000000Z"
        );
        assert_eq!(
            at("2026-11-20T12:34:56.123456789+00:00"),
            "2026-11-20T12:34:56.123456789Z"
        );
        assert_eq!(
            at("2026-11-20T13:34:56.5+01:00"),
            "2026-11-20T12:34:56.500000000Z"
        );
    }

    #[test]
    fn warn_and_error_events_are_counted_by_module_whatever_the_log_level() {
        let counts: &'static LogEventCounts = Box::leak(Box::new(LogEventCounts::new()));
        let buf = Buf::default();
        let (_handle, subscriber) = subscriber(
            build_filter(LogLevel::Error, None, None).unwrap(),
            None,
            buf.clone(),
            counts,
            Telemetry::ids_only().tracer(),
        );
        torrentd_engine::testing::with_subscriber(subscriber, || {
            tracing::warn!(target: "torrentd::vpn::wireguard", "w1");
            tracing::warn!(target: "torrentd::vpn", "w2");
            tracing::error!(target: "torrentd_engine::handler::listen", "e1");
            tracing::warn!(target: "hyper::proto::h1", "w3");
            tracing::info!(target: "torrentd::vpn", "i1");
            tracing::debug!(target: "torrentd::vpn", "d1");
        });
        let n = |level: &str, target: &str| {
            counts
                .snapshot()
                .into_iter()
                .find(|(l, t, _)| *l == level && *t == target)
                .map(|(_, _, n)| n)
                .unwrap_or_else(|| panic!("no {level}/{target} in the snapshot"))
        };
        assert_eq!(n("warn", "torrentd::vpn"), 2);
        assert_eq!(n("error", "torrentd_engine::handler"), 1);
        assert_eq!(n("warn", "other"), 1);
        let total: u64 = counts.snapshot().iter().map(|(_, _, n)| n).sum();
        assert_eq!(total, 4, "INFO and DEBUG are not counted");
        // The log's own filter held the WARN lines back from the log, not
        // from the count.
        let out = buf.text();
        assert!(out.contains("e1"), "{out}");
        assert!(!out.contains("w1"), "{out}");
        assert_eq!(
            counts.snapshot().len(),
            LOG_EVENT_LEVELS.len() * LOG_EVENT_TARGETS.len()
        );
    }

    /// A WARN or ERROR event that follows a `tracing::enabled!` check on its
    /// thread is written and counted.
    ///
    /// The events run in a process of their own: this test binary again,
    /// filtered to [`an_enabled_check_in_a_process_of_its_own`], with the
    /// subscriber installed as the global default, as [`init`] installs it.
    /// Only there is each callsite's interest this subscriber's alone. In a
    /// test that scopes it, the dispatcher `with_subscriber` pins (and any
    /// other test's) makes every callsite's interest `sometimes`, so every
    /// event is filtered afresh and the fault does not show.
    #[test]
    fn an_event_after_an_enabled_check_is_written_and_counted() {
        run_in_a_process_of_its_own(
            "tracing_init::tests::an_enabled_check_in_a_process_of_its_own",
            "1",
        );
    }

    #[test]
    #[ignore = "run by an_event_after_an_enabled_check_is_written_and_counted"]
    fn an_enabled_check_in_a_process_of_its_own() {
        // The netns tasks run every ignored test in this binary; outside the
        // process its parent starts, it installs nothing and passes.
        if std::env::var_os(OWN_PROCESS).is_none() {
            return;
        }
        let counts: &'static LogEventCounts = Box::leak(Box::new(LogEventCounts::new()));
        let buf = Buf::default();
        let (_handle, subscriber) = subscriber(
            build_filter(LogLevel::Info, None, None).unwrap(),
            None,
            buf.clone(),
            counts,
            Telemetry::ids_only().tracer(),
        );
        tracing::subscriber::set_global_default(subscriber).expect("the first subscriber here");
        // A check of a target and level every layer's filter refuses at
        // `info`. Nothing is dispatched after it.
        let refused = || tracing::enabled!(target: LIBTORRENT_LOG_TARGET, Level::DEBUG);
        refused();
        tracing::error!(target: "torrentd::startup", "an error after a refused check");
        refused();
        tracing::warn!(target: "torrentd::vpn", "a warning after a refused check");
        // A check the counting layer's filter refuses and the others pass.
        tracing::enabled!(target: "torrentd::vpn", Level::INFO);
        tracing::warn!(target: "torrentd::vpn", "a warning after a passed check");

        let out = buf.text();
        for message in [
            "an error after a refused check",
            "a warning after a refused check",
            "a warning after a passed check",
        ] {
            assert!(
                out.contains(message),
                "{message:?} is not in the log:\n{out}"
            );
        }
        let n = |level: &str, target: &str| {
            counts
                .snapshot()
                .into_iter()
                .find(|(l, t, _)| *l == level && *t == target)
                .map_or(0, |(_, _, n)| n)
        };
        assert_eq!(n("error", "torrentd::startup"), 1, "the error is counted");
        assert_eq!(n("warn", "torrentd::vpn"), 2, "both warnings are counted");
    }

    #[test]
    fn libtorrents_log_is_written_only_where_its_target_is_at_debug() {
        use LogLevel::Debug;
        use LogLevel::Info;
        let own = "torrentd_engine::handler::log";
        for (level, log_filter, rust_log, want) in [
            (Info, None, None, false),
            (Debug, None, None, true),
            (Info, Some(format!("{own}=debug")), None, true),
            (Info, Some(format!("{own}=trace")), None, true),
            (Info, Some("torrentd::vpn=trace".into()), None, false),
            (Debug, Some(format!("{own}=info")), None, false),
            // `RUST_LOG` stands in for `log_level` and wins over `log_filter`.
            (Debug, None, Some("info"), false),
            (Info, None, Some("torrentd_engine=debug"), true),
            (
                Info,
                Some(format!("{own}=debug")),
                Some("torrentd_engine::handler::log=warn"),
                false,
            ),
        ] {
            let log_filter = log_filter.as_deref();
            let (handle, _subscriber) =
                for_tests_filtered(level, log_filter, rust_log, std::io::sink);
            assert_eq!(
                handle.writes_libtorrent_log(level, log_filter),
                want,
                "{level:?}, log_filter {log_filter:?}, RUST_LOG {rust_log:?}"
            );
        }
    }

    /// Emit one event per (target, level) the filter tests judge, each with
    /// its label as the message.
    fn emit_judged_events() {
        use tracing::Level;
        tracing::event!(target: "torrentd_pool::apply", Level::DEBUG, "pool_apply_debug");
        tracing::event!(target: "torrentd_pool::scan", Level::DEBUG, "pool_scan_debug");
        tracing::event!(target: "torrentd_pool", Level::INFO, "pool_info");
        tracing::event!(target: "torrentd::vpn", Level::TRACE, "vpn_trace");
        tracing::event!(target: "torrentd::http", Level::DEBUG, "torrentd_debug");
        tracing::event!(target: "torrentd::http", Level::INFO, "torrentd_info");
        tracing::event!(target: "torrentd_engine::handler", Level::DEBUG, "engine_debug");
        tracing::event!(target: "hyper::proto", Level::DEBUG, "hyper_debug");
        tracing::event!(target: "hyper::proto", Level::INFO, "hyper_info");
    }

    const JUDGED: &[&str] = &[
        "pool_apply_debug",
        "pool_scan_debug",
        "pool_info",
        "vpn_trace",
        "torrentd_debug",
        "torrentd_info",
        "engine_debug",
        "hyper_debug",
        "hyper_info",
    ];

    /// The labels of the judged events a subscriber booted at `level`,
    /// `log_filter` and `rust_log` passes, before and after `reload` runs
    /// against its handle.
    fn passed_across_reload(
        level: LogLevel,
        log_filter: Option<&str>,
        rust_log: Option<&str>,
        reload: impl FnOnce(&LogReloadHandle),
    ) -> (Vec<&'static str>, Vec<&'static str>) {
        let buf = Buf::default();
        let (handle, subscriber) = for_tests_filtered(level, log_filter, rust_log, buf.clone());
        let mut boundary = 0;
        torrentd_engine::testing::with_subscriber(subscriber, || {
            emit_judged_events();
            reload(&handle);
            boundary = buf.text().len();
            emit_judged_events();
        });
        let text = buf.text();
        let labels = |text: &str| {
            JUDGED
                .iter()
                .copied()
                .filter(|l| text.contains(&format!("\"message\":\"{l}\"")))
                .collect::<Vec<_>>()
        };
        (labels(&text[..boundary]), labels(&text[boundary..]))
    }

    #[test]
    fn log_level_sets_every_workspace_crate_torrentd_pool_included() {
        let (before, after) = passed_across_reload(LogLevel::Info, None, None, |h| {
            h.set_filter(LogLevel::Debug, None).unwrap();
        });
        assert_eq!(before, ["pool_info", "torrentd_info", "hyper_info"]);
        assert_eq!(
            after,
            [
                "pool_apply_debug",
                "pool_scan_debug",
                "pool_info",
                "torrentd_debug",
                "torrentd_info",
                "engine_debug",
                "hyper_info",
            ],
            "torrentd_pool follows log_level; a crate outside the workspace stays at info",
        );
    }

    #[test]
    fn log_filter_is_layered_over_log_level_and_applied_by_a_reload() {
        let (_, after) = passed_across_reload(LogLevel::Info, None, None, |h| {
            h.set_filter(
                LogLevel::Info,
                Some("torrentd_pool::apply=debug,torrentd::vpn=trace"),
            )
            .unwrap();
        });
        assert_eq!(
            after,
            [
                "pool_apply_debug",
                "pool_info",
                "vpn_trace",
                "torrentd_info",
                "hyper_info"
            ],
        );
        // A target `log_filter` names wins over `log_level` both ways.
        let (_, after) = passed_across_reload(LogLevel::Info, None, None, |h| {
            h.set_filter(LogLevel::Debug, Some("torrentd_pool=warn"))
                .unwrap();
        });
        assert_eq!(
            after,
            [
                "torrentd_debug",
                "torrentd_info",
                "engine_debug",
                "hyper_info"
            ],
        );
        // Deleting `log_filter` takes its directives away again.
        let (before, after) = passed_across_reload(
            LogLevel::Info,
            Some("torrentd_pool::apply=debug"),
            None,
            |h| h.set_filter(LogLevel::Info, None).unwrap(),
        );
        assert_eq!(
            before,
            [
                "pool_apply_debug",
                "pool_info",
                "torrentd_info",
                "hyper_info"
            ]
        );
        assert_eq!(after, ["pool_info", "torrentd_info", "hyper_info"]);
    }

    #[test]
    fn rust_log_directives_survive_a_reload_and_win_over_log_filter() {
        let rust_log = Some("warn,torrentd::vpn=trace");
        let (before, after) = passed_across_reload(LogLevel::Info, None, rust_log, |h| {
            assert!(h.rust_log_is_set());
            h.set_filter(LogLevel::Debug, None).unwrap();
        });
        assert_eq!(before, ["vpn_trace"]);
        assert_eq!(
            after,
            ["vpn_trace"],
            "RUST_LOG stands in for log_level, and its directives are kept",
        );
        let (_, after) = passed_across_reload(LogLevel::Info, None, rust_log, |h| {
            h.set_filter(
                LogLevel::Debug,
                Some("torrentd_pool::apply=debug,torrentd::vpn=error"),
            )
            .unwrap();
        });
        assert_eq!(
            after,
            ["pool_apply_debug", "vpn_trace"],
            "log_filter adds a target RUST_LOG does not name, and loses one it does",
        );
    }

    #[test]
    fn an_invalid_log_filter_is_refused_and_the_filter_in_place_stays() {
        let (before, after) = passed_across_reload(
            LogLevel::Info,
            Some("torrentd_pool::apply=debug"),
            None,
            |h| {
                let e = h
                    .set_filter(LogLevel::Debug, Some("torrentd=loud"))
                    .expect_err("`loud` is no level");
                assert_eq!(e.stage(), "log_filter");
                assert!(e.to_string().contains("torrentd=loud"), "{e}");
            },
        );
        assert_eq!(
            before,
            [
                "pool_apply_debug",
                "pool_info",
                "torrentd_info",
                "hyper_info"
            ]
        );
        assert_eq!(after, before, "neither the level nor the filter moved");
        assert!(check_log_filter("torrentd_pool::apply=debug,torrentd::vpn=trace").is_ok());
        assert!(check_log_filter("").is_ok());
        assert!(check_log_filter(" \t ").is_ok(), "blank is unset");
        assert_eq!(check_log_filter("=").unwrap_err().stage(), "log_filter");
    }

    /// `WORKSPACE_TARGETS` is the workspace's members, so a crate added to
    /// the workspace is not left at `info` whatever `log_level` says, as
    /// `torrentd_pool` was.
    #[test]
    fn workspace_targets_are_the_workspace_members() {
        let manifest = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml"),
        )
        .unwrap();
        let manifest: toml::Value = toml::from_str(&manifest).unwrap();
        let mut members: Vec<String> = manifest["workspace"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                let path = m.as_str().unwrap();
                path.rsplit('/').next().unwrap().replace('-', "_")
            })
            .collect();
        members.sort();
        let mut targets: Vec<String> = WORKSPACE_TARGETS.iter().map(|t| (*t).to_owned()).collect();
        targets.sort();
        assert_eq!(targets, members);
    }

    #[test]
    fn a_log_event_target_is_cut_to_its_crate_and_module() {
        assert_eq!(
            log_event_module("torrentd::vpn::wireguard"),
            "torrentd::vpn"
        );
        assert_eq!(log_event_module("torrentd::vpn"), "torrentd::vpn");
        assert_eq!(log_event_module("torrentd"), "torrentd");
        assert_eq!(LOG_EVENT_TARGETS.last(), Some(&"other"));
        assert_eq!(
            LOG_EVENT_TARGETS[log_event_target_index("not_ours::x")],
            "other"
        );
    }

    #[test]
    fn an_early_error_names_each_kind() {
        for (kind, name) in [
            (EarlyErrorKind::ConfigRefused, "config_refused"),
            (EarlyErrorKind::Usage, "usage"),
            (EarlyErrorKind::TracingInitFailed, "tracing_init_failed"),
            (EarlyErrorKind::RuntimeBuildFailed, "runtime_build_failed"),
        ] {
            let v: serde_json::Value =
                serde_json::from_str(&early_line(kind, "m")).expect("one JSON object");
            assert_eq!(v["error.kind"], name);
        }
    }

    #[test]
    fn an_early_error_is_redacted_like_every_other_line() {
        let url = format!("https://t.example/announce?passkey={PASSKEY}");
        let line = early_line(EarlyErrorKind::ConfigRefused, &format!("bad tracker {url}"));
        assert!(!line.contains(PASSKEY), "{line}");
        let v: serde_json::Value = serde_json::from_str(&line).expect("one JSON object");
        assert_eq!(
            v["message"],
            format!("bad tracker {}", redacted(&url)).as_str()
        );
    }

    #[test]
    fn the_daemon_layer_holds_libtorrent_messages_to_the_host_only_rule() {
        let buf = Buf::default();
        let subscriber = tracing_subscriber::registry().with(fmt_layer(buf.clone()));
        torrentd_engine::testing::with_subscriber(subscriber, || {
            tracing::debug!(
                target: "torrentd_engine::handler::log",
                "==> TRACKER_REQUEST [ url: https://t.example/announce?uk=abc123 ]"
            );
            tracing::info!(target: "torrentd::other", "see https://t.example/docs?page=2");
        });
        let out = String::from_utf8(buf.0.lock().expect("buffer lock").clone()).expect("utf8");
        assert!(!out.contains("abc123"), "{out}");
        assert!(out.contains("https://t.example/[redacted:"), "{out}");
        // Other targets keep the credential rules, and a clean URL whole.
        assert!(out.contains("https://t.example/docs?page=2"), "{out}");
    }

    #[test]
    fn the_daemon_layer_holds_tracker_warnings_to_the_host_only_rule() {
        // A UUID path passkey is no credential shape `redact_urls` knows, but
        // libtorrent quotes the announce URL in a tracker warning's and a
        // scrape failure's message, which `handlers::warning` logs as
        // `error.cause` under this target.
        const UUID: &str = "6f1c2a9e-0d4b-4c1e-9a77-3b2f5e8d1c40";
        let url = format!("https://t.example/{UUID}/announce");
        let buf = Buf::default();
        let subscriber = tracing_subscriber::registry().with(fmt_layer(buf.clone()));
        torrentd_engine::testing::with_subscriber(subscriber, || {
            tracing::debug!(
                target: "torrentd_engine::handler::tracker",
                infohash = "aa",
                kind = "warning",
                error.code = 0,
                error.cause = %format!("{url} warning: slow down"),
                "tracker warning",
            );
            tracing::debug!(
                target: "torrentd_engine::handler::tracker",
                kind = "scrape_failed",
                error.cause = %format!("{url} scrape failed: timed out"),
                "tracker warning",
            );
        });
        let out = buf.text();
        assert!(!out.contains(UUID), "{out}");
        for line in out.lines() {
            let line: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
            let cause = line["error.cause"].as_str().expect("error.cause");
            assert!(cause.starts_with("https://t.example/[redacted:"), "{cause}");
        }
        assert_eq!(out.lines().count(), 2, "{out}");
    }

    #[test]
    fn the_daemon_layer_redacts_message_event_fields_and_span_fields() {
        let buf = Buf::default();
        let subscriber = tracing_subscriber::registry().with(fmt_layer(buf.clone()));
        let url = format!("https://t.example/announce?passkey={PASSKEY}");
        torrentd_engine::testing::with_subscriber(subscriber, || {
            let span = tracing::info_span!("announce", tracker = %url);
            let _enter = span.enter();
            tracing::info!(tracker = %url, "==> TRACKER_REQUEST [ url: {url} ]");
        });
        let out = buf.text();
        assert!(!out.contains(PASSKEY), "{out}");
        let line: serde_json::Value = serde_json::from_str(out.trim()).expect("one JSON line");
        let redacted_url = redacted(&url);
        assert_eq!(line["tracker"], redacted_url.as_str());
        assert_eq!(line["span"]["tracker"], redacted_url.as_str());
        assert_eq!(
            line["message"],
            format!("==> TRACKER_REQUEST [ url: {redacted_url} ]").as_str()
        );
    }

    /// An error with a message and an optional source, as a `#[source]`
    /// field gives one.
    #[derive(Debug)]
    struct Failure(String, Option<Box<Failure>>);

    impl fmt::Display for Failure {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for Failure {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|source| source as _)
        }
    }

    fn failure(messages: &[&str]) -> Failure {
        messages
            .iter()
            .rev()
            .fold(None, |source, message| {
                Some(Failure((*message).to_owned(), source.map(Box::new)))
            })
            .expect("at least one message")
    }

    #[test]
    fn an_error_fields_source_chain_follows_the_events_fields() {
        let buf = Buf::default();
        let subscriber = tracing_subscriber::registry().with(fmt_layer(buf.clone()));
        let url = format!("https://t.example/announce?passkey={PASSKEY}");
        let reading = format!("reading {url}");
        let error = failure(&["operation failed", &reading, "disk full"]);
        torrentd_engine::testing::with_subscriber(subscriber, || {
            let span = tracing::info_span!("request");
            let _enter = span.enter();
            tracing::error!(
                target: "kynos::error",
                status = 500,
                error = &error as &(dyn std::error::Error + 'static),
                "operation failed",
            );
            tracing::error!(
                alone = &failure(&["no cause"]) as &(dyn std::error::Error + 'static),
                "no source"
            );
        });
        let out = buf.text();
        assert!(!out.contains(PASSKEY), "{out}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        let line: serde_json::Value = serde_json::from_str(lines[0]).expect("a JSON line");
        assert_eq!(line["error"], "operation failed", "{out}");
        assert_eq!(
            line["error.sources"],
            serde_json::json!([format!("reading {}", redacted(&url)), "disk full"]),
            "{out}"
        );
        assert_eq!(line["target"], "kynos::error", "{out}");
        assert_eq!(line["span"]["name"], "request", "{out}");
        // The raw line, since a parsed `serde_json::Map` sorts its keys.
        let at = |key: &str| lines[0].find(&format!("\"{key}\":")).expect(key);
        assert!(at("error") < at("error.sources"), "{out}");
        assert!(at("error.sources") < at("target"), "{out}");
        assert!(at("target") < at("span"), "{out}");
        let alone: serde_json::Value = serde_json::from_str(lines[1]).expect("a JSON line");
        assert_eq!(alone["alone"], "no cause", "{out}");
        assert!(alone.get("alone.sources").is_none(), "{out}");
    }
}
