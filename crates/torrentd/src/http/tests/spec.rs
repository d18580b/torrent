//! The published document, held to the conventions `docs/api/README.md`
//! states, and the union of every scenario held to the document.

use serde_json::Value;

use super::support::Coverage;
use crate::http::security::PROBLEM_BASE;

fn doc() -> Value {
    serde_json::from_str(&crate::http::document_json().unwrap()).unwrap()
}

fn operations(doc: &Value) -> Vec<(String, String, &Value)> {
    let mut out = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            out.push((method.to_uppercase(), path.clone(), op));
        }
    }
    out
}

/// Every declared response of every operation is produced by some scenario.
///
/// The contract's coverage, not the code's: it finds the 409 the document
/// promises and no test has ever produced.
#[tokio::test]
async fn every_declared_response_is_exercised() {
    let cov = Coverage::new();
    super::server::scenarios(&cov).await;
    super::sessions::scenarios(&cov).await;
    super::oidc::scenarios(&cov).await;
    super::torrents::scenarios(&cov).await;
    super::profiles::scenarios(&cov).await;
    super::pool::scenarios(&cov).await;
    #[cfg(feature = "fault-injection")]
    crate::http::fault_injection::scenarios(&cov).await;
    cov.assert_declared_responses_covered();
}

#[test]
fn the_document_is_openapi_3_2_and_uses_no_unchecked_route() {
    let doc = doc();
    assert_eq!(doc["openapi"], "3.2.0");
    // An opaque operation, or a route no path template expresses, makes the
    // document non-authoritative.
    assert!(
        crate::http::document().unwrap().is_authoritative(),
        "the document must stay authoritative"
    );
    // A schema a handler left unconstrained is not covered by that check, and
    // kynos marks it with this annotation.
    assert!(
        !crate::http::document_json()
            .unwrap()
            .contains(kynos::openapi::annotation::UNCHECKED_SCHEMA_ANNOTATION),
        "no schema may be left unchecked"
    );
}

/// The document names the release it describes: the crate version, which
/// `GET /v1/server` reports and the release tag carries, not a number of its
/// own that no release ever moves.
#[test]
fn the_document_version_is_the_crate_version() {
    assert_eq!(doc()["info"]["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn every_operation_is_summarised_described_and_tagged() {
    let doc = doc();
    for (method, path, op) in operations(&doc) {
        let id = format!("{method} {path}");
        assert!(op["operationId"].is_string(), "{id}: operationId");
        assert!(
            op["summary"].as_str().is_some_and(|s| !s.is_empty()),
            "{id}: summary"
        );
        assert!(
            op["description"].as_str().is_some_and(|s| !s.is_empty()),
            "{id}: description"
        );
        assert_eq!(
            op["tags"].as_array().map(Vec::len),
            Some(1),
            "{id}: one tag"
        );
    }
}

#[test]
fn operation_ids_are_unique_snake_case() {
    let doc = doc();
    let mut seen = std::collections::BTreeSet::new();
    for (method, path, op) in operations(&doc) {
        let id = op["operationId"].as_str().unwrap();
        assert!(
            id.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "{method} {path}: {id} is not snake_case"
        );
        assert!(seen.insert(id.to_owned()), "duplicate operationId {id}");
    }
}

#[test]
fn every_api_path_is_versioned_and_kebab_case() {
    let doc = doc();
    for (method, path, _) in operations(&doc) {
        if ["/livez", "/readyz", "/healthz", "/metrics"].contains(&path.as_str()) {
            continue;
        }
        assert!(path.starts_with("/v1/"), "{method} {path}: not under /v1");
        for seg in path
            .split('/')
            .filter(|s| !s.is_empty() && !s.starts_with('{'))
        {
            assert!(
                seg.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.'),
                "{method} {path}: segment {seg:?} is not kebab-case"
            );
        }
    }
}

#[test]
fn every_error_is_a_problem_and_every_problem_type_is_catalogued() {
    let doc = doc();
    let catalogue = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/problems.md"),
    )
    .unwrap_or_default();
    let text = crate::http::document_json().unwrap();
    for (method, path, op) in operations(&doc) {
        for (status, resp) in op["responses"].as_object().unwrap() {
            let code: u16 = status.parse().unwrap();
            // A probe answers 503 with the same report as its 200: it reads
            // one shape whatever the verdict.
            if code < 400 || ["/livez", "/readyz", "/healthz"].contains(&path.as_str()) {
                continue;
            }
            let content = resp["content"].as_object();
            assert!(
                content.is_some_and(|c| c.keys().all(|k| k == "application/problem+json")),
                "{method} {path} -> {status}: not application/problem+json"
            );
        }
    }
    // Every `type` this API publishes is a heading in the catalogue.
    for slug in text.split(PROBLEM_BASE).skip(1) {
        let slug: String = slug
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '-')
            .collect();
        assert!(
            catalogue.contains(&format!("## `{slug}`")),
            "docs/api/problems.md has no heading for `{slug}`"
        );
    }
}

fn reference(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/api")
            .join(name),
    )
    .unwrap()
}

/// The prose under `## `slug`` in `docs/api/problems.md`, up to the next
/// heading, with its line breaks folded to spaces.
fn problem_text(catalogue: &str, slug: &str) -> String {
    let heading = format!("## `{slug}`");
    let start = catalogue
        .find(&heading)
        .unwrap_or_else(|| panic!("problems.md has no heading for `{slug}`"))
        + heading.len();
    let rest = &catalogue[start..];
    let end = rest.find("\n## ").unwrap_or(rest.len());
    rest[..end].split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn the_reference_names_every_patch_operation() {
    // The conventions once said `v1` has no `PATCH` while one existed, and
    // the fence-lifting docs sent operators to it.
    let readme = reference("README.md")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        !readme.contains("has no `PATCH`"),
        "README.md denies a PATCH"
    );
    let mut seen = 0;
    for (method, path, _) in operations(&doc()) {
        if method == "PATCH" {
            seen += 1;
            assert!(
                readme.contains(&format!("`PATCH {path}`")),
                "docs/api/README.md does not name `PATCH {path}`"
            );
        }
    }
    assert!(seen > 0, "the document has no PATCH operation to check");
}

#[test]
fn the_problem_catalogue_says_what_the_handlers_do() {
    let catalogue = reference("problems.md");

    // Every operation under a torrent acts through its session, and answers
    // `torrent-not-found` for one that is assigned but not loaded, while the
    // listing and the torrent's own resource still show it.
    let not_found = problem_text(&catalogue, "torrent-not-found");
    assert!(not_found.contains("not loaded"), "{not_found}");
    let mut seen = 0;
    for (method, path, _) in operations(&doc()) {
        let Some(sub) = path.strip_prefix("/v1/torrents/{infohash}/") else {
            continue;
        };
        seen += 1;
        let segment = sub.rsplit('/').find(|s| !s.starts_with('{')).unwrap();
        assert!(
            not_found.contains(&format!("`{segment}`")),
            "{method} {path}: `torrent-not-found` does not name `{segment}`: {not_found}"
        );
    }
    assert!(seen >= 8, "only {seen} operations under a torrent");

    // A torrent mid-add is listed with phase `unknown` from the start, so its
    // appearing in the listing says nothing about whether a delete will pass.
    let adding = problem_text(&catalogue, "torrent-adding");
    assert!(adding.contains("a phase other than `unknown`"), "{adding}");

    // The token mixes in the index generation, which every rescan moves.
    let generation = 7;
    let steps = [];
    assert_ne!(
        torrentd_pool::plan::confirm_token(1, generation, &steps),
        torrentd_pool::plan::confirm_token(1, generation + 1, &steps),
        "a rescan no longer changes the token; the catalogue says it does"
    );
    let mismatch = problem_text(&catalogue, "confirm-token-mismatch");
    for needle in ["generation", "rescan", "GET /v1/pool/plans/{plan_id}"] {
        assert!(mismatch.contains(needle), "{needle}: {mismatch}");
    }

    // A `failed` plan with a step still `in_progress` is claimable, but the
    // executor refuses it on every apply; the catalogue once promised that
    // any `failed` plan retries.
    for slug in ["plan-not-draft", "apply-failed"] {
        let text = problem_text(&catalogue, slug);
        assert!(text.contains("still `in_progress`"), "{slug}: {text}");
    }
    let apply_failed = problem_text(&catalogue, "apply-failed");
    for needle in ["rescan", "discard the plan"] {
        assert!(apply_failed.contains(needle), "{needle}: {apply_failed}");
    }
}

#[test]
fn every_page_limit_publishes_its_bounds() {
    // `limit`'s bound is `PageLimit`'s schema rather than a field
    // constraint, which kynos would enforce as a `400` ahead of the
    // handler's `422` (getkono/kynos#1139); every listing must still publish
    // the range the handler enforces.
    let doc = doc();
    let mut seen = 0;
    for (method, path, op) in operations(&doc) {
        for param in op["parameters"].as_array().into_iter().flatten() {
            if param["name"] != "limit" || param["in"] != "query" {
                continue;
            }
            seen += 1;
            let schema = &param["schema"];
            assert_eq!(schema["minimum"].as_f64(), Some(1.0), "{method} {path}");
            assert_eq!(
                schema["maximum"].as_f64(),
                Some(f64::from(crate::http::page::MAX_LIMIT)),
                "{method} {path}"
            );
        }
    }
    assert_eq!(seen, 7, "every paged listing takes a `limit`");
}

#[test]
fn a_bulk_outcome_publishes_how_many_failures_it_names() {
    // The handlers cut the list at the cap; a client sizing a buffer or
    // validating a response learns that only from the document.
    let doc = doc();
    let failed = &doc["components"]["schemas"]["BulkOutcome"]["properties"]["failed_infohashes"];
    assert_eq!(
        failed["maxItems"].as_u64(),
        Some(crate::http::v1::profiles::MAX_REPORTED_FAILURES as u64),
        "{failed}"
    );
}

#[test]
fn only_operations_with_a_body_declare_a_deadline() {
    // `408` comes from the deadline a body-bearing group carries; one on an
    // operation without a body would be a promise nothing can produce, and
    // one missing from a body-bearing operation is a slow body nothing
    // bounds. The plan apply and adopting or creating a plan wait for minutes
    // by design, so their deadline bounds the body read alone, and still
    // declares the `408`, as does the alert drill's test surface.
    let doc = doc();
    for (method, path, op) in operations(&doc) {
        let has_body = op.get("requestBody").is_some();
        let has_deadline = op["responses"].get("408").is_some();
        assert_eq!(
            has_deadline, has_body,
            "{method} {path}: body {has_body}, 408 {has_deadline}"
        );
    }
}

#[test]
fn a_deadline_is_described_as_the_daemon_s_own() {
    // kynos merges a 408 of its own, for a timer the daemon turns off, into
    // each of these.
    let doc = doc();
    let mut seen = 0;
    for (method, path, op) in operations(&doc) {
        let Some(timed_out) = op["responses"].get("408") else {
            continue;
        };
        seen += 1;
        let described = timed_out["description"].as_str().unwrap();
        assert!(
            !described.starts_with("Request Timeout"),
            "{method} {path}: {described}"
        );
    }
    assert!(seen > 0);
}

#[test]
fn an_untimed_operation_declares_the_400_for_a_body_that_did_not_arrive_whole() {
    // kynos' `BodySize` hands a body whose transfer failed part-way on as a
    // failed read, and the JSON extractor refuses it with `400` (issue #703):
    // the document declares the `400` on these three, and the catalogue says
    // what it covers.
    let doc = doc();
    let paths = [
        "/v1/pool/adoptions",
        "/v1/pool/plans",
        "/v1/pool/plans/{plan_id}/apply",
    ];
    for path in paths {
        assert!(
            doc["paths"][path]["post"]["responses"].get("400").is_some(),
            "POST {path}: no 400 declared"
        );
    }
    let catalogue = reference("problems.md");
    let row = catalogue
        .lines()
        .find(|line| line.starts_with("| `400` |"))
        .expect("problems.md has a `400` row");
    for needle in [
        "did not arrive whole",
        "`POST /v1/pool/adoptions`",
        "`POST /v1/pool/plans`",
    ] {
        assert!(row.contains(needle), "{needle}: {row}");
    }
}

#[test]
fn no_operation_answers_with_a_top_level_array() {
    let doc = doc();
    for (method, path, op) in operations(&doc) {
        for (status, resp) in op["responses"].as_object().unwrap() {
            if let Some(schema) = resp["content"]["application/json"]["schema"].as_object() {
                assert_ne!(
                    schema.get("type").and_then(Value::as_str),
                    Some("array"),
                    "{method} {path} -> {status}: wrap collections in an object"
                );
            }
        }
    }
}

#[test]
fn every_schema_property_is_described() {
    let doc = doc();
    let mut undocumented = Vec::new();
    for (name, schema) in doc["components"]["schemas"].as_object().unwrap() {
        if name == "Problem" {
            continue; // kynos' own, described by RFC 9457.
        }
        let mut stack = vec![(name.clone(), schema)];
        while let Some((at, s)) = stack.pop() {
            if let Some(props) = s["properties"].as_object() {
                for (prop, ps) in props {
                    // A discriminator's `const` needs no prose.
                    if ps.get("const").is_some() {
                        continue;
                    }
                    if ps["description"].as_str().is_none_or(str::is_empty) {
                        undocumented.push(format!("{at}.{prop}"));
                    }
                }
            }
            for key in ["oneOf", "anyOf", "allOf"] {
                if let Some(parts) = s[key].as_array() {
                    for (i, part) in parts.iter().enumerate() {
                        stack.push((format!("{at}/{key}/{i}"), part));
                    }
                }
            }
        }
    }
    assert!(
        undocumented.is_empty(),
        "schema properties without a description:\n  {}",
        undocumented.join("\n  ")
    );
}

#[test]
fn request_bodies_refuse_unknown_fields() {
    let doc = doc();
    let schemas = &doc["components"]["schemas"];
    for (method, path, op) in operations(&doc) {
        let Some(schema) = op["requestBody"]["content"]["application/json"]["schema"].as_object()
        else {
            continue;
        };
        let resolved = match schema.get("$ref").and_then(Value::as_str) {
            Some(r) => &schemas[r.trim_start_matches("#/components/schemas/")],
            None => &Value::Object(schema.clone()),
        };
        let closed = |s: &Value| s["additionalProperties"] == Value::Bool(false);
        let ok = closed(resolved)
            || resolved["oneOf"]
                .as_array()
                .is_some_and(|parts| parts.iter().all(closed));
        assert!(ok, "{method} {path}: request body is not closed");
    }
}
