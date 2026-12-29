//! What the sink takes from the process rather than from a call: the panics
//! the hook counted, and the commit the binary was built from.

use super::*;

/// The image build passes the variable whether or not it knows a commit.
#[test]
fn a_build_from_no_known_commit_has_an_unknown_revision() {
    assert_eq!(revision_or_unknown(Some("0a1b2c3")), "0a1b2c3");
    assert_eq!(revision_or_unknown(Some("")), "unknown");
    assert_eq!(revision_or_unknown(None), "unknown");
}

#[test]
fn panics_are_exported_by_the_panics_since_the_last_scrape() {
    let sink = PromSink::new();
    // Above anything this process has really counted, as in the log
    // events' test.
    let base = crate::panic_hook::panics().snapshot();
    let exported = |extra: u64| {
        let counts: Vec<_> = base.iter().map(|&(t, n)| (t, n + extra)).collect();
        sink.export_panics(&counts);
        let text = String::from_utf8(sink.render()).unwrap();
        let of_main = sample(&text, PANICS, "{thread=\"main\"}").expect("the series");
        let real = base.iter().find(|(t, _)| *t == "main").unwrap().1;
        of_main.parse::<u64>().unwrap() - real
    };
    assert_eq!(
        [exported(103), exported(105), exported(105)],
        [103, 105, 105]
    );
}
