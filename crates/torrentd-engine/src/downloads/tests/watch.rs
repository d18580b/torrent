//! What the `downloads` and `downloads_stalled` series say.

use std::time::Duration;

use super::*;
use crate::metrics::MetricCall;
use crate::metrics::MetricsSink;
use crate::source::AlertSource;

/// A world whose series are published as the alert loop does.
struct Watched {
    w: World,
    watch: Watch,
    source: Arc<dyn AlertSource>,
}

impl Watched {
    fn new() -> Self {
        let w = World::new();
        let other: Arc<dyn TorrentEngine> = Arc::new(MockEngine::new());
        let source = ProfileSource::new(vec![
            (p(), Arc::clone(&w.engine)),
            (ProfileId::new("q"), other),
        ]);
        Self {
            w,
            watch: Watch::default(),
            source: Arc::new(source),
        }
    }

    /// Publish `after` the last time. Returns `p`'s count in each state that
    /// has one, and how many of its downloads are stalled.
    fn publish(&mut self, after: Duration) -> (Vec<(String, f64)>, f64) {
        self.w.clock.advance(after);
        let recording = Arc::new(RecordingSink::new());
        let metrics: Arc<dyn MetricsSink> = Arc::clone(&recording) as Arc<dyn MetricsSink>;
        let now = self.w.clock.now();
        self.watch
            .publish(&self.source, &self.w.state, &metrics, now);
        let (mut states, mut stalled) = (Vec::new(), None);
        let mut published = 0;
        for call in recording.calls() {
            let MetricCall::SetGauge {
                name,
                value,
                labels,
            } = call
            else {
                panic!("not a gauge: {call:?}");
            };
            assert_eq!(labels[0].0, "profile_id");
            published += 1;
            if labels[0].1 != "p" {
                assert_eq!(value, 0.0, "the other profile has none");
            } else if name == "downloads_stalled" {
                stalled = Some(value);
            } else {
                assert_eq!(
                    (name.as_str(), labels[1].0.as_str()),
                    ("downloads", "state")
                );
                if value > 0.0 {
                    states.push((labels[1].1.clone(), value));
                }
            }
        }
        assert_eq!(
            published,
            2 * (DOWNLOAD_STATES.len() + 1),
            "every series of every profile, those at 0 included",
        );
        (states, stalled.expect("published"))
    }

    fn progress(&self, h: TorrentHandle, progress: f32) {
        self.w
            .state
            .update(&h.infohash, |st| st.progress = progress);
    }
}

fn one(state: &str) -> Vec<(String, f64)> {
    vec![(state.to_owned(), 1.0)]
}

#[test]
fn every_state_is_counted_under_its_own_name() {
    let mut x = Watched::new();
    let now = Duration::ZERO;
    assert_eq!(x.publish(now), (vec![], 0.0));
    let h = x.w.add(1);
    x.w.status(h, 2, TorrentFlags::empty());
    assert_eq!(x.publish(now).0, one("awaiting_metadata"));
    x.w.status(h, 3, TorrentFlags::empty());
    assert_eq!(x.publish(now).0, one("downloading"));
    x.w.state.update_download(&p(), h, |d| d.selecting = true);
    assert_eq!(x.publish(now).0, one("awaiting_selection"));
    x.w.state.update_download(&p(), h, |d| d.selecting = false);
    x.w.status(h, 1, TorrentFlags::empty());
    assert_eq!(x.publish(now).0, one("checking"));
    x.w.status(h, 3, TorrentFlags::PAUSED);
    assert_eq!(x.publish(now).0, one("paused"));
    x.w.status(h, 3, TorrentFlags::empty());
    for hold in [Hold::LowSpace, Hold::DirMissing] {
        set_gate(&*x.w.mock, &x.w.state, &p(), Gate::Held(hold));
        assert_eq!(x.publish(now).0, one("stopped"), "{hold:?}");
    }
    set_gate(&*x.w.mock, &x.w.state, &p(), Gate::Open);
    assert_eq!(x.publish(now).0, one("downloading"));
    x.w.file_error(h, libc::ENOSPC, "file_write");
    assert_eq!(x.publish(now).0, one("stopped"));

    let done = x.w.add(2);
    x.w.has(done, SIZE);
    x.w.finished(done);
    let both = vec![("stopped".to_owned(), 1.0), ("finishing".to_owned(), 1.0)];
    assert_eq!(x.publish(now).0, both);
    // Begun, and not in the session yet.
    assert!(x
        .w
        .state
        .begin_download(&p(), InfoHash([3; 20]), false, false));
    let mut all = both;
    all.insert(0, ("adding".to_owned(), 1.0));
    assert_eq!(x.publish(now).0, all);
}

#[test]
fn a_download_that_gets_nowhere_is_stalled_until_it_gets_further() {
    let mut x = Watched::new();
    let almost = STALLED_AFTER - Duration::from_secs(1);
    let h = x.w.add(1);
    x.w.status(h, 2, TorrentFlags::empty());
    assert_eq!(x.publish(Duration::ZERO).1, 0.0);
    assert_eq!(x.publish(almost).1, 0.0);
    // A magnet no peer sends the metadata of.
    assert_eq!(x.publish(Duration::from_secs(1)).1, 1.0);

    // Its metadata is progress, though no payload is.
    x.w.status(h, 3, TorrentFlags::empty());
    assert_eq!(x.publish(Duration::ZERO).1, 0.0);
    assert_eq!(x.publish(almost).1, 0.0);
    x.progress(h, 0.25);
    assert_eq!(x.publish(Duration::from_secs(1)).1, 0.0, "just got further");
    assert_eq!(x.publish(STALLED_AFTER).1, 1.0);
    x.progress(h, 0.5);
    assert_eq!(x.publish(Duration::ZERO).1, 0.0);
}

#[test]
fn only_a_download_that_could_get_further_is_stalled() {
    let mut x = Watched::new();
    let h = x.w.add(1);
    x.w.status(h, 3, TorrentFlags::empty());
    x.publish(Duration::ZERO);
    assert_eq!(x.publish(STALLED_AFTER).1, 1.0);

    // Not one that is paused, stopped, finished with every file it wants, or
    // whose profile is off the network; and the time that took is not held
    // against it.
    x.w.status(h, 3, TorrentFlags::PAUSED);
    assert_eq!(x.publish(STALLED_AFTER).1, 0.0, "paused");
    x.w.status(h, 3, TorrentFlags::empty());
    assert_eq!(x.publish(Duration::ZERO).1, 0.0, "just resumed");
    set_gate(&*x.w.mock, &x.w.state, &p(), Gate::Held(Hold::LowSpace));
    x.publish(Duration::ZERO);
    assert_eq!(x.publish(STALLED_AFTER).1, 0.0, "held");
    set_gate(&*x.w.mock, &x.w.state, &p(), Gate::Open);
    x.w.status_finished(h, 3, TorrentFlags::empty(), true);
    x.publish(Duration::ZERO);
    assert_eq!(x.publish(STALLED_AFTER).1, 0.0, "wants nothing");
    x.w.status(h, 3, TorrentFlags::empty());
    x.w.engine.pause_session().unwrap();
    x.publish(Duration::ZERO);
    assert_eq!(x.publish(STALLED_AFTER).1, 0.0, "offline");
    x.w.engine.resume_session().unwrap();
    assert_eq!(x.publish(Duration::ZERO).1, 0.0, "just back");
    assert_eq!(x.publish(STALLED_AFTER).1, 1.0);
}
