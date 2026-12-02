//! Numbers and times as an operator reads them.

/// `1.5 GiB`: bytes in binary units, one decimal past KiB. A value that
/// would round up to 1024.0 of a unit reads in the next one instead.
pub fn bytes(n: impl Into<i128>) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let n = n.into().max(0) as f64;
    let mut value = n;
    let mut unit = 0;
    // Compared at the one decimal shown: 1023.96 KiB would print as 1024.0.
    while (value * 10.0).round() >= 10_240.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", n as i64, UNITS[0])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// `12.3 MiB/s`, or `—` for nothing moving.
pub fn rate(bytes_per_sec: impl Into<i128>) -> String {
    let bytes_per_sec = bytes_per_sec.into();
    if bytes_per_sec <= 0 {
        "—".to_owned()
    } else {
        format!("{}/s", bytes(bytes_per_sec))
    }
}

/// `87.5%` from a 0..1 fraction, or `—` for one that is not a number.
pub fn percent(fraction: f64) -> String {
    if fraction.is_nan() {
        return "—".to_owned();
    }
    format!("{:.1}%", (fraction.clamp(0.0, 1.0) * 100.0))
}

/// `1,234,567`.
pub fn count(n: impl Into<i128>) -> String {
    let n = n.into();
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 {
        format!("-{out}")
    } else {
        out
    }
}

/// `3h 12m`, `45s`: a duration in the two largest units that matter.
pub fn duration(secs: impl Into<i128>) -> String {
    let secs = secs.into().max(0);
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, _) => format!("{m}m {s}s"),
        (0, _, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

/// A timestamp relative to `now`: `in 4m 10s`, `2h 3m ago`.
pub fn relative(at: time::OffsetDateTime, now: time::OffsetDateTime) -> String {
    let delta = (at - now).whole_seconds();
    if delta >= 0 {
        format!("in {}", duration(delta))
    } else {
        format!("{} ago", duration(-delta))
    }
}

/// An infohash shortened for a table: the first 12 hex digits.
pub fn short_hash(hex: &str) -> &str {
    // By character: the daemon's data is not trusted to be ASCII.
    hex.char_indices().nth(12).map_or(hex, |(at, _)| &hex[..at])
}

/// `2026-09-27 14:03`: a timestamp in UTC, to the minute.
pub fn when(at: time::OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        at.year(),
        at.month() as u8,
        at.day(),
        at.hour(),
        at.minute()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_read_the_way_an_operator_expects() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(3_i64 * 1024 * 1024 * 1024), "3.0 GiB");
        assert_eq!(bytes(1_048_575), "1.0 MiB", "not 1024.0 KiB");
        assert_eq!(bytes(1_048_524), "1023.9 KiB");
        assert_eq!(bytes(1024), "1.0 KiB");
        assert_eq!(bytes(i64::MAX), "8.0 EiB");
        assert_eq!(bytes(1_i128 << 70), "1024.0 EiB", "no larger unit to use");
        assert_eq!(percent(f64::NAN), "—");
        assert_eq!(percent(f64::INFINITY), "100.0%");
        assert_eq!(rate(0), "—");
        assert_eq!(rate(2048), "2.0 KiB/s");
        assert_eq!(percent(0.875), "87.5%");
        assert_eq!(percent(2.0), "100.0%");
        assert_eq!(count(1_234_567), "1,234,567");
        assert_eq!(count(-1000), "-1,000");
        assert_eq!(count(12), "12");
        assert_eq!(duration(45), "45s");
        assert_eq!(duration(125), "2m 5s");
        assert_eq!(duration(3 * 3600 + 720), "3h 12m");
        assert_eq!(duration(2 * 86_400 + 3600), "2d 1h");
        assert_eq!(short_hash("0123456789abcdef0123"), "0123456789ab");
    }

    proptest::proptest! {
        /// No size reads as 1024 or more of a unit that has a larger one.
        #[test]
        fn a_size_never_reads_as_1024_of_a_unit(n in 0i64..) {
            let shown = bytes(n);
            let (number, unit) = shown.split_once(' ').unwrap();
            let number: f64 = number.parse().unwrap();
            proptest::prop_assert!(unit == "EiB" || number < 1024.0, "{} read as {}", n, shown);
        }

        /// Any finite fraction, in range or not, reads as a percentage
        /// between 0 and 100 with one decimal.
        #[test]
        fn a_percent_of_any_finite_fraction_is_within_0_to_100(
            fraction in proptest::num::f64::NORMAL
                | proptest::num::f64::SUBNORMAL
                | proptest::num::f64::ZERO
        ) {
            let shown = percent(fraction);
            let number = shown
                .strip_suffix('%')
                .and_then(|n| n.parse::<f64>().ok())
                .unwrap_or_else(|| panic!("{fraction} read as {shown:?}"));
            proptest::prop_assert!((0.0..=100.0).contains(&number), "{fraction} read as {shown}");
            let decimals = shown.trim_end_matches('%').split_once('.').map(|(_, d)| d.len());
            proptest::prop_assert_eq!(decimals, Some(1), "{}", shown);
        }
    }
}
