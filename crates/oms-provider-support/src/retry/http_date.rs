//! Pure-Rust HTTP `Retry-After` (`delta-seconds` and RFC 9110 `IMF-fixdate`) and
//! `retry-after-ms` header parsing clamped to [`crate::retry::HARD_MAX_DELAY`].

use std::{collections::BTreeMap, time::Duration};

use super::{HARD_MAX_DELAY, RetryPolicy, min_duration};

const IMF_FIXDATE_LEN: usize = 29;
const MILLIS_PER_SEC: u64 = 1_000;
const SECS_PER_MINUTE: i64 = 60;
const SECS_PER_HOUR: i64 = 3_600;
const SECS_PER_DAY: i64 = 86_400;

/// Reject non-HTAB ASCII control bytes (`< 0x20 && != '\t'`), DEL (`0x7F`), and non-ASCII bytes
/// (including C1 controls such as `\u{0085}`), then trim RFC 9110 HTTP OWS (`SP` / `HTAB`).
fn trim_http_header_value(header_value: &str) -> Option<&str> {
    if header_value
        .bytes()
        .any(|byte| (byte < 0x20 && byte != b'\t') || byte >= 0x7F)
    {
        return None;
    }
    let trimmed = header_value.trim_matches([' ', '\t']);
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Parse an HTTP `Retry-After` header value into a delay clamped to `max_delay` (and
/// [`HARD_MAX_DELAY`]).
///
/// Supports both:
/// - Non-negative delta-seconds (integer or fractional decimal seconds, e.g. `"5"`, `"0"`, `"1.5"`)
/// - RFC 9110 §5.6.7 `IMF-fixdate` timestamps (e.g. `"Wed, 21 Oct 2015 07:28:00 GMT"`)
///
/// Timestamps at or before `now_unix_ms` saturate to [`Duration::ZERO`]. Malformed values or
/// values containing non-HTAB control characters return `None`.
pub fn parse_retry_after(
    header_value: &str,
    now_unix_ms: u64,
    max_delay: Duration,
) -> Option<Duration> {
    let cap = min_duration(max_delay, HARD_MAX_DELAY);
    let trimmed = trim_http_header_value(header_value)?;

    if let Some(delta) = parse_delta_seconds(trimmed) {
        return Some(min_duration(delta, cap));
    }

    let target_unix_ms = parse_imf_fixdate_unix_ms(trimmed)?;
    let delta_ms = target_unix_ms.saturating_sub(now_unix_ms);
    Some(min_duration(Duration::from_millis(delta_ms), cap))
}

/// Parse a millisecond `retry-after-ms` header value (e.g. Anthropic) clamped to `max_delay`.
///
/// Malformed values or values containing non-HTAB control characters return `None`.
pub fn parse_retry_after_ms(header_value: &str, max_delay: Duration) -> Option<Duration> {
    let cap = min_duration(max_delay, HARD_MAX_DELAY);
    let trimmed = trim_http_header_value(header_value)?;
    if !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let millis = trimmed.parse::<u64>().unwrap_or(u64::MAX);
    Some(min_duration(Duration::from_millis(millis), cap))
}

/// Extract the largest valid retry delay from `retry-after-ms` and `retry-after` headers,
/// clamped to [`RetryPolicy::max_delay`].
pub fn parse_retry_after_headers(
    headers: &BTreeMap<String, String>,
    now_unix_ms: u64,
    policy: &RetryPolicy,
) -> Option<Duration> {
    let max_delay = policy.max_delay();
    let from_ms = header_value_ignore_ascii_case(headers, "retry-after-ms")
        .and_then(|value| parse_retry_after_ms(value, max_delay));
    let from_std = header_value_ignore_ascii_case(headers, "retry-after")
        .and_then(|value| parse_retry_after(value, now_unix_ms, max_delay));
    match (from_ms, from_std) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (Some(delay), None) | (None, Some(delay)) => Some(delay),
        (None, None) => None,
    }
}

pub(super) fn header_value_ignore_ascii_case<'a>(
    headers: &'a BTreeMap<String, String>,
    target: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(target))
        .map(|(_, value)| value.as_str())
}

fn parse_delta_seconds(trimmed: &str) -> Option<Duration> {
    if trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        let secs = trimmed.parse::<u64>().unwrap_or(u64::MAX);
        return Some(Duration::from_secs(secs));
    }
    let (whole_str, frac_str) = trimmed.split_once('.')?;
    if whole_str.is_empty()
        || frac_str.is_empty()
        || !whole_str.bytes().all(|byte| byte.is_ascii_digit())
        || !frac_str.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let whole_secs = whole_str.parse::<u64>().unwrap_or(u64::MAX);
    let mut frac_ms: u64 = 0;
    let mut round_up = false;
    let mut places: u32 = 0;
    for byte in frac_str.bytes() {
        let digit = u64::from(byte.saturating_sub(b'0'));
        if places < 3 {
            frac_ms = frac_ms.saturating_mul(10).saturating_add(digit);
            places = places.saturating_add(1);
        } else if digit > 0 {
            round_up = true;
        }
    }
    while places < 3 {
        frac_ms = frac_ms.saturating_mul(10);
        places = places.saturating_add(1);
    }
    if round_up {
        frac_ms = frac_ms.saturating_add(1);
    }
    let total_ms = whole_secs
        .saturating_mul(MILLIS_PER_SEC)
        .saturating_add(frac_ms);
    Some(Duration::from_millis(total_ms))
}

/// Parse an RFC 9110 §5.6.7 `IMF-fixdate` (`Day, DD Mon YYYY HH:MM:SS GMT`) into Unix ms.
fn parse_imf_fixdate_unix_ms(input: &str) -> Option<u64> {
    if input.len() != IMF_FIXDATE_LEN || !input.is_ascii() {
        return None;
    }
    let bytes = input.as_bytes();
    let day_name = input.get(0..3)?;
    if !matches!(
        day_name,
        "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"
    ) {
        return None;
    }
    if bytes.get(3) != Some(&b',')
        || bytes.get(4) != Some(&b' ')
        || bytes.get(7) != Some(&b' ')
        || bytes.get(11) != Some(&b' ')
        || bytes.get(16) != Some(&b' ')
        || bytes.get(19) != Some(&b':')
        || bytes.get(22) != Some(&b':')
        || bytes.get(25) != Some(&b' ')
        || input.get(26..29) != Some("GMT")
    {
        return None;
    }

    let day = parse_ascii_u32(input.get(5..7)?)?;
    let month = parse_month_name(input.get(8..11)?)?;
    let year = parse_ascii_u32(input.get(12..16)?)?;
    let hour = parse_ascii_u32(input.get(17..19)?)?;
    let minute = parse_ascii_u32(input.get(20..22)?)?;
    let second = parse_ascii_u32(input.get(23..25)?)?;

    if year < 1970 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }

    let days_since_epoch = days_from_civil(year, month, day)?;
    if days_since_epoch < 0 {
        return None;
    }
    let total_secs = days_since_epoch
        .checked_mul(SECS_PER_DAY)?
        .checked_add(i64::from(hour).checked_mul(SECS_PER_HOUR)?)?
        .checked_add(i64::from(minute).checked_mul(SECS_PER_MINUTE)?)?
        .checked_add(i64::from(second))?;
    let secs_u64 = u64::try_from(total_secs).ok()?;
    secs_u64.checked_mul(MILLIS_PER_SEC)
}

fn parse_ascii_u32(segment: &str) -> Option<u32> {
    if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    segment.parse::<u32>().ok()
}

fn parse_month_name(month: &str) -> Option<u32> {
    match month {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Howard Hinnant's Gregorian calendar civil-date to Unix days conversion using checked math.
fn days_from_civil(year: u32, month: u32, day: u32) -> Option<i64> {
    let adjusted_year = i64::from(year).checked_sub(i64::from(month <= 2))?;
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year.rem_euclid(400);
    let shifted_month = if month > 2 {
        i64::from(month).checked_sub(3)?
    } else {
        i64::from(month).checked_add(9)?
    };
    let day_of_year = shifted_month
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(i64::from(day))?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era / 4)?
        .checked_sub(year_of_era / 100)?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_retry_after_handles_delta_seconds_imf_fixdate_and_clamping() {
        let cap = Duration::from_secs(30);
        // 2015-10-21T07:27:50Z in Unix ms (10 seconds before 07:28:00 GMT).
        let now_ms: u64 = 1_445_412_470_000;

        assert_eq!(parse_retry_after("0", now_ms, cap), Some(Duration::ZERO));
        assert_eq!(
            parse_retry_after("12", now_ms, cap),
            Some(Duration::from_secs(12))
        );
        assert_eq!(
            parse_retry_after(" 1.25 ", now_ms, cap),
            Some(Duration::from_millis(1_250))
        );
        assert_eq!(
            parse_retry_after("1.0001", now_ms, cap),
            Some(Duration::from_millis(1_001))
        );
        assert_eq!(
            parse_retry_after("9999999999999999999999", now_ms, cap),
            Some(cap)
        );
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now_ms, cap),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2015 07:35:00 GMT", now_ms, cap),
            Some(cap)
        );
        // Past timestamp saturates to zero.
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now_ms + 60_000, cap),
            Some(Duration::ZERO)
        );
        // Leap day 2024-02-29T00:00:05 GMT (5s after 00:00:00 GMT = 1_709_164_800_000 ms).
        assert_eq!(
            parse_retry_after("Thu, 29 Feb 2024 00:00:05 GMT", 1_709_164_800_000, cap),
            Some(Duration::from_secs(5))
        );

        for malformed in [
            "",
            "-5",
            "abc",
            "5\r\nX-Injected: 1",
            "\x0c5",
            "\x0b5",
            "5\x7f",
            "5\0",
            "\u{0085}5",
            "Wed, 29 Feb 2023 00:00:00 GMT",
            "Wed, 31 Apr 2024 00:00:00 GMT",
            "Wed, 21 Oct 2015 24:00:00 GMT",
            "Wed, 21 Oct 2015 07:28:00 UTC",
            "Xxx, 21 Oct 2015 07:28:00 GMT",
        ] {
            assert_eq!(
                parse_retry_after(malformed, now_ms, cap),
                None,
                "expected None for {malformed:?}"
            );
        }
    }

    #[test]
    fn parse_retry_after_and_ms_reject_control_characters_and_allow_http_ows() {
        let cap = Duration::from_secs(30);
        let now_ms: u64 = 1_445_412_470_000;

        assert_eq!(
            parse_retry_after("\t5\t", now_ms, cap),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            parse_retry_after_ms(" \t500\t ", cap),
            Some(Duration::from_millis(500))
        );

        for injected in [
            "",
            "   ",
            "500\r\n",
            "500\r",
            "500\n",
            "\r\n500",
            "\x0b500",
            "\x0c500",
            "500\x0c",
            "500\x1b",
            "500\x7f",
            "500\0",
            "\u{0085}500",
        ] {
            assert_eq!(
                parse_retry_after_ms(injected, cap),
                None,
                "expected parse_retry_after_ms to reject {injected:?}"
            );
            assert_eq!(
                parse_retry_after(injected, now_ms, cap),
                None,
                "expected parse_retry_after to reject {injected:?}"
            );
        }
    }
}
