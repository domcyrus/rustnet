//! Formatting at the UI and serialization boundaries. Keep the existing
//! timestamp representations stable for consumers of logs and headless JSON.

use std::time::SystemTime;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

fn local_datetime(at: OffsetDateTime) -> Option<OffsetDateTime> {
    let offset = UtcOffset::local_offset_at(at).ok()?;
    at.checked_to_offset(offset)
}

/// Local wall-clock time for diagnostic filenames, with UTC as a fallback.
pub(crate) fn log_filename_time(at: SystemTime) -> String {
    let utc = OffsetDateTime::from(at);
    local_datetime(utc)
        .unwrap_or(utc)
        .format(format_description!(
            "[year]-[month]-[day]_[hour]-[minute]-[second]"
        ))
        .expect("fixed date and time format")
}

/// Local wall-clock time for health events. Resolve the offset at the event
/// time (not the current time), including across daylight-saving changes.
pub(crate) fn local_clock(at: SystemTime) -> String {
    let utc = OffsetDateTime::from(at);
    let local = local_datetime(utc);
    let clock = local
        .unwrap_or(utc)
        .format(format_description!("[hour]:[minute]:[second]"))
        .expect("fixed clock format");
    if local.is_some() {
        clock
    } else {
        format!("{clock} UTC")
    }
}

/// Headless schema timestamps always have three fractional digits and a Z suffix.
pub(crate) fn headless_time(at: SystemTime) -> String {
    OffsetDateTime::from(at)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))
        .expect("fixed UTC timestamp format")
}

/// Preserve Chrono's AutoSi precision and explicit +00:00 in JSON event logs.
pub(crate) fn json_log_time(at: SystemTime) -> String {
    let utc = OffsetDateTime::from(at);
    let base = utc
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]"
        ))
        .expect("fixed UTC timestamp format");
    let nanos = utc.nanosecond();
    if nanos == 0 {
        format!("{base}+00:00")
    } else if nanos.is_multiple_of(1_000_000) {
        format!("{base}.{:03}+00:00", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!("{base}.{:06}+00:00", nanos / 1_000)
    } else {
        format!("{base}.{nanos:09}+00:00")
    }
}

/// Keep the existing connection ID suffix, including timestamps before 1970.
pub(crate) fn unix_timestamp_parts(at: SystemTime) -> (i64, u32) {
    let utc = OffsetDateTime::from(at);
    (utc.unix_timestamp(), utc.nanosecond())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn headless_timestamps_keep_milliseconds_and_z() {
        assert_eq!(headless_time(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            headless_time(UNIX_EPOCH + Duration::from_nanos(123_456_789)),
            "1970-01-01T00:00:00.123Z"
        );
        assert_eq!(
            headless_time(UNIX_EPOCH - Duration::from_nanos(100)),
            "1969-12-31T23:59:59.999Z"
        );
    }

    #[test]
    fn json_event_timestamps_keep_auto_si_precision() {
        for (nanos, expected) in [
            (0, "1970-01-01T00:00:00+00:00"),
            (100_000_000, "1970-01-01T00:00:00.100+00:00"),
            (123_400_000, "1970-01-01T00:00:00.123400+00:00"),
            (123_456_700, "1970-01-01T00:00:00.123456700+00:00"),
        ] {
            assert_eq!(
                json_log_time(UNIX_EPOCH + Duration::from_nanos(nanos)),
                expected
            );
        }
    }

    // Windows SystemTime represents 100 ns ticks. Use exact instants on every target.
    #[test]
    fn connection_id_timestamp_parts_preserve_nanoseconds() {
        assert_eq!(
            unix_timestamp_parts(UNIX_EPOCH + Duration::new(42, 123_456_700)),
            (42, 123_456_700)
        );
        assert_eq!(
            unix_timestamp_parts(UNIX_EPOCH - Duration::from_nanos(100)),
            (-1, 999_999_900)
        );
    }

    #[test]
    fn local_formats_use_the_system_offset_or_explicit_utc_fallback() {
        let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let utc = OffsetDateTime::from(at);
        let local = local_datetime(utc);
        let expected = local.unwrap_or(utc);
        assert_eq!(
            log_filename_time(at),
            format!(
                "{:04}-{:02}-{:02}_{:02}-{:02}-{:02}",
                expected.year(),
                u8::from(expected.month()),
                expected.day(),
                expected.hour(),
                expected.minute(),
                expected.second(),
            )
        );
        let suffix = if local.is_some() { "" } else { " UTC" };
        assert_eq!(
            local_clock(at),
            format!(
                "{:02}:{:02}:{:02}{suffix}",
                expected.hour(),
                expected.minute(),
                expected.second(),
            )
        );
    }
}
