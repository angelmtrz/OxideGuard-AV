use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A moment in time, in UTC, with a precision of one second.
///
/// It is written as ISO 8601 (`2026-11-13T09:30:00Z`). That form always has
/// the same width, so the text sorts in the same order as the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

const SECONDS_PER_DAY: i64 = 86_400;

impl Timestamp {
    /// 0001-01-01T00:00:00Z.
    pub const MIN: Timestamp = Timestamp(-62_135_596_800);
    /// 9999-12-31T23:59:59Z.
    pub const MAX: Timestamp = Timestamp(253_402_300_799);

    /// Builds a timestamp from seconds since 1970-01-01T00:00:00Z. Values
    /// outside the years 1 to 9999 are brought to the nearest limit, so the
    /// text form always has four digits for the year.
    pub fn from_unix_seconds(seconds: i64) -> Self {
        Timestamp(seconds.clamp(Self::MIN.0, Self::MAX.0))
    }

    pub fn unix_seconds(self) -> i64 {
        self.0
    }

    pub fn from_system_time(time: SystemTime) -> Self {
        let seconds = match time.duration_since(UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
            Err(before) => {
                let before: Duration = before.duration();
                // Rounded towards the past, like the positive case.
                let whole = i64::try_from(before.as_secs()).unwrap_or(i64::MAX);
                let partial = i64::from(before.subsec_nanos() > 0);
                whole.saturating_add(partial).saturating_neg()
            }
        };
        Self::from_unix_seconds(seconds)
    }

    /// Parses `YYYY-MM-DDTHH:MM:SSZ`, or `YYYY-MM-DD` for the start of that
    /// day.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let (date, time) = match bytes.len() {
            10 => (bytes, None),
            20 => (&bytes[..10], Some(&bytes[10..])),
            _ => return None,
        };

        if date[4] != b'-' || date[7] != b'-' {
            return None;
        }
        let year = number(&date[..4])?;
        let month = number(&date[5..7])?;
        let day = number(&date[8..10])?;
        if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return None;
        }

        let seconds_of_day = match time {
            None => 0,
            Some(time) => {
                if time[0] != b'T' || time[3] != b':' || time[6] != b':' || time[9] != b'Z' {
                    return None;
                }
                let hour = number(&time[1..3])?;
                let minute = number(&time[4..6])?;
                let second = number(&time[7..9])?;
                if hour > 23 || minute > 59 || second > 59 {
                    return None;
                }
                hour * 3600 + minute * 60 + second
            }
        };

        Some(Timestamp(
            days_from_civil(year, month, day) * SECONDS_PER_DAY + seconds_of_day,
        ))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.0.div_euclid(SECONDS_PER_DAY);
        let seconds = self.0.rem_euclid(SECONDS_PER_DAY);
        let (year, month, day) = civil_from_days(days);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            seconds / 3600,
            seconds % 3600 / 60,
            seconds % 60
        )
    }
}

/// Parses a run of ASCII digits.
fn number(digits: &[u8]) -> Option<i64> {
    digits.iter().try_fold(0i64, |value, digit| {
        digit
            .is_ascii_digit()
            .then(|| value * 10 + i64::from(digit - b'0'))
    })
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 31,
    }
}

// The two conversions below are the well-known algorithms by Howard Hinnant
// for the proleptic Gregorian calendar. They count years from March, so the
// leap day is the last day of the year.

/// Days from 1970-01-01 to the given date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Date that is the given number of days after 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_moments_are_formatted_as_iso_8601() {
        let cases = [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_794_562_245, "2026-11-13T09:30:45Z"),
            (-1, "1969-12-31T23:59:59Z"),
            (4_107_542_399, "2100-02-28T23:59:59Z"),
        ];

        for (seconds, text) in cases {
            assert_eq!(Timestamp::from_unix_seconds(seconds).to_string(), text);
        }
    }

    #[test]
    fn text_round_trips() {
        for seconds in [0, 1, 86_399, 86_400, 951_782_400, 1_794_562_245, -86_401] {
            let timestamp = Timestamp::from_unix_seconds(seconds);

            assert_eq!(Timestamp::parse(&timestamp.to_string()), Some(timestamp));
        }
        assert_eq!(
            Timestamp::parse(&Timestamp::MIN.to_string()),
            Some(Timestamp::MIN)
        );
        assert_eq!(
            Timestamp::parse(&Timestamp::MAX.to_string()),
            Some(Timestamp::MAX)
        );
    }

    #[test]
    fn every_day_of_four_centuries_round_trips() {
        let start = days_from_civil(1900, 1, 1);
        let mut previous = civil_from_days(start - 1);

        for days in start..start + 146_097 {
            let date = civil_from_days(days);

            assert_eq!(days_from_civil(date.0, date.1, date.2), days);
            assert!(date > previous, "{date:?} should follow {previous:?}");
            previous = date;
        }
    }

    #[test]
    fn a_date_alone_is_the_start_of_the_day() {
        assert_eq!(
            Timestamp::parse("2026-11-13"),
            Timestamp::parse("2026-11-13T00:00:00Z")
        );
    }

    #[test]
    fn the_limits_have_a_four_digit_year() {
        assert_eq!(Timestamp::MIN.to_string(), "0001-01-01T00:00:00Z");
        assert_eq!(Timestamp::MAX.to_string(), "9999-12-31T23:59:59Z");
        assert_eq!(Timestamp::from_unix_seconds(i64::MIN), Timestamp::MIN);
        assert_eq!(Timestamp::from_unix_seconds(i64::MAX), Timestamp::MAX);
    }

    #[test]
    fn text_order_matches_time_order() {
        let earlier = Timestamp::from_unix_seconds(999_999_999);
        let later = Timestamp::from_unix_seconds(1_000_000_000);

        assert!(earlier < later);
        assert!(earlier.to_string() < later.to_string());
    }

    #[test]
    fn invalid_text_is_rejected() {
        let invalid = [
            "",
            "2026-11-13T09:30:45",
            "2026-11-13 09:30:45Z",
            "2026-13-01",
            "2026-02-29",
            "2026-04-31",
            "0000-01-01",
            "2026-11-13T24:00:00Z",
            "2026-11-13T09:60:00Z",
            "2026/11/13",
            "20261113",
            "2026-1a-13",
            "+026-11-13",
        ];

        for text in invalid {
            assert_eq!(Timestamp::parse(text), None, "{text}");
        }
    }

    #[test]
    fn system_time_is_converted_to_whole_seconds() {
        let after = UNIX_EPOCH + Duration::from_millis(1_500);
        let before = UNIX_EPOCH - Duration::from_millis(1_500);

        assert_eq!(Timestamp::from_system_time(after).unix_seconds(), 1);
        assert_eq!(Timestamp::from_system_time(before).unix_seconds(), -2);
    }
}
