use chrono::{DateTime, FixedOffset, NaiveDate, NaiveTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

const ICT_OFFSET_SECS: i32 = 7 * 3600;

/// A calendar day in Indochina Time (UTC+07:00). The daily caps start again at each midnight ICT.
///
/// Indochina Time has no daylight saving time, so each day has 24 hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IctDay(NaiveDate);

impl IctDay {
    pub fn of(at: DateTime<Utc>) -> Self {
        let ict = FixedOffset::east_opt(ICT_OFFSET_SECS).expect("UTC+07:00 is a valid offset");
        Self(at.with_timezone(&ict).date_naive())
    }

    pub fn from_date(date: NaiveDate) -> Self {
        Self(date)
    }

    pub fn date(self) -> NaiveDate {
        self.0
    }

    /// Midnight ICT, the first instant of the day.
    pub fn start(self) -> DateTime<Utc> {
        self.0.and_time(NaiveTime::MIN).and_utc() - TimeDelta::seconds(ICT_OFFSET_SECS.into())
    }

    /// The next midnight ICT, which is not part of the day.
    pub fn end(self) -> DateTime<Utc> {
        self.start() + TimeDelta::days(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day_at(utc: &str) -> String {
        IctDay::of(utc.parse().unwrap()).date().to_string()
    }

    #[test]
    fn the_day_changes_at_midnight_ict() {
        assert_eq!(day_at("2026-12-24T16:59:59.999999999Z"), "2026-12-24");
        assert_eq!(day_at("2026-12-24T17:00:00Z"), "2026-12-25");
        assert_eq!(day_at("2026-12-25T16:59:59.999999999Z"), "2026-12-25");
        // Midnight UTC is 07:00 ICT, which changes nothing.
        assert_eq!(day_at("2026-12-25T00:00:00Z"), "2026-12-25");
        // The end of a year and a leap day.
        assert_eq!(day_at("2026-12-31T17:00:00Z"), "2027-01-01");
        assert_eq!(day_at("2028-02-28T17:00:00Z"), "2028-02-29");
        assert_eq!(day_at("2028-02-29T17:00:00Z"), "2028-03-01");
    }

    #[test]
    fn a_day_starts_where_the_day_before_it_ends() {
        let day = IctDay::of("2026-12-25T03:00:00Z".parse().unwrap());
        assert_eq!(day.start().to_rfc3339(), "2026-12-24T17:00:00+00:00");
        assert_eq!(day.end().to_rfc3339(), "2026-12-25T17:00:00+00:00");
        assert_eq!(IctDay::of(day.start()), day);
        assert_eq!(IctDay::of(day.end()).start(), day.end());
        assert_eq!(serde_json::to_string(&day).unwrap(), "\"2026-12-25\"");
    }
}
