use chrono::{DateTime, Datelike, TimeDelta, TimeZone, Utc};
use gateway_store::StoreError;
use serde::{Deserialize, Serialize};

use crate::model::limit_applies;

/// Bangkok is UTC+7 all year.
const ICT_OFFSET: TimeDelta = TimeDelta::hours(7);

/// Length and start of a quota window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowKind {
    /// Opens with the first use and lasts five hours.
    FiveHour,
    /// The calendar day in Bangkok (ICT).
    Daily,
    /// Opens with the first use and lasts seven days.
    Weekly,
    /// The calendar month in Bangkok (ICT).
    Monthly,
}

impl WindowKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FiveHour => "five_hour",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
        }
    }

    /// End of the window that a first use at `at` opens.
    pub fn end_from(self, at: DateTime<Utc>) -> DateTime<Utc> {
        let ict = at.checked_add_signed(ICT_OFFSET).map(|t| t.date_naive());
        let ict_midnight = |day: chrono::NaiveDate| {
            Utc.from_utc_datetime(&day.and_time(chrono::NaiveTime::MIN)) - ICT_OFFSET
        };
        let end = match self {
            Self::FiveHour => at.checked_add_signed(TimeDelta::hours(5)),
            Self::Weekly => at.checked_add_signed(TimeDelta::days(7)),
            Self::Daily => ict.and_then(|day| day.succ_opt()).map(ict_midnight),
            Self::Monthly => ict
                .and_then(|day| day.with_day(1))
                .and_then(|first| first.checked_add_months(chrono::Months::new(1)))
                .map(ict_midnight),
        };
        end.unwrap_or(DateTime::<Utc>::MAX_UTC)
    }
}

/// Where the figure of a window comes from. A window of each source can exist for the same kind and
/// model. They are kept apart, and both limit the account.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaUse {
    /// The provider said how much is used.
    Reported {
        used_pct: f64,
        read_at: DateTime<Utc>,
    },
    /// The gateway counts tokens against a limit that the operator set.
    Counted { used_tokens: i64, limit_tokens: i64 },
}

/// Use of one quota window of an account.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaWindow {
    pub kind: WindowKind,
    /// The only model that this window limits. `None` limits every model.
    pub model: Option<String>,
    /// `None` when a counted window is not open yet, or when the provider gave no reset time.
    pub resets_at: Option<DateTime<Utc>>,
    pub usage: QuotaUse,
}

impl QuotaUse {
    pub(crate) fn source(&self) -> &'static str {
        match self {
            Self::Reported { .. } => "reported",
            Self::Counted { .. } => "counted",
        }
    }
}

impl QuotaWindow {
    pub(crate) fn applies_to(&self, model: Option<&str>) -> bool {
        limit_applies(self.model.as_deref(), model)
    }

    /// When the window ends. A reading without a reset time lasts at most one window length.
    fn ends_at(&self) -> Option<DateTime<Utc>> {
        match self.usage {
            QuotaUse::Reported { read_at, .. } => Some(
                self.resets_at
                    .unwrap_or_else(|| self.kind.end_from(read_at)),
            ),
            QuotaUse::Counted { .. } => self.resets_at,
        }
    }

    /// Percent used at `now`. A window that has ended is empty.
    pub fn used_pct(&self, now: DateTime<Utc>) -> f64 {
        if self.ends_at().is_none_or(|end| end <= now) {
            return 0.0;
        }
        match self.usage {
            QuotaUse::Reported { used_pct, .. } => used_pct,
            QuotaUse::Counted {
                used_tokens,
                limit_tokens,
            } => used_tokens as f64 / limit_tokens as f64 * 100.0,
        }
    }

    /// When this window stops holding the account back, if use is at or over `line_pct` now.
    ///
    /// A provider reading older than `max_age` never holds an account back. The quota may have
    /// changed since, and only a new request can tell.
    pub(crate) fn held_until(
        &self,
        line_pct: f64,
        max_age: TimeDelta,
        now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        if self.used_pct(now) < line_pct {
            return None;
        }
        let end = self.ends_at()?;
        let until = match self.usage {
            QuotaUse::Reported { read_at, .. } => {
                end.min(read_at.checked_add_signed(max_age).unwrap_or(end))
            }
            QuotaUse::Counted { .. } => end,
        };
        (until > now).then_some(until)
    }

    /// Adds tokens to a counted window. Opens a new window when the last one has ended.
    pub(crate) fn add_tokens(&mut self, tokens: i64, now: DateTime<Utc>) {
        if let QuotaUse::Counted { used_tokens, .. } = &mut self.usage {
            if self.resets_at.is_some_and(|end| end > now) {
                *used_tokens = used_tokens.saturating_add(tokens);
            } else {
                *used_tokens = tokens;
                self.resets_at = Some(self.kind.end_from(now));
            }
        }
    }
}

/// Quota use that a provider reported, for example in response headers.
#[derive(Debug, Clone, PartialEq)]
pub struct QuotaReading {
    pub kind: WindowKind,
    pub model: Option<String>,
    pub used_pct: f64,
    pub resets_at: Option<DateTime<Utc>>,
}

impl QuotaReading {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if !self.used_pct.is_finite() || self.used_pct < 0.0 {
            return Err(StoreError::InvalidInput(
                "used_pct must be a number of 0 or more".to_string(),
            ));
        }
        Ok(())
    }
}

/// Tokens that an account can use in one window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaLimit {
    pub kind: WindowKind,
    pub model: Option<String>,
    /// `None` removes the limit.
    pub limit_tokens: Option<i64>,
}

impl QuotaLimit {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if self.limit_tokens.is_some_and(|limit| limit < 1) {
            return Err(StoreError::InvalidInput(
                "limit_tokens must be at least 1".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::from_name;

    fn t(raw: &str) -> DateTime<Utc> {
        raw.parse().expect("test time")
    }

    fn reported(used_pct: f64, read_at: &str, resets_at: Option<&str>) -> QuotaWindow {
        QuotaWindow {
            kind: WindowKind::FiveHour,
            model: None,
            resets_at: resets_at.map(t),
            usage: QuotaUse::Reported {
                used_pct,
                read_at: t(read_at),
            },
        }
    }

    #[test]
    fn windows_end_at_the_right_time() {
        for (kind, at, end) in [
            (
                WindowKind::FiveHour,
                "2026-12-25T03:10:00Z",
                "2026-12-25T08:10:00Z",
            ),
            (
                WindowKind::Weekly,
                "2026-12-25T03:10:00Z",
                "2027-01-01T03:10:00Z",
            ),
            // Midnight in Bangkok is 17:00 UTC.
            (
                WindowKind::Daily,
                "2026-12-25T16:59:59Z",
                "2026-12-25T17:00:00Z",
            ),
            (
                WindowKind::Daily,
                "2026-12-25T17:00:00Z",
                "2026-12-26T17:00:00Z",
            ),
            // 31 December 17:00 UTC is 1 January in Bangkok.
            (
                WindowKind::Monthly,
                "2026-12-31T16:59:59Z",
                "2026-12-31T17:00:00Z",
            ),
            (
                WindowKind::Monthly,
                "2026-12-31T17:00:00Z",
                "2027-01-31T17:00:00Z",
            ),
            (
                WindowKind::Monthly,
                "2028-01-31T17:00:00Z",
                "2028-02-29T17:00:00Z",
            ),
        ] {
            assert_eq!(kind.end_from(t(at)), t(end), "{kind:?} from {at}");
        }
        for kind in [
            WindowKind::FiveHour,
            WindowKind::Daily,
            WindowKind::Weekly,
            WindowKind::Monthly,
        ] {
            let max = DateTime::<Utc>::MAX_UTC;
            assert_eq!(kind.end_from(max), max, "{kind:?} must not overflow");
            assert_eq!(from_name(kind.as_str()), Some(kind));
        }
    }

    #[test]
    fn a_window_that_has_ended_is_empty() {
        let w = reported(97.0, "2026-12-25T01:00:00Z", Some("2026-12-25T02:00:00Z"));
        assert_eq!(w.used_pct(t("2026-12-25T01:59:59Z")), 97.0);
        assert_eq!(w.used_pct(t("2026-12-25T02:00:00Z")), 0.0);

        let without_reset = reported(97.0, "2026-12-25T01:00:00Z", None);
        assert_eq!(without_reset.used_pct(t("2026-12-25T05:59:59Z")), 97.0);
        assert_eq!(without_reset.used_pct(t("2026-12-25T06:00:00Z")), 0.0);
    }

    #[test]
    fn an_old_reading_does_not_hold_an_account_back() {
        let w = reported(97.0, "2026-12-25T01:00:00Z", Some("2026-12-25T02:00:00Z"));
        let held = |now: &str, line: f64| w.held_until(line, TimeDelta::minutes(15), t(now));
        assert_eq!(
            held("2026-12-25T01:05:00Z", 97.0),
            Some(t("2026-12-25T01:15:00Z"))
        );
        assert_eq!(held("2026-12-25T01:05:00Z", 97.1), None);
        assert_eq!(held("2026-12-25T01:15:00Z", 97.0), None);

        // The window ends before the reading gets old.
        let late = reported(97.0, "2026-12-25T01:55:00Z", Some("2026-12-25T02:00:00Z"));
        assert_eq!(
            late.held_until(90.0, TimeDelta::minutes(15), t("2026-12-25T01:56:00Z")),
            Some(t("2026-12-25T02:00:00Z"))
        );
    }

    #[test]
    fn counted_tokens_start_again_after_the_reset() {
        let mut w = QuotaWindow {
            kind: WindowKind::Daily,
            model: None,
            resets_at: None,
            usage: QuotaUse::Counted {
                used_tokens: 0,
                limit_tokens: 200,
            },
        };
        assert_eq!(w.used_pct(t("2026-12-25T10:00:00Z")), 0.0);
        w.add_tokens(50, t("2026-12-25T10:00:00Z"));
        w.add_tokens(100, t("2026-12-25T16:59:59Z"));
        assert_eq!(w.used_pct(t("2026-12-25T16:59:59Z")), 75.0);
        assert_eq!(
            w.held_until(75.0, TimeDelta::zero(), t("2026-12-25T16:59:59Z")),
            Some(t("2026-12-25T17:00:00Z")),
            "a counted figure never gets old"
        );

        assert_eq!(w.used_pct(t("2026-12-25T17:00:00Z")), 0.0);
        w.add_tokens(20, t("2026-12-25T17:00:00Z"));
        assert_eq!(w.used_pct(t("2026-12-25T17:00:00Z")), 10.0);
        assert_eq!(w.resets_at, Some(t("2026-12-26T17:00:00Z")));

        w.add_tokens(i64::MAX, t("2026-12-25T18:00:00Z"));
        assert!(
            w.used_pct(t("2026-12-25T18:00:00Z")) > 100.0,
            "must not overflow"
        );
    }

    #[test]
    fn readings_and_limits_are_checked() {
        let reading = |used_pct| QuotaReading {
            kind: WindowKind::Weekly,
            model: None,
            used_pct,
            resets_at: None,
        };
        assert!(reading(0.0).validate().is_ok());
        assert!(reading(130.0).validate().is_ok());
        for bad in [-0.1, f64::NAN, f64::INFINITY] {
            assert!(reading(bad).validate().is_err(), "{bad}");
        }
        for (limit_tokens, ok) in [(None, true), (Some(1), true), (Some(0), false)] {
            let limit = QuotaLimit {
                kind: WindowKind::Daily,
                model: None,
                limit_tokens,
            };
            assert_eq!(limit.validate().is_ok(), ok);
        }
    }
}
