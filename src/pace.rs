//! Compares how much of a quota window is used with how much of it has passed.
use std::time::{Duration, SystemTime};

use windows::Win32::Foundation::SYSTEMTIME;

use crate::localization::LanguageId;
use crate::models::UsageSection;
use crate::native_interop::system_time_to_local;
use crate::poller::format_percent;

/// The share of a window that must pass before its average rate means much.
const MIN_FORECAST_ELAPSED: f64 = 0.1;
/// Tolerated difference between this clock and the provider's.
const CLOCK_SLACK: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Forecast {
    RunsOut(SystemTime),
    Lasts,
}

fn window_length(weekly: bool) -> Duration {
    Duration::from_secs(if weekly { 7 * 86_400 } else { 5 * 3_600 })
}

/// The fraction of the window that has passed. `None` without a current window.
pub fn elapsed(section: &UsageSection, weekly: bool, now: SystemTime) -> Option<f64> {
    if !section.has_reading() {
        return None;
    }
    let window = window_length(weekly);
    let left = section.resets_at?.duration_since(now).ok()?;
    if left.is_zero() || left > window + CLOCK_SLACK {
        return None;
    }
    Some((1.0 - left.as_secs_f64() / window.as_secs_f64()).max(0.0))
}

/// Extends the average rate up to the reading at `observed_at` in a straight line.
pub fn forecast(
    section: &UsageSection,
    weekly: bool,
    observed_at: SystemTime,
    now: SystemTime,
) -> Option<Forecast> {
    let passed = elapsed(section, weekly, observed_at)?;
    let used = section.percentage;
    if passed < MIN_FORECAST_ELAPSED || used >= 100.0 {
        return None;
    }
    if used <= 0.0 {
        return Some(Forecast::Lasts);
    }
    let window = window_length(weekly);
    let exhausted_after = passed * 100.0 / used;
    if exhausted_after >= 1.0 {
        return Some(Forecast::Lasts);
    }
    let left = window.mul_f64(1.0 - exhausted_after);
    Some(Forecast::RunsOut(
        section.resets_at?.checked_sub(left)?.max(now),
    ))
}

/// Tooltip line for one window of a current reading.
pub fn describe(
    section: &UsageSection,
    weekly: bool,
    observed_at: SystemTime,
    now: SystemTime,
    language: LanguageId,
) -> Option<String> {
    let passed = format_percent(elapsed(section, weekly, now)? * 100.0);
    let used = format_percent(section.percentage);
    let mut text = match (language, weekly) {
        (LanguageId::SimplifiedChinese, false) => {
            format!("5 小时额度：已用 {used}，时间已过 {passed}。")
        }
        (LanguageId::SimplifiedChinese, true) => {
            format!("周额度：已用 {used}，时间已过 {passed}。")
        }
        (LanguageId::TraditionalChinese, false) => {
            format!("5 小時額度：已用 {used}，時間已過 {passed}。")
        }
        (LanguageId::TraditionalChinese, true) => {
            format!("每週額度：已用 {used}，時間已過 {passed}。")
        }
        (_, false) => format!("5-hour: {used} used, {passed} of the time gone."),
        (_, true) => format!("Weekly: {used} used, {passed} of the time gone."),
    };
    match forecast(section, weekly, observed_at, now) {
        Some(Forecast::Lasts) => text.push_str(match language {
            LanguageId::SimplifiedChinese => "按此速度可用到重置。",
            LanguageId::TraditionalChinese => "依此速度可用到重置。",
            _ => " At this pace it will last until the reset.",
        }),
        Some(Forecast::RunsOut(at)) => {
            // Round to the precision a straight line can support.
            let rounding = Duration::from_secs(if weekly { 1_800 } else { 150 });
            let at = system_time_to_local(at + rounding)?;
            let today = system_time_to_local(now)?;
            let reset = system_time_to_local(section.resets_at?)?;
            text.push_str(&runs_out_text(at, today, reset, weekly, language));
        }
        None => {}
    }
    Some(text)
}

fn runs_out_text(
    at: SYSTEMTIME,
    today: SYSTEMTIME,
    reset: SYSTEMTIME,
    weekly: bool,
    language: LanguageId,
) -> String {
    let is_today = (at.wYear, at.wMonth, at.wDay) == (today.wYear, today.wMonth, today.wDay);
    let minute = at.wMinute / 5 * 5;
    let chinese = match language {
        LanguageId::SimplifiedChinese => Some(("按此速度，约", "用完，早于重置时间。")),
        LanguageId::TraditionalChinese => Some(("依此速度，約", "用完，早於重置時間。")),
        _ => None,
    };
    if let Some((start, end)) = chinese {
        let when = if weekly {
            format!("{:02}/{:02} {:02}:00", at.wMonth, at.wDay, at.wHour)
        } else {
            format!("{:02}:{minute:02}", at.wHour)
        };
        return format!("{start} {when} {end}");
    }
    let hour = match at.wHour % 12 {
        0 => 12,
        hour => hour,
    };
    let half = if at.wHour < 12 { "AM" } else { "PM" };
    if weekly {
        let day = if is_today {
            "today"
        } else {
            weekday(at.wDayOfWeek)
        };
        format!(
            " At this pace you'll run out {day} around {hour} {half}, before {}'s reset.",
            weekday(reset.wDayOfWeek)
        )
    } else {
        format!(" At this pace you'll run out around {hour}:{minute:02} {half}, before the reset.")
    }
}

fn weekday(day: u16) -> &'static str {
    [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ][usize::from(day % 7)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    const HOUR: u64 = 3_600;

    fn at(hours: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(2_000_000_000 + hours * HOUR)
    }

    fn weekly(used: f64) -> UsageSection {
        UsageSection::reported(used, Some(at(168)))
    }

    #[test]
    fn elapsed_follows_the_window() {
        assert_eq!(elapsed(&weekly(40.0), true, at(0)), Some(0.0));
        assert_eq!(elapsed(&weekly(40.0), true, at(42)), Some(0.25));
        assert_eq!(elapsed(&weekly(40.0), true, at(168)), None);
        assert_eq!(elapsed(&weekly(40.0), true, at(200)), None);
        // Not a five-hour window, no reset time, no reading.
        assert_eq!(elapsed(&weekly(40.0), false, at(0)), None);
        assert_eq!(
            elapsed(&UsageSection::reported(1.0, None), true, at(0)),
            None
        );
        assert_eq!(elapsed(&UsageSection::default(), true, at(0)), None);
    }

    #[test]
    fn forecast_extends_the_average_rate() {
        // Half used after 42 of 168 hours: gone after 84.
        let Some(Forecast::RunsOut(time)) = forecast(&weekly(50.0), true, at(42), at(42)) else {
            panic!("expected a run-out time");
        };
        let error = time.duration_since(at(84)).unwrap_or_else(|e| e.duration());
        assert!(error < Duration::from_secs(1));
        // A reading made earlier keeps its own rate.
        assert_eq!(
            forecast(&weekly(50.0), true, at(42), at(43)),
            forecast(&weekly(50.0), true, at(42), at(42))
        );
        for used in [0.0, 10.0, 25.0] {
            assert_eq!(
                forecast(&weekly(used), true, at(42), at(42)),
                Some(Forecast::Lasts)
            );
        }
    }

    #[test]
    fn forecast_waits_for_enough_data() {
        assert_eq!(forecast(&weekly(50.0), true, at(16), at(16)), None);
        assert!(forecast(&weekly(50.0), true, at(17), at(17)).is_some());
        assert_eq!(forecast(&weekly(100.0), true, at(42), at(42)), None);
        let line = describe(&weekly(3.0), true, at(8), at(8), LanguageId::English);
        assert_eq!(
            line.as_deref(),
            Some("Weekly: 3% used, 5% of the time gone.")
        );
    }

    #[test]
    fn run_out_text_names_the_day_and_time() {
        let today = SYSTEMTIME {
            wYear: 2026,
            wMonth: 12,
            wDay: 17,
            wDayOfWeek: 4,
            wHour: 11,
            ..Default::default()
        };
        let sunday = SYSTEMTIME {
            wDay: 20,
            wDayOfWeek: 0,
            wHour: 15,
            wMinute: 25,
            ..today
        };
        let reset = SYSTEMTIME {
            wDay: 22,
            wDayOfWeek: 2,
            ..today
        };
        let english = LanguageId::English;
        assert_eq!(
            runs_out_text(sunday, today, reset, true, english),
            " At this pace you'll run out Sunday around 3 PM, before Tuesday's reset."
        );
        assert_eq!(
            runs_out_text(today, today, reset, true, english),
            " At this pace you'll run out today around 11 AM, before Tuesday's reset."
        );
        let noon = SYSTEMTIME {
            wHour: 12,
            wMinute: 48,
            ..today
        };
        assert_eq!(
            runs_out_text(noon, today, reset, false, english),
            " At this pace you'll run out around 12:45 PM, before the reset."
        );
        assert_eq!(
            runs_out_text(sunday, today, reset, true, LanguageId::SimplifiedChinese),
            "按此速度，约 12/20 15:00 用完，早于重置时间。"
        );
    }
}
