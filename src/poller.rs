//! Quota adapter for the supported services.

use crate::app_server;
use crate::claude_usage;
use crate::localization::Strings;
use crate::models::{QuotaDisplayMode, UsageData, UsageSection};
use std::time::{Duration, SystemTime};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollError {
    AuthRequired,
    #[allow(dead_code)]
    NoCredentials,
    #[allow(dead_code)]
    TokenExpired,
    #[allow(dead_code)]
    NetworkUnavailable,
    #[allow(dead_code)]
    RateLimited(Option<u32>),
    #[allow(dead_code)]
    ServerError,
    RequestFailed,
    /// The official client answered but could not fetch current figures.
    UsageUnavailable,
    ApprovalRequired,
    ExecutableChanged,
}
impl PollError {}

pub fn poll_codex(
    identity: Option<&app_server::ApprovedExecutable>,
) -> Result<UsageData, PollError> {
    let identity = identity.ok_or(PollError::ApprovalRequired)?;
    app_server::read_rate_limits(identity).map_err(app_server_error)
}

pub fn poll_claude() -> Result<UsageData, PollError> {
    claude_usage::read_usage().map_err(app_server_error)
}

pub fn format_quota_line(
    section: &UsageSection,
    strings: Strings,
    mode: QuotaDisplayMode,
    now: SystemTime,
) -> String {
    if !section.has_reading() {
        return "--".to_string();
    }
    let pct = format_percent(mode.percentage(section.percentage));
    let Some(reset) = section.resets_at else {
        return pct;
    };
    let countdown = match reset.duration_since(now) {
        Ok(remaining) => format_countdown_from_secs(remaining.as_secs(), strings),
        Err(_) => strings.now.to_string(),
    };
    format!("{pct} · {countdown}")
}
pub fn format_percent(value: f64) -> String {
    let value = if value.is_finite() {
        value.clamp(0.0, 100.0)
    } else {
        0.0
    };
    if value > 0.0 && value < 1.0 {
        "<1%".to_string()
    } else if value > 99.0 && value < 100.0 {
        "99%".to_string()
    } else {
        format!("{:.0}%", value.round_ties_even())
    }
}
pub fn remaining_percentage(used_percentage: f64) -> f64 {
    (100.0 - used_percentage).clamp(0.0, 100.0)
}
pub fn time_until_display_change(resets_at: Option<SystemTime>) -> Option<Duration> {
    let remaining = resets_at?.duration_since(SystemTime::now()).ok()?;
    let seconds = remaining.as_secs();
    Some(Duration::from_secs(if seconds >= 86_400 {
        seconds / 86_400 * 86_400
    } else if seconds >= 3_600 {
        seconds / 3_600 * 3_600
    } else if seconds >= 60 {
        seconds / 60 * 60
    } else {
        seconds
    }))
}
fn format_countdown_from_secs(total_secs: u64, strings: Strings) -> String {
    let mins = total_secs / 60;
    let hours = total_secs / 3600;
    let days = total_secs / 86400;
    if days >= 1 {
        format!("{days}{}", strings.day_suffix)
    } else if hours >= 1 {
        format!("{hours}{}", strings.hour_suffix)
    } else if mins >= 1 {
        format!("{mins}{}", strings.minute_suffix)
    } else {
        format!("{total_secs}{}", strings.second_suffix)
    }
}
pub fn app_server_error(error: app_server::AppServerError) -> PollError {
    use app_server::AppServerError;
    match error {
        AppServerError::CompatibilityRequired => PollError::ApprovalRequired,
        AppServerError::InvalidIdentity
        | AppServerError::IdentityPathNotCanonical
        | AppServerError::ExecutableMissing
        | AppServerError::HashMismatch
        | AppServerError::UntrustedPublisher
        | AppServerError::VersionMismatch => PollError::ExecutableChanged,
        AppServerError::AuthenticationRequired => PollError::AuthRequired,
        AppServerError::UsageUnavailable => PollError::UsageUnavailable,
        _ => PollError::RequestFailed,
    }
}
