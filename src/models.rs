use std::time::SystemTime;

#[derive(Clone, Debug, Default)]
pub struct UsageSection {
    pub percentage: f64,
    pub resets_at: Option<SystemTime>,
    reported: bool,
}

impl UsageSection {
    pub fn reported(percentage: f64, resets_at: Option<SystemTime>) -> Self {
        Self {
            percentage,
            resets_at,
            reported: true,
        }
    }

    pub fn has_reading(&self) -> bool {
        self.reported && self.percentage.is_finite()
    }
}

#[derive(Clone, Debug, Default)]
pub struct UsageData {
    pub session: UsageSection,
    pub weekly: UsageSection,
}

#[derive(Clone, Debug, Default)]
pub struct AppUsageData {
    pub usage: Option<UsageData>,
}

/// The service whose quota is polled and displayed. Only one is active.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    #[default]
    Codex,
    Claude,
}

impl Provider {
    /// Product names are not translated.
    pub fn name(self) -> &'static str {
        match self {
            Self::Codex => "Codex",
            Self::Claude => "Claude Code",
        }
    }

    /// Shortest regular polling interval. Anthropic answers 429 when usage is
    /// requested every minute, and other Claude apps share the allowance.
    pub fn min_interval_ms(self) -> u32 {
        match self {
            Self::Codex => 0,
            Self::Claude => 300_000,
        }
    }

    /// Prefix of persisted alert records.
    pub fn key(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaDisplayMode {
    Used,
    #[default]
    Remaining,
}

impl QuotaDisplayMode {
    pub fn percentage(self, used: f64) -> f64 {
        match self {
            Self::Used => used.clamp(0.0, 100.0),
            Self::Remaining => (100.0 - used).clamp(0.0, 100.0),
        }
    }
}
