//! Restricted Claude Code usage client.
//!
//! Mirrors the Codex app-server boundary: the official executable owns
//! authentication and network access, and this module sends it exactly one
//! fixed `get_usage` control request. No prompt is ever sent, so no inference
//! runs, and credential files are never opened.
//!
//! Claude Code replaces its own executable every few days, so trust is bound
//! to a fixed install path and Anthropic's Authenticode signature rather than
//! to a pinned hash.

use crate::app_server::{self, AppServerError};
use crate::models::{UsageData, UsageSection};
use serde::Deserialize;
use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Receiver;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::{
    szOID_ORGANIZATION_NAME, CertGetNameStringW, CERT_NAME_ATTR_TYPE,
};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};

const PUBLISHER: &str = "Anthropic, PBC";
const REQUEST_ID: &str = "usage";
/// Includes process startup. Generous because the official client may refresh
/// its own sign-in here, which should not be interrupted.
const USAGE_TIMEOUT: Duration = Duration::from_secs(20);
/// Safe mode disables hooks, plugins, MCP servers, skills and CLAUDE.md.
const INVOCATION: &str = "-p --input-format stream-json --output-format stream-json --verbose \
     --safe-mode --strict-mcp-config --setting-sources \"\" --tools \"\" \
     --no-session-persistence --no-chrome";

/// The native installer's location. Nothing is searched for on PATH.
fn executable_path() -> Option<PathBuf> {
    Some(
        dirs::home_dir()?
            .join(".local")
            .join("bin")
            .join("claude.exe"),
    )
}

/// Retrieve quota data using only the fixed usage request.
pub fn read_usage() -> Result<UsageData, AppServerError> {
    let path = executable_path().ok_or(AppServerError::ExecutableMissing)?;
    let executable = std::fs::canonicalize(path).map_err(|_| AppServerError::ExecutableMissing)?;
    // Deny writes, renames and deletion from verification until launch.
    let locked = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&executable)
        .map_err(|_| AppServerError::ExecutableMissing)?;
    verify_publisher(&locked, &executable)?;
    let workdir = dirs::config_dir()
        .ok_or(AppServerError::LaunchFailed)?
        .join("AIUsageMonitor")
        .join("claude-work");
    std::fs::create_dir_all(&workdir).map_err(|_| AppServerError::LaunchFailed)?;
    app_server::run_contained(
        &executable,
        locked,
        &workdir,
        INVOCATION,
        environment()?,
        exchange,
    )
    .and_then(|usage| usage_data(usage, SystemTime::now()))
}

/// Nothing else is inherited, so stray ANTHROPIC_* or CLAUDE_CODE_* variables
/// cannot redirect the request or change which account is used.
///
/// Do not set CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: it stops the client
/// from completing the usage request, leaving only its saved copy.
fn environment() -> Result<Vec<u16>, AppServerError> {
    let inherit = std::env::var_os;
    let fixed = |value: &str| Some(OsString::from(value));
    // Alphabetical, case-insensitive order as required by CreateProcessW.
    app_server::encode_environment([
        ("APPDATA", inherit("APPDATA")),
        ("CLAUDE_CONFIG_DIR", inherit("CLAUDE_CONFIG_DIR")),
        ("DISABLE_AUTOUPDATER", fixed("1")),
        ("DISABLE_ERROR_REPORTING", fixed("1")),
        ("DISABLE_TELEMETRY", fixed("1")),
        ("LOCALAPPDATA", inherit("LOCALAPPDATA")),
        ("SystemRoot", inherit("SystemRoot")),
        ("TEMP", inherit("TEMP")),
        ("TMP", inherit("TMP")),
        ("USERPROFILE", inherit("USERPROFILE")),
        ("WINDIR", inherit("WINDIR")),
    ])
}

/// Identity of a file that already passed signature verification.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    volume: u32,
    index: (u32, u32),
    size: (u32, u32),
    written: (u32, u32),
}

fn file_identity(file: &File) -> Result<FileIdentity, AppServerError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(|_| AppServerError::LaunchFailed)?;
    Ok(FileIdentity {
        volume: info.dwVolumeSerialNumber,
        index: (info.nFileIndexHigh, info.nFileIndexLow),
        size: (info.nFileSizeHigh, info.nFileSizeLow),
        written: (
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime,
        ),
    })
}

/// Verification hashes about 400 MB, so an unchanged file is checked once per
/// run of the monitor; a replaced or modified file is checked again.
fn verify_publisher(file: &File, path: &Path) -> Result<(), AppServerError> {
    static VERIFIED: Mutex<Option<FileIdentity>> = Mutex::new(None);
    let identity = file_identity(file)?;
    let mut verified = VERIFIED.lock().unwrap_or_else(|e| e.into_inner());
    if *verified == Some(identity) {
        return Ok(());
    }
    *verified = None;
    if signing_organization(file, path)?.as_deref() != Some(PUBLISHER) {
        return Err(AppServerError::UntrustedPublisher);
    }
    *verified = Some(identity);
    Ok(())
}

/// Organization in the signing certificate, or None unless Windows accepts the
/// embedded signature and its chain. Never goes online.
fn signing_organization(file: &File, path: &Path) -> Result<Option<String>, AppServerError> {
    let path = app_server::wide(path.as_os_str())?;
    let mut target = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        hFile: HANDLE(file.as_raw_handle()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut target },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let status = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        let organization = if status == 0 {
            signer_organization(&data)
        } else {
            None
        };
        // The verify call allocates state that must always be released.
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        Ok(organization)
    }
}

unsafe fn signer_organization(data: &WINTRUST_DATA) -> Option<String> {
    let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
    if provider.is_null() {
        return None;
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
    if signer.is_null() {
        return None;
    }
    let certificate = WTHelperGetProvCertFromChain(signer, 0);
    if certificate.is_null() || (*certificate).pCert.is_null() {
        return None;
    }
    let mut buffer = [0u16; 256];
    let length = CertGetNameStringW(
        (*certificate).pCert,
        CERT_NAME_ATTR_TYPE,
        0,
        Some(szOID_ORGANIZATION_NAME.0.cast()),
        Some(&mut buffer),
    ) as usize;
    // The returned length includes the terminating null.
    String::from_utf16(buffer.get(..length.checked_sub(1)?)?).ok()
}

// This is the only message sender for Claude Code.
fn exchange(
    writer: &mut File,
    rx: &Receiver<Result<Vec<u8>, AppServerError>>,
    limit: &AtomicBool,
) -> Result<UsageResponse, AppServerError> {
    send_request(writer)?;
    let deadline = Instant::now() + USAGE_TIMEOUT;
    loop {
        let line = app_server::receive_line(rx, limit, deadline)?;
        if let Some(usage) = parse_message(&line)? {
            return Ok(usage);
        }
    }
}

fn send_request(writer: &mut impl Write) -> Result<(), AppServerError> {
    // skip_behaviors keeps the client from scanning local transcripts.
    app_server::send_message(
        writer,
        serde_json::json!({
            "type": "control_request",
            "request_id": REQUEST_ID,
            "request": {"subtype": "get_usage", "skip_behaviors": true}
        }),
    )
}

/// None for messages that are not a control response, which the client may emit
/// at any time.
fn parse_message(line: &[u8]) -> Result<Option<UsageResponse>, AppServerError> {
    let mut message: serde_json::Value =
        serde_json::from_slice(line).map_err(|_| AppServerError::InvalidMessage)?;
    match message.get("type").and_then(|value| value.as_str()) {
        Some("control_response") => {}
        // Nothing was asked of the model, so a turn result is never expected.
        Some("result" | "assistant") | None => return Err(AppServerError::UnexpectedMessage),
        Some(_) => return Ok(None),
    }
    let response = message
        .get_mut("response")
        .ok_or(AppServerError::InvalidMessage)?;
    if response.get("request_id").and_then(|value| value.as_str()) != Some(REQUEST_ID) {
        return Err(AppServerError::UnexpectedMessage);
    }
    if response.get("subtype").and_then(|value| value.as_str()) != Some("success") {
        return Err(AppServerError::ProtocolError);
    }
    let body = response
        .get_mut("response")
        .map(serde_json::Value::take)
        .ok_or(AppServerError::InvalidMessage)?;
    serde_json::from_value(body)
        .map(Some)
        .map_err(|_| AppServerError::InvalidMessage)
}

#[derive(Debug, Deserialize)]
struct UsageResponse {
    rate_limits_available: bool,
    rate_limits: Option<RateLimits>,
}

#[derive(Debug, Deserialize)]
struct RateLimits {
    five_hour: Option<RateLimitWindow>,
    seven_day: Option<RateLimitWindow>,
    /// Only its presence matters, see `usage_data`.
    limits: Option<serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
struct RateLimitWindow {
    utilization: Option<f64>,
    resets_at: Option<String>,
}

fn usage_data(response: UsageResponse, now: SystemTime) -> Result<UsageData, AppServerError> {
    // Signed out, or signed in with an API key that has no plan limits.
    if !response.rate_limits_available {
        return Err(AppServerError::AuthenticationRequired);
    }
    // Available but absent means the client could not fetch them this time.
    let limits = response
        .rate_limits
        .ok_or(AppServerError::UsageUnavailable)?;
    // When its request fails the client answers from a saved copy of unknown
    // age. It drops `limits` from those answers, which is the only sign.
    if limits.limits.is_none() {
        return Err(AppServerError::UsageUnavailable);
    }
    Ok(UsageData {
        session: window(limits.five_hour, now)?,
        weekly: window(limits.seven_day, now)?,
    })
}

fn window(
    window: Option<RateLimitWindow>,
    now: SystemTime,
) -> Result<UsageSection, AppServerError> {
    let Some(window) = window else {
        return Ok(UsageSection::default());
    };
    let Some(used) = window.utilization else {
        return Ok(UsageSection::default());
    };
    if !used.is_finite() || used < 0.0 {
        return Err(AppServerError::InvalidQuota);
    }
    let reset = window
        .resets_at
        .map(|value| parse_timestamp(&value).ok_or(AppServerError::InvalidQuota))
        .transpose()?
        .filter(|reset| *reset > now);
    Ok(UsageSection::reported(used.min(100.0), reset))
}

/// Parse an RFC 3339 timestamp, rounded to the nearest second.
fn parse_timestamp(value: &str) -> Option<SystemTime> {
    let bytes = value.as_bytes();
    if !value.is_ascii() || bytes.len() < 20 {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let digits = value.get(range)?;
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut zone = &value[19..];
    let mut round_up = 0;
    if let Some(fraction) = zone.strip_prefix('.') {
        let digits = fraction
            .bytes()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        round_up = i64::from(fraction.as_bytes()[0] >= b'5');
        zone = &fraction[digits..];
    }
    let offset = match zone.as_bytes() {
        b"Z" | b"z" => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let start = value.len() - 5;
            let (hours, minutes) = (number(start..start + 2)?, number(start + 3..start + 5)?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            let seconds = hours * 3600 + minutes * 60;
            if *sign == b'-' {
                -seconds
            } else {
                seconds
            }
        }
        _ => return None,
    };
    // Days since 1970-01-01, counting years from March so leap days fall last.
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second + round_up - offset;
    UNIX_EPOCH.checked_add(Duration::from_secs(u64::try_from(seconds).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn epoch(value: &str) -> Option<u64> {
        parse_timestamp(value).map(|time| time.duration_since(UNIX_EPOCH).unwrap().as_secs())
    }

    fn response(body: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "usage", "response": body}
        }))
        .unwrap()
    }

    fn read(body: serde_json::Value) -> Result<UsageData, AppServerError> {
        let now = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        usage_data(parse_message(&response(body))?.unwrap(), now)
    }

    #[test]
    fn the_only_message_sent_is_a_usage_request_without_a_prompt() {
        let mut sent = Vec::new();
        send_request(&mut sent).unwrap();
        let lines: Vec<serde_json::Value> = sent
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        assert_eq!(
            lines,
            [serde_json::json!({
                "type": "control_request", "request_id": "usage",
                "request": {"subtype": "get_usage", "skip_behaviors": true}
            })]
        );
    }

    #[test]
    fn the_invocation_disables_customizations_and_tools() {
        assert_eq!(
            INVOCATION,
            "-p --input-format stream-json --output-format stream-json --verbose --safe-mode \
             --strict-mcp-config --setting-sources \"\" --tools \"\" --no-session-persistence \
             --no-chrome"
        );
    }

    #[test]
    fn timestamps_respect_offsets_fractions_and_leap_days() {
        assert_eq!(epoch("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(epoch("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(epoch("2024-02-29T12:00:00Z"), Some(1_709_208_000));
        assert_eq!(
            epoch("2024-02-29T14:30:00+02:30"),
            epoch("2024-02-29T12:00:00Z")
        );
        assert_eq!(
            epoch("2024-02-29T07:00:00-05:00"),
            epoch("2024-02-29T12:00:00Z")
        );
        assert_eq!(
            epoch("2026-12-13T18:19:59.999999+00:00"),
            epoch("2026-12-13T18:20:00Z")
        );
        assert_eq!(
            epoch("2026-12-13T18:20:00.285256+00:00"),
            epoch("2026-12-13T18:20:00Z")
        );
        for invalid in [
            "",
            "2026-12-13",
            "2026-12-13T18:20:00",
            "2026-13-13T18:20:00Z",
            "2026-12-13T18:20:00.Z",
            "2026-12-13T18:20:00+0000",
            "2026-12-13T18:20:00 UTC",
            "+026-12-13T18:20:00Z",
        ] {
            assert_eq!(epoch(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn reads_both_windows_and_ignores_unknown_fields() {
        let data = read(serde_json::json!({
            "subscription_type": "pro", "rate_limits_available": true, "future": {"x": 1},
            "rate_limits": {
                "five_hour": {"utilization": 2, "resets_at": "2026-12-13T18:20:00+00:00"},
                "seven_day": {"utilization": 36.7, "resets_at": "2026-12-15T15:00:00+00:00"},
                "seven_day_opus": null, "limits": [{"kind": "session", "percent": 2}]
            }
        }))
        .unwrap();
        assert_eq!(data.session.percentage, 2.0);
        assert_eq!(data.weekly.percentage, 36.7);
        assert_eq!(
            data.session.resets_at,
            parse_timestamp("2026-12-13T18:20:00Z")
        );
    }

    #[test]
    fn missing_windows_stay_unavailable_and_past_resets_are_dropped() {
        let data = read(serde_json::json!({
            "rate_limits_available": true,
            "rate_limits": {
                "five_hour": null, "limits": [],
                "seven_day": {"utilization": 120, "resets_at": "2020-01-01T00:00:00Z"}
            }
        }))
        .unwrap();
        assert!(!data.session.has_reading());
        assert_eq!(data.weekly.percentage, 100.0);
        assert_eq!(data.weekly.resets_at, None);
    }

    #[test]
    fn signed_out_is_distinct_from_a_failed_fetch_and_bad_values() {
        let error = |body| read(body).unwrap_err();
        assert_eq!(
            error(serde_json::json!({"rate_limits_available": false, "rate_limits": null})),
            AppServerError::AuthenticationRequired
        );
        assert_eq!(
            error(serde_json::json!({"rate_limits_available": true, "rate_limits": null})),
            AppServerError::UsageUnavailable
        );
        for window in [
            serde_json::json!({"utilization": -1, "resets_at": null}),
            serde_json::json!({"utilization": 1, "resets_at": "soon"}),
        ] {
            assert_eq!(
                error(serde_json::json!({
                    "rate_limits_available": true,
                    "rate_limits": {"five_hour": window, "limits": []}
                })),
                AppServerError::InvalidQuota
            );
        }
    }

    #[test]
    fn saved_figures_are_not_reported_as_a_fresh_reading() {
        let windows = serde_json::json!({
            "five_hour": {"utilization": 2, "resets_at": null},
            "seven_day": {"utilization": 37, "resets_at": null}
        });
        assert_eq!(
            read(serde_json::json!({"rate_limits_available": true, "rate_limits": windows}))
                .unwrap_err(),
            AppServerError::UsageUnavailable
        );
    }

    #[test]
    fn the_environment_leaves_the_usage_request_enabled() {
        let block = String::from_utf16(&environment().unwrap()).unwrap();
        assert!(block.contains("DISABLE_AUTOUPDATER=1\0"));
        assert!(block.contains("DISABLE_TELEMETRY=1\0"));
        assert!(!block.contains("NONESSENTIAL_TRAFFIC"));
    }

    #[test]
    fn only_the_matching_response_is_accepted() {
        let parse = |value: serde_json::Value| parse_message(&serde_json::to_vec(&value).unwrap());
        assert!(
            parse(serde_json::json!({"type": "system", "subtype": "ui_invalidate"}))
                .unwrap()
                .is_none()
        );
        for (value, expected) in [
            (
                serde_json::json!({"type": "assistant"}),
                AppServerError::UnexpectedMessage,
            ),
            (
                serde_json::json!({"type": "control_response", "response": {
                    "subtype": "success", "request_id": "other", "response": {}}}),
                AppServerError::UnexpectedMessage,
            ),
            (
                serde_json::json!({"type": "control_response", "response": {
                    "subtype": "error", "request_id": "usage", "error": "unsupported"}}),
                AppServerError::ProtocolError,
            ),
        ] {
            assert_eq!(parse(value).unwrap_err(), expected);
        }
        assert_eq!(
            parse_message(b"not json").unwrap_err(),
            AppServerError::InvalidMessage
        );
    }

    #[test]
    fn unsigned_and_differently_signed_files_are_rejected() {
        let unsigned = std::env::current_exe().unwrap();
        let file = File::open(&unsigned).unwrap();
        assert_eq!(signing_organization(&file, &unsigned).unwrap(), None);
        assert_eq!(
            verify_publisher(&file, &unsigned),
            Err(AppServerError::UntrustedPublisher)
        );
    }

    #[test]
    #[ignore = "runs the locally installed, signed-in Claude Code; sends no prompt"]
    fn live_usage_is_read_from_the_installed_client() {
        let first = Instant::now();
        let data = read_usage().unwrap();
        println!("first read: {:?}", first.elapsed());
        assert!(data.session.has_reading() || data.weekly.has_reading());
        let second = Instant::now();
        read_usage().unwrap();
        println!("second read: {:?}", second.elapsed());
    }
}
