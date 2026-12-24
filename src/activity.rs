//! Local append-only activity log. Never stores secrets, headers, credText or bodies.

use crate::config::app_support_dir;
use crate::error::Result;
use crate::files::{append_restricted, ensure_support_dir};
use crate::sanitize::display_text;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn log_path() -> Result<PathBuf> {
    Ok(app_support_dir()?.join("activity.log"))
}

pub fn takedown_path() -> Result<PathBuf> {
    Ok(app_support_dir()?.join("takedowns.local"))
}

pub fn now_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

pub fn format_unix_utc(secs: u64) -> String {
    let days = secs / 86400;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days as i64);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC")
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

pub fn record(
    service: &str,
    action: &str,
    target: &str,
    outcome: &str,
    ticket: Option<&str>,
    secrets: &[&str],
) -> Result<()> {
    let dir = app_support_dir()?;
    ensure_support_dir(&dir)?;
    let line = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\n",
        now_stamp(),
        display_text(service, secrets),
        display_text(action, secrets),
        display_text(target, secrets),
        display_text(outcome, secrets),
        display_text(ticket.unwrap_or(""), secrets),
    );
    append_restricted(&log_path()?, line.as_bytes())
}

pub fn read_lines() -> Result<Vec<String>> {
    let path = log_path()?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)?;
    Ok(raw
        .lines()
        .map(|line| line.to_string())
        .filter(|line| !line.is_empty())
        .collect())
}

pub fn record_takedown(classification: &str, ticket: &str, secrets: &[&str]) -> Result<()> {
    let dir = app_support_dir()?;
    ensure_support_dir(&dir)?;
    let line = format!(
        "{}\t{}\t{}\n",
        now_stamp(),
        display_text(classification, secrets),
        display_text(ticket, secrets),
    );
    append_restricted(&takedown_path()?, line.as_bytes())
}

pub fn read_takedowns() -> Result<Vec<String>> {
    let path = takedown_path()?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)?;
    Ok(raw
        .lines()
        .map(|line| line.to_string())
        .filter(|line| !line.is_empty())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_epoch() {
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00:00 UTC");
    }
}
