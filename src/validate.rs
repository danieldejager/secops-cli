use crate::error::{Error, Result};

pub fn validate_days(days: u8) -> Result<u8> {
    match days {
        1 | 7 => Ok(days),
        _ => Err(Error::Invalid(
            "days must be 1 or 7 for the malicious URL feed".into(),
        )),
    }
}

pub fn validate_file_type(file_type: &str) -> Result<&str> {
    match file_type {
        "txt" | "stix" | "xml" => Ok(file_type),
        _ => Err(Error::Invalid("fileType must be txt, stix or xml".into())),
    }
}

pub fn validate_msin_id(msin_id: &str) -> Result<&str> {
    let len = msin_id.len();
    if !(20..=22).contains(&len) {
        return Err(Error::Invalid(
            "msin_id must be 20 to 22 characters long".into(),
        ));
    }
    if !msin_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::Invalid(
            "msin_id may contain only alphanumeric characters, dashes and underscores".into(),
        ));
    }
    Ok(msin_id)
}

pub fn validate_uuid(value: &str, label: &str) -> Result<()> {
    let parts: Vec<&str> = value.split('-').collect();
    let valid = parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && value.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    if valid {
        Ok(())
    } else {
        Err(Error::Invalid(format!("{label} must be a UUID")))
    }
}

pub fn validate_date(value: &str, label: &str) -> Result<()> {
    let bytes = value.as_bytes();
    let valid = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && value.chars().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                c == '-'
            } else {
                c.is_ascii_digit()
            }
        });
    if !valid {
        return Err(Error::Invalid(format!("{label} must use YYYY-MM-DD")));
    }
    let year: i32 = value[0..4].parse().unwrap_or(0);
    let month: u32 = value[5..7].parse().unwrap_or(0);
    let day: u32 = value[8..10].parse().unwrap_or(0);
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return Err(Error::Invalid(format!(
            "{label} must be a real calendar date"
        )));
    }
    Ok(())
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

pub fn validate_classification(value: &str) -> Result<&str> {
    match value {
        "Phishing Email" | "Phishing Text" | "Malware" | "New Domain" => Ok(value),
        _ => Err(Error::Invalid(
            "classification must be Phishing Email, Phishing Text, Malware or New Domain".into(),
        )),
    }
}

pub fn validate_one_of<'a>(value: &'a str, allowed: &[&str], label: &str) -> Result<&'a str> {
    if allowed.contains(&value) {
        Ok(value)
    } else {
        Err(Error::Invalid(format!(
            "{label} must be one of: {}",
            allowed.join(", ")
        )))
    }
}

pub fn validate_severity(value: &str) -> Result<()> {
    validate_one_of(
        value,
        &["info", "low", "medium", "high", "critical"],
        "severity",
    )?;
    Ok(())
}

pub fn validate_age_filter(value: u32) -> Result<u32> {
    if value < 1 {
        Err(Error::Invalid("age_filter minimum is 1".into()))
    } else {
        Ok(value)
    }
}

pub fn validate_page(value: u32) -> Result<u32> {
    if value < 1 {
        Err(Error::Invalid("page minimum is 1".into()))
    } else {
        Ok(value)
    }
}

pub fn validate_msin_page_size(value: u32) -> Result<u32> {
    if !(1..=100).contains(&value) {
        Err(Error::Invalid("page_size must be between 1 and 100".into()))
    } else {
        Ok(value)
    }
}

pub fn validate_sia_page_size(value: u32) -> Result<u32> {
    if value == 0 || value > 100 {
        Err(Error::Invalid("pageSize must be between 1 and 100".into()))
    } else {
        Ok(value)
    }
}

pub fn validate_sia_sort(value: &str) -> Result<&str> {
    validate_one_of(
        value,
        &["dateSent", "-dateSent", "actionedDate", "-actionedDate"],
        "sort",
    )
}

pub fn validate_date_range(start: Option<&str>, end: Option<&str>) -> Result<()> {
    if let Some(start) = start {
        validate_date(start, "startDate")?;
    }
    if let Some(end) = end {
        validate_date(end, "endDate")?;
    }
    if let (Some(start), Some(end)) = (start, end) {
        if start > end {
            return Err(Error::Invalid("startDate must not be after endDate".into()));
        }
    }
    Ok(())
}

pub fn validate_misp_id(value: &str, label: &str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::Invalid(format!("{label} must not be empty")));
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Ok(());
    }
    validate_uuid(trimmed, label)
}

/// GUI rule: https everywhere, http only for loopback so tests can use a mock.
pub fn validate_gui_url(url: &str) -> Result<String> {
    let trimmed = url.trim().trim_end_matches('/').to_string();
    if trimmed.is_empty() {
        return Err(Error::Invalid("URL must not be empty".into()));
    }
    if trimmed.starts_with("https://") {
        return Ok(trimmed);
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let host = rest.split('/').next().unwrap_or("");
        let host = host.split('@').next_back().unwrap_or(host);
        let host = if let Some(stripped) = host.strip_prefix('[') {
            stripped.split(']').next().unwrap_or(stripped)
        } else {
            host.split(':').next().unwrap_or(host)
        };
        if matches!(host, "127.0.0.1" | "::1" | "localhost") {
            return Ok(trimmed);
        }
        return Err(Error::Invalid(
            "GUI requests require https://, except http:// for loopback addresses".into(),
        ));
    }
    Err(Error::Invalid(
        "URL must start with https://, or http:// for loopback addresses".into(),
    ))
}

pub fn host_of(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let hostport = rest.split('/').next().unwrap_or("");
    let hostport = hostport.split('@').next_back().unwrap_or(hostport);
    if hostport.starts_with('[') {
        let inner = hostport.trim_start_matches('[');
        return inner.split(']').next().map(|h| h.to_ascii_lowercase());
    }
    Some(
        hostport
            .split(':')
            .next()
            .unwrap_or(hostport)
            .to_ascii_lowercase(),
    )
}

pub fn same_host(a: &str, b: &str) -> bool {
    match (host_of(a), host_of(b)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

pub fn validate_related(value: &serde_json::Value) -> Result<()> {
    if value.is_array() || value.is_null() {
        Ok(())
    } else {
        Err(Error::Invalid("urls.related must be a list".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_documented_msin_id() {
        validate_msin_id("abcdEFGH1234_-xyz7890").unwrap();
    }

    #[test]
    fn rejects_short_msin_id() {
        assert!(validate_msin_id("short").is_err());
    }
}
