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
    if valid {
        Ok(())
    } else {
        Err(Error::Invalid(format!("{label} must use YYYY-MM-DD")))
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
