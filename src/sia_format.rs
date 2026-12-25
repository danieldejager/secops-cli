//! Human-readable SIA detail. Compact JSON is not used for the default text
//! view. `--json` still prints the API body unchanged.

use crate::output::json_string;
use serde_json::Value;

const FILE_COLUMNS: &[&str] = &[
    "fileNameSanitised",
    "source",
    "sha256",
    "size",
    "downloaded",
];

const MATCH_LABELS: &[&str] = &[
    "raw",
    "fileSha256",
    "credType",
    "user",
    "password",
    "url",
    "smtpServer",
    "port",
];

pub fn terminal_width() -> usize {
    if let Some(width) = std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|width: &usize| *width > 0)
    {
        return width;
    }
    if let Ok((width, _)) = ratatui::crossterm::terminal::size() {
        if width > 0 {
            return width as usize;
        }
    }
    80
}

pub fn format_sia_detail(detail: &Value, width: usize) -> String {
    sia_detail_lines(detail, width).join("\n")
}

pub fn sia_detail_lines(detail: &Value, width: usize) -> Vec<String> {
    let width = width.max(20);
    let mut lines = Vec::new();
    for key in ["id", "dateSent", "ticketNumber", "actioned", "actionedDate"] {
        if detail.get(key).is_some() {
            lines.extend(wrap_labelled(key, &display_scalar(detail.get(key)), width));
        }
    }
    lines.push(String::new());
    lines.push("credText:".into());
    let cred = detail
        .get("credText")
        .map(json_string)
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "not provided".into());
    lines.extend(wrap_text(&cred, width));

    lines.push(String::new());
    lines.extend(format_files(detail.get("files"), width));

    lines.push(String::new());
    lines.extend(format_matches(detail.get("memberMatches"), width));

    for (key, value) in extra_fields(detail) {
        lines.push(String::new());
        lines.extend(wrap_labelled(&key, &value, width));
    }
    lines
}

fn extra_fields(detail: &Value) -> Vec<(String, String)> {
    let known = [
        "id",
        "dateSent",
        "ticketNumber",
        "actioned",
        "actionedDate",
        "credText",
        "files",
        "memberMatches",
    ];
    let Some(map) = detail.as_object() else {
        return Vec::new();
    };
    map.iter()
        .filter(|(key, _)| !known.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), json_string(value)))
        .collect()
}

fn format_files(files: Option<&Value>, width: usize) -> Vec<String> {
    let mut lines = vec!["files:".into()];
    let Some(Value::Array(items)) = files else {
        lines.push("not provided".into());
        return lines;
    };
    if items.is_empty() {
        lines.push("none".into());
        return lines;
    }
    lines.extend(file_table(items, width));
    lines
}

fn file_table(items: &[Value], width: usize) -> Vec<String> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    rows.push(
        FILE_COLUMNS
            .iter()
            .map(|name| (*name).to_string())
            .collect(),
    );
    for item in items {
        rows.push(
            FILE_COLUMNS
                .iter()
                .map(|name| file_cell(item, name))
                .collect(),
        );
    }
    let mut widths = vec![0usize; FILE_COLUMNS.len()];
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let gap = 2;
    let total: usize = widths.iter().sum::<usize>() + gap * (widths.len().saturating_sub(1));
    if total <= width {
        return rows
            .into_iter()
            .map(|row| {
                row.iter()
                    .enumerate()
                    .map(|(i, cell)| format!("{cell:<width$}", width = widths[i]))
                    .collect::<Vec<_>>()
                    .join("  ")
            })
            .collect();
    }
    let mut lines = wrap_text(&FILE_COLUMNS.join(" | "), width);
    for item in items {
        let row = FILE_COLUMNS
            .iter()
            .map(|name| format!("{name}={}", file_cell(item, name)))
            .collect::<Vec<_>>()
            .join(" | ");
        lines.extend(wrap_text(&row, width));
        if let Some(map) = item.as_object() {
            for (key, value) in map {
                if !FILE_COLUMNS.contains(&key.as_str()) {
                    lines.extend(wrap_labelled(
                        &format!("  {key}"),
                        &json_string(value),
                        width,
                    ));
                }
            }
        }
    }
    lines
}

fn file_cell(item: &Value, name: &str) -> String {
    match item.get(name) {
        None | Some(Value::Null) => "not provided".into(),
        Some(value) => {
            let text = json_string(value);
            if text.is_empty() {
                "not provided".into()
            } else {
                text
            }
        }
    }
}

fn format_matches(member_matches: Option<&Value>, width: usize) -> Vec<String> {
    let mut lines = vec!["memberMatches:".into()];
    let Some(value) = member_matches else {
        lines.push("not provided".into());
        return lines;
    };
    if let Some(count) = value.get("count") {
        lines.extend(wrap_labelled("count", &json_string(count), width));
    }
    let matches = value
        .get("matches")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| value.as_array().cloned())
        .unwrap_or_default();
    if matches.is_empty() {
        lines.push("none".into());
        return lines;
    }
    for (index, item) in matches.iter().enumerate() {
        lines.push(format!("match {}:", index + 1));
        lines.extend(match_block(item, width));
    }
    lines
}

fn match_block(item: &Value, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let parsed = item.get("parsed").cloned().unwrap_or(Value::Null);
    for label in MATCH_LABELS {
        let value = match_value(item, &parsed, label);
        if value.is_none()
            && matches!(
                *label,
                "url" | "smtpServer" | "port" | "credType" | "user" | "password"
            )
        {
            continue;
        }
        let text = value.unwrap_or_else(|| "not provided".into());
        lines.extend(wrap_labelled(&format!("  {label}"), &text, width));
    }
    if let Some(map) = parsed.as_object() {
        for (key, value) in map {
            if key == "raw" || MATCH_LABELS.contains(&key.as_str()) {
                continue;
            }
            lines.extend(wrap_labelled(
                &format!("  {key}"),
                &json_string(value),
                width,
            ));
        }
    }
    if let Some(map) = item.as_object() {
        for (key, value) in map {
            if key == "parsed" || MATCH_LABELS.contains(&key.as_str()) {
                continue;
            }
            lines.extend(wrap_labelled(
                &format!("  {key}"),
                &json_string(value),
                width,
            ));
        }
    }
    lines
}

fn match_value(item: &Value, parsed: &Value, label: &str) -> Option<String> {
    let source = if matches!(label, "raw" | "fileSha256") {
        item.get(label)
    } else {
        parsed.get(label).or_else(|| item.get(label))
    }?;
    if source.is_null() {
        return None;
    }
    if label == "fileSha256" {
        if let Some(items) = source.as_array() {
            if items.is_empty() {
                return Some("none".into());
            }
            return Some(items.iter().map(json_string).collect::<Vec<_>>().join(", "));
        }
    }
    let text = json_string(source);
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn display_scalar(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "not provided".into(),
        Some(value) => {
            let text = json_string(value);
            if text.is_empty() {
                "not provided".into()
            } else {
                text
            }
        }
    }
}

pub fn wrap_labelled(label: &str, value: &str, width: usize) -> Vec<String> {
    let prefix = format!("{label}: ");
    let prefix_len = prefix.chars().count();
    if prefix_len >= width {
        let mut lines = wrap_text(&format!("{label}:"), width);
        lines.extend(wrap_text(value, width));
        return lines;
    }
    let wrapped = wrap_text(value, width - prefix_len);
    let mut lines = Vec::new();
    for (i, part) in wrapped.into_iter().enumerate() {
        if i == 0 {
            lines.push(format!("{prefix}{part}"));
        } else {
            lines.push(format!("{}{part}", " ".repeat(prefix_len)));
        }
    }
    if lines.is_empty() {
        lines.push(prefix.trim_end().to_string());
    }
    lines
}

pub fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut out = Vec::new();
    for paragraph in text.split('\n') {
        if paragraph.is_empty() {
            out.push(String::new());
            continue;
        }
        let mut current = String::new();
        for word in paragraph.split_whitespace() {
            let word_len = word.chars().count();
            if word_len > width {
                if !current.is_empty() {
                    out.push(current);
                    current = String::new();
                }
                let chars: Vec<char> = word.chars().collect();
                for chunk in chars.chunks(width) {
                    out.push(chunk.iter().collect());
                }
                continue;
            }
            if current.is_empty() {
                current = word.to_string();
            } else if current.chars().count() + 1 + word_len <= width {
                current.push(' ');
                current.push_str(word);
            } else {
                out.push(current);
                current = word.to_string();
            }
        }
        if !current.is_empty() {
            out.push(current);
        } else if paragraph.chars().all(char::is_whitespace) {
            out.push(String::new());
        }
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

pub fn presented_files_json(detail: &Value) -> Result<Vec<u8>, crate::error::Error> {
    let files = detail.get("files").ok_or_else(|| {
        crate::error::Error::Invalid("this alert did not include a files list".into())
    })?;
    if !files.is_array() {
        return Err(crate::error::Error::Invalid(
            "the files value returned for this alert is not a list".into(),
        ));
    }
    let mut bytes = serde_json::to_vec_pretty(files)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn default_files_path(alert_id: &str) -> Result<std::path::PathBuf, crate::error::Error> {
    let dir = crate::config::app_support_dir()?;
    crate::files::ensure_support_dir(&dir)?;
    Ok(crate::files::unused_path(
        &dir,
        &format!("sia-{alert_id}-files"),
        "json",
    ))
}

pub fn save_presented_files(
    detail: &Value,
    path: &str,
) -> Result<std::path::PathBuf, crate::error::Error> {
    let path = path.trim();
    if path.is_empty() {
        return Err(crate::error::Error::Invalid(
            "choose a local file path for the presented files".into(),
        ));
    }
    let dest = std::path::PathBuf::from(path);
    if dest.exists() {
        return Err(crate::error::Error::Invalid(format!(
            "{} already exists. Choose a new path.",
            dest.display()
        )));
    }
    if dest.is_dir() {
        return Err(crate::error::Error::Invalid(
            "the save path must be a file, not a directory".into(),
        ));
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Err(crate::error::Error::Invalid(format!(
                "directory {} does not exist",
                parent.display()
            )));
        }
    }
    let bytes = presented_files_json(detail)?;
    crate::files::write_new_restricted(&dest, &bytes)?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Value {
        json!({
            "id": "3261d8b7-70c6-43d4-9d6d-7665f15a1fe7",
            "dateSent": "2026-01-02T00:00:00.000Z",
            "ticketNumber": 2215309,
            "actioned": false,
            "actionedDate": null,
            "credText": "Example credential text for host.example.test that continues across many words so wrapping can be checked without dropping any of the original sentence.",
            "files": [
                {
                    "fileNameSanitised": "dump-one.txt-aaaa1111",
                    "source": "ExampleSource",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "size": 1594,
                    "downloaded": "2026-01-02T00:00:00.000Z"
                },
                {
                    "fileNameSanitised": "dump-two.txt-bbbb2222",
                    "source": "OtherSource",
                    "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "size": 2048,
                    "downloaded": "2026-01-03T00:00:00.000Z"
                }
            ],
            "memberMatches": {
                "count": 2,
                "matches": [
                    {
                        "raw": "alice@example.test:placeholder-secret-one",
                        "fileSha256": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                        "parsed": {
                            "credType": "email",
                            "user": "alice@example.test",
                            "password": "placeholder-secret-one"
                        }
                    },
                    {
                        "raw": "https://login.example.test|bob@example.test|placeholder-secret-two",
                        "fileSha256": [
                            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                        ],
                        "parsed": {
                            "credType": "url_user_pw",
                            "url": "https://login.example.test",
                            "user": "bob@example.test",
                            "password": "placeholder-secret-two"
                        }
                    }
                ]
            }
        })
    }

    #[test]
    fn readable_detail_is_labelled_and_not_compact_json() {
        for width in [80, 120] {
            let text = format_sia_detail(&fixture(), width);
            assert!(text.contains("ticketNumber: 2215309"), "{text}");
            assert!(text.contains("credText:"), "{text}");
            assert!(text.contains("fileNameSanitised"), "{text}");
            assert!(text.contains("sha256"), "{text}");
            assert!(text.contains("source"), "{text}");
            assert!(text.contains("downloaded"), "{text}");
            assert!(text.contains("match 1:"), "{text}");
            assert!(
                text.contains("credType: email") || text.contains("credType:"),
                "{text}"
            );
            assert!(text.contains("placeholder-secret-one"), "{text}");
            assert!(text.contains("https://login.example.test"), "{text}");
            assert!(!text.contains("{\"fileNameSanitised\""), "{text}");
            assert!(!text.contains("\"memberMatches\":{"), "{text}");
            for line in text.lines() {
                assert!(
                    line.chars().count() <= width,
                    "line wider than {width}: {line}"
                );
            }
            let cred_words = "Example credential text for host.example.test that continues across many words so wrapping can be checked without dropping any of the original sentence.";
            for word in cred_words.split_whitespace() {
                assert!(
                    text.contains(word),
                    "dropped credText word {word} at {width}"
                );
            }
        }
    }

    #[test]
    fn files_header_wraps_when_narrower_than_the_column_table() {
        let text = format_sia_detail(&fixture(), 40);
        let header = "fileNameSanitised | source | sha256 | size | downloaded";
        assert!(header.chars().count() > 40);
        for line in text.lines() {
            assert!(line.chars().count() <= 40, "line wider than 40: {line}");
        }
        let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
        assert!(
            compact.contains("fileNameSanitised|source|sha256|size|downloaded"),
            "{text}"
        );
    }

    #[test]
    fn save_writes_presented_files_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("presented-files.json");
        let saved = save_presented_files(&fixture(), path.to_str().unwrap()).unwrap();
        let body = std::fs::read_to_string(&saved).unwrap();
        assert!(body.contains("dump-one.txt-aaaa1111"));
        assert!(body.contains("fileNameSanitised"));
        assert!(!body.contains("placeholder-secret-one"));
        assert!(!body.contains("credText"));
        let err = save_presented_files(&fixture(), path.to_str().unwrap()).unwrap_err();
        assert!(err.to_string().contains("already exists"));
    }
}
