/// Guard spreadsheet formula injection by prefixing dangerous leading characters.
pub fn sanitize_cell(value: &str) -> String {
    match value.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{value}"),
        _ => value.to_string(),
    }
}

pub fn escape_csv_field(value: &str) -> String {
    let sanitized = sanitize_cell(value);
    if sanitized.contains(['"', ',', '\n', '\r']) {
        format!("\"{}\"", sanitized.replace('"', "\"\""))
    } else {
        sanitized
    }
}

pub fn write_csv_row(fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| escape_csv_field(field))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_formula_prefixes() {
        assert_eq!(sanitize_cell("=CMD()"), "'=CMD()");
        assert_eq!(sanitize_cell("+1+1"), "'+1+1");
        assert_eq!(sanitize_cell("-2+3"), "'-2+3");
        assert_eq!(sanitize_cell("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(sanitize_cell("safe.example.test"), "safe.example.test");
    }

    #[test]
    fn quotes_fields_with_commas() {
        assert_eq!(escape_csv_field("a,b"), "\"a,b\"");
        assert_eq!(escape_csv_field("=1,2"), "\"'=1,2\"");
    }
}
