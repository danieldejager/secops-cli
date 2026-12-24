//! Strip terminal control sequences and redact configured secrets.

/// Replace configured secrets in `text` with `[redacted]`.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        if out.contains(secret) {
            out = out.replace(secret, "[redacted]");
        }
    }
    out
}

/// Remove ANSI escape sequences and other control characters from untrusted text.
/// Newlines and tabs are kept so wrapped detail views stay readable.
pub fn strip_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            skip_escape(&mut chars);
            continue;
        }
        if ch == '\n' || ch == '\t' {
            out.push(ch);
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out
}

fn skip_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    match chars.peek().copied() {
        Some('[') => {
            chars.next();
            for ch in chars.by_ref() {
                if ('@'..='~').contains(&ch) {
                    break;
                }
            }
        }
        Some(']') => {
            chars.next();
            while let Some(ch) = chars.next() {
                if ch == '\u{7}' {
                    break;
                }
                if ch == '\u{1b}' && chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
        }
        Some(_) => {
            chars.next();
        }
        None => {}
    }
}

/// Prepare untrusted server or file text for display or logging.
pub fn display_text(text: &str, secrets: &[&str]) -> String {
    strip_controls(&redact_secrets(text, secrets))
}

/// Overwrite a secret buffer before dropping it.
pub fn clear_secret(value: &mut String) {
    let len = value.len();
    value.clear();
    value.extend(std::iter::repeat_n('\0', len));
    value.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_csi_and_osc_sequences() {
        let raw = "ok\u{1b}[2J\u{1b}]52;c;AAAA\u{7}end\u{1b}]0;title\u{7}";
        let cleaned = strip_controls(raw);
        assert_eq!(cleaned, "okend");
        assert!(!cleaned.contains('\u{1b}'));
        assert!(!cleaned.contains("52"));
    }

    #[test]
    fn redacts_configured_secrets() {
        let text = "echo placeholder-portal-key and placeholder-misp-key";
        let redacted = redact_secrets(text, &["placeholder-portal-key", "placeholder-misp-key"]);
        assert!(!redacted.contains("placeholder-portal-key"));
        assert!(!redacted.contains("placeholder-misp-key"));
        assert!(redacted.contains("[redacted]"));
    }
}
