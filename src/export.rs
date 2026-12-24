//! GUI and shared export helpers. Never overwrite. Mode 0600.

use crate::csvutil::write_csv_row;
use crate::error::{Error, Result};
use crate::files::{unused_path, write_new_restricted};
use serde_json::Value;
use std::env;
use std::path::PathBuf;

pub fn export_dir() -> Result<PathBuf> {
    env::current_dir().map_err(Error::from)
}

pub fn write_export(stem: &str, ext: &str, bytes: &[u8]) -> Result<PathBuf> {
    let dir = export_dir()?;
    let path = unused_path(&dir, stem, ext);
    write_new_restricted(&path, bytes)?;
    Ok(path)
}

pub fn csv_from_rows(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    let header: Vec<String> = headers.iter().map(|h| (*h).to_string()).collect();
    out.push_str(&write_csv_row(&header));
    out.push('\n');
    for row in rows {
        out.push_str(&write_csv_row(row));
        out.push('\n');
    }
    out
}

pub fn json_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn strip_cred_text(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("credText");
            for child in map.values_mut() {
                strip_cred_text(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_cred_text(item);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csvutil::sanitize_cell;

    #[test]
    fn csv_keeps_formula_guard() {
        assert_eq!(sanitize_cell("=CMD()"), "'=CMD()");
        let csv = csv_from_rows(&["id"], &[vec!["=CMD()".into()]]);
        assert!(csv.contains("'=CMD()"));
    }
}
