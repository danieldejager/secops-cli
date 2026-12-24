use crate::csvutil::write_csv_row;
use crate::error::Result;
use serde_json::Value;
use std::io::{self, Write};

pub fn print_json(value: &Value) -> Result<()> {
    let mut stdout = io::stdout();
    serde_json::to_writer_pretty(&mut stdout, value)?;
    writeln!(stdout)?;
    Ok(())
}

pub fn print_raw(bytes: &[u8]) -> Result<()> {
    let mut stdout = io::stdout();
    stdout.write_all(bytes)?;
    stdout.flush()?;
    Ok(())
}

pub fn write_file(path: &str, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes)?;
    Ok(())
}

pub fn json_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

pub fn field(value: &Value, key: &str) -> String {
    value.get(key).map(json_string).unwrap_or_default()
}

pub fn print_kv(label: &str, value: &str) {
    if value.is_empty() {
        println!("{label}:");
    } else {
        println!("{label}: {value}");
    }
}

pub fn print_object_summary(value: &Value, keys: &[&str]) {
    for key in keys {
        if let Some(found) = value.get(*key) {
            print_kv(key, &json_string(found));
        }
    }
}

pub fn csv_from_objects(rows: &[Value], columns: &[&str]) -> String {
    let mut out = String::new();
    let header: Vec<String> = columns.iter().map(|c| (*c).to_string()).collect();
    out.push_str(&write_csv_row(&header));
    out.push('\n');
    for row in rows {
        let fields: Vec<String> = columns.iter().map(|column| field(row, column)).collect();
        out.push_str(&write_csv_row(&fields));
        out.push('\n');
    }
    out
}

pub fn as_object_list(value: &Value, key: &str) -> Vec<Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}
