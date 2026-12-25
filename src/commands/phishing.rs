use crate::cli::{PhishingCommand, PhishingSubmitArgs};
use crate::config::Config;
use crate::confirm::require_write_confirmation;
use crate::error::{Error, Result};
use crate::http::{expect_success, join_url, parse_json, PortalClient};
use crate::output::{field, print_json};
use crate::validate::validate_classification;
use serde_json::{json, Value};
use std::fs;

pub fn run(command: PhishingCommand, config: &Config, json_out: bool) -> Result<()> {
    match command {
        PhishingCommand::Submit(args) => submit(args, config, json_out),
    }
}

fn submit(args: PhishingSubmitArgs, config: &Config, json_out: bool) -> Result<()> {
    let body = build_body(&args)?;
    require_write_confirmation(yes_flag(args.yes), "Submit this phishing takedown request?")?;
    let key = config.require_portal_key()?;
    let base = config.require_phishing_base()?;
    let url = join_url(base, "submit");
    let client = PortalClient::new(key);
    let response = client.post_json_phishing(&url, &body)?;
    let response = expect_success(response, &[202])?;
    let parsed = parse_json(&response)?;
    if json_out {
        print_json(&parsed)
    } else {
        println!("HTTP {} {}", response.status, response.reason);
        if parsed.get("message").is_some() {
            println!("message: {}", field(&parsed, "message"));
        }
        if parsed.get("ticketId").is_some() {
            println!("ticketId: {}", field(&parsed, "ticketId"));
        } else if parsed.get("id").is_some() {
            println!("id: {}", field(&parsed, "id"));
        }
        Ok(())
    }
}

fn yes_flag(yes: bool) -> bool {
    yes
}

fn build_body(args: &PhishingSubmitArgs) -> Result<Value> {
    if let Some(path) = &args.payload {
        let raw = fs::read_to_string(path)?;
        let value: Value = serde_json::from_str(&raw)?;
        validate_payload(&value)?;
        return Ok(value);
    }

    let classification = args.classification.as_deref().ok_or_else(|| {
        Error::Invalid("provide --payload or --classification with --primary-json".into())
    })?;
    validate_classification(classification)?;
    let primary = parse_json_flag(args.primary_json.as_deref(), "primary-json")?;

    let mut urls = json!({ "primary": primary });
    if let Some(raw) = args.related_json.as_deref() {
        let related = parse_json_flag(Some(raw), "related-json")?;
        crate::validate::validate_related(&related)?;
        urls["related"] = related;
    }
    let mut body = json!({
        "classification": classification,
        "urls": urls
    });
    if args.response_required {
        body["responseRequired"] = json!(true);
    }
    if let Some(comment) = &args.comment {
        body["comment"] = json!(comment);
    }
    Ok(body)
}

fn parse_json_flag(value: Option<&str>, label: &str) -> Result<Value> {
    let raw = value.ok_or_else(|| Error::Invalid(format!("--{label} is required")))?;
    if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
        return Ok(parsed);
    }
    let file_value = fs::read_to_string(raw)
        .map_err(|_| Error::Invalid(format!("--{label} must be JSON or a path to a JSON file")))?;
    Ok(serde_json::from_str(&file_value)?)
}

fn validate_payload(value: &Value) -> Result<()> {
    let classification = value
        .get("classification")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Invalid("payload classification is required".into()))?;
    validate_classification(classification)?;
    let urls = value
        .get("urls")
        .ok_or_else(|| Error::Invalid("payload urls object is required".into()))?;
    if urls.get("primary").is_none() {
        return Err(Error::Invalid("payload urls must include primary".into()));
    }
    if let Some(related) = urls.get("related") {
        crate::validate::validate_related(related)?;
    }
    Ok(())
}
