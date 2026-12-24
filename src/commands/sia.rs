use crate::cli::{SiaCommand, SiaListArgs};
use crate::config::Config;
use crate::confirm::require_write_confirmation;
use crate::error::{Error, Result};
use crate::http::{expect_success, join_url, parse_json, with_query, PortalClient};
use crate::output::{as_object_list, csv_from_objects, field, print_json, print_kv};
use crate::validate::{validate_date, validate_uuid};
use serde_json::{json, Value};
use std::fs;

pub fn run(command: SiaCommand, config: &Config, json_out: bool) -> Result<()> {
    match command {
        SiaCommand::List(args) => list(args, config, json_out),
        SiaCommand::Get { alert_id } => get(&alert_id, config, json_out),
        SiaCommand::Action {
            alert_id,
            actioned,
            yes,
        } => action(&alert_id, actioned, yes, config, json_out),
        SiaCommand::ActionBulk {
            payload,
            ids,
            actioned,
            yes,
        } => action_bulk(payload, ids, actioned, yes, config, json_out),
    }
}

fn list(args: SiaListArgs, config: &Config, json_out: bool) -> Result<()> {
    let key = config.require_portal_key()?;
    let base = config.require_sias_base()?;
    let mut pairs = Vec::new();

    if let Some(is_actioned) = args.is_actioned {
        pairs.push(("isActioned".to_string(), is_actioned.to_string()));
    }
    if let Some(start) = args.start_date {
        validate_date(&start, "startDate")?;
        pairs.push(("startDate".to_string(), start));
    }
    if let Some(end) = args.end_date {
        validate_date(&end, "endDate")?;
        pairs.push(("endDate".to_string(), end));
    }
    if let Some(sort) = args.sort {
        validate_sort(&sort)?;
        pairs.push(("sort".to_string(), sort));
    }
    let page = args.page.unwrap_or(1);
    if page < 1 {
        return Err(Error::Invalid("page minimum is 1".into()));
    }
    pairs.push(("page".to_string(), page.to_string()));
    let page_size = args.page_size.unwrap_or(10);
    if page_size == 0 || page_size > 100 {
        return Err(Error::Invalid("pageSize must be between 1 and 100".into()));
    }
    pairs.push(("pageSize".to_string(), page_size.to_string()));

    let url = with_query(&join_url(base, "sias"), &pairs);
    let client = PortalClient::new(key);
    let response = client.get(&url)?;
    let body = parse_json(&response)?;

    if args.csv {
        let rows = as_object_list(&body, "results");
        let csv = csv_from_objects(
            &rows,
            &["id", "dateSent", "ticketNumber", "actioned", "actionedDate"],
        );
        print!("{csv}");
        return Ok(());
    }

    if json_out {
        return print_json(&body);
    }

    print_kv("count", &field(&body, "count"));
    print_kv("page", &field(&body, "page"));
    print_kv("totalPages", &field(&body, "totalPages"));
    println!("results:");
    for item in as_object_list(&body, "results") {
        println!(
            "  {}  {}  ticket {}  actioned {}",
            field(&item, "id"),
            field(&item, "dateSent"),
            field(&item, "ticketNumber"),
            field(&item, "actioned")
        );
    }
    Ok(())
}

fn get(alert_id: &str, config: &Config, json_out: bool) -> Result<()> {
    validate_uuid(alert_id, "alertId")?;
    let key = config.require_portal_key()?;
    let base = config.require_sias_base()?;
    let url = join_url(base, &format!("sias/{alert_id}"));
    let client = PortalClient::new(key);
    let response = client.get(&url)?;
    let body = parse_json(&response)?;
    if json_out {
        return print_json(&body);
    }
    for key in [
        "id",
        "dateSent",
        "ticketNumber",
        "credText",
        "actioned",
        "actionedDate",
    ] {
        if body.get(key).is_some() {
            print_kv(key, &field(&body, key));
        }
    }
    if body.get("memberMatches").is_some() {
        print_kv("memberMatches", &field(&body, "memberMatches"));
    }
    if body.get("files").is_some() {
        print_kv("files", &field(&body, "files"));
    }
    Ok(())
}

fn action(
    alert_id: &str,
    actioned: bool,
    yes: bool,
    config: &Config,
    json_out: bool,
) -> Result<()> {
    validate_uuid(alert_id, "alertId")?;
    require_write_confirmation(
        yes,
        &format!("Change actioned state of SIA {alert_id} to {actioned}?"),
    )?;
    let key = config.require_portal_key()?;
    let base = config.require_sias_base()?;
    let url = join_url(base, &format!("sias/{alert_id}"));
    let client = PortalClient::new(key);
    let response = client.post_json(&url, &json!({ "actioned": actioned }))?;
    let response = expect_success(response, &[204])?;
    if json_out {
        print_json(&json!({
            "status": response.status,
            "alertId": alert_id,
            "actioned": actioned
        }))
    } else {
        println!(
            "HTTP {} {}. SIA {alert_id} actioned state set to {actioned}.",
            response.status, response.reason
        );
        Ok(())
    }
}

fn action_bulk(
    payload: Option<String>,
    ids: Vec<String>,
    actioned: Option<bool>,
    yes: bool,
    config: &Config,
    json_out: bool,
) -> Result<()> {
    let body = build_bulk_body(payload, ids, actioned)?;
    require_write_confirmation(yes, "Change the actioned state of the listed SIAs?")?;
    let key = config.require_portal_key()?;
    let base = config.require_sias_base()?;
    let url = join_url(base, "sias");
    let client = PortalClient::new(key);
    let response = client.post_json(&url, &body)?;
    if response.status == 204 {
        if json_out {
            return print_json(&json!({ "status": 204 }));
        }
        println!("HTTP 204. SIA actioned state updated.");
        return Ok(());
    }
    if response.status == 207 {
        let parsed = parse_json(&response).unwrap_or(Value::Null);
        if json_out {
            print_json(&parsed)?;
        } else {
            println!("HTTP 207 Partial success.");
            if parsed.get("missing_or_unauthorised_ids").is_some() {
                print_kv(
                    "missing_or_unauthorised_ids",
                    &field(&parsed, "missing_or_unauthorised_ids"),
                );
            }
        }
        return Err(Error::http(207, "Partial success", &response.body_text()));
    }
    let status = response.status;
    let reason = response.reason.clone();
    let body = response.body_text();
    Err(Error::http(status, reason, &body))
}

fn build_bulk_body(
    payload: Option<String>,
    ids: Vec<String>,
    actioned: Option<bool>,
) -> Result<Value> {
    if let Some(path) = payload {
        let raw = fs::read_to_string(path)?;
        let value: Value = serde_json::from_str(&raw)?;
        if value.get("actioned").and_then(Value::as_array).is_none() {
            return Err(Error::Invalid(
                "bulk payload must contain an actioned array".into(),
            ));
        }
        return Ok(value);
    }
    if ids.is_empty() {
        return Err(Error::Invalid(
            "provide --payload or at least one --id with --actioned".into(),
        ));
    }
    let actioned =
        actioned.ok_or_else(|| Error::Invalid("--actioned is required when using --id".into()))?;
    let mut items = Vec::new();
    for id in ids {
        validate_uuid(&id, "alertId")?;
        items.push(json!({ "id": id, "actioned": actioned }));
    }
    Ok(json!({ "actioned": items }))
}

fn validate_sort(value: &str) -> Result<()> {
    match value {
        "dateSent" | "-dateSent" | "actionedDate" | "-actionedDate" => Ok(()),
        _ => Err(Error::Invalid(
            "sort must be dateSent, -dateSent, actionedDate or -actionedDate".into(),
        )),
    }
}
