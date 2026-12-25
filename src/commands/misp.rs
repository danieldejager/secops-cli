use crate::cli::MispCommand;
use crate::config::{normalize_base_url, Config};
use crate::error::Result;
use crate::gui::api::{misp_event_rows, MISP_EVENT_LIST_LIMIT};
use crate::http::{join_url, parse_json, MispClient};
use crate::output::{field, print_json, print_kv};
use serde_json::{json, Value};

pub fn run(command: MispCommand, config: &Config, json_out: bool) -> Result<()> {
    match command {
        MispCommand::Version => version(config, json_out),
        MispCommand::Events => events(config, json_out),
        MispCommand::Event { event_id } => event(&event_id, config, json_out),
        MispCommand::Attribute { attribute_id } => attribute(&attribute_id, config, json_out),
    }
}

fn client_and_base(config: &Config) -> Result<(MispClient, String)> {
    let url = normalize_base_url(config.require_misp_url()?)?;
    let key = config.require_misp_key()?;
    Ok((MispClient::new(key), url))
}

fn version(config: &Config, json_out: bool) -> Result<()> {
    let (client, base) = client_and_base(config)?;
    let response = client.get(&join_url(&base, "servers/getVersion"))?;
    let body = parse_json(&response)?;
    if json_out {
        return print_json(&body);
    }
    print_kv("version", &field(&body, "version"));
    if body.get("perm_sync").is_some() {
        print_kv("perm_sync", &field(&body, "perm_sync"));
    }
    Ok(())
}

fn events(config: &Config, json_out: bool) -> Result<()> {
    let (client, base) = client_and_base(config)?;
    let body = json!({
        "page": 1,
        "limit": MISP_EVENT_LIST_LIMIT
    });
    let response = client.post_json(&join_url(&base, "events/restSearch"), &body)?;
    let parsed = parse_json(&response)?;
    if json_out {
        return print_json(&parsed);
    }
    let items = misp_event_rows(&parsed);
    println!(
        "events: {} (page 1, limit {})",
        items.len(),
        MISP_EVENT_LIST_LIMIT
    );
    for item in items {
        println!(
            "  {}  {}  {}",
            field(&item, "id"),
            field(&item, "date"),
            field(&item, "info")
        );
    }
    Ok(())
}

fn event(event_id: &str, config: &Config, json_out: bool) -> Result<()> {
    let (client, base) = client_and_base(config)?;
    let response = client.get(&join_url(&base, &format!("events/view/{event_id}")))?;
    let body = parse_json(&response)?;
    if json_out {
        return print_json(&body);
    }
    let event = body.get("Event").unwrap_or(&body);
    print_event(event);
    Ok(())
}

fn attribute(attribute_id: &str, config: &Config, json_out: bool) -> Result<()> {
    let (client, base) = client_and_base(config)?;
    let response = client.get(&join_url(&base, &format!("attributes/view/{attribute_id}")))?;
    let body = parse_json(&response)?;
    if json_out {
        return print_json(&body);
    }
    let attribute = body.get("Attribute").unwrap_or(&body);
    for key in ["id", "event_id", "category", "type", "value", "comment"] {
        if attribute.get(key).is_some() {
            print_kv(key, &field(attribute, key));
        }
    }
    Ok(())
}

fn print_event(event: &Value) {
    for key in ["id", "uuid", "date", "info", "published", "threat_level_id"] {
        if event.get(key).is_some() {
            print_kv(key, &field(event, key));
        }
    }
}
