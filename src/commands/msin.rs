use crate::cli::{MsinCommand, MsinSearchArgs};
use crate::config::Config;
use crate::error::{Error, Result};
use crate::http::{join_url, parse_json, with_query, PortalClient};
use crate::output::{as_object_list, csv_from_objects, field, print_json, print_kv};
use crate::validate::validate_msin_id;

const DEFAULT_SEVERITY: [&str; 4] = ["low", "medium", "high", "critical"];

pub fn run(command: MsinCommand, config: &Config, json: bool) -> Result<()> {
    match command {
        MsinCommand::Search(args) => search(args, config, json),
        MsinCommand::Get { msin_id } => get(&msin_id, config, json),
    }
}

fn search(args: MsinSearchArgs, config: &Config, json: bool) -> Result<()> {
    let key = config.require_portal_key()?;
    let mut pairs = Vec::new();

    let severities = if args.severity.is_empty() {
        DEFAULT_SEVERITY.iter().map(|s| (*s).to_string()).collect()
    } else {
        for severity in &args.severity {
            validate_severity(severity)?;
        }
        args.severity.clone()
    };
    for severity in severities {
        pairs.push(("severity".to_string(), severity));
    }

    let include_exclude = args
        .include_exclude
        .unwrap_or_else(|| "include".to_string());
    validate_one_of(&include_exclude, &["include", "exclude"], "include_exclude")?;
    pairs.push(("include_exclude".to_string(), include_exclude));

    let search_field = args.search_field.unwrap_or_else(|| "any".to_string());
    validate_one_of(
        &search_field,
        &["any", "ip", "hostname", "match_attribute", "vulnerability"],
        "search_field",
    )?;
    pairs.push(("search_field".to_string(), search_field));

    if let Some(search_string) = args.search_string {
        pairs.push(("search_string".to_string(), search_string));
    }

    let age_filter = args.age_filter.unwrap_or(2);
    if age_filter < 1 {
        return Err(Error::Invalid("age_filter minimum is 1".into()));
    }
    pairs.push(("age_filter".to_string(), age_filter.to_string()));

    let sort_by = args.sort_by.unwrap_or_else(|| "age".to_string());
    pairs.push(("sort_by".to_string(), sort_by));

    let order = args.order.unwrap_or_else(|| "desc".to_string());
    validate_one_of(&order, &["asc", "desc"], "order")?;
    pairs.push(("order".to_string(), order));

    let page = args.page.unwrap_or(1);
    if page < 1 {
        return Err(Error::Invalid("page minimum is 1".into()));
    }
    pairs.push(("page".to_string(), page.to_string()));

    let page_size = args.page_size.unwrap_or(20);
    if !(1..=100).contains(&page_size) {
        return Err(Error::Invalid("page_size must be between 1 and 100".into()));
    }
    pairs.push(("page_size".to_string(), page_size.to_string()));

    let url = with_query(&join_url(&config.msin_base_url, "search"), &pairs);
    let client = PortalClient::new(key);
    let response = client.get(&url)?;
    let body = parse_json(&response)?;

    if args.csv {
        let rows = as_object_list(&body, "msins");
        let csv = csv_from_objects(
            &rows,
            &[
                "id",
                "severity",
                "endpoint_hostname",
                "endpoint_ip",
                "exposure_name",
                "observed_datetime",
            ],
        );
        print!("{csv}");
        return Ok(());
    }

    if json {
        return print_json(&body);
    }

    print_kv("page", &field(&body, "page"));
    print_kv("total_pages", &field(&body, "total_pages"));
    print_kv("total_count", &field(&body, "total_count"));
    print_kv("sort_by", &field(&body, "sort_by"));
    print_kv("sort_order", &field(&body, "sort_order"));
    println!("msins:");
    for item in as_object_list(&body, "msins") {
        println!(
            "  {}  {}  {}  {}  {}",
            field(&item, "id"),
            field(&item, "severity"),
            field(&item, "endpoint_hostname"),
            field(&item, "endpoint_ip"),
            field(&item, "exposure_name")
        );
    }
    Ok(())
}

fn get(msin_id: &str, config: &Config, json: bool) -> Result<()> {
    let msin_id = validate_msin_id(msin_id)?;
    let key = config.require_portal_key()?;
    let url = with_query(
        &join_url(&config.msin_base_url, "get"),
        &[("msin_id".to_string(), msin_id.to_string())],
    );
    let client = PortalClient::new(key);
    let response = client.get(&url)?;
    let body = parse_json(&response)?;
    if json {
        return print_json(&body);
    }
    for key in [
        "id",
        "severity",
        "endpoint_hostname",
        "endpoint_ip",
        "endpoint_port",
        "exposure_name",
        "exposure_type",
        "source",
        "observed_datetime",
        "detected_age",
        "endpoint_country",
        "endpoint_region",
        "endpoint_city",
    ] {
        if body.get(key).is_some() {
            print_kv(key, &field(&body, key));
        }
    }
    if body.get("cves").is_some() {
        print_kv("cves", &field(&body, "cves"));
    }
    Ok(())
}

fn validate_severity(value: &str) -> Result<()> {
    validate_one_of(
        value,
        &["info", "low", "medium", "high", "critical"],
        "severity",
    )
}

fn validate_one_of(value: &str, allowed: &[&str], label: &str) -> Result<()> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "{label} must be one of: {}",
            allowed.join(", ")
        )))
    }
}
