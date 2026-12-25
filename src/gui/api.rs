//! GUI API calls. Reads and the three allowed writes. Responses are treated
//! as untrusted and secrets are redacted before they leave this module.

use crate::config::Config;
use crate::error::{Error, Result};
use crate::http::{
    expect_success, join_url, parse_json, plain_status_message, with_query, HttpResponse,
    MispClient, PortalClient,
};
use crate::sanitize::display_text;
use crate::validate::{
    validate_age_filter, validate_classification, validate_date_range, validate_days,
    validate_file_type, validate_gui_url, validate_misp_id, validate_msin_id,
    validate_msin_page_size, validate_one_of, validate_page, validate_severity,
    validate_sia_page_size, validate_sia_sort, validate_uuid,
};
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct ApiFailure {
    pub status: Option<u16>,
    pub message: String,
    pub unknown_outcome: bool,
}

impl ApiFailure {
    pub fn from_error(err: Error, secrets: &[&str]) -> Self {
        match err {
            Error::Http {
                status,
                reason,
                detail,
            } => {
                let plain = plain_status_message(status);
                let mut message = format!("HTTP {status} {plain}");
                if status == 429 {
                    message = "rate limit exceeded".into();
                    if detail.to_ascii_lowercase().contains("retry-after") {
                        message.push_str(&format!(". {}", display_text(detail.trim(), secrets)));
                    }
                } else if !detail.trim().is_empty() {
                    message.push_str(&format!(". {}", display_text(detail.trim(), secrets)));
                } else if !reason.is_empty() {
                    message.push_str(&format!(" ({reason})"));
                }
                Self {
                    status: Some(status),
                    message,
                    unknown_outcome: false,
                }
            }
            other => {
                let text = display_text(&other.to_string(), secrets);
                let unknown = text.to_ascii_lowercase().contains("timed out")
                    || text.to_ascii_lowercase().contains("timeout");
                Self {
                    status: None,
                    message: if unknown {
                        "outcome is unknown. Check with AusCert before submitting again.".into()
                    } else {
                        text
                    },
                    unknown_outcome: unknown,
                }
            }
        }
    }
}

pub fn secrets_of(config: &Config) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(key) = &config.portal_api_key {
        out.push(key.clone());
    }
    if let Some(key) = &config.misp_auth_key {
        out.push(key.clone());
    }
    out
}

fn gui_base(url: &str) -> Result<String> {
    validate_gui_url(url)
}

fn portal(config: &Config) -> Result<PortalClient> {
    Ok(PortalClient::new(config.require_portal_key()?))
}

pub fn fetch_malurl(config: &Config, days: u8, file_type: &str) -> Result<(HttpResponse, String)> {
    let days = validate_days(days)?;
    let file_type = validate_file_type(file_type)?;
    let base = gui_base(&config.malurl_base_url)?;
    let url = join_url(&base, &format!("combo-{days}-{file_type}"));
    let response = portal(config)?.get(&url)?;
    Ok((response.clone(), response.body_text()))
}

#[derive(Debug, Clone, Default)]
pub struct MsinQuery {
    pub severity: Vec<String>,
    pub include_exclude: String,
    pub search_field: String,
    pub search_string: String,
    pub age_filter: u32,
    pub sort_by: String,
    pub order: String,
    pub page: u32,
    pub page_size: u32,
}

impl MsinQuery {
    pub fn documented_default() -> Self {
        Self {
            severity: vec![
                "low".into(),
                "medium".into(),
                "high".into(),
                "critical".into(),
            ],
            include_exclude: "include".into(),
            search_field: "any".into(),
            search_string: String::new(),
            age_filter: 2,
            sort_by: "age".into(),
            order: "desc".into(),
            page: 1,
            page_size: 20,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.severity.is_empty() {
            return Err(Error::Invalid("select at least one severity".into()));
        }
        for severity in &self.severity {
            validate_severity(severity)?;
        }
        validate_one_of(
            &self.include_exclude,
            &["include", "exclude"],
            "include_exclude",
        )?;
        validate_one_of(
            &self.search_field,
            &["any", "ip", "hostname", "match_attribute", "vulnerability"],
            "search_field",
        )?;
        validate_age_filter(self.age_filter)?;
        validate_one_of(&self.sort_by, &["age"], "sort_by")?;
        validate_one_of(&self.order, &["asc", "desc"], "order")?;
        validate_page(self.page)?;
        validate_msin_page_size(self.page_size)?;
        Ok(())
    }

    pub fn filter_label(&self) -> String {
        format!(
            "severity={} age_filter={} page={} page_size={}",
            self.severity.join(","),
            self.age_filter,
            self.page,
            self.page_size
        )
    }
}

pub fn search_msin(config: &Config, query: &MsinQuery) -> Result<Value> {
    query.validate()?;
    let base = gui_base(&config.msin_base_url)?;
    let mut pairs = Vec::new();
    for severity in &query.severity {
        pairs.push(("severity".to_string(), severity.clone()));
    }
    pairs.push(("include_exclude".to_string(), query.include_exclude.clone()));
    pairs.push(("search_field".to_string(), query.search_field.clone()));
    if !query.search_string.is_empty() {
        pairs.push(("search_string".to_string(), query.search_string.clone()));
    }
    pairs.push(("age_filter".to_string(), query.age_filter.to_string()));
    pairs.push(("sort_by".to_string(), query.sort_by.clone()));
    pairs.push(("order".to_string(), query.order.clone()));
    pairs.push(("page".to_string(), query.page.to_string()));
    pairs.push(("page_size".to_string(), query.page_size.to_string()));
    let url = with_query(&join_url(&base, "search"), &pairs);
    let response = portal(config)?.get(&url)?;
    parse_json(&response)
}

pub fn get_msin(config: &Config, msin_id: &str) -> Result<Value> {
    let msin_id = validate_msin_id(msin_id)?;
    let base = gui_base(&config.msin_base_url)?;
    let url = with_query(
        &join_url(&base, "get"),
        &[("msin_id".to_string(), msin_id.to_string())],
    );
    let response = portal(config)?.get(&url)?;
    parse_json(&response)
}

#[derive(Debug, Clone, Default)]
pub struct SiaQuery {
    pub is_actioned: Option<bool>,
    pub start_date: String,
    pub end_date: String,
    pub sort: String,
    pub page: u32,
    pub page_size: u32,
}

impl SiaQuery {
    pub fn documented_default() -> Self {
        Self {
            is_actioned: None,
            start_date: String::new(),
            end_date: String::new(),
            sort: String::new(),
            page: 1,
            page_size: 10,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let start = if self.start_date.is_empty() {
            None
        } else {
            Some(self.start_date.as_str())
        };
        let end = if self.end_date.is_empty() {
            None
        } else {
            Some(self.end_date.as_str())
        };
        validate_date_range(start, end)?;
        if !self.sort.is_empty() {
            validate_sia_sort(&self.sort)?;
        }
        validate_page(self.page)?;
        validate_sia_page_size(self.page_size)?;
        Ok(())
    }

    pub fn filter_label(&self) -> String {
        let actioned = match self.is_actioned {
            Some(true) => "isActioned=true",
            Some(false) => "isActioned=false",
            None => "isActioned=any",
        };
        format!("{actioned} page={} pageSize={}", self.page, self.page_size)
    }
}

fn sias_base(config: &Config) -> Result<String> {
    let base = config.require_sias_base()?;
    gui_base(base)
}

pub fn list_sia(config: &Config, query: &SiaQuery) -> Result<Value> {
    query.validate()?;
    let base = sias_base(config)?;
    let mut pairs = Vec::new();
    if let Some(flag) = query.is_actioned {
        pairs.push(("isActioned".to_string(), flag.to_string()));
    }
    if !query.start_date.is_empty() {
        pairs.push(("startDate".to_string(), query.start_date.clone()));
    }
    if !query.end_date.is_empty() {
        pairs.push(("endDate".to_string(), query.end_date.clone()));
    }
    if !query.sort.is_empty() {
        pairs.push(("sort".to_string(), query.sort.clone()));
    }
    pairs.push(("page".to_string(), query.page.to_string()));
    pairs.push(("pageSize".to_string(), query.page_size.to_string()));
    let url = with_query(&join_url(&base, "sias"), &pairs);
    let response = portal(config)?.get(&url)?;
    parse_json(&response)
}

pub fn get_sia(config: &Config, alert_id: &str) -> Result<Value> {
    validate_uuid(alert_id, "alertId")?;
    let base = sias_base(config)?;
    let url = join_url(&base, &format!("sias/{alert_id}"));
    let response = portal(config)?.get(&url)?;
    parse_json(&response)
}

pub fn action_sia(config: &Config, alert_id: &str, actioned: bool) -> Result<HttpResponse> {
    validate_uuid(alert_id, "alertId")?;
    let base = sias_base(config)?;
    let url = join_url(&base, &format!("sias/{alert_id}"));
    let response = portal(config)?.post_json(&url, &json!({ "actioned": actioned }))?;
    expect_success(response, &[204])
}

#[derive(Debug, Clone)]
pub struct BulkResult {
    pub status: u16,
    pub missing: Vec<String>,
    pub complete: bool,
}

pub fn action_sia_bulk(config: &Config, body: &Value) -> Result<BulkResult> {
    if body.get("actioned").and_then(Value::as_array).is_none() {
        return Err(Error::Invalid(
            "bulk payload must contain an actioned array".into(),
        ));
    }
    let base = sias_base(config)?;
    let url = join_url(&base, "sias");
    let response = portal(config)?.post_json(&url, body)?;
    if response.status == 204 {
        return Ok(BulkResult {
            status: 204,
            missing: Vec::new(),
            complete: true,
        });
    }
    if response.status == 207 {
        let parsed = parse_json(&response).unwrap_or(Value::Null);
        let missing = parsed
            .get("missing_or_unauthorised_ids")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| match item {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        return Ok(BulkResult {
            status: 207,
            missing,
            complete: false,
        });
    }
    Err(Error::http(
        response.status,
        response.reason.clone(),
        &response.body_text(),
    ))
}

pub fn build_bulk_body(ids: &[String], actioned: bool) -> Result<Value> {
    if ids.is_empty() {
        return Err(Error::Invalid("select at least one alert id".into()));
    }
    let mut items = Vec::new();
    for id in ids {
        validate_uuid(id, "alertId")?;
        items.push(json!({ "id": id, "actioned": actioned }));
    }
    Ok(json!({ "actioned": items }))
}

pub fn parse_bulk_json(raw: &str) -> Result<Value> {
    let value: Value = serde_json::from_str(raw)?;
    if value.get("actioned").and_then(Value::as_array).is_none() {
        return Err(Error::Invalid(
            "bulk payload must contain an actioned array".into(),
        ));
    }
    Ok(value)
}

#[derive(Debug, Clone, Default)]
pub struct PhishingDraft {
    pub classification: String,
    pub response_required: bool,
    pub comment: String,
    pub primary_json: String,
    pub related_json: String,
}

impl PhishingDraft {
    pub fn new() -> Self {
        Self {
            classification: "Phishing Email".into(),
            response_required: false,
            comment: String::new(),
            primary_json: "{}".into(),
            related_json: "[]".into(),
        }
    }

    pub fn to_body(&self) -> Result<Value> {
        validate_classification(&self.classification)?;
        let primary: Value = serde_json::from_str(&self.primary_json)
            .map_err(|_| Error::Invalid("urls.primary must be valid JSON".into()))?;
        let mut urls = json!({ "primary": primary });
        if !self.related_json.trim().is_empty() {
            let related: Value = serde_json::from_str(&self.related_json)
                .map_err(|_| Error::Invalid("urls.related must be valid JSON".into()))?;
            crate::validate::validate_related(&related)?;
            urls["related"] = related;
        }
        let mut body = json!({
            "classification": self.classification,
            "responseRequired": self.response_required,
            "urls": urls
        });
        if !self.comment.is_empty() {
            body["comment"] = json!(self.comment);
        }
        Ok(body)
    }
}

pub fn parse_phishing_payload(raw: &str) -> Result<Value> {
    let value: Value = serde_json::from_str(raw)?;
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
    Ok(value)
}

pub fn submit_phishing(config: &Config, body: &Value) -> Result<Value> {
    let base = gui_base(config.require_phishing_base()?)?;
    let url = join_url(&base, "submit");
    let response = portal(config)?.post_json_phishing(&url, body)?;
    let response = expect_success(response, &[202])?;
    parse_json(&response)
}

fn misp_client(config: &Config) -> Result<(MispClient, String)> {
    let url = gui_base(config.require_misp_url()?)?;
    let key = config.require_misp_key()?;
    Ok((MispClient::new(key), url))
}

pub fn misp_version(config: &Config) -> Result<Value> {
    let (client, base) = misp_client(config)?;
    let response = client.get(&join_url(&base, "servers/getVersion"))?;
    parse_json(&response)
}

/// Default page size for the MISP event list. GET /events can return the
/// full index, which is too large to download.
pub const MISP_EVENT_LIST_LIMIT: u32 = 50;

pub fn misp_events(config: &Config) -> Result<Value> {
    misp_events_page(config, 1, MISP_EVENT_LIST_LIMIT)
}

pub fn misp_events_page(config: &Config, page: u32, limit: u32) -> Result<Value> {
    if page < 1 {
        return Err(Error::Invalid("page minimum is 1".into()));
    }
    if limit < 1 {
        return Err(Error::Invalid(
            "limit must be at least 1 for the event list".into(),
        ));
    }
    let search = MispSearch {
        page: page.to_string(),
        limit: limit.to_string(),
        ..MispSearch::default()
    };
    misp_event_search(config, &search)
}

pub fn misp_row_is_version(row: &Value) -> bool {
    row.get("version").is_some()
        && row.get("event_id").is_none()
        && row.get("info").is_none()
        && row.get("type").is_none()
}

pub fn misp_version_line(row: &Value) -> String {
    let Some(object) = row.as_object() else {
        return row.to_string();
    };
    let mut keys: Vec<&String> = object.keys().collect();
    keys.sort_by_key(|key| if key.as_str() == "version" { 0 } else { 1 });
    keys.into_iter()
        .map(|key| {
            let value = &object[key];
            let text = match value {
                Value::String(text) => text.clone(),
                Value::Null => "not provided".into(),
                other => other.to_string(),
            };
            format!("{key} {text}")
        })
        .collect::<Vec<_>>()
        .join("  ")
}

pub fn misp_row_is_event(row: &Value) -> bool {
    let attribute = ["event_id", "type", "category", "value"]
        .iter()
        .any(|key| row.get(*key).is_some());
    if attribute {
        return false;
    }
    row.get("info").is_some() || (row.get("id").is_some() && row.get("date").is_some())
}

pub fn misp_event_rows(body: &Value) -> Vec<Value> {
    let items = if let Some(items) = body.as_array() {
        items.clone()
    } else if let Some(items) = body.get("response").and_then(Value::as_array) {
        items.clone()
    } else {
        Vec::new()
    };
    items
        .into_iter()
        .map(|item| item.get("Event").cloned().unwrap_or(item))
        .collect()
}

pub fn misp_event(config: &Config, event_id: &str) -> Result<Value> {
    validate_misp_id(event_id, "eventId")?;
    let (client, base) = misp_client(config)?;
    let path = format!("events/view/{}", crate::http::encode(event_id.trim()));
    let response = client.get(&join_url(&base, &path))?;
    parse_json(&response)
}

pub fn misp_attribute(config: &Config, attribute_id: &str) -> Result<Value> {
    validate_misp_id(attribute_id, "attributeId")?;
    let (client, base) = misp_client(config)?;
    let path = format!(
        "attributes/view/{}",
        crate::http::encode(attribute_id.trim())
    );
    let response = client.get(&join_url(&base, &path))?;
    parse_json(&response)
}

#[derive(Debug, Clone, Default)]
pub struct MispSearch {
    pub value: String,
    pub type_name: String,
    pub category: String,
    pub tags: String,
    pub last: String,
    pub page: String,
    pub limit: String,
}

impl MispSearch {
    pub fn to_body(&self) -> Result<Value> {
        let mut body = json!({});
        if !self.value.is_empty() {
            body["value"] = json!(self.value);
        }
        if !self.type_name.is_empty() {
            body["type"] = json!(self.type_name);
        }
        if !self.category.is_empty() {
            body["category"] = json!(self.category);
        }
        if !self.tags.is_empty() {
            let tags: Vec<&str> = self
                .tags
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            body["tags"] = json!(tags);
        }
        if !self.last.is_empty() {
            body["last"] = json!(self.last);
        }
        if !self.page.is_empty() {
            let page: u32 = self
                .page
                .parse()
                .map_err(|_| Error::Invalid("page must be an integer".into()))?;
            if page < 1 {
                return Err(Error::Invalid("page minimum is 1".into()));
            }
            body["page"] = json!(page);
        }
        if !self.limit.is_empty() {
            let limit: u32 = self
                .limit
                .parse()
                .map_err(|_| Error::Invalid("limit must be an integer".into()))?;
            body["limit"] = json!(limit);
        }
        Ok(body)
    }
}

pub fn misp_attr_search(config: &Config, search: &MispSearch) -> Result<Value> {
    let body = search.to_body()?;
    let (client, base) = misp_client(config)?;
    let response = client.post_json(&join_url(&base, "attributes/restSearch"), &body)?;
    parse_json(&response)
}

pub fn misp_event_search(config: &Config, search: &MispSearch) -> Result<Value> {
    let body = search.to_body()?;
    let (client, base) = misp_client(config)?;
    let response = client.post_json(&join_url(&base, "events/restSearch"), &body)?;
    parse_json(&response)
}

pub fn phishing_ticket(value: &Value) -> String {
    let ticket = field_or_missing(value, "ticketId");
    if ticket != "not provided" {
        ticket
    } else {
        field_or_missing(value, "id")
    }
}

pub fn field_or_missing(value: &Value, key: &str) -> String {
    match value.get(key) {
        None | Some(Value::Null) => "not provided".into(),
        Some(Value::String(text)) if text.is_empty() => "not provided".into(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

pub fn json_text(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}
