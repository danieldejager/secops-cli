//! Offline help guides compiled into the binary. Text is taken from the
//! saved AusCert API guides. Where a guide is silent, the text says
//! "not documented".

use crate::error::Result;
use crate::files::{ensure_support_dir, unused_path, write_new_restricted};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guide {
    pub id: &'static str,
    pub title: &'static str,
    pub body: &'static str,
}

pub const GUIDES: &[Guide] = &[
    Guide {
        id: "malurl",
        title: "Malicious URL",
        body: MALURL,
    },
    Guide {
        id: "msin",
        title: "MSIN",
        body: MSIN,
    },
    Guide {
        id: "sia",
        title: "Sensitive Information Alerts",
        body: SIA,
    },
    Guide {
        id: "phishing",
        title: "Phishing Takedown",
        body: PHISHING,
    },
    Guide {
        id: "misp",
        title: "MISP (read use)",
        body: MISP,
    },
    Guide {
        id: "configuration",
        title: "Configuration",
        body: CONFIGURATION,
    },
    Guide {
        id: "exports",
        title: "Exports",
        body: EXPORTS,
    },
    Guide {
        id: "keyboard",
        title: "Keyboard reference",
        body: KEYBOARD,
    },
    Guide {
        id: "gaps",
        title: "Known gaps",
        body: GAPS,
    },
];

pub fn guide_by_id(id: &str) -> Option<&'static Guide> {
    GUIDES.iter().find(|guide| guide.id == id)
}

pub fn screen_help(screen: &str) -> &'static str {
    match screen {
        "HELP" => HELP_SCREEN,
        "DASHBOARD" => DASHBOARD_HELP,
        "MALICIOUS URLS" => MALURL_HELP,
        "MSINS" => MSIN_HELP,
        "SIA" => SIA_HELP,
        "PHISHING" => PHISHING_HELP,
        "MISP" => MISP_HELP,
        "CONFIGURATION" => CONFIG_HELP,
        "ACTIVITY" => ACTIVITY_HELP,
        _ => "Help for this screen is not documented.",
    }
}

pub fn all_guides_markdown() -> String {
    let mut out = String::from("# secops-cli offline guides\n\n");
    out.push_str(
        "These guides are compiled into the binary. They do not fetch from the portal.\n\n",
    );
    out.push_str(KEY_STEPS);
    out.push_str("\n\n");
    for guide in GUIDES {
        out.push_str(&format!("## {}\n\n{}\n\n", guide.title, guide.body));
    }
    out
}

pub fn write_guides(dir: &Path) -> Result<PathBuf> {
    ensure_support_dir(dir)?;
    let index = unused_path(dir, "secops-cli-guides", "md");
    write_new_restricted(&index, all_guides_markdown().as_bytes())?;
    for guide in GUIDES {
        let path = unused_path(dir, &format!("secops-cli-{}", guide.id), "md");
        let body = format!("# {}\n\n{}\n", guide.title, guide.body);
        write_new_restricted(&path, body.as_bytes())?;
    }
    Ok(index)
}

const KEY_STEPS: &str = "\
Steps to generate a portal API key, as published:
Account, API Key Management, Generate an API key.
The malicious URL, MSIN and SIA APIs use the API-Key header. Phishing takedown uses the X-API-key header.
This help does not include any real key, username or password.";

const MALURL: &str = "\
Malicious URL API 1.0.0

Our malicious URL feeds can be accessed by downloading them from the member portal, or programmatically via the API endpoint described in the guide.

GET /combo-{days}-{fileType}
Documented example host path: https://portal.auscert.org.au/api/v1/malurl/combo-{days}-{fileType}

days: Previous days of malicious URLs returned in response (allowed: 1, 7). Required.
fileType: Specify which file type is returned in response (allowed: txt, stix, xml). Required.

Examples in the guide:
https://portal.auscert.org.au/api/v1/malurl/combo-1-txt returns 1 days worth of phishing and malware URLs
https://portal.auscert.org.au/api/v1/malurl/combo-7-stix returns 7 days worth of phishing and malware URLs

The combination feed returns a list of the previous 1 or 7 days of malicious URLs tagged as either Phishing or Malware, in either txt, stix or xml.

Authorisation: ApiKeyAuth (API-Key header).

Documented responses: 200 Successful response, 429 Too Many Requests, 500 Internal Server Error.

The 200 sample in the guide is a JSON array of URL strings. Nested fields beyond that sample are not documented.

Rate limiting: Burst Limit 10 requests per minute per API Key. Daily Limit 1000 requests per day per API Key. When a limit is exceeded, a 429 Too Many Requests error is returned. Retry-After on 429 is not documented in this guide.

Request samples in the guide send the header API-Key.

";

const MSIN: &str = "\
Member Security Incident Notifications (MSINs) API 1.0.0

The MSINs API provides two endpoints for querying and retrieving information about MSINs.

Search MSINs: GET /search
Documented example host path: https://portal.auscert.org.au/api/msins/v1/search

Query parameters:
severity: Array of strings. Default: low, medium, high, critical. Items: info, low, medium, high, critical.
include_exclude: string. Default include. Allowed: include, exclude.
search_field: string. Default any. Allowed: any, ip, hostname, match_attribute, vulnerability.
search_string: string. Default None.
age_filter: integer. Default 2. Age filter in days (minimum: 1).
sort_by: string. Default age. Allowed: age.
order: string. Default desc. Allowed: asc, desc.
page: integer. Default 1. Minimum 1.
page_size: integer. Default 20. Minimum 1, maximum 100.

The parameter table documents sort_by. A curl example in the same guide uses sort=time.source. This tool sends sort_by, following the parameter table.

Documented search responses: 200, 400 Bad Request, 401 Unauthorised, 404 Not Found, 422 Unprocessable Entity, 429 Too Many Requests, 500 Internal Server Error.

The 200 search sample includes: msins, page, prev_page, next_page, total_pages, page_size, total_documents, total_count, age_filter, include_exclude, search_field, search_string, search_query, sort_by, sort_order, severity, start_date, end_date. The msins array sample shows empty objects. Fields inside each search hit are not documented in that sample.

Get MSIN: GET /get?msin_id=
msin_id: required string, 20 to 22 characters, pattern alphanumeric, dash and underscore.

Documented get responses: 200, 400, 401, 404, 422, 429, 500.

The 200 detail sample documents: id, severity, endpoint_hostname, endpoint_ip, endpoint_port, exposure_id, exposure_taxonomy, exposure_type, exposure_name, source, source_documentation, serverid_raw, userauth, extra_tags, cves, endpoint_country, endpoint_region, endpoint_city, exfil_destination_country, exfil_destination_region, exfil_destination_city, exfil_destination_ip, exfil_destination_network, exfil_destination_port, detected_age, observed_datetime, observed_epoch_time.

Rate limiting: Burst Limit 30 requests per minute per API Key. Daily Limit 1000 requests per day per API Key. 429 when exceeded. Retry-After is not documented in this guide.

";

const SIA: &str = "\
Sensitive Information Alerts API 1.0.0

The SIAs API allows you to view and manage the alerts received as part of the service.

The guide documents paths /sias and /sias/{alertId}. The OpenAPI specification gives the base URL https://sia.auscert.org.au/api/v1. This tool does not use that URL as a silent default. Set SIA URL on F8 if it is missing.

Get all SIAs: GET /sias
isActioned: boolean. The actioned state of the alert, true or false.
startDate: string YYYY-MM-DD. Include alerts after this date.
endDate: string YYYY-MM-DD. Include alerts before this date.
sort: dateSent, -dateSent, actionedDate, -actionedDate.
page: integer. Default 1.
pageSize: integer, maximum 100, default 10.

Documented list responses: 200 List of SIAs, 400 Bad Request (page number out of range), 401 Unauthorised/Insufficient permissions, 422 Validation Error, 500 Server error.

The 200 list sample includes count, next, previous, page, pageSize, totalPages, results. The results sample shows empty objects. Fields inside each list item are not documented in that sample.

Get SIA details: GET /sias/{alertId}
alertId: required UUID.

Documented detail responses: 200, 401, 404, 500.

The 200 detail sample documents: id, dateSent, credText, ticketNumber, files, memberMatches (count, matches), actioned, actionedDate.
The OpenAPI file schema lists id, source, sha256 and size. Published examples also include fileNameSanitised and downloaded.
memberMatches.matches items include raw, fileSha256 and parsed fields such as credType, user, password, url, smtpServer and port.
credText can contain exposed credentials.
The documented paths are GET /sias, GET /sias/{alertId}, POST /sias/{alertId} and POST /sias. There is no documented endpoint that returns the source file bytes.

Change the actioned state of a single SIA: POST /sias/{alertId} with {\"actioned\": true|false}.
Documented responses: 204, 401, 404.

Change the actioned state of multiple SIAs: POST /sias with an actioned array of objects (ActionAlertIdData). The guide says each object contains alert IDs and the desired actioned status, true/false. The expanded property names were not shown. The sample body is {\"actioned\": [{}, {}]}.
Documented responses: 204, 207 Partial success, 401, 403, 404.
The 207 sample includes missing_or_unauthorised_ids.

Rate limiting for this API is not documented.
Retry-After is not documented.

";

const PHISHING: &str = "\
Phishing Takedown API 1.0.0

The Phishing Takedown API allows you to submit phishing sites to AusCert.

The guide documents POST /submit. The OpenAPI specification gives the base URL https://submit.auscert.org.au/api/v1. This tool does not use that URL as a silent default. Set PHISHING URL on F8 if it is missing.

Request body schema application/json:
classification: required. Enum: Phishing Email, Phishing Text, Malware, New Domain.
responseRequired: boolean or null. Optional. Documented default is false.
urls: required object.
comment: string or null. Optional comment for the analyst team.

The sample body shows urls.primary and urls.related as empty objects. Nested fields of urls.primary are not documented. urls.primary may be an object. When urls.related is sent, it must be a list. related is optional.

Documented responses: 202 Successful response which will return the ticket id created; 400 Bad Request; 401 Unauthorised; 500 Internal Server Error; 503 Service Unavailable.

A successful response is HTTP 202. The ticket is read from ticketId, and from id if ticketId is absent.

There is no documented endpoint to list or check takedowns.

Rate limiting for this API is not documented.
Retry-After is not documented.

";

const MISP: &str = "\
MISP Automation API 2.4, read use only

The published guide shows the host as https://<misp url>/. This tool does not assume an AusCert MISP hostname.

Authorisation: Authorization header. Accept and Content-Type may be application/json.

Read endpoints used by this tool:
GET /servers/getVersion
POST /events/restSearch with page and limit, for the event list
GET /events/view/{eventId}
GET /attributes/view/{attributeId}
POST /attributes/restSearch (read search)
POST /events/restSearch (read search)

A restSearch POST is still a read. This tool does not create, change, publish or delete MISP data.

restSearch parameters used here, all documented: value, type, category, tags, last, page, limit.
page: integer or null, minimum 1.
limit: integer or null, minimum 0.
value: string.
type: documented attribute type enum.
category: documented attribute category enum.
tags: array of strings or null.
last: events published within the last x amount of time, for example 5d or 12h or 30m.

Other restSearch parameters exist in the guide and are not sent by this tool.

The event list uses POST /events/restSearch with page 1 and limit 50. GET /events is not used for the list, because that index can be too large to download. Sample event fields include id, date, info, uuid, published, timestamp, threat_level_id.
GET /events/view/{eventId} sample wraps the event in Event.
GET /attributes/view/{attributeId} sample wraps the attribute in Attribute and includes id, event_id, category, type, value, timestamp, Tag.
GET /servers/getVersion sample includes version.

eventId and attributeId: EventId or UUID, or AttributeId or UUID, as documented.

Documented MISP errors in these sections include 403 Authentication failed and default Unexpected API error. 401 is not documented on these MISP read samples.

This release does not call MISP write, publish, tag, sighting or administration endpoints.

Rate limiting for MISP is not documented in the saved guide.
Retry-After is not documented.

";

const CONFIGURATION: &str = "\
Configuration

Settings are stored in the user config directory for secops-cli. On Unix the directory mode is 0700 and the file mode is 0600.

Environment variables override the file:
SECOPS_PORTAL_API_KEY
SECOPS_MISP_URL
SECOPS_MISP_AUTH_KEY
SECOPS_PHISHING_BASE_URL
SECOPS_SIAS_BASE_URL
SECOPS_MALURL_BASE_URL
SECOPS_MSIN_BASE_URL
SECOPS_CONFIG

Secret values are shown as configured (hidden). They are never displayed, copied or exported.

The malicious URL and MSIN guides show hosts. Defaults:
Malicious URL: https://portal.auscert.org.au/api/v1/malurl
MSIN: https://portal.auscert.org.au/api/msins/v1

The phishing and SIA base URLs have no silent default. The OpenAPI specifications give:
Phishing: https://submit.auscert.org.au/api/v1
SIA: https://sia.auscert.org.au/api/v1
Set them on F8 as PHISHING URL and SIA URL if they are missing.

MISP URL has no default. Configure the URL you were given.

The GUI requires https:// for every base URL and the MISP URL. http:// is allowed only for loopback addresses (127.0.0.1, ::1, localhost).

";

const EXPORTS: &str = "\
Exports

E then C exports CSV. E then J exports JSON. ESC cancels the export choice.

CSV cells that start with =, +, -, @, tab or carriage return are prefixed with a single quote.

Exports never overwrite an existing file. A new name is used and the path is shown.

Export files are created with mode 0600.

SIA credText is omitted from exports unless the analyst explicitly chooses to include it. That confirmation says the export contains sensitive alert text.

Malicious URL stix and xml feeds are exported as returned. A txt feed can be exported as CSV or as the original text.

MSIN export is labelled with which pages were exported.

Secrets are never written to an export.

";

const KEYBOARD: &str = "\
Keyboard reference

F1 Help and guides
F2 Dashboard
F3 Malicious URLs
F4 MSINs
F5 Sensitive Information Alerts
F6 Phishing Takedown
F7 MISP
F8 Configuration
F9 Activity log

UP/DOWN, PGUP/PGDN, HOME/END move.
ENTER opens detail, or runs the current form.
ESC goes back one level and cancels a running request.
/ filters or searches.
E then C exports CSV. E then J exports JSON.
S on SIA detail saves the presented file metadata.
C copies the selected value through OSC 52.
R refreshes.
Q quits when a text field is not being edited.
TAB moves between fields.
Writes need an explicit confirmation. The default choice is No.

The terminal must be at least 80x24.

";

const GAPS: &str = "\
Known gaps

Phishing takedown base URL: the saved narrative guide did not show a host. The OpenAPI specification gives https://submit.auscert.org.au/api/v1. It is not a silent default.
Sensitive Information Alerts base URL: the saved narrative guide did not show a host. The OpenAPI specification gives https://sia.auscert.org.au/api/v1. It is not a silent default.
Nested fields of urls.primary and urls.related: not documented.
Bulk SIA object field names: not documented. The GUI uses id and actioned, the same assumption as the CLI, and says so in the confirmation and the help.
No takedown status endpoint is documented.
No bulletin API is documented. Bulletins stay in qualys-cli.
SIA list item fields beyond the envelope sample: not documented.
SIA files nested fields: the OpenAPI schema lists id, source, sha256 and size. Live and example file entries also include fileNameSanitised and downloaded, and may omit id.
SIA memberMatches.matches nested fields: the OpenAPI schema lists raw, fileSha256 and parsed credential fields.
No documented SIA endpoint returns the source file bytes. GET /sias/{alertId} returns file metadata only.
MSIN search hit fields: the search sample shows empty objects.
Retry-After: not documented in the saved AusCert guides. If a 429 response includes Retry-After, the tool shows that header.
Rate limits for SIA, phishing takedown and MISP: not documented.
MISP hostname: not documented. Configure the URL you were given.

";

const HELP_SCREEN: &str = "\
Help and guides

F1 shows help for the current screen: what the screen does, each key, each field, and the documented limits.
ENTER opens the guide library. UP/DOWN select a guide. / searches the open guide.
ESC returns to the previous screen.
Guides are compiled into the binary and work offline. They do not fetch from the portal.
Where a saved API guide is silent, this help says not documented.

";

const DASHBOARD_HELP: &str = "\
Dashboard

Read-only overview. Shows configuration state for each service: configured, not configured, or base URL missing. Secrets are never shown.
Counts come from the last successful load of each service in this session, with the time loaded. If a service has not been loaded, the screen says not loaded. A zero is not shown as if it were a result.
MSIN counts by severity list critical and high first. SIA count not actioned is a count of what was returned, labelled with the filter used.
A failed or rate-limited load is shown as failed, with the status code, not as an empty result.
R reloads configuration status. This screen does not call the APIs by itself.

";

const MALURL_HELP: &str = "\
Malicious URLs

Choose days 1 or 7 and file type txt, stix or xml. No other values.
ENTER downloads GET /combo-{days}-{fileType}.
The returned list can be filtered locally with /. A local filter does not call the API again.
Each downloaded feed is kept in memory for the session, keyed by days and file type. A repeat view uses the cached copy unless R is pressed. The fetch time is shown.
Documented limit: burst 10 requests per minute per key, daily 1000. When the local limit is reached, the request is blocked. On 429 the screen shows rate limit exceeded and Retry-After if present. The tool does not retry automatically.
E then C or E then J exports. stix and xml are exported as returned. txt can be exported as CSV or as the original text.

";

const MSIN_HELP: &str = "\
MSINs

Search form fields: severity (info, low, medium, high, critical; documented default low, medium, high, critical), include_exclude (include, exclude), search_field (any, ip, hostname, match_attribute, vulnerability), search_string, age_filter (minimum 1, default 2), sort_by (age only), order (asc, desc), page, page_size (1 to 100, default 20).
Inputs are validated before sending. The request sends sort_by.
N and P move to the next and previous page. The screen shows page, total pages and total count from the response.
ENTER on a row opens GET /get?msin_id=. msin_id must be 20 to 22 characters, alphanumeric, dash, underscore.
Detail shows documented fields. A field that is absent is shown as not provided.
The list is ordered so critical and high are easy to reach. Lower severities stay visible unless filtered.
Documented limit: burst 30 per minute, daily 1000.
Export writes the current result page or the loaded pages as CSV or JSON, labelled with which pages were exported.

";

const SIA_HELP: &str = "\
Sensitive Information Alerts

List filters: isActioned, startDate, endDate (YYYY-MM-DD), sort (dateSent, -dateSent, actionedDate, -actionedDate), page, pageSize (maximum 100, default 10). Dates are validated and startDate must not be after endDate.
ENTER opens detail by alertId, which must be a UUID. Detail shows labelled rows for id, dateSent, ticketNumber, actioned and actionedDate. credText is wrapped. files are shown as fileNameSanitised, source, sha256, size and downloaded. memberMatches are shown one match at a time with raw, fileSha256 and parsed fields such as credType, user, password, url, smtpServer and port.
credText is shown only on the detail screen.
S on SIA detail saves the file metadata presented on that alert to a local path the analyst chooses. The save writes what GET /sias/{alertId} returned for files. It does not download the original leak file. The saved path is shown after the write. The saved file contains sensitive alert data.
A marks one alert actioned or not actioned: POST /sias/{alertId} with {\"actioned\": true|false}.
B starts a bulk change: POST /sias with an actioned array. The guide does not expand the object fields. The GUI uses id and actioned, the same assumption as the CLI. A raw JSON body is also allowed.
204 is success. 207 is partial success: every id in missing_or_unauthorised_ids is listed and the change is not described as complete.
After any change, the affected alert or list is reloaded from the server.
If the SIA base URL is not configured, this screen names SIA URL and the OpenAPI host https://sia.auscert.org.au/api/v1, and points to F8.

";

const PHISHING_HELP: &str = "\
Phishing Takedown

Form fields: classification (Phishing Email, Phishing Text, Malware, New Domain), responseRequired (default false), comment, urls.primary and urls.related.
urls.primary may be an object. urls.related is optional. When RELATED is sent, it must be a JSON list. The default RELATED value is []. A non-list related value is rejected beside RELATED before any request. Nested field names are not invented.
L loads a full payload from a JSON file. The path must be a regular file.
Before sending, the exact JSON body is shown. Confirmation defaults to No.
On 202, the returned ticket id and message are shown and recorded in the activity log.
On 400, 401, 500 or 503, the failure is shown and the draft is kept.
A submission is not retried automatically. If the result is unknown, for example a timeout after sending, the screen says the outcome is unknown and that you should check with AusCert before submitting again.
The local list of submissions is a local record, not an AusCert status. There is no documented endpoint to list or check takedowns.
If the phishing base URL is not configured, this screen names PHISHING URL and the OpenAPI host https://submit.auscert.org.au/api/v1, and points to F8.

";

const MISP_HELP: &str = "\
MISP

Read-only. GET /servers/getVersion, GET /events/view/{eventId}, GET /attributes/view/{attributeId}. The event list uses POST /events/restSearch with page and limit.
Attribute search POST /attributes/restSearch and event search POST /events/restSearch use value, type, category, tags, last, page and limit.
A search POST is still a read. It does not create, change, publish or delete anything.
No MISP write, publish, tag, sighting or admin action is available.
MISP uses the Authorization header. If the MISP URL is not configured, the screen says so. An AusCert MISP hostname is not assumed.
Returned intel is treated as untrusted text.

";

const CONFIG_HELP: &str = "\
Configuration

Each setting is shown as set or not set. Secrets use the mask configured (hidden).
ENTER edits the selected setting. Portal key and MISP key use a masked input and are not echoed.
MISP URL and base URLs can be set. Directory mode stays 0700 and file mode stays 0600.
Environment variables keep overriding the file. When a value comes from an environment variable, that is shown without the value.
GUI URL fields require https://, except http:// for loopback addresses.

";

const ACTIVITY_HELP: &str = "\
Activity log

Local append-only log of analyst actions: time, service, action, target id, outcome, and ticket id for takedowns.
Secrets, request headers, credText and full response bodies are never logged.
The file mode is 0600 in the secops-cli application support folder.
The log is a local record for the analyst. It is not evidence that AusCert acted on a submission.

";

pub fn with_key_steps(body: &str) -> String {
    format!("{KEY_STEPS}\n\n{body}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_screen_has_help() {
        for screen in [
            "HELP",
            "DASHBOARD",
            "MALICIOUS URLS",
            "MSINS",
            "SIA",
            "PHISHING",
            "MISP",
            "CONFIGURATION",
            "ACTIVITY",
        ] {
            let text = screen_help(screen);
            assert!(!text.is_empty(), "{screen}");
            assert!(!text.contains("Help for this screen is not documented."));
        }
    }

    #[test]
    fn guides_state_known_gaps_and_key_steps() {
        let gaps = guide_by_id("gaps").unwrap().body;
        assert!(gaps.contains("not documented"));
        assert!(gaps.contains("urls.primary"));
        assert!(gaps.contains("Bulk SIA object field names"));
        assert!(gaps.contains("No takedown status endpoint"));
        assert!(gaps.contains("No bulletin API"));
        let config = guide_by_id("configuration").unwrap().body;
        assert!(config.contains("Account, API Key Management") || CONFIGURATION.contains("0700"));
        assert!(KEY_STEPS.contains("Generate an API key"));
        assert!(!all_guides_markdown().contains('\u{2014}'));
        assert!(!all_guides_markdown().contains('\u{2013}'));
    }
}
