# secops

`secops` is a command line tool for analysts who use the documented AusCert services:

- Malicious URL API 1.0.0
- Member Security Incident Notifications (MSIN) API 1.0.0
- Phishing Takedown API 1.0.0
- Sensitive Information Alerts API 1.0.0
- MISP Automation API 2.4, against a MISP URL that you configure

Read commands only fetch data. Phishing submissions and SIA actioned-state changes are separate write commands. A write never runs as part of a read. Writes ask for confirmation unless you pass `--yes`. If input is not interactive, the write is refused unless `--yes` is present.

There is no bulletin or advisory collection in this tool.

The crate name is `secops-cli`. The shipped binary is `secops`. Settings stay in the `secops-cli` config directory.

`secops gui` opens a full-screen analyst console. `secops docs` writes the offline help guides.

## Licence

This project is licensed under the GNU General Public License v3.0. See `LICENSE`.

## Configuration

Settings are stored in the user config directory:

- macOS: `~/Library/Application Support/secops-cli/config.toml`
- Linux: `~/.config/secops-cli/config.toml`

On Unix the config directory is created with mode `0700` and the config file with mode `0600`.

Environment variables override values from the config file:

| Setting | Environment variable |
| --- | --- |
| Portal API key | `SECOPS_PORTAL_API_KEY` |
| MISP URL | `SECOPS_MISP_URL` |
| MISP auth key | `SECOPS_MISP_AUTH_KEY` |
| Phishing takedown base URL | `SECOPS_PHISHING_BASE_URL` |
| SIAs base URL | `SECOPS_SIAS_BASE_URL` |
| Malicious URL base URL | `SECOPS_MALURL_BASE_URL` |
| MSIN base URL | `SECOPS_MSIN_BASE_URL` |
| Config file path | `SECOPS_CONFIG` |

`secops configure status` shows whether each secret is configured. Secret values are never printed.

Do not commit API keys or config files that contain keys.

### Portal API key

The malicious URL, MSIN and SIA APIs use the `API-Key` header. Phishing takedown uses the `X-API-key` header. Generate a key in the member portal under Account, API Key Management.

```
secops configure portal-key
printf '%s' 'placeholder-portal-key' | secops configure portal-key --stdin
```

### MISP URL and auth key

MISP uses the `Authorization` header, not `API-Key`. The published MISP guide shows the host as `https://<misp url>/`. This tool does not assume an AusCert MISP hostname. Configure the URL you were given.

```
secops configure misp --url https://misp.example.test --key placeholder-misp-key
```

### Phishing and SIA base URLs

The saved narrative guides document `POST /submit` and the `/sias` paths. The OpenAPI specifications give these base URLs:

- Phishing takedown: `https://submit.auscert.org.au/api/v1`
- Sensitive Information Alerts: `https://sia.auscert.org.au/api/v1`

Those hosts are not silent defaults. Set them before using the related commands:

```
secops configure phishing-base-url https://submit.auscert.org.au/api/v1
secops configure sias-base-url https://sia.auscert.org.au/api/v1
```

`POST /submit` is sent to `{phishing-base-url}/submit`. SIA requests are sent to `{sias-base-url}/sias` and `{sias-base-url}/sias/{alertId}`.

The MISP URL is not confirmed. This tool does not assume an AusCert MISP hostname.

The malicious URL and MSIN guides do show hosts. Defaults:

- Malicious URL: `https://portal.auscert.org.au/api/v1/malurl`
- MSIN: `https://portal.auscert.org.au/api/msins/v1`

You can override those defaults if needed:

```
secops configure malurl-base-url https://portal.auscert.org.au/api/v1/malurl
secops configure msin-base-url https://portal.auscert.org.au/api/msins/v1
```

## Commands

Every command and subcommand accepts `--help` or a trailing `help` token. Help text includes examples.

Global option:

- `--json` prints JSON responses as JSON. The malicious URL feed is always written as returned.

### configure

```
secops configure status
secops configure portal-key
secops configure misp --url https://misp.example.test --key placeholder-misp-key
secops configure phishing-base-url https://takedown.example.test/api
secops configure sias-base-url https://sias.example.test/api
```

### malurl

Downloads `GET /combo-{days}-{fileType}`. `days` is `1` or `7`. `fileType` is `txt`, `stix` or `xml`. The response body is written unchanged to standard output, or to `--output`.

The malicious URL API allows 10 requests per minute and 1000 requests per day. A limit breach returns HTTP 429.

```
secops malurl --days 1 --file-type txt
secops malurl --days 7 --file-type stix --output combo-7-stix.json
```

### msin search

`GET /search` with the documented filters: `severity`, `include_exclude`, `search_field`, `search_string`, `age_filter`, `sort_by`, `order`, `page`, `page_size`.

The parameter table documents `sort_by` with default `age`. The curl example in the same guide uses `sort=time.source`. This tool sends `sort_by`, following the parameter table.

If you do not pass `--severity`, the request uses the documented default set `low`, `medium`, `high` and `critical`. That default leaves out `info`.

The MSIN API allows 30 requests per minute and 1000 requests per day. A limit breach returns HTTP 429.

```
secops msin search
secops msin search --severity high --severity critical --age-filter 7
secops msin search --search-field ip --search-string 192.0.2.10 --csv
secops --json msin search --page 1 --page-size 20
```

### msin get

`GET /get?msin_id=`. The identifier must be 20 to 22 characters and may contain only letters, digits, dashes and underscores.

```
secops msin get --msin-id abcdEFGH1234_-xyz7890
```

### sia list

`GET /sias` with optional `isActioned`, `startDate`, `endDate`, `sort`, `page` and `pageSize`.

```
secops sia list
secops sia list --is-actioned false --start-date 2026-01-01 --end-date 2026-01-31
secops sia list --sort=-dateSent --csv
```

### sia get

`GET /sias/{alertId}`.

Default text output is labelled and wrapped to the terminal width. `credText` is wrapped in full. `files` lists `fileNameSanitised`, `source`, `sha256`, `size` and `downloaded`. `memberMatches` lists one match at a time with `raw`, `fileSha256` and parsed fields such as `credType`, `user`, `password`, `url`, `smtpServer` and `port`. `--json` prints the API body as JSON.

```
secops sia get 546af863-1a22-4a68-a0ee-f96b05c776bf
secops --json sia get 546af863-1a22-4a68-a0ee-f96b05c776bf
```

### sia action

`POST /sias/{alertId}` with `{"actioned": true}` or `{"actioned": false}`. This is a write.

```
secops sia action 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned true
secops sia action 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned false --yes
```

### sia action-bulk

`POST /sias` with an `actioned` array. This is a write.

The guide describes each array item as an object containing an alert ID and the desired actioned status. The expanded property names were not shown in the guide text. When you pass `--id` and `--actioned`, this tool sends objects with `id` and `actioned`, matching the field names used by `GET /sias/{alertId}`. If your portal documentation uses different property names, pass the exact body with `--payload`.

```
secops sia action-bulk --id 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned true --yes
secops sia action-bulk --payload sia-bulk.example.json --yes
```

Example payload:

```
{
  "actioned": [
    {
      "id": "546af863-1a22-4a68-a0ee-f96b05c776bf",
      "actioned": true
    }
  ]
}
```

HTTP 204 is treated as success. HTTP 207 is reported as partial success, including any `missing_or_unauthorised_ids`.

### phishing submit

`POST /submit`. This is a write. `classification` is `Phishing Email`, `Phishing Text`, `Malware` or `New Domain`. `urls.primary` is required and may be an object. `urls.related` is optional and, when sent, must be a list. `responseRequired` and `comment` are optional. A successful submission returns HTTP 202 with `ticketId`. The request sends the portal key in `X-API-key`.

Pass `primary` as JSON. Pass `related` as a JSON list, or omit it. A payload file may omit `related`. A non-list `related` value is rejected before the request.

```
secops phishing submit --payload takedown.example.json --yes
secops phishing submit --classification "Phishing Email" --primary-json primary.example.json --related-json related.example.json --comment "Seen in mail to analysts@example.test" --yes
```

Example payload:

```
{
  "classification": "Phishing Email",
  "responseRequired": true,
  "urls": {
    "primary": {},
    "related": []
  },
  "comment": "Example comment for the analyst team"
}
```

Fill `primary` and `related` with the nested fields from your member OpenAPI document.

### misp

Small read path against the configured MISP URL:

- `GET /servers/getVersion`
- `POST /events/restSearch` with `page` and `limit`, for the event list
- `GET /events/view/{eventId}`
- `GET /attributes/view/{attributeId}`

`misp events` requests page 1 with a limit of 50. It does not download `GET /events`.

```
secops misp version
secops misp events
secops misp event 12345
secops misp attribute 12345
```

## GUI

```
secops gui
NO_COLOR=1 secops gui
```

The screen uses the same DOS-style frame as `qualys gui`: blue background, title bar with the app name, version and screen name, cyan values, a yellow bar on the selected row, a status line and a key bar. The terminal must be at least 80x24. A smaller terminal shows a clear message.

`secops gui --plain` exits and names the text commands. `secops gui --json` exits because the screen is not JSON.

On SIA DETAIL, UP/DOWN scroll the labelled alert. S saves the file metadata presented on that alert to a local path. The save writes what `GET /sias/{alertId}` returned for `files`. It does not download the original leak file. The screen shows the saved path. The saved file contains sensitive alert data. E still exports the alert.

Screens:

| Key | Screen |
| --- | --- |
| F1 | Help and guides |
| F2 | Dashboard |
| F3 | Malicious URLs |
| F4 | MSINs |
| F5 | Sensitive Information Alerts |
| F6 | Phishing Takedown |
| F7 | MISP |
| F8 | Configuration |
| F9 | Activity log |

Keys: UP/DOWN, PGUP/PGDN, HOME/END move; ENTER opens detail; ESC goes back one level and cancels a running request; `/` filters or searches; E then C exports CSV, E then J exports JSON; S on SIA DETAIL saves the presented file metadata; C copies the selected value through OSC 52; R refreshes; Q quits.

The only GUI writes are phishing submission, a single SIA actioned change and a bulk SIA actioned change. Each write shows the service, the target and the exact request body. The default choice is No.

GUI requests require `https://`. `http://` is allowed only for loopback addresses. Redirects are not followed.

F1 opens help for the current screen and the offline guide library. Guides are compiled into the binary and do not fetch from the portal.

```
secops docs
secops docs --path-only
secops docs --output ./guides
```

Opening a browser is optional (`--open`) and is not required.

## CSV export

`--csv` on `msin search` and `sia list` writes CSV. Cells that start with `=`, `+`, `-`, `@`, tab or carriage return are prefixed with a single quote so spreadsheet software does not treat them as formulas.

## Errors and rate limits

Failed requests report the real HTTP status, for example `HTTP 429 Too Many Requests`. Response bodies are included when the server returns one. If a `Retry-After` header is present on HTTP 429, it is shown.

## Build, test and run on macOS with Apple Silicon

Install a current stable Rust toolchain, then from the repository root:

```
cargo build --release
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
./target/release/secops --help
./target/release/secops gui
./target/release/secops docs --path-only
```

Install the `secops` binary onto your `PATH`:

```
cargo install --path .
secops --help
```

Tests start a local mock HTTP server. They do not call the live AusCert APIs and they do not submit real takedowns.
