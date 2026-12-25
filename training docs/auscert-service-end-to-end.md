# AusCert Service End-to-End Training Guide

**Tool:** `secops` (from [secops-cli](https://github.com/danieldejager/secops-cli) v1.0.0)
**Date:** December 2026
**Audience:** Security analysts, SOC engineers, and incident responders using AusCert member API services

---

## 1. Introduction

This training guide walks you through the AusCert member API services from start to finish using `secops`, the command-line and terminal-GUI program distributed in the [secops-cli](https://github.com/danieldejager/secops-cli) project. By the time you finish this guide, you will be able to install `secops`, configure your API keys and service endpoints safely, work across all five AusCert API services from both the command line and the interactive console, export results for reporting, handle common errors, and verify that each analyst task is properly completed.

The five AusCert API services covered in this guide are:

1. **Malicious URL Feed** (Malicious URL API 1.0.0): download recent malicious URL combination feeds for blocking, enrichment, or hunting.
2. **Member Security Incident Notifications (MSIN)** (MSIN API 1.0.0): search and inspect security incident notifications affecting your organisation.
3. **Sensitive Information Alerts (SIA)** (SIA API 1.0.0): review credential and sensitive-data exposure alerts and mark them as actioned once handled.
4. **Phishing Takedown** (Phishing Takedown API 1.0.0): prepare, preview, and submit phishing URL takedown requests to AusCert.
5. **MISP Threat Intelligence** (MISP Automation API 2.4): perform read-only threat intelligence lookups against the AusCert MISP instance.

You can work with all five services directly from your shell for scripting and automation, or launch the full-screen terminal interface with `secops gui` for interactive triage. Both interfaces share the same configuration file and write to the same local activity log.

### The Analyst Workflow at a Glance

| Stage | What You Do | Section |
| --- | --- | --- |
| 1. Install | Download the [secops-cli v1.0.0 release](https://github.com/danieldejager/secops-cli/releases/tag/v1.0.0), verify checksums, and place `secops` on your PATH | Section 3 |
| 2. Configure | Set your AusCert portal API key, service base URLs, and MISP credentials via CLI or F8 | Section 4 |
| 3. Navigate the GUI | Learn the function keys (F1 to F9), Tab order, ESC navigation, and offline help library | Section 5 |
| 4. Operate the Services | Work with Malicious URLs (F3), MSINs (F4), SIA (F5), Phishing Takedown (F6), and MISP (F7) | Sections 6 to 10 |
| 5. Practice Walkthroughs | Follow key-by-key GUI exercises with realistic data and screenshots | Section 11 |
| 6. Review & Export | Check the local activity log (F9) and export safe CSV or JSON files | Sections 12 and 13 |
| 7. Troubleshoot & Close | Resolve common setup or HTTP errors and confirm "done" criteria for every task | Sections 14 and 15 |

---

## 2. Before You Start

Take two minutes to check these prerequisites before you begin:

- **Terminal size:** For `secops gui`, use a terminal window of at least 80 columns by 24 rows. If your terminal is smaller, the GUI displays `Terminal too small` and asks you to resize the window or press `Q` to quit.
- **AusCert portal API key:** You need a valid AusCert member portal API key for the Malicious URL, MSIN, SIA, and Phishing Takedown services.
- **MISP credentials:** To use MISP lookups, you need the AusCert MISP URL (`https://misp.auscert.org.au`) and your separate MISP Authorization key.
- **Optional source build:** If your environment requires compiling from source rather than using prebuilt binaries, you need a current stable Rust toolchain (`cargo` and `rustc`).
- **Credential hygiene:** Never paste an API key, password, or exposed credential from an SIA alert into a document, ticket, chat channel, or screenshot.

---

## 3. Installation

Prebuilt binaries for Linux, macOS, and Windows are published on the [secops-cli v1.0.0 release](https://github.com/danieldejager/secops-cli/releases/tag/v1.0.0) page (all releases are listed on the [secops-cli releases](https://github.com/danieldejager/secops-cli/releases) page). The v1.0.0 release contains four files:

| File | Contents |
| --- | --- |
| `secops-cli-v1.0.0-linux-x86_64.tar.gz` | Linux x86_64 `secops` and `secops-cli` binaries, plus `LICENSE` and `README.md` |
| `secops-cli-v1.0.0-macos-universal.tar.gz` | macOS universal (`arm64` and `x86_64`) `secops` and `secops-cli` binaries, signed and notarised by Apple, plus `LICENSE` and `README.md` |
| `secops-cli-v1.0.0-windows-x86_64.zip` | Windows x86_64 `secops.exe` and `secops-cli.exe`, plus `LICENSE` and `README.md` |
| `SHA256SUMS` | SHA-256 checksums for all three release archives |

> **Which binary should you run?** Each published v1.0.0 archive contains both `secops` and `secops-cli` (or `secops.exe` and `secops-cli.exe` on Windows). The command to use is `secops`. Running `secops --version` prints `secops-cli 1.0.0`, and opening the interactive console shows `SECOPS-CLI v1.0` in the title bar.

### 3.1 Install on Linux

Download the Linux archive and checksum file from the [secops-cli v1.0.0 release](https://github.com/danieldejager/secops-cli/releases/tag/v1.0.0), verify the checksum, unpack the archive, and copy `secops` onto your PATH:

```bash
curl -LO https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/secops-cli-v1.0.0-linux-x86_64.tar.gz
curl -LO https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/SHA256SUMS
grep linux-x86_64 SHA256SUMS | sha256sum -c -
tar -xzf secops-cli-v1.0.0-linux-x86_64.tar.gz
./secops-cli-v1.0.0-linux-x86_64/secops --version
```

1. Run the first two commands to download `secops-cli-v1.0.0-linux-x86_64.tar.gz` and `SHA256SUMS`.
2. Run the third command and confirm it prints `secops-cli-v1.0.0-linux-x86_64.tar.gz: OK`.
3. Unpack the archive with `tar`.
4. Check the version output. You should see `secops-cli 1.0.0`.
5. Install the `secops` binary to a folder on your PATH, for example:
   `sudo cp ./secops-cli-v1.0.0-linux-x86_64/secops /usr/local/bin/`
6. Launch the interactive console with `secops gui`. The Dashboard opens with `SECOPS-CLI v1.0` in the top-left title bar.

### 3.2 Install on macOS

The macOS universal archive runs natively on both Apple Silicon and Intel Macs and is signed and notarised by Apple:

```bash
curl -LO https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/secops-cli-v1.0.0-macos-universal.tar.gz
curl -LO https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/SHA256SUMS
grep macos-universal SHA256SUMS | shasum -a 256 -c -
tar -xzf secops-cli-v1.0.0-macos-universal.tar.gz
./secops-cli-v1.0.0-macos-universal/secops --version
```

1. Run the first two commands in Terminal to download the macOS archive and `SHA256SUMS`.
2. Verify the checksum and confirm `secops-cli-v1.0.0-macos-universal.tar.gz: OK`.
3. Unpack the archive and check `./secops-cli-v1.0.0-macos-universal/secops --version`, which prints `secops-cli 1.0.0`.
4. Copy `secops` to a directory on your PATH, for example:
   `sudo cp ./secops-cli-v1.0.0-macos-universal/secops /usr/local/bin/`
5. Run `secops gui` to open the Dashboard.

### 3.3 Install on Windows

Run the following commands in PowerShell to download and verify the Windows zip archive from the [secops-cli v1.0.0 release](https://github.com/danieldejager/secops-cli/releases/tag/v1.0.0):

```powershell
Invoke-WebRequest https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/secops-cli-v1.0.0-windows-x86_64.zip -OutFile secops-cli-v1.0.0-windows-x86_64.zip
Invoke-WebRequest https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/SHA256SUMS -OutFile SHA256SUMS
Get-FileHash .\secops-cli-v1.0.0-windows-x86_64.zip -Algorithm SHA256
```

1. Run the first two commands to download the zip archive and `SHA256SUMS`.
2. Run `Get-FileHash` and compare the SHA-256 hash against the matching line in `SHA256SUMS`.
3. Extract the archive and run `.\secops.exe --version` from PowerShell or Windows Terminal. You should see `secops-cli 1.0.0`.
4. If Windows SmartScreen prompts you on first run, choose **More info**, then **Run anyway**.
5. Start the interactive console with `.\secops.exe gui`.

### 3.4 Build from Source (Optional)

If your organisation builds tools from source instead of downloading release archives, clone the [secops-cli](https://github.com/danieldejager/secops-cli) repository and check out the `v1.0.0` release tag using a current stable Rust toolchain:

```bash
git clone https://github.com/danieldejager/secops-cli.git
cd secops-cli
git checkout v1.0.0
cargo build --release
cargo test
./target/release/secops --version
```

1. Clone the repository, move into the directory, check out tag `v1.0.0`, and build with `cargo build --release`.
2. Optionally run `cargo test`. The test suite runs against a local mock server; it does not contact live AusCert APIs and never submits real takedowns.
3. Verify `./target/release/secops --version` prints `secops-cli 1.0.0`.
4. Start the console with `./target/release/secops gui`, or install `secops` onto your PATH with:

```bash
cargo install --path .
secops gui
```

![Figure 1. The secops GUI Dashboard opening screen showing function keys F1 to F9 along the bottom bar.](images/secops-dashboard.png)

*Figure 1. The secops GUI Dashboard opening screen showing function keys F1 to F9 along the bottom bar.*

---

## 4. Setup and Configuration

The `secops` command line and `secops gui` read and write the exact same configuration file, so you can configure the tool in whichever interface you prefer.

**Configuration file locations:**

- **macOS:** `~/Library/Application Support/secops-cli/config.toml`
- **Linux:** `~/.config/secops-cli/config.toml`

On macOS and Linux, the configuration directory is created with mode `0700` and `config.toml` is created with mode `0600` to protect your keys. You can override the configuration file path with the `SECOPS_CONFIG` environment variable. Environment variables always override values saved in `config.toml`.

### 4.1 Settings and Environment Variables

| Setting | Value to Enter | Environment Variable |
| --- | --- | --- |
| Portal API key | Your AusCert portal API key | `SECOPS_PORTAL_API_KEY` |
| MISP URL | `https://misp.auscert.org.au` (no built-in default) | `SECOPS_MISP_URL` |
| MISP key | Your MISP Authorization key | `SECOPS_MISP_AUTH_KEY` |
| Phishing base URL | `https://submit.auscert.org.au/api/v1` | `SECOPS_PHISHING_BASE_URL` |
| SIA base URL | `https://sia.auscert.org.au/api/v1` | `SECOPS_SIAS_BASE_URL` |
| Malicious URL base | Default: `https://portal.auscert.org.au/api/v1/malurl` | `SECOPS_MALURL_BASE_URL` |
| MSIN base | Default: `https://portal.auscert.org.au/api/msins/v1` | `SECOPS_MSIN_BASE_URL` |

### 4.2 Confirmed Service Base URLs

| Service | Base URL to Use | Default in `secops`? | Endpoint Paths Appended |
| --- | --- | --- | --- |
| Malicious URL | `https://portal.auscert.org.au/api/v1/malurl` | Yes | `/combo-{days}-{fileType}` |
| MSIN | `https://portal.auscert.org.au/api/msins/v1` | Yes | `/search` or `/get` |
| Phishing takedown | `https://submit.auscert.org.au/api/v1` | No (must be set) | `/submit` |
| SIA | `https://sia.auscert.org.au/api/v1` | No (must be set) | `/sias` or `/sias/{alertId}` |
| MISP | `https://misp.auscert.org.au` | No (must be set) | MISP paths, e.g. `/servers/getVersion` |

`secops` strips any trailing slash from a base URL and joins the service path with a single slash. For example, setting the Phishing base URL to `https://submit.auscert.org.au/api/v1` sends takedowns to `https://submit.auscert.org.au/api/v1/submit`, and setting the SIA base URL to `https://sia.auscert.org.au/api/v1` queries `https://sia.auscert.org.au/api/v1/sias`.

Because the Phishing, SIA, and MISP base URLs have no built-in defaults, you must configure them explicitly. If you open MISP (F7) without setting the URL first, the screen displays `MISP URL is not configured. An AusCert MISP hostname is not assumed.` to remind you to enter it.

### 4.3 Where to Obtain Your API Keys

- **AusCert Portal API key:** Sign in to the AusCert member portal, open **Account > API Key Management** ([https://portal.auscert.org.au/api/manage/](https://portal.auscert.org.au/api/manage/)), and choose **Generate an API key**. This single portal key authenticates Malicious URL, MSIN, SIA, and Phishing Takedown requests.
- **MISP Authorization key:** Sign in to the AusCert MISP web interface, open **My Profile > Auth Keys**, and choose **Add authentication key**. MISP uses this separate key in an `Authorization` header; do not substitute your portal API key here.

### 4.4 Configure from the Command Line

```bash
secops configure portal-key
secops configure phishing-base-url https://submit.auscert.org.au/api/v1
secops configure sias-base-url https://sia.auscert.org.au/api/v1
secops configure status
```

1. Run `secops configure portal-key` and paste or type your portal API key at the hidden prompt. If you prefer to pipe the key in from standard input, use `--stdin`. Avoid passing secrets on the command line with `--key`, as shell history can retain them.
2. Set the Phishing base URL with `secops configure phishing-base-url https://submit.auscert.org.au/api/v1`.
3. Set the SIA base URL with `secops configure sias-base-url https://sia.auscert.org.au/api/v1`.
4. Leave the Malicious URL and MSIN base URLs at their built-in defaults unless AusCert directs you to use custom endpoints (in which case use `secops configure malurl-base-url <URL>` or `secops configure msin-base-url <URL>`).
5. If you use MISP, run `secops configure misp --url https://misp.auscert.org.au --stdin` and supply your MISP Authorization key.
6. Run `secops configure status` to confirm that every required setting is marked configured. Secrets are never printed.

### 4.5 Configure in the GUI (F8)

The Configuration screen (`F8`) displays eight rows:

| F8 Row | What to Enter |
| --- | --- |
| `PORTAL KEY` | Your AusCert portal API key (displays `configured (hidden)` once saved) |
| `MISP URL` | `https://misp.auscert.org.au` |
| `MISP KEY` | Your MISP Authorization key (displays `configured (hidden)` once saved) |
| `PHISHING URL` | `https://submit.auscert.org.au/api/v1` |
| `SIA URL` | `https://sia.auscert.org.au/api/v1` |
| `MALURL` | Default: `https://portal.auscert.org.au/api/v1/malurl` |
| `MSIN URL` | Default: `https://portal.auscert.org.au/api/msins/v1` |
| `FILE` | Active configuration file path (read-only) |

If a setting is supplied by an environment variable, `F8` labels it `(from environment variable)` and locks the row against GUI edits. Use `UP` and `DOWN`, or `Tab` and `Shift-Tab`, to move between rows.

![Figure 2. Configuration (F8) before any secret is set, showing the default Linux configuration path.](images/secops-config-default-path.png)

*Figure 2. Configuration (F8) before any secret is set, showing the default Linux configuration path.*

**Steps to configure `secops` on F8:**

1. Launch the console with `secops gui` and press `F8`.
2. Highlight `PORTAL KEY` and press `ENTER`. The field clears and masks input with asterisks.
3. Paste or type your AusCert portal API key and press `ENTER`. The status line confirms `Configuration saved.`
4. Move to `PHISHING URL`, press `ENTER`, type `https://submit.auscert.org.au/api/v1`, and press `ENTER`.
5. Move to `SIA URL`, press `ENTER`, type `https://sia.auscert.org.au/api/v1`, and press `ENTER`.
6. Check that `MALURL` shows `https://portal.auscert.org.au/api/v1/malurl` and `MSIN URL` shows `https://portal.auscert.org.au/api/msins/v1`.
7. If you use MISP, move to `MISP URL`, press `ENTER`, enter `https://misp.auscert.org.au`, and press `ENTER`. Then move to `MISP KEY`, press `ENTER`, enter your MISP Authorization key, and press `ENTER`.
8. Press `F2` to switch to the Dashboard and verify that every service you use shows `configured`.

**Helpful F8 rules to know:**

- **Cancel safely:** Press `ESC` while editing to cancel without saving. The status line shows `Edit cancelled.`, and any previously saved secret remains untouched and hidden.
- **No empty secrets:** Attempting to save an empty key displays `secret value must not be empty`.
- **HTTPS enforced:** All service URLs must begin with `https://` (`http://` is permitted only for loopback testing on `127.0.0.1`, `::1`, or `localhost`). Otherwise the GUI displays `GUI requests require https://, except http:// for loopback addresses`.
- **No redirects:** The GUI never follows HTTP redirects, ensuring your API keys are never forwarded to an unintended host.
- **Reload from disk:** Press `R` on `F8` to reload settings from `config.toml`.

---

## 5. Using the `secops` GUI

When you run `secops gui`, the console opens on the Dashboard (`F2`). The top title bar shows `SECOPS-CLI v1.0` on the left and the active screen name on the right. Along the bottom of every screen sit three consistent bands: the status line, the context-sensitive action keys for the current screen, and the two-row function-key bar (`F1` to `F9`, plus `ESC Back` on every screen except the Dashboard).

### 5.1 Screens and Keyboard Controls

| Key | Screen | Purpose |
| --- | --- | --- |
| `F1` | Help and Guides | Context help for the current screen and the offline guide library |
| `F2` | Dashboard | Read-only overview of service configuration and session loads |
| `F3` | Malicious URLs | Download, view, filter, and export the malicious URL feed |
| `F4` | MSINs | Search, page through, and inspect MSIN notifications |
| `F5` | Sensitive Information Alerts | List alerts, inspect detail, and update actioned status |
| `F6` | Phishing Takedown | Draft, preview, and submit phishing takedown requests |
| `F7` | MISP | Read-only threat intelligence lookup |
| `F8` | Configuration | View and update settings (secrets remain masked) |
| `F9` | Activity Log | Local audit log of actions across sessions |

| Key | Action |
| --- | --- |
| `UP` / `DOWN`, `PGUP` / `PGDN`, `HOME` / `END` | Move through lists or scroll detail panels; move rows on `F8` |
| `LEFT` / `RIGHT` | Cycle through values on a choice field |
| `ENTER` | Open detail, run a form action, or edit a setting |
| `ESC` | Go back one level, cancel an edit, or cancel an in-flight API request |
| `/` | Filter the current list locally (no API call), or search inside an offline guide |
| `S` / `R` | Run search or list (`MSIN` and `SIA`); `R` refreshes data |
| `N` / `P` | Move to the next or previous MSIN results page |
| `E` then `C` | Export the current view as CSV |
| `E` then `J` | Export the current view as JSON |
| `C` | Copy the selected value to your clipboard via terminal OSC 52 |
| `Q` | Quit (when not typing in a text field) |
| `Ctrl+C` | Quit immediately |

### 5.2 Tab Order and Editing Fields

Press `Tab` to move forward to the next input field and `Shift-Tab` to move backward. The active field is highlighted, and when a single line holds multiple controls (such as `FILTERS` on MSINs or `DATES` on SIA), the selected sub-field is enclosed in square brackets. Reaching the end wraps back to the first field. If you are typing inside a text field, pressing `Tab` or `Shift-Tab` commits your text and moves immediately to the adjacent field.

| Screen | Tab Order |
| --- | --- |
| Malicious URLs (`F3`) | `DAYS`, `FILE TYPE` |
| MSINs (`F4`) | `SEVERITY`, `SEARCH` field, `SEARCH` string, `FILTERS` include/exclude, `FILTERS` age, `FILTERS` sort, `FILTERS` order, `FILTERS` size, `PAGE` |
| SIA (`F5`) | `ISACTIONED`, `DATES` start, `DATES` end, `SORT`, `PAGE` number, `PAGE` size |
| Phishing (`F6`) | `CLASS`, `RESPONSE`, `COMMENT`, `PRIMARY`, `RELATED`, `PAYLOAD` |
| MISP (`F7`) | `MODE`, `ID`, `VALUE`, `TYPE/CAT` type, `TYPE/CAT` category, `TAGS`, `LAST`, `PAGE`, `LIMIT` |
| Configuration (`F8`) | `PORTAL KEY`, `MISP URL`, `MISP KEY`, `PHISHING URL`, `SIA URL`, `MALURL`, `MSIN URL`, `FILE` |

- **Choice fields:** Select the field and press `LEFT` or `RIGHT` (`DAYS` and `FILE TYPE` on F3; `SEVERITY`, `SEARCH` field, include/exclude, and order on F4; `ISACTIONED` and `SORT` on F5; `CLASS` and `RESPONSE` on F6; `MODE` on F7).
- **Text and number fields:** Select the field and start typing. Press `BACKSPACE` to delete characters and `ENTER` when finished.

![Figure 3. Malicious URLs (F3) after pressing Tab once, moving the highlight from DAYS to FILE TYPE.](images/secops-malurl-tab.png)

*Figure 3. Malicious URLs (F3) after pressing Tab once, moving the highlight from DAYS to FILE TYPE.*

**Startup options:**

```bash
NO_COLOR=1 secops gui
secops gui --plain
secops gui --json
```

- `NO_COLOR=1 secops gui` renders the full interface without terminal colours.
- `secops gui --plain` exits and prints the corresponding non-interactive CLI commands.
- `secops gui --json` exits with a notice because the interactive console is not JSON output.

### 5.3 Navigating Back and Cancelling Requests with `ESC`

`ESC` is your universal "step back or cancel" key:

- **Between main screens:** Pressing `ESC` returns to the previous screen (for example, `Back to MALICIOUS URLS.`) or to the Dashboard if there is no previous screen. On the Dashboard itself, `ESC` stays put and displays `Dashboard`.
- **From detail panels:** `ESC` returns to the parent list (`Back to MSIN list.`, `Back to SIA list.`, or `Back to MISP.`).
- **Inside help:** `ESC` steps back one layer at a time: from an open guide to the guide library, from the library to screen help, and from screen help back to your working screen.
- **During edits:** `ESC` discards your unsaved edit and shows `Edit cancelled.`
- **During API requests:** While the status line reads `LOADING: ... (ESC cancels)`, pressing `ESC` aborts the request and shows `Request cancelled.` Pressing another function key while a request is in flight leaves you on the current screen and displays `A request is running. ESC cancels it.`

![Figure 4. Returning to Malicious URLs with ESC from MSINs, confirmed by "Back to MALICIOUS URLS." on the status line.](images/secops-esc-back-clean.png)

*Figure 4. Returning to Malicious URLs with ESC from MSINs, confirmed by "Back to MALICIOUS URLS." on the status line.*

![Figure 5. Cancelling an in-flight load with ESC, confirmed by "Request cancelled." on the status line.](images/secops-request-cancelled-clean.png)

*Figure 5. Cancelling an in-flight load with ESC, confirmed by "Request cancelled." on the status line.*

### 5.4 Dashboard (`F2`)

The Dashboard is read-only and never makes API calls on its own:

- **Service readiness:** Lists `MALURL`, `MSIN`, `SIA`, `PHISHING`, and `MISP` as `configured`, `not configured`, or `base URL missing`. No secrets are shown.
- **SESSION LOADS:** Summarises the most recent load for each service in the current session, including the timestamp or `not loaded`. Failed loads show `failed` along with the HTTP status code when available.
- **Summary counters:** `MSIN SEV` breaks down loaded MSIN counts by severity, and `SIA OPEN` shows how many returned SIA alerts are not yet actioned.
- Press `R` on `F2` to refresh configuration status from disk without clearing your session counts.

### 5.5 Built-in Help and Offline Guides (`F1`)

`secops` bundles an offline reference library covering Malicious URL, MSIN, Sensitive Information Alerts, Phishing Takedown, MISP (read use), Configuration, Exports, Keyboard Reference, and Known Gaps. No internet access is required.

1. From any screen, press `F1` to open context help for that screen.
2. Press `ENTER` to open the full guide library.
3. Use `UP` and `DOWN` to pick a topic and press `ENTER` to read it.
4. Press `/` inside an open guide, type a search term, and press `ENTER` to locate matches.
5. Press `ESC` to step back to your previous screen.

![Figure 6. Context help (F1) opened from the Dashboard.](images/secops-help-clean.png)

*Figure 6. Context help (F1) opened from the Dashboard.*

You can also inspect or export the built-in guides from the command line:

```bash
secops docs
secops docs --path-only
secops docs --output ./guides
```

---

## 6. Malicious URL Feed

The Malicious URL service downloads the AusCert combination feed (`GET /combo-{days}-{fileType}`). You can request either a `1`-day or `7`-day window in `txt`, `stix`, or `xml` format. AusCert enforces a rate limit of **10 requests per minute** and **1,000 requests per day** per API key.

### 6.1 Command Line

```bash
secops malurl --days 1 --file-type txt
secops malurl --days 7 --file-type stix --output combo-7-stix.json
secops malurl --days 7 --file-type xml --output combo-7.xml
```

1. Confirm your portal API key is configured with `secops configure status`.
2. Choose `--days` (`1` or `7`; default `1`) and `--file-type` (`txt`, `stix`, or `xml`; default `txt`).
3. Run the command. Output is printed directly to standard output unless you specify `--output <FILE>`.

### 6.2 Interactive GUI (`F3`)

1. Press `F3`. If you see `Malicious URL is not configured. Open F8.`, configure your `PORTAL KEY` on `F8` first.
2. On `DAYS` (selected by default), press `LEFT` or `RIGHT` to choose `1` or `7`.
3. Press `Tab` to move to `FILE TYPE`, then press `LEFT` or `RIGHT` to choose `txt`, `stix`, or `xml`.
4. Press `ENTER` to fetch the feed. The fetch timestamp appears in `FETCHED`.
5. Press `/` to filter the displayed list locally without making another API call; type your filter string and press `ENTER`.
6. Navigate with `UP`, `DOWN`, `PGUP`, `PGDN`, `HOME`, and `END`. Press `C` to copy the highlighted URL.
7. Press `E`, then `C` or `J` to export. For `txt` feeds, `C` writes CSV and `J` writes JSON; for `stix` or `xml` feeds, `C` writes the raw feed as returned and `J` writes JSON.
8. Press `R` to force a fresh download. Otherwise, returning to the same days and file type reuses the in-memory copy from your current session.

The GUI enforces local rate-limit protection and surfaces `HTTP 429` errors with any `Retry-After` header returned by the server. It never retries automatically.

![Figure 7. Malicious URLs (F3) before a feed is loaded when no portal API key is configured.](images/secops-malurl-clean.png)

*Figure 7. Malicious URLs (F3) before a feed is loaded when no portal API key is configured.*

**Done criteria:** The feed for your chosen day window and format is displayed or saved, and any export file path is recorded.

---

## 7. Member Security Incident Notifications (MSIN)

MSIN searches notifications via `GET /search` and retrieves individual records via `GET /get?msin_id=`. AusCert enforces a rate limit of **30 requests per minute** and **1,000 requests per day** per API key.

By default, searches request severities `low`, `medium`, `high`, and `critical` (excluding `info`), ordered so that high-priority notifications are easy to reach while lower severities remain visible unless filtered out. Valid MSIN IDs are 20 to 22 characters long and contain only letters, digits, hyphens, and underscores. The tool sends the `sort_by` parameter (default `age`) as defined in the AusCert MSIN parameter specification.

### 7.1 Command Line

```bash
secops msin search
secops msin search --severity high --severity critical --age-filter 7
secops msin search --search-field ip --search-string 192.0.2.10 --csv
secops --json msin search --page 2 --page-size 20
secops msin get --msin-id abcdEFGH1234_-xyz7890
```

1. Confirm your portal API key with `secops configure status`.
2. Run `secops msin search` with any combination of `--severity` (repeatable), `--include-exclude`, `--search-field`, `--search-string`, `--age-filter` (minimum `1`, default `2`), `--order` (`asc` or `desc`), `--page`, and `--page-size` (`1` to `100`).
3. Pass `--csv` to output CSV, or place `--json` before `msin` for JSON output.
4. Check the page number, total pages, and total count returned.
5. Inspect a specific notification with `secops msin get --msin-id <ID>`.

### 7.2 Interactive GUI (`F4`)

1. Press `F4`. If prompted that MSIN is not configured, set `PORTAL KEY` on `F8`.
2. On `SEVERITY` (selected by default), press `LEFT` or `RIGHT` to toggle between the default four severities (`low,medium,high,critical`) and all five levels including `info`.
3. Press `Tab` to step through `SEARCH` field, `SEARCH` string, `FILTERS` (include/exclude, age, sort, order, size), and `PAGE`. Use `LEFT`/`RIGHT` on choice fields, or type directly into text/number fields and press `ENTER`.
4. Press `S` to run the search. The screen updates with the current page, total pages, and total count.
5. Press `N` for the next page or `P` for the previous page.
6. Select a row with `UP`/`DOWN` and press `ENTER` to open its detail view (absent fields show `not provided`). Press `ESC` to return to the list.
7. Press `C` to copy the selected MSIN ID, or press `E` then `C` (CSV) or `J` (JSON) to export (exports note which pages were saved).

> **v1.0.0 GUI detail note:** On `secops` v1.0.0, the MSIN list displays severity, ID, hostname, and IP accurately, while the GUI `MSIN DETAIL` panel can show `not provided` for all fields. To inspect full MSIN record fields, run `secops --json msin get --msin-id <ID>` from the command line.

![Figure 8. MSINs (F4) before a search when no portal API key is configured.](images/secops-msin-clean.png)

*Figure 8. MSINs (F4) before a search when no portal API key is configured.*

If you enter a page size outside `1` to `100`, the GUI keeps your entered value visible and displays `invalid input: page_size must be between 1 and 100` directly beside or below `FILTERS` and on the status line.

![Figure 9. MSIN page-size validation error at 80 columns, keeping size [0] visible while displaying the error below FILTERS and on the status line.](images/secops-msin-page-size-error-80-clean.png)

*Figure 9. MSIN page-size validation error at 80 columns, keeping size [0] visible while displaying the error below FILTERS and on the status line.*

**Done criteria:** Your search results are displayed with page and total counts, any notification requiring follow-up has been inspected, and any export file is saved.

---

## 8. Sensitive Information Alerts (SIA)

The SIA service lists alerts via `GET /sias`, retrieves a single alert via `GET /sias/{alertId}`, and updates actioned status via `POST /sias/{alertId}` (single) or `POST /sias` (bulk). Updating the actioned state is a **write** operation. SIA requires both the SIA base URL (`https://sia.auscert.org.au/api/v1`) and your AusCert portal API key.

> **Handling sensitive alert data:** SIA alert details (`credText` and `memberMatches`) can contain exposed credentials or personal information. Never paste credential values into tickets, chats, or training material, and omit `credText` from exports unless your incident workflow explicitly requires it. Note that the SIA API exposes file metadata only; original leak files cannot be downloaded through `secops`.

### 8.1 List and Inspect Alerts from the Command Line

```bash
secops sia list
secops sia list --is-actioned false --start-date 2026-01-01 --end-date 2026-01-31
secops sia list --sort=-dateSent --csv
secops sia get 546af863-1a22-4a68-a0ee-f96b05c776bf
```

1. Confirm your SIA base URL and portal API key with `secops configure status`.
2. Run `secops sia list` with optional filters: `--is-actioned true|false`, `--start-date YYYY-MM-DD`, `--end-date YYYY-MM-DD`, `--sort` (`dateSent`, `-dateSent`, `actionedDate`, `-actionedDate`), `--page`, and `--page-size` (maximum `100`). Add `--csv` for CSV output.
3. Run `secops sia get <ALERT_ID>` to inspect a single alert, including `credText`.

### 8.2 Change the Actioned State from the Command Line

```bash
secops sia action 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned true
secops sia action 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned false --yes
secops sia action-bulk --id 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned true --yes
secops sia action-bulk --payload sia-bulk.example.json --yes
```

1. For one alert, run `secops sia action <ALERT_ID> --actioned true` (or `false`).
2. For multiple alerts, run `secops sia action-bulk` with repeated `--id` flags and `--actioned`, or pass a custom JSON body with `--payload`.
3. Review the confirmation prompt before confirming. In non-interactive scripts, writes are blocked unless you pass `--yes`.
4. Check the HTTP response: `HTTP 204` confirms full success; `HTTP 207` indicates partial success and lists any `missing_or_unauthorised_ids`.

When using `--id` and `--actioned`, `secops` sends array objects with `id` and `actioned` keys. If you need a different JSON property structure, supply the exact body using `--payload`.

### 8.3 List and Inspect Alerts in the GUI (`F5`)

1. Press `F5`. If the SIA base URL or portal API key is missing, the panel displays the exact setting needed on `F8` (including `https://sia.auscert.org.au/api/v1` and `PORTAL KEY`). At 80 columns, the bottom status line may truncate the URL, but the main panel always displays it in full.
2. On `ISACTIONED` (selected by default), press `LEFT` or `RIGHT` to choose `any`, `false`, or `true`.
3. Use `Tab` to move through `DATES` start, `DATES` end (`YYYY-MM-DD`), `SORT`, `PAGE` number, and `PAGE` size.
4. Press `S` to load the alert list.
5. Select an alert with `UP`/`DOWN` and press `ENTER` to open `SIA DETAIL`, which displays `ID`, `DATESENT`, `TICKETNUMBER`, `ACTIONED`, `ACTIONEDDATE`, `MEMBERMATCHES`, `FILES`, and `CREDTEXT`. In `secops` v1.0.0, `MEMBERMATCHES` and `FILES` are displayed as JSON. `CREDTEXT` appears only on the detail screen.
6. Press `ESC` to return to the list.

![Figure 10. SIA (F5) when both the SIA base URL and portal API key are missing.](images/secops-sia-missing-clean.png)

*Figure 10. SIA (F5) when both the SIA base URL and portal API key are missing.*

### 8.4 Mark Alerts Actioned or Not Actioned in the GUI (`F5`)

**Single alert:**

1. Highlight an alert in the list (or open its detail view).
2. Press `A` to mark it actioned, or `U` to mark it not actioned.
3. Review the confirmation screen showing the service, alert ID, and exact JSON request body. The default choice is `No`.
4. Press `Y` (or move to `Yes` with `RIGHT` and press `ENTER`) to confirm, or press `N`/`ESC` to cancel.
5. Wait for `HTTP 204`. The alert list reloads automatically from AusCert to confirm the updated state.

**Multiple alerts (bulk):**

1. Load the filtered list of alerts you want to update.
2. Press `B` to build a bulk request marking every currently displayed alert as `actioned: true` (using `id` and `actioned` fields). To mark alerts as not actioned in bulk, press `J` and paste a raw JSON bulk body, then press `ENTER`.
3. Review the confirmation screen and confirm or cancel.
4. `HTTP 204` confirms full success. On `HTTP 207`, the panel displays `HTTP 207 partial success.` followed by `missing_or_unauthorised_ids:` and each full missing ID.

**Exporting SIA alerts:** Press `E`, then `C` (CSV) or `J` (JSON). The GUI asks whether to include `credText` and defaults to `No`. Press `Y` only if the sensitive alert text is strictly needed.

**Done criteria:** Alerts have been reviewed, every remediated alert is marked `actioned` (`HTTP 204`) and verified after reload, and any export excludes `credText` unless explicitly required.

---

## 9. Phishing Takedown

The Phishing Takedown service submits takedown requests via `POST /submit`. Every confirmed submission is a **live write** to AusCert and returns `HTTP 202` with a ticket number on success. Phishing Takedown requires both the Phishing base URL (`https://submit.auscert.org.au/api/v1`) and your AusCert portal API key.

> **Important payload rule:** When you include `urls.related`, it must be a JSON **list** (array), not a single object. Sending `urls.related` as an object is rejected with `HTTP 400`.

### 9.1 Payload Fields (Phishing Takedown OpenAPI Specification)

| Object | Field | Description |
| --- | --- | --- |
| `primary` | `url` | The phishing URL (required) |
| `primary` | `images` | Optional list of up to 5 base64-encoded PNG or JPG images (maximum 2 MB each) |
| `primary` | `type` | Optional: `Url Shortner`, `Cname`, or `Redirection` (exact spelling from specification) |
| `primary` | `urlscan` | Optional urlscan.io link starting with `https://urlscan.io` |
| `related` | `url` | Related URL for AusCert to analyse |
| `related` | `image` | Optional base64-encoded PNG or JPG image (maximum 2 MB) |
| `related` | `type` | Optional: `Url Shortner`, `Cname`, or `Redirection` |

Always inspect the full request body in the preview screen before confirming a submission.

### 9.2 Setup Messages for Phishing (`F6`) and SIA (`F5`)

If a required base URL or API key is missing, `secops` tells you exactly what to configure on `F8`:

| Screen | Missing Setting | Message Shown |
| --- | --- | --- |
| Phishing (`F6`) | Base URL and portal key | `Phishing base URL is missing. Set PHISHING URL on F8 to https://submit.auscert.org.au/api/v1. The portal API key is also missing. Set it on F8 as PORTAL KEY.` |
| Phishing (`F6`) | Base URL only | `Phishing base URL is missing. Set PHISHING URL on F8 to https://submit.auscert.org.au/api/v1.` |
| Phishing (`F6`) | Portal key only | `The portal API key is missing. Set it on F8 as PORTAL KEY.` |
| SIA (`F5`) | Base URL and portal key | `SIA base URL is missing. Set SIA URL on F8 to https://sia.auscert.org.au/api/v1. The portal API key is also missing. Set it on F8 as PORTAL KEY.` |
| SIA (`F5`) | Base URL only | `SIA base URL is missing. Set SIA URL on F8 to https://sia.auscert.org.au/api/v1.` |
| SIA (`F5`) | Portal key only | `The portal API key is missing. Set it on F8 as PORTAL KEY.` |

![Figure 11. Phishing (F6) when both the phishing base URL and portal API key are missing.](images/secops-phishing-missing-clean.png)

*Figure 11. Phishing (F6) when both the phishing base URL and portal API key are missing.*

![Figure 12. Phishing (F6) when the phishing base URL is configured but the portal API key is missing.](images/secops-phishing-key-missing-clean.png)

*Figure 12. Phishing (F6) when the phishing base URL is configured but the portal API key is missing.*

### 9.3 Submit a Takedown from the Command Line

```bash
secops phishing submit --payload takedown.example.json
secops phishing submit --classification "Phishing Email" --primary-json primary.example.json --related-json related.example.json --comment "Seen in mail to analysts" --yes
```

1. Confirm your Phishing base URL and portal API key with `secops configure status`.
2. Prepare either a complete JSON request file (`--payload`) or separate JSON files for `--primary-json` and optional `--related-json` (must be a JSON list). Supported classifications are `Phishing Email`, `Phishing Text`, `Malware`, and `New Domain`. Add `--response-required` and `--comment` as needed.
3. Run the command and review the confirmation prompt (non-interactive runs require `--yes`).
4. On success, `HTTP 202` returns a confirmation message and `ticketId` (or `id` if `ticketId` is absent). Record the ticket number in your incident log.

### 9.4 Submit a Takedown in the GUI (`F6`)

The Phishing form provides six fields: `CLASS`, `RESPONSE`, `COMMENT`, `PRIMARY`, `RELATED`, and `PAYLOAD`.

- **Recommended method:** Prepare your JSON payload file and load it with `L` (see Section 11.7 for a complete walkthrough).
- **Form fields:** `CLASS` selects `Phishing Email`, `Phishing Text`, `Malware`, or `New Domain`; `RESPONSE` toggles `responseRequired` (`false` by default); `PRIMARY` and `RELATED` hold JSON values (`RELATED` must be a JSON list, otherwise the GUI blocks submission with `urls.related must be a list`).

1. Press `F6` and confirm no setup message is displayed.
2. Press `L`, type the path to your JSON payload file (must be a regular file), and press `ENTER`.
3. Press `ENTER` again to open the `CONFIRM` preview screen showing the service, classification, and exact JSON body. The default choice is `No`.
4. Verify every URL and field carefully. Press `Y` (or select `Yes` and press `ENTER`) to submit, or press `N`/`ESC` to cancel.
5. On success, the screen shows `HTTP 202 Submission Accepted ticket <NUMBER>` and adds the entry to `LOCAL SUBMISSIONS` and the activity log (`F9`). On `400`, `401`, `500`, or `503`, the error is shown and your draft is preserved.

`secops` never retries a phishing submission automatically. If a network timeout leaves the outcome unknown, the screen warns you to check with AusCert before submitting again. Remember that `LOCAL SUBMISSIONS` is strictly a local record on your workstation, not a live ticket status from AusCert.

**Done criteria:** The submission returned `HTTP 202` and you have recorded the AusCert ticket ID.

---

## 10. MISP Threat Intelligence

The MISP integration in `secops` is **strictly read-only**. From the command line you can query the MISP server version, list recent events, or fetch a single event or attribute. The GUI (`F7`) also supports attribute search and event search (which use read-only `POST` queries). No write, publish, tagging, sighting, or administrative actions exist in `secops`.

Configure `MISP URL` as `https://misp.auscert.org.au` and `MISP KEY` with your MISP Authorization key. The events list queries `POST /events/restSearch` with page `1` and limit `50` rather than pulling the entire `/events` index.

### 10.1 Command Line

```bash
secops misp version
secops misp events
secops misp event 12345
secops misp attribute 12345
```

1. Confirm your MISP URL and MISP key with `secops configure status`.
2. Run `secops misp version` to verify connectivity.
3. Run `secops misp events` to list the first 50 events (`events: 50 (page 1, limit 50)`).
4. Run `secops misp event <ID_OR_UUID>` or `secops misp attribute <ID_OR_UUID>` to inspect a specific item. Add `--json` before `misp` for JSON output.

### 10.2 Interactive GUI (`F7`)

Available modes on `F7`: `version`, `events`, `event`, `attribute`, `attribute search`, and `event search`.

1. Press `F7`. If `MISP URL` is not set, configure `MISP URL` and `MISP KEY` on `F8`.
2. On `MODE` (selected by default), press `LEFT` or `RIGHT` to choose your query mode.
3. Press `Tab` to move to `ID`, `VALUE`, or the search filters (`TYPE/CAT` type, `TYPE/CAT` category, `TAGS`, `LAST`, `PAGE`, `LIMIT`), enter your criteria, and press `ENTER` to finish typing.
4. Press `R` (or `ENTER` when no results are loaded yet) to run the lookup.
5. Select any returned row with `UP`/`DOWN` and press `ENTER` to inspect its JSON detail, `C` to copy the value, or `E` then `C`/`J` to export.

![Figure 13. MISP (F7) when no MISP URL is configured.](images/secops-misp-clean.png)

*Figure 13. MISP (F7) when no MISP URL is configured.*

**Done criteria:** The MISP version, events, or attributes you requested are displayed and any required export is saved.

---

## 11. Step-by-Step GUI Walkthroughs

This section walks you through every major `secops gui` workflow one keypress at a time. Follow along at your own terminal once you have installed `secops` v1.0.0 and configured your keys and service URLs (Sections 3 and 4).

Keep two practical points in mind as you follow these exercises:

- **Live feed counts change:** Because AusCert feeds update continuously, the exact row counts and timestamps you see on your screen will reflect current live data.
- **Title bar in the screenshots:** Most screenshots show `SECOPS-CLI v1.0`. A few of the screens that show a completed write still have `SECOPS-CLI v0.1` in the title bar. The screens and the keys are the same.

### 11.1 Open the GUI and Check the Dashboard (`F2`)

1. Open your terminal and run `secops gui`. The Dashboard opens with `SECOPS-CLI v1.0` on the left and `DASHBOARD` on the right.
2. Check the configuration summary at the top: `MALURL`, `MSIN`, `SIA`, `PHISHING`, and `MISP` should each read `configured`.
3. Look at `SESSION LOADS`: before you query any service, every row shows `not loaded`.
4. Check the bottom bar: the status line reads `Q quits. ESC goes back from other screens.`, followed by `R Refresh  Q Quit` and the function keys `F1` to `F9`.

![Figure 14. The secops v1.0.0 Dashboard immediately after launch, with all five services configured and no session loads yet.](images/secops-v1-dash.png)

*Figure 14. The secops v1.0.0 Dashboard immediately after launch, with all five services configured and no session loads yet.*

### 11.2 Inspect and Edit Settings on Configuration (`F8`)

1. Press `F8` to open Configuration. You should see `PORTAL KEY` and `MISP KEY` masked as `configured (hidden)`, the five service URLs, and `FILE` showing your active `config.toml` path.
2. `PORTAL KEY` is selected when the screen opens, and the action bar shows `ENTER Edit  TAB Field  Q Quit`.

![Figure 15. Configuration (F8) on v1.0.0 with all services configured and secrets masked as "configured (hidden)".](images/secops-v1-f8.png)

*Figure 15. Configuration (F8) on v1.0.0 with all services configured and secrets masked as "configured (hidden)".*

3. Press `DOWN` once to target `MISP URL`. (Note: in v1.0.0, the visual highlight bar can remain on `PORTAL KEY` after pressing `DOWN`, even though `ENTER` edits the next row, `MISP URL`.)

![Figure 16. Configuration (F8) after pressing DOWN once to target MISP URL.](images/secops-v1-f8-down.png)

*Figure 16. Configuration (F8) after pressing DOWN once to target MISP URL.*

4. Press `ENTER` to begin editing `MISP URL`. The `MISP URL` value clears and waits for input. The status line displays `Type the new value. Secrets are not echoed. ENTER saves.` and the action bar changes to `ENTER Done  ESC Cancel edit`.
5. To keep your existing value, press `ESC`. `MISP URL` reverts to `https://misp.auscert.org.au` and the status line reads `Edit cancelled.` To save a change instead, type the new value and press `ENTER`; the status line confirms `Configuration saved.`

![Figure 17. Configuration (F8) after pressing ENTER on MISP URL, ready for input.](images/secops-v1-f8-edit.png)

*Figure 17. Configuration (F8) after pressing ENTER on MISP URL, ready for input.*

![Figure 18. Configuration (F8) after pressing ESC to cancel the edit without changing MISP URL.](images/secops-v1-f8-cancel.png)

*Figure 18. Configuration (F8) after pressing ESC to cancel the edit without changing MISP URL.*

6. Press `Tab` (down) or `Shift-Tab` (up) to move through all eight rows, then press `F2` to return to the Dashboard.

### 11.3 Download, Filter, and Export the Malicious URL Feed (`F3`)

1. Press `F3`. `MALICIOUS URLS` opens showing `No feed has been loaded.`, `DAYS: 1` (selected), `FILE TYPE: txt`, `FETCHED: not loaded`, `FILTER: (none)`, and `URLS (0)`.

![Figure 19. Malicious URLs (F3) ready to load with default settings (1 day, txt).](images/secops-v1-f3-open.png)

*Figure 19. Malicious URLs (F3) ready to load with default settings (1 day, txt).*

2. Leave `DAYS` at `1` and `FILE TYPE` at `txt` (or use `LEFT`/`RIGHT` and `Tab` to adjust them).
3. Press `ENTER` to download the feed. While loading, the status line reads `LOADING: Loading malicious URL feed...  (ESC cancels)`.
4. Once complete, `FETCHED` displays the UTC timestamp, `URLS` shows the row count (for example, `6`), and the first URL is marked with `►`.

![Figure 20. Malicious URLs (F3) after loading a 1-day txt feed showing 6 entries.](images/secops-v1-f3-loaded.png)

*Figure 20. Malicious URLs (F3) after loading a 1-day txt feed showing 6 entries.*

5. Press `DOWN` to move the `►` selector to the second URL in the list.

![Figure 21. Malicious URLs (F3) after pressing DOWN to select the second row.](images/secops-v1-f3-down.png)

*Figure 21. Malicious URLs (F3) after pressing DOWN to select the second row.*

6. Press `/` to open the local filter prompt. The title bar changes to `FILTER`, the status line reads `Local filter. This does not call the API.`, and the action bar shows `ENTER Apply  ESC Cancel`.

![Figure 22. Local filter prompt on Malicious URLs (F3) opened with /.](images/secops-v1-f3-filter.png)

*Figure 22. Local filter prompt on Malicious URLs (F3) opened with /.*

7. Type a substring to match, such as `ipfs`. The list narrows live as you type. Press `ENTER` to apply the filter; the title bar returns to `MALICIOUS URLS` and the status line shows `Filter: ipfs`.

![Figure 23. Malicious URLs (F3) filtered locally to matching "ipfs" entries.](images/secops-v1-f3-filtered.png)

*Figure 23. Malicious URLs (F3) filtered locally to matching "ipfs" entries.*

8. Press `E` to export your filtered results. The title bar changes to `EXPORT` and the status line reads `Export: C writes CSV, J writes JSON, ESC cancels`.

![Figure 24. Export prompt on Malicious URLs (F3) opened with E.](images/secops-v1-f3-export-prompt.png)

*Figure 24. Export prompt on Malicious URLs (F3) opened with E.*

9. Press `C` to export CSV (or `ESC` to cancel). `secops` writes `malurl.csv` into your current working directory with the header `url` and your filtered rows, and prints the saved path on the status line.

![Figure 25. Malicious URLs (F3) after exporting to CSV, showing the output file path on the status line.](images/secops-v1-f3-exported.png)

*Figure 25. Malicious URLs (F3) after exporting to CSV, showing the output file path on the status line.*

### 11.4 Search and Open MSINs (`F4`)

1. Press `F4`. `MSINS` opens with `SEVERITY: low,medium,high,critical` selected, `SEARCH: any (empty)`, `FILTERS: include  age 2  age desc  size 20`, and `PAGE: 1 of 0  total 0`.

![Figure 26. MSINs (F4) before running a search, with default severity and age filters.](images/secops-v1-f4-open.png)

*Figure 26. MSINs (F4) before running a search, with default severity and age filters.*

2. Keep the defaults (or press `Tab` to adjust severity, search fields, age, or page size) and press `S` to search. While the query runs, the status line shows `LOADING: Searching MSINs...  (ESC cancels)`.
3. When results return, `PAGE` updates with the page number and total count (for example, `1 of 1  total 2`), and each row displays severity, MSIN ID, endpoint hostname, and IP address, with `►` on the first row.
4. Use `DOWN` and `UP` to highlight an MSIN row, then press `ENTER` to open `MSIN DETAIL`.
5. On `secops` v1.0.0, `MSIN DETAIL` shows the MSIN ID on the status line (for example, `MSIN aFkFrKIBzO-XswEJtD_v`), while the detail rows currently display `not provided`. To view every populated field of that notification, copy its ID with `C` and run `secops --json msin get --msin-id <ID>` from your shell.

![Figure 27. MSIN DETAIL screen on v1.0.0 showing the MSIN ID on the status line and "not provided" in the detail fields. Use the CLI msin get command for full record detail.](images/secops-v1-f4-detail.png)

*Figure 27. MSIN DETAIL screen on v1.0.0 showing the MSIN ID on the status line and "not provided" in the detail fields. Use the CLI msin get command for full record detail.*

6. Press `ESC` to return to the MSIN list (`Back to MSIN list.`). If your search spans multiple pages, press `N` for the next page or `P` for the previous page.

### 11.5 List and Open Sensitive Information Alerts (`F5`)

1. Press `F5`. `SIA` opens with `ISACTIONED: any` selected, `SORT: (default)`, and `PAGE: 1  size 10`.

![Figure 28. SIA (F5) ready to load alerts with default filter settings.](images/secops-v1-f5-open.png)

*Figure 28. SIA (F5) ready to load alerts with default filter settings.*

2. Press `S` to load alerts. The status line shows `LOADING: Loading Sensitive Information Alerts...  (ESC cancels)`.

![Figure 29. SIA (F5) loading alerts after pressing S.](images/secops-v1-f5-loading.png)

*Figure 29. SIA (F5) loading alerts after pressing S.*

3. When the list loads, `ALERTS` displays the count (for example, `10`) and each row shows actioned status, ticket number, timestamp, and alert UUID:
   - `actioned false  ticket 2217083  2026-12-24T03:41:38Z  1022ed0f-5936-4063-8b36-1bdb606657fa`
   - `actioned false  ticket 2215389  2026-12-22T01:57:29Z  5e2e1d0b-70c6-43d4-926a-7885f15a1fa7`
   - `actioned false  ticket 2213005  2026-12-18T01:11:25Z  003a3057-bd70-4ae9-a03a-7aa47d84db7f`

![Figure 30. SIA (F5) showing 10 loaded alerts.](images/secops-v1-f5-list.png)

*Figure 30. SIA (F5) showing 10 loaded alerts.*

4. Press `DOWN` to select the alert you want to review (here, ticket `2215389`, alert `5e2e1d0b-70c6-43d4-926a-7885f15a1fa7`).

![Figure 31. SIA (F5) after pressing DOWN to select ticket 2215389.](images/secops-v1-f5-down.png)

*Figure 31. SIA (F5) after pressing DOWN to select ticket 2215389.*

5. Press `ENTER` to open `SIA DETAIL`. You will see `ID`, `DATESENT`, `TICKETNUMBER`, `ACTIONED`, `ACTIONEDDATE`, `MEMBERMATCHES`, `FILES`, and `CREDTEXT`. In `secops` v1.0.0, `MEMBERMATCHES` and `FILES` are rendered as single-line JSON (truncated at the right edge of the terminal). In Figure 32, `MEMBERMATCHES` and `CREDTEXT` are redacted to protect sensitive values.
6. Press `ESC` to return to the alert list.

![Figure 32. SIA DETAIL for ticket 2215389 showing MEMBERMATCHES and FILES as JSON (MEMBERMATCHES and CREDTEXT redacted for safety).](images/secops-v1-f5-detail-redacted.png)

*Figure 32. SIA DETAIL for ticket 2215389 showing MEMBERMATCHES and FILES as JSON (MEMBERMATCHES and CREDTEXT redacted for safety).*

### 11.6 Mark One SIA Alert Actioned (`F5`)

Updating an alert's actioned state is a live write to AusCert. Only mark an alert actioned after your team has completed its remediation steps.

1. Load the SIA list with `S` and highlight the target alert (for example, ticket `2217083`, `1022ed0f-5936-4063-8b36-1bdb606657fa`).
2. Press `A` to mark it actioned (or `U` to mark it not actioned). The `CONFIRM` screen opens showing `SERVICE: Sensitive Information Alerts`, `TARGET` with the alert UUID, `POST /sias/{alertId}`, and `REQUEST BODY: {"actioned": true}`. The default selection is `[No]`.

![Figure 33. SIA confirmation screen after pressing A on ticket 2217083, defaulting to No.](images/secops-v1-f5-confirm.png)

*Figure 33. SIA confirmation screen after pressing A on ticket 2217083, defaulting to No.*

3. To practise without sending a write, press `ESC` or `N`. The list returns unchanged and the status line shows `Write cancelled.`

![Figure 34. SIA (F5) after cancelling the write with ESC, leaving ticket 2217083 unchanged.](images/secops-v1-f5-cancelled.png)

*Figure 34. SIA (F5) after cancelling the write with ESC, leaving ticket 2217083 unchanged.*

4. To commit the change, press `Y` (or move to `Yes` with `RIGHT` and press `ENTER`). While the request runs, the status line reads `LOADING: Write in progress. Confirmation is disabled.  (ESC cancels)`.
5. On `HTTP 204`, `secops` reloads the list from AusCert. Ticket `2217083` now displays `actioned true`, and the activity log (`F9`) records `sia actioned 1022ed0f-5936-4063-8b36-1bdb606657fa 204`.

![Figure 35. SIA (F5) after confirming the actioned write, showing ticket 2217083 updated to "actioned true".](images/secops-sia-actioned.png)

*Figure 35. SIA (F5) after confirming the actioned write, showing ticket 2217083 updated to "actioned true".*

### 11.7 Submit a Phishing Takedown Using a Dummy Payload (`F6`)

This exercise uses a safe dummy payload pointing to the reserved `example.com` domain. Because every confirmed phishing submission is sent live to AusCert, **do not press `Y` to submit a dummy payload unless a connectivity test has been agreed**; you can safely practise every step up to and including the preview screen and cancel with `ESC`.

Save the following JSON as `phishing-gui-dummy.json` in a folder accessible from your terminal:

```json
{
  "classification": "Phishing Email",
  "responseRequired": false,
  "urls": {
    "primary": {
      "url": "https://example.com/secops-cli-e2e-gui-dummy"
    },
    "related": [
      {
        "url": "https://example.com/secops-cli-e2e-gui-dummy-related",
        "type": "Cname"
      }
    ]
  },
  "comment": "Dummy connectivity test from the secops-cli GUI end-to-end retest. The URLs are the reserved example.com domain and are not a real phishing site. Please disregard."
}
```

1. Press `F6`. `PHISHING` opens with `CLASS: Phishing Email` selected, `RESPONSE: false`, empty `COMMENT`, `PRIMARY: {}`, `RELATED: []`, empty `PAYLOAD`, and any previous entries under `LOCAL SUBMISSIONS (not an AusCert status)`.

![Figure 36. Phishing (F6) before loading a payload file, showing previous local submissions.](images/secops-v1-f6-open.png)

*Figure 36. Phishing (F6) before loading a payload file, showing previous local submissions.*

2. Press `L` to load your JSON payload file. The status line displays `Payload path. The file must be a regular file.` and the action bar switches to `ENTER Done  ESC Cancel edit`.

![Figure 37. Phishing (F6) waiting for a payload file path after pressing L.](images/secops-v1-f6-load-prompt.png)

*Figure 37. Phishing (F6) waiting for a payload file path after pressing L.*

3. Type the path to your saved `phishing-gui-dummy.json` file. The path appears on the `PAYLOAD` row as you type.

![Figure 38. Phishing (F6) with the payload file path entered on the PAYLOAD row.](images/secops-v1-f6-path.png)

*Figure 38. Phishing (F6) with the payload file path entered on the PAYLOAD row.*

4. Press `ENTER` to load the file. The status line displays `Payload loaded. ENTER shows the preview.` (The individual form rows above `PAYLOAD` stay unchanged; the preview screen displays the full JSON loaded from your file.)

![Figure 39. Phishing (F6) confirming the payload file is loaded and ready to preview.](images/secops-v1-f6-loaded.png)

*Figure 39. Phishing (F6) confirming the payload file is loaded and ready to preview.*

5. Press `ENTER` again to open `CONFIRM`. Check `SERVICE: Phishing Takedown`, `TARGET: Phishing Email`, and the full `REQUEST BODY`: primary URL `https://example.com/secops-cli-e2e-gui-dummy`, related URL `https://example.com/secops-cli-e2e-gui-dummy-related` (`type: "Cname"`), `responseRequired: false`, and your comment. `CONFIRM` defaults to `[No]`.

![Figure 40. Phishing confirmation preview displaying the full JSON request body before submission, defaulting to No.](images/secops-v1-f6-preview.png)

*Figure 40. Phishing confirmation preview displaying the full JSON request body before submission, defaulting to No.*

6. To cancel without submitting, press `ESC` or `N`. You return to `PHISHING` and the status line confirms `Write cancelled.`

![Figure 41. Phishing (F6) after cancelling the preview with ESC, sending nothing to AusCert.](images/secops-v1-f6-cancelled.png)

*Figure 41. Phishing (F6) after cancelling the preview with ESC, sending nothing to AusCert.*

7. To submit a real takedown (or an agreed connectivity test), press `Y`. While the request runs, the status line shows `LOADING: Write in progress. Confirmation is disabled.  (ESC cancels)`.

![Figure 42. Phishing confirmation while the submission write is in progress.](images/secops-f6-write-progress.png)

*Figure 42. Phishing confirmation while the submission write is in progress.*

8. On success, `PHISHING` returns showing `HTTP 202 Submission Accepted ticket 2217561` both above the action bar and on the status line. The ticket is added to `LOCAL SUBMISSIONS` and recorded in the activity log (`F9`) as `phishing submit Phishing Email 202 2217561`. Record the ticket number in your incident system.

![Figure 43. Phishing (F6) after an accepted submission showing "HTTP 202 Submission Accepted ticket 2217561" and the updated local list.](images/secops-f6-accepted.png)

*Figure 43. Phishing (F6) after an accepted submission showing "HTTP 202 Submission Accepted ticket 2217561" and the updated local list.*

> **Tip: Use `L` (payload file) rather than typing JSON directly into `PRIMARY`/`RELATED`:** In `secops` v1.0.0, typing JSON directly into `PRIMARY` appends your text after the initial `{}` (producing `{}{"url":...}`), and `BACKSPACE` does not clear the starting `{}`. Pressing `ENTER` then raises `invalid input: urls.primary must be valid JSON` and blocks the request. Loading a prepared JSON file with `L` (or submitting from the CLI) avoids this issue cleanly.

![Figure 44. Typing JSON directly into PRIMARY appends text after the starting {} characters.](images/secops-v1-f6-typed-primary.png)

*Figure 44. Typing JSON directly into PRIMARY appends text after the starting {} characters.*

![Figure 45. Preview validation error when PRIMARY contains malformed JSON after direct typing.](images/secops-v1-f6-typed-error.png)

*Figure 45. Preview validation error when PRIMARY contains malformed JSON after direct typing.*

### 11.8 Read MISP Threat Intelligence (`F7`)

1. Press `F7`. `MISP` opens with `No MISP request has been run.` and `MODE: version` selected.

![Figure 46. MISP (F7) in version mode before running a query.](images/secops-v1-f7-open.png)

*Figure 46. MISP (F7) in version mode before running a query.*

2. Press `R` (or `ENTER` while the results list is empty) to check the MISP server version. Once loaded, `RESULTS (1)` shows the version row (for example, `version 2.4.222`).

![Figure 47. MISP (F7) after reading the server version.](images/secops-v1-f7-version.png)

*Figure 47. MISP (F7) after reading the server version.*

3. Press `ENTER` to open `MISP DETAIL` and inspect the full JSON version response. Press `ESC` to return to the list.

![Figure 48. MISP DETAIL displaying the full JSON version response.](images/secops-v1-f7-version-detail.png)

*Figure 48. MISP DETAIL displaying the full JSON version response.*

4. With `MODE` selected, press `RIGHT` to switch `MODE` to `events`. Notice that the previous result stays visible until you run a new read.

![Figure 49. MISP (F7) after switching MODE to events.](images/secops-v1-f7-events-mode.png)

*Figure 49. MISP (F7) after switching MODE to events.*

5. Press `R` to fetch the latest 50 events. `RESULTS (50)` lists events such as `15313  2023-12-07  AUSCERT Malicious URL Feed - 7 day` and `15314  2023-12-07  AUSCERT Malicious URL Feed - 1 day`. Once results are displayed, `ENTER` opens row detail; use `R` whenever you want to run a fresh query.

![Figure 50. MISP (F7) displaying 50 returned events.](images/secops-v1-f7-events.png)

*Figure 50. MISP (F7) displaying 50 returned events.*

6. Press `DOWN` to highlight event `15314` and press `ENTER` to inspect its JSON detail. Scroll with `DOWN` and press `ESC` to go back.

![Figure 51. MISP DETAIL for an event opened from the events list.](images/secops-v1-f7-event-detail.png)

*Figure 51. MISP DETAIL for an event opened from the events list.*

7. To query a single event directly by ID, press `RIGHT` on `MODE` until it shows `event`, press `Tab` to move to `ID`, type `15314`, and press `ENTER` to finish typing.

![Figure 52. MISP (F7) in event mode with event ID 15314 entered.](images/secops-v1-f7-event-id.png)

*Figure 52. MISP (F7) in event mode with event ID 15314 entered.*

8. Press `R` to load the event's attributes (if `ID` is blank, `R` displays `invalid input: eventId must not be empty`). Each row shows event ID, attribute type, category, and value.

![Figure 53. MISP (F7) displaying 10 attribute rows for event 15314.](images/secops-v1-f7-event-rows.png)

*Figure 53. MISP (F7) displaying 10 attribute rows for event 15314.*

9. Press `ENTER` on an attribute row to open its JSON detail (for example, attribute ID `4254531`), then press `ESC` to return.

![Figure 54. MISP DETAIL for the first attribute of event 15314.](images/secops-v1-f7-attribute-detail.png)

*Figure 54. MISP DETAIL for the first attribute of event 15314.*

### 11.9 Review Session Loads (`F2`) and the Activity Log (`F9`)

1. Press `F2` to return to the Dashboard. `SESSION LOADS` now shows the item counts and UTC timestamps for every service you queried in this session, alongside `MSIN SEV` counts.

![Figure 55. Dashboard (F2) updated with session load counts and timestamps after querying Malicious URLs and MSINs.](images/secops-v1-dash-loads.png)

*Figure 55. Dashboard (F2) updated with session load counts and timestamps after querying Malicious URLs and MSINs.*

2. Press `F9` to open `ACTIVITY`. The panel reminds you: `Local record only. Not evidence that AusCert acted.` Entries are listed oldest first.

![Figure 56. Activity log (F9) opened at the oldest entries.](images/secops-v1-f9.png)

*Figure 56. Activity log (F9) opened at the oldest entries.*

3. Press `END` to jump directly to the newest entries (including SIA writes such as `sia actioned 1022ed0f-5936-4063-8b36-1bdb606657fa 204` and phishing submissions such as `phishing submit Phishing Email 202 2217561`). Press `R` at any time to reload the log from disk.

![Figure 57. Activity log (F9) after pressing END to jump to the most recent entries.](images/secops-v1-f9-end.png)

*Figure 57. Activity log (F9) after pressing END to jump to the most recent entries.*

---

## 12. Activity Log (`F9`)

`secops` maintains a local, append-only `activity.log` inside your `secops-cli` configuration directory. Each line records the UTC timestamp, service, action, target ID, HTTP outcome, and (for phishing takedowns) ticket number. It never logs API keys, request headers, `credText`, or full response bodies. Treat `activity.log` as your personal analyst audit trail, not as proof that AusCert has completed an external action.

1. Press `F9` to open the activity log.
2. Scroll with `UP`, `DOWN`, `HOME`, and `END`.
3. Press `R` to reload entries written since you opened the screen.

![Figure 58. Activity log (F9) before any actions have been recorded.](images/secops-activity.png)

*Figure 58. Activity log (F9) before any actions have been recorded.*

---

## 13. Exports

Both the CLI and GUI provide safe, non-destructive exports suitable for incident tickets and reporting:

- **Command line:** Pass `--csv` on `secops msin search` or `secops sia list`, place `--json` before a subcommand for JSON output, or use `--output <FILE>` on `secops malurl`.
- **Interactive GUI:** Press `E`, then `C` (CSV) or `J` (JSON). Files are written to the working directory from which you launched `secops gui`.
- **No overwrites:** `secops` never overwrites an existing export file; it generates a new filename and prints the saved path on the status line.
- **File permissions:** Export files are created with mode `0600` on Linux and macOS.
- **CSV formula protection:** Any CSV cell beginning with `=`, `+`, `-`, `@`, tab, or carriage return is prefixed with a single quote (`'`) so spreadsheet applications do not execute formulas.
- **Secret and credential protection:** API keys are never written to exports. SIA exports omit `credText` by default unless you explicitly opt in.

---

## 14. Errors, Limits, and Troubleshooting

| What You See | What It Means | What to Do |
| --- | --- | --- |
| `Malicious URL is not configured. Open F8.` or `MSIN is not configured. Open F8.` | Your portal API key is not set | Set `PORTAL KEY` on `F8`, or run `secops configure portal-key` |
| Phishing or SIA setup message | Base URL, portal API key, or both are missing | Set the missing `PHISHING URL` (`https://submit.auscert.org.au/api/v1`), `SIA URL` (`https://sia.auscert.org.au/api/v1`), or `PORTAL KEY` on `F8` |
| `MISP URL is not configured. An AusCert MISP hostname is not assumed.` | No MISP URL is saved | Set `MISP URL` to `https://misp.auscert.org.au` and enter your `MISP KEY` on `F8` |
| `invalid input: ...` | A form value failed local validation | Fix the highlighted value (your input remains visible on screen) |
| `HTTP 401` | The API key was rejected | Verify your portal API key (or MISP Authorization key for MISP) and confirm you did not swap the two keys |
| `HTTP 429` | An AusCert rate limit was exceeded | Wait before retrying; check any `Retry-After` value shown. The GUI does not retry automatically |
| `Request cancelled.` | You pressed `ESC` during a running request | Re-run the request when ready |
| Row locked on `F8` with `(from environment variable)` | Setting is overridden by your shell environment | Update or unset the corresponding `SECOPS_*` environment variable in your shell |

**Documented API rate limits:**

- **Malicious URL feed:** 10 requests per minute and 1,000 requests per day per API key.
- **MSIN:** 30 requests per minute and 1,000 requests per day per API key.
- **SIA, Phishing Takedown, and MISP:** No fixed rate limits are published in the AusCert API guides; avoid unnecessary repeated polling.

---

## 15. What "Done" Looks Like

Before closing a task or handing over a shift, verify the completion criteria for each service you used:

| Service | Task Is Done When |
| --- | --- |
| Malicious URL feed | The feed for the required day window and format is loaded or saved, and any export path is recorded |
| MSIN | Search results are reviewed with page and total counts verified, and every notification requiring action has been inspected |
| SIA | Alerts have been reviewed, remediated alerts are marked `actioned` (`HTTP 204`) and verified after reload, and any export excludes `credText` unless required |
| Phishing takedown | The submission returned `HTTP 202` and the AusCert ticket ID is logged in your incident ticket |
| MISP | The requested server version, events, or attributes have been reviewed and any needed export is saved |

---

## 16. References

1. [secops-cli GitHub Repository](https://github.com/danieldejager/secops-cli)
2. [secops-cli Releases](https://github.com/danieldejager/secops-cli/releases)
3. [secops-cli v1.0.0 Release](https://github.com/danieldejager/secops-cli/releases/tag/v1.0.0)
4. [AusCert API Guides](https://portal.auscert.org.au/docs/api-guides)
5. [AusCert Malicious URL API Guide](https://portal.auscert.org.au/docs/api-guides/mal-url)
6. [AusCert MSIN API Guide](https://portal.auscert.org.au/docs/api-guides/msins)
7. [AusCert Phishing Takedown API Guide](https://portal.auscert.org.au/docs/api-guides/phishing-takedown)
8. [Phishing Takedown OpenAPI Specification](https://submit.auscert.org.au/docs/openapi.yaml)
9. [AusCert Sensitive Information Alerts (SIA) API Guide](https://portal.auscert.org.au/docs/api-guides/sias-api)
10. [SIA OpenAPI Specification](https://sia.auscert.org.au/api/v1/openapi.yaml)
11. [AusCert MISP API Guide](https://portal.auscert.org.au/docs/api-guides/misp-api)
12. [AusCert Portal API Key Management](https://portal.auscert.org.au/api/manage/)
