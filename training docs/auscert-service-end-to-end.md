# AusCert service end-to-end guide

Draft for review. Not published. The Confluence space has not been chosen.

Code blocks in this draft are fenced with a language tag so they can be pasted into the Confluence code macro.

## Introduction

This guide documents the AusCert service end to end, from installing the tools, through setup and configuration, to using each AusCert service, exporting results, handling errors, and knowing when each task is done. It combines the separate drafts for the qualys-cli command line, the qualys GUI and the secops-cli operations manual into one analyst manual.

Two tools are used:

- **qualys-cli** collects AusCert security bulletins from the public AusCert bulletin feed, keeps them in a local store, compares them with Qualys assets, and reports remediation SLA. It works from the command line (`qualys auscert`) and from the AusCert screen in `qualys gui`.
- **secops-cli** talks to the five AusCert API services. It works from the command line and from a full-screen analyst console, the GUI, opened with `secops gui`.

The five AusCert API services in secops-cli are:

1. Malicious URL feed (Malicious URL API 1.0.0)
2. MSIN, Member Security Incident Notifications (MSIN API 1.0.0)
3. Phishing takedown (Phishing Takedown API 1.0.0)
4. Sensitive Information Alerts, SIA (SIA API 1.0.0)
5. MISP (MISP Automation API 2.4), against a MISP URL that you configure

**Who this is for:** security analysts who use AusCert services, and the people who support them. It is written so that an analyst can install, configure and use the service from this document alone.

**What this guide is based on:**

- qualys-cli `main` at commit `8ecb29d596de204df3e133124cd0b9419080138e`. The program reports `qualys 1.4.0`. The v1.4.0 release is the commit just before it, and the only difference is README wording.
- The released secops-cli v1.0.0, published on 25 December 2026. The release tag `v1.0.0` points to commit `bff9b471336715af04a7d1911ef8d48137ea4b99`, and `main` is at the same commit. The release includes the GUI. Both programs in the release, `secops` and `secops-cli`, report `secops-cli 1.0.0`, and the GUI title bar shows `SECOPS-CLI v1.0`.
- The published v1.0.0 download contains both `secops-cli` and `secops`. Daniel wants only the `secops` binary, so the installation steps and the new walkthroughs use `secops`. The earlier sections still write some commands as `secops-cli`. Where an earlier command is written with `secops-cli`, `secops` accepts the same command.
- Some screenshots and recorded results come from `gui-auscert` at commit `09c6c7acf8b813e919c8f2183f66ccab1a30a4a6`, the commit just before the release commit. That build reported `secops-cli 0.1.0`, and its GUI title bar shows `SECOPS-CLI v0.1`. The release commit differs from `09c6c7` only in the version number, the HTTP user agent string and the release workflow. Each screenshot caption names the build it came from.
- The AusCert API guides and the OpenAPI specifications linked from them.

qualys-cli is an independent, unofficial tool. It is not affiliated with, endorsed by or sponsored by Qualys, Inc.

**Live checks on this build.** On 25 December 2026, live checks of the secops GUI on `gui-auscert` at `09c6c7` were recorded as follows: the malicious URL feed loaded 13 entries, an MSIN search showed total 3, the SIA list loaded 10 alerts, MISP events loaded 50, and the MISP version row started with `version 2.4.222`. On the command line, `secops-cli misp events` exited 0 and printed `events: 50 (page 1, limit 50)`. A GUI SIA action set one alert to actioned true, and the alert was then restored to actioned false. A GUI phishing submission returned HTTP 202 with ticket 2217561, and the activity log recorded the ticket. A bulk SIA HTTP 207 was checked against a local mock server, not the live service: the SIA panel showed "HTTP 207 partial success." and the full missing id. These checks were recorded by the reviewer of this draft. The screenshots in the earlier sections were taken locally on the same commit without live credentials, so they show the screens before or without live data. The section GUI walkthroughs, step by step with recorded data adds screenshots of the released v1.0.0 GUI with live data, captured on 26 December 2026 (Melbourne time).

The examples use invented values, such as `ESB-2099.0001`, `SITE-A`, `192.0.2.10` and `host.example.test`.

## The analyst path at a glance

| **Stage** | **What you do** | **Where it is in this guide** |
| --- | --- | --- |
| 1. Install | Install qualys-cli and the released secops-cli v1.0.0 | Installation |
| 2. Configure | Set up Qualys credentials with `qualys configure`, and set the secops-cli keys and base URLs | Setup and configuration |
| 3. Collect bulletins | Fetch AusCert bulletins with qualys-cli, list them, compare them with Qualys, and report SLA | AusCert bulletins and SLA in qualys-cli |
| 4. Use the API services | Use the malicious URL feed, MSIN, SIA, phishing takedown and MISP in secops-cli | One section per service |
| 5. Export | Save results as CSV or JSON | Exports |
| 6. Handle errors | Read setup messages, validation errors and HTTP errors | Errors and limits |
| 7. Finish | Check what "done" looks like for each service | What "done" looks like |

## Before you start

- For the GUIs, use a terminal window of at least 80 columns by 24 rows. If it is smaller, the secops GUI shows "Terminal too small" and asks you to resize or press Q.
- To build secops-cli, and to build qualys-cli from source, you need a current stable Rust toolchain.
- You need your Qualys API username and password for the qualys-cli compare and SLA reports.
- You need an AusCert portal API key for the malicious URL, MSIN, SIA and phishing services.
- For MISP, you need the MISP URL `https://misp.auscert.org.au` and your MISP Authorization key.
- Never paste a key or password into a document, a ticket, a chat or a screenshot.

## Installation

### Install qualys-cli

Download the v1.4.0 release from the qualys-cli releases page (see References). It has four files:

| **File** | **Contents** |
| --- | --- |
| `qualys-v1.4.0-macos-universal.tar.gz` | One macOS `qualys` program for Apple Silicon and Intel, signed and notarised by Apple, plus `LICENSE` and `README.md` |
| `qualys-v1.4.0-linux-x86_64.tar.gz` | Linux x86_64 `qualys`, plus `LICENSE` and `README.md` |
| `qualys-v1.4.0-windows-x86_64.zip` | Windows x86_64 `qualys.exe`, plus `LICENSE` and `README.md` |
| `SHA256SUMS` | SHA-256 checksums of the three archives |

#### Steps: install qualys-cli on macOS

```bash
curl -LO https://github.com/danieldejager/qualys-cli/releases/download/v1.4.0/qualys-v1.4.0-macos-universal.tar.gz
curl -LO https://github.com/danieldejager/qualys-cli/releases/download/v1.4.0/SHA256SUMS
grep macos-universal SHA256SUMS | shasum -a 256 -c -
tar -xzf qualys-v1.4.0-macos-universal.tar.gz
cd qualys-v1.4.0-macos-universal
codesign --verify --strict --verbose=2 ./qualys
lipo -info ./qualys
./qualys --version
```

1. Run the commands above in Terminal, in the folder where you want the download.
2. Check that `shasum` prints `qualys-v1.4.0-macos-universal.tar.gz: OK`.
3. Check that `codesign` prints `valid on disk` and `satisfies its Designated Requirement`.
4. Check that `lipo -info` lists `x86_64 arm64`.
5. Check that `./qualys --version` prints `qualys 1.4.0`.
6. Move the program somewhere on your PATH, for example `sudo mv ./qualys /usr/local/bin/`.

The first time a downloaded copy runs, macOS checks the notarisation online.

![Figure 1. Output of qualys --version after installation (commit 8ecb29d, qualys 1.4.0).](images/qualys-version.png)

*Figure 1. Output of qualys --version after installation (commit 8ecb29d, qualys 1.4.0).*

#### Steps: install qualys-cli on Linux

```bash
curl -LO https://github.com/danieldejager/qualys-cli/releases/download/v1.4.0/qualys-v1.4.0-linux-x86_64.tar.gz
curl -LO https://github.com/danieldejager/qualys-cli/releases/download/v1.4.0/SHA256SUMS
grep linux-x86_64 SHA256SUMS | sha256sum -c -
tar -xzf qualys-v1.4.0-linux-x86_64.tar.gz
./qualys-v1.4.0-linux-x86_64/qualys --version
```

1. Run the first two commands to download the Linux archive and `SHA256SUMS`.
2. Check the archive with the third command.
3. Unpack it and check the version.
4. The program needs libdbus at run time. If there is no Secret Service daemon, supply the password with `QUALYS_PASSWORD`.

#### Steps: install qualys-cli on Windows

```powershell
Invoke-WebRequest https://github.com/danieldejager/qualys-cli/releases/download/v1.4.0/qualys-v1.4.0-windows-x86_64.zip -OutFile qualys-v1.4.0-windows-x86_64.zip
Invoke-WebRequest https://github.com/danieldejager/qualys-cli/releases/download/v1.4.0/SHA256SUMS -OutFile SHA256SUMS
Get-FileHash .\qualys-v1.4.0-windows-x86_64.zip -Algorithm SHA256
```

1. Run the first two commands in PowerShell to download `qualys-v1.4.0-windows-x86_64.zip` and `SHA256SUMS`.
2. Run the third command and compare the hash with the matching line in `SHA256SUMS`.
3. Unpack the zip and run `qualys.exe` from PowerShell or Windows Terminal.
4. If SmartScreen appears, choose More info, then Run anyway.

#### Build qualys-cli from source (optional)

Use this if you cannot use a release download. On Linux, Secret Service support needs `libdbus-1-dev` and `pkg-config`.

```bash
git clone https://github.com/danieldejager/qualys-cli.git
cd qualys-cli
git checkout 8ecb29d596de204df3e133124cd0b9419080138e
cargo build --release --locked
./target/release/qualys --version
```

1. Run the commands above.
2. Check that the version prints `qualys 1.4.0`.
3. Copy `./target/release/qualys` to a folder on your PATH if you want to run it as `qualys`.

### Install secops-cli

The released program is v1.0.0. Download it from the secops-cli v1.0.0 release page (see References). The release has four files:

| **File** | **Contents** |
| --- | --- |
| `secops-cli-v1.0.0-linux-x86_64.tar.gz` | Linux x86_64 `secops-cli` and `secops`, plus `LICENSE` and `README.md` |
| `secops-cli-v1.0.0-macos-universal.tar.gz` | macOS `secops-cli` and `secops` for Apple Silicon and Intel, signed and notarised by Apple, plus `LICENSE` and `README.md` |
| `secops-cli-v1.0.0-windows-x86_64.zip` | Windows x86_64 `secops-cli.exe` and `secops.exe`, plus `LICENSE` and `README.md` |
| `SHA256SUMS` | SHA-256 checksums of the three archives |

The published v1.0.0 download contains both `secops-cli` and `secops`. The two programs accept the same commands. Daniel wants only the `secops` binary, so the steps below use `secops`.

#### Steps: install secops-cli on Linux

```bash
curl -LO https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/secops-cli-v1.0.0-linux-x86_64.tar.gz
curl -LO https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/SHA256SUMS
grep linux-x86_64 SHA256SUMS | sha256sum -c -
tar -xzf secops-cli-v1.0.0-linux-x86_64.tar.gz
./secops-cli-v1.0.0-linux-x86_64/secops --version
```

1. Run the first two commands to download the Linux archive and `SHA256SUMS`.
2. Check the archive with the third command. It should print `secops-cli-v1.0.0-linux-x86_64.tar.gz: OK`.
3. Unpack the archive with the fourth command.
4. Run the fifth command, `./secops-cli-v1.0.0-linux-x86_64/secops --version`, and check that it prints `secops-cli 1.0.0`.
5. Copy `secops` to a folder on your PATH, for example `sudo cp ./secops-cli-v1.0.0-linux-x86_64/secops /usr/local/bin/`.
6. Start the GUI with `secops gui`. The Dashboard opens, and the title bar shows `SECOPS-CLI v1.0`.

#### Steps: install secops-cli on macOS

```bash
curl -LO https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/secops-cli-v1.0.0-macos-universal.tar.gz
curl -LO https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/SHA256SUMS
grep macos-universal SHA256SUMS | shasum -a 256 -c -
tar -xzf secops-cli-v1.0.0-macos-universal.tar.gz
./secops-cli-v1.0.0-macos-universal/secops --version
```

1. Run the first two commands in Terminal to download the macOS archive and `SHA256SUMS`.
2. Check the archive with the third command. It should print `secops-cli-v1.0.0-macos-universal.tar.gz: OK`.
3. Unpack the archive with the fourth command.
4. Run the fifth command and check that it prints `secops-cli 1.0.0`.
5. Copy `secops` to a folder on your PATH, for example `sudo cp ./secops-cli-v1.0.0-macos-universal/secops /usr/local/bin/`.
6. Start the GUI with `secops gui`. The Dashboard opens.

#### Steps: install secops-cli on Windows

```powershell
Invoke-WebRequest https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/secops-cli-v1.0.0-windows-x86_64.zip -OutFile secops-cli-v1.0.0-windows-x86_64.zip
Invoke-WebRequest https://github.com/danieldejager/secops-cli/releases/download/v1.0.0/SHA256SUMS -OutFile SHA256SUMS
Get-FileHash .\secops-cli-v1.0.0-windows-x86_64.zip -Algorithm SHA256
```

1. Run the first two commands in PowerShell to download `secops-cli-v1.0.0-windows-x86_64.zip` and `SHA256SUMS`.
2. Run the third command and compare the hash with the matching line in `SHA256SUMS`.
3. Unpack the zip and run `.\secops.exe --version` from PowerShell or Windows Terminal. The Linux release programs print `secops-cli 1.0.0`. The Windows program was not run for this draft.
4. If SmartScreen appears, choose More info, then Run anyway.
5. Start the GUI with `.\secops.exe gui`. The Dashboard opens.

#### Build secops-cli from source (optional)

Use this if you cannot use a release download. You need a current stable Rust toolchain.

```bash
git clone https://github.com/danieldejager/secops-cli.git
cd secops-cli
git checkout bff9b471336715af04a7d1911ef8d48137ea4b99
cargo build --release
cargo test
./target/release/secops --version
```

1. Run the first four commands above in a terminal: clone the repository, change into the folder, select the v1.0.0 release commit `bff9b47`, and build the program with `cargo build --release`.
2. Optional: run the fifth command, `cargo test`. It runs the tests that come with the source. The tests start a local mock server. They do not call the live AusCert APIs and they do not submit real takedowns.
3. Run the sixth command, `./target/release/secops --version`, and check that it prints `secops-cli 1.0.0`.
4. Start the GUI with `./target/release/secops gui`. The Dashboard opens.

![Figure 2. The secops GUI Dashboard, the opening screen. The bottom lists F1 to F9 (commit 09c6c7).](images/secops-dashboard.png)

*Figure 2. The secops GUI Dashboard, the opening screen. The bottom lists F1 to F9 (commit 09c6c7).*

To put the program on your PATH from a source build:

```bash
cargo install --path .
secops gui
```

A source build also builds `secops-cli`, which accepts the same commands. Daniel wants only the `secops` binary.

## Setup and configuration

### Set up qualys-cli credentials

The bulletin feed itself needs no key. Qualys credentials are needed to compare bulletins with Qualys assets and to report SLA, both on the command line and on the AusCert screen in `qualys gui`.

The setup command is the subcommand `qualys configure`. `qualys --configure` is not a valid option. On this version it stops with "unexpected argument '--configure' found".

```bash
qualys configure
```

#### Steps: set up qualys-cli interactively

1. Run `qualys configure`.
2. Enter the API URL, or press Enter to keep the default `https://qualysapi.qualys.com`. The URL must be https.
3. Enter your Qualys API username.
4. Enter your password. It is hidden while you type.
5. Enter the timeout, or press Enter to keep 60 seconds.
6. Choose TLS verification, or press Enter to keep it on.
7. Enter a proxy if you need one, or press Enter to skip it.
8. Wait for the connection test. It is a read-only Knowledge Base lookup. Settings are saved only when the test passes.
9. Run `qualys configure --show` to check the saved settings. The password is shown only as stored or not stored.

When you run setup again, the current values are the defaults. Press Enter at the password prompt to keep the stored password.

![Figure 3. The first prompt of qualys configure, before any details are entered (commit 8ecb29d, qualys 1.4.0).](images/qualys-configure-prompt.png)

*Figure 3. The first prompt of qualys configure, before any details are entered (commit 8ecb29d, qualys 1.4.0).*

![Figure 4. qualys --configure is not a valid option. Use qualys configure (commit 8ecb29d, qualys 1.4.0).](images/qualys-dash-configure.png)

*Figure 4. qualys --configure is not a valid option. Use qualys configure (commit 8ecb29d, qualys 1.4.0).*

#### qualys configure options

| **Option** | **Meaning** |
| --- | --- |
| `--profile <PROFILE>` | Profile to set up. Default is `QUALYS_PROFILE`, or `default` |
| `--url <URL>` | API base URL, must be https |
| `--username <USERNAME>` | API username |
| `--password-stdin` | Read the password from the first line of standard input. No option takes the password as an argument |
| `--timeout <SECONDS>` | Request timeout in seconds. Default 60 |
| `--no-verify-tls` | Do not verify TLS certificates. Not recommended |
| `--proxy <PROXY>` | HTTP(S) proxy URL, for example `http://proxy.example.test:3128` |
| `--no-test` | Skip the connection test |
| `--show` | Print the non-secret settings for the profile |
| `--delete` | Remove the profile and its stored password |

#### Steps: set up qualys-cli without prompts

Passing `--url`, `--username` or `--password-stdin`, or running without a terminal, switches to non-interactive mode.

```bash
printf '%s\n' "$PW" | qualys configure --url https://qualysapi.qualys.com --username "$QUALYS_USER" --password-stdin
```

1. Put the password in a variable, as above. Never type the password as a command argument.
2. Run the command.
3. Check the result with `qualys configure --show`.

#### Where qualys-cli settings and passwords are stored

Non-secret settings are in `config.toml` in the config folder (mode 0600 on Linux and macOS):

- Linux: `~/.config/qualys-cli/` (or `$XDG_CONFIG_HOME/qualys-cli/`)
- macOS: `~/Library/Application Support/qualys-cli/`
- Windows: `%APPDATA%\qualys-cli\config`

The password is stored only in the operating system secret store, under the service `qualys-cli`: macOS Keychain, Linux Secret Service, or Windows Credential Manager. If no secret store is available, nothing is written to disk and you supply the password with `QUALYS_PASSWORD`. The password is never written to the config file, never accepted on the command line, and never printed or logged.

The AusCert bulletin store (`bulletins.db`), its fetch schedule and the policy files are in the `auscert` folder beside `config.toml`. On macOS the store is `~/Library/Application Support/qualys-cli/auscert/bulletins.db`. `QUALYS_AUSCERT_HOME` overrides that folder.

| **Variable** | **Meaning** |
| --- | --- |
| `QUALYS_URL` | API base URL |
| `QUALYS_USERNAME` | Username |
| `QUALYS_PASSWORD` | Password, used when none is stored. Never written anywhere |
| `QUALYS_PROFILE` | Profile name |
| `QUALYS_TIMEOUT` | Timeout in seconds |
| `QUALYS_VERIFY_TLS` | `true` or `false` |
| `QUALYS_PROXY` | Proxy URL |
| `QUALYS_AUSCERT_HOME` | AusCert bulletin folder |
| `NO_COLOR` | Any non-empty value turns off colour and the picture banner |

### Set up secops-cli

The secops-cli command line and the secops GUI use the same settings file. You can set it up with either one.

Settings are stored in a config file:

- macOS: `~/Library/Application Support/secops-cli/config.toml`
- Linux: `~/.config/secops-cli/config.toml`

On macOS and Linux the config folder is created with mode 0700 and the file with mode 0600. `SECOPS_CONFIG` changes the config file path.

Environment variables override the config file.

| **Setting** | **What to enter** | **Environment variable** |
| --- | --- | --- |
| Portal API key | Your AusCert portal API key | `SECOPS_PORTAL_API_KEY` |
| MISP URL | `https://misp.auscert.org.au`. There is no default | `SECOPS_MISP_URL` |
| MISP key | Your MISP Authorization key | `SECOPS_MISP_AUTH_KEY` |
| Phishing base URL | `https://submit.auscert.org.au/api/v1` | `SECOPS_PHISHING_BASE_URL` |
| SIA base URL | `https://sia.auscert.org.au/api/v1` | `SECOPS_SIAS_BASE_URL` |
| Malicious URL base | Default: `https://portal.auscert.org.au/api/v1/malurl` | `SECOPS_MALURL_BASE_URL` |
| MSIN base | Default: `https://portal.auscert.org.au/api/msins/v1` | `SECOPS_MSIN_BASE_URL` |

#### Where the base URLs come from

| **Service** | **Base URL to use** | **Source** | **What the tool adds** |
| --- | --- | --- | --- |
| Malicious URL | `https://portal.auscert.org.au/api/v1/malurl` | Malicious URL guide, and the default in the tool | `/combo-{days}-{fileType}` |
| MSIN | `https://portal.auscert.org.au/api/msins/v1` | MSIN guide, and the default in the tool | `/search` or `/get` |
| Phishing takedown | `https://submit.auscert.org.au/api/v1` | Phishing Takedown OpenAPI specification, Production server | `/submit` |
| SIA | `https://sia.auscert.org.au/api/v1` | SIA OpenAPI specification, Production server | `/sias` or `/sias/{alertId}` |
| MISP | `https://misp.auscert.org.au` | Confirmed for this guide. The tool has no default, and the MISP guide itself shows only `https://<misp url>/` | The MISP paths, for example `/servers/getVersion` |

The tool joins the base URL and the path with one slash, and removes a trailing slash from the base URL first. So a phishing base of `https://submit.auscert.org.au/api/v1` sends to `https://submit.auscert.org.au/api/v1/submit`, and an SIA base of `https://sia.auscert.org.au/api/v1` sends to `https://sia.auscert.org.au/api/v1/sias`.

The phishing and SIA guides on the portal do not show a host. The hosts above come from the OpenAPI specifications. The tool itself has no default for these two, so you must set them.

The MISP URL to use is `https://misp.auscert.org.au`. The tool has no default for it, so you must set it. If no MISP URL is set, the MISP screen says "MISP URL is not configured. An AusCert MISP hostname is not assumed." That message means the tool does not fill the URL in for you.

#### Keys

- **Portal API key.** Generate it in the member portal under Account, API Key Management, then Generate an API key. The OpenAPI specifications link that page as https://portal.auscert.org.au/api/manage/. The same portal API key is used by the malicious URL, MSIN, SIA and phishing services.
- **MISP Authorization key.** MISP uses an `Authorization` header. The MISP guide says to get this key in MISP under My Profile, Auth Keys, then Add authentication key. It is separate from the portal API key. Nothing in the guides says the two keys are the same.
- **Header names.** The malicious URL, MSIN and SIA services use the header `API-Key`, and the tool sends `API-Key` for them. Phishing takedown uses the `X-API-key` header, and on this build the tool sends `X-API-key` for phishing. The same portal API key is sent in either header.

#### Steps: set up secops-cli from the command line

```bash
secops-cli configure portal-key
secops-cli configure phishing-base-url https://submit.auscert.org.au/api/v1
secops-cli configure sias-base-url https://sia.auscert.org.au/api/v1
secops-cli configure status
```

1. Run `secops-cli configure portal-key` and type or paste your portal API key at the prompt. The key is not shown while you type. To read the key from standard input instead, pipe it in with `--stdin`. Do not put the key on the command line with `--key` if you can avoid it, because it can be stored in shell history.
2. Run `secops-cli configure phishing-base-url https://submit.auscert.org.au/api/v1`.
3. Run `secops-cli configure sias-base-url https://sia.auscert.org.au/api/v1`.
4. The malicious URL and MSIN bases already have the defaults above. Change them only if you were told to use a different base, with `secops-cli configure malurl-base-url <URL>` or `secops-cli configure msin-base-url <URL>`.
5. If you use MISP, run `secops-cli configure misp --url https://misp.auscert.org.au --stdin` and type or paste the MISP Authorization key when asked. Use the MISP Authorization key, not the portal API key.
6. Run `secops-cli configure status`. It shows whether each setting is configured, without revealing secrets. Check that the portal API key, phishing base URL and SIA base URL are configured, and that the malicious URL and MSIN bases show the defaults above.

#### The secops GUI Configuration screen (F8)

The F8 screen shows these rows:

| **F8 row** | **What to enter** |
| --- | --- |
| PORTAL KEY | Your AusCert portal API key. Shown as "configured (hidden)" once set |
| MISP URL | `https://misp.auscert.org.au`. There is no default |
| MISP KEY | Your MISP Authorization key. Shown as "configured (hidden)" once set |
| PHISHING URL | `https://submit.auscert.org.au/api/v1` |
| SIA URL | `https://sia.auscert.org.au/api/v1` |
| MALURL | Default: `https://portal.auscert.org.au/api/v1/malurl` |
| MSIN URL | Default: `https://portal.auscert.org.au/api/msins/v1` |
| FILE | The config file path. Read-only |

If a value comes from an environment variable, F8 shows "(from environment variable)" next to it, and you cannot edit that row in the GUI.

**Moving between rows on F8:** use UP and DOWN, or Tab and Shift-Tab. Tab moves the highlight to the next row, and Shift-Tab moves it to the previous row. The selected row is highlighted.

![Figure 5. Configuration (F8) before any secret is set. The rows are PORTAL KEY, MISP URL, MISP KEY, PHISHING URL, SIA URL, MALURL, MSIN URL and FILE (commit 09c6c7).](images/secops-config-default-path.png)

*Figure 5. Configuration (F8) before any secret is set. The rows are PORTAL KEY, MISP URL, MISP KEY, PHISHING URL, SIA URL, MALURL, MSIN URL and FILE (commit 09c6c7). This capture was taken on Linux, so the FILE row shows the Linux default path `/home/box/.config/secops-cli/config.toml`. On macOS the normal config path is `~/Library/Application Support/secops-cli/config.toml`.*

#### Steps: set up the secops GUI on F8

1. Start the GUI with `secops gui`.
2. Press F8 to open Configuration.
3. Use UP and DOWN, or Tab and Shift-Tab, to move the highlight to PORTAL KEY.
4. Press ENTER. The row clears and waits for input. Typed secrets are shown as stars, not as text.
5. Type or paste your portal API key, then press ENTER. The status line shows "Configuration saved."
6. Use DOWN to move to PHISHING URL and press ENTER.
7. Type `https://submit.auscert.org.au/api/v1` and press ENTER.
8. Use DOWN to move to SIA URL and press ENTER.
9. Type `https://sia.auscert.org.au/api/v1` and press ENTER.
10. Check MALURL. It should show `https://portal.auscert.org.au/api/v1/malurl`. Change it only if you were told to use a different base.
11. Check MSIN URL. It should show `https://portal.auscert.org.au/api/msins/v1`. Change it only if you were told to use a different base.
12. If you use MISP, move to MISP URL, press ENTER, type `https://misp.auscert.org.au`, and press ENTER. Then move to MISP KEY, press ENTER, type the MISP Authorization key, and press ENTER. The MISP key is the MISP Authorization key, not the portal API key.
13. Press F2 to open the Dashboard and check the setup state of each service.

Notes:

- To cancel an edit without saving, press ESC. The status line says "Edit cancelled." If you cancel an edit of a secret that was already set, the row goes back to "configured (hidden)". The stored secret is not changed and is not shown.
- A key cannot be saved empty. The GUI shows "secret value must not be empty".
- URL rows must start with `https://`. `http://` is accepted only for loopback addresses (127.0.0.1, ::1 or localhost). Otherwise the GUI shows "GUI requests require https://, except http:// for loopback addresses".
- The GUI does not follow redirects, so a key is not sent on to another host.
- Press R on F8 to reload the settings from the file.

## Using the secops GUI

### Screens and keys

The GUI opens on the Dashboard (F2). The title bar shows the program name and version on the left and the screen name on the right. The status line and key bar are at the bottom.

| **Key** | **Screen** | **What it is for** |
| --- | --- | --- |
| F1 | Help and guides | Help for the current screen, and the offline guide library |
| F2 | Dashboard | Read-only overview of setup and session loads |
| F3 | Malicious URLs | Download, view, filter and export the malicious URL feed |
| F4 | MSINs | Search, page through and open MSIN detail |
| F5 | Sensitive Information Alerts | List, open detail, and change the actioned state |
| F6 | Phishing Takedown | Draft, preview and submit a takedown request |
| F7 | MISP | Read-only threat intel lookup |
| F8 | Configuration | View and change settings. Secrets are masked |
| F9 | Activity log | Local record of actions in this and earlier sessions |

| **Key** | **What it does** |
| --- | --- |
| UP/DOWN, PGUP/PGDN, HOME/END | Move through a list or scroll. On F8, UP and DOWN move the highlighted row |
| LEFT/RIGHT | Change the value of a choice field |
| ENTER | Open detail, run the form, or start editing a setting |
| ESC | Go back one level, cancel an edit, or cancel a running request |
| / | Filter the list on the screen, or search inside an open guide |
| S or R | Run the search or list again (MSIN and SIA). R refreshes |
| N / P | Next and previous MSIN page |
| E then C | Export CSV |
| E then J | Export JSON |
| C | Copy the selected value through the terminal (OSC 52) |
| Q | Quit, when you are not typing in a text field |
| Ctrl+C | Quit |

**Tab and Shift-Tab:** Tab moves to the next field, and Shift-Tab moves back to the previous field. The selected field is highlighted. Where one row holds more than one value, the selected value on that row is also marked with square brackets. For example, on F7, Shift-Tab from VALUE moves back to ID. On F8, Tab and Shift-Tab move the highlighted row. While you are typing in a field, Tab or Shift-Tab ends the typing and moves to the next or previous field.

| **Screen** | **Order that Tab moves through** |
| --- | --- |
| Malicious URLs (F3) | DAYS, FILE TYPE |
| MSINs (F4) | SEVERITY, SEARCH field, SEARCH string, FILTERS include or exclude, FILTERS age, FILTERS sort, FILTERS order, FILTERS size, PAGE |
| SIA (F5) | ISACTIONED, DATES start, DATES end, SORT, PAGE number, PAGE size |
| Phishing (F6) | CLASS, RESPONSE, COMMENT, PRIMARY, RELATED, PAYLOAD |
| MISP (F7) | MODE, ID, VALUE, TYPE/CAT type, TYPE/CAT category, TAGS, LAST, PAGE, LIMIT |
| Configuration (F8) | PORTAL KEY, MISP URL, MISP KEY, PHISHING URL, SIA URL, MALURL, MSIN URL, FILE |

After the last field, Tab goes back to the first field. Shift-Tab from the first field goes to the last field.

To change a field:

- For a choice field, select it and press LEFT or RIGHT. Choice fields are DAYS and FILE TYPE on F3, SEVERITY, the SEARCH field, include or exclude, and order on F4, ISACTIONED and SORT on F5, CLASS and RESPONSE on F6, and MODE on F7.
- For a text or number field, select it and type the value. Typing starts the edit. Press ENTER to finish typing. Press BACKSPACE to delete the last character.

![Figure 6. Malicious URLs (F3) after one Tab. The highlight has moved from DAYS to FILE TYPE (commit 09c6c7).](images/secops-09c6c7-malurl-tab.png)

*Figure 6. Malicious URLs (F3) after one Tab. The highlight has moved from DAYS to FILE TYPE (commit 09c6c7).*


Other ways to start:

```bash
NO_COLOR=1 secops-cli gui
secops-cli gui --plain
secops-cli gui --json
```

- `NO_COLOR=1` uses the same layout without colours.
- `--plain` exits and names the text commands.
- `--json` exits, because the screen is not JSON.

### Moving between screens with ESC

- On a main screen other than the Dashboard, ESC goes back to the screen you came from. If there is no earlier screen, ESC goes back to the Dashboard. The status line says where you went, for example "Back to MALICIOUS URLS."
- If you opened a screen directly with its function key from the Dashboard, ESC returns to the Dashboard. For example, from F5, F4 or F3 opened directly, ESC returns to the Dashboard and the status line says "Back to DASHBOARD."
- On the Dashboard, ESC stays on the Dashboard and the status line says "Dashboard".
- On MSIN detail, ESC goes back to the MSIN list and says "Back to MSIN list." On SIA detail it says "Back to SIA list." On MISP detail it says "Back to MISP."
- In help, ESC goes back: from a guide to the library, from the library to the help, and from the help to the screen you came from.
- While you are editing a field, ESC cancels the edit and says "Edit cancelled."
- While a request is running, the status line starts with "LOADING:" and ends with "(ESC cancels)". ESC cancels the request and says "Request cancelled."
- If you press a function key while a request is running, the screen stays where it is and says "A request is running. ESC cancels it."

Steps: go back with ESC

1. Open a screen, for example press F3.
2. Open another screen, for example press F4.
3. Press ESC. You return to the screen you came from.
4. Press ESC again to go back further, or to the Dashboard if there is no earlier screen.

Steps: cancel a running request

1. Start a load, search or read.
2. While the status line shows "LOADING:" and "(ESC cancels)", press ESC.
3. Check that the status line says "Request cancelled."

![Figure 7. Malicious URLs after ESC returned from MSINs. The status line says "Back to MALICIOUS URLS." (commit 09c6c7).](images/secops-09c6c7-esc-back.png)

*Figure 7. Malicious URLs after ESC returned from MSINs. The status line says "Back to MALICIOUS URLS." (commit 09c6c7).*

![Figure 8. Malicious URLs after ESC cancelled a running load. The status line says "Request cancelled." (commit 09c6c7).](images/secops-09c6c7-request-cancelled.png)

*Figure 8. Malicious URLs after ESC cancelled a running load. The status line says "Request cancelled." (commit 09c6c7).*

### Bottom of the screen

The bottom of every screen has three rows:

1. The status line.
2. The action keys for the current screen. For example, the Dashboard shows "R Refresh" and "Q Quit", and Configuration shows "ENTER Edit", "TAB Field" and "Q Quit".
3. The function keys F1 to F9, on two rows. On every screen except the Dashboard, the second row also shows "ESC Back".

### Dashboard (F2)

The Dashboard is read-only. It does not call the APIs by itself.

- The top rows show the setup state of MALURL, MSIN, SIA, PHISHING and MISP: "configured", "not configured" or "base URL missing". No secret is shown.
- SESSION LOADS shows the result of the last load of each service in this session, with the time. A service that has not been loaded shows "not loaded".
- MSIN SEV shows MSIN counts by severity, with the filter used. SIA OPEN shows how many returned alerts are not actioned, with the filter used.
- A failed load is shown as "failed", with the HTTP status when there is one.

Steps:

1. Press F2.
2. Read the setup state of each service. If a service is not configured, set it up on F8 or with `secops-cli configure`.
3. Press R to reload the setup state. Counts stay from this session.

### Help and guides (F1)

The guides are built into the program and work offline. They do not fetch from the portal. The library has: Malicious URL, MSIN, Sensitive Information Alerts, Phishing Takedown, MISP (read use), Configuration, Exports, Keyboard reference and Known gaps.

Steps:

1. Open the screen you need help with.
2. Press F1. Help for that screen opens.
3. Press ENTER to open the guide library.
4. Use UP and DOWN to choose a guide, then press ENTER to open it.
5. In an open guide, press / to search, type the text, and press ENTER.
6. Press ESC to go back: from a guide to the library, from the library to the help, and from the help to the screen you came from.

![Figure 9. Help (F1) for the Dashboard (commit 09c6c7).](images/secops-09c6c7-help.png)

*Figure 9. Help (F1) for the Dashboard (commit 09c6c7).*

You can also write the guides to files:

```bash
secops-cli docs
secops-cli docs --path-only
secops-cli docs --output ./guides
```

## AusCert bulletins and SLA in qualys-cli

`qualys auscert` downloads the public AusCert bulletin RSS feed, keeps its own SQLite store, compares bulletins with Qualys assets, and reports remediation SLA. The feed is `https://portal.auscert.org.au/rss/bulletins/` and needs no key. Each fetch adds new bulletins and keeps old ones. Nothing deletes old bulletins, so the store grows over time.

A bulletin is stored only if it is still in the feed when a fetch runs. If fetching stops long enough for a bulletin to be published and then drop off the feed before the next fetch, that bulletin is not stored, and a later fetch does not recover it. Stored IDs are the ESB or ASB identifiers from the feed.

```bash
qualys auscert fetch
qualys auscert status
qualys auscert list
qualys auscert show ESB-2099.0001
qualys auscert compare
qualys auscert sla
qualys auscert init-policy
qualys auscert configure --interval 1h
qualys auscert agent
```

| **Subcommand** | **What it does** |
| --- | --- |
| `configure` | Show the fetch schedule, or set it with `--interval` (default 1 hour, from 60 seconds to 7 days) |
| `fetch` | Download the public RSS feed once and store the bulletins |
| `agent` | Fetch now, then again on the configured interval. `--once` fetches once and exits |
| `status` | Bulletin count and freshness |
| `list` | Stored bulletins, newest first. Local store only |
| `show` | One stored bulletin, including its CVEs. Local store only |
| `compare` | Match stored bulletins to Qualys hosts and detections |
| `sla` | Remediation SLA for each matched detection |
| `init-policy` | Write example `sla.toml` and `outside-policy.toml` for you to edit |

![Figure 10. Help for qualys auscert (commit 8ecb29d, qualys 1.4.0).](images/qualys-auscert-help.png)

*Figure 10. Help for qualys auscert (commit 8ecb29d, qualys 1.4.0).*

### Steps: collect and list bulletins

1. Run `qualys auscert fetch`.
2. Run `qualys auscert status` to see the count and freshness.
3. Run `qualys auscert list` to list stored bulletins, newest first. The list shows bulletin ID, published date, title, CVSS and CVE count.
4. Run `qualys auscert show` with a bulletin ID to see one bulletin. An unknown ID is an error.

`list` and `show` read the local store only. They do not fetch the feed and they do not call Qualys.

### Steps: keep the store up to date

1. Run `qualys auscert configure` to see the current fetch interval.
2. To change it, run `qualys auscert configure --interval` with a value such as `30m` or `1h`. The value must be at least 60 seconds and at most 7 days.
3. Run `qualys auscert agent` to fetch now and then again on the interval. It runs in the foreground.
4. To fetch once on a schedule of your own, run `qualys auscert agent --once`. On macOS, a launchd agent can run `qualys auscert agent`. The tool does not install that agent.

### Steps: compare bulletins with Qualys

1. Make sure Qualys credentials are set up with `qualys configure`.
2. Run `qualys auscert compare`, or add `--bulletin` with one or more bulletin IDs.
3. Add `--tag` to limit the Qualys hosts by asset tag.
4. Add `--refresh` to look the selected CVEs up again instead of using the cache.
5. Add `--export csv` or `--export json` to write the table to a new file.

Each CVE is resolved to QIDs in the Qualys Knowledge Base, and the hosts with those QIDs are looked up with status New, Active, Re-Opened and Fixed. A bulletin matches a Qualys detection when the detection QID is one of those QIDs and the CVEs overlap. CVE to QID results are cached by CVE until you refresh. Host lists are looked up fresh every time.

If the store is stale, `status`, `compare` and `sla` fetch once first and say so. The store is stale if it has never been fetched successfully, or if the last successful fetch is older than the configured interval. If that fetch fails, the command exits 1 and does not present stale data as current. `--no-fetch` skips the fetch and fails if the data is not current.

### Steps: report SLA

1. Run `qualys auscert init-policy`.
2. Edit `sla.toml` and set the SLA days. SLA days are not built in.

| **Key** | **Used for** |
| --- | --- |
| `severity_5_outside_policy_days` | Severity 5 findings that are not patchable, and patchable severity 5 findings listed in `outside-policy.toml` |
| `severity_5_patchable_days` | Patchable severity 5 findings not on the outside-policy list |
| `severity_4_days` | Severity 4 |
| `severity_3_days` | Severity 3 |

3. List QIDs or CVEs in `outside-policy.toml` for patchable severity 5 findings outside the patching policy.
4. Run `qualys auscert sla`. Add `--bulletin`, `--tag`, `--as-of` or `--export csv` as needed.

The clock starts at the Qualys first found date for that QID on that asset. It ends at the last fixed date, or at now (or `--as-of`) for open findings. If the elapsed whole days are less than or equal to the SLA days, the verdict is `within SLA`. If there are more days, the verdict is `breached`. Severity 1 and 2 show `No SLA set`. If a needed day count is missing, the verdict is `SLA days not configured`.

### AusCert screen in qualys gui (F3)

`qualys gui` is a full-screen terminal screen. The AusCert screen reads the same local bulletin store as `qualys auscert list`, including `QUALYS_AUSCERT_HOME`. It does not fetch the RSS feed, and it does not call Qualys until you press ENTER on a bulletin. The GUI has no SLA report. Use `qualys auscert sla` on the command line for SLA.

```bash
qualys gui
```

![Figure 11. The qualys gui AusCert screen, opened with F3, with no local bulletin store yet (commit 8ecb29d, qualys 1.4.0).](images/qualys-gui-auscert.png)

*Figure 11. The qualys gui AusCert screen, opened with F3, with no local bulletin store yet (commit 8ecb29d, qualys 1.4.0).*

#### Steps: look up a bulletin in qualys gui

1. If the store is empty, run `qualys auscert fetch` first.
2. Run `qualys gui`.
3. Press F3 to open the AusCert screen.
4. If the store is missing or empty, the status line says to run `qualys auscert fetch`. Leave the GUI, run that command, and start again.
5. Browse the bulletins, newest first. Type to filter by bulletin ID, title or CVE.
6. Choose a bulletin and press ENTER. Its CVEs are looked up in the Knowledge Base, one request per CVE. Cached CVEs are reused, and the status line says when those results were saved. A CVE with no match is shown as a note.
7. On the QID list, press R to look that bulletin's CVEs up again and replace the cache.
8. Choose a QID and press ENTER to list hosts with status New, Active or Re-Opened. Fixed is not included.
9. On the host screen, press R to look that QID up again.
10. Press ESC to go back one level: hosts to QIDs, QIDs to the bulletin list, bulletin list to search. ESC also cancels a running lookup.

Host lists stay in memory only while the GUI is running. On the bulletin list, typed letters including Q go into the filter, so press ESC to leave that list before you press Q to quit.

## Malicious URL feed in secops-cli

Downloads the combination feed `GET /combo-{days}-{fileType}`. Days can be 1 or 7. File type can be txt, stix or xml. The documented limit is 10 requests per minute and 1000 requests per day per key.

### Steps: download the feed from the command line

```bash
secops-cli malurl --days 1 --file-type txt
secops-cli malurl --days 7 --file-type stix --output combo-7-stix.json
secops-cli malurl --days 7 --file-type xml --output combo-7.xml
```

1. Check that the portal API key is set with `secops-cli configure status`.
2. Choose the days (`--days 1` or `--days 7`) and the file type (`--file-type txt`, `stix` or `xml`). The defaults are 1 day and txt.
3. Run the command. The feed is written unchanged to the screen, or to the file named with `--output`.

### Steps: download the feed in the GUI (F3)

1. Press F3.
2. If the screen says "Malicious URL is not configured. Open F8.", set the portal API key on F8.
3. On DAYS, press LEFT or RIGHT to choose 1 or 7. DAYS is the selected field when the screen opens.
4. Press Tab to move to FILE TYPE, then press LEFT or RIGHT to choose txt, stix or xml. Shift-Tab moves back to DAYS.
5. Press ENTER to load the feed. The fetch time is shown in FETCHED.
6. To filter the list without calling the API again, press /, type the text, and press ENTER.
7. Use PGUP, PGDN, HOME and END to move through the list. Press C to copy the selected row.
8. To export, press E, then C or J. For a txt feed, C writes CSV and J writes JSON. For a stix or xml feed, C writes the feed as returned, and J writes it as JSON.
9. Press R to download the feed again. A repeat view of the same days and file type otherwise uses the copy kept in memory for this session.

The GUI blocks a request when its local limit is reached. On HTTP 429 it shows the rate limit error, and Retry-After if the response has it. It does not retry by itself.

![Figure 12. Malicious URLs (F3) before a feed is loaded, with no portal API key set (commit 09c6c7).](images/secops-09c6c7-malurl.png)

*Figure 12. Malicious URLs (F3) before a feed is loaded, with no portal API key set (commit 09c6c7).*

**Done:** the feed for the chosen days and file type is shown or saved, and any export file path is noted.

## MSIN in secops-cli

MSIN means Member Security Incident Notifications. The tool searches `GET /search` and opens detail with `GET /get?msin_id=`. The documented limit is 30 requests per minute and 1000 requests per day per key.

If you do not choose a severity, the request uses the documented default set low, medium, high and critical. That default leaves out info. The list is ordered so critical and high are easy to reach. Lower severities stay visible unless you filter them. The MSIN id must be 20 to 22 characters, using only letters, digits, dashes and underscores.

The MSIN parameter table documents `sort_by` with default `age`. The curl example in the same guide uses `sort=time.source`. The tool sends `sort_by`, following the parameter table.

### Steps: search and open MSINs from the command line

```bash
secops-cli msin search
secops-cli msin search --severity high --severity critical --age-filter 7
secops-cli msin search --search-field ip --search-string 192.0.2.10 --csv
secops-cli --json msin search --page 2 --page-size 20
secops-cli msin get --msin-id abcdEFGH1234_-xyz7890
```

1. Check that the portal API key is set with `secops-cli configure status`.
2. Run `secops-cli msin search`. Add options as needed: `--severity` (repeat for more than one), `--include-exclude`, `--search-field`, `--search-string`, `--age-filter` (at least 1, default 2), `--order` (asc or desc), `--page` and `--page-size` (1 to 100).
3. Add `--csv` to write the list as CSV, or put `--json` before `msin` to print JSON.
4. Read the page, total pages and total count in the result.
5. Copy the id of an MSIN you want to inspect, and run `secops-cli msin get --msin-id` with that id.

### Steps: search and open MSINs in the GUI (F4)

1. Press F4.
2. If the screen says "MSIN is not configured. Open F8.", set the portal API key on F8.
3. On SEVERITY, press LEFT or RIGHT to switch between the default set (low, medium, high, critical) and all five levels including info. SEVERITY is the selected field when the screen opens.
4. To change another search value, press Tab to move to it. Tab moves in this order: SEVERITY, the SEARCH field, the SEARCH string, include or exclude, age, sort, order, size, then PAGE. The selected field is highlighted, and the selected value inside SEARCH or FILTERS is marked with square brackets. Use LEFT or RIGHT for the SEARCH field, include or exclude, and order. Type the search string, age, page or size, then press ENTER to finish typing. Shift-Tab moves back.
5. Press S to search. The screen shows the page, total pages and total count.
6. Press N for the next page or P for the previous page.
7. Use UP and DOWN to choose a row, then press ENTER to open its detail. An absent field shows "not provided".
8. Press C to copy the selected MSIN id.
9. To export, press E, then C for CSV or J for JSON. The export is labelled with the pages exported.
10. On the detail screen, press ESC to go back to the list.

![Figure 13. MSINs (F4) before a search, with no portal API key set (commit 09c6c7).](images/secops-09c6c7-msin.png)

*Figure 13. MSINs (F4) before a search, with no portal API key set (commit 09c6c7).*

A page size outside 1 to 100 is reported on the FILTERS line, because that line shows the page size. At 80 columns the message is on the line under FILTERS. On a wider terminal the same message can sit on the FILTERS line itself, after the value. In both cases the value stays visible. The message is "invalid input: page_size must be between 1 and 100".

![Figure 14. MSIN page-size error at 80 columns. FILTERS still shows size [0], with the selected size marked by square brackets. The message is on the next line, and the status line repeats it (commit 09c6c7).](images/secops-09c6c7-msin-page-size-error-80.png)

*Figure 14. MSIN page-size error at 80 columns. FILTERS still shows size [0], with the selected size marked by square brackets. The message is on the next line, and the status line repeats it (commit 09c6c7).*

**Done:** the search result is shown with its page and total count, any MSIN that needs action has been opened in detail, and any export is saved.

## Sensitive Information Alerts in secops-cli

Lists alerts with `GET /sias`, opens one with `GET /sias/{alertId}`, and can change the actioned state with `POST /sias/{alertId}` or `POST /sias`. Changing the actioned state is a write. SIA needs the SIA base URL `https://sia.auscert.org.au/api/v1` and the portal API key.

### Steps: list and open alerts from the command line

```bash
secops-cli sia list
secops-cli sia list --is-actioned false --start-date 2026-01-01 --end-date 2026-01-31
secops-cli sia list --sort=-dateSent --csv
secops-cli sia get 546af863-1a22-4a68-a0ee-f96b05c776bf
```

1. Check that the SIA base URL and portal API key are set with `secops-cli configure status`.
2. Run `secops-cli sia list`. Add options as needed: `--is-actioned true` or `false`, `--start-date` and `--end-date` (YYYY-MM-DD), `--sort` (dateSent, -dateSent, actionedDate or -actionedDate), `--page` and `--page-size` (at most 100).
3. Add `--csv` to write the list as CSV.
4. Run `secops-cli sia get` with an alert id to see one alert, including credText.

### Steps: change the actioned state from the command line

```bash
secops-cli sia action 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned true
secops-cli sia action 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned false --yes
secops-cli sia action-bulk --id 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned true --yes
secops-cli sia action-bulk --payload sia-bulk.example.json --yes
```

1. Run `secops-cli sia action` with the alert id and `--actioned true` or `--actioned false`.
2. For several alerts, run `secops-cli sia action-bulk` with `--id` repeated and one `--actioned` value, or with `--payload` and a JSON file.
3. Read the confirmation prompt and confirm. Without a terminal, the write is refused unless `--yes` is present.
4. Read the result. HTTP 204 is success. HTTP 207 is partial success, and any `missing_or_unauthorised_ids` are reported.

When you pass `--id` and `--actioned`, the tool sends objects with `id` and `actioned`. The SIA guide describes each array item as an object with an alert id and the desired actioned status, but does not expand the property names. If your portal documentation uses different names, pass the exact body with `--payload`.

### Steps: list and open alerts in the GUI (F5)

1. Press F5.
2. If the screen says the SIA base URL is missing, set SIA URL on F8 to `https://sia.auscert.org.au/api/v1`. If it says the portal API key is missing, set PORTAL KEY on F8. The exact messages are listed in Setup messages for phishing and SIA. The panel shows the message in full, including `https://sia.auscert.org.au/api/v1` and PORTAL KEY. At 80 columns, the bottom status line can clip that URL, but the panel still shows it in full.
3. On ISACTIONED, press LEFT or RIGHT to change between any, false and true. ISACTIONED is the selected field when the screen opens.
4. To change the dates, sort, page or page size, press Tab to move to that field. Tab moves in this order: ISACTIONED, the start date, the end date, SORT, the page number, then the page size. The selected field is highlighted, and the selected date or page value is marked with square brackets. Press LEFT or RIGHT on SORT. Type a date as YYYY-MM-DD, or type the page number or size, then press ENTER to finish typing.
5. Press S to load the list.
6. Use UP and DOWN to choose an alert, then press ENTER to open its detail. The detail shows id, dateSent, ticketNumber, actioned, actionedDate, memberMatches, files and credText. credText is shown only on the detail screen.
7. Press ESC to go back to the list.

![Figure 15. SIA (F5) when the SIA base URL and the portal API key are both missing (commit 09c6c7).](images/secops-09c6c7-sia-missing.png)

*Figure 15. SIA (F5) when the SIA base URL and the portal API key are both missing (commit 09c6c7).*

### Steps: mark one alert actioned or not actioned in the GUI

1. Choose the alert in the list, or open its detail.
2. Press A to mark it actioned, or U to mark it not actioned.
3. Read the confirmation. It shows the service, the alert id and the exact request body. The default choice is No.
4. To confirm, press Y, or move to Yes with LEFT or RIGHT and press ENTER. To cancel, press N or ESC, or press ENTER while No is selected.
5. Wait for the result. HTTP 204 is success. The alert is then reloaded from the server.

### Steps: change several alerts at once in the GUI

1. Load the list you want to change.
2. Press B. The GUI builds a bulk body that marks every alert shown in the list as actioned, using the fields `id` and `actioned`. B does not mark alerts as not actioned. To set alerts as not actioned in bulk, use J with a raw JSON body. The guide does not expand the bulk object fields, and the confirmation says so.
3. Or press J to paste a raw JSON bulk body, then press ENTER.
4. Read the confirmation and confirm or cancel as above.
5. HTTP 204 is success. HTTP 207 is partial success. The SIA panel then shows "HTTP 207 partial success." and "missing_or_unauthorised_ids:", followed by each missing id in full. The change is not described as complete.

To export, press E, then C or J. The GUI asks whether to include credText. The default is No. Press Y only if the export should contain the sensitive alert text.

**Done:** the alerts have been reviewed, each alert that was dealt with is marked actioned and shows that state after reload, and any export is saved without credText unless it was needed.

## Phishing takedown in secops-cli

Submits `POST /submit`. This is a write. A successful submission returns HTTP 202 with a ticket id. Phishing needs the phishing base URL `https://submit.auscert.org.au/api/v1` and the portal API key.

The portal guide page shows `urls.primary` and `urls.related` as objects and does not expand their fields. On this build, `urls.related`, when sent, must be a list. A related value sent as an object was rejected by the live service with HTTP 400, "Input should be a valid list". The Phishing Takedown OpenAPI specification gives these fields:

| **Object** | **Field** | **Meaning in the specification** |
| --- | --- | --- |
| primary | url | The phishing URL. Required |
| primary | images | Optional list of base64 PNG or JPG images, up to 5, each no more than 2 MB |
| primary | type | Optional: Url Shortner, Cname or Redirection (spelling as in the specification) |
| primary | urlscan | Optional urlscan.io link, starting with https://urlscan.io |
| related | url | Related URL to analyse |
| related | image | Optional base64 PNG or JPG image, no more than 2 MB |
| related | type | Optional: Url Shortner, Cname or Redirection |

The specification marks `primary` as an array in one place and defines it as an object. Its examples use objects. Check the body before you confirm.

### Steps: submit a takedown from the command line

```bash
secops-cli phishing submit --payload takedown.example.json
secops-cli phishing submit --classification "Phishing Email" --primary-json primary.example.json --related-json related.example.json --comment "Seen in mail to analysts" --yes
```

1. Check that the phishing base URL and portal API key are set with `secops-cli configure status`.
2. Prepare the request body as a JSON file, or prepare JSON files for `urls.primary` and `urls.related`.
3. Run `secops-cli phishing submit` with `--payload`, or with `--classification` (Phishing Email, Phishing Text, Malware or New Domain) and `--primary-json`. `--related-json` is optional. When you use it, it must be a JSON list. A payload file must include `urls.primary`. It may leave out `urls.related`. Add `--response-required` and `--comment` if needed.
4. Read the confirmation prompt and confirm. Without a terminal, the write is refused unless `--yes` is present.
5. Read the result. On success, HTTP 202 returns a message and the ticket, printed as `ticketId`. If a response has `id` and no `ticketId`, the command prints `id`. Record the ticket id.

### Setup messages for phishing and SIA

Phishing and SIA each need a base URL and the portal API key. The screen names what is missing.

| **Screen** | **What is missing** | **Message** |
| --- | --- | --- |
| Phishing (F6) | Phishing base URL and portal API key | "Phishing base URL is missing. Set PHISHING URL on F8 to https://submit.auscert.org.au/api/v1. The portal API key is also missing. Set it on F8 as PORTAL KEY." |
| Phishing (F6) | Phishing base URL only | "Phishing base URL is missing. Set PHISHING URL on F8 to https://submit.auscert.org.au/api/v1." |
| Phishing (F6) | Portal API key only | "The portal API key is missing. Set it on F8 as PORTAL KEY." |
| SIA (F5) | SIA base URL and portal API key | "SIA base URL is missing. Set SIA URL on F8 to https://sia.auscert.org.au/api/v1. The portal API key is also missing. Set it on F8 as PORTAL KEY." |
| SIA (F5) | SIA base URL only | "SIA base URL is missing. Set SIA URL on F8 to https://sia.auscert.org.au/api/v1." |
| SIA (F5) | Portal API key only | "The portal API key is missing. Set it on F8 as PORTAL KEY." |

![Figure 16. Phishing (F6) when the phishing base URL and the portal API key are both missing (commit 09c6c7).](images/secops-09c6c7-phishing-missing.png)

*Figure 16. Phishing (F6) when the phishing base URL and the portal API key are both missing (commit 09c6c7).*

![Figure 17. Phishing (F6) when the phishing base URL is set and the portal API key is missing (commit 09c6c7).](images/secops-09c6c7-phishing-key-missing.png)

*Figure 17. Phishing (F6) when the phishing base URL is set and the portal API key is missing (commit 09c6c7).*

### Steps: submit a takedown in the GUI (F6)

Form fields: CLASS, RESPONSE, COMMENT, PRIMARY, RELATED, PAYLOAD.

- CLASS: Phishing Email, Phishing Text, Malware or New Domain.
- RESPONSE: responseRequired, true or false. The documented default is false.
- PRIMARY: the `urls.primary` value, entered as JSON. It starts as `{}`.
- RELATED: the `urls.related` value, entered as JSON. It starts as `[]`. When RELATED is sent, it must be a JSON list. A value that is not a list is rejected beside RELATED before any request, with "urls.related must be a list".
- PAYLOAD: a path to a JSON file with the full request body.

1. Press F6.
2. Check for a setup message. If needed, set PHISHING URL and PORTAL KEY on F8.
3. On CLASS, press LEFT or RIGHT to choose the classification. CLASS is the selected field when the screen opens.
4. Press Tab to move to RESPONSE, COMMENT, PRIMARY or RELATED. The selected field is highlighted. On RESPONSE, press LEFT or RIGHT to change true or false. On COMMENT, PRIMARY or RELATED, type the value, then press ENTER to finish typing. RELATED must be a JSON list, for example `[]` or a list of related URL objects. You can also press L, type the path of a JSON file with the full request body, and press ENTER. The file must be a regular file. You can also build and submit the request from the command line.
5. Press ENTER to preview. The confirmation shows the service, the classification and the exact request body. The default choice is No.
6. Check the body carefully. A submission goes to AusCert.
7. To confirm, press Y, or move to Yes and press ENTER. To cancel, press N or ESC.
8. Read the result. On success, the screen shows HTTP 202, the message and the ticket, for example "HTTP 202 Submission Accepted ticket" followed by the ticket number. The ticket is read from `ticketId` in the response. The activity log records the ticket. On 400, 401, 500 or 503, the failure is shown and the draft is kept.

A submission is not retried automatically. If the result is unknown, for example after a timeout, the screen says the outcome is unknown and to check with AusCert before submitting again. The local list of submissions is a local record, not an AusCert status. There is no documented endpoint to check a takedown.

**Done:** the submission returned HTTP 202, and the ticket id is recorded.

## MISP in secops-cli

Read-only. The command line reads the version, events, one event and one attribute. The GUI adds attribute search and event search. A search POST is still a read. No MISP write, publish, tag, sighting or admin action is available. Set the MISP URL to `https://misp.auscert.org.au` and use the MISP Authorization key, not the portal API key. The event list uses `POST /events/restSearch` with page 1 and a limit of 50. It does not download `GET /events`.

### Steps: read MISP from the command line

```bash
secops-cli misp version
secops-cli misp events
secops-cli misp event 12345
secops-cli misp attribute 12345
```

1. Check that the MISP URL and MISP key are set with `secops-cli configure status`.
2. Run `secops-cli misp version` to check that the configured MISP answers.
3. Run `secops-cli misp events` to list events. It requests page 1 with a limit of 50 and prints a line such as `events: 50 (page 1, limit 50)`.
4. Run `secops-cli misp event` or `secops-cli misp attribute` with a numeric id or UUID to open one item.
5. Add `--json` before `misp` to print JSON.

### Steps: read MISP in the GUI (F7)

Modes: version, events, event, attribute, attribute search and event search.

1. Press F7.
2. If the screen says "MISP URL is not configured. An AusCert MISP hostname is not assumed.", set MISP URL and MISP KEY on F8.
3. On MODE, press LEFT or RIGHT to choose the mode. MODE is the selected field when the screen opens.
4. Press Tab to move to ID, VALUE or the search fields (TYPE/CAT type, TYPE/CAT category, TAGS, LAST, PAGE, LIMIT), type the value, and press ENTER to finish typing. The selected field is highlighted. Shift-Tab moves back, for example from VALUE to ID. The command line does not have the search modes, so use the GUI for attribute search and event search.
5. Press ENTER to run the read.
6. Use UP and DOWN to choose a row. Press C to copy the selected value.
7. To export, press E, then C or J.
8. Press R to run the read again.

![Figure 18. MISP (F7) with no MISP URL set (commit 09c6c7).](images/secops-09c6c7-misp.png)

*Figure 18. MISP (F7) with no MISP URL set (commit 09c6c7).*

**Done:** the MISP version or the requested events or attributes are shown, and any export is saved.

## GUI walkthroughs, step by step with recorded data

This section shows how to use the secops GUI with real data, one key press at a time. Each step says which key to press, which field is selected, what to type, and what the screen shows afterwards.

**Which build the screenshots come from.** Most screenshots in this section were captured on 26 December 2026 (Melbourne time) from the released program v1.0.0, run as `secops gui` on Linux, against the live AusCert services. The title bar of these screens shows `SECOPS-CLI v1.0`. The screens that show the result of a write, the accepted phishing submission and the SIA alert marked actioned, come from the recorded live test on `gui-auscert` at `09c6c7` on 25 December 2026, and their title bar shows `SECOPS-CLI v0.1`. Those writes were not repeated for this draft. The release commit `bff9b47` differs from `09c6c7` only in the version number (`1.0.0` instead of `0.1.0`) and in the release workflow, so the screens behave the same apart from the version in the title bar.

**Live data changes.** The live feeds change over time. On 25 December 2026 the malicious URL feed for 1 day showed 13 entries and the MSIN search showed total 3. On 26 December 2026 the same requests showed 6 entries and total 2. Your screen will show the data that is current when you run it.

**Test setup used for the captures.** The captures used a separate config file, set with `SECOPS_CONFIG`, so the FILE row on F8 shows `/workspace/auscert-walkthrough/cfg/config.toml`. Your FILE row shows your own config path. No key value is shown on any screen.

**Before you start:** install v1.0.0 (see Installation) and set up the portal API key, the phishing and SIA base URLs, and the MISP URL and MISP Authorization key (see Setup and configuration).

### Walkthrough: open the GUI and check the Dashboard

1. In a terminal, run `secops gui`. The Dashboard opens. The title bar shows `SECOPS-CLI v1.0` on the left and `DASHBOARD` on the right.
2. Read the top block. In the capture, MALURL, MSIN, SIA, PHISHING and MISP each show `configured`.
3. Read SESSION LOADS. Before anything is loaded, each row shows `not loaded`.
4. Read the bottom. The status line says "Q quits. ESC goes back from other screens." The next row shows "R Refresh  Q Quit", and the last two rows list F1 to F9.

![Figure 20. The released v1.0.0 Dashboard when the GUI opens, with every service configured and nothing loaded yet (v1.0.0).](images/secops-v1-dash.png)

*Figure 20. The released v1.0.0 Dashboard when the GUI opens, with every service configured and nothing loaded yet (v1.0.0).*

### Walkthrough: check and edit settings on Configuration (F8)

1. Press F8. Configuration opens. In the capture the rows show: PORTAL KEY `configured (hidden)`, MISP URL `https://misp.auscert.org.au`, MISP KEY `configured (hidden)`, PHISHING URL `https://submit.auscert.org.au/api/v1`, SIA URL `https://sia.auscert.org.au/api/v1`, MALURL `https://portal.auscert.org.au/api/v1/malurl`, MSIN URL `https://portal.auscert.org.au/api/msins/v1`, and FILE with the config file path. The keys are never shown.
2. PORTAL KEY is the selected row when the screen opens. The bottom shows "ENTER Edit  TAB Field  Q Quit".

![Figure 21. Configuration (F8) on v1.0.0 with all settings in place. Secrets show as "configured (hidden)" (v1.0.0).](images/secops-v1-f8.png)

*Figure 21. Configuration (F8) on v1.0.0 with all settings in place. Secrets show as "configured (hidden)" (v1.0.0).*

3. Press DOWN once. The next ENTER edits MISP URL, but in this capture the highlight stayed on the PORTAL KEY row after DOWN. The highlight moving to MISP URL was not visible in the capture.

![Figure 22. Configuration (F8) after DOWN. The highlight is still on PORTAL KEY in this capture (v1.0.0).](images/secops-v1-f8-down.png)

*Figure 22. Configuration (F8) after DOWN. The highlight is still on PORTAL KEY in this capture (v1.0.0).*

4. Press ENTER to edit MISP URL. The MISP URL row clears and waits for input. In this capture the highlight is still drawn on PORTAL KEY while MISP URL is the row being edited. The status line says "Type the new value. Secrets are not echoed. ENTER saves." and the key row shows "ENTER Done  ESC Cancel edit".
5. To keep the current value, press ESC instead of typing. In the capture, ESC was pressed. The MISP URL went back to `https://misp.auscert.org.au` and the status line said "Edit cancelled."
6. To change a value, type the new value and press ENTER. The status line then shows "Configuration saved." This save was not repeated for the captures in this section, so that the test settings stayed as they were.

![Figure 23. Configuration (F8) after ENTER on MISP URL. The row is cleared and waits for the new value (v1.0.0).](images/secops-v1-f8-edit.png)

*Figure 23. Configuration (F8) after ENTER on MISP URL. The row is cleared and waits for the new value (v1.0.0).*

![Figure 24. Configuration (F8) after ESC cancelled the edit. MISP URL is unchanged and the status line says "Edit cancelled." (v1.0.0).](images/secops-v1-f8-cancel.png)

*Figure 24. Configuration (F8) after ESC cancelled the edit. MISP URL is unchanged and the status line says "Edit cancelled." (v1.0.0).*

7. Press Tab to move down the rows, or Shift-Tab to move up. The order is PORTAL KEY, MISP URL, MISP KEY, PHISHING URL, SIA URL, MALURL, MSIN URL, FILE.
8. To set a key, select PORTAL KEY or MISP KEY, press ENTER, type or paste the key, and press ENTER. The typed key is not shown as text. MISP KEY takes the MISP Authorization key, not the portal API key.
9. Press F2 to return to the Dashboard.

### Walkthrough: download, filter and export the malicious URL feed (F3)

1. Press F3. MALICIOUS URLS opens. The panel says "No feed has been loaded." DAYS shows `1` and is the selected field. FILE TYPE shows `txt`. FETCHED shows `not loaded`. FILTER shows `(none)`. URLS shows `(0)`. The key row shows "ENTER Load  TAB Field  / Filter  E Export  C Copy  Q Quit".

![Figure 25. Malicious URLs (F3) before the feed is loaded, with the settings configured (v1.0.0).](images/secops-v1-f3-open.png)

*Figure 25. Malicious URLs (F3) before the feed is loaded, with the settings configured (v1.0.0).*

2. To change the file type, press Tab to move to FILE TYPE, then press LEFT or RIGHT. Press Shift-Tab to go back to DAYS. To change the days, press LEFT or RIGHT on DAYS to choose 1 or 7. The capture kept DAYS `1` and FILE TYPE `txt`.
3. Press ENTER to load the feed. While it loads, the status line shows "LOADING: Loading malicious URL feed...  (ESC cancels)".
4. When the load finishes, FETCHED shows the fetch time and URLS shows the count. In the capture, FETCHED showed `2026-12-25 21:46:40 UTC`, URLS showed `(6)`, and the status line said "Loaded 6 entries at 2026-12-25 21:46:40 UTC". The first row, `https://sbmy849392.sbs/`, is marked with ►.

![Figure 26. Malicious URLs (F3) after ENTER loaded the live 1 day txt feed: 6 entries (v1.0.0).](images/secops-v1-f3-loaded.png)

*Figure 26. Malicious URLs (F3) after ENTER loaded the live 1 day txt feed: 6 entries (v1.0.0).*

5. Press DOWN to move the ► marker to the next row. In the capture it moved to `https://servinsight.sbs/super/`.

![Figure 27. Malicious URLs (F3) after DOWN. The second row is selected (v1.0.0).](images/secops-v1-f3-down.png)

*Figure 27. Malicious URLs (F3) after DOWN. The second row is selected (v1.0.0).*

6. Press / to filter. The title bar changes to FILTER, the status line says "Local filter. This does not call the API." and the key row shows "ENTER Apply  ESC Cancel".

![Figure 28. The local filter prompt on Malicious URLs, opened with / (v1.0.0).](images/secops-v1-f3-filter.png)

*Figure 28. The local filter prompt on Malicious URLs, opened with / (v1.0.0).*

7. Type the filter text. In the capture, `ipfs` was typed. The list narrows as you type. FILTER showed `ipfs` and URLS showed `(1)`, with the row `https://ipfs.io/ipfs/bafybeifqk7zcjax7aijpxhvrdd4dijgeisadbai5atnknfgwnr6imnh7lm`.
8. Press ENTER to apply the filter. The title bar goes back to MALICIOUS URLS and the status line says "Filter: ipfs".

![Figure 29. Malicious URLs (F3) with the filter "ipfs" applied. One row remains (v1.0.0).](images/secops-v1-f3-filtered.png)

*Figure 29. Malicious URLs (F3) with the filter "ipfs" applied. One row remains (v1.0.0).*

9. Press E to export. The title bar changes to EXPORT, the status line says "Export: C writes CSV, J writes JSON, ESC cancels" and the key row shows "C CSV  J JSON  ESC Cancel".

![Figure 30. The export prompt on Malicious URLs, opened with E (v1.0.0).](images/secops-v1-f3-export-prompt.png)

*Figure 30. The export prompt on Malicious URLs, opened with E (v1.0.0).*

10. Press C to write CSV. In the capture the status line said "Exported to /workspace/auscert-walkthrough/malurl.csv". The file is written to the folder the GUI was started from. The exported file held the header `url` and the one filtered row. Press ESC at the export prompt to cancel instead. The status line then says "Export cancelled."

![Figure 31. Malicious URLs (F3) after E then C. The status line shows the export file path (v1.0.0).](images/secops-v1-f3-exported.png)

*Figure 31. Malicious URLs (F3) after E then C. The status line shows the export file path (v1.0.0).*

### Walkthrough: search and open MSINs (F4)

1. Press F4. MSINS opens. The panel says "No MSIN search has been run. Press S to search." SEVERITY shows `low,medium,high,critical` and is the selected field. SEARCH shows `any (empty)`. FILTERS shows `include  age 2  age desc  size 20`. PAGE shows `1 of 0  total 0`. The key row shows "S Search  TAB Field  N/P Page  ENTER Detail  E Export  Q Quit".

![Figure 32. MSINs (F4) before a search, with the settings configured (v1.0.0).](images/secops-v1-f4-open.png)

*Figure 32. MSINs (F4) before a search, with the settings configured (v1.0.0).*

2. Leave the default filters, or press Tab to move to another search field and change it (see Steps: search and open MSINs in the GUI (F4)).
3. Press S to search. While it runs, the status line shows "LOADING: Searching MSINs...  (ESC cancels)".
4. When the search finishes, the results are listed. In the capture, PAGE showed `1 of 1  total 2`, MSINS showed `(2)`, and the status line said "Page 1 of 1  total 2". The rows were:
   - `low  _loOrKIBzO-XswEJhR3N  101warehousing.com.au  20.92.61.88`, marked with ►
   - `low  aFkFrKIBzO-XswEJtD_v  silklogistics.com.au  103.136.255.130`

![Figure 33. MSINs (F4) after S ran the live search: page 1 of 1, total 2 (v1.0.0).](images/secops-v1-f4-results.png)

*Figure 33. MSINs (F4) after S ran the live search: page 1 of 1, total 2 (v1.0.0).*

5. Press DOWN to move the ► marker to the next row. In the capture it moved to `aFkFrKIBzO-XswEJtD_v`.

![Figure 34. MSINs (F4) after DOWN. The second MSIN is selected (v1.0.0).](images/secops-v1-f4-down.png)

*Figure 34. MSINs (F4) after DOWN. The second MSIN is selected (v1.0.0).*

6. Press ENTER to open the detail. While it loads, the status line shows "LOADING: Loading MSIN detail...  (ESC cancels)".

![Figure 35. MSINs (F4) after ENTER on the selected row. The status line shows the detail loading (v1.0.0).](images/secops-v1-f4-loading.png)

*Figure 35. MSINs (F4) after ENTER on the selected row. The status line shows the detail loading (v1.0.0).*

7. MSIN DETAIL opens. The status line shows the MSIN id, in the capture `MSIN aFkFrKIBzO-XswEJtD_v`. **In the v1.0.0 capture, every field on this screen showed `not provided`,** including ID, SEVERITY, ENDPOINT_HOSTNAME and ENDPOINT_IP, although the list row showed the host name and IP. A command line check of the same MSIN, `secops --json msin get --msin-id aFkFrKIBzO-XswEJtD_v`, returned the detail as a JSON list with the values filled in, for example severity `low`, endpoint host name `silklogistics.com.au` and endpoint IP `103.136.255.130`. Until this is fixed, use the command line to read MSIN detail. Press DOWN to scroll the detail.

![Figure 36. MSIN DETAIL for aFkFrKIBzO-XswEJtD_v on v1.0.0. Every field shows "not provided" (v1.0.0).](images/secops-v1-f4-detail.png)

*Figure 36. MSIN DETAIL for aFkFrKIBzO-XswEJtD_v on v1.0.0. Every field shows "not provided" (v1.0.0).*

8. Press ESC to go back to the list. The status line says "Back to MSIN list."

![Figure 37. MSINs (F4) after ESC returned from the detail. The status line says "Back to MSIN list." (v1.0.0).](images/secops-v1-f4-back.png)

*Figure 37. MSINs (F4) after ESC returned from the detail. The status line says "Back to MSIN list." (v1.0.0).*

9. Press N for the next page or P for the previous page. In the capture there was only one page, and pressing N left the list on page 1 of 1.

### Walkthrough: list and open Sensitive Information Alerts (F5)

1. Press F5. SIA opens. The panel says "No SIA list has been loaded." ISACTIONED shows `any` and is the selected field. SORT shows `(default)`. PAGE shows `1  size 10`. The key row shows "S List  TAB Field  A/U Actioned  B Bulk  ENTER Detail  Q Quit".

![Figure 38. SIA (F5) before the list is loaded, with the settings configured (v1.0.0).](images/secops-v1-f5-open.png)

*Figure 38. SIA (F5) before the list is loaded, with the settings configured (v1.0.0).*

2. Press S to load the list. While it loads, the status line shows "LOADING: Loading Sensitive Information Alerts...  (ESC cancels)".

![Figure 39. SIA (F5) after S. The status line shows the list loading (v1.0.0).](images/secops-v1-f5-loading.png)

*Figure 39. SIA (F5) after S. The status line shows the list loading (v1.0.0).*

3. When the list loads, ALERTS shows the count and the status line says "Loaded 10 alerts". In the capture the first rows were:
   - `actioned false  ticket 2217083  2026-12-24T03:41:38Z  1022ed0f-5936-4063-8b36-1bdb606657fa`, marked with ►
   - `actioned false  ticket 2215389  2026-12-22T01:57:29Z  5e2e1d0b-70c6-43d4-926a-7885f15a1fa7`
   - `actioned false  ticket 2213005  2026-12-18T01:11:25Z  003a3057-bd70-4ae9-a03a-7aa47d84db7f`

![Figure 40. SIA (F5) with 10 live alerts loaded (v1.0.0).](images/secops-v1-f5-list.png)

*Figure 40. SIA (F5) with 10 live alerts loaded (v1.0.0).*

4. Press DOWN to move the ► marker to the alert you want. In the capture it moved to ticket 2215389, alert `5e2e1d0b-70c6-43d4-926a-7885f15a1fa7`.

![Figure 41. SIA (F5) after DOWN. Ticket 2215389 is selected (v1.0.0).](images/secops-v1-f5-down.png)

*Figure 41. SIA (F5) after DOWN. Ticket 2215389 is selected (v1.0.0).*

5. Press ENTER to open the detail. While it loads, the status line shows "LOADING: Loading SIA detail...  (ESC cancels)".
6. SIA DETAIL opens. In the capture it showed ID `5e2e1d0b-70c6-43d4-926a-7885f15a1fa7`, DATESENT `2026-12-22T01:57:29Z`, TICKETNUMBER `2215389`, ACTIONED `false` and ACTIONEDDATE `not provided`. The status line showed `SIA 5e2e1d0b-70c6-43d4-926a-7885f15a1fa7`.
7. MEMBERMATCHES and FILES are shown as JSON on one line each, cut off at the right edge of the screen. In the capture, MEMBERMATCHES started `{"count":305,...`, so the alert had 305 member matches, and FILES started with a file entry whose file name was `log-combolists-xftgwuyg`. CREDTEXT shows the alert text, which can contain credential values.
8. Press ESC to go back to the list.

**Current display, and the requested change.** Today the detail shows files and member matches as JSON. A change has been asked for to show them in a human readable form, and to add an option to download the files the alert presents. That change is not built yet, so this guide does not describe it as available.

In the screenshot below, the values of MEMBERMATCHES and CREDTEXT are covered with "[redacted]", because they can contain credential values. The rest of the screen is as captured.

![Figure 42. SIA DETAIL for ticket 2215389. MEMBERMATCHES and FILES are shown as JSON. The MEMBERMATCHES and CREDTEXT values are redacted in this image (v1.0.0).](images/secops-v1-f5-detail-redacted.png)

*Figure 42. SIA DETAIL for ticket 2215389. MEMBERMATCHES and FILES are shown as JSON. The MEMBERMATCHES and CREDTEXT values are redacted in this image (v1.0.0).*

### Walkthrough: mark one alert actioned (F5)

This is a write. Only do it for an alert that has been dealt with.

1. Load the list with S, and use UP and DOWN to select the alert. In the recorded test on 25 December 2026, the selected alert was ticket 2217083, `1022ed0f-5936-4063-8b36-1bdb606657fa`.
2. Press A to mark it actioned, or U to mark it not actioned. CONFIRM opens. It shows SERVICE `Sensitive Information Alerts`, TARGET with the alert id, `POST /sias/{alertId}`, and REQUEST BODY `{"actioned": true}`. CONFIRM shows `[No]    Yes`, so the default is No.

![Figure 43. The SIA confirmation after A on ticket 2217083. The default choice is No (v1.0.0).](images/secops-v1-f5-confirm.png)

*Figure 43. The SIA confirmation after A on ticket 2217083. The default choice is No (v1.0.0).*

3. To cancel, press ESC or N. In the v1.0.0 capture, ESC was pressed. The list came back unchanged, with ticket 2217083 still `actioned false`, and the status line said "Write cancelled."

![Figure 44. SIA (F5) after ESC cancelled the confirmation. Nothing was changed and the status line says "Write cancelled." (v1.0.0).](images/secops-v1-f5-cancelled.png)

*Figure 44. SIA (F5) after ESC cancelled the confirmation. Nothing was changed and the status line says "Write cancelled." (v1.0.0).*

4. To confirm, press Y, or move to Yes with RIGHT and press ENTER. While the write runs, the status line shows "LOADING: Write in progress. Confirmation is disabled.  (ESC cancels)".
5. When the write succeeds, the list is reloaded. In the recorded test on `gui-auscert` at `09c6c7`, the row for ticket 2217083 changed from `actioned false` to `actioned true`, and the activity log recorded `2026-12-25 08:17:49 UTC sia actioned 1022ed0f-5936-4063-8b36-1bdb606657fa 204`. A later read showed the alert restored to actioned false.

![Figure 45. SIA (F5) after the recorded actioned write. Ticket 2217083 shows "actioned true" (recorded on gui-auscert 09c6c7, rendered from the recorded screen capture).](images/secops-09c6c7-sia-actioned.png)

*Figure 45. SIA (F5) after the recorded actioned write. Ticket 2217083 shows "actioned true" (recorded on gui-auscert 09c6c7, rendered from the recorded screen capture).*

### Walkthrough: submit a dummy phishing takedown (F6)

This example uses the dummy record that was submitted from the GUI on 25 December 2026 and returned HTTP 202 with ticket 2217561. The dummy payload file contains:

```json
{"classification":"Phishing Email","responseRequired":false,"urls":{"primary":{"url":"https://example.com/secops-cli-e2e-gui-dummy"},"related":[{"url":"https://example.com/secops-cli-e2e-gui-dummy-related","type":"Cname"}]},"comment":"Dummy connectivity test from the secops-cli GUI end-to-end retest. The URLs are the reserved example.com domain and are not a real phishing site. Please disregard."}
```

The URLs use the reserved example.com domain and are not a real phishing site. A submission is a write that goes to AusCert. Do not submit a dummy record unless a connectivity test has been agreed.

**Prepare the file.** Save the JSON above as a file, for example `phishing-gui-dummy.json`, in a folder you can reach from the terminal.

1. Press F6. PHISHING opens. CLASS shows `Phishing Email` and is the selected field. RESPONSE shows `false`. COMMENT is empty. PRIMARY shows `{}`. RELATED shows `[]`. PAYLOAD is empty. Under LOCAL SUBMISSIONS (not an AusCert status), the local list shows the earlier dummy submissions, in the capture `2026-12-25 07:50:23 UTC Phishing Email 2217557` and `2026-12-25 08:18:10 UTC Phishing Email 2217561`. The key row shows "ENTER Preview  L Load  TAB Field  Q Quit".

![Figure 46. Phishing (F6) on v1.0.0 before loading a payload. The local list shows the two earlier dummy tickets, 2217557 and 2217561 (v1.0.0).](images/secops-v1-f6-open.png)

*Figure 46. Phishing (F6) on v1.0.0 before loading a payload. The local list shows the two earlier dummy tickets, 2217557 and 2217561 (v1.0.0).*

2. Press L to load a payload file. The status line says "Payload path. The file must be a regular file." and the key row shows "ENTER Done  ESC Cancel edit".

![Figure 47. Phishing (F6) after L. The PAYLOAD row waits for the file path (v1.0.0).](images/secops-v1-f6-load-prompt.png)

*Figure 47. Phishing (F6) after L. The PAYLOAD row waits for the file path (v1.0.0).*

3. Type the full path of the payload file. In the recorded submission the path was `/workspace/secops-e2e/live/phishing-gui-dummy.json`. In the v1.0.0 capture the same file was at `/workspace/auscert-walkthrough/phishing-gui-dummy.json`. The path appears on the PAYLOAD row as you type.

![Figure 48. Phishing (F6) with the payload path typed on the PAYLOAD row (v1.0.0).](images/secops-v1-f6-path.png)

*Figure 48. Phishing (F6) with the payload path typed on the PAYLOAD row (v1.0.0).*

4. Press ENTER to load the file. The status line says "Payload loaded. ENTER shows the preview." The CLASS, RESPONSE, COMMENT, PRIMARY and RELATED rows still show their earlier values at this point. The preview in the next step shows the body that will be sent.

![Figure 49. Phishing (F6) after ENTER loaded the payload file. The status line says "Payload loaded. ENTER shows the preview." (v1.0.0).](images/secops-v1-f6-loaded.png)

*Figure 49. Phishing (F6) after ENTER loaded the payload file. The status line says "Payload loaded. ENTER shows the preview." (v1.0.0).*

5. Press ENTER to preview. CONFIRM opens. It shows SERVICE `Phishing Takedown`, TARGET `Phishing Email`, and "POST /submit. A failure is never shown as submitted." REQUEST BODY shows the dummy body: classification `Phishing Email`, the dummy comment, `responseRequired` false, primary URL `https://example.com/secops-cli-e2e-gui-dummy`, and related URL `https://example.com/secops-cli-e2e-gui-dummy-related` with type `Cname`. CONFIRM shows `[No]    Yes`.
6. Check the body carefully.

![Figure 50. The phishing confirmation preview with the dummy request body. The default choice is No (v1.0.0).](images/secops-v1-f6-preview.png)

*Figure 50. The phishing confirmation preview with the dummy request body. The default choice is No (v1.0.0).*

7. To cancel, press ESC or N. In the v1.0.0 capture, ESC was pressed so that no new submission was sent. PHISHING came back and the status line said "Write cancelled." The local list still showed LOCAL (2).

![Figure 51. Phishing (F6) after ESC cancelled the preview. The status line says "Write cancelled." and no submission was sent (v1.0.0).](images/secops-v1-f6-cancelled.png)

*Figure 51. Phishing (F6) after ESC cancelled the preview. The status line says "Write cancelled." and no submission was sent (v1.0.0).*

8. To submit, press Y. In the recorded submission on `gui-auscert` at `09c6c7`, Y was pressed and the status line showed "LOADING: Write in progress. Confirmation is disabled.  (ESC cancels)".

![Figure 52. The phishing confirmation after Y, while the write is in progress (recorded on gui-auscert 09c6c7, rendered from the recorded screen capture).](images/secops-09c6c7-f6-write-progress.png)

*Figure 52. The phishing confirmation after Y, while the write is in progress (recorded on gui-auscert 09c6c7, rendered from the recorded screen capture).*

9. Read the result. In the recorded submission, PHISHING came back and showed "HTTP 202 Submission Accepted ticket 2217561" both above the key row and on the status line. The local list changed to LOCAL (2) and added `2026-12-25 08:18:10 UTC Phishing Email 2217561`. The activity log recorded `2026-12-25 08:18:10 UTC phishing submit Phishing Email 202 2217561`.
10. Record the ticket number, here 2217561.

![Figure 53. Phishing (F6) after the recorded dummy submission. The screen shows "HTTP 202 Submission Accepted ticket 2217561" and the local list includes ticket 2217561 (recorded on gui-auscert 09c6c7, rendered from the recorded screen capture).](images/secops-09c6c7-f6-accepted.png)

*Figure 53. Phishing (F6) after the recorded dummy submission. The screen shows "HTTP 202 Submission Accepted ticket 2217561" and the local list includes ticket 2217561 (recorded on gui-auscert 09c6c7, rendered from the recorded screen capture).*

**Typing the fields instead of loading a file.** On v1.0.0, a capture tried to type the dummy values into the fields. After Tab to PRIMARY, typing `{"url":"https://example.com/secops-cli-e2e-gui-dummy"}` added the text after the starting `{}`, so PRIMARY showed `{}{"url":"https://example.com/secops-cli-e2e-gui-dummy"}`. RELATED behaved the same way after its starting `[]`. Pressing ENTER to preview then showed "invalid input: urls.primary must be valid JSON", and nothing was sent. Pressing BACKSPACE on PRIMARY before typing did not clear the `{}` in the capture. Loading the payload file with L is the method that was used for the recorded submission.

![Figure 54. Phishing (F6) after typing the primary URL JSON into PRIMARY. The typed text was added after the starting {} (v1.0.0).](images/secops-v1-f6-typed-primary.png)

*Figure 54. Phishing (F6) after typing the primary URL JSON into PRIMARY. The typed text was added after the starting {} (v1.0.0).*

![Figure 55. Phishing (F6) after ENTER to preview the typed fields. The error is "invalid input: urls.primary must be valid JSON" (v1.0.0).](images/secops-v1-f6-typed-error.png)

*Figure 55. Phishing (F6) after ENTER to preview the typed fields. The error is "invalid input: urls.primary must be valid JSON" (v1.0.0).*

### Walkthrough: read MISP (F7)

1. Press F7. MISP opens. The panel says "No MISP request has been run." MODE shows `version` and is the selected field. The key row shows "ENTER Detail  R Read  TAB Field  E Export  Q Quit".

![Figure 56. MISP (F7) before a request, in version mode (v1.0.0).](images/secops-v1-f7-open.png)

*Figure 56. MISP (F7) before a request, in version mode (v1.0.0).*

2. Press R to read. While it runs, the status line shows "LOADING: Loading MISP...  (ESC cancels)". On a screen with no results yet, ENTER also ran the read in the capture.
3. When it finishes, RESULTS shows `(1)` and the row starts with `version 2.4.222`. The status line says "Loaded 1 MISP rows".

![Figure 57. MISP (F7) after the version read. The row starts with "version 2.4.222" (v1.0.0).](images/secops-v1-f7-version.png)

*Figure 57. MISP (F7) after the version read. The row starts with "version 2.4.222" (v1.0.0).*

4. Press ENTER to open the detail of the selected row. MISP DETAIL shows the version response as JSON, including `"version": "2.4.222"` and `"pymisp_recommended_version": "2.5.17.3"`. The status line says "MISP detail. ESC returns to the list." Press ESC to go back.

![Figure 58. MISP DETAIL for the version row (v1.0.0).](images/secops-v1-f7-version-detail.png)

*Figure 58. MISP DETAIL for the version row (v1.0.0).*

5. Back on the list, with MODE selected, press RIGHT to change MODE to `events`. The previous result stays on screen until you read again.

![Figure 59. MISP (F7) after RIGHT changed MODE to events. The version row is still shown (v1.0.0).](images/secops-v1-f7-events-mode.png)

*Figure 59. MISP (F7) after RIGHT changed MODE to events. The version row is still shown (v1.0.0).*

6. Press R to read the events. When it finishes, RESULTS shows `(50)` and the status line says "Loaded 50 MISP rows". In the capture the first rows were `15313  2023-12-07  AUSCERT Malicious URL Feed - 7 day` and `15314  2023-12-07  AUSCERT Malicious URL Feed - 1 day`. Once results are shown, ENTER opens the detail of the selected row instead of reading again. Use R to read again.

![Figure 60. MISP (F7) after R read the events: 50 rows (v1.0.0).](images/secops-v1-f7-events.png)

*Figure 60. MISP (F7) after R read the events: 50 rows (v1.0.0).*

7. Press DOWN to select event 15314, then press ENTER. MISP DETAIL shows the event as JSON, starting with its attributes, for example event_id `15314`, type `url` and category `Network activity`. Press DOWN to scroll. Press ESC to go back.

![Figure 61. MISP DETAIL opened with ENTER on an event row in the events list (v1.0.0).](images/secops-v1-f7-event-detail.png)

*Figure 61. MISP DETAIL opened with ENTER on an event row in the events list (v1.0.0).*

8. To read one event by id, press RIGHT until MODE shows `event`, press Tab to move to ID, type the id, in the capture `15314`, and press ENTER to finish typing.

![Figure 62. MISP (F7) in event mode with 15314 typed in ID (v1.0.0).](images/secops-v1-f7-event-id.png)

*Figure 62. MISP (F7) in event mode with 15314 typed in ID (v1.0.0).*

9. Press R. In the capture, RESULTS showed `(10)` and the status line said "Loaded 10 MISP rows". Each row starts with the event id, type and category, for example `15314 url Network activity`, followed by the value, for example `https://ipfs.io/ipfs/bafybeigzrja4b7nle42l7hmj6yaimsxsfsvscly5i6noi6ptvcvsowutpi`. If ID is empty, R shows "invalid input: eventId must not be empty".

![Figure 63. MISP (F7) after reading event 15314: 10 attribute rows (v1.0.0).](images/secops-v1-f7-event-rows.png)

*Figure 63. MISP (F7) after reading event 15314: 10 attribute rows (v1.0.0).*

10. Press ENTER to open the selected attribute. MISP DETAIL shows that attribute as JSON, for example id `4254531`, event_id `15314`, type `url`. Press ESC to go back.

![Figure 64. MISP DETAIL for the first attribute of event 15314 (v1.0.0).](images/secops-v1-f7-attribute-detail.png)

*Figure 64. MISP DETAIL for the first attribute of event 15314 (v1.0.0).*

The attribute search and event search modes were not captured for this section.

### Walkthrough: check the Dashboard and the activity log (F9)

1. After loading services, press F2. SESSION LOADS shows the result of each load in this session. In the capture, MALURL showed `6  loaded 2026-12-25 21:48:18 UTC`, MSIN showed `2  loaded 2026-12-25 21:48:29 UTC`, and MSIN SEV showed `critical:0 high:0 medium:0 low:2 info:0`.

![Figure 65. The Dashboard after the malicious URL feed and the MSIN search were loaded in this session (v1.0.0).](images/secops-v1-dash-loads.png)

*Figure 65. The Dashboard after the malicious URL feed and the MSIN search were loaded in this session (v1.0.0).*

2. Press F9. ACTIVITY opens. The panel says "Local record only. Not evidence that AusCert acted." LOG shows the number of entries, in the capture `(57)`. The list starts at the oldest entry, so the newest entries are further down.

![Figure 66. Activity log (F9), showing the oldest entries first (v1.0.0).](images/secops-v1-f9.png)

*Figure 66. Activity log (F9), showing the oldest entries first (v1.0.0).*

3. Press END to jump to the newest entries, or use DOWN. In the capture the newest entries included `2026-12-25 08:17:49 UTC sia actioned 1022ed0f-5936-4063-8b36-1bdb606657fa 204` and `2026-12-25 08:18:10 UTC phishing submit Phishing Email 202 2217561`, followed by the reads made during the captures on 26 December 2026. The key row shows "UP/DOWN Move  R Reload  Q Quit".
4. Press R to reload the log.

![Figure 67. Activity log (F9) after END. The dummy phishing submission with ticket 2217561 and the SIA actioned write are listed (v1.0.0).](images/secops-v1-f9-end.png)

*Figure 67. Activity log (F9) after END. The dummy phishing submission with ticket 2217561 and the SIA actioned write are listed (v1.0.0).*

### Steps not evidenced in these walkthroughs

- Saving a changed value on F8 was not repeated for these captures. The edit was cancelled with ESC.
- Confirming the SIA actioned write and the phishing submission on v1.0.0 was not done, so that no new write was sent. The result screens for those writes are the recorded screens from `gui-auscert` at `09c6c7`.
- Marking an alert not actioned with U, bulk changes with B or J, and SIA export were not captured in these walkthroughs.
- MSIN paging with N or P across more than one page was not captured, because the live search returned one page.
- MISP attribute search and event search were not captured.
- The GUI was captured on Linux only.

## Activity log (F9)

The activity log is a local, append-only record of analyst actions: time, service, action, target id, outcome, and the ticket id for takedowns. It never stores secrets, request headers, credText or full response bodies. It is stored as `activity.log` in the secops-cli settings folder. It is a local record for the analyst, not evidence that AusCert acted.

Steps:

1. Press F9.
2. Use UP and DOWN to move through the log.
3. Press R to reload it.

![Figure 19. Activity log (F9), empty (commit 09c6c7).](images/secops-activity.png)

*Figure 19. Activity log (F9), empty (commit 09c6c7).*

## Exports

### qualys-cli

- `--json` prints one JSON document, and `-o` or `--output` writes that JSON to a file.
- `qualys auscert compare --export csv` and `qualys auscert sla --export csv` (or `json`) write the table to a new file. The file is never overwritten, and CSV formula cells are guarded.
- In `qualys gui`, press E, then C for CSV or J for JSON. Exports never overwrite a file.

### secops-cli

- On the command line, `--csv` on `msin search` and `sia list` writes CSV. `--json` prints JSON. `malurl --output` writes the feed to a file.
- In the GUI, press E, then C or J. Exports are written to the folder you started the GUI from.
- An export never overwrites a file. A new name is used, and the path is shown.
- Export files are created with mode 0600.
- CSV cells that start with `=`, `+`, `-`, `@`, tab or carriage return get a leading single quote, so spreadsheet software does not run them as formulas.
- Secrets are never written to an export.
- SIA exports leave out credText unless you choose to include it.

## Errors and limits

| **What you see** | **What it means** | **What to do** |
| --- | --- | --- |
| "unexpected argument '--configure' found" | `qualys --configure` was used | Run `qualys configure` |
| "Malicious URL is not configured. Open F8." or "MSIN is not configured. Open F8." | The portal API key is missing | Set PORTAL KEY on F8, or run `secops-cli configure portal-key` |
| Phishing or SIA setup message | The base URL, the portal API key, or both are missing | See Setup messages for phishing and SIA |
| "MISP URL is not configured. An AusCert MISP hostname is not assumed." | No MISP URL is set | Set MISP URL and MISP KEY |
| "invalid input: ..." | A field value failed validation | Correct the value. It stays visible |
| HTTP 401 | The key was not accepted | Check the key and the setup |
| HTTP 429 | A rate limit was reached | Wait. Retry-After is shown if the response has it. The GUI does not retry by itself |
| "Request cancelled." | ESC cancelled a running request | Run it again if needed |
| qualys auscert exits 1 after a failed refresh | The store is stale and the fetch failed | Fix the connection and run again. Do not treat old data as current |

- Rate limits: malicious URL 10 requests per minute and 1000 per day per key. MSIN 30 requests per minute and 1000 per day per key. Rate limits for SIA, phishing takedown and MISP are not documented in the saved guides.
- A failed request shows the real HTTP status, for example HTTP 429.
- If a setting comes from an environment variable, F8 shows that and does not let you edit it there.

## What "done" looks like

| **Service** | **Done when** |
| --- | --- |
| AusCert bulletins (qualys-cli) | `qualys auscert status` shows the bulletin count and the store is current, and `list` or `show` shows the bulletins you need |
| Bulletin compare (qualys-cli) | The compare output lists the Qualys hosts and detections matched to the chosen bulletins, or shows that none matched |
| SLA (qualys-cli) | `qualys auscert sla` shows a verdict for each matched detection, and no needed verdict says `SLA days not configured` |
| Malicious URL feed | The feed for the chosen days and file type is shown or saved |
| MSIN | The search result is shown with page and total count, and MSINs that need action have been opened |
| SIA | Alerts are reviewed, and alerts that were dealt with are marked actioned (HTTP 204) |
| Phishing takedown | The submission returned HTTP 202 and the ticket id is recorded |
| MISP | The requested version, events or attributes are shown |

## Related documents

1. qualys-cli command line guide (draft)
2. qualys GUI guide (draft)
3. secops-cli operations manual, including the GUI (draft)
4. secops-cli README in the v1.0.0 release
5. qualys-cli README

## References

1. AusCert API guides: https://portal.auscert.org.au/docs/api-guides
2. Malicious URL guide: https://portal.auscert.org.au/docs/api-guides/mal-url
3. MSIN guide: https://portal.auscert.org.au/docs/api-guides/msins
4. Phishing Takedown guide: https://portal.auscert.org.au/docs/api-guides/phishing-takedown
5. Phishing Takedown OpenAPI specification: https://submit.auscert.org.au/docs/openapi.yaml
6. Sensitive Information Alerts guide: https://portal.auscert.org.au/docs/api-guides/sias-api
7. Sensitive Information Alerts OpenAPI specification: https://sia.auscert.org.au/api/v1/openapi.yaml
8. MISP API guide: https://portal.auscert.org.au/docs/api-guides/misp-api
9. Portal API key management: https://portal.auscert.org.au/api/manage/
10. secops-cli repository: https://github.com/danieldejager/secops-cli
11. qualys-cli repository: https://github.com/danieldejager/qualys-cli
12. qualys-cli v1.4.0 release: https://github.com/danieldejager/qualys-cli/releases/tag/v1.4.0
13. secops-cli v1.0.0 release: https://github.com/danieldejager/secops-cli/releases/tag/v1.0.0
