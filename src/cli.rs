use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "secops-cli",
    version,
    about = "Command line client for documented AusCert analyst services",
    long_about = "secops-cli talks to the documented AusCert malicious URL feed, MSIN API, phishing takedown API, Sensitive Information Alerts API, and a configured MISP instance.\n\nRead commands never submit takedowns or change SIA state. Write commands require confirmation unless --yes is given.",
    after_long_help = "Examples:\n  secops-cli configure status\n  secops-cli malurl --days 7 --file-type txt\n  secops-cli msin search --age-filter 7\n  secops-cli sia list --is-actioned false\n  secops-cli phishing submit --payload takedown.example.json --yes\n  secops-cli misp version\n  secops-cli gui\n  secops-cli docs --path-only\n\nThe same commands are available as secops when that binary is installed."
)]
pub struct Cli {
    /// Print JSON or structured API responses as JSON
    #[arg(long, global = true)]
    pub json: bool,

    /// No colour. On gui, exit and use the text commands instead
    #[arg(long, global = true)]
    pub plain: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Store API keys and base URLs, or show whether they are configured
    #[command(
        after_long_help = "Examples:\n  secops-cli configure portal-key\n  secops-cli configure misp --url https://misp.example.test --key placeholder-misp-key\n  secops-cli configure phishing-base-url https://takedown.example.test/api\n  secops-cli configure sias-base-url https://sias.example.test/api\n  secops-cli configure status"
    )]
    Configure {
        #[command(subcommand)]
        command: ConfigureCommand,
    },

    /// Download the malicious URL combination feed
    #[command(
        after_long_help = "Examples:\n  secops-cli malurl --days 1 --file-type txt\n  secops-cli malurl --days 7 --file-type stix --output combo-7-stix.json\n  secops-cli malurl --days 7 --file-type xml --output combo-7.xml"
    )]
    Malurl(MalurlArgs),

    /// Search or retrieve Member Security Incident Notifications
    #[command(
        after_long_help = "Examples:\n  secops-cli msin search\n  secops-cli msin search --severity high --severity critical --age-filter 7\n  secops-cli msin search --search-field ip --search-string 192.0.2.10 --csv\n  secops-cli msin get --msin-id abcdEFGH1234_-xyz7890"
    )]
    Msin {
        #[command(subcommand)]
        command: MsinCommand,
    },

    /// List, retrieve or update Sensitive Information Alerts
    #[command(
        after_long_help = "Examples:\n  secops-cli sia list\n  secops-cli sia list --is-actioned false --start-date 2026-01-01 --end-date 2026-01-31\n  secops-cli sia get 546af863-1a22-4a68-a0ee-f96b05c776bf\n  secops-cli sia action 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned true --yes\n  secops-cli sia action-bulk --payload sia-bulk.example.json --yes"
    )]
    Sia {
        #[command(subcommand)]
        command: SiaCommand,
    },

    /// Submit a phishing takedown request
    #[command(
        after_long_help = "Examples:\n  secops-cli phishing submit --payload takedown.example.json\n  secops-cli phishing submit --classification \"Phishing Email\" --primary-json primary.example.json --related-json related.example.json --response-required --comment \"Seen in mail to analysts@example.test\" --yes"
    )]
    Phishing {
        #[command(subcommand)]
        command: PhishingCommand,
    },

    /// Read data from a configured MISP instance
    #[command(
        after_long_help = "Examples:\n  secops-cli misp version\n  secops-cli misp events\n  secops-cli misp event 12345\n  secops-cli misp attribute 12345"
    )]
    Misp {
        #[command(subcommand)]
        command: MispCommand,
    },

    /// Open the full-screen analyst console
    #[command(
        after_long_help = "Examples:\n  secops-cli gui\n  NO_COLOR=1 secops-cli gui\n\nsecops-cli gui --plain exits and names the text commands.\nsecops-cli gui --json exits because the screen is not JSON."
    )]
    Gui,

    /// Write the offline help guides
    #[command(
        after_long_help = "Examples:\n  secops-cli docs\n  secops-cli docs --path-only\n  secops-cli docs --output ./guides"
    )]
    Docs {
        /// Print the written path and do not open a browser
        #[arg(long)]
        path_only: bool,
        /// Directory for the guide files. Default is the secops-cli support folder
        #[arg(long)]
        output: Option<String>,
        /// Try to open the index in a browser after writing
        #[arg(long)]
        open: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigureCommand {
    /// Store the portal API key used by malurl, MSIN, SIA and phishing commands
    #[command(
        after_long_help = "Examples:\n  secops-cli configure portal-key\n  printf '%s' 'placeholder-portal-key' | secops-cli configure portal-key --stdin\n  secops-cli configure portal-key --key placeholder-portal-key"
    )]
    PortalKey {
        /// API key value. Prefer --stdin or the interactive prompt so the key is not stored in shell history
        #[arg(long)]
        key: Option<String>,
        /// Read the API key from standard input
        #[arg(long)]
        stdin: bool,
    },

    /// Store the MISP base URL and Authorization key
    #[command(
        after_long_help = "Examples:\n  secops-cli configure misp --url https://misp.example.test --key placeholder-misp-key\n  printf '%s' 'placeholder-misp-key' | secops-cli configure misp --url https://misp.example.test --stdin"
    )]
    Misp {
        /// MISP base URL, for example https://misp.example.test
        #[arg(long)]
        url: Option<String>,
        /// MISP Authorization key. Prefer --stdin so the key is not stored in shell history
        #[arg(long)]
        key: Option<String>,
        /// Read the MISP auth key from standard input
        #[arg(long)]
        stdin: bool,
    },

    /// Store the phishing takedown API base URL
    #[command(
        after_long_help = "Examples:\n  secops-cli configure phishing-base-url https://submit.auscert.org.au/api/v1"
    )]
    PhishingBaseUrl {
        /// Base URL that POST /submit is joined to. OpenAPI host: https://submit.auscert.org.au/api/v1. Not a silent default
        url: String,
    },

    /// Store the Sensitive Information Alerts API base URL
    #[command(
        after_long_help = "Examples:\n  secops-cli configure sias-base-url https://sia.auscert.org.au/api/v1"
    )]
    SiasBaseUrl {
        /// Base URL that /sias paths are joined to. OpenAPI host: https://sia.auscert.org.au/api/v1. Not a silent default
        url: String,
    },

    /// Override the documented malicious URL feed base URL
    #[command(
        after_long_help = "Examples:\n  secops-cli configure malurl-base-url https://portal.auscert.org.au/api/v1/malurl"
    )]
    MalurlBaseUrl {
        /// Base URL used to build combo-{days}-{fileType}
        url: String,
    },

    /// Override the documented MSIN API base URL
    #[command(
        after_long_help = "Examples:\n  secops-cli configure msin-base-url https://portal.auscert.org.au/api/msins/v1"
    )]
    MsinBaseUrl {
        /// Base URL used for /search and /get
        url: String,
    },

    /// Show whether each setting is configured, without revealing secrets
    #[command(
        after_long_help = "Examples:\n  secops-cli configure status\n  secops-cli --json configure status"
    )]
    Status,
}

#[derive(Debug, Args)]
pub struct MalurlArgs {
    /// Previous days of malicious URLs. Allowed values: 1 or 7
    #[arg(long, default_value_t = 1)]
    pub days: u8,

    /// Feed file type. Allowed values: txt, stix or xml
    #[arg(long = "file-type", default_value = "txt")]
    pub file_type: String,

    /// Write the feed to this file instead of standard output
    #[arg(long)]
    pub output: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum MsinCommand {
    /// Search MSINs with the documented filters
    #[command(
        after_long_help = "Examples:\n  secops-cli msin search\n  secops-cli msin search --severity medium --severity high --order desc\n  secops-cli msin search --include-exclude exclude --search-field hostname --search-string host.example.test\n  secops-cli --json msin search --page 2 --page-size 20"
    )]
    Search(MsinSearchArgs),

    /// Get one MSIN by msin_id
    #[command(
        after_long_help = "Examples:\n  secops-cli msin get --msin-id abcdEFGH1234_-xyz7890\n  secops-cli --json msin get --msin-id abcdEFGH1234_-xyz7890"
    )]
    Get {
        /// MSIN identifier, 20 to 22 characters
        #[arg(long = "msin-id")]
        msin_id: String,
    },
}

#[derive(Debug, Args)]
pub struct MsinSearchArgs {
    /// Severity to include. Repeat the flag for more than one value. Default omits info
    #[arg(long)]
    pub severity: Vec<String>,

    /// include or exclude the search string
    #[arg(long = "include-exclude")]
    pub include_exclude: Option<String>,

    /// Field to search: any, ip, hostname, match_attribute or vulnerability
    #[arg(long = "search-field")]
    pub search_field: Option<String>,

    /// String to search for
    #[arg(long = "search-string")]
    pub search_string: Option<String>,

    /// Age filter in days, minimum 1. Documented default is 2
    #[arg(long = "age-filter")]
    pub age_filter: Option<u32>,

    /// Sort field. The parameter table documents sort_by. Default is age
    #[arg(long = "sort-by")]
    pub sort_by: Option<String>,

    /// Sort order: asc or desc
    #[arg(long)]
    pub order: Option<String>,

    /// Page number, minimum 1
    #[arg(long)]
    pub page: Option<u32>,

    /// Page size, minimum 1 and maximum 100
    #[arg(long = "page-size")]
    pub page_size: Option<u32>,

    /// Export the MSIN list as CSV
    #[arg(long)]
    pub csv: bool,
}

#[derive(Debug, Subcommand)]
pub enum SiaCommand {
    /// List Sensitive Information Alerts
    #[command(
        after_long_help = "Examples:\n  secops-cli sia list\n  secops-cli sia list --is-actioned false --sort=-dateSent\n  secops-cli sia list --page 1 --page-size 10 --csv"
    )]
    List(SiaListArgs),

    /// Get one SIA by alert ID
    #[command(
        after_long_help = "Examples:\n  secops-cli sia get 546af863-1a22-4a68-a0ee-f96b05c776bf"
    )]
    Get {
        /// Alert UUID
        alert_id: String,
    },

    /// Change the actioned state of one SIA
    #[command(
        after_long_help = "Examples:\n  secops-cli sia action 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned true\n  secops-cli sia action 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned false --yes"
    )]
    Action {
        /// Alert UUID
        alert_id: String,
        /// Desired actioned state
        #[arg(long, action = clap::ArgAction::Set)]
        actioned: bool,
        /// Confirm the write without prompting
        #[arg(long)]
        yes: bool,
    },

    /// Change the actioned state of one or many SIAs
    #[command(
        after_long_help = "Examples:\n  secops-cli sia action-bulk --payload sia-bulk.example.json\n  secops-cli sia action-bulk --id 546af863-1a22-4a68-a0ee-f96b05c776bf --actioned true --yes"
    )]
    ActionBulk {
        /// JSON file with the documented actioned array body
        #[arg(long)]
        payload: Option<String>,
        /// Alert UUID. Repeat with --actioned for each alert when not using --payload
        #[arg(long = "id")]
        ids: Vec<String>,
        /// Desired actioned state for --id values
        #[arg(long, action = clap::ArgAction::Set)]
        actioned: Option<bool>,
        /// Confirm the write without prompting
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct SiaListArgs {
    /// Filter by actioned state
    #[arg(long = "is-actioned", action = clap::ArgAction::Set)]
    pub is_actioned: Option<bool>,

    /// Include alerts after this date, YYYY-MM-DD
    #[arg(long = "start-date")]
    pub start_date: Option<String>,

    /// Include alerts before this date, YYYY-MM-DD
    #[arg(long = "end-date")]
    pub end_date: Option<String>,

    /// Sort value: dateSent, -dateSent, actionedDate or -actionedDate
    #[arg(long)]
    pub sort: Option<String>,

    /// Page number. Documented default is 1
    #[arg(long)]
    pub page: Option<u32>,

    /// Page size, maximum 100. Documented default is 10
    #[arg(long = "page-size")]
    pub page_size: Option<u32>,

    /// Export the SIA list as CSV
    #[arg(long)]
    pub csv: bool,
}

#[derive(Debug, Subcommand)]
pub enum PhishingCommand {
    /// Submit a takedown request. This is a write and never runs as part of a read
    #[command(
        after_long_help = "Examples:\n  secops-cli phishing submit --payload takedown.example.json --yes\n  secops-cli phishing submit --classification Malware --primary-json primary.example.json --related-json related.example.json --yes"
    )]
    Submit(PhishingSubmitArgs),
}

#[derive(Debug, Args)]
pub struct PhishingSubmitArgs {
    /// JSON file containing the documented request body
    #[arg(long)]
    pub payload: Option<String>,

    /// Phishing Email, Phishing Text, Malware or New Domain
    #[arg(long)]
    pub classification: Option<String>,

    /// JSON value for urls.primary. The published guide shows an object and does not expand its fields
    #[arg(long = "primary-json")]
    pub primary_json: Option<String>,

    /// JSON value for urls.related. The published guide shows an object and does not expand its fields
    #[arg(long = "related-json")]
    pub related_json: Option<String>,

    /// Ask for an automated response. Documented default is false
    #[arg(long = "response-required")]
    pub response_required: bool,

    /// Optional comment for the AusCert analyst team
    #[arg(long)]
    pub comment: Option<String>,

    /// Confirm the write without prompting
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum MispCommand {
    /// Show the configured MISP server version
    #[command(
        after_long_help = "Examples:\n  secops-cli misp version\n  secops-cli --json misp version"
    )]
    Version,

    /// List events from the configured MISP instance
    #[command(
        after_long_help = "Examples:\n  secops-cli misp events\n  secops-cli --json misp events"
    )]
    Events,

    /// Get one MISP event by numeric ID or UUID
    #[command(
        after_long_help = "Examples:\n  secops-cli misp event 12345\n  secops-cli misp event c99506a6-1255-4b71-afa5-7b8ba48c3b1b"
    )]
    Event {
        /// Event ID or UUID
        event_id: String,
    },

    /// Get one MISP attribute by numeric ID or UUID
    #[command(after_long_help = "Examples:\n  secops-cli misp attribute 12345")]
    Attribute {
        /// Attribute ID or UUID
        attribute_id: String,
    },
}
