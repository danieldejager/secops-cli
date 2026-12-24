#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Message(String),

    #[error("HTTP {status} {reason}{detail}")]
    Http {
        status: u16,
        reason: String,
        detail: String,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("invalid input: {0}")]
    Invalid(String),
}

impl Error {
    pub fn message(msg: impl Into<String>) -> Self {
        Self::Message(msg.into())
    }

    pub fn http(status: u16, reason: impl Into<String>, body: &str) -> Self {
        let reason = reason.into();
        let trimmed = body.trim();
        let detail = if trimmed.is_empty() {
            String::new()
        } else {
            format!("\n{trimmed}")
        };
        Self::Http {
            status,
            reason: if reason.is_empty() {
                status_reason(status).to_string()
            } else {
                reason
            },
            detail,
        }
    }
}

pub fn status_reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorised",
        403 => "Forbidden",
        404 => "Not Found",
        207 => "Partial success",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Self::Invalid(format!("JSON error: {value}"))
    }
}

impl From<toml::de::Error> for Error {
    fn from(value: toml::de::Error) -> Self {
        Self::Config(format!("could not parse config file: {value}"))
    }
}

impl From<toml::ser::Error> for Error {
    fn from(value: toml::ser::Error) -> Self {
        Self::Config(format!("could not write config file: {value}"))
    }
}
