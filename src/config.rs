use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DEFAULT_MALURL_BASE: &str = "https://portal.auscert.org.au/api/v1/malurl";
pub const DEFAULT_MSIN_BASE: &str = "https://portal.auscert.org.au/api/msins/v1";

const ENV_CONFIG: &str = "SECOPS_CONFIG";
const ENV_PORTAL_KEY: &str = "SECOPS_PORTAL_API_KEY";
const ENV_MISP_URL: &str = "SECOPS_MISP_URL";
const ENV_MISP_KEY: &str = "SECOPS_MISP_AUTH_KEY";
const ENV_PHISHING_BASE: &str = "SECOPS_PHISHING_BASE_URL";
const ENV_SIAS_BASE: &str = "SECOPS_SIAS_BASE_URL";
const ENV_MALURL_BASE: &str = "SECOPS_MALURL_BASE_URL";
const ENV_MSIN_BASE: &str = "SECOPS_MSIN_BASE_URL";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub misp_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub misp_auth_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phishing_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sias_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malurl_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msin_base_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub path: PathBuf,
    pub stored: StoredConfig,
    pub portal_api_key: Option<String>,
    pub misp_url: Option<String>,
    pub misp_auth_key: Option<String>,
    pub phishing_base_url: Option<String>,
    pub sias_base_url: Option<String>,
    pub malurl_base_url: String,
    pub msin_base_url: String,
}

impl Config {
    pub fn load() -> Result<Self> {
        let path = config_path()?;
        let stored = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            if raw.trim().is_empty() {
                StoredConfig::default()
            } else {
                toml::from_str(&raw)?
            }
        } else {
            StoredConfig::default()
        };

        Ok(Self {
            path,
            portal_api_key: env_override(ENV_PORTAL_KEY).or_else(|| stored.portal_api_key.clone()),
            misp_url: env_override(ENV_MISP_URL).or_else(|| stored.misp_url.clone()),
            misp_auth_key: env_override(ENV_MISP_KEY).or_else(|| stored.misp_auth_key.clone()),
            phishing_base_url: env_override(ENV_PHISHING_BASE)
                .or_else(|| stored.phishing_base_url.clone()),
            sias_base_url: env_override(ENV_SIAS_BASE).or_else(|| stored.sias_base_url.clone()),
            malurl_base_url: env_override(ENV_MALURL_BASE)
                .or_else(|| stored.malurl_base_url.clone())
                .unwrap_or_else(|| DEFAULT_MALURL_BASE.to_string()),
            msin_base_url: env_override(ENV_MSIN_BASE)
                .or_else(|| stored.msin_base_url.clone())
                .unwrap_or_else(|| DEFAULT_MSIN_BASE.to_string()),
            stored,
        })
    }

    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
            restrict_dir(parent)?;
        }
        let body = toml::to_string_pretty(&self.stored)?;
        write_restricted(&self.path, body.as_bytes())?;
        Ok(())
    }

    pub fn require_portal_key(&self) -> Result<&str> {
        self.portal_api_key.as_deref().ok_or_else(|| {
            Error::Config(
                "portal API key is not configured. Set it with: secops-cli configure portal-key"
                    .into(),
            )
        })
    }

    pub fn require_misp_url(&self) -> Result<&str> {
        self.misp_url.as_deref().ok_or_else(|| {
            Error::Config(
                "MISP URL is not configured. Set it with: secops-cli configure misp --url https://misp.example.test --key placeholder-misp-key"
                    .into(),
            )
        })
    }

    pub fn require_misp_key(&self) -> Result<&str> {
        self.misp_auth_key.as_deref().ok_or_else(|| {
            Error::Config(
                "MISP auth key is not configured. Set it with: secops-cli configure misp --url https://misp.example.test --key placeholder-misp-key"
                    .into(),
            )
        })
    }

    pub fn require_phishing_base(&self) -> Result<&str> {
        self.phishing_base_url.as_deref().ok_or_else(|| {
            Error::Config(
                "phishing takedown base URL is not configured. The published guide does not show a host. Set it with: secops-cli configure phishing-base-url <url>"
                    .into(),
            )
        })
    }

    pub fn require_sias_base(&self) -> Result<&str> {
        self.sias_base_url.as_deref().ok_or_else(|| {
            Error::Config(
                "Sensitive Information Alerts base URL is not configured. The published guide does not show a host. Set it with: secops-cli configure sias-base-url <url>"
                    .into(),
            )
        })
    }
}

pub fn config_path() -> Result<PathBuf> {
    if let Ok(path) = env::var(ENV_CONFIG) {
        if !path.trim().is_empty() {
            return Ok(PathBuf::from(path));
        }
    }
    Ok(app_support_dir()?.join("config.toml"))
}

pub fn app_support_dir() -> Result<PathBuf> {
    if let Ok(path) = env::var(ENV_CONFIG) {
        if !path.trim().is_empty() {
            let config = PathBuf::from(path);
            if let Some(parent) = config.parent() {
                return Ok(parent.to_path_buf());
            }
        }
    }
    let dir = dirs::config_dir()
        .ok_or_else(|| Error::Config("could not determine the user config directory".into()))?;
    Ok(dir.join("secops-cli"))
}

pub fn env_is_set(name: &str) -> bool {
    env_override(name).is_some()
}

pub fn setting_from_env(setting: &str) -> bool {
    match setting {
        "portal_api_key" => env_is_set(ENV_PORTAL_KEY),
        "misp_url" => env_is_set(ENV_MISP_URL),
        "misp_auth_key" => env_is_set(ENV_MISP_KEY),
        "phishing_base_url" => env_is_set(ENV_PHISHING_BASE),
        "sias_base_url" => env_is_set(ENV_SIAS_BASE),
        "malurl_base_url" => env_is_set(ENV_MALURL_BASE),
        "msin_base_url" => env_is_set(ENV_MSIN_BASE),
        _ => false,
    }
}

pub fn mask_secret(value: Option<&str>) -> String {
    match value {
        Some(secret) if !secret.is_empty() => "configured (hidden)".to_string(),
        _ => "not configured".to_string(),
    }
}

pub fn present_or_missing(value: Option<&str>) -> String {
    match value {
        Some(text) if !text.is_empty() => text.to_string(),
        _ => "not configured".to_string(),
    }
}

fn env_override(name: &str) -> Option<String> {
    env::var(name).ok().and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn write_restricted(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    restrict_file(path)?;
    Ok(())
}

fn restrict_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn restrict_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn normalize_base_url(url: &str) -> Result<String> {
    let trimmed = url.trim().trim_end_matches('/').to_string();
    if trimmed.is_empty() {
        return Err(Error::Invalid("base URL must not be empty".into()));
    }
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(Error::Invalid(
            "base URL must start with https:// or http://".into(),
        ));
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_configured_secret() {
        assert_eq!(mask_secret(Some("super-secret-key")), "configured (hidden)");
        assert_eq!(mask_secret(None), "not configured");
        assert!(!mask_secret(Some("super-secret-key")).contains("super-secret-key"));
    }

    #[test]
    fn strips_trailing_slash() {
        assert_eq!(
            normalize_base_url("https://sias.example.test/").unwrap(),
            "https://sias.example.test"
        );
    }
}
