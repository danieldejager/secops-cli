use crate::cli::ConfigureCommand;
use crate::config::{mask_secret, normalize_base_url, present_or_missing, Config};
use crate::error::{Error, Result};
use crate::output::print_json;
use serde_json::json;
use std::io::{self, BufRead, IsTerminal, Write};

pub fn run(command: ConfigureCommand, mut config: Config, json: bool) -> Result<()> {
    match command {
        ConfigureCommand::PortalKey { key, stdin } => {
            let value = read_secret(key, stdin, "Portal API key: ")?;
            config.stored.portal_api_key = Some(value);
            config.save()?;
            println!("Portal API key saved.");
            Ok(())
        }
        ConfigureCommand::Misp { url, key, stdin } => {
            if url.is_none() && key.is_none() && !stdin {
                return Err(Error::Invalid(
                    "provide --url and/or --key (or --stdin) for MISP configuration".into(),
                ));
            }
            if let Some(url) = url {
                config.stored.misp_url = Some(normalize_base_url(&url)?);
            }
            if key.is_some() || stdin {
                let value = read_secret(key, stdin, "MISP auth key: ")?;
                config.stored.misp_auth_key = Some(value);
            }
            config.save()?;
            println!("MISP settings saved.");
            Ok(())
        }
        ConfigureCommand::PhishingBaseUrl { url } => {
            config.stored.phishing_base_url = Some(normalize_base_url(&url)?);
            config.save()?;
            println!("Phishing takedown base URL saved.");
            Ok(())
        }
        ConfigureCommand::SiasBaseUrl { url } => {
            config.stored.sias_base_url = Some(normalize_base_url(&url)?);
            config.save()?;
            println!("Sensitive Information Alerts base URL saved.");
            Ok(())
        }
        ConfigureCommand::MalurlBaseUrl { url } => {
            config.stored.malurl_base_url = Some(normalize_base_url(&url)?);
            config.save()?;
            println!("Malicious URL feed base URL saved.");
            Ok(())
        }
        ConfigureCommand::MsinBaseUrl { url } => {
            config.stored.msin_base_url = Some(normalize_base_url(&url)?);
            config.save()?;
            println!("MSIN API base URL saved.");
            Ok(())
        }
        ConfigureCommand::Status => show_status(&config, json),
    }
}

fn show_status(config: &Config, json: bool) -> Result<()> {
    if json {
        print_json(&json!({
            "config_path": config.path.display().to_string(),
            "portal_api_key": mask_secret(config.portal_api_key.as_deref()),
            "misp_url": present_or_missing(config.misp_url.as_deref()),
            "misp_auth_key": mask_secret(config.misp_auth_key.as_deref()),
            "phishing_base_url": present_or_missing(config.phishing_base_url.as_deref()),
            "sias_base_url": present_or_missing(config.sias_base_url.as_deref()),
            "malurl_base_url": config.malurl_base_url,
            "msin_base_url": config.msin_base_url,
        }))
    } else {
        println!("Config file: {}", config.path.display());
        println!(
            "Portal API key: {}",
            mask_secret(config.portal_api_key.as_deref())
        );
        println!(
            "MISP URL: {}",
            present_or_missing(config.misp_url.as_deref())
        );
        println!(
            "MISP auth key: {}",
            mask_secret(config.misp_auth_key.as_deref())
        );
        println!(
            "Phishing takedown base URL: {}",
            present_or_missing(config.phishing_base_url.as_deref())
        );
        println!(
            "SIAs base URL: {}",
            present_or_missing(config.sias_base_url.as_deref())
        );
        println!("Malicious URL base URL: {}", config.malurl_base_url);
        println!("MSIN base URL: {}", config.msin_base_url);
        Ok(())
    }
}

fn read_secret(flag_value: Option<String>, from_stdin: bool, prompt: &str) -> Result<String> {
    let value = if let Some(value) = flag_value {
        value
    } else if from_stdin || !io::stdin().is_terminal() {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        line
    } else {
        let mut stdout = io::stdout();
        write!(stdout, "{prompt}")?;
        stdout.flush()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        line
    };
    let trimmed = value.trim().to_string();
    if trimmed.is_empty() {
        Err(Error::Invalid("secret value must not be empty".into()))
    } else {
        Ok(trimmed)
    }
}
