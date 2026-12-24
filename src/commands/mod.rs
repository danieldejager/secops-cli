pub mod configure;
pub mod malurl;
pub mod misp;
pub mod msin;
pub mod phishing;
pub mod sia;

use crate::cli::{Cli, Command};
use crate::config::Config;
use crate::error::Result;

pub fn dispatch(cli: Cli) -> Result<()> {
    let config = Config::load()?;
    match cli.command {
        Command::Configure { command } => configure::run(command, config, cli.json),
        Command::Malurl(args) => malurl::run(args, &config),
        Command::Msin { command } => msin::run(command, &config, cli.json),
        Command::Sia { command } => sia::run(command, &config, cli.json),
        Command::Phishing { command } => phishing::run(command, &config, cli.json),
        Command::Misp { command } => misp::run(command, &config, cli.json),
        Command::Gui => run_gui(cli.json, cli.plain),
        Command::Docs {
            path_only,
            output,
            open,
        } => run_docs(path_only, output, open, cli.json),
    }
}

fn run_gui(json: bool, plain: bool) -> Result<()> {
    if json {
        return Err(crate::error::Error::message(
            "secops-cli gui is interactive; use the text commands with --json",
        ));
    }
    if plain {
        return Err(crate::error::Error::message(
            "--plain turns colours off; use the text commands for plain output",
        ));
    }
    crate::gui::run()
}

fn run_docs(path_only: bool, output: Option<String>, open: bool, json: bool) -> Result<()> {
    let dir = if let Some(path) = output {
        std::path::PathBuf::from(path)
    } else {
        crate::config::app_support_dir()?.join("docs")
    };
    let index = crate::docs::write_guides(&dir)?;
    if json {
        crate::output::print_json(&serde_json::json!({ "path": index.display().to_string() }))?;
    } else {
        println!("{}", index.display());
    }
    if open && !path_only {
        let shown = index.display().to_string();
        let status = if cfg!(target_os = "macos") {
            std::process::Command::new("open").arg(&shown).status()
        } else if cfg!(windows) {
            std::process::Command::new("cmd")
                .args(["/C", "start", "", &shown])
                .status()
        } else {
            std::process::Command::new("xdg-open").arg(&shown).status()
        };
        if status.map(|s| s.success()).unwrap_or(false) {
            return Ok(());
        }
        eprintln!("could not open a browser. The guides are at {shown}");
    }
    Ok(())
}
