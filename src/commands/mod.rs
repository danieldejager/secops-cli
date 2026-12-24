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
    }
}
