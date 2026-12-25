pub mod activity;
pub mod cli;
pub mod commands;
pub mod config;
pub mod confirm;
pub mod csvutil;
pub mod docs;
pub mod error;
pub mod export;
pub mod files;
pub mod gui;
pub mod http;
pub mod osc52;
pub mod output;
pub mod ratelimit;
pub mod sanitize;
pub mod sia_format;
pub mod validate;

use clap::Parser;
use cli::Cli;
use error::Result;

pub fn run() -> Result<()> {
    let cli = Cli::parse_from(rewrite_help_args(std::env::args()));
    commands::dispatch(cli)
}

/// Accept a trailing `help` token on every command, in addition to --help.
fn rewrite_help_args<I, S>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut args: Vec<String> = args.into_iter().map(Into::into).collect();
    if args.last().map(String::as_str) == Some("help") {
        args.pop();
        args.push("--help".to_string());
    }
    args
}

pub fn main_entry() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
