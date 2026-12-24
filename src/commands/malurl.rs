use crate::cli::MalurlArgs;
use crate::config::Config;
use crate::error::Result;
use crate::http::{join_url, PortalClient};
use crate::output::{print_raw, write_file};
use crate::validate::{validate_days, validate_file_type};

pub fn run(args: MalurlArgs, config: &Config) -> Result<()> {
    let days = validate_days(args.days)?;
    let file_type = validate_file_type(&args.file_type)?;
    let key = config.require_portal_key()?;
    let url = join_url(
        &config.malurl_base_url,
        &format!("combo-{days}-{file_type}"),
    );
    let client = PortalClient::new(key);
    let response = client.get(&url)?;
    if let Some(path) = args.output {
        write_file(&path, &response.body)?;
        eprintln!("Wrote {} bytes to {path}", response.body.len());
        Ok(())
    } else {
        print_raw(&response.body)
    }
}
