use crate::error::{Error, Result};
use std::io::{self, BufRead, IsTerminal, Write};

/// Require an explicit confirmation before a write.
/// `--yes` skips the prompt. Non-interactive sessions without `--yes` are refused.
pub fn require_write_confirmation(yes: bool, prompt: &str) -> Result<()> {
    if yes {
        return Ok(());
    }

    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err(Error::message(
            "Refusing to proceed with a write because input is not interactive. Re-run with --yes to confirm.",
        ));
    }

    let mut stdout = io::stdout();
    write!(stdout, "{prompt} [y/N] ")?;
    stdout.flush()?;

    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    let answer = line.trim().to_ascii_lowercase();
    if answer == "y" || answer == "yes" {
        Ok(())
    } else {
        Err(Error::message("Write cancelled."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yes_flag_skips_prompt() {
        require_write_confirmation(true, "Submit?").unwrap();
    }
}
