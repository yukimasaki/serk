use std::process::ExitCode;

use serk_cli::{hyphen_ids, run};

fn main() -> ExitCode {
    let cli = hyphen_ids::parse(std::env::args_os()).unwrap_or_else(|e| e.exit());
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
