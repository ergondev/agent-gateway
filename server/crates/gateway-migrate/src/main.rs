#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use gateway_migrate::cli::{run, Cli, Status};
use gateway_migrate::text::line;

const WRONG_ARGUMENTS: u8 = 2;
const INCOMPLETE: u8 = 3;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) if err.use_stderr() => {
            // The message quotes a wrong argument, which can be a URL with a password.
            for text in err.render().to_string().lines() {
                eprintln!("{}", line(text));
            }
            return ExitCode::from(WRONG_ARGUMENTS);
        }
        Err(help) => help.exit(),
    };
    match run(cli).await {
        Ok(Status::Success) => ExitCode::SUCCESS,
        Ok(Status::Failure) => ExitCode::FAILURE,
        Ok(Status::Incomplete) => ExitCode::from(INCOMPLETE),
        Err(err) => {
            eprintln!("error: {}", line(&err.to_string()));
            ExitCode::FAILURE
        }
    }
}
