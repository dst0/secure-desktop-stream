use clap::Parser;
use sds_installer::cli::{run_cli, Cli};
use std::process::ExitCode;

fn main() -> ExitCode {
    run_cli(Cli::parse())
}
