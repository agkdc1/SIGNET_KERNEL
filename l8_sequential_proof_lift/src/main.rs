#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use l8_sequential_proof_lift::{render_report, run_report};

fn main() {
    let artifacts_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("artifacts/latest"));

    match run_report(&artifacts_dir) {
        Ok(report) => {
            print!("{}", render_report(&report));
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
