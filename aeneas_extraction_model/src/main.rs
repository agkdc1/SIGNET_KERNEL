#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

fn main() {
    let artifacts_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("artifacts/latest"));

    match aeneas_extraction_model::run_report(&artifacts_dir) {
        Ok(report) => {
            println!(
                "PASS aeneas_extraction_model targets={} artifacts={}",
                report.targets.len(),
                artifacts_dir.display()
            );
        }
        Err(error) => {
            eprintln!("FAIL aeneas_extraction_model {error}");
            std::process::exit(1);
        }
    }
}
