use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = mva1_kani_evidence::Cli::parse();
    match mva1_kani_evidence::run(cli) {
        Ok(report) => {
            println!(
                "mva1-kani-evidence verdict={:?} harnesses={} bundle_sha256={} report={}",
                report.verdict,
                report.harnesses.len(),
                report.evidence_bundle_sha256,
                mva1_kani_evidence::REPORT_FILE
            );
            match report.verdict {
                mva1_kani_evidence::contract::KaniEvidenceVerdict::Pass => ExitCode::SUCCESS,
                mva1_kani_evidence::contract::KaniEvidenceVerdict::Fail
                | mva1_kani_evidence::contract::KaniEvidenceVerdict::Incomplete => {
                    ExitCode::from(1)
                }
            }
        }
        Err(error) => {
            eprintln!("mva1 kani evidence failed: {error}");
            ExitCode::from(1)
        }
    }
}
