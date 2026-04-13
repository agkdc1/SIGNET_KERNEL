use clap::Parser;

fn main() {
    let cli = mva1_tcb_manifest::Cli::parse();
    match mva1_tcb_manifest::run_cli(cli) {
        Ok(mva1_tcb_manifest::CliOutcome::Generated(report)) => {
            println!(
                "verdict={:?} entries={} bundle_sha256={}",
                report.verdict,
                report.audited_entries.len(),
                report.manifest_bundle_sha256
            );
        }
        Ok(mva1_tcb_manifest::CliOutcome::Verified(report)) => {
            println!(
                "verified=true verdict={:?} artifacts_dir={} bundle_sha256={} summary_bytes={}",
                report.verdict,
                report.artifacts_dir.display(),
                report.bundle_sha256,
                report.summary_bytes
            );
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
