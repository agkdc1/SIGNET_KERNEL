use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = mva1_binary_provenance::Cli::parse();
    match mva1_binary_provenance::run(cli) {
        Ok(report) => {
            println!(
                "mva1-binary-provenance git_sha={} release_elf_hash={} report={}",
                report.record.git_sha,
                report.release_elf_hash,
                mva1_binary_provenance::REPORT_FILE
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("mva1 binary provenance failed: {error}");
            ExitCode::from(1)
        }
    }
}
