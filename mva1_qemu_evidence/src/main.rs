use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = mva1_qemu_evidence::Cli::parse();
    match mva1_qemu_evidence::run(cli) {
        Ok(report) => {
            println!(
                "mva1-qemu-evidence verdict={:?} release_elf_hash={} report={}",
                report.verdict, report.binary_identity.release_elf_hash, report.report_path
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("mva1 qemu evidence failed: {error}");
            ExitCode::from(1)
        }
    }
}
