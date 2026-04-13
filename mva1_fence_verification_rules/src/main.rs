use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = mva1_fence_verification_rules::Cli::parse();
    match mva1_fence_verification_rules::run(cli) {
        Ok(report) => {
            println!(
                "mva1-fence-verification-rules verdict={:?} rules={} disassembly={}",
                report.verdict, report.rules_path, report.disassembly_path
            );
            match report.verdict {
                mva1_fence_verification_rules::contracts::FenceAuditVerdict::Pass
                | mva1_fence_verification_rules::contracts::FenceAuditVerdict::NotApplicable => {
                    ExitCode::SUCCESS
                }
                mva1_fence_verification_rules::contracts::FenceAuditVerdict::Fail => {
                    ExitCode::from(1)
                }
            }
        }
        Err(error) => {
            eprintln!("mva1 fence verification failed: {error}");
            ExitCode::from(1)
        }
    }
}
