use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = mva1_objdump_audit_tool::Cli::parse();
    match mva1_objdump_audit_tool::run(cli) {
        Ok(report) => {
            println!(
                "mva1-objdump-audit-tool verdict={:?} elf_sha256={} report_rules={}",
                report.verdict,
                report.elf_sha256,
                report.rule_results.len()
            );
            match report.verdict {
                mva1_objdump_audit_tool::contracts::ObjdumpAuditVerdict::Pass => ExitCode::SUCCESS,
                mva1_objdump_audit_tool::contracts::ObjdumpAuditVerdict::Fail => ExitCode::from(1),
            }
        }
        Err(error) => {
            eprintln!("mva1 objdump audit failed: {error}");
            ExitCode::from(1)
        }
    }
}
