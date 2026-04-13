use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = qemu_hardware_boundary_evidence::Cli::parse();
    match qemu_hardware_boundary_evidence::run(cli) {
        Ok(report) => {
            println!(
                "qemu-hardware-boundary-evidence verdict={:?} evidence_map={} serial={}",
                report.verdict, report.evidence_map_path, report.serial_log_path
            );
            match report.verdict {
                qemu_hardware_boundary_evidence::contracts::HardwareBoundaryVerdict::Pass => {
                    ExitCode::SUCCESS
                }
                qemu_hardware_boundary_evidence::contracts::HardwareBoundaryVerdict::Fail
                | qemu_hardware_boundary_evidence::contracts::HardwareBoundaryVerdict::Planned => {
                    ExitCode::from(1)
                }
            }
        }
        Err(error) => {
            eprintln!("qemu hardware-boundary evidence failed: {error}");
            ExitCode::from(1)
        }
    }
}
