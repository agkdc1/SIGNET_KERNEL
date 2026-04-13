#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

use ::std::ffi::OsString;
use ::std::fmt::{self, Write as _};
use ::std::fs;
use ::std::path::{Path, PathBuf};
use ::std::process::{Command, ExitStatus};

use crate::boot::bring_up_failure_matrix::{
    verify_transcript, BringUpVerificationReport, VerifyError as BringUpVerifyError,
};
use crate::microkernel_contracts::bring_up::BringUpMilestoneId;
use crate::microkernel_contracts::qemu_evidence::{QemuTerminalStatus, QEMU_EVIDENCE_MAGIC};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofStoryStep {
    pub checkpoint: &'static str,
    pub transcript_milestone: Option<BringUpMilestoneId>,
    pub implementation_milestones: &'static [&'static str],
    pub verification_artifact: &'static str,
    pub proof_statement: &'static str,
}

pub const PROOF_STORY: [ProofStoryStep; 8] = [
    ProofStoryStep {
        checkpoint: "reset",
        transcript_milestone: Some(BringUpMilestoneId::ResetVector),
        implementation_milestones: &["P17 Boot TCB Contract"],
        verification_artifact: "P18 transcript milestone `reset-vector`",
        proof_statement: "The machine reached the reset vector and emitted structured evidence before any higher-level initialization.",
    },
    ProofStoryStep {
        checkpoint: "assembly-entry",
        transcript_milestone: Some(BringUpMilestoneId::AssemblyEntry),
        implementation_milestones: &["P17 Boot TCB Contract"],
        verification_artifact: "P18 transcript milestone `assembly-entry`",
        proof_statement: "The hand-written boot path advanced past the reset shim into the controlled assembly handoff.",
    },
    ProofStoryStep {
        checkpoint: "rust-entry",
        transcript_milestone: Some(BringUpMilestoneId::RustEntry),
        implementation_milestones: &["P17 Boot TCB Contract"],
        verification_artifact: "P18 transcript milestone `rust-entry`",
        proof_statement: "Control reached Rust with the validated boot handoff contract intact.",
    },
    ProofStoryStep {
        checkpoint: "capability-memory-construction",
        transcript_milestone: Some(BringUpMilestoneId::PagingActivated),
        implementation_milestones: &[
            "P19 Rust Kernel Constructor",
            "P20 Real Paging Bring-Up",
        ],
        verification_artifact: "P18 transcript milestones `constructor-start`, `constructor-complete`, and `paging-activated`",
        proof_statement: "The root capability topology and virtual memory image were both constructed before execution continued.",
    },
    ProofStoryStep {
        checkpoint: "traps-live",
        transcript_milestone: Some(BringUpMilestoneId::TrapsLive),
        implementation_milestones: &[
            "P21 Trap Entry Shim Audit",
            "P22 Rust Trap Dispatch",
            "P23 Bring-Up Failure Matrix",
        ],
        verification_artifact: "P18 transcript milestone `traps-live`",
        proof_statement: "Trap-vector installation, Rust dispatch, and deterministic bring-up failure handling are live before user execution.",
    },
    ProofStoryStep {
        checkpoint: "first-user-execution",
        transcript_milestone: Some(BringUpMilestoneId::UserModeEntered),
        implementation_milestones: &["P24 Minimal Scheduler Transfer"],
        verification_artifact: "P18 transcript milestone `user-mode-entered`",
        proof_statement: "The first user instruction retired and control left the privileged bootstrap path.",
    },
    ProofStoryStep {
        checkpoint: "serial-success",
        transcript_milestone: Some(BringUpMilestoneId::BringUpSuccess),
        implementation_milestones: &[
            "P18 QEMU Evidence Channel",
            "P23 Bring-Up Failure Matrix",
        ],
        verification_artifact: "P18 terminal success record on the serial transcript",
        proof_statement: "The kernel emitted a terminal success proof record over the evidence UART after the full canonical milestone chain.",
    },
    ProofStoryStep {
        checkpoint: "sifive-test-success",
        transcript_milestone: None,
        implementation_milestones: &["P18 QEMU Evidence Channel"],
        verification_artifact: "Host process exit from the QEMU `sifive_test` finisher path",
        proof_statement: "QEMU exited through the `sifive_test` success path instead of timing out or terminating on an error.",
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuCommandBuilder {
    program: PathBuf,
    machine: String,
    cpu: String,
    memory: String,
    kernel: Option<PathBuf>,
    bios: Option<PathBuf>,
    extra_args: Vec<OsString>,
}

impl Default for QemuCommandBuilder {
    fn default() -> Self {
        Self {
            program: PathBuf::from("qemu-system-riscv64"),
            machine: String::from("virt"),
            cpu: String::from("rv64"),
            memory: String::from("256M"),
            kernel: None,
            bios: None,
            extra_args: Vec::new(),
        }
    }
}

impl QemuCommandBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = program.into();
        self
    }

    #[must_use]
    pub fn kernel(mut self, kernel: impl Into<PathBuf>) -> Self {
        self.kernel = Some(kernel.into());
        self
    }

    #[must_use]
    pub fn bios(mut self, bios: impl Into<PathBuf>) -> Self {
        self.bios = Some(bios.into());
        self
    }

    #[must_use]
    pub fn machine(mut self, machine: impl Into<String>) -> Self {
        self.machine = machine.into();
        self
    }

    #[must_use]
    pub fn cpu(mut self, cpu: impl Into<String>) -> Self {
        self.cpu = cpu.into();
        self
    }

    #[must_use]
    pub fn memory(mut self, memory: impl Into<String>) -> Self {
        self.memory = memory.into();
        self
    }

    #[must_use]
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.extra_args.push(arg.into());
        self
    }

    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.extra_args.extend(args.into_iter().map(Into::into));
        self
    }

    #[must_use]
    pub fn build(self) -> HarnessConfig {
        let mut args = vec![
            OsString::from("-machine"),
            OsString::from(self.machine),
            OsString::from("-cpu"),
            OsString::from(self.cpu),
            OsString::from("-m"),
            OsString::from(self.memory),
            OsString::from("-nographic"),
            OsString::from("-serial"),
            OsString::from("mon:stdio"),
            OsString::from("-display"),
            OsString::from("none"),
            OsString::from("-no-reboot"),
        ];
        if let Some(kernel) = self.kernel {
            args.push(OsString::from("-kernel"));
            args.push(kernel.into_os_string());
        }
        if let Some(bios) = self.bios {
            args.push(OsString::from("-bios"));
            args.push(bios.into_os_string());
        }
        args.extend(self.extra_args);
        HarnessConfig {
            program: self.program,
            args,
            transcript_path: None,
            raw_output_path: None,
            require_sifive_test_success: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessConfig {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub transcript_path: Option<PathBuf>,
    pub raw_output_path: Option<PathBuf>,
    pub require_sifive_test_success: bool,
}

impl HarnessConfig {
    #[must_use]
    pub fn command_line(&self) -> String {
        let mut rendered = String::new();
        rendered.push_str(self.program.to_string_lossy().as_ref());
        for arg in &self.args {
            rendered.push(' ');
            rendered.push_str(arg.to_string_lossy().as_ref());
        }
        rendered
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootProofReport {
    pub extracted_transcript: String,
    pub verification: BringUpVerificationReport,
    pub first_user_execution: bool,
    pub serial_success: bool,
    pub sifive_test_success: bool,
    pub proof_story: &'static [ProofStoryStep],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessRunReport {
    pub command_line: String,
    pub raw_output: String,
    pub exit_code: Option<i32>,
    pub boot_proof: BootProofReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootProofError {
    TranscriptMissingEvidence,
    TranscriptVerification(BringUpVerifyError),
    MissingMilestone {
        milestone: BringUpMilestoneId,
        description: &'static str,
    },
    SerialSuccessMissing {
        terminal_status: QemuTerminalStatus,
    },
    SifiveTestFailed {
        exit_code: Option<i32>,
    },
}

impl fmt::Display for BootProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TranscriptMissingEvidence => {
                f.write_str("no structured P18 evidence records were found in the transcript")
            }
            Self::TranscriptVerification(error) => {
                write!(f, "bring-up transcript verification failed: {error:?}")
            }
            Self::MissingMilestone {
                milestone,
                description,
            } => write!(
                f,
                "required milestone `{}` ({description}) was not observed",
                milestone.label()
            ),
            Self::SerialSuccessMissing { terminal_status } => write!(
                f,
                "serial transcript did not terminate with success (raw=0x{:08x})",
                terminal_status.raw()
            ),
            Self::SifiveTestFailed { exit_code } => {
                write!(
                    f,
                    "QEMU did not report sifive_test success (exit={exit_code:?})"
                )
            }
        }
    }
}

#[derive(Debug)]
pub enum HarnessError {
    Io {
        path: Option<PathBuf>,
        source: std::io::Error,
    },
    Spawn {
        program: PathBuf,
        source: std::io::Error,
    },
    Verification(BootProofError),
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                if let Some(path) = path {
                    write!(f, "I/O failure at {}: {source}", path.display())
                } else {
                    write!(f, "I/O failure: {source}")
                }
            }
            Self::Spawn { program, source } => {
                write!(f, "failed to start {}: {source}", program.display())
            }
            Self::Verification(error) => write!(f, "{error}"),
        }
    }
}

impl From<BootProofError> for HarnessError {
    fn from(value: BootProofError) -> Self {
        Self::Verification(value)
    }
}

#[must_use]
pub fn extract_evidence_transcript(raw_output: &str) -> String {
    let mut transcript = String::new();
    for line in raw_output.lines() {
        if let Some(record) = extract_evidence_record(line) {
            transcript.push_str(record);
            transcript.push('\n');
        }
    }
    transcript
}

#[must_use]
pub fn verify_boot_proof(
    raw_output: &str,
    sifive_test_success: bool,
) -> Result<BootProofReport, BootProofError> {
    let transcript = extract_evidence_transcript(raw_output);
    if transcript.is_empty() {
        return Err(BootProofError::TranscriptMissingEvidence);
    }

    let verification =
        verify_transcript(&transcript).map_err(BootProofError::TranscriptVerification)?;

    require_milestone(
        &verification,
        BringUpMilestoneId::ConstructorStart,
        "capability construction began",
    )?;
    require_milestone(
        &verification,
        BringUpMilestoneId::ConstructorComplete,
        "capability construction completed",
    )?;
    require_milestone(
        &verification,
        BringUpMilestoneId::PagingActivated,
        "memory construction completed",
    )?;
    require_milestone(
        &verification,
        BringUpMilestoneId::UserModeEntered,
        "first user execution",
    )?;

    if !verification.terminal_status.is_success() {
        return Err(BootProofError::SerialSuccessMissing {
            terminal_status: verification.terminal_status,
        });
    }
    if !sifive_test_success {
        return Err(BootProofError::SifiveTestFailed { exit_code: None });
    }

    Ok(BootProofReport {
        extracted_transcript: transcript,
        verification,
        first_user_execution: true,
        serial_success: true,
        sifive_test_success,
        proof_story: &PROOF_STORY,
    })
}

pub fn run_harness(config: &HarnessConfig) -> Result<HarnessRunReport, HarnessError> {
    let output = Command::new(&config.program)
        .args(&config.args)
        .output()
        .map_err(|source| HarnessError::Spawn {
            program: config.program.clone(),
            source,
        })?;

    let exit_code = output.status.code();
    let raw_output = combined_output(&output.stdout, &output.stderr);
    let sifive_test_success = exit_status_success(output.status);

    if let Some(path) = &config.raw_output_path {
        fs::write(path, &raw_output).map_err(|source| HarnessError::Io {
            path: Some(path.clone()),
            source,
        })?;
    }

    let proof = verify_boot_proof(
        &raw_output,
        !config.require_sifive_test_success || sifive_test_success,
    )
    .map_err(HarnessError::Verification)?;

    if let Some(path) = &config.transcript_path {
        fs::write(path, &proof.extracted_transcript).map_err(|source| HarnessError::Io {
            path: Some(path.clone()),
            source,
        })?;
    }

    Ok(HarnessRunReport {
        command_line: config.command_line(),
        raw_output,
        exit_code,
        boot_proof: proof,
    })
}

pub fn read_transcript_file(path: &Path) -> Result<String, HarnessError> {
    fs::read_to_string(path).map_err(|source| HarnessError::Io {
        path: Some(path.to_path_buf()),
        source,
    })
}

#[must_use]
pub fn render_summary(report: &BootProofReport, exit_code: Option<i32>) -> String {
    let mut summary = String::new();
    let _ = writeln!(
        summary,
        "boot-proof: serial={}, sifive_test={}, exit={exit_code:?}",
        report.serial_success, report.sifive_test_success
    );
    let _ = writeln!(summary, "milestones:");
    for milestone in &report.verification.milestones {
        let _ = writeln!(
            summary,
            "  - {} ({:04x})",
            milestone.label(),
            milestone.code()
        );
    }
    let _ = writeln!(summary, "proof-story:");
    for step in report.proof_story {
        let _ = writeln!(
            summary,
            "  - {}: {}",
            step.checkpoint, step.verification_artifact
        );
    }
    summary
}

fn require_milestone(
    verification: &BringUpVerificationReport,
    milestone: BringUpMilestoneId,
    description: &'static str,
) -> Result<(), BootProofError> {
    if verification
        .milestones
        .iter()
        .any(|observed| *observed == milestone)
    {
        Ok(())
    } else {
        Err(BootProofError::MissingMilestone {
            milestone,
            description,
        })
    }
}

fn extract_evidence_record(line: &str) -> Option<&str> {
    let start = line.find(QEMU_EVIDENCE_MAGIC)?;
    let candidate = line[start..].trim();
    if candidate.starts_with("P18|") && candidate.split('|').count() == 5 {
        Some(candidate)
    } else {
        None
    }
}

fn combined_output(stdout: &[u8], stderr: &[u8]) -> String {
    let mut combined = String::new();
    combined.push_str(String::from_utf8_lossy(stdout).as_ref());
    if !stdout.is_empty() && !stderr.is_empty() && !combined.ends_with('\n') {
        combined.push('\n');
    }
    combined.push_str(String::from_utf8_lossy(stderr).as_ref());
    combined
}

fn exit_status_success(status: ExitStatus) -> bool {
    status.success()
}

#[cfg(test)]
mod tests {
    use ::std::path::PathBuf;

    use super::{
        extract_evidence_transcript, read_transcript_file, run_harness, verify_boot_proof,
        HarnessConfig, QemuCommandBuilder,
    };

    fn fixture_path(relative: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
    }

    #[test]
    fn transcript_extraction_filters_noise() {
        let raw = read_transcript_file(&fixture_path("fixtures/success.raw.log"));
        let raw = match raw {
            Ok(value) => value,
            Err(error) => panic!("fixture should read: {error}"),
        };
        let transcript = extract_evidence_transcript(&raw);
        assert!(transcript.contains("P18|00000001|M|1000|reset-vector"));
        assert!(!transcript.contains("qemu-system-riscv64"));
    }

    #[test]
    fn verifier_accepts_success_fixture() {
        let raw = read_transcript_file(&fixture_path("fixtures/success.raw.log"));
        let raw = match raw {
            Ok(value) => value,
            Err(error) => panic!("fixture should read: {error}"),
        };
        let report = verify_boot_proof(&raw, true);
        let report = match report {
            Ok(value) => value,
            Err(error) => panic!("fixture should verify: {error}"),
        };
        assert!(report.serial_success);
        assert!(report.sifive_test_success);
        assert!(report.first_user_execution);
    }

    #[test]
    fn verifier_rejects_missing_first_user_execution() {
        let raw = read_transcript_file(&fixture_path("fixtures/missing_user_mode.raw.log"));
        let raw = match raw {
            Ok(value) => value,
            Err(error) => panic!("fixture should read: {error}"),
        };
        let error = verify_boot_proof(&raw, true);
        assert!(error.is_err());
    }

    #[test]
    fn verifier_rejects_malformed_transcript_even_when_sifive_reports_success() {
        let raw = read_transcript_file(&fixture_path("fixtures/malformed_success.raw.log"));
        let raw = match raw {
            Ok(value) => value,
            Err(error) => panic!("fixture should read: {error}"),
        };
        let error = verify_boot_proof(&raw, true);
        assert!(error.is_err());
    }

    #[test]
    fn run_harness_accepts_success_script() {
        let script = fixture_path("scripts/fake_qemu_success.sh");
        let config = HarnessConfig {
            program: PathBuf::from("bash"),
            args: vec![script.into_os_string()],
            transcript_path: None,
            raw_output_path: None,
            require_sifive_test_success: true,
        };

        let report = run_harness(&config);
        let report = match report {
            Ok(value) => value,
            Err(error) => panic!("run should verify: {error}"),
        };
        assert_eq!(report.exit_code, Some(0));
        assert!(report.boot_proof.sifive_test_success);
    }

    #[test]
    fn run_harness_rejects_sifive_failure() {
        let script = fixture_path("scripts/fake_qemu_sifive_fail.sh");
        let config = HarnessConfig {
            program: PathBuf::from("bash"),
            args: vec![script.into_os_string()],
            transcript_path: None,
            raw_output_path: None,
            require_sifive_test_success: true,
        };

        let result = run_harness(&config);
        assert!(result.is_err());
    }

    #[test]
    fn qemu_builder_renders_expected_defaults() {
        let config = QemuCommandBuilder::new()
            .kernel("kernel.elf")
            .arg("-d")
            .arg("guest_errors")
            .build();
        let command_line = config.command_line();
        assert!(command_line.contains("qemu-system-riscv64"));
        assert!(command_line.contains("-machine virt"));
        assert!(command_line.contains("-kernel kernel.elf"));
    }
}
