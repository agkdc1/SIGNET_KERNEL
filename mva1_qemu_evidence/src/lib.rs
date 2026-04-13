#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::ffi::OsString;
use std::fmt::{self, Write};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use sha2::{Digest, Sha256};

#[path = "../../contracts/qemu_hardware_boundary_evidence.rs"]
pub mod contract;

use contract::{
    HardwareBoundaryEvidenceEvent, HardwareBoundaryEvidenceKind, HardwareBoundaryVerdict,
    QemuTranscriptBinaryIdentity, QemuTranscriptEvidenceReport, QemuTranscriptTerminalEvidence,
    QemuVirtMachineProfile, QEMU_HARDWARE_BOUNDARY_EVIDENCE_MAGIC,
    QEMU_HARDWARE_BOUNDARY_SCHEMA_VERSION,
};

const DEFAULT_ARTIFACTS_DIR: &str = "artifacts/latest";
const DEFAULT_RELEASE_ELF: &str =
    "../target/riscv64gc-unknown-none-elf/release/kernel-qemu-virt-boot";
const DEFAULT_CONTRACT_MANIFEST: &str = "mva1-qemu-evidence-contract.json";
const DEFAULT_TARGET: &str = "riscv64gc-unknown-none-elf";
const DEFAULT_PACKAGE: &str = "kernel-qemu-virt-boot";
const DEFAULT_BOOT_SIGNAL: &str = "BOOT";

pub const REPORT_FILE: &str = "qemu-transcript-evidence.json";
pub const SERIAL_LOG_FILE: &str = "serial.log";
pub const TRANSCRIPT_LOG_FILE: &str = "p18-transcript.log";
pub const SUMMARY_FILE: &str = "summary.md";
pub const BUILD_LOG_FILE: &str = "build.log";

type QemuValidationOutput = (
    String,
    Vec<String>,
    Option<QemuVirtMachineProfile>,
    Option<i32>,
    String,
);

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
    #[arg(long, default_value = DEFAULT_RELEASE_ELF)]
    pub release_elf: PathBuf,
    #[arg(long, default_value = DEFAULT_CONTRACT_MANIFEST)]
    pub contract_manifest: PathBuf,
    #[arg(long)]
    pub serial_input: Option<PathBuf>,
    #[arg(long, default_value = "qemu-system-riscv64")]
    pub qemu: PathBuf,
    #[arg(long, default_value = "cargo")]
    pub cargo: PathBuf,
    #[arg(long, default_value = "timeout")]
    pub timeout: PathBuf,
    #[arg(long, default_value_t = 10)]
    pub timeout_seconds: u64,
    #[arg(long, default_value_t = false)]
    pub skip_build: bool,
    #[arg(long, default_value_t = false)]
    pub bios_none: bool,
    #[arg(long, default_value = DEFAULT_TARGET)]
    pub target: String,
    #[arg(long, default_value = DEFAULT_PACKAGE)]
    pub package: String,
    #[arg(long, default_value = DEFAULT_BOOT_SIGNAL)]
    pub boot_signal: String,
}

#[derive(Debug)]
pub enum EvidenceError {
    InvalidConfig(String),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    CommandFailed {
        program: String,
        args: Vec<String>,
        code: Option<i32>,
        log_path: PathBuf,
    },
    Time(std::time::SystemTimeError),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(detail) => write!(f, "invalid qemu evidence config: {detail}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(f, "failed to serialize {}: {source}", path.display())
            }
            Self::CommandFailed {
                program,
                args,
                code,
                log_path,
            } => write!(
                f,
                "command `{program} {}` failed with code {:?}; see {}",
                args.join(" "),
                code,
                log_path.display()
            ),
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

pub fn run(cli: Cli) -> Result<QemuTranscriptEvidenceReport, EvidenceError> {
    validate_cli(&cli)?;
    let component_root = component_root()?;
    let workspace_root = component_root
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| EvidenceError::InvalidConfig("component root has no parent".to_string()))?;
    let artifacts_dir = absolutize(&component_root, &cli.artifacts_dir);
    fs::create_dir_all(&artifacts_dir).map_err(|source| EvidenceError::Io {
        path: artifacts_dir.clone(),
        source,
    })?;

    let contract_manifest = absolutize(&component_root, &cli.contract_manifest);
    let evidence_contract = load_evidence_contract(&contract_manifest)?;
    validate_evidence_contract(&evidence_contract, &cli)?;

    let release_elf = absolutize(&component_root, &cli.release_elf);
    if cli.serial_input.is_none() && !cli.skip_build {
        build_release_elf(&cli, &workspace_root, &artifacts_dir)?;
    }
    validate_release_elf(&release_elf)?;

    let (source, qemu_command, qemu_machine_profile, qemu_exit_code, serial) =
        match &cli.serial_input {
            Some(serial_input) => {
                let path = absolutize(&component_root, serial_input);
                let serial = fs::read_to_string(&path).map_err(|source| EvidenceError::Io {
                    path: path.clone(),
                    source,
                })?;
                (
                    format!("serial-input:{}", path.display()),
                    Vec::new(),
                    None,
                    None,
                    serial,
                )
            }
            None => run_qemu_validation(&cli, &evidence_contract, &release_elf, &artifacts_dir)?,
        };

    let serial_log_path = artifacts_dir.join(SERIAL_LOG_FILE);
    let transcript_log_path = artifacts_dir.join(TRANSCRIPT_LOG_FILE);
    let report_path = artifacts_dir.join(REPORT_FILE);
    let summary_path = artifacts_dir.join(SUMMARY_FILE);
    let transcript = extract_transcript(&serial);
    fs::write(&serial_log_path, &serial).map_err(|source| EvidenceError::Io {
        path: serial_log_path.clone(),
        source,
    })?;
    fs::write(&transcript_log_path, &transcript).map_err(|source| EvidenceError::Io {
        path: transcript_log_path.clone(),
        source,
    })?;

    let ordered_transcript = parse_evidence_events(&transcript);
    let required_labels_observed =
        required_labels_observed(&ordered_transcript, &evidence_contract.required_events);
    let missing_required_labels =
        missing_required_labels(&ordered_transcript, &evidence_contract.required_events);
    let terminal_evidence = terminal_evidence(&ordered_transcript, qemu_exit_code);
    let boot_signal_observed = serial.contains(&cli.boot_signal);
    let binary_identity = QemuTranscriptBinaryIdentity {
        release_elf_path: release_elf.display().to_string(),
        release_elf_hash: sha256_file_hex(&release_elf)?,
        release_elf_size_bytes: fs::metadata(&release_elf)
            .map_err(|source| EvidenceError::Io {
                path: release_elf.clone(),
                source,
            })?
            .len(),
        package: cli.package.clone(),
        target: cli.target.clone(),
    };
    let generated_at = generated_at_now()?;
    let collection_notes = collection_notes(
        &ordered_transcript,
        &missing_required_labels,
        &terminal_evidence,
        boot_signal_observed,
        qemu_exit_code,
    );
    let verdict = transcript_verdict(
        &ordered_transcript,
        &missing_required_labels,
        &terminal_evidence,
        boot_signal_observed,
        qemu_exit_code,
    );
    let serial_sha256 = sha256_bytes_hex(serial.as_bytes());
    let transcript_sha256 = sha256_bytes_hex(transcript.as_bytes());

    let report = QemuTranscriptEvidenceReport {
        schema_version: QEMU_HARDWARE_BOUNDARY_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        verdict,
        source,
        qemu_command,
        qemu_machine_profile,
        evidence_contract_path: contract_manifest.display().to_string(),
        evidence_contract_sha256: sha256_file_hex(&contract_manifest)?,
        binary_identity,
        terminal_evidence,
        boot_signal_observed,
        boot_signal: cli.boot_signal,
        required_labels_observed,
        missing_required_labels,
        ordered_transcript,
        serial_log_path: serial_log_path.display().to_string(),
        transcript_log_path: transcript_log_path.display().to_string(),
        report_path: report_path.display().to_string(),
        serial_sha256,
        transcript_sha256,
        collection_notes,
    };

    write_json(&report_path, &report)?;
    fs::write(&summary_path, render_summary(&report)).map_err(|source| EvidenceError::Io {
        path: summary_path,
        source,
    })?;

    Ok(report)
}

fn validate_cli(cli: &Cli) -> Result<(), EvidenceError> {
    if cli.timeout_seconds == 0 {
        return Err(EvidenceError::InvalidConfig(
            "timeout_seconds must be nonzero".to_string(),
        ));
    }
    if cli.boot_signal.is_empty() {
        return Err(EvidenceError::InvalidConfig(
            "boot_signal must be nonempty".to_string(),
        ));
    }
    Ok(())
}

fn build_release_elf(
    cli: &Cli,
    workspace_root: &Path,
    artifacts_dir: &Path,
) -> Result<(), EvidenceError> {
    let args = [
        "build",
        "-p",
        cli.package.as_str(),
        "--release",
        "--target",
        cli.target.as_str(),
    ];
    let output = Command::new(&cli.cargo)
        .args(args)
        .current_dir(workspace_root)
        .output()
        .map_err(|source| EvidenceError::Io {
            path: cli.cargo.clone(),
            source,
        })?;
    let log_path = artifacts_dir.join(BUILD_LOG_FILE);
    fs::write(&log_path, combined_output(&output.stdout, &output.stderr)).map_err(|source| {
        EvidenceError::Io {
            path: log_path.clone(),
            source,
        }
    })?;
    if !output.status.success() {
        return Err(EvidenceError::CommandFailed {
            program: cli.cargo.display().to_string(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
            code: output.status.code(),
            log_path,
        });
    }
    Ok(())
}

fn run_qemu_validation(
    cli: &Cli,
    evidence_contract: &EvidenceContract,
    release_elf: &Path,
    artifacts_dir: &Path,
) -> Result<QemuValidationOutput, EvidenceError> {
    let qemu_args = qemu_args(cli, evidence_contract, release_elf);
    let machine_profile =
        validate_qemu_machine_profile(cli, evidence_contract, release_elf, &qemu_args)?;
    let timeout_args = timeout_args(cli, &qemu_args);
    let output = Command::new(&cli.timeout)
        .args(&timeout_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|source| EvidenceError::Io {
            path: cli.timeout.clone(),
            source,
        })?;
    let serial = combined_output(&output.stdout, &output.stderr);
    let qemu_log_path = artifacts_dir.join("qemu-run.log");
    fs::write(&qemu_log_path, &serial).map_err(|source| EvidenceError::Io {
        path: qemu_log_path,
        source,
    })?;
    let rendered = rendered_command(&cli.timeout, &timeout_args);
    Ok((
        "qemu".to_string(),
        rendered,
        Some(machine_profile),
        output.status.code(),
        serial,
    ))
}

fn qemu_args(cli: &Cli, evidence_contract: &EvidenceContract, release_elf: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        cli.qemu.as_os_str().to_os_string(),
        "-machine".into(),
        evidence_contract.required_machine.as_str().into(),
        "-nographic".into(),
    ];
    if cli.bios_none {
        args.push("-bios".into());
        args.push("none".into());
    }
    args.push("-kernel".into());
    args.push(release_elf.as_os_str().to_os_string());
    args
}

fn validate_qemu_machine_profile(
    cli: &Cli,
    evidence_contract: &EvidenceContract,
    release_elf: &Path,
    qemu_args: &[OsString],
) -> Result<QemuVirtMachineProfile, EvidenceError> {
    let rendered: Vec<String> = qemu_args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let kernel_path = release_elf.display().to_string();
    let expected = QemuVirtMachineProfile {
        qemu_binary: cli.qemu.display().to_string(),
        machine: evidence_contract.required_machine.clone(),
        nographic: true,
        bios: cli.bios_none.then(|| "none".to_string()),
        kernel_path,
        validated_args: rendered.clone(),
    };

    let required_arg_refs: Vec<&str> = evidence_contract
        .required_qemu_args
        .iter()
        .map(String::as_str)
        .collect();
    if !contains_ordered_args(&rendered, &required_arg_refs) {
        return Err(EvidenceError::InvalidConfig(format!(
            "QEMU command does not contain required machine profile args: {}",
            evidence_contract.required_qemu_args.join(" ")
        )));
    }
    if !contains_ordered_args(&rendered, &["-kernel", expected.kernel_path.as_str()]) {
        return Err(EvidenceError::InvalidConfig(format!(
            "QEMU command does not bind expected release ELF with -kernel {}",
            expected.kernel_path
        )));
    }
    if cli.bios_none && !contains_ordered_args(&rendered, &["-bios", "none"]) {
        return Err(EvidenceError::InvalidConfig(
            "QEMU command requested bios_none but did not contain `-bios none`".to_string(),
        ));
    }
    Ok(expected)
}

fn contains_ordered_args(args: &[String], required: &[&str]) -> bool {
    if required.is_empty() {
        return true;
    }
    args.windows(required.len()).any(|window| {
        window
            .iter()
            .map(String::as_str)
            .eq(required.iter().copied())
    })
}

fn timeout_args(cli: &Cli, qemu_args: &[OsString]) -> Vec<OsString> {
    let mut args = vec![
        "--signal=TERM".into(),
        "--kill-after=1s".into(),
        format!("{}s", cli.timeout_seconds).into(),
    ];
    args.extend(qemu_args.iter().cloned());
    args
}

fn rendered_command(program: &Path, args: &[OsString]) -> Vec<String> {
    let mut rendered = Vec::with_capacity(args.len() + 1);
    rendered.push(program.display().to_string());
    rendered.extend(args.iter().map(|arg| arg.to_string_lossy().into_owned()));
    rendered
}

#[must_use]
pub fn extract_transcript(serial: &str) -> String {
    let mut transcript = String::new();
    for line in serial.lines() {
        if line.starts_with(QEMU_HARDWARE_BOUNDARY_EVIDENCE_MAGIC) {
            transcript.push_str(line);
            transcript.push('\n');
        }
    }
    transcript
}

#[must_use]
pub fn parse_evidence_events(transcript: &str) -> Vec<HardwareBoundaryEvidenceEvent> {
    let mut events = Vec::new();
    for line in transcript.lines() {
        let fields: Vec<&str> = line.split('|').collect();
        if fields.len() != 5 || fields[0] != QEMU_HARDWARE_BOUNDARY_EVIDENCE_MAGIC {
            continue;
        }
        let Some(kind) = HardwareBoundaryEvidenceKind::from_tag(fields[2]) else {
            continue;
        };
        let Ok(sequence) = u32::from_str_radix(fields[1], 16) else {
            continue;
        };
        if fields[3].len() != 4 || !fields[3].chars().all(|ch| ch.is_ascii_hexdigit()) {
            continue;
        }
        events.push(HardwareBoundaryEvidenceEvent {
            sequence,
            kind,
            code_hex: fields[3].to_ascii_uppercase(),
            label: fields[4].to_string(),
            raw_line: line.to_string(),
        });
    }
    events
}

fn terminal_evidence(
    events: &[HardwareBoundaryEvidenceEvent],
    qemu_exit_code: Option<i32>,
) -> Option<QemuTranscriptTerminalEvidence> {
    let terminal = events.iter().find(|event| {
        matches!(
            event.kind,
            HardwareBoundaryEvidenceKind::Success | HardwareBoundaryEvidenceKind::Failure
        )
    })?;
    Some(QemuTranscriptTerminalEvidence {
        terminal_kind: terminal.kind,
        terminal_code_hex: terminal.code_hex.clone(),
        terminal_label: terminal.label.clone(),
        terminal_raw_line: terminal.raw_line.clone(),
        qemu_exit_code,
        pass_status_observed: terminal.kind == HardwareBoundaryEvidenceKind::Success
            && terminal.code_hex == "0000"
            && terminal.label == "success",
        fail_status_observed: terminal.kind == HardwareBoundaryEvidenceKind::Failure,
    })
}

fn transcript_verdict(
    events: &[HardwareBoundaryEvidenceEvent],
    missing_required_labels: &[String],
    terminal_evidence: &Option<QemuTranscriptTerminalEvidence>,
    boot_signal_observed: bool,
    qemu_exit_code: Option<i32>,
) -> HardwareBoundaryVerdict {
    let terminal_pass = terminal_evidence
        .as_ref()
        .map(|terminal| terminal.pass_status_observed && !terminal.fail_status_observed)
        .unwrap_or(false);
    let qemu_exit_ok = qemu_exit_code.map(|code| code == 0).unwrap_or(true);
    if boot_signal_observed
        && missing_required_labels.is_empty()
        && terminal_pass
        && terminal_is_last(events)
        && sequences_strictly_increase(events)
        && qemu_exit_ok
    {
        HardwareBoundaryVerdict::Pass
    } else {
        HardwareBoundaryVerdict::Fail
    }
}

fn collection_notes(
    events: &[HardwareBoundaryEvidenceEvent],
    missing_required_labels: &[String],
    terminal_evidence: &Option<QemuTranscriptTerminalEvidence>,
    boot_signal_observed: bool,
    qemu_exit_code: Option<i32>,
) -> Vec<String> {
    let mut notes = Vec::new();
    notes.push(
        "QEMU transcript evidence is hardware-boundary execution evidence, not a Coq refinement proof"
            .to_string(),
    );
    if !boot_signal_observed {
        notes.push("serial transcript did not contain the required BOOT signal".to_string());
    }
    if !missing_required_labels.is_empty() {
        notes.push(format!(
            "missing required P18 labels: {}",
            missing_required_labels.join(",")
        ));
    }
    if !sequences_strictly_increase(events) {
        notes.push("P18 event sequence numbers were not strictly increasing".to_string());
    }
    if !terminal_is_last(events) {
        notes.push("terminal success/failure P18 record was not the final P18 record".to_string());
    }
    match terminal_evidence {
        Some(terminal) if terminal.fail_status_observed => {
            notes.push(format!(
                "explicit failure record observed: {}",
                terminal.terminal_raw_line
            ));
        }
        Some(terminal) if terminal.pass_status_observed => {
            notes.push("explicit terminal pass record observed".to_string());
        }
        Some(terminal) => notes.push(format!(
            "terminal record did not match pass/fail contract: {}",
            terminal.terminal_raw_line
        )),
        None => notes.push("no terminal success/failure P18 record observed".to_string()),
    }
    if let Some(code) = qemu_exit_code {
        if code != 0 {
            notes.push(format!("QEMU process exited with nonzero status {code}"));
        }
    }
    notes
}

fn required_labels_observed(
    events: &[HardwareBoundaryEvidenceEvent],
    required_events: &[RequiredEvent],
) -> Vec<String> {
    required_events
        .iter()
        .filter(|required| {
            events.iter().any(|event| {
                event.sequence == required.sequence
                    && event.kind == required.kind
                    && event.code_hex.eq_ignore_ascii_case(&required.code_hex)
                    && event.label == required.label
            })
        })
        .map(|required| required.label.clone())
        .collect()
}

fn missing_required_labels(
    events: &[HardwareBoundaryEvidenceEvent],
    required_events: &[RequiredEvent],
) -> Vec<String> {
    required_events
        .iter()
        .filter(|required| {
            !events.iter().any(|event| {
                event.sequence == required.sequence
                    && event.kind == required.kind
                    && event.code_hex.eq_ignore_ascii_case(&required.code_hex)
                    && event.label == required.label
            })
        })
        .map(|required| required.label.clone())
        .collect()
}

fn terminal_is_last(events: &[HardwareBoundaryEvidenceEvent]) -> bool {
    match events.last() {
        Some(last) => matches!(
            last.kind,
            HardwareBoundaryEvidenceKind::Success | HardwareBoundaryEvidenceKind::Failure
        ),
        None => false,
    }
}

fn sequences_strictly_increase(events: &[HardwareBoundaryEvidenceEvent]) -> bool {
    events
        .windows(2)
        .all(|window| window[0].sequence < window[1].sequence)
}

#[derive(Debug, Clone, serde::Deserialize)]
struct EvidenceContract {
    schema_version: u32,
    required_machine: String,
    required_qemu_args: Vec<String>,
    required_boot_signal: String,
    required_events: Vec<RequiredEvent>,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct RequiredEvent {
    sequence: u32,
    kind: HardwareBoundaryEvidenceKind,
    code_hex: String,
    label: String,
}

fn load_evidence_contract(path: &Path) -> Result<EvidenceContract, EvidenceError> {
    let bytes = fs::read(path).map_err(|source| EvidenceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|source| EvidenceError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn validate_evidence_contract(contract: &EvidenceContract, cli: &Cli) -> Result<(), EvidenceError> {
    if contract.schema_version != QEMU_HARDWARE_BOUNDARY_SCHEMA_VERSION {
        return Err(EvidenceError::InvalidConfig(format!(
            "contract schema_version {} does not match expected {}",
            contract.schema_version, QEMU_HARDWARE_BOUNDARY_SCHEMA_VERSION
        )));
    }
    if contract.required_machine != "virt" {
        return Err(EvidenceError::InvalidConfig(format!(
            "MVA-1 QEMU evidence must use `virt`, got `{}`",
            contract.required_machine
        )));
    }
    if contract.required_boot_signal != cli.boot_signal {
        return Err(EvidenceError::InvalidConfig(format!(
            "CLI boot_signal `{}` does not match contract required_boot_signal `{}`",
            cli.boot_signal, contract.required_boot_signal
        )));
    }
    if !contains_ordered_args(
        &contract.required_qemu_args,
        &["-machine", contract.required_machine.as_str()],
    ) {
        return Err(EvidenceError::InvalidConfig(
            "contract required_qemu_args must include `-machine virt`".to_string(),
        ));
    }
    if !contract
        .required_qemu_args
        .iter()
        .any(|arg| arg == "-nographic")
    {
        return Err(EvidenceError::InvalidConfig(
            "contract required_qemu_args must include `-nographic`".to_string(),
        ));
    }
    if contract.required_events.is_empty() {
        return Err(EvidenceError::InvalidConfig(
            "contract required_events must be nonempty".to_string(),
        ));
    }
    for event in &contract.required_events {
        if event.code_hex.len() != 4 || !event.code_hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(EvidenceError::InvalidConfig(format!(
                "required event `{}` has invalid code_hex `{}`",
                event.label, event.code_hex
            )));
        }
        if event.label.is_empty() {
            return Err(EvidenceError::InvalidConfig(
                "required event labels must be nonempty".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_release_elf(release_elf: &Path) -> Result<(), EvidenceError> {
    if !release_elf.is_file() {
        return Err(EvidenceError::InvalidConfig(format!(
            "release ELF does not exist: {}",
            release_elf.display()
        )));
    }
    Ok(())
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), EvidenceError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| EvidenceError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, json).map_err(|source| EvidenceError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn render_summary(report: &QemuTranscriptEvidenceReport) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "# MVA-1 QEMU Transcript Evidence");
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "- schema_version: {}", report.schema_version);
    let _ = writeln!(rendered, "- generated_at_utc: {}", report.generated_at_utc);
    let _ = writeln!(rendered, "- verdict: {:?}", report.verdict);
    let _ = writeln!(rendered, "- source: {}", report.source);
    let _ = writeln!(
        rendered,
        "- release_elf: {}",
        report.binary_identity.release_elf_path
    );
    let _ = writeln!(
        rendered,
        "- release_elf_hash: {}",
        report.binary_identity.release_elf_hash
    );
    let _ = writeln!(
        rendered,
        "- boot_signal_observed: {}",
        report.boot_signal_observed
    );
    let _ = writeln!(
        rendered,
        "- evidence_contract: {}",
        report.evidence_contract_path
    );
    let _ = writeln!(
        rendered,
        "- evidence_contract_sha256: {}",
        report.evidence_contract_sha256
    );
    if let Some(profile) = &report.qemu_machine_profile {
        let _ = writeln!(rendered, "- qemu_machine: {}", profile.machine);
        let _ = writeln!(rendered, "- qemu_nographic: {}", profile.nographic);
        if let Some(bios) = &profile.bios {
            let _ = writeln!(rendered, "- qemu_bios: {bios}");
        }
    }
    let _ = writeln!(rendered, "- serial_log: {}", report.serial_log_path);
    let _ = writeln!(rendered, "- transcript_log: {}", report.transcript_log_path);
    if let Some(terminal) = &report.terminal_evidence {
        let _ = writeln!(
            rendered,
            "- terminal: {:?} {} {}",
            terminal.terminal_kind, terminal.terminal_code_hex, terminal.terminal_label
        );
        if let Some(code) = terminal.qemu_exit_code {
            let _ = writeln!(rendered, "- qemu_exit_code: {code}");
        }
    }
    for note in &report.collection_notes {
        let _ = writeln!(rendered, "- note: {note}");
    }
    rendered
}

fn sha256_file_hex(path: &Path) -> Result<String, EvidenceError> {
    let bytes = fs::read(path).map_err(|source| EvidenceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(sha256_bytes_hex(&bytes))
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut rendered = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(rendered, "{byte:02x}");
    }
    rendered
}

fn combined_output(stdout: &[u8], stderr: &[u8]) -> String {
    let mut combined = String::from_utf8_lossy(stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(stderr));
    combined
}

struct GeneratedAt {
    unix_seconds: u64,
    utc_iso8601: String,
}

fn generated_at_now() -> Result<GeneratedAt, EvidenceError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(EvidenceError::Time)?
        .as_secs();
    Ok(GeneratedAt {
        unix_seconds,
        utc_iso8601: unix_seconds_to_utc_iso8601(unix_seconds),
    })
}

fn unix_seconds_to_utc_iso8601(unix_seconds: u64) -> String {
    let days = unix_seconds / 86_400;
    let seconds_in_day = unix_seconds % 86_400;
    let hour = seconds_in_day / 3_600;
    let minute = (seconds_in_day % 3_600) / 60;
    let second = seconds_in_day % 60;
    let (year, month, day) = civil_date_from_unix_days(days);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_date_from_unix_days(days: u64) -> (i128, u64, u64) {
    let z = i128::from(days) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_param = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_param + 2) / 5 + 1;
    let month = month_param + if month_param < 10 { 3 } else { -9 };
    let adjusted_year = year + if month <= 2 { 1 } else { 0 };

    (adjusted_year, month as u64, day as u64)
}

fn component_root() -> Result<PathBuf, EvidenceError> {
    std::env::current_dir()
        .map(|cwd| {
            if cwd.ends_with("mva1_qemu_evidence") {
                cwd
            } else {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            }
        })
        .map_err(|source| EvidenceError::Io {
            path: PathBuf::from("."),
            source,
        })
}

fn absolutize(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{
        extract_transcript, parse_evidence_events, run, sha256_bytes_hex,
        unix_seconds_to_utc_iso8601, Cli, HardwareBoundaryVerdict, DEFAULT_CONTRACT_MANIFEST,
    };

    const SERIAL: &str = "P18|00000001|M|1000|reset-vector\n\
P18|00000002|M|1100|assembly-entry\n\
BOOT OK\n\
P18|00000003|M|1200|rust-entry\n\
P18|00000004|M|1300|constructor-start\n\
P18|00000005|M|1310|constructor-complete\n\
P18|00000006|M|1400|paging-activated\n\
P18|00000007|M|1500|traps-live\n\
P18|00000008|M|1600|user-image-ready\n\
P18|00000009|M|1610|user-context-ready\n\
P18|0000000A|M|1700|user-mode-entered\n\
P18|0000000B|M|1710|user-trap-handled\n\
P18|0000000C|M|1FFF|bring-up-success\n\
P18|0000000D|S|0000|success\n";

    #[test]
    fn transcript_extraction_filters_non_p18_serial_lines() {
        let transcript = extract_transcript(SERIAL);
        assert!(transcript.contains("P18|00000001|M|1000|reset-vector"));
        assert!(!transcript.contains("BOOT OK"));
        assert_eq!(parse_evidence_events(&transcript).len(), 13);
    }

    #[test]
    fn hashes_bytes_as_lowercase_sha256() {
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn formats_unix_timestamp_as_utc_iso8601() {
        assert_eq!(unix_seconds_to_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            unix_seconds_to_utc_iso8601(1_714_984_496),
            "2024-05-06T08:34:56Z"
        );
    }

    #[test]
    fn run_from_serial_input_writes_bound_evidence() {
        let temp = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let serial_input = temp.path().join("serial-input.log");
        let release_elf = temp.path().join("kernel-qemu-virt-boot");
        let artifacts_dir = temp.path().join("artifacts");
        fs::write(&serial_input, SERIAL).unwrap_or_else(|error| panic!("write serial: {error}"));
        fs::write(&release_elf, b"fake-elf").unwrap_or_else(|error| panic!("write elf: {error}"));

        let report = run(Cli {
            artifacts_dir: artifacts_dir.clone(),
            release_elf,
            contract_manifest: DEFAULT_CONTRACT_MANIFEST.into(),
            serial_input: Some(serial_input),
            qemu: "qemu-system-riscv64".into(),
            cargo: "cargo".into(),
            timeout: "timeout".into(),
            timeout_seconds: 10,
            skip_build: true,
            bios_none: false,
            target: "riscv64gc-unknown-none-elf".to_string(),
            package: "kernel-qemu-virt-boot".to_string(),
            boot_signal: "BOOT".to_string(),
        })
        .unwrap_or_else(|error| panic!("run evidence: {error}"));

        assert_eq!(report.verdict, HardwareBoundaryVerdict::Pass);
        assert!(report.boot_signal_observed);
        assert!(report.terminal_evidence.is_some());
        assert_eq!(report.required_labels_observed.len(), 13);
        assert!(report.missing_required_labels.is_empty());
        assert!(artifacts_dir.join("serial.log").is_file());
        assert!(artifacts_dir.join("p18-transcript.log").is_file());
        assert!(artifacts_dir
            .join("qemu-transcript-evidence.json")
            .is_file());
        assert!(artifacts_dir.join("summary.md").is_file());
    }

    #[test]
    fn missing_boot_signal_fails_even_with_terminal_success() {
        let temp = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let serial_input = temp.path().join("serial-input.log");
        let release_elf = temp.path().join("kernel-qemu-virt-boot");
        let artifacts_dir = temp.path().join("artifacts");
        fs::write(&serial_input, SERIAL.replace("BOOT OK\n", ""))
            .unwrap_or_else(|error| panic!("write serial: {error}"));
        fs::write(&release_elf, b"fake-elf").unwrap_or_else(|error| panic!("write elf: {error}"));

        let report = run(Cli {
            artifacts_dir,
            release_elf,
            contract_manifest: DEFAULT_CONTRACT_MANIFEST.into(),
            serial_input: Some(serial_input),
            qemu: "qemu-system-riscv64".into(),
            cargo: "cargo".into(),
            timeout: "timeout".into(),
            timeout_seconds: 10,
            skip_build: true,
            bios_none: false,
            target: "riscv64gc-unknown-none-elf".to_string(),
            package: "kernel-qemu-virt-boot".to_string(),
            boot_signal: "BOOT".to_string(),
        })
        .unwrap_or_else(|error| panic!("run evidence: {error}"));

        assert_eq!(report.verdict, HardwareBoundaryVerdict::Fail);
        assert!(!report.boot_signal_observed);
    }
}
