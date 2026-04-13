#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;

#[path = "../../contracts/qemu_hardware_boundary_evidence.rs"]
pub mod contracts;

use contracts::{
    HardwareBoundaryCaseResult, HardwareBoundaryEvidenceCase, HardwareBoundaryEvidenceEvent,
    HardwareBoundaryEvidenceKind, HardwareBoundaryEvidenceReport,
    HardwareBoundaryEvidenceRequirement, HardwareBoundaryVerdict,
    QEMU_HARDWARE_BOUNDARY_EVIDENCE_MAGIC, QEMU_HARDWARE_BOUNDARY_SCHEMA_VERSION,
};

const DEFAULT_ARTIFACTS_DIR: &str = "artifacts/latest";
const DEFAULT_FIXTURE: &str = "../kernel/qemu_virt_boot/fixtures/expected_success.raw.log";
const DEFAULT_TARGET: &str = "riscv64gc-unknown-none-elf";
const DEFAULT_PACKAGE: &str = "kernel-qemu-virt-boot";
const SERIAL_FILE: &str = "serial.log";
const REPORT_FILE: &str = "report.json";
const EVIDENCE_MAP_FILE: &str = "evidence-map.json";
const SUMMARY_FILE: &str = "summary.md";

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
    #[arg(long)]
    pub serial_input: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub run_qemu: bool,
    #[arg(long, default_value = "qemu-system-riscv64")]
    pub qemu: PathBuf,
    #[arg(long, default_value = "cargo")]
    pub cargo: PathBuf,
    #[arg(long, default_value = DEFAULT_TARGET)]
    pub target: String,
    #[arg(long, default_value = DEFAULT_PACKAGE)]
    pub package: String,
    #[arg(long, default_value_t = 10)]
    pub timeout_seconds: u64,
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
        code: Option<i32>,
        log_path: PathBuf,
    },
    Time(std::time::SystemTimeError),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(detail) => write!(f, "invalid evidence config: {detail}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(f, "failed to serialize {}: {source}", path.display())
            }
            Self::CommandFailed {
                program,
                code,
                log_path,
            } => write!(
                f,
                "command `{program}` failed with code {:?}; see {}",
                code,
                log_path.display()
            ),
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

pub fn run(cli: Cli) -> Result<HardwareBoundaryEvidenceReport, EvidenceError> {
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

    let qemu_run = if cli.run_qemu {
        Some(run_qemu_validation(&cli, &workspace_root, &artifacts_dir)?)
    } else {
        None
    };

    let (source, qemu_command, qemu_exit_code, serial) = if let Some(run) = qemu_run {
        (
            "qemu".to_string(),
            run.qemu_command,
            Some(run.exit_code),
            run.serial,
        )
    } else {
        let serial_path = cli
            .serial_input
            .clone()
            .unwrap_or_else(|| component_root.join(DEFAULT_FIXTURE));
        let serial = fs::read_to_string(&serial_path).map_err(|source| EvidenceError::Io {
            path: serial_path.clone(),
            source,
        })?;
        (
            format!("serial-input:{}", serial_path.display()),
            Vec::new(),
            None,
            serial,
        )
    };

    let serial_log_path = artifacts_dir.join(SERIAL_FILE);
    fs::write(&serial_log_path, &serial).map_err(|source| EvidenceError::Io {
        path: serial_log_path.clone(),
        source,
    })?;

    let evidence_map = evidence_map(&serial_log_path);
    let events = parse_evidence_events(&serial);
    let case_results = evaluate_cases(&evidence_map, &events);
    let verdict = if case_results
        .iter()
        .filter(|result| result.verdict != HardwareBoundaryVerdict::Planned)
        .all(|result| result.verdict == HardwareBoundaryVerdict::Pass)
    {
        HardwareBoundaryVerdict::Pass
    } else {
        HardwareBoundaryVerdict::Fail
    };

    let evidence_map_path = artifacts_dir.join(EVIDENCE_MAP_FILE);
    let report_path = artifacts_dir.join(REPORT_FILE);
    let summary_path = artifacts_dir.join(SUMMARY_FILE);
    let generated_at = generated_at_now()?;
    let report = HardwareBoundaryEvidenceReport {
        schema_version: QEMU_HARDWARE_BOUNDARY_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        verdict,
        source,
        qemu_command,
        qemu_exit_code,
        serial_log_path: serial_log_path.display().to_string(),
        evidence_map_path: evidence_map_path.display().to_string(),
        case_results,
        evidence_map,
    };

    write_json(&evidence_map_path, &report.evidence_map)?;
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
    if cli.run_qemu && cli.serial_input.is_some() {
        return Err(EvidenceError::InvalidConfig(
            "--run-qemu and --serial-input are mutually exclusive".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct QemuRun {
    qemu_command: Vec<String>,
    exit_code: i32,
    serial: String,
}

fn run_qemu_validation(
    cli: &Cli,
    workspace_root: &Path,
    artifacts_dir: &Path,
) -> Result<QemuRun, EvidenceError> {
    let build_log_path = artifacts_dir.join("build.log");
    let build_output = Command::new(&cli.cargo)
        .arg("build")
        .arg("-p")
        .arg(&cli.package)
        .arg("--release")
        .arg("--target")
        .arg(&cli.target)
        .current_dir(workspace_root)
        .output()
        .map_err(|source| EvidenceError::Io {
            path: cli.cargo.clone(),
            source,
        })?;
    fs::write(
        &build_log_path,
        combined_output(&build_output.stdout, &build_output.stderr),
    )
    .map_err(|source| EvidenceError::Io {
        path: build_log_path.clone(),
        source,
    })?;
    if !build_output.status.success() {
        return Err(EvidenceError::CommandFailed {
            program: cli.cargo.display().to_string(),
            code: build_output.status.code(),
            log_path: build_log_path,
        });
    }

    let image_path = workspace_root
        .join("target")
        .join(&cli.target)
        .join("release")
        .join(&cli.package);
    let qemu_command = qemu_command(cli, &image_path);
    let timeout = Duration::from_secs(cli.timeout_seconds);
    let output = Command::new("timeout")
        .arg("--signal=TERM")
        .arg("--kill-after=1s")
        .arg(format!("{}s", timeout.as_secs()))
        .args(&qemu_command)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|source| EvidenceError::Io {
            path: PathBuf::from("timeout"),
            source,
        })?;
    let exit_code = output.status.code().unwrap_or(255);
    let serial = combined_output(&output.stdout, &output.stderr);
    Ok(QemuRun {
        qemu_command: rendered_command(&qemu_command),
        exit_code,
        serial,
    })
}

fn qemu_command(cli: &Cli, image_path: &Path) -> Vec<std::ffi::OsString> {
    vec![
        cli.qemu.as_os_str().to_os_string(),
        "-machine".into(),
        "virt".into(),
        "-nographic".into(),
        "-bios".into(),
        "none".into(),
        "-kernel".into(),
        image_path.as_os_str().to_os_string(),
    ]
}

fn rendered_command(command: &[std::ffi::OsString]) -> Vec<String> {
    command
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

#[must_use]
pub fn parse_evidence_events(serial: &str) -> Vec<HardwareBoundaryEvidenceEvent> {
    let mut events = Vec::new();
    for line in serial.lines() {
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
            code_hex: fields[3].to_string(),
            label: fields[4].to_string(),
            raw_line: line.to_string(),
        });
    }
    events
}

#[must_use]
pub fn evaluate_cases(
    cases: &[HardwareBoundaryEvidenceCase],
    events: &[HardwareBoundaryEvidenceEvent],
) -> Vec<HardwareBoundaryCaseResult> {
    cases
        .iter()
        .map(|case| evaluate_case(case, events))
        .collect()
}

fn evaluate_case(
    case: &HardwareBoundaryEvidenceCase,
    events: &[HardwareBoundaryEvidenceEvent],
) -> HardwareBoundaryCaseResult {
    if case.status == HardwareBoundaryVerdict::Planned {
        return HardwareBoundaryCaseResult {
            case_id: case.id.clone(),
            verdict: HardwareBoundaryVerdict::Planned,
            observed_events: Vec::new(),
            missing_labels: case
                .required_events
                .iter()
                .map(|requirement| requirement.label.clone())
                .collect(),
            forbidden_labels_seen: Vec::new(),
            notes: vec!["planned evidence hook; no verification claim emitted".to_string()],
        };
    }

    let mut observed_events = Vec::new();
    let mut missing_labels = Vec::new();
    for requirement in &case.required_events {
        match events
            .iter()
            .find(|event| requirement_matches(requirement, event))
        {
            Some(event) => observed_events.push(event.clone()),
            None => missing_labels.push(requirement.label.clone()),
        }
    }

    let forbidden_labels_seen: Vec<String> = case
        .forbidden_labels
        .iter()
        .filter(|label| events.iter().any(|event| &event.label == *label))
        .cloned()
        .collect();
    let failure_labels_seen: Vec<String> = events
        .iter()
        .filter(|event| event.kind == HardwareBoundaryEvidenceKind::Failure)
        .map(|event| event.label.clone())
        .collect();
    let sequence_ok = observed_events
        .windows(2)
        .all(|window| window[0].sequence < window[1].sequence);
    let mut notes = Vec::new();
    if !sequence_ok {
        notes.push("observed required events are not strictly increasing".to_string());
    }
    if !failure_labels_seen.is_empty() {
        notes.push(format!(
            "observed P18 failure events: {}",
            failure_labels_seen.join(",")
        ));
    }
    if case.verification_claim.contains("not a proof") {
        notes.push(case.verification_claim.clone());
    }

    let verdict = if missing_labels.is_empty() && forbidden_labels_seen.is_empty() && sequence_ok {
        if failure_labels_seen.is_empty() {
            HardwareBoundaryVerdict::Pass
        } else {
            HardwareBoundaryVerdict::Fail
        }
    } else {
        HardwareBoundaryVerdict::Fail
    };

    HardwareBoundaryCaseResult {
        case_id: case.id.clone(),
        verdict,
        observed_events,
        missing_labels,
        forbidden_labels_seen,
        notes,
    }
}

fn requirement_matches(
    requirement: &HardwareBoundaryEvidenceRequirement,
    event: &HardwareBoundaryEvidenceEvent,
) -> bool {
    requirement.label == event.label
        && requirement
            .sequence
            .map(|sequence| sequence == event.sequence)
            .unwrap_or(true)
        && requirement
            .kind
            .map(|kind| kind == event.kind)
            .unwrap_or(true)
        && requirement
            .code_hex
            .as_ref()
            .map(|code| code.eq_ignore_ascii_case(&event.code_hex))
            .unwrap_or(true)
}

fn evidence_map(serial_log_path: &Path) -> Vec<HardwareBoundaryEvidenceCase> {
    vec![
        HardwareBoundaryEvidenceCase {
            id: "boot-success-hardware-boundary".to_string(),
            description: "Existing QEMU virt BOOT path reaches Rust/kernel bring-up success and emits terminal pass evidence.".to_string(),
            status: HardwareBoundaryVerdict::Pass,
            proof_assumption_refs: vec![
                "audited-tcb:reset-vector-entry-assembly".to_string(),
                "audited-tcb:uart-mmio-serial-channel".to_string(),
                "proof-boundary:first-rust-instruction".to_string(),
                "proof-boundary:qemu-virt-machine-model".to_string(),
            ],
            required_events: boot_success_requirements(),
            forbidden_labels: vec![
                "panic".to_string(),
                "trap-fault".to_string(),
                "fail".to_string(),
            ],
            evidence_artifact_paths: vec![serial_log_path.display().to_string()],
            verification_claim: "Hardware execution evidence only; this is not a proof of Coq obligations or seL4-level assurance.".to_string(),
        },
        HardwareBoundaryEvidenceCase {
            id: "future-smp-secondary-hart-bringup".to_string(),
            description: "Reserved mapping for deterministic SBI HSM secondary hart bring-up evidence.".to_string(),
            status: HardwareBoundaryVerdict::Planned,
            proof_assumption_refs: vec![
                "proof-boundary:kgl-lifts-sequential-proofs".to_string(),
                "proof-boundary:hart-local-sscratch-isolation".to_string(),
                "audited-tcb:sbi-hsm-secondary-start".to_string(),
            ],
            required_events: vec![
                requirement(None, Some(HardwareBoundaryEvidenceKind::Milestone), None, "secondary-hart-started"),
                requirement(None, Some(HardwareBoundaryEvidenceKind::Milestone), None, "hart-local-installed"),
                requirement(None, Some(HardwareBoundaryEvidenceKind::Success), None, "smp-bringup-success"),
            ],
            forbidden_labels: vec!["kgl-violation".to_string(), "missing-hart-local".to_string()],
            evidence_artifact_paths: Vec::new(),
            verification_claim: "Planned evidence hook only; no current verification claim.".to_string(),
        },
        HardwareBoundaryEvidenceCase {
            id: "future-ipc-fastpath-direct-handoff".to_string(),
            description: "Reserved mapping for direct sender-to-receiver fastpath handoff evidence.".to_string(),
            status: HardwareBoundaryVerdict::Planned,
            proof_assumption_refs: vec![
                "proof-boundary:fixed-endpoint-capability-slot".to_string(),
                "proof-boundary:no-scheduler-queue-mutation-on-fastpath".to_string(),
                "proof-boundary:slowpath-for-general-cspace-lookup".to_string(),
            ],
            required_events: vec![
                requirement(None, Some(HardwareBoundaryEvidenceKind::Milestone), None, "ipc-fastpath-enter"),
                requirement(None, Some(HardwareBoundaryEvidenceKind::Milestone), None, "direct-receiver-handoff"),
                requirement(None, Some(HardwareBoundaryEvidenceKind::Success), None, "ipc-fastpath-success"),
            ],
            forbidden_labels: vec!["scheduler-entry".to_string(), "cspace-traversal".to_string()],
            evidence_artifact_paths: Vec::new(),
            verification_claim: "Planned evidence hook only; no current verification claim.".to_string(),
        },
    ]
}

fn boot_success_requirements() -> Vec<HardwareBoundaryEvidenceRequirement> {
    vec![
        requirement(
            Some(1),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1000"),
            "reset-vector",
        ),
        requirement(
            Some(2),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1100"),
            "assembly-entry",
        ),
        requirement(
            Some(3),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1200"),
            "rust-entry",
        ),
        requirement(
            Some(4),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1300"),
            "constructor-start",
        ),
        requirement(
            Some(5),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1310"),
            "constructor-complete",
        ),
        requirement(
            Some(6),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1400"),
            "paging-activated",
        ),
        requirement(
            Some(7),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1500"),
            "traps-live",
        ),
        requirement(
            Some(8),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1600"),
            "user-image-ready",
        ),
        requirement(
            Some(9),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1610"),
            "user-context-ready",
        ),
        requirement(
            Some(10),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1700"),
            "user-mode-entered",
        ),
        requirement(
            Some(11),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1710"),
            "user-trap-handled",
        ),
        requirement(
            Some(12),
            Some(HardwareBoundaryEvidenceKind::Milestone),
            Some("1FFF"),
            "bring-up-success",
        ),
        requirement(
            Some(13),
            Some(HardwareBoundaryEvidenceKind::Success),
            Some("0000"),
            "success",
        ),
    ]
}

fn requirement(
    sequence: Option<u32>,
    kind: Option<HardwareBoundaryEvidenceKind>,
    code_hex: Option<&str>,
    label: &str,
) -> HardwareBoundaryEvidenceRequirement {
    HardwareBoundaryEvidenceRequirement {
        sequence,
        kind,
        code_hex: code_hex.map(str::to_string),
        label: label.to_string(),
    }
}

fn render_summary(report: &HardwareBoundaryEvidenceReport) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "# QEMU Hardware Boundary Evidence");
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "- verdict: {:?}", report.verdict);
    let _ = writeln!(rendered, "- generated_at_utc: {}", report.generated_at_utc);
    let _ = writeln!(rendered, "- source: {}", report.source);
    let _ = writeln!(rendered, "- serial_log: {}", report.serial_log_path);
    let _ = writeln!(rendered, "- evidence_map: {}", report.evidence_map_path);
    if let Some(code) = report.qemu_exit_code {
        let _ = writeln!(rendered, "- qemu_exit_code: {code}");
    }
    let _ = writeln!(rendered);
    for result in &report.case_results {
        let _ = writeln!(
            rendered,
            "- {}: {:?}, observed={}, missing={}, forbidden={}",
            result.case_id,
            result.verdict,
            result.observed_events.len(),
            result.missing_labels.len(),
            result.forbidden_labels_seen.len()
        );
    }
    rendered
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

fn combined_output(stdout: &[u8], stderr: &[u8]) -> String {
    let mut combined = String::from_utf8_lossy(stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(stderr));
    combined
}

fn component_root() -> Result<PathBuf, EvidenceError> {
    std::env::current_dir()
        .map(|cwd| {
            if cwd.ends_with("qemu_hardware_boundary_evidence") {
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
    use super::{
        evaluate_cases, evidence_map, parse_evidence_events, run, unix_seconds_to_utc_iso8601,
        HardwareBoundaryVerdict,
    };
    use crate::Cli;
    use std::fs;

    const FIXTURE: &str = "P18|00000001|M|1000|reset-vector\n\
P18|00000002|M|1100|assembly-entry\n\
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
    fn parser_keeps_only_well_formed_p18_events() {
        let events = parse_evidence_events(&format!("noise\n{FIXTURE}P18|nothex|M|1000|bad\n"));
        assert_eq!(events.len(), 13);
        assert_eq!(events[0].label, "reset-vector");
        assert_eq!(events[12].label, "success");
    }

    #[test]
    fn boot_case_passes_and_future_cases_are_planned() {
        let temp = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let cases = evidence_map(&temp.path().join("serial.log"));
        let results = evaluate_cases(&cases, &parse_evidence_events(FIXTURE));

        assert_eq!(results[0].verdict, HardwareBoundaryVerdict::Pass);
        assert_eq!(results[1].verdict, HardwareBoundaryVerdict::Planned);
        assert_eq!(results[2].verdict, HardwareBoundaryVerdict::Planned);
    }

    #[test]
    fn boot_case_fails_when_terminal_success_is_missing() {
        let temp = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let cases = evidence_map(&temp.path().join("serial.log"));
        let partial = FIXTURE.replace("P18|0000000D|S|0000|success\n", "");
        let results = evaluate_cases(&cases, &parse_evidence_events(&partial));

        assert_eq!(results[0].verdict, HardwareBoundaryVerdict::Fail);
        assert_eq!(results[0].missing_labels, vec!["success".to_string()]);
    }

    #[test]
    fn boot_case_fails_on_any_p18_failure_event() {
        let temp = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let cases = evidence_map(&temp.path().join("serial.log"));
        let serial = format!("{FIXTURE}P18|0000000E|F|0001|late-trap\n");
        let results = evaluate_cases(&cases, &parse_evidence_events(&serial));

        assert_eq!(results[0].verdict, HardwareBoundaryVerdict::Fail);
        assert!(results[0]
            .notes
            .iter()
            .any(|note| note.contains("late-trap")));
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
    fn run_writes_report_and_preserved_serial_log() {
        let temp = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let serial_input = temp.path().join("input.log");
        fs::write(&serial_input, FIXTURE).unwrap_or_else(|error| panic!("write fixture: {error}"));
        let artifacts_dir = temp.path().join("artifacts");

        let report = run(Cli {
            artifacts_dir: artifacts_dir.clone(),
            serial_input: Some(serial_input),
            run_qemu: false,
            qemu: "qemu-system-riscv64".into(),
            cargo: "cargo".into(),
            target: "riscv64gc-unknown-none-elf".to_string(),
            package: "kernel-qemu-virt-boot".to_string(),
            timeout_seconds: 10,
        })
        .unwrap_or_else(|error| panic!("run evidence: {error}"));

        assert_eq!(report.verdict, HardwareBoundaryVerdict::Pass);
        assert!(report.generated_at_utc.ends_with('Z'));
        assert!(artifacts_dir.join("serial.log").is_file());
        assert!(artifacts_dir.join("report.json").is_file());
        assert!(artifacts_dir.join("evidence-map.json").is_file());
        assert!(artifacts_dir.join("summary.md").is_file());
    }
}
