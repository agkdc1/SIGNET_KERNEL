#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fmt::{self, Write};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[path = "../../contracts/mva1_kani_evidence.rs"]
pub mod contract;

use contract::{
    validate_kani_evidence_report, KaniArtifactDigest, KaniEvidenceReport, KaniEvidenceVerdict,
    KaniHarnessEvidence, MVA1_KANI_EVIDENCE_SCHEMA_VERSION, MVA1_KANI_HARNESS_DESCRIPTORS,
    MVA1_KANI_HASH_ALGORITHM, MVA1_REQUIRED_KANI_ARTIFACTS,
};

const DEFAULT_ARTIFACTS_DIR: &str = "artifacts/latest";
const DEFAULT_EVIDENCE_ROOT: &str = "../verify/kani";
const DEFAULT_HARNESS_CRATE: &str = "../kani_rust_safety_harnesses";
const DEFAULT_BINARY_PROVENANCE_REPORT: &str =
    "../mva1_binary_provenance/artifacts/latest/binary-provenance.json";
const STATUS_FILE: &str = "individual_harness_status.tsv";
const AGGREGATE_STATUS_FILE: &str = "kani_aggregate_status.txt";
const CARGO_KANI_VERSION_FILE: &str = "cargo_kani_version.txt";

pub const REPORT_FILE: &str = "kani-evidence.json";
pub const SUMMARY_FILE: &str = "summary.md";
pub const BUNDLE_FILE: &str = "bundle.sha256";

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
    #[arg(long, default_value = DEFAULT_EVIDENCE_ROOT)]
    pub evidence_root: PathBuf,
    #[arg(long, default_value = DEFAULT_HARNESS_CRATE)]
    pub harness_crate: PathBuf,
    #[arg(long, default_value = DEFAULT_BINARY_PROVENANCE_REPORT)]
    pub binary_provenance_report: PathBuf,
    #[arg(long, default_value = "git")]
    pub git: PathBuf,
    #[arg(long, default_value_t = false)]
    pub allow_incomplete: bool,
}

#[derive(Debug)]
pub enum KaniEvidenceError {
    Contract(String),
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
        stderr: String,
    },
    Time(std::time::SystemTimeError),
}

impl fmt::Display for KaniEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(detail) => write!(f, "contract validation failed: {detail}"),
            Self::InvalidConfig(detail) => write!(f, "invalid Kani evidence config: {detail}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(
                    f,
                    "failed to parse or write JSON at {}: {source}",
                    path.display()
                )
            }
            Self::CommandFailed {
                program,
                args,
                code,
                stderr,
            } => write!(
                f,
                "command failed: {program} {} (code={code:?}): {stderr}",
                args.join(" ")
            ),
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for KaniEvidenceError {}

pub fn run(cli: Cli) -> Result<KaniEvidenceReport, KaniEvidenceError> {
    let component_root = component_root()?;
    let workspace_root = workspace_root(&component_root)?;
    let artifacts_dir = absolutize(&component_root, &cli.artifacts_dir);
    let evidence_root = canonicalize_if_present(absolutize(&component_root, &cli.evidence_root))?;
    let harness_crate = canonicalize_if_present(absolutize(&component_root, &cli.harness_crate))?;
    let binary_provenance_report =
        canonicalize_if_present(absolutize(&component_root, &cli.binary_provenance_report))?;

    validate_inputs(&evidence_root, &harness_crate, cli.allow_incomplete)?;
    fs::create_dir_all(&artifacts_dir).map_err(|source| KaniEvidenceError::Io {
        path: artifacts_dir.clone(),
        source,
    })?;

    let required_artifacts = collect_required_artifacts(&evidence_root)?;
    let status_by_harness = read_individual_status(&evidence_root.join(STATUS_FILE))?;
    let aggregate_status = read_aggregate_status(&evidence_root.join(AGGREGATE_STATUS_FILE))?;
    let cargo_kani_version = read_optional_trimmed(&evidence_root.join(CARGO_KANI_VERSION_FILE))?;
    let harnesses = collect_harness_evidence(&evidence_root, &status_by_harness)?;
    let generated_at = generated_at_now()?;
    let evidence_time_bounds = evidence_time_bounds(&required_artifacts);
    let git_sha = command_stdout(&cli.git, &["rev-parse", "HEAD"], &workspace_root)?;
    let git_status = command_stdout(&cli.git, &["status", "--porcelain"], &workspace_root)?;
    let git_dirty = !git_status.trim().is_empty();
    let provenance_binding = read_binary_provenance_binding(&binary_provenance_report)?;
    let diagnostics = report_diagnostics(
        &required_artifacts,
        &harnesses,
        aggregate_status,
        generated_at.unix_seconds,
        evidence_time_bounds.newest_modified_unix_seconds,
        git_sha.trim(),
        provenance_binding.git_sha.as_deref(),
    );
    let verdict = aggregate_verdict(&diagnostics, aggregate_status, cli.allow_incomplete);
    let evidence_bundle_sha256 = evidence_bundle_hash(
        &required_artifacts,
        &harnesses,
        MVA1_KANI_HASH_ALGORITHM,
        git_sha.trim(),
        provenance_binding.git_sha.as_deref(),
        evidence_time_bounds,
    );

    let report = KaniEvidenceReport {
        schema_version: MVA1_KANI_EVIDENCE_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        verdict,
        hash_algorithm: MVA1_KANI_HASH_ALGORITHM.to_string(),
        git_sha: git_sha.trim().to_string(),
        git_dirty,
        binary_provenance_report_path: provenance_binding.report_path,
        binary_provenance_git_sha: provenance_binding.git_sha,
        evidence_oldest_modified_unix_seconds: evidence_time_bounds.oldest_modified_unix_seconds,
        evidence_newest_modified_unix_seconds: evidence_time_bounds.newest_modified_unix_seconds,
        evidence_root: evidence_root.display().to_string(),
        harness_crate_path: harness_crate.display().to_string(),
        cargo_kani_version,
        aggregate_status,
        evidence_bundle_sha256,
        required_artifacts,
        harnesses,
        diagnostics,
        notes: vec![
            "Kani evidence is bound by SHA-256 digest; raw proof logs remain in verify/kani."
                .to_string(),
            "Kani evidence git_sha is checked against the binary provenance record when present."
                .to_string(),
            "This report does not promote Kani to ownership of global Coq semantic obligations."
                .to_string(),
        ],
    };

    if report.verdict == KaniEvidenceVerdict::Pass {
        validate_kani_evidence_report(&report)
            .map_err(|error| KaniEvidenceError::Contract(format!("{error:?}")))?;
    }

    write_json(&artifacts_dir.join(REPORT_FILE), &report)?;
    fs::write(artifacts_dir.join(SUMMARY_FILE), render_summary(&report)).map_err(|source| {
        KaniEvidenceError::Io {
            path: artifacts_dir.join(SUMMARY_FILE),
            source,
        }
    })?;
    fs::write(
        artifacts_dir.join(BUNDLE_FILE),
        format!("{}\n", report.evidence_bundle_sha256),
    )
    .map_err(|source| KaniEvidenceError::Io {
        path: artifacts_dir.join(BUNDLE_FILE),
        source,
    })?;

    Ok(report)
}

fn validate_inputs(
    evidence_root: &Path,
    harness_crate: &Path,
    allow_incomplete: bool,
) -> Result<(), KaniEvidenceError> {
    if !harness_crate.is_dir() {
        return Err(KaniEvidenceError::InvalidConfig(format!(
            "harness crate does not exist: {}",
            harness_crate.display()
        )));
    }
    if !evidence_root.is_dir() && !allow_incomplete {
        return Err(KaniEvidenceError::InvalidConfig(format!(
            "Kani evidence root does not exist: {}",
            evidence_root.display()
        )));
    }
    Ok(())
}

fn collect_required_artifacts(
    evidence_root: &Path,
) -> Result<Vec<KaniArtifactDigest>, KaniEvidenceError> {
    let mut artifacts = Vec::new();
    if evidence_root.is_dir() {
        collect_artifacts_recursive(evidence_root, evidence_root, &mut artifacts)?;
    }
    artifacts.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(artifacts)
}

fn collect_artifacts_recursive(
    root: &Path,
    current: &Path,
    artifacts: &mut Vec<KaniArtifactDigest>,
) -> Result<(), KaniEvidenceError> {
    let mut entries = fs::read_dir(current)
        .map_err(|source| KaniEvidenceError::Io {
            path: current.to_path_buf(),
            source,
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| KaniEvidenceError::Io {
            path: current.to_path_buf(),
            source,
        })?;
    entries.sort_by_key(|entry| entry.path());

    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_artifacts_recursive(root, &path, artifacts)?;
        } else if path.is_file() {
            let relative = relative_report_path(root, &path)?;
            artifacts.push(hash_file(&path, relative)?);
        }
    }
    Ok(())
}

fn collect_harness_evidence(
    evidence_root: &Path,
    status_by_harness: &BTreeMap<String, i32>,
) -> Result<Vec<KaniHarnessEvidence>, KaniEvidenceError> {
    let mut harnesses = Vec::new();
    for descriptor in MVA1_KANI_HARNESS_DESCRIPTORS {
        let log_path = evidence_root.join(descriptor.evidence_log_path);
        let log_artifact = if log_path.is_file() {
            Some(hash_file(
                &log_path,
                descriptor.evidence_log_path.to_string(),
            )?)
        } else {
            None
        };
        let status_code = status_by_harness.get(descriptor.harness_name).copied();
        let mut diagnostics = Vec::new();
        if log_artifact.is_none() {
            diagnostics.push(format!("missing log {}", descriptor.evidence_log_path));
        }
        match status_code {
            Some(0) => {}
            Some(status) => diagnostics.push(format!("harness exited with status {status}")),
            None => diagnostics.push("missing individual harness status".to_string()),
        }
        harnesses.push(KaniHarnessEvidence {
            descriptor,
            status_code,
            log_artifact,
            diagnostics,
        });
    }
    Ok(harnesses)
}

fn read_individual_status(path: &Path) -> Result<BTreeMap<String, i32>, KaniEvidenceError> {
    if !path.is_file() {
        return Ok(BTreeMap::new());
    }
    let contents = fs::read_to_string(path).map_err(|source| KaniEvidenceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut statuses = BTreeMap::new();
    for line in contents.lines().filter(|line| !line.trim().is_empty()) {
        let mut parts = line.split('\t');
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(status) = parts.next() else {
            continue;
        };
        if let Ok(code) = status.trim().parse::<i32>() {
            statuses.insert(name.trim().to_string(), code);
        }
    }
    Ok(statuses)
}

fn read_aggregate_status(path: &Path) -> Result<Option<i32>, KaniEvidenceError> {
    if !path.is_file() {
        return Ok(None);
    }
    let contents = fs::read_to_string(path).map_err(|source| KaniEvidenceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(contents.lines().find_map(|line| {
        line.strip_prefix("aggregate_cargo_kani_exit_status=")
            .and_then(|value| value.trim().parse::<i32>().ok())
    }))
}

fn read_optional_trimmed(path: &Path) -> Result<Option<String>, KaniEvidenceError> {
    if !path.is_file() {
        return Ok(None);
    }
    let contents = fs::read_to_string(path).map_err(|source| KaniEvidenceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(Some(contents.trim().to_string()))
}

fn report_diagnostics(
    artifacts: &[KaniArtifactDigest],
    harnesses: &[KaniHarnessEvidence],
    aggregate_status: Option<i32>,
    generated_at_unix_seconds: u64,
    evidence_newest_modified_unix_seconds: Option<u64>,
    git_sha: &str,
    binary_provenance_git_sha: Option<&str>,
) -> Vec<String> {
    let mut diagnostics = Vec::new();
    for required in MVA1_REQUIRED_KANI_ARTIFACTS {
        if !artifacts.iter().any(|artifact| artifact.path == required) {
            diagnostics.push(format!("missing required artifact {required}"));
        }
    }
    match aggregate_status {
        Some(0) => {}
        Some(status) => diagnostics.push(format!("aggregate cargo kani status was {status}")),
        None => diagnostics.push("missing aggregate cargo kani status".to_string()),
    }
    if let Some(newest_modified_unix_seconds) = evidence_newest_modified_unix_seconds {
        if newest_modified_unix_seconds > generated_at_unix_seconds {
            diagnostics.push(format!(
                "evidence artifact timestamp {newest_modified_unix_seconds} is newer than report generation time {generated_at_unix_seconds}"
            ));
        }
    }
    match binary_provenance_git_sha {
        Some(provenance_git_sha) if provenance_git_sha == git_sha => {}
        Some(provenance_git_sha) => diagnostics.push(format!(
            "binary provenance git_sha {provenance_git_sha} does not match Kani evidence git_sha {git_sha}"
        )),
        None => diagnostics.push("missing binary provenance git_sha binding".to_string()),
    }
    for harness in harnesses {
        diagnostics.extend(
            harness
                .diagnostics
                .iter()
                .map(|detail| format!("{}: {detail}", harness.descriptor.harness_name)),
        );
    }
    diagnostics
}

fn aggregate_verdict(
    diagnostics: &[String],
    aggregate_status: Option<i32>,
    allow_incomplete: bool,
) -> KaniEvidenceVerdict {
    if diagnostics.is_empty() && aggregate_status == Some(0) {
        KaniEvidenceVerdict::Pass
    } else if allow_incomplete {
        KaniEvidenceVerdict::Incomplete
    } else {
        KaniEvidenceVerdict::Fail
    }
}

fn evidence_bundle_hash(
    artifacts: &[KaniArtifactDigest],
    harnesses: &[KaniHarnessEvidence],
    hash_algorithm: &str,
    git_sha: &str,
    binary_provenance_git_sha: Option<&str>,
    evidence_time_bounds: EvidenceTimeBounds,
) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "hash_algorithm\t{hash_algorithm}");
    let _ = writeln!(rendered, "git_sha\t{git_sha}");
    let _ = writeln!(
        rendered,
        "binary_provenance_git_sha\t{}",
        binary_provenance_git_sha.unwrap_or("missing")
    );
    let _ = writeln!(
        rendered,
        "evidence_oldest_modified_unix_seconds\t{}",
        evidence_time_bounds
            .oldest_modified_unix_seconds
            .map_or_else(|| "missing".to_string(), |seconds| seconds.to_string())
    );
    let _ = writeln!(
        rendered,
        "evidence_newest_modified_unix_seconds\t{}",
        evidence_time_bounds
            .newest_modified_unix_seconds
            .map_or_else(|| "missing".to_string(), |seconds| seconds.to_string())
    );
    for artifact in artifacts {
        let _ = writeln!(
            rendered,
            "artifact\t{}\t{}\t{}\t{}",
            artifact.path, artifact.sha256, artifact.byte_len, artifact.modified_unix_seconds
        );
    }
    for harness in harnesses {
        let status = harness
            .status_code
            .map_or_else(|| "missing".to_string(), |code| code.to_string());
        let log_hash = harness
            .log_artifact
            .as_ref()
            .map_or("missing", |artifact| artifact.sha256.as_str());
        let _ = writeln!(
            rendered,
            "harness\t{}\t{}\t{}\t{}",
            harness.descriptor.harness_name,
            harness.descriptor.obligation.as_str(),
            status,
            log_hash
        );
    }
    sha256_bytes_hex(rendered.as_bytes())
}

fn hash_file(path: &Path, report_path: String) -> Result<KaniArtifactDigest, KaniEvidenceError> {
    let bytes = fs::read(path).map_err(|source| KaniEvidenceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let modified_unix_seconds = fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .map_err(|source| KaniEvidenceError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .duration_since(UNIX_EPOCH)
        .map_err(KaniEvidenceError::Time)?
        .as_secs();
    let byte_len = u64::try_from(bytes.len()).map_err(|_| {
        KaniEvidenceError::InvalidConfig(format!("artifact too large: {}", path.display()))
    })?;
    Ok(KaniArtifactDigest {
        path: report_path,
        sha256: sha256_bytes_hex(&bytes),
        byte_len,
        modified_unix_seconds,
    })
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut rendered = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(rendered, "{byte:02x}");
    }
    rendered
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), KaniEvidenceError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| KaniEvidenceError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, json).map_err(|source| KaniEvidenceError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn render_summary(report: &KaniEvidenceReport) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "# MVA-1 Kani Evidence");
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "- schema_version: {}", report.schema_version);
    let _ = writeln!(rendered, "- generated_at_utc: {}", report.generated_at_utc);
    let _ = writeln!(rendered, "- verdict: {:?}", report.verdict);
    let _ = writeln!(rendered, "- hash_algorithm: {}", report.hash_algorithm);
    let _ = writeln!(rendered, "- git_sha: {}", report.git_sha);
    let _ = writeln!(rendered, "- git_dirty: {}", report.git_dirty);
    if let Some(provenance_git_sha) = &report.binary_provenance_git_sha {
        let _ = writeln!(
            rendered,
            "- binary_provenance_git_sha: {provenance_git_sha}"
        );
    }
    if let Some(oldest) = report.evidence_oldest_modified_unix_seconds {
        let _ = writeln!(
            rendered,
            "- evidence_oldest_modified_unix_seconds: {oldest}"
        );
    }
    if let Some(newest) = report.evidence_newest_modified_unix_seconds {
        let _ = writeln!(
            rendered,
            "- evidence_newest_modified_unix_seconds: {newest}"
        );
    }
    let _ = writeln!(
        rendered,
        "- evidence_bundle_sha256: {}",
        report.evidence_bundle_sha256
    );
    let _ = writeln!(rendered, "- evidence_root: {}", report.evidence_root);
    let _ = writeln!(rendered, "- harness_crate: {}", report.harness_crate_path);
    if let Some(version) = &report.cargo_kani_version {
        let _ = writeln!(rendered, "- cargo_kani_version: {version}");
    }
    if let Some(status) = report.aggregate_status {
        let _ = writeln!(rendered, "- aggregate_status: {status}");
    }
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "## Harnesses");
    for harness in &report.harnesses {
        let log_hash = harness
            .log_artifact
            .as_ref()
            .map_or("missing", |artifact| artifact.sha256.as_str());
        let status = harness
            .status_code
            .map_or_else(|| "missing".to_string(), |code| code.to_string());
        let _ = writeln!(
            rendered,
            "- {}: status={} obligation={} log_sha256={}",
            harness.descriptor.harness_name,
            status,
            harness.descriptor.obligation.as_str(),
            log_hash
        );
    }
    if !report.diagnostics.is_empty() {
        let _ = writeln!(rendered);
        let _ = writeln!(rendered, "## Diagnostics");
        for diagnostic in &report.diagnostics {
            let _ = writeln!(rendered, "- {diagnostic}");
        }
    }
    rendered
}

#[derive(Debug, Clone)]
struct GeneratedAt {
    unix_seconds: u64,
    utc_iso8601: String,
}

fn generated_at_now() -> Result<GeneratedAt, KaniEvidenceError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(KaniEvidenceError::Time)?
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

fn component_root() -> Result<PathBuf, KaniEvidenceError> {
    std::env::current_dir()
        .map(|cwd| {
            if cwd.ends_with("mva1_kani_evidence") {
                cwd
            } else {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            }
        })
        .map_err(|source| KaniEvidenceError::Io {
            path: PathBuf::from("."),
            source,
        })
}

fn workspace_root(component_root: &Path) -> Result<PathBuf, KaniEvidenceError> {
    component_root
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| KaniEvidenceError::InvalidConfig("component root has no parent".to_string()))
}

fn absolutize(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn command_stdout(program: &Path, args: &[&str], cwd: &Path) -> Result<String, KaniEvidenceError> {
    let output = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|source| KaniEvidenceError::Io {
            path: program.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        return Err(KaniEvidenceError::CommandFailed {
            program: program.display().to_string(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EvidenceTimeBounds {
    oldest_modified_unix_seconds: Option<u64>,
    newest_modified_unix_seconds: Option<u64>,
}

fn evidence_time_bounds(artifacts: &[KaniArtifactDigest]) -> EvidenceTimeBounds {
    EvidenceTimeBounds {
        oldest_modified_unix_seconds: artifacts
            .iter()
            .map(|artifact| artifact.modified_unix_seconds)
            .min(),
        newest_modified_unix_seconds: artifacts
            .iter()
            .map(|artifact| artifact.modified_unix_seconds)
            .max(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProvenanceBinding {
    report_path: Option<String>,
    git_sha: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BinaryProvenanceReportInput {
    record: BinaryProvenanceRecordInput,
}

#[derive(Debug, Deserialize)]
struct BinaryProvenanceRecordInput {
    git_sha: String,
}

fn read_binary_provenance_binding(path: &Path) -> Result<ProvenanceBinding, KaniEvidenceError> {
    if !path.is_file() {
        return Ok(ProvenanceBinding {
            report_path: None,
            git_sha: None,
        });
    }
    let contents = fs::read_to_string(path).map_err(|source| KaniEvidenceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let report =
        serde_json::from_str::<BinaryProvenanceReportInput>(&contents).map_err(|source| {
            KaniEvidenceError::Json {
                path: path.to_path_buf(),
                source,
            }
        })?;
    Ok(ProvenanceBinding {
        report_path: Some(path.display().to_string()),
        git_sha: Some(report.record.git_sha),
    })
}

fn canonicalize_if_present(path: PathBuf) -> Result<PathBuf, KaniEvidenceError> {
    if path.exists() {
        fs::canonicalize(&path).map_err(|source| KaniEvidenceError::Io { path, source })
    } else {
        Ok(path)
    }
}

fn relative_report_path(root: &Path, path: &Path) -> Result<String, KaniEvidenceError> {
    let relative = path.strip_prefix(root).map_err(|_| {
        KaniEvidenceError::InvalidConfig(format!(
            "artifact path escaped evidence root: {}",
            path.display()
        ))
    })?;
    Ok(relative.to_string_lossy().replace('\\', "/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{
        validate_kani_evidence_report, KaniEvidenceObligation, KaniEvidenceVerdict,
    };
    use std::collections::BTreeSet;

    #[test]
    fn hashes_bytes_as_lowercase_sha256() {
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn descriptors_cover_mva1_obligation_set() {
        let obligations = MVA1_KANI_HARNESS_DESCRIPTORS
            .iter()
            .map(|descriptor| descriptor.obligation)
            .collect::<BTreeSet<_>>();
        for obligation in [
            KaniEvidenceObligation::PanicFreedom,
            KaniEvidenceObligation::ArithmeticOverflowAbsence,
            KaniEvidenceObligation::BoundsSafety,
            KaniEvidenceObligation::UnwrapElimination,
            KaniEvidenceObligation::BoundedStateMachine,
            KaniEvidenceObligation::TicketLockEdgeCases,
            KaniEvidenceObligation::EpochCounterEdgeCases,
            KaniEvidenceObligation::CapabilitySlotLookupPreconditions,
        ] {
            assert!(obligations.contains(&obligation));
        }
    }

    #[test]
    fn parses_individual_harness_status_tsv() -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempfile::tempdir()?;
        let status_path = tempdir.path().join(STATUS_FILE);
        fs::write(
            &status_path,
            "prove_epoch_advance_never_wraps\t0\nprove_kgl_ticket_edges_fail_stop\t1\n",
        )?;
        let parsed = read_individual_status(&status_path)?;
        assert_eq!(parsed.get("prove_epoch_advance_never_wraps"), Some(&0));
        assert_eq!(parsed.get("prove_kgl_ticket_edges_fail_stop"), Some(&1));
        Ok(())
    }

    #[test]
    fn pass_report_validates_against_contract() {
        let required_artifacts = MVA1_REQUIRED_KANI_ARTIFACTS
            .iter()
            .map(|path| KaniArtifactDigest {
                path: (*path).to_string(),
                sha256: sha256_bytes_hex(path.as_bytes()),
                byte_len: path.len() as u64,
                modified_unix_seconds: 0,
            })
            .collect::<Vec<_>>();
        let harnesses = MVA1_KANI_HARNESS_DESCRIPTORS
            .iter()
            .map(|descriptor| KaniHarnessEvidence {
                descriptor: *descriptor,
                status_code: Some(0),
                log_artifact: Some(KaniArtifactDigest {
                    path: descriptor.evidence_log_path.to_string(),
                    sha256: sha256_bytes_hex(descriptor.evidence_log_path.as_bytes()),
                    byte_len: descriptor.evidence_log_path.len() as u64,
                    modified_unix_seconds: 0,
                }),
                diagnostics: Vec::new(),
            })
            .collect::<Vec<_>>();
        let evidence_time_bounds = evidence_time_bounds(&required_artifacts);
        let bundle = evidence_bundle_hash(
            &required_artifacts,
            &harnesses,
            MVA1_KANI_HASH_ALGORITHM,
            "0123456789abcdef",
            Some("0123456789abcdef"),
            evidence_time_bounds,
        );
        let report = KaniEvidenceReport {
            schema_version: MVA1_KANI_EVIDENCE_SCHEMA_VERSION,
            generated_at_unix_seconds: 0,
            generated_at_utc: "1970-01-01T00:00:00Z".to_string(),
            verdict: KaniEvidenceVerdict::Pass,
            hash_algorithm: MVA1_KANI_HASH_ALGORITHM.to_string(),
            git_sha: "0123456789abcdef".to_string(),
            git_dirty: false,
            binary_provenance_report_path: Some(
                "mva1_binary_provenance/artifacts/latest/binary-provenance.json".to_string(),
            ),
            binary_provenance_git_sha: Some("0123456789abcdef".to_string()),
            evidence_oldest_modified_unix_seconds: evidence_time_bounds
                .oldest_modified_unix_seconds,
            evidence_newest_modified_unix_seconds: evidence_time_bounds
                .newest_modified_unix_seconds,
            evidence_root: "verify/kani".to_string(),
            harness_crate_path: "kani_rust_safety_harnesses".to_string(),
            cargo_kani_version: Some("cargo-kani 0.67.0".to_string()),
            aggregate_status: Some(0),
            evidence_bundle_sha256: bundle,
            required_artifacts,
            harnesses,
            diagnostics: Vec::new(),
            notes: Vec::new(),
        };
        assert!(validate_kani_evidence_report(&report).is_ok());
    }

    #[test]
    fn formats_unix_timestamp_as_utc_iso8601() {
        assert_eq!(unix_seconds_to_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            unix_seconds_to_utc_iso8601(1_714_984_496),
            "2024-05-06T08:34:56Z"
        );
    }
}
