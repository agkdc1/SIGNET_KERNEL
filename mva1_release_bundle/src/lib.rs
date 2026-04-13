#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, ValueEnum};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[path = "../../contracts/mva1_release_bundle.rs"]
pub mod contract;

use contract::{
    validate_mva1_release_bundle_manifest, Mva1BundleVerdict, Mva1EvidenceFileDigest,
    Mva1EvidenceKind, Mva1EvidenceReportBinding, Mva1ReleaseBundleManifest, Mva1ReleaseProfile,
    MVA1_RELEASE_BUNDLE_HASH_ALGORITHM, MVA1_RELEASE_BUNDLE_SCHEMA_VERSION,
};

const BUNDLE_ASSEMBLER_VERSION: &str = concat!("mva1_release_bundle ", env!("CARGO_PKG_VERSION"));
const DEFAULT_ARTIFACTS_DIR: &str = "mva1_release_bundle/artifacts/latest";
const DEFAULT_RELEASE_ELF: &str = "target/riscv64gc-unknown-none-elf/release/kernel-qemu-virt-boot";
const DEFAULT_LINKER_SCRIPT: &str = "kernel/qemu_virt_boot/linker/qemu_virt.ld";
const DEFAULT_BINARY_PROVENANCE: &str =
    "mva1_binary_provenance/artifacts/latest/binary-provenance.json";
const DEFAULT_COQ_BINDINGS: &str =
    "mva1_coq_artifact_binding/artifacts/latest/coq-artifact-bindings.json";
const DEFAULT_KANI_EVIDENCE: &str = "mva1_kani_evidence/artifacts/latest/kani-evidence.json";
const DEFAULT_OBJDUMP_AUDIT: &str = "mva1_objdump_audit_tool/artifacts/latest/report.json";
const DEFAULT_QEMU_TRANSCRIPT: &str =
    "mva1_qemu_evidence/artifacts/latest/qemu-transcript-evidence.json";
const DEFAULT_TCB_BOUNDARY: &str =
    "audited_tcb_boundary/artifacts/latest/audited_tcb_boundary_report.json";

pub const MANIFEST_FILE: &str = "mva1-release-bundle.json";
pub const BUNDLE_HASH_FILE: &str = "mva1-release-bundle.sha256";
pub const SUMMARY_FILE: &str = "summary.md";

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long)]
    pub root: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = CliProfile::Release)]
    pub profile: CliProfile,
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
    #[arg(long, default_value = DEFAULT_RELEASE_ELF)]
    pub release_elf: PathBuf,
    #[arg(long, default_value = DEFAULT_LINKER_SCRIPT)]
    pub linker_script: PathBuf,
    #[arg(long, default_value = DEFAULT_BINARY_PROVENANCE)]
    pub binary_provenance: PathBuf,
    #[arg(long, default_value = DEFAULT_COQ_BINDINGS)]
    pub coq_bindings: PathBuf,
    #[arg(long, default_value = DEFAULT_KANI_EVIDENCE)]
    pub kani_evidence: PathBuf,
    #[arg(long, default_value = DEFAULT_OBJDUMP_AUDIT)]
    pub objdump_audit: PathBuf,
    #[arg(long, default_value = DEFAULT_QEMU_TRANSCRIPT)]
    pub qemu_transcript: PathBuf,
    #[arg(long, default_value = DEFAULT_TCB_BOUNDARY)]
    pub tcb_boundary: PathBuf,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliProfile {
    Release,
    Integration,
}

impl From<CliProfile> for Mva1ReleaseProfile {
    fn from(value: CliProfile) -> Self {
        match value {
            CliProfile::Release => Self::Release,
            CliProfile::Integration => Self::Integration,
        }
    }
}

#[derive(Debug)]
pub enum BundleError {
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
    Time(std::time::SystemTimeError),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(detail) => write!(f, "contract validation failed: {detail}"),
            Self::InvalidConfig(detail) => write!(f, "invalid MVA-1 bundle config: {detail}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(f, "JSON failure at {}: {source}", path.display())
            }
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for BundleError {}

#[derive(Debug, Clone)]
struct ReportSpec {
    component_id: &'static str,
    kind: Mva1EvidenceKind,
    path: PathBuf,
    expected_schema_version: u32,
}

#[derive(Debug, Clone)]
struct ReportEvidence {
    binding: Mva1EvidenceReportBinding,
    json: Value,
}

#[derive(Debug, Clone)]
struct GeneratedAt {
    unix_seconds: u64,
    utc_iso8601: String,
}

pub fn run(cli: Cli) -> Result<Mva1ReleaseBundleManifest, BundleError> {
    let root = match cli.root {
        Some(root) => canonicalize_existing(&root)?,
        None => default_microkernel_root()?,
    };
    validate_microkernel_root(&root)?;
    let profile = Mva1ReleaseProfile::from(cli.profile);
    let artifacts_dir = absolutize(&root, &cli.artifacts_dir);
    ensure_inside(&root, &artifacts_dir)?;
    fs::create_dir_all(&artifacts_dir).map_err(|source| BundleError::Io {
        path: artifacts_dir.clone(),
        source,
    })?;

    let release_elf = absolutize_existing_file(&root, &cli.release_elf)?;
    let linker_script = absolutize_existing_file(&root, &cli.linker_script)?;
    let release_elf_digest = digest_file(
        "final-optimized-release-elf",
        Mva1EvidenceKind::FinalElf,
        &release_elf,
    )?;
    let linker_digest = digest_file(
        "qemu-virt-linker-script",
        Mva1EvidenceKind::LinkerScript,
        &linker_script,
    )?;

    let specs = vec![
        ReportSpec {
            component_id: "mva1.coq-artifact-bindings",
            kind: Mva1EvidenceKind::CoqArtifactBindings,
            path: cli.coq_bindings,
            expected_schema_version: 1,
        },
        ReportSpec {
            component_id: "mva1.kani-evidence",
            kind: Mva1EvidenceKind::KaniEvidence,
            path: cli.kani_evidence,
            expected_schema_version: 1,
        },
        ReportSpec {
            component_id: "mva1.binary-provenance",
            kind: Mva1EvidenceKind::BinaryProvenance,
            path: cli.binary_provenance,
            expected_schema_version: 1,
        },
        ReportSpec {
            component_id: "mva1.objdump-audit",
            kind: Mva1EvidenceKind::ObjdumpAudit,
            path: cli.objdump_audit,
            expected_schema_version: 1,
        },
        ReportSpec {
            component_id: "mva1.qemu-transcript",
            kind: Mva1EvidenceKind::QemuTranscript,
            path: cli.qemu_transcript,
            expected_schema_version: 1,
        },
        ReportSpec {
            component_id: "mva1.tcb-boundary",
            kind: Mva1EvidenceKind::TcbBoundary,
            path: cli.tcb_boundary,
            expected_schema_version: 1,
        },
    ];

    let mut rejected_reasons = Vec::new();
    let mut report_evidence = Vec::new();
    for spec in specs {
        match collect_report(&root, &spec) {
            Ok(report) => {
                validate_report(&report, &spec, &mut rejected_reasons);
                report_evidence.push(report);
            }
            Err(error) => {
                rejected_reasons.push(format!(
                    "required input {} not bound: {error}",
                    spec.component_id
                ));
                report_evidence.push(missing_report(&root, &spec));
            }
        }
    }

    let binary_report = required_json(&report_evidence, Mva1EvidenceKind::BinaryProvenance)?;
    let qemu_report = required_json(&report_evidence, Mva1EvidenceKind::QemuTranscript)?;
    validate_binary_bindings(
        binary_report,
        qemu_report,
        &release_elf_digest.sha256,
        &linker_digest.sha256,
        &mut rejected_reasons,
    );
    if let Some(objdump_report) = optional_json(&report_evidence, Mva1EvidenceKind::ObjdumpAudit) {
        validate_objdump_binding(
            objdump_report,
            &release_elf_digest.sha256,
            &mut rejected_reasons,
        );
    }

    let binary_record = binary_report.get("record").unwrap_or(binary_report);
    let git_sha = json_string(binary_record, "git_sha").unwrap_or_default();
    let toolchain_hash = json_sha256_hex(binary_record, "toolchain_hash").unwrap_or_default();
    let provenance_linker_hash =
        json_sha256_hex(binary_record, "linker_script_hash").unwrap_or_default();

    let mut component_reports: Vec<Mva1EvidenceReportBinding> = report_evidence
        .into_iter()
        .map(|evidence| evidence.binding)
        .collect();
    component_reports.sort_by(|left, right| left.component_id.cmp(&right.component_id));
    let mut bound_artifacts = vec![release_elf_digest.clone(), linker_digest.clone()];
    bound_artifacts.extend(
        component_reports
            .iter()
            .map(|component| Mva1EvidenceFileDigest {
                artifact_id: format!("{}.report", component.component_id),
                kind: component.kind,
                path: component.path.clone(),
                sha256: component.sha256.clone(),
                size_bytes: component.size_bytes,
            }),
    );
    bound_artifacts.sort_by(|left, right| left.artifact_id.cmp(&right.artifact_id));

    let verdict = if rejected_reasons.is_empty()
        && component_reports
            .iter()
            .all(|component| component.verdict.as_deref() == Some("pass"))
    {
        Mva1BundleVerdict::Pass
    } else {
        Mva1BundleVerdict::Fail
    };
    let generated_at = generated_at_now()?;
    let unsigned = UnsignedBundleDigest {
        schema_version: MVA1_RELEASE_BUNDLE_SCHEMA_VERSION,
        bundle_assembler_version: BUNDLE_ASSEMBLER_VERSION.to_string(),
        profile,
        microkernel_root: root.display().to_string(),
        release_elf_path: release_elf.display().to_string(),
        release_elf_sha256: release_elf_digest.sha256.clone(),
        release_elf_size_bytes: release_elf_digest.size_bytes,
        linker_script_path: linker_script.display().to_string(),
        linker_script_sha256: linker_digest.sha256.clone(),
        binary_provenance_git_sha: git_sha.clone(),
        binary_provenance_toolchain_hash: toolchain_hash.clone(),
        binary_provenance_linker_script_hash: provenance_linker_hash.clone(),
        component_reports: component_reports.clone(),
        bound_artifacts: bound_artifacts.clone(),
        rejected_reasons: rejected_reasons.clone(),
    };
    let bundle_sha256 = sha256_json(&unsigned)?;
    let manifest = Mva1ReleaseBundleManifest {
        schema_version: MVA1_RELEASE_BUNDLE_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        bundle_assembler_version: BUNDLE_ASSEMBLER_VERSION.to_string(),
        profile,
        verdict,
        hash_algorithm: MVA1_RELEASE_BUNDLE_HASH_ALGORITHM.to_string(),
        microkernel_root: root.display().to_string(),
        release_elf_path: release_elf.display().to_string(),
        release_elf_sha256: release_elf_digest.sha256,
        release_elf_size_bytes: release_elf_digest.size_bytes,
        linker_script_path: linker_script.display().to_string(),
        linker_script_sha256: linker_digest.sha256,
        binary_provenance_git_sha: git_sha,
        binary_provenance_toolchain_hash: toolchain_hash,
        binary_provenance_linker_script_hash: provenance_linker_hash,
        bundle_sha256,
        component_reports,
        bound_artifacts,
        rejected_reasons,
        notes: vec![
            "MVA-1 binds release artifacts and evidence hashes; it is not a seL4-level refinement claim.".to_string(),
            "The final optimized ELF hash is recomputed by the bundle assembler from the configured shipped ELF path.".to_string(),
            "DWARF line mapping and Rust ZST proof tokens are not used as release-bundle proof hinges.".to_string(),
        ],
    };

    if manifest.verdict == Mva1BundleVerdict::Pass {
        validate_mva1_release_bundle_manifest(&manifest)
            .map_err(|error| BundleError::Contract(format!("{error:?}")))?;
    }

    write_json(&artifacts_dir.join(MANIFEST_FILE), &manifest)?;
    fs::write(
        artifacts_dir.join(BUNDLE_HASH_FILE),
        format!("{}\n", manifest.bundle_sha256),
    )
    .map_err(|source| BundleError::Io {
        path: artifacts_dir.join(BUNDLE_HASH_FILE),
        source,
    })?;
    fs::write(artifacts_dir.join(SUMMARY_FILE), render_summary(&manifest)).map_err(|source| {
        BundleError::Io {
            path: artifacts_dir.join(SUMMARY_FILE),
            source,
        }
    })?;

    Ok(manifest)
}

#[derive(Debug, Serialize)]
struct UnsignedBundleDigest {
    schema_version: u32,
    bundle_assembler_version: String,
    profile: Mva1ReleaseProfile,
    microkernel_root: String,
    release_elf_path: String,
    release_elf_sha256: String,
    release_elf_size_bytes: u64,
    linker_script_path: String,
    linker_script_sha256: String,
    binary_provenance_git_sha: String,
    binary_provenance_toolchain_hash: String,
    binary_provenance_linker_script_hash: String,
    component_reports: Vec<Mva1EvidenceReportBinding>,
    bound_artifacts: Vec<Mva1EvidenceFileDigest>,
    rejected_reasons: Vec<String>,
}

fn collect_report(root: &Path, spec: &ReportSpec) -> Result<ReportEvidence, BundleError> {
    let path = absolutize_existing_file(root, &spec.path)?;
    let digest = digest_file(&format!("{}.report", spec.component_id), spec.kind, &path)?;
    let bytes = fs::read(&path).map_err(|source| BundleError::Io {
        path: path.clone(),
        source,
    })?;
    let json: Value = serde_json::from_slice(&bytes).map_err(|source| BundleError::Json {
        path: path.clone(),
        source,
    })?;
    validate_ingested_manifest_schema(&path, spec, &json)?;
    let binding = Mva1EvidenceReportBinding {
        component_id: spec.component_id.to_string(),
        kind: spec.kind,
        required: true,
        path: path.display().to_string(),
        sha256: digest.sha256,
        size_bytes: digest.size_bytes,
        schema_version: json_u32(&json, "schema_version"),
        verdict: report_verdict(spec.kind, &json),
    };
    Ok(ReportEvidence { binding, json })
}

fn report_verdict(kind: Mva1EvidenceKind, json: &Value) -> Option<String> {
    match json_string(json, "verdict") {
        Some(verdict) => Some(verdict),
        None if kind == Mva1EvidenceKind::BinaryProvenance => {
            let record = json.get("record")?;
            let git_sha = json_string(record, "git_sha")?;
            let toolchain_hash = json_sha256_hex(record, "toolchain_hash")?;
            let linker_script_hash = json_sha256_hex(record, "linker_script_hash")?;
            let release_elf_hash = json_sha256_hex(json, "release_elf_hash")?;
            if !git_sha.is_empty()
                && is_sha256_hex(&toolchain_hash)
                && is_sha256_hex(&linker_script_hash)
                && is_sha256_hex(&release_elf_hash)
            {
                Some("pass".to_string())
            } else {
                Some("fail".to_string())
            }
        }
        None => None,
    }
}

fn missing_report(root: &Path, spec: &ReportSpec) -> ReportEvidence {
    let path = absolutize(root, &spec.path);
    ReportEvidence {
        binding: Mva1EvidenceReportBinding {
            component_id: spec.component_id.to_string(),
            kind: spec.kind,
            required: true,
            path: path.display().to_string(),
            sha256: String::new(),
            size_bytes: 0,
            schema_version: None,
            verdict: Some("missing".to_string()),
        },
        json: Value::Null,
    }
}

fn validate_report(report: &ReportEvidence, spec: &ReportSpec, rejected_reasons: &mut Vec<String>) {
    if report.binding.schema_version != Some(spec.expected_schema_version) {
        rejected_reasons.push(format!(
            "{} has schema {:?}; expected {}",
            spec.component_id, report.binding.schema_version, spec.expected_schema_version
        ));
    }
    if report.binding.verdict.as_deref() != Some("pass") {
        rejected_reasons.push(format!(
            "{} verdict is {:?}; release profile requires pass",
            spec.component_id, report.binding.verdict
        ));
    }
}

fn validate_binary_bindings(
    binary_report: &Value,
    qemu_report: &Value,
    release_elf_sha256: &str,
    linker_script_sha256: &str,
    rejected_reasons: &mut Vec<String>,
) {
    let binary_elf_hash = json_sha256_hex(binary_report, "release_elf_hash");
    if binary_elf_hash.as_deref() != Some(release_elf_sha256) {
        rejected_reasons.push(format!(
            "binary provenance release_elf_hash {:?} does not match recomputed final ELF hash {}",
            binary_elf_hash, release_elf_sha256
        ));
    }
    let binary_linker_hash = binary_report
        .get("record")
        .and_then(|record| json_sha256_hex(record, "linker_script_hash"));
    if binary_linker_hash.as_deref() != Some(linker_script_sha256) {
        rejected_reasons.push(format!(
            "binary provenance linker_script_hash {:?} does not match recomputed linker script hash {}",
            binary_linker_hash, linker_script_sha256
        ));
    }
    validate_toolchain_hash_standard(binary_report, rejected_reasons);
    let qemu_elf_hash = qemu_report
        .get("binary_identity")
        .and_then(|identity| json_sha256_hex(identity, "release_elf_hash"));
    if qemu_elf_hash.as_deref() != Some(release_elf_sha256) {
        rejected_reasons.push(format!(
            "QEMU transcript release_elf_hash {:?} does not match recomputed final ELF hash {}",
            qemu_elf_hash, release_elf_sha256
        ));
    }
}

fn validate_objdump_binding(
    objdump_report: &Value,
    release_elf_sha256: &str,
    rejected_reasons: &mut Vec<String>,
) {
    let objdump_elf_hash = json_sha256_hex(objdump_report, "elf_sha256");
    if objdump_elf_hash.as_deref() != Some(release_elf_sha256) {
        rejected_reasons.push(format!(
            "objdump audit elf_sha256 {:?} does not match recomputed final ELF hash {}",
            objdump_elf_hash, release_elf_sha256
        ));
    }
}

fn validate_toolchain_hash_standard(binary_report: &Value, rejected_reasons: &mut Vec<String>) {
    let Some(record) = binary_report.get("record") else {
        return;
    };
    let observed_hash = json_sha256_hex(record, "toolchain_hash");
    let canonical_hash = binary_report
        .get("toolchain_identity")
        .and_then(Value::as_str)
        .map(canonical_toolchain_identity)
        .map(|identity| sha256_bytes_hex(identity.as_bytes()));
    if observed_hash != canonical_hash {
        rejected_reasons.push(format!(
            "binary provenance toolchain_hash {:?} does not match the standardized toolchain identity hash {:?}",
            observed_hash, canonical_hash
        ));
    }
}

fn required_json(
    evidence: &[ReportEvidence],
    kind: Mva1EvidenceKind,
) -> Result<&Value, BundleError> {
    optional_json(evidence, kind).ok_or_else(|| {
        BundleError::InvalidConfig(format!(
            "required evidence report missing: {}",
            kind.as_str()
        ))
    })
}

fn optional_json(evidence: &[ReportEvidence], kind: Mva1EvidenceKind) -> Option<&Value> {
    evidence
        .iter()
        .find(|entry| entry.binding.kind == kind)
        .map(|entry| &entry.json)
}

fn digest_file(
    artifact_id: &str,
    kind: Mva1EvidenceKind,
    path: &Path,
) -> Result<Mva1EvidenceFileDigest, BundleError> {
    let data = fs::read(path).map_err(|source| BundleError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Ok(Mva1EvidenceFileDigest {
        artifact_id: artifact_id.to_string(),
        kind,
        path: path.display().to_string(),
        sha256: format!("{:x}", hasher.finalize()),
        size_bytes: data.len() as u64,
    })
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonFieldKind {
    Array,
    Bool,
    Number,
    Object,
    String,
}

fn validate_ingested_manifest_schema(
    path: &Path,
    spec: &ReportSpec,
    json: &Value,
) -> Result<(), BundleError> {
    let fields: &[(&str, JsonFieldKind)] = match spec.kind {
        Mva1EvidenceKind::CoqArtifactBindings => &[
            ("schema_version", JsonFieldKind::Number),
            ("generated_at_unix_seconds", JsonFieldKind::Number),
            ("generated_at_utc", JsonFieldKind::String),
            ("verdict", JsonFieldKind::String),
            ("microkernel_root", JsonFieldKind::String),
            ("source_verify_md", JsonFieldKind::String),
            ("verify_md_sha256", JsonFieldKind::String),
            ("boundary_count", JsonFieldKind::Number),
            ("artifact_count", JsonFieldKind::Number),
            ("boundaries", JsonFieldKind::Array),
            ("notes", JsonFieldKind::Array),
        ],
        Mva1EvidenceKind::KaniEvidence => &[
            ("schema_version", JsonFieldKind::Number),
            ("generated_at_unix_seconds", JsonFieldKind::Number),
            ("generated_at_utc", JsonFieldKind::String),
            ("verdict", JsonFieldKind::String),
            ("hash_algorithm", JsonFieldKind::String),
            ("git_sha", JsonFieldKind::String),
            ("git_dirty", JsonFieldKind::Bool),
            ("binary_provenance_report_path", JsonFieldKind::String),
            ("binary_provenance_git_sha", JsonFieldKind::String),
            (
                "evidence_oldest_modified_unix_seconds",
                JsonFieldKind::Number,
            ),
            (
                "evidence_newest_modified_unix_seconds",
                JsonFieldKind::Number,
            ),
            ("evidence_root", JsonFieldKind::String),
            ("harness_crate_path", JsonFieldKind::String),
            ("cargo_kani_version", JsonFieldKind::String),
            ("aggregate_status", JsonFieldKind::Number),
            ("evidence_bundle_sha256", JsonFieldKind::String),
            ("required_artifacts", JsonFieldKind::Array),
            ("harnesses", JsonFieldKind::Array),
            ("diagnostics", JsonFieldKind::Array),
            ("notes", JsonFieldKind::Array),
        ],
        Mva1EvidenceKind::BinaryProvenance => &[
            ("schema_version", JsonFieldKind::Number),
            ("generated_at_unix_seconds", JsonFieldKind::Number),
            ("generated_at_utc", JsonFieldKind::String),
            ("record", JsonFieldKind::Object),
            ("release_elf_path", JsonFieldKind::String),
            ("release_elf_hash", JsonFieldKind::String),
            ("linker_script_path", JsonFieldKind::String),
            ("toolchain_identity", JsonFieldKind::String),
            ("git_dirty", JsonFieldKind::Bool),
            ("collection_notes", JsonFieldKind::Array),
        ],
        Mva1EvidenceKind::ObjdumpAudit => &[
            ("schema_version", JsonFieldKind::Number),
            ("generated_at_unix_seconds", JsonFieldKind::Number),
            ("generated_at_utc", JsonFieldKind::String),
            ("verdict", JsonFieldKind::String),
            ("elf_path", JsonFieldKind::String),
            ("elf_sha256", JsonFieldKind::String),
            ("objdump_program", JsonFieldKind::String),
            ("rule_manifest_path", JsonFieldKind::String),
            ("symbol_table_path", JsonFieldKind::String),
            ("section_headers_path", JsonFieldKind::String),
            ("disassembly_dir", JsonFieldKind::String),
            ("rule_results", JsonFieldKind::Array),
            ("notes", JsonFieldKind::Array),
        ],
        Mva1EvidenceKind::QemuTranscript => &[
            ("schema_version", JsonFieldKind::Number),
            ("generated_at_unix_seconds", JsonFieldKind::Number),
            ("generated_at_utc", JsonFieldKind::String),
            ("verdict", JsonFieldKind::String),
            ("source", JsonFieldKind::String),
            ("qemu_command", JsonFieldKind::Array),
            ("qemu_machine_profile", JsonFieldKind::Object),
            ("evidence_contract_path", JsonFieldKind::String),
            ("evidence_contract_sha256", JsonFieldKind::String),
            ("binary_identity", JsonFieldKind::Object),
            ("terminal_evidence", JsonFieldKind::Object),
            ("boot_signal_observed", JsonFieldKind::Bool),
            ("boot_signal", JsonFieldKind::String),
            ("required_labels_observed", JsonFieldKind::Array),
            ("missing_required_labels", JsonFieldKind::Array),
            ("ordered_transcript", JsonFieldKind::Array),
            ("serial_log_path", JsonFieldKind::String),
            ("transcript_log_path", JsonFieldKind::String),
            ("report_path", JsonFieldKind::String),
            ("serial_sha256", JsonFieldKind::String),
            ("transcript_sha256", JsonFieldKind::String),
            ("collection_notes", JsonFieldKind::Array),
        ],
        Mva1EvidenceKind::TcbBoundary => &[
            ("schema_version", JsonFieldKind::Number),
            ("generated_at_unix_seconds", JsonFieldKind::Number),
            ("microkernel_root", JsonFieldKind::String),
            ("verdict", JsonFieldKind::String),
            ("manifest", JsonFieldKind::Array),
            ("checks", JsonFieldKind::Array),
        ],
        Mva1EvidenceKind::LinkerScript | Mva1EvidenceKind::FinalElf => &[],
    };

    let object = json.as_object().ok_or_else(|| {
        BundleError::InvalidConfig(format!(
            "{} is not a JSON object manifest: {}",
            spec.component_id,
            path.display()
        ))
    })?;
    for key in object.keys() {
        if !fields.iter().any(|(field, _)| key == field) {
            return Err(BundleError::InvalidConfig(format!(
                "{} contains unsupported top-level key {:?} in {}",
                spec.component_id,
                key,
                path.display()
            )));
        }
    }
    for (field, kind) in fields {
        let value = object.get(*field).ok_or_else(|| {
            BundleError::InvalidConfig(format!(
                "{} is missing required field {:?} in {}",
                spec.component_id,
                field,
                path.display()
            ))
        })?;
        if !json_field_matches(value, *kind) {
            return Err(BundleError::InvalidConfig(format!(
                "{} field {:?} has the wrong JSON type in {}",
                spec.component_id,
                field,
                path.display()
            )));
        }
    }
    if json_u32(json, "schema_version") != Some(spec.expected_schema_version) {
        return Err(BundleError::InvalidConfig(format!(
            "{} has schema {:?}; expected {} in {}",
            spec.component_id,
            json_u32(json, "schema_version"),
            spec.expected_schema_version,
            path.display()
        )));
    }
    if spec.kind == Mva1EvidenceKind::BinaryProvenance {
        validate_binary_record_schema(path, spec, json)?;
    }
    Ok(())
}

fn validate_binary_record_schema(
    path: &Path,
    spec: &ReportSpec,
    json: &Value,
) -> Result<(), BundleError> {
    let record = json
        .get("record")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            BundleError::InvalidConfig(format!(
                "{} record is not an object in {}",
                spec.component_id,
                path.display()
            ))
        })?;
    let fields = [
        ("git_sha", JsonFieldKind::String),
        ("toolchain_hash", JsonFieldKind::String),
        ("linker_script_hash", JsonFieldKind::String),
    ];
    for key in record.keys() {
        if !fields.iter().any(|(field, _)| key == field) {
            return Err(BundleError::InvalidConfig(format!(
                "{} record contains unsupported key {:?} in {}",
                spec.component_id,
                key,
                path.display()
            )));
        }
    }
    for (field, kind) in fields {
        let value = record.get(field).ok_or_else(|| {
            BundleError::InvalidConfig(format!(
                "{} record is missing required field {:?} in {}",
                spec.component_id,
                field,
                path.display()
            ))
        })?;
        if !json_field_matches(value, kind) {
            return Err(BundleError::InvalidConfig(format!(
                "{} record field {:?} has the wrong JSON type in {}",
                spec.component_id,
                field,
                path.display()
            )));
        }
    }
    Ok(())
}

fn json_field_matches(value: &Value, kind: JsonFieldKind) -> bool {
    match kind {
        JsonFieldKind::Array => value.is_array(),
        JsonFieldKind::Bool => value.is_boolean(),
        JsonFieldKind::Number => value.as_u64().is_some(),
        JsonFieldKind::Object => value.is_object(),
        JsonFieldKind::String => value.is_string(),
    }
}

fn sha256_json<T: Serialize>(value: &T) -> Result<String, BundleError> {
    let data = serde_json::to_vec(value).map_err(|source| BundleError::Json {
        path: PathBuf::from("<bundle-digest-preimage>"),
        source,
    })?;
    let mut hasher = Sha256::new();
    hasher.update(data);
    Ok(format!("{:x}", hasher.finalize()))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), BundleError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| BundleError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, format!("{json}\n")).map_err(|source| BundleError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn render_summary(manifest: &Mva1ReleaseBundleManifest) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# MVA-1 Release Bundle");
    let _ = writeln!(out);
    let _ = writeln!(out, "- schema_version: {}", manifest.schema_version);
    let _ = writeln!(out, "- generated_at_utc: {}", manifest.generated_at_utc);
    let _ = writeln!(
        out,
        "- bundle_assembler_version: {}",
        manifest.bundle_assembler_version
    );
    let _ = writeln!(out, "- profile: {:?}", manifest.profile);
    let _ = writeln!(out, "- verdict: {:?}", manifest.verdict);
    let _ = writeln!(out, "- release_elf_sha256: {}", manifest.release_elf_sha256);
    let _ = writeln!(
        out,
        "- linker_script_sha256: {}",
        manifest.linker_script_sha256
    );
    let _ = writeln!(out, "- bundle_sha256: {}", manifest.bundle_sha256);
    let _ = writeln!(
        out,
        "- component_reports: {}",
        manifest.component_reports.len()
    );
    let _ = writeln!(out, "- bound_artifacts: {}", manifest.bound_artifacts.len());
    if !manifest.rejected_reasons.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "## Rejections");
        for reason in &manifest.rejected_reasons {
            let _ = writeln!(out, "- {reason}");
        }
    }
    out
}

fn json_u32(value: &Value, key: &str) -> Option<u32> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|number| u32::try_from(number).ok())
}

fn json_string(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn json_sha256_hex(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(|hash| hash.trim().to_ascii_lowercase())
        .filter(|hash| is_sha256_hex(hash))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn canonical_toolchain_identity(value: &str) -> String {
    let line_normalized = value.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = line_normalized
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>();
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    let mut normalized = lines.join("\n");
    normalized.push('\n');
    normalized
}

fn absolutize_existing_file(root: &Path, path: &Path) -> Result<PathBuf, BundleError> {
    let absolute = absolutize(root, path);
    ensure_inside(root, &absolute)?;
    if !absolute.is_file() {
        return Err(BundleError::InvalidConfig(format!(
            "required file does not exist: {}",
            absolute.display()
        )));
    }
    canonicalize_existing(&absolute)
}

fn absolutize(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        normalize_path(path)
    } else {
        normalize_path(&root.join(path))
    }
}

fn canonicalize_existing(path: &Path) -> Result<PathBuf, BundleError> {
    path.canonicalize().map_err(|source| BundleError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn validate_microkernel_root(root: &Path) -> Result<(), BundleError> {
    if !root.join("kernel").is_dir() || !root.join("contracts").is_dir() {
        return Err(BundleError::InvalidConfig(format!(
            "not a microkernel root: {}",
            root.display()
        )));
    }
    Ok(())
}

fn ensure_inside(root: &Path, path: &Path) -> Result<(), BundleError> {
    let normalized_root = normalize_path(root);
    let normalized_path = normalize_path(path);
    if normalized_path.starts_with(&normalized_root) {
        Ok(())
    } else {
        Err(BundleError::InvalidConfig(format!(
            "path escapes repository root: {}",
            path.display()
        )))
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
        }
    }
    normalized
}

fn default_microkernel_root() -> Result<PathBuf, BundleError> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    canonicalize_existing(
        manifest_dir
            .parent()
            .ok_or_else(|| BundleError::InvalidConfig("component has no parent".to_string()))?,
    )
}

fn generated_at_now() -> Result<GeneratedAt, BundleError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(BundleError::Time)?
        .as_secs();
    Ok(GeneratedAt {
        unix_seconds,
        utc_iso8601: unix_seconds_to_utc(unix_seconds),
    })
}

fn unix_seconds_to_utc(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64;
    let seconds_of_day = unix_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_epoch_formats_as_utc() {
        assert_eq!(unix_seconds_to_utc(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn toolchain_identity_canonicalization_trims_line_noise() {
        let identity = "rustc 1.94.1  \r\nhost: x86_64-unknown-linux-gnu\r\n\r\n";
        assert_eq!(
            canonical_toolchain_identity(identity),
            "rustc 1.94.1\nhost: x86_64-unknown-linux-gnu\n"
        );
    }

    #[test]
    fn strict_schema_rejects_unknown_binary_provenance_field() {
        let spec = ReportSpec {
            component_id: "mva1.binary-provenance",
            kind: Mva1EvidenceKind::BinaryProvenance,
            path: PathBuf::from("binary-provenance.json"),
            expected_schema_version: 1,
        };
        let json = serde_json::json!({
            "schema_version": 1,
            "generated_at_unix_seconds": 0,
            "generated_at_utc": "1970-01-01T00:00:00Z",
            "record": {
                "git_sha": "abc123",
                "toolchain_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "linker_script_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            },
            "release_elf_path": "kernel",
            "release_elf_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "linker_script_path": "linker.ld",
            "toolchain_identity": "",
            "git_dirty": false,
            "collection_notes": [],
            "future_field_without_schema_bump": true
        });

        assert!(validate_ingested_manifest_schema(
            Path::new("binary-provenance.json"),
            &spec,
            &json
        )
        .is_err());
    }
}
