#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[path = "../../contracts/mva1_refinement_manifest.rs"]
pub mod contract;

use contract::{
    validate_refinement_manifest, BinaryProvenanceRecord, RefinementBinaryIdentity,
    RefinementClaimScope, RefinementConsistencyCheck, RefinementEvidenceKind,
    RefinementEvidenceReference, RefinementManifest, RefinementManifestVerdict,
    MVA1_REFINEMENT_MANIFEST_HASH_ALGORITHM, MVA1_REFINEMENT_MANIFEST_SCHEMA_VERSION,
};

const DEFAULT_ARTIFACTS_DIR: &str = "artifacts/latest";
const DEFAULT_COQ_BINDING: &str =
    "../mva1_coq_artifact_binding/artifacts/latest/coq-artifact-bindings.json";
const DEFAULT_KANI_EVIDENCE: &str = "../mva1_kani_evidence/artifacts/latest/kani-evidence.json";
const DEFAULT_BINARY_PROVENANCE: &str =
    "../mva1_binary_provenance/artifacts/latest/binary-provenance.json";
const DEFAULT_OBJDUMP_AUDIT: &str = "../mva1_objdump_audit_tool/artifacts/latest/report.json";
const DEFAULT_FENCE_REPORT: &str = "../mva1_fence_verification_rules/artifacts/latest/report.json";
const DEFAULT_QEMU_TRANSCRIPT: &str =
    "../mva1_qemu_evidence/artifacts/latest/qemu-transcript-evidence.json";
const DEFAULT_TCB_MANIFEST: &str =
    "../audited_tcb_boundary/artifacts/latest/audited_tcb_boundary_report.json";

pub const MANIFEST_FILE: &str = "refinement-manifest.json";
pub const SUMMARY_FILE: &str = "summary.md";
pub const FINAL_ELF_FILE: &str = "final-optimized.elf";
pub const LINKER_SCRIPT_FILE: &str = "linker-script.ld";

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
    #[arg(long, default_value = DEFAULT_COQ_BINDING)]
    pub coq_binding: PathBuf,
    #[arg(long, default_value = DEFAULT_KANI_EVIDENCE)]
    pub kani_evidence: PathBuf,
    #[arg(long, default_value = DEFAULT_BINARY_PROVENANCE)]
    pub binary_provenance: PathBuf,
    #[arg(long, default_value = DEFAULT_OBJDUMP_AUDIT)]
    pub objdump_audit: PathBuf,
    #[arg(long, default_value = DEFAULT_FENCE_REPORT)]
    pub fence_report: PathBuf,
    #[arg(long, default_value = DEFAULT_QEMU_TRANSCRIPT)]
    pub qemu_transcript: PathBuf,
    #[arg(long, default_value = DEFAULT_TCB_MANIFEST)]
    pub tcb_manifest: PathBuf,
}

#[derive(Debug)]
pub enum ManifestError {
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

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(detail) => write!(f, "contract validation failed: {detail}"),
            Self::InvalidConfig(detail) => {
                write!(f, "invalid refinement manifest config: {detail}")
            }
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(f, "JSON failure at {}: {source}", path.display())
            }
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for ManifestError {}

#[derive(Debug)]
struct EvidenceDocument {
    reference: RefinementEvidenceReference,
    json: Value,
}

#[derive(Debug)]
struct GeneratedAt {
    unix_seconds: u64,
    utc_iso8601: String,
}

pub fn run(cli: Cli) -> Result<RefinementManifest, ManifestError> {
    let component_root = component_root()?;
    let artifacts_dir = absolutize(&component_root, &cli.artifacts_dir);
    fs::create_dir_all(&artifacts_dir).map_err(|source| ManifestError::Io {
        path: artifacts_dir.clone(),
        source,
    })?;

    let binary_doc = load_json_evidence(
        &component_root,
        &cli.binary_provenance,
        "mva1.binary_provenance",
        RefinementEvidenceKind::BinaryProvenance,
        &["BinaryProvenanceRecord plus release ELF, linker script, and toolchain hashes."],
    )?;
    let binary_identity = binary_identity_from_report(&binary_doc.json)?;
    let copied_linker_script = artifacts_dir.join(LINKER_SCRIPT_FILE);
    let copied_final_elf = artifacts_dir.join(FINAL_ELF_FILE);
    copy_evidence_artifact(&binary_identity.linker_script_path, &copied_linker_script)?;
    copy_evidence_artifact(&binary_identity.final_elf_path, &copied_final_elf)?;

    let mut evidence = vec![
        load_json_evidence(
            &component_root,
            &cli.coq_binding,
            "mva1.coq_artifact_binding",
            RefinementEvidenceKind::CoqProofArtifactBinding,
            &["Binds checked Coq proof artifacts and proof-boundary source references."],
        )?,
        load_json_evidence(
            &component_root,
            &cli.kani_evidence,
            "mva1.kani_evidence",
            RefinementEvidenceKind::KaniEvidence,
            &["Binds Rust-level Kani harness evidence; it does not own global semantic obligations."],
        )?,
        binary_doc,
        load_json_evidence(
            &component_root,
            &cli.objdump_audit,
            "mva1.objdump_disassembly_audit",
            RefinementEvidenceKind::ObjdumpDisassemblyAudit,
            &["Binds symbol/section-bounded objdump evidence over the final optimized ELF."],
        )?,
        load_json_evidence(
            &component_root,
            &cli.fence_report,
            "mva1.fence_verification_rules",
            RefinementEvidenceKind::FenceVerificationRules,
            &["Binds the MVA-1 fence verification rule evidence and DWARF-as-diagnostic-only boundary."],
        )?,
        load_json_evidence(
            &component_root,
            &cli.qemu_transcript,
            "mva1.qemu_transcript_evidence",
            RefinementEvidenceKind::QemuTranscriptEvidence,
            &["Binds QEMU virt transcript evidence and terminal pass/fail behavior."],
        )?,
        load_json_evidence(
            &component_root,
            &cli.tcb_manifest,
            "mva1.bounded_tcb_manifest",
            RefinementEvidenceKind::BoundedTcbManifest,
            &["Binds the audited boot, trap, linker, MMIO, machine-init, and QEMU exit TCB boundary."],
        )?,
    ];

    evidence.push(load_raw_evidence(
        copied_linker_script.as_path(),
        "mva1.linker_configuration",
        RefinementEvidenceKind::LinkerConfiguration,
        &binary_identity.provenance_record.linker_script_hash,
        &["Direct hash binding for the linker configuration named by binary provenance."],
    )?);
    evidence.push(load_raw_evidence(
        copied_final_elf.as_path(),
        "mva1.final_optimized_elf",
        RefinementEvidenceKind::FinalOptimizedElf,
        &binary_identity.final_elf_hash,
        &["Direct hash binding for the exact optimized ELF used by provenance, objdump, and QEMU evidence."],
    )?);

    let consistency_checks = consistency_checks(&binary_identity, &evidence);
    let verdict = manifest_verdict(&evidence, &consistency_checks);
    let generated_at = generated_at_now()?;
    let manifest = RefinementManifest {
        schema_version: MVA1_REFINEMENT_MANIFEST_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        manifest_id: format!(
            "mva1-refinement-{}",
            binary_identity.provenance_record.git_sha
        ),
        verdict,
        claim_scope: RefinementClaimScope::Mva1ScaffoldingOnly,
        hash_algorithm: MVA1_REFINEMENT_MANIFEST_HASH_ALGORITHM.to_string(),
        binary_identity,
        evidence: evidence
            .into_iter()
            .map(|document| document.reference)
            .collect(),
        consistency_checks,
        non_claims: vec![
            "MVA-1 is release-grade assurance scaffolding, not a completed seL4-level assurance claim.".to_string(),
            "This manifest does not claim completed abstract-to-concrete refinement.".to_string(),
            "QEMU transcript evidence is hardware-boundary execution evidence, not a microarchitectural timing proof.".to_string(),
            "DWARF may support diagnostics and traceability, but it is not a proof hinge for fence audit acceptance.".to_string(),
        ],
        notes: vec![
            "The manifest binds evidence by SHA-256 and records pass/fail verdicts from producer reports without rewriting them.".to_string(),
            "A Fail verdict means at least one required evidence item or cross-check is failing; the bundle still records the exact evidence state.".to_string(),
            "Missing full data-barrier or load/load fence evidence must keep the manifest in Fail until the shipped kernel ELF emits the required fence instructions.".to_string(),
            "BinaryProvenanceRecord is release-evidence identity data inside RefinementBinaryIdentity; it is not a runtime kernel structure.".to_string(),
        ],
    };

    validate_refinement_manifest(&manifest)
        .map_err(|error| ManifestError::Contract(format!("{error:?}")))?;
    let manifest_path = artifacts_dir.join(MANIFEST_FILE);
    let summary_path = artifacts_dir.join(SUMMARY_FILE);
    write_json(&manifest_path, &manifest)?;
    fs::write(&summary_path, render_summary(&manifest)).map_err(|source| ManifestError::Io {
        path: summary_path,
        source,
    })?;
    Ok(manifest)
}

fn load_json_evidence(
    component_root: &Path,
    path: &Path,
    evidence_id: &str,
    kind: RefinementEvidenceKind,
    notes: &[&str],
) -> Result<EvidenceDocument, ManifestError> {
    let path = absolutize(component_root, path);
    let bytes = fs::read(&path).map_err(|source| ManifestError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let json: Value = serde_json::from_slice(&bytes).map_err(|source| ManifestError::Json {
        path: path.clone(),
        source,
    })?;
    let schema_version = json
        .get("schema_version")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok());
    let verdict = json
        .get("verdict")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    Ok(EvidenceDocument {
        reference: RefinementEvidenceReference {
            evidence_id: evidence_id.to_string(),
            kind,
            path: path.display().to_string(),
            sha256: sha256_bytes_hex(&bytes),
            byte_len: u64::try_from(bytes.len()).map_err(|_| {
                ManifestError::InvalidConfig(format!("artifact is too large: {}", path.display()))
            })?,
            schema_version,
            verdict,
            required: true,
            binding_notes: notes.iter().map(|note| (*note).to_string()).collect(),
        },
        json,
    })
}

fn load_raw_evidence(
    path: &Path,
    evidence_id: &str,
    kind: RefinementEvidenceKind,
    expected_sha256: &str,
    notes: &[&str],
) -> Result<EvidenceDocument, ManifestError> {
    let bytes = fs::read(path).map_err(|source| ManifestError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let sha256 = sha256_bytes_hex(&bytes);
    let mut binding_notes: Vec<String> = notes.iter().map(|note| (*note).to_string()).collect();
    if sha256 != expected_sha256 {
        binding_notes.push(format!(
            "observed hash {sha256} differs from binary provenance hash {expected_sha256}"
        ));
    }
    Ok(EvidenceDocument {
        reference: RefinementEvidenceReference {
            evidence_id: evidence_id.to_string(),
            kind,
            path: path.display().to_string(),
            sha256,
            byte_len: u64::try_from(bytes.len()).map_err(|_| {
                ManifestError::InvalidConfig(format!("artifact is too large: {}", path.display()))
            })?,
            schema_version: None,
            verdict: None,
            required: true,
            binding_notes,
        },
        json: Value::Null,
    })
}

fn copy_evidence_artifact(source: &str, destination: &Path) -> Result<(), ManifestError> {
    let source = PathBuf::from(source);
    if source.is_file() {
        fs::copy(&source, destination).map_err(|error| ManifestError::Io {
            path: source,
            source: error,
        })?;
    } else if !destination.is_file() {
        return Err(ManifestError::Io {
            path: source,
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "source artifact is missing and no previously bound copy exists at {}",
                    destination.display()
                ),
            ),
        });
    }
    Ok(())
}

fn binary_identity_from_report(json: &Value) -> Result<RefinementBinaryIdentity, ManifestError> {
    let record = json.get("record").ok_or_else(|| {
        ManifestError::InvalidConfig("binary provenance lacks record".to_string())
    })?;
    Ok(RefinementBinaryIdentity {
        provenance_record: BinaryProvenanceRecord {
            git_sha: required_string(record, "git_sha")?,
            toolchain_hash: required_string(record, "toolchain_hash")?,
            linker_script_hash: required_string(record, "linker_script_hash")?,
        },
        git_dirty: json
            .get("git_dirty")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                ManifestError::InvalidConfig("binary provenance lacks git_dirty".to_string())
            })?,
        linker_script_path: required_string(json, "linker_script_path")?,
        final_elf_path: required_string(json, "release_elf_path")?,
        final_elf_hash: required_string(json, "release_elf_hash")?,
    })
}

fn required_string(json: &Value, key: &str) -> Result<String, ManifestError> {
    json.get(key)
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| ManifestError::InvalidConfig(format!("missing string field `{key}`")))
}

fn consistency_checks(
    binary_identity: &RefinementBinaryIdentity,
    evidence: &[EvidenceDocument],
) -> Vec<RefinementConsistencyCheck> {
    let mut checks = Vec::new();
    checks.push(RefinementConsistencyCheck {
        check_id: "binary.git-sha.nonempty".to_string(),
        passed: !binary_identity.provenance_record.git_sha.is_empty(),
        detail: format!(
            "binary provenance git_sha={}",
            binary_identity.provenance_record.git_sha
        ),
    });
    checks.push(RefinementConsistencyCheck {
        check_id: "binary.linker-script.hash".to_string(),
        passed: evidence_hash_matches(
            evidence,
            RefinementEvidenceKind::LinkerConfiguration,
            &binary_identity.provenance_record.linker_script_hash,
        ),
        detail: "linker script evidence hash matches BinaryProvenanceRecord.linker_script_hash"
            .to_string(),
    });
    checks.push(RefinementConsistencyCheck {
        check_id: "binary.final-elf.hash".to_string(),
        passed: evidence_hash_matches(
            evidence,
            RefinementEvidenceKind::FinalOptimizedElf,
            &binary_identity.final_elf_hash,
        ),
        detail: "final ELF evidence hash matches binary provenance release_elf_hash".to_string(),
    });
    checks.push(RefinementConsistencyCheck {
        check_id: "kani.git-sha.matches-binary".to_string(),
        passed: json_string_matches(
            evidence,
            RefinementEvidenceKind::KaniEvidence,
            &["git_sha"],
            &binary_identity.provenance_record.git_sha,
        ),
        detail: "Kani evidence git_sha matches binary provenance git_sha".to_string(),
    });
    checks.push(RefinementConsistencyCheck {
        check_id: "qemu.elf-hash.matches-binary".to_string(),
        passed: json_string_matches(
            evidence,
            RefinementEvidenceKind::QemuTranscriptEvidence,
            &["binary_identity", "release_elf_hash"],
            &binary_identity.final_elf_hash,
        ),
        detail: "QEMU transcript binary_identity.release_elf_hash matches final ELF hash"
            .to_string(),
    });
    checks.push(RefinementConsistencyCheck {
        check_id: "objdump.elf-hash.matches-binary".to_string(),
        passed: json_string_matches(
            evidence,
            RefinementEvidenceKind::ObjdumpDisassemblyAudit,
            &["elf_sha256"],
            &binary_identity.final_elf_hash,
        ),
        detail: "Objdump audit elf_sha256 matches final ELF hash".to_string(),
    });
    checks
}

fn evidence_hash_matches(
    evidence: &[EvidenceDocument],
    kind: RefinementEvidenceKind,
    expected: &str,
) -> bool {
    evidence
        .iter()
        .find(|document| document.reference.kind == kind)
        .map(|document| document.reference.sha256 == expected)
        .unwrap_or(false)
}

fn json_string_matches(
    evidence: &[EvidenceDocument],
    kind: RefinementEvidenceKind,
    keys: &[&str],
    expected: &str,
) -> bool {
    let Some(document) = evidence
        .iter()
        .find(|document| document.reference.kind == kind)
    else {
        return false;
    };
    let mut cursor = &document.json;
    for key in keys {
        let Some(next) = cursor.get(*key) else {
            return false;
        };
        cursor = next;
    }
    cursor
        .as_str()
        .map(|value| value == expected)
        .unwrap_or(false)
}

fn manifest_verdict(
    evidence: &[EvidenceDocument],
    checks: &[RefinementConsistencyCheck],
) -> RefinementManifestVerdict {
    if checks.iter().any(|check| !check.passed) {
        return RefinementManifestVerdict::Fail;
    }
    let mut saw_non_pass = false;
    for document in evidence {
        let Some(verdict) = &document.reference.verdict else {
            continue;
        };
        match verdict.as_str() {
            "pass" => {}
            "incomplete" | "planned" => return RefinementManifestVerdict::Incomplete,
            _ => saw_non_pass = true,
        }
    }
    if saw_non_pass {
        RefinementManifestVerdict::Fail
    } else {
        RefinementManifestVerdict::Pass
    }
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), ManifestError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| ManifestError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, json).map_err(|source| ManifestError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn render_summary(manifest: &RefinementManifest) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "# MVA-1 Refinement Manifest\n");
    let _ = writeln!(rendered, "- verdict: {:?}", manifest.verdict);
    let _ = writeln!(rendered, "- claim_scope: {:?}", manifest.claim_scope);
    let _ = writeln!(
        rendered,
        "- generated_at_utc: {}",
        manifest.generated_at_utc
    );
    let _ = writeln!(
        rendered,
        "- git_sha: {}",
        manifest.binary_identity.provenance_record.git_sha
    );
    let _ = writeln!(
        rendered,
        "- final_elf_hash: {}",
        manifest.binary_identity.final_elf_hash
    );
    let _ = writeln!(
        rendered,
        "- linker_script_hash: {}",
        manifest
            .binary_identity
            .provenance_record
            .linker_script_hash
    );
    let _ = writeln!(rendered, "\n## Evidence\n");
    for reference in &manifest.evidence {
        let verdict = reference.verdict.as_deref().unwrap_or("n/a");
        let _ = writeln!(
            rendered,
            "- {}: kind={:?} verdict={} sha256={} path={}",
            reference.evidence_id, reference.kind, verdict, reference.sha256, reference.path
        );
    }
    let _ = writeln!(rendered, "\n## Consistency Checks\n");
    for check in &manifest.consistency_checks {
        let _ = writeln!(
            rendered,
            "- {}: {} ({})",
            check.check_id, check.passed, check.detail
        );
    }
    let _ = writeln!(rendered, "\n## Non-Claims\n");
    for non_claim in &manifest.non_claims {
        let _ = writeln!(rendered, "- {non_claim}");
    }
    let _ = writeln!(rendered, "\n## Notes\n");
    for note in &manifest.notes {
        let _ = writeln!(rendered, "- {note}");
    }
    rendered
}

fn generated_at_now() -> Result<GeneratedAt, ManifestError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(ManifestError::Time)?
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

fn component_root() -> Result<PathBuf, ManifestError> {
    std::env::current_dir()
        .map(|cwd| {
            if cwd.ends_with("mva1_refinement_manifest") {
                cwd
            } else {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            }
        })
        .map_err(|source| ManifestError::Io {
            path: PathBuf::from("."),
            source,
        })
}

fn absolutize(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("{digest:x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_fails_on_nonpassing_required_evidence() {
        let evidence = vec![EvidenceDocument {
            reference: RefinementEvidenceReference {
                evidence_id: "objdump".to_string(),
                kind: RefinementEvidenceKind::ObjdumpDisassemblyAudit,
                path: "report.json".to_string(),
                sha256: "a".repeat(64),
                byte_len: 1,
                schema_version: Some(1),
                verdict: Some("fail".to_string()),
                required: true,
                binding_notes: Vec::new(),
            },
            json: Value::Null,
        }];
        let checks = vec![RefinementConsistencyCheck {
            check_id: "check".to_string(),
            passed: true,
            detail: "ok".to_string(),
        }];
        assert_eq!(
            manifest_verdict(&evidence, &checks),
            RefinementManifestVerdict::Fail
        );
    }

    #[test]
    fn json_string_match_walks_nested_objects() {
        let evidence = vec![EvidenceDocument {
            reference: RefinementEvidenceReference {
                evidence_id: "qemu".to_string(),
                kind: RefinementEvidenceKind::QemuTranscriptEvidence,
                path: "report.json".to_string(),
                sha256: "b".repeat(64),
                byte_len: 1,
                schema_version: Some(1),
                verdict: Some("pass".to_string()),
                required: true,
                binding_notes: Vec::new(),
            },
            json: serde_json::json!({"binary_identity": {"release_elf_hash": "abc"}}),
        }];
        assert!(json_string_matches(
            &evidence,
            RefinementEvidenceKind::QemuTranscriptEvidence,
            &["binary_identity", "release_elf_hash"],
            "abc"
        ));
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
    fn validates_complete_scaffolding_manifest() {
        let binary_identity = RefinementBinaryIdentity {
            provenance_record: BinaryProvenanceRecord {
                git_sha: "abc123".to_string(),
                toolchain_hash: "a".repeat(64),
                linker_script_hash: "b".repeat(64),
            },
            git_dirty: false,
            linker_script_path: "linker.ld".to_string(),
            final_elf_path: "kernel.elf".to_string(),
            final_elf_hash: "c".repeat(64),
        };
        let evidence = vec![
            evidence_reference(
                "coq",
                RefinementEvidenceKind::CoqProofArtifactBinding,
                Some("pass"),
            ),
            evidence_reference("kani", RefinementEvidenceKind::KaniEvidence, Some("pass")),
            evidence_reference(
                "binary",
                RefinementEvidenceKind::BinaryProvenance,
                Some("pass"),
            ),
            evidence_reference("linker", RefinementEvidenceKind::LinkerConfiguration, None),
            evidence_reference("elf", RefinementEvidenceKind::FinalOptimizedElf, None),
            evidence_reference(
                "objdump",
                RefinementEvidenceKind::ObjdumpDisassemblyAudit,
                Some("pass"),
            ),
            evidence_reference(
                "fence",
                RefinementEvidenceKind::FenceVerificationRules,
                Some("pass"),
            ),
            evidence_reference(
                "qemu",
                RefinementEvidenceKind::QemuTranscriptEvidence,
                Some("pass"),
            ),
            evidence_reference(
                "tcb",
                RefinementEvidenceKind::BoundedTcbManifest,
                Some("pass"),
            ),
        ];
        let manifest = RefinementManifest {
            schema_version: MVA1_REFINEMENT_MANIFEST_SCHEMA_VERSION,
            generated_at_unix_seconds: 0,
            generated_at_utc: unix_seconds_to_utc_iso8601(0),
            manifest_id: "mva1-refinement-abc123".to_string(),
            verdict: RefinementManifestVerdict::Pass,
            claim_scope: RefinementClaimScope::Mva1ScaffoldingOnly,
            hash_algorithm: MVA1_REFINEMENT_MANIFEST_HASH_ALGORITHM.to_string(),
            binary_identity,
            evidence,
            consistency_checks: vec![RefinementConsistencyCheck {
                check_id: "all-bound".to_string(),
                passed: true,
                detail: "all required artifacts are represented".to_string(),
            }],
            non_claims: vec![
                "MVA-1 is release-grade assurance scaffolding, not a completed seL4-level assurance claim."
                    .to_string(),
            ],
            notes: Vec::new(),
        };

        assert!(validate_refinement_manifest(&manifest).is_ok());
    }

    fn evidence_reference(
        evidence_id: &str,
        kind: RefinementEvidenceKind,
        verdict: Option<&str>,
    ) -> RefinementEvidenceReference {
        RefinementEvidenceReference {
            evidence_id: evidence_id.to_string(),
            kind,
            path: format!("{evidence_id}.json"),
            sha256: "d".repeat(64),
            byte_len: 1,
            schema_version: Some(1),
            verdict: verdict.map(ToString::to_string),
            required: true,
            binding_notes: Vec::new(),
        }
    }
}
