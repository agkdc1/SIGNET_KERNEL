#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use sha2::{Digest, Sha256};

#[path = "../../contracts/mva1_coq_artifact_binding.rs"]
pub mod contract;

use contract::{
    validate_coq_artifact_binding_manifest, CoqArtifactBindingManifest, CoqArtifactKind,
    CoqBindingVerdict, CoqProofBoundaryBinding, CoqProofBoundaryKind,
    MVA1_COQ_ARTIFACT_BINDING_SCHEMA_VERSION,
};

const DEFAULT_ARTIFACTS_DIR: &str = "mva1_coq_artifact_binding/artifacts/latest";
const DEFAULT_VERIFY_MD: &str = "VERIFY.md";
const MANIFEST_FILE: &str = "coq-artifact-bindings.json";
const SUMMARY_FILE: &str = "summary.md";

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long)]
    pub root: Option<PathBuf>,
    #[arg(long)]
    pub verify: Option<PathBuf>,
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
    #[arg(long, default_value_t = false)]
    pub fail_on_missing_marker: bool,
}

#[derive(Debug)]
pub enum BindingError {
    Contract(String),
    MissingMarker {
        boundary_id: String,
        marker: String,
    },
    MissingArtifact {
        boundary_id: String,
        path: String,
    },
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    InvalidRoot {
        path: PathBuf,
    },
    OutsideMicrokernel {
        path: PathBuf,
    },
    Time(std::time::SystemTimeError),
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(detail) => write!(f, "contract validation failed: {detail}"),
            Self::MissingMarker {
                boundary_id,
                marker,
            } => {
                write!(f, "VERIFY.md marker missing for {boundary_id}: {marker}")
            }
            Self::MissingArtifact { boundary_id, path } => {
                write!(f, "required artifact missing for {boundary_id}: {path}")
            }
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(f, "JSON failure at {}: {source}", path.display())
            }
            Self::InvalidRoot { path } => write!(f, "invalid microkernel root: {}", path.display()),
            Self::OutsideMicrokernel { path } => {
                write!(f, "path escapes repository root: {}", path.display())
            }
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for BindingError {}

#[derive(Debug, Clone)]
struct BoundarySpec {
    boundary_id: &'static str,
    boundary_kind: CoqProofBoundaryKind,
    claim: &'static str,
    primary_source_path: &'static str,
    primary_checked_artifact_path: Option<&'static str>,
    verify_markers: &'static [&'static str],
    artifacts: &'static [ArtifactSpec],
}

#[derive(Debug, Clone)]
struct ArtifactSpec {
    artifact_id: &'static str,
    kind: CoqArtifactKind,
    path: &'static str,
}

const BOUNDARY_SPECS: &[BoundarySpec] = &[
    BoundarySpec {
        boundary_id: "coq.epoch_safety",
        boundary_kind: CoqProofBoundaryKind::EpochSafety,
        claim: "Checked Coq model for fail-stop epoch overflow and no-wrap resurrection behavior.",
        primary_source_path: "kernel/src/proof/EpochSafety.v",
        primary_checked_artifact_path: Some("kernel/src/proof/EpochSafety.vo"),
        verify_markers: &[
            "Epoch Safety",
            "advance_epoch_overflow_is_fail_stop",
            "previously_live_capability_expires_after_successful_advance",
        ],
        artifacts: &[
            artifact("epoch-safety.source", CoqArtifactKind::Source, "kernel/src/proof/EpochSafety.v"),
            artifact("epoch-safety.vo", CoqArtifactKind::CheckedObject, "kernel/src/proof/EpochSafety.vo"),
            artifact("epoch-safety.vok", CoqArtifactKind::VokCertificate, "kernel/src/proof/EpochSafety.vok"),
            artifact("epoch-safety.vos", CoqArtifactKind::VosCertificate, "kernel/src/proof/EpochSafety.vos"),
            artifact("epoch-safety.glob", CoqArtifactKind::GlobIndex, "kernel/src/proof/EpochSafety.glob"),
            artifact("epoch-safety.coq-log", CoqArtifactKind::BuildLog, "artifacts/verify-microkernel-smp/coq/kernel__src__proof__EpochSafety.v.log"),
        ],
    },
    BoundarySpec {
        boundary_id: "coq.sequential_proof_lift_under_kgl",
        boundary_kind: CoqProofBoundaryKind::SequentialProofLiftUnderKgl,
        claim: "Checked Phase 3a proof lift from the sequential in-kernel predicate to KGL plus hart-local obligations.",
        primary_source_path: "kernel/src/proof/SequentialProofLift.v",
        primary_checked_artifact_path: Some("kernel/src/proof/SequentialProofLift.vo"),
        verify_markers: &[
            "Sequential Proof Lift under KGL",
            "lifted_sequential_precondition",
            "l8_sequential_proof_lift/proof/SequentialProofLift.v",
        ],
        artifacts: &[
            artifact("kernel-sequential-proof-lift.source", CoqArtifactKind::Source, "kernel/src/proof/SequentialProofLift.v"),
            artifact("kernel-sequential-proof-lift.vo", CoqArtifactKind::CheckedObject, "kernel/src/proof/SequentialProofLift.vo"),
            artifact("kernel-sequential-proof-lift.vok", CoqArtifactKind::VokCertificate, "kernel/src/proof/SequentialProofLift.vok"),
            artifact("kernel-sequential-proof-lift.vos", CoqArtifactKind::VosCertificate, "kernel/src/proof/SequentialProofLift.vos"),
            artifact("kernel-sequential-proof-lift.glob", CoqArtifactKind::GlobIndex, "kernel/src/proof/SequentialProofLift.glob"),
            artifact("kernel-sequential-proof-lift.coq-log", CoqArtifactKind::BuildLog, "artifacts/verify-microkernel-smp/coq/kernel__src__proof__SequentialProofLift.v.log"),
            artifact("l8-sequential-proof-lift.source", CoqArtifactKind::Source, "l8_sequential_proof_lift/proof/SequentialProofLift.v"),
            artifact("l8-sequential-proof-lift.vo", CoqArtifactKind::CheckedObject, "l8_sequential_proof_lift/proof/SequentialProofLift.vo"),
            artifact("l8-sequential-proof-lift.vok", CoqArtifactKind::VokCertificate, "l8_sequential_proof_lift/proof/SequentialProofLift.vok"),
            artifact("l8-sequential-proof-lift.vos", CoqArtifactKind::VosCertificate, "l8_sequential_proof_lift/proof/SequentialProofLift.vos"),
            artifact("l8-sequential-proof-lift.glob", CoqArtifactKind::GlobIndex, "l8_sequential_proof_lift/proof/SequentialProofLift.glob"),
            artifact("l8-sequential-proof-lift.coq-log", CoqArtifactKind::BuildLog, "artifacts/verify-microkernel-smp/coq/l8_sequential_proof_lift__proof__SequentialProofLift.v.log"),
            artifact("l8-sequential-proof-lift.readme", CoqArtifactKind::Readme, "l8_sequential_proof_lift/README.md"),
        ],
    },
    BoundarySpec {
        boundary_id: "coq.ipc_fastpath_direct_handoff",
        boundary_kind: CoqProofBoundaryKind::IpcFastpathDirectHandoff,
        claim: "Checked Coq model for positional IPC fastpath direct sender-to-receiver handoff.",
        primary_source_path: "l6_ipc_fastpath_correctness_proofs/proof/IpcFastpathCorrectness.v",
        primary_checked_artifact_path: Some("l6_ipc_fastpath_correctness_proofs/proof/IpcFastpathCorrectness.vo"),
        verify_markers: &[
            "IPC Fastpath Direct Handoff",
            "direct_fastpath_preserves_sender_to_receiver_handoff",
        ],
        artifacts: &[
            artifact("ipc-fastpath-direct-handoff.source", CoqArtifactKind::Source, "l6_ipc_fastpath_correctness_proofs/proof/IpcFastpathCorrectness.v"),
            artifact("ipc-fastpath-direct-handoff.vo", CoqArtifactKind::CheckedObject, "l6_ipc_fastpath_correctness_proofs/proof/IpcFastpathCorrectness.vo"),
            artifact("ipc-fastpath-direct-handoff.vok", CoqArtifactKind::VokCertificate, "l6_ipc_fastpath_correctness_proofs/proof/IpcFastpathCorrectness.vok"),
            artifact("ipc-fastpath-direct-handoff.vos", CoqArtifactKind::VosCertificate, "l6_ipc_fastpath_correctness_proofs/proof/IpcFastpathCorrectness.vos"),
            artifact("ipc-fastpath-direct-handoff.glob", CoqArtifactKind::GlobIndex, "l6_ipc_fastpath_correctness_proofs/proof/IpcFastpathCorrectness.glob"),
            artifact("ipc-fastpath-direct-handoff.coq-log", CoqArtifactKind::BuildLog, "artifacts/verify-microkernel-smp/coq/l6_ipc_fastpath_correctness_proofs__proof__IpcFastpathCorrectness.v.log"),
            artifact("ipc-fastpath-direct-handoff.readme", CoqArtifactKind::Readme, "l6_ipc_fastpath_correctness_proofs/README.md"),
        ],
    },
    BoundarySpec {
        boundary_id: "coq.smp_proof_boundary_support",
        boundary_kind: CoqProofBoundaryKind::SmpProofBoundarySupport,
        claim: "Bound proof-boundary documents and QEMU evidence supporting the Phase 3a KGL and hart-local SMP assumptions used by the Coq proof lift.",
        primary_source_path: "l4_trap_kgl_integration/docs/proof-boundary.md",
        primary_checked_artifact_path: None,
        verify_markers: &[
            "Trap and Scheduler Proof Boundary",
            "Layer 1 assembly shim",
            "KernelGlobalLockTicket",
            "QEMU/SMP Evidence Supporting the Proof Boundary",
        ],
        artifacts: &[
            artifact("trap-kgl-proof-boundary.doc", CoqArtifactKind::BoundaryDocument, "l4_trap_kgl_integration/docs/proof-boundary.md"),
            artifact("scheduler-smp-proof-boundary.doc", CoqArtifactKind::BoundaryDocument, "l5_scheduler_smp_baseline/docs/proof-boundary.md"),
            artifact("smp-boot-validation.report", CoqArtifactKind::QemuEvidence, "artifacts/verify-microkernel-smp/l7-smp-boot-validation/report.txt"),
            artifact("smp-boot-validation.summary", CoqArtifactKind::QemuEvidence, "artifacts/verify-microkernel-smp/l7-smp-boot-validation/summary.md"),
            artifact("smp-secondary-bringup.serial", CoqArtifactKind::QemuEvidence, "artifacts/verify-microkernel-smp/l7-smp-boot-validation/secondary-bringup/serial.log"),
            artifact("smp-missing-hart-local.serial", CoqArtifactKind::QemuEvidence, "artifacts/verify-microkernel-smp/l7-smp-boot-validation/missing-hart-local/serial.log"),
            artifact("smp-kgl-violation.serial", CoqArtifactKind::QemuEvidence, "artifacts/verify-microkernel-smp/l7-smp-boot-validation/kgl-violation/serial.log"),
            artifact("spinloop-tlb-shootdown-safe-point.serial", CoqArtifactKind::QemuEvidence, "artifacts/verify-microkernel-smp/l6-spinloop-tlb-shootdown-safe-point/serial.log"),
        ],
    },
];

const fn artifact(
    artifact_id: &'static str,
    kind: CoqArtifactKind,
    path: &'static str,
) -> ArtifactSpec {
    ArtifactSpec {
        artifact_id,
        kind,
        path,
    }
}

pub fn run_cli() -> Result<(), BindingError> {
    let cli = Cli::parse();
    let root = match cli.root {
        Some(root) => root,
        None => default_microkernel_root()?,
    };
    let verify = cli.verify.unwrap_or_else(|| root.join(DEFAULT_VERIFY_MD));
    let artifacts_dir = absolutize(&root, &cli.artifacts_dir);
    let manifest = build_manifest(&root, &verify, cli.fail_on_missing_marker)?;
    write_outputs(&root, &artifacts_dir, &manifest)?;
    println!("wrote {}", artifacts_dir.join(MANIFEST_FILE).display());
    println!("wrote {}", artifacts_dir.join(SUMMARY_FILE).display());
    println!(
        "verdict={:?} boundaries={} artifacts={}",
        manifest.verdict, manifest.boundary_count, manifest.artifact_count
    );
    Ok(())
}

pub fn build_manifest(
    root: &Path,
    verify_md_path: &Path,
    fail_on_missing_marker: bool,
) -> Result<CoqArtifactBindingManifest, BindingError> {
    validate_root(root)?;
    ensure_inside(root, verify_md_path)?;
    let verify_md = read_to_string(verify_md_path)?;
    let verify_md_sha256 = sha256_file(verify_md_path)?;
    let generated_at = generated_at_now()?;
    let mut boundaries = Vec::new();
    let mut missing_markers = Vec::new();

    for spec in BOUNDARY_SPECS {
        let binding = bind_boundary(root, spec)?;
        for marker in spec.verify_markers {
            if !verify_md.contains(marker) {
                missing_markers.push((spec.boundary_id.to_owned(), (*marker).to_owned()));
            }
        }
        boundaries.push(binding);
    }

    if fail_on_missing_marker {
        if let Some((boundary_id, marker)) = missing_markers.first() {
            return Err(BindingError::MissingMarker {
                boundary_id: boundary_id.clone(),
                marker: marker.clone(),
            });
        }
    }

    let artifact_count = boundaries
        .iter()
        .map(|binding| binding.artifacts.len())
        .sum();
    let manifest = CoqArtifactBindingManifest {
        schema_version: MVA1_COQ_ARTIFACT_BINDING_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        verdict: if missing_markers.is_empty() {
            CoqBindingVerdict::Pass
        } else {
            CoqBindingVerdict::Fail
        },
        microkernel_root: normalize_path(root),
        source_verify_md: rel_path(root, verify_md_path)?,
        verify_md_sha256,
        boundary_count: boundaries.len(),
        artifact_count,
        boundaries,
        notes: vec![
            "Artifact references are normalized relative to src/microkernel before hashing.".to_owned(),
            "Hashes are SHA-256 over the exact bytes of the referenced source, checked Coq artifacts, logs, documents, and QEMU evidence.".to_owned(),
            "SMP proof-boundary support binds audited boundary documents and QEMU evidence; it is not a separate mechanized Coq proof.".to_owned(),
        ],
    };
    validate_coq_artifact_binding_manifest(&manifest)
        .map_err(|error| BindingError::Contract(format!("{error:?}")))?;
    Ok(manifest)
}

fn bind_boundary(
    root: &Path,
    spec: &BoundarySpec,
) -> Result<CoqProofBoundaryBinding, BindingError> {
    let mut artifacts = Vec::new();
    for artifact in spec.artifacts {
        let path = root.join(artifact.path);
        ensure_inside(root, &path)?;
        if !path.is_file() {
            return Err(BindingError::MissingArtifact {
                boundary_id: spec.boundary_id.to_owned(),
                path: artifact.path.to_owned(),
            });
        }
        let metadata = fs::metadata(&path).map_err(|source| BindingError::Io {
            path: path.clone(),
            source,
        })?;
        artifacts.push(contract::CoqArtifactReference {
            artifact_id: artifact.artifact_id.to_owned(),
            kind: artifact.kind,
            normalized_path: rel_path(root, &path)?,
            sha256: sha256_file(&path)?,
            size_bytes: metadata.len(),
        });
    }
    Ok(CoqProofBoundaryBinding {
        boundary_id: spec.boundary_id.to_owned(),
        boundary_kind: spec.boundary_kind,
        claim: spec.claim.to_owned(),
        primary_source_path: spec.primary_source_path.to_owned(),
        primary_checked_artifact_path: spec.primary_checked_artifact_path.map(str::to_owned),
        verify_md_markers: spec
            .verify_markers
            .iter()
            .map(|marker| (*marker).to_owned())
            .collect(),
        artifacts,
    })
}

fn write_outputs(
    root: &Path,
    artifacts_dir: &Path,
    manifest: &CoqArtifactBindingManifest,
) -> Result<(), BindingError> {
    ensure_inside(root, artifacts_dir)?;
    fs::create_dir_all(artifacts_dir).map_err(|source| BindingError::Io {
        path: artifacts_dir.to_path_buf(),
        source,
    })?;
    let manifest_path = artifacts_dir.join(MANIFEST_FILE);
    let summary_path = artifacts_dir.join(SUMMARY_FILE);
    let json = serde_json::to_string_pretty(manifest).map_err(|source| BindingError::Json {
        path: manifest_path.clone(),
        source,
    })?;
    fs::write(&manifest_path, format!("{json}\n")).map_err(|source| BindingError::Io {
        path: manifest_path,
        source,
    })?;
    fs::write(&summary_path, render_summary(manifest)).map_err(|source| BindingError::Io {
        path: summary_path,
        source,
    })?;
    Ok(())
}

fn render_summary(manifest: &CoqArtifactBindingManifest) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# MVA-1 Coq Artifact Binding");
    let _ = writeln!(out);
    let _ = writeln!(out, "- schema_version: {}", manifest.schema_version);
    let _ = writeln!(out, "- verdict: {:?}", manifest.verdict);
    let _ = writeln!(out, "- source_verify_md: {}", manifest.source_verify_md);
    let _ = writeln!(out, "- verify_md_sha256: {}", manifest.verify_md_sha256);
    let _ = writeln!(out, "- boundary_count: {}", manifest.boundary_count);
    let _ = writeln!(out, "- artifact_count: {}", manifest.artifact_count);
    let _ = writeln!(out);
    let _ = writeln!(out, "## Boundaries");
    for boundary in &manifest.boundaries {
        let _ = writeln!(out);
        let _ = writeln!(out, "### {}", boundary.boundary_id);
        let _ = writeln!(out, "- kind: {}", boundary.boundary_kind.as_str());
        let _ = writeln!(out, "- claim: {}", boundary.claim);
        let _ = writeln!(out, "- primary_source: {}", boundary.primary_source_path);
        if let Some(path) = &boundary.primary_checked_artifact_path {
            let _ = writeln!(out, "- primary_checked_artifact: {path}");
        }
        let _ = writeln!(out, "- artifacts: {}", boundary.artifacts.len());
        for artifact in &boundary.artifacts {
            let _ = writeln!(
                out,
                "  - {} {} {} bytes sha256={}",
                artifact.artifact_id,
                artifact.normalized_path,
                artifact.size_bytes,
                artifact.sha256
            );
        }
    }
    out
}

#[derive(Debug, Clone)]
struct GeneratedAt {
    unix_seconds: u64,
    utc_iso8601: String,
}

fn generated_at_now() -> Result<GeneratedAt, BindingError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(BindingError::Time)?
        .as_secs();
    Ok(GeneratedAt {
        unix_seconds,
        utc_iso8601: format!("{unix_seconds}s since Unix epoch"),
    })
}

fn read_to_string(path: &Path) -> Result<String, BindingError> {
    fs::read_to_string(path).map_err(|source| BindingError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn sha256_file(path: &Path) -> Result<String, BindingError> {
    let bytes = fs::read(path).map_err(|source| BindingError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let digest = Sha256::digest(bytes);
    Ok(format!("{digest:x}"))
}

fn default_microkernel_root() -> Result<PathBuf, BindingError> {
    let cwd = std::env::current_dir().map_err(|source| BindingError::Io {
        path: PathBuf::from("."),
        source,
    })?;
    for candidate in cwd.ancestors() {
        if candidate.file_name().and_then(|name| name.to_str()) == Some("microkernel")
            && candidate.join(DEFAULT_VERIFY_MD).is_file()
        {
            return Ok(candidate.to_path_buf());
        }
    }
    Err(BindingError::InvalidRoot { path: cwd })
}

fn validate_root(root: &Path) -> Result<(), BindingError> {
    let canonical = root.canonicalize().map_err(|source| BindingError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    if canonical.file_name().and_then(|name| name.to_str()) == Some("microkernel")
        && canonical.join(DEFAULT_VERIFY_MD).is_file()
    {
        Ok(())
    } else {
        Err(BindingError::InvalidRoot { path: canonical })
    }
}

fn ensure_inside(root: &Path, path: &Path) -> Result<(), BindingError> {
    let root = root.canonicalize().map_err(|source| BindingError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    let candidate = canonicalize_for_boundary(&root, path)?;
    if candidate.starts_with(&root) {
        Ok(())
    } else {
        Err(BindingError::OutsideMicrokernel { path: candidate })
    }
}

fn canonicalize_for_boundary(canonical_root: &Path, path: &Path) -> Result<PathBuf, BindingError> {
    let absolute = absolutize(canonical_root, path);
    if absolute.exists() {
        return absolute.canonicalize().map_err(|source| BindingError::Io {
            path: absolute,
            source,
        });
    }

    let mut existing = absolute.as_path();
    for ancestor in absolute.ancestors() {
        if ancestor.exists() {
            existing = ancestor;
            break;
        }
    }
    let mut candidate = existing.canonicalize().map_err(|source| BindingError::Io {
        path: existing.to_path_buf(),
        source,
    })?;
    let suffix = absolute
        .strip_prefix(existing)
        .map_err(|_| BindingError::OutsideMicrokernel {
            path: absolute.clone(),
        })?;
    for component in suffix.components() {
        candidate.push(component.as_os_str());
    }
    Ok(lexically_normalize(&candidate))
}

fn lexically_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(component) => normalized.push(component),
        }
    }
    normalized
}

fn rel_path(root: &Path, path: &Path) -> Result<String, BindingError> {
    ensure_inside(root, path)?;
    let root = root.canonicalize().map_err(|source| BindingError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    let path = path.canonicalize().map_err(|source| BindingError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    path.strip_prefix(&root)
        .map(normalize_path)
        .map_err(|_| BindingError::OutsideMicrokernel { path })
}

fn absolutize(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn normalize_path(path: &Path) -> String {
    let mut normalized = path.to_string_lossy().replace('\\', "/");
    while normalized.starts_with("//") {
        normalized.remove(0);
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundary_specs_cover_required_release_scopes() {
        let ids = BOUNDARY_SPECS
            .iter()
            .map(|spec| spec.boundary_id)
            .collect::<Vec<_>>();
        assert!(ids.contains(&"coq.epoch_safety"));
        assert!(ids.contains(&"coq.sequential_proof_lift_under_kgl"));
        assert!(ids.contains(&"coq.ipc_fastpath_direct_handoff"));
        assert!(ids.contains(&"coq.smp_proof_boundary_support"));
    }

    #[test]
    fn every_boundary_has_artifacts_and_verify_markers() {
        for spec in BOUNDARY_SPECS {
            assert!(!spec.boundary_id.is_empty());
            assert!(!spec.claim.is_empty());
            assert!(!spec.primary_source_path.is_empty());
            assert!(!spec.verify_markers.is_empty());
            assert!(!spec.artifacts.is_empty());
        }
    }

    #[test]
    fn absolute_paths_do_not_gain_duplicate_root_separator() {
        assert_eq!(
            normalize_path(Path::new("/repository")),
            "/repository"
        );
    }

    #[test]
    fn ensure_inside_rejects_nonexistent_parent_traversal() -> Result<(), Box<dyn std::error::Error>>
    {
        let base =
            std::env::temp_dir().join(format!("mva1-coq-binding-test-{}", std::process::id()));
        let root = base.join("microkernel");
        fs::create_dir_all(&root)?;

        let escaped = root.join("missing").join("..").join("..").join("outside");
        let result = ensure_inside(&root, &escaped);
        fs::remove_dir_all(&base)?;

        assert!(matches!(
            result,
            Err(BindingError::OutsideMicrokernel { .. })
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn ensure_inside_rejects_symlink_escape_for_nonexistent_child(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!(
            "mva1-coq-binding-symlink-test-{}",
            std::process::id()
        ));
        let root = base.join("microkernel");
        let outside = base.join("outside");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&outside)?;
        std::os::unix::fs::symlink(&outside, root.join("outside-link"))?;

        let escaped = root.join("outside-link").join("future-artifact");
        let result = ensure_inside(&root, &escaped);
        fs::remove_dir_all(&base)?;

        assert!(matches!(
            result,
            Err(BindingError::OutsideMicrokernel { .. })
        ));
        Ok(())
    }
}
