use serde::{Deserialize, Serialize};

pub const MVA1_RELEASE_BUNDLE_SCHEMA_VERSION: u32 = 1;
pub const MVA1_RELEASE_BUNDLE_HASH_ALGORITHM: &str = "SHA-256";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mva1ReleaseProfile {
    Release,
    Integration,
}

impl Mva1ReleaseProfile {
    #[must_use]
    pub const fn strict(self) -> bool {
        matches!(self, Self::Release)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mva1BundleVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mva1EvidenceKind {
    CoqArtifactBindings,
    KaniEvidence,
    BinaryProvenance,
    LinkerScript,
    FinalElf,
    ObjdumpAudit,
    QemuTranscript,
    TcbBoundary,
}

impl Mva1EvidenceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CoqArtifactBindings => "coq-artifact-bindings",
            Self::KaniEvidence => "kani-evidence",
            Self::BinaryProvenance => "binary-provenance",
            Self::LinkerScript => "linker-script",
            Self::FinalElf => "final-elf",
            Self::ObjdumpAudit => "objdump-audit",
            Self::QemuTranscript => "qemu-transcript",
            Self::TcbBoundary => "tcb-boundary",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mva1EvidenceFileDigest {
    pub artifact_id: String,
    pub kind: Mva1EvidenceKind,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mva1EvidenceReportBinding {
    pub component_id: String,
    pub kind: Mva1EvidenceKind,
    pub required: bool,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub schema_version: Option<u32>,
    pub verdict: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mva1ReleaseBundleManifest {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub bundle_assembler_version: String,
    pub profile: Mva1ReleaseProfile,
    pub verdict: Mva1BundleVerdict,
    pub hash_algorithm: String,
    pub microkernel_root: String,
    pub release_elf_path: String,
    pub release_elf_sha256: String,
    pub release_elf_size_bytes: u64,
    pub linker_script_path: String,
    pub linker_script_sha256: String,
    pub binary_provenance_git_sha: String,
    pub binary_provenance_toolchain_hash: String,
    pub binary_provenance_linker_script_hash: String,
    pub bundle_sha256: String,
    pub component_reports: Vec<Mva1EvidenceReportBinding>,
    pub bound_artifacts: Vec<Mva1EvidenceFileDigest>,
    pub rejected_reasons: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mva1ReleaseBundleContractError {
    UnsupportedSchema {
        expected: u32,
        observed: u32,
    },
    UnsupportedHashAlgorithm {
        expected: &'static str,
        observed: String,
    },
    EmptyBundleAssemblerVersion,
    EmptyMicrokernelRoot,
    EmptyReleaseElfPath,
    InvalidReleaseElfHash,
    EmptyLinkerScriptPath,
    InvalidLinkerScriptHash,
    EmptyBinaryProvenanceGitSha,
    InvalidToolchainHash,
    InvalidBundleHash,
    MissingRequiredComponent {
        kind: Mva1EvidenceKind,
    },
    RequiredComponentNotPassing {
        component_id: String,
        verdict: Option<String>,
    },
    PassingManifestHasRejections,
}

pub fn validate_mva1_release_bundle_manifest(
    manifest: &Mva1ReleaseBundleManifest,
) -> Result<(), Mva1ReleaseBundleContractError> {
    if manifest.schema_version != MVA1_RELEASE_BUNDLE_SCHEMA_VERSION {
        return Err(Mva1ReleaseBundleContractError::UnsupportedSchema {
            expected: MVA1_RELEASE_BUNDLE_SCHEMA_VERSION,
            observed: manifest.schema_version,
        });
    }
    if manifest.hash_algorithm != MVA1_RELEASE_BUNDLE_HASH_ALGORITHM {
        return Err(Mva1ReleaseBundleContractError::UnsupportedHashAlgorithm {
            expected: MVA1_RELEASE_BUNDLE_HASH_ALGORITHM,
            observed: manifest.hash_algorithm.clone(),
        });
    }
    if manifest.bundle_assembler_version.is_empty() {
        return Err(Mva1ReleaseBundleContractError::EmptyBundleAssemblerVersion);
    }
    if manifest.microkernel_root.is_empty() {
        return Err(Mva1ReleaseBundleContractError::EmptyMicrokernelRoot);
    }
    if manifest.release_elf_path.is_empty() {
        return Err(Mva1ReleaseBundleContractError::EmptyReleaseElfPath);
    }
    if !is_sha256_hex(&manifest.release_elf_sha256) {
        return Err(Mva1ReleaseBundleContractError::InvalidReleaseElfHash);
    }
    if manifest.linker_script_path.is_empty() {
        return Err(Mva1ReleaseBundleContractError::EmptyLinkerScriptPath);
    }
    if !is_sha256_hex(&manifest.linker_script_sha256) {
        return Err(Mva1ReleaseBundleContractError::InvalidLinkerScriptHash);
    }
    if manifest.binary_provenance_git_sha.is_empty() {
        return Err(Mva1ReleaseBundleContractError::EmptyBinaryProvenanceGitSha);
    }
    if !is_sha256_hex(&manifest.binary_provenance_toolchain_hash) {
        return Err(Mva1ReleaseBundleContractError::InvalidToolchainHash);
    }
    if !is_sha256_hex(&manifest.bundle_sha256) {
        return Err(Mva1ReleaseBundleContractError::InvalidBundleHash);
    }
    for kind in [
        Mva1EvidenceKind::CoqArtifactBindings,
        Mva1EvidenceKind::KaniEvidence,
        Mva1EvidenceKind::BinaryProvenance,
        Mva1EvidenceKind::ObjdumpAudit,
        Mva1EvidenceKind::QemuTranscript,
        Mva1EvidenceKind::TcbBoundary,
    ] {
        if !manifest
            .component_reports
            .iter()
            .any(|component| component.required && component.kind == kind)
        {
            return Err(Mva1ReleaseBundleContractError::MissingRequiredComponent { kind });
        }
    }
    for component in &manifest.component_reports {
        if component.required && component.verdict.as_deref() != Some("pass") {
            return Err(
                Mva1ReleaseBundleContractError::RequiredComponentNotPassing {
                    component_id: component.component_id.clone(),
                    verdict: component.verdict.clone(),
                },
            );
        }
    }
    if manifest.verdict == Mva1BundleVerdict::Pass && !manifest.rejected_reasons.is_empty() {
        return Err(Mva1ReleaseBundleContractError::PassingManifestHasRejections);
    }
    Ok(())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
