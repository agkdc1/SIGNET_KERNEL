use serde::{Deserialize, Serialize};

pub const MVA1_COQ_ARTIFACT_BINDING_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoqBindingVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoqProofBoundaryKind {
    EpochSafety,
    SequentialProofLiftUnderKgl,
    IpcFastpathDirectHandoff,
    SmpProofBoundarySupport,
}

impl CoqProofBoundaryKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EpochSafety => "epoch-safety",
            Self::SequentialProofLiftUnderKgl => "sequential-proof-lift-under-kgl",
            Self::IpcFastpathDirectHandoff => "ipc-fastpath-direct-handoff",
            Self::SmpProofBoundarySupport => "smp-proof-boundary-support",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoqArtifactKind {
    Source,
    CheckedObject,
    VokCertificate,
    VosCertificate,
    GlobIndex,
    BuildLog,
    BoundaryDocument,
    Readme,
    QemuEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoqArtifactReference {
    pub artifact_id: String,
    pub kind: CoqArtifactKind,
    pub normalized_path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoqProofBoundaryBinding {
    pub boundary_id: String,
    pub boundary_kind: CoqProofBoundaryKind,
    pub claim: String,
    pub primary_source_path: String,
    pub primary_checked_artifact_path: Option<String>,
    pub verify_md_markers: Vec<String>,
    pub artifacts: Vec<CoqArtifactReference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoqArtifactBindingManifest {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub verdict: CoqBindingVerdict,
    pub microkernel_root: String,
    pub source_verify_md: String,
    pub verify_md_sha256: String,
    pub boundary_count: usize,
    pub artifact_count: usize,
    pub boundaries: Vec<CoqProofBoundaryBinding>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoqArtifactBindingContractError {
    UnsupportedSchema {
        expected: u32,
        observed: u32,
    },
    EmptyMicrokernelRoot,
    EmptyVerifyMdPath,
    InvalidVerifyMdHash,
    EmptyManifest,
    BoundaryCountMismatch {
        expected: usize,
        observed: usize,
    },
    ArtifactCountMismatch {
        expected: usize,
        observed: usize,
    },
    EmptyBoundaryId,
    EmptyBoundaryClaim {
        boundary_id: String,
    },
    EmptyPrimarySource {
        boundary_id: String,
    },
    EmptyVerifyMarker {
        boundary_id: String,
    },
    EmptyArtifacts {
        boundary_id: String,
    },
    EmptyArtifactId {
        boundary_id: String,
    },
    EmptyArtifactPath {
        boundary_id: String,
        artifact_id: String,
    },
    InvalidArtifactHash {
        boundary_id: String,
        artifact_id: String,
    },
}

pub fn validate_coq_artifact_binding_manifest(
    manifest: &CoqArtifactBindingManifest,
) -> Result<(), CoqArtifactBindingContractError> {
    if manifest.schema_version != MVA1_COQ_ARTIFACT_BINDING_SCHEMA_VERSION {
        return Err(CoqArtifactBindingContractError::UnsupportedSchema {
            expected: MVA1_COQ_ARTIFACT_BINDING_SCHEMA_VERSION,
            observed: manifest.schema_version,
        });
    }
    if manifest.microkernel_root.is_empty() {
        return Err(CoqArtifactBindingContractError::EmptyMicrokernelRoot);
    }
    if manifest.source_verify_md.is_empty() {
        return Err(CoqArtifactBindingContractError::EmptyVerifyMdPath);
    }
    if !is_sha256_hex(&manifest.verify_md_sha256) {
        return Err(CoqArtifactBindingContractError::InvalidVerifyMdHash);
    }
    if manifest.boundaries.is_empty() {
        return Err(CoqArtifactBindingContractError::EmptyManifest);
    }
    if manifest.boundary_count != manifest.boundaries.len() {
        return Err(CoqArtifactBindingContractError::BoundaryCountMismatch {
            expected: manifest.boundaries.len(),
            observed: manifest.boundary_count,
        });
    }
    let artifact_count = manifest
        .boundaries
        .iter()
        .map(|boundary| boundary.artifacts.len())
        .sum();
    if manifest.artifact_count != artifact_count {
        return Err(CoqArtifactBindingContractError::ArtifactCountMismatch {
            expected: artifact_count,
            observed: manifest.artifact_count,
        });
    }

    for boundary in &manifest.boundaries {
        if boundary.boundary_id.is_empty() {
            return Err(CoqArtifactBindingContractError::EmptyBoundaryId);
        }
        if boundary.claim.is_empty() {
            return Err(CoqArtifactBindingContractError::EmptyBoundaryClaim {
                boundary_id: boundary.boundary_id.clone(),
            });
        }
        if boundary.primary_source_path.is_empty() {
            return Err(CoqArtifactBindingContractError::EmptyPrimarySource {
                boundary_id: boundary.boundary_id.clone(),
            });
        }
        if boundary
            .verify_md_markers
            .iter()
            .any(|marker| marker.is_empty())
        {
            return Err(CoqArtifactBindingContractError::EmptyVerifyMarker {
                boundary_id: boundary.boundary_id.clone(),
            });
        }
        if boundary.artifacts.is_empty() {
            return Err(CoqArtifactBindingContractError::EmptyArtifacts {
                boundary_id: boundary.boundary_id.clone(),
            });
        }
        for artifact in &boundary.artifacts {
            if artifact.artifact_id.is_empty() {
                return Err(CoqArtifactBindingContractError::EmptyArtifactId {
                    boundary_id: boundary.boundary_id.clone(),
                });
            }
            if artifact.normalized_path.is_empty() {
                return Err(CoqArtifactBindingContractError::EmptyArtifactPath {
                    boundary_id: boundary.boundary_id.clone(),
                    artifact_id: artifact.artifact_id.clone(),
                });
            }
            if !is_sha256_hex(&artifact.sha256) {
                return Err(CoqArtifactBindingContractError::InvalidArtifactHash {
                    boundary_id: boundary.boundary_id.clone(),
                    artifact_id: artifact.artifact_id.clone(),
                });
            }
        }
    }

    Ok(())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
