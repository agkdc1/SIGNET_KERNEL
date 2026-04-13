use serde::{Deserialize, Serialize};

pub const MVA1_REFINEMENT_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MVA1_REFINEMENT_MANIFEST_HASH_ALGORITHM: &str = "SHA-256";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefinementManifestVerdict {
    Pass,
    Fail,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefinementClaimScope {
    Mva1ScaffoldingOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefinementEvidenceKind {
    CoqProofArtifactBinding,
    KaniEvidence,
    BinaryProvenance,
    LinkerConfiguration,
    FinalOptimizedElf,
    ObjdumpDisassemblyAudit,
    FenceVerificationRules,
    QemuTranscriptEvidence,
    BoundedTcbManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefinementEvidenceReference {
    pub evidence_id: String,
    pub kind: RefinementEvidenceKind,
    pub path: String,
    pub sha256: String,
    pub byte_len: u64,
    pub schema_version: Option<u32>,
    pub verdict: Option<String>,
    pub required: bool,
    pub binding_notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryProvenanceRecord {
    pub git_sha: String,
    pub toolchain_hash: String,
    pub linker_script_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefinementBinaryIdentity {
    pub provenance_record: BinaryProvenanceRecord,
    pub git_dirty: bool,
    pub linker_script_path: String,
    pub final_elf_path: String,
    pub final_elf_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefinementConsistencyCheck {
    pub check_id: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefinementManifest {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub manifest_id: String,
    pub verdict: RefinementManifestVerdict,
    pub claim_scope: RefinementClaimScope,
    pub hash_algorithm: String,
    pub binary_identity: RefinementBinaryIdentity,
    pub evidence: Vec<RefinementEvidenceReference>,
    pub consistency_checks: Vec<RefinementConsistencyCheck>,
    pub non_claims: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefinementManifestContractError {
    UnsupportedSchema {
        expected: u32,
        observed: u32,
    },
    UnsupportedHashAlgorithm {
        expected: &'static str,
        observed: String,
    },
    WrongClaimScope,
    EmptyManifestId,
    EmptyBinaryGitSha,
    EmptyToolchainHash,
    EmptyLinkerScriptHash,
    EmptyFinalElfHash,
    EmptyEvidenceSet,
    MissingRequiredEvidence {
        kind: RefinementEvidenceKind,
    },
    EmptyEvidenceId,
    EmptyEvidencePath {
        evidence_id: String,
    },
    InvalidEvidenceHash {
        evidence_id: String,
    },
    EmptyNonClaims,
    MissingScaffoldingNonClaim,
    PassingManifestWithFailedCheck {
        check_id: String,
    },
    PassingManifestWithNonPassingEvidence {
        evidence_id: String,
        verdict: String,
    },
}

pub fn validate_refinement_manifest(
    manifest: &RefinementManifest,
) -> Result<(), RefinementManifestContractError> {
    if manifest.schema_version != MVA1_REFINEMENT_MANIFEST_SCHEMA_VERSION {
        return Err(RefinementManifestContractError::UnsupportedSchema {
            expected: MVA1_REFINEMENT_MANIFEST_SCHEMA_VERSION,
            observed: manifest.schema_version,
        });
    }
    if manifest.hash_algorithm != MVA1_REFINEMENT_MANIFEST_HASH_ALGORITHM {
        return Err(RefinementManifestContractError::UnsupportedHashAlgorithm {
            expected: MVA1_REFINEMENT_MANIFEST_HASH_ALGORITHM,
            observed: manifest.hash_algorithm.clone(),
        });
    }
    if manifest.claim_scope != RefinementClaimScope::Mva1ScaffoldingOnly {
        return Err(RefinementManifestContractError::WrongClaimScope);
    }
    if manifest.manifest_id.is_empty() {
        return Err(RefinementManifestContractError::EmptyManifestId);
    }
    if manifest
        .binary_identity
        .provenance_record
        .git_sha
        .is_empty()
    {
        return Err(RefinementManifestContractError::EmptyBinaryGitSha);
    }
    if !is_sha256_hex(&manifest.binary_identity.provenance_record.toolchain_hash) {
        return Err(RefinementManifestContractError::EmptyToolchainHash);
    }
    if !is_sha256_hex(
        &manifest
            .binary_identity
            .provenance_record
            .linker_script_hash,
    ) {
        return Err(RefinementManifestContractError::EmptyLinkerScriptHash);
    }
    if !is_sha256_hex(&manifest.binary_identity.final_elf_hash) {
        return Err(RefinementManifestContractError::EmptyFinalElfHash);
    }
    if manifest.evidence.is_empty() {
        return Err(RefinementManifestContractError::EmptyEvidenceSet);
    }
    for kind in REQUIRED_EVIDENCE_KINDS {
        if !manifest
            .evidence
            .iter()
            .any(|reference| reference.required && reference.kind == kind)
        {
            return Err(RefinementManifestContractError::MissingRequiredEvidence { kind });
        }
    }
    for reference in &manifest.evidence {
        if reference.evidence_id.is_empty() {
            return Err(RefinementManifestContractError::EmptyEvidenceId);
        }
        if reference.path.is_empty() {
            return Err(RefinementManifestContractError::EmptyEvidencePath {
                evidence_id: reference.evidence_id.clone(),
            });
        }
        if !is_sha256_hex(&reference.sha256) {
            return Err(RefinementManifestContractError::InvalidEvidenceHash {
                evidence_id: reference.evidence_id.clone(),
            });
        }
    }
    if manifest.non_claims.is_empty() {
        return Err(RefinementManifestContractError::EmptyNonClaims);
    }
    if !manifest
        .non_claims
        .iter()
        .any(|non_claim| non_claim.contains("seL4-level assurance"))
    {
        return Err(RefinementManifestContractError::MissingScaffoldingNonClaim);
    }
    if manifest.verdict == RefinementManifestVerdict::Pass {
        for check in &manifest.consistency_checks {
            if !check.passed {
                return Err(
                    RefinementManifestContractError::PassingManifestWithFailedCheck {
                        check_id: check.check_id.clone(),
                    },
                );
            }
        }
        for reference in &manifest.evidence {
            if let Some(verdict) = &reference.verdict {
                if verdict != "pass" {
                    return Err(
                        RefinementManifestContractError::PassingManifestWithNonPassingEvidence {
                            evidence_id: reference.evidence_id.clone(),
                            verdict: verdict.clone(),
                        },
                    );
                }
            }
        }
    }
    Ok(())
}

const REQUIRED_EVIDENCE_KINDS: [RefinementEvidenceKind; 9] = [
    RefinementEvidenceKind::CoqProofArtifactBinding,
    RefinementEvidenceKind::KaniEvidence,
    RefinementEvidenceKind::BinaryProvenance,
    RefinementEvidenceKind::LinkerConfiguration,
    RefinementEvidenceKind::FinalOptimizedElf,
    RefinementEvidenceKind::ObjdumpDisassemblyAudit,
    RefinementEvidenceKind::FenceVerificationRules,
    RefinementEvidenceKind::QemuTranscriptEvidence,
    RefinementEvidenceKind::BoundedTcbManifest,
];

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
