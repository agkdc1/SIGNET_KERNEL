use serde::{Deserialize, Serialize};

pub const MVA1_TCB_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MVA1_TCB_MANIFEST_HASH_ALGORITHM: &str = "SHA-256";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcbManifestVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcbManifestEntryKind {
    AuditedBootShim,
    FirstRustInstruction,
    KernelCrateBoundary,
    ToolchainAssumption,
    QemuBoundaryAssumption,
    NonClaim,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbManifestSourceDigest {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub required_markers: Vec<String>,
    pub observed_markers: Vec<String>,
    pub missing_markers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbManifestEntry {
    pub id: String,
    pub kind: TcbManifestEntryKind,
    pub title: String,
    pub trusted_scope: String,
    pub proof_boundary_role: String,
    pub source_digests: Vec<TcbManifestSourceDigest>,
    pub audit_obligations: Vec<String>,
    pub bound_evidence_artifacts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbTransitionPoint {
    pub transition_id: String,
    pub from_boundary: String,
    pub to_boundary: String,
    pub rust_entry_symbol: String,
    pub first_formal_instruction_symbol: String,
    pub handoff_contract_type: String,
    pub source_path: String,
    pub evidence_markers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelCrateBoundary {
    pub crate_name: String,
    pub crate_path: String,
    pub formal_kernel_begins_after: String,
    pub proof_owned_semantics: Vec<String>,
    pub explicitly_trusted_outside_coq: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbAssumption {
    pub id: String,
    pub scope: String,
    pub assumption: String,
    pub release_binding: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbNonClaim {
    pub id: String,
    pub statement: String,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbManifestReport {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub verdict: TcbManifestVerdict,
    pub hash_algorithm: String,
    pub manifest_bundle_sha256: String,
    pub microkernel_root: String,
    pub transition_point: TcbTransitionPoint,
    pub kernel_crate_boundary: KernelCrateBoundary,
    pub audited_entries: Vec<TcbManifestEntry>,
    pub toolchain_assumptions: Vec<TcbAssumption>,
    pub qemu_boundary_assumptions: Vec<TcbAssumption>,
    pub non_claims: Vec<TcbNonClaim>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcbManifestContractError {
    UnsupportedSchema {
        expected: u32,
        observed: u32,
    },
    UnsupportedHashAlgorithm {
        expected: &'static str,
        observed: String,
    },
    InvalidBundleHash,
    EmptyMicrokernelRoot,
    EmptyTransitionField(&'static str),
    EmptyKernelCrateBoundary(&'static str),
    MissingEntryKind(TcbManifestEntryKind),
    EmptyEntryId,
    EmptyEntryTitle {
        entry_id: String,
    },
    EmptyTrustedScope {
        entry_id: String,
    },
    EmptyProofBoundaryRole {
        entry_id: String,
    },
    EmptyAuditObligations {
        entry_id: String,
    },
    EmptySourcePath {
        entry_id: String,
    },
    InvalidSourceHash {
        entry_id: String,
        path: String,
    },
    MissingMarker {
        entry_id: String,
        path: String,
        marker: String,
    },
    EmptyAssumption {
        assumption_id: String,
    },
    EmptyNonClaim {
        non_claim_id: String,
    },
    MissingNoSel4NonClaim,
}

pub fn validate_tcb_manifest_report(
    report: &TcbManifestReport,
) -> Result<(), TcbManifestContractError> {
    if report.schema_version != MVA1_TCB_MANIFEST_SCHEMA_VERSION {
        return Err(TcbManifestContractError::UnsupportedSchema {
            expected: MVA1_TCB_MANIFEST_SCHEMA_VERSION,
            observed: report.schema_version,
        });
    }
    if report.hash_algorithm != MVA1_TCB_MANIFEST_HASH_ALGORITHM {
        return Err(TcbManifestContractError::UnsupportedHashAlgorithm {
            expected: MVA1_TCB_MANIFEST_HASH_ALGORITHM,
            observed: report.hash_algorithm.clone(),
        });
    }
    if !is_sha256_hex(&report.manifest_bundle_sha256) {
        return Err(TcbManifestContractError::InvalidBundleHash);
    }
    if report.microkernel_root.is_empty() {
        return Err(TcbManifestContractError::EmptyMicrokernelRoot);
    }
    validate_transition(&report.transition_point)?;
    validate_kernel_crate_boundary(&report.kernel_crate_boundary)?;

    for kind in [
        TcbManifestEntryKind::AuditedBootShim,
        TcbManifestEntryKind::FirstRustInstruction,
        TcbManifestEntryKind::KernelCrateBoundary,
    ] {
        if !report
            .audited_entries
            .iter()
            .any(|entry| entry.kind == kind)
        {
            return Err(TcbManifestContractError::MissingEntryKind(kind));
        }
    }

    for entry in &report.audited_entries {
        validate_entry(entry)?;
    }
    for assumption in report
        .toolchain_assumptions
        .iter()
        .chain(report.qemu_boundary_assumptions.iter())
    {
        if assumption.id.is_empty()
            || assumption.scope.is_empty()
            || assumption.assumption.is_empty()
        {
            return Err(TcbManifestContractError::EmptyAssumption {
                assumption_id: assumption.id.clone(),
            });
        }
    }
    for non_claim in &report.non_claims {
        if non_claim.id.is_empty()
            || non_claim.statement.is_empty()
            || non_claim.rationale.is_empty()
        {
            return Err(TcbManifestContractError::EmptyNonClaim {
                non_claim_id: non_claim.id.clone(),
            });
        }
    }
    if !report.non_claims.iter().any(|non_claim| {
        non_claim.statement.contains("seL4-level")
            || non_claim.statement.contains("seL4 equivalent")
    }) {
        return Err(TcbManifestContractError::MissingNoSel4NonClaim);
    }

    Ok(())
}

fn validate_transition(transition: &TcbTransitionPoint) -> Result<(), TcbManifestContractError> {
    for (field, value) in [
        ("transition_id", transition.transition_id.as_str()),
        ("from_boundary", transition.from_boundary.as_str()),
        ("to_boundary", transition.to_boundary.as_str()),
        ("rust_entry_symbol", transition.rust_entry_symbol.as_str()),
        (
            "first_formal_instruction_symbol",
            transition.first_formal_instruction_symbol.as_str(),
        ),
        (
            "handoff_contract_type",
            transition.handoff_contract_type.as_str(),
        ),
        ("source_path", transition.source_path.as_str()),
    ] {
        if value.is_empty() {
            return Err(TcbManifestContractError::EmptyTransitionField(field));
        }
    }
    Ok(())
}

fn validate_kernel_crate_boundary(
    boundary: &KernelCrateBoundary,
) -> Result<(), TcbManifestContractError> {
    for (field, value) in [
        ("crate_name", boundary.crate_name.as_str()),
        ("crate_path", boundary.crate_path.as_str()),
        (
            "formal_kernel_begins_after",
            boundary.formal_kernel_begins_after.as_str(),
        ),
    ] {
        if value.is_empty() {
            return Err(TcbManifestContractError::EmptyKernelCrateBoundary(field));
        }
    }
    Ok(())
}

fn validate_entry(entry: &TcbManifestEntry) -> Result<(), TcbManifestContractError> {
    if entry.id.is_empty() {
        return Err(TcbManifestContractError::EmptyEntryId);
    }
    if entry.title.is_empty() {
        return Err(TcbManifestContractError::EmptyEntryTitle {
            entry_id: entry.id.clone(),
        });
    }
    if entry.trusted_scope.is_empty() {
        return Err(TcbManifestContractError::EmptyTrustedScope {
            entry_id: entry.id.clone(),
        });
    }
    if entry.proof_boundary_role.is_empty() {
        return Err(TcbManifestContractError::EmptyProofBoundaryRole {
            entry_id: entry.id.clone(),
        });
    }
    if entry.audit_obligations.is_empty() {
        return Err(TcbManifestContractError::EmptyAuditObligations {
            entry_id: entry.id.clone(),
        });
    }
    for source in &entry.source_digests {
        if source.path.is_empty() {
            return Err(TcbManifestContractError::EmptySourcePath {
                entry_id: entry.id.clone(),
            });
        }
        if !is_sha256_hex(&source.sha256) {
            return Err(TcbManifestContractError::InvalidSourceHash {
                entry_id: entry.id.clone(),
                path: source.path.clone(),
            });
        }
        if let Some(marker) = source.missing_markers.first() {
            return Err(TcbManifestContractError::MissingMarker {
                entry_id: entry.id.clone(),
                path: source.path.clone(),
                marker: marker.clone(),
            });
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
