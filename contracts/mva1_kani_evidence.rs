use serde::{Deserialize, Serialize};

pub const MVA1_KANI_EVIDENCE_SCHEMA_VERSION: u32 = 1;
pub const MVA1_KANI_HASH_ALGORITHM: &str = "SHA-256";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KaniEvidenceVerdict {
    Pass,
    Fail,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KaniEvidenceObligation {
    PanicFreedom,
    ArithmeticOverflowAbsence,
    BoundsSafety,
    UnwrapElimination,
    BoundedStateMachine,
    TicketLockEdgeCases,
    EpochCounterEdgeCases,
    CapabilitySlotLookupPreconditions,
}

impl KaniEvidenceObligation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PanicFreedom => "panic-freedom",
            Self::ArithmeticOverflowAbsence => "arithmetic-overflow-absence",
            Self::BoundsSafety => "bounds-safety",
            Self::UnwrapElimination => "unwrap-elimination",
            Self::BoundedStateMachine => "bounded-state-machine",
            Self::TicketLockEdgeCases => "ticket-lock-edge-cases",
            Self::EpochCounterEdgeCases => "epoch-counter-edge-cases",
            Self::CapabilitySlotLookupPreconditions => "capability-slot-lookup-preconditions",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KaniHarnessEvidenceDescriptor {
    pub harness_name: &'static str,
    pub obligation: KaniEvidenceObligation,
    pub bounded_unwind: u32,
    pub uses_concrete_kernel_api: bool,
    pub evidence_log_path: &'static str,
    pub rationale: &'static str,
}

pub const MVA1_KANI_HARNESS_DESCRIPTORS: [KaniHarnessEvidenceDescriptor; 11] = [
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_epoch_advance_never_wraps",
        obligation: KaniEvidenceObligation::ArithmeticOverflowAbsence,
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
        evidence_log_path: "individual/prove_epoch_advance_never_wraps.log",
        rationale: "global epoch advancement must fail stop at u64::MAX without wrapping",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_issued_capability_cannot_revalidate_after_epoch_change",
        obligation: KaniEvidenceObligation::EpochCounterEdgeCases,
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
        evidence_log_path:
            "individual/prove_issued_capability_cannot_revalidate_after_epoch_change.log",
        rationale: "capabilities issued in an old epoch must not revalidate after epoch change",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_kgl_ticket_edges_fail_stop",
        obligation: KaniEvidenceObligation::TicketLockEdgeCases,
        bounded_unwind: 8,
        uses_concrete_kernel_api: false,
        evidence_log_path: "individual/prove_kgl_ticket_edges_fail_stop.log",
        rationale: "ticket issuance must reject the usize::MAX edge instead of overflowing",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_kgl_release_never_wraps_serving_ticket",
        obligation: KaniEvidenceObligation::TicketLockEdgeCases,
        bounded_unwind: 8,
        uses_concrete_kernel_api: false,
        evidence_log_path: "individual/prove_kgl_release_never_wraps_serving_ticket.log",
        rationale: "ticket release must not wrap the serving ticket at usize::MAX",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_uncontended_kgl_issue_acquire_release_sequence_completes",
        obligation: KaniEvidenceObligation::BoundedStateMachine,
        bounded_unwind: 8,
        uses_concrete_kernel_api: false,
        evidence_log_path:
            "individual/prove_uncontended_kgl_issue_acquire_release_sequence_completes.log",
        rationale: "uncontended KGL issue-acquire-release sequence must reach an unlocked state",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_ipc_lookup_requires_fixed_slot_precondition",
        obligation: KaniEvidenceObligation::CapabilitySlotLookupPreconditions,
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
        evidence_log_path: "individual/prove_ipc_lookup_requires_fixed_slot_precondition.log",
        rationale: "IPC fastpath lookup must accept only the fixed endpoint and reply slots",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_root_cnode_lookup_bounds_are_checked",
        obligation: KaniEvidenceObligation::CapabilitySlotLookupPreconditions,
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
        evidence_log_path: "individual/prove_root_cnode_lookup_bounds_are_checked.log",
        rationale: "root CNode slot lookup must reject out-of-range indices",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_bounded_capability_address_bounds",
        obligation: KaniEvidenceObligation::BoundsSafety,
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
        evidence_log_path: "individual/prove_bounded_capability_address_bounds.log",
        rationale: "slowpath capability addresses must enforce empty and maximum-depth bounds",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_fallible_id_parsers_do_not_require_unwrap",
        obligation: KaniEvidenceObligation::UnwrapElimination,
        bounded_unwind: 8,
        uses_concrete_kernel_api: false,
        evidence_log_path: "individual/prove_fallible_id_parsers_do_not_require_unwrap.log",
        rationale: "fallible identifier parsing must retain explicit error paths without unwrap",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_fastpath_message_and_tcb_panic_freedom",
        obligation: KaniEvidenceObligation::PanicFreedom,
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
        evidence_log_path: "individual/prove_fastpath_message_and_tcb_panic_freedom.log",
        rationale: "bounded IPC fastpath and TCB transition inputs must not panic",
    },
    KaniHarnessEvidenceDescriptor {
        harness_name: "prove_slowpath_capability_resolution_bounds",
        obligation: KaniEvidenceObligation::BoundsSafety,
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
        evidence_log_path: "individual/prove_slowpath_capability_resolution_bounds.log",
        rationale: "slowpath capability traversal must preserve bounded lookup failures",
    },
];

pub const MVA1_REQUIRED_KANI_ARTIFACTS: [&str; 9] = [
    "summary.md",
    "cargo_kani_version.txt",
    "kani_aggregate_status.txt",
    "individual_harness_status.tsv",
    "kani_formal_attempt_summary.txt",
    "kani_failure_triage.txt",
    "kani_rust_safety_harnesses_cargo_kani.log",
    "kani_rust_safety_harnesses_cargo_test.log",
    "kani_rust_safety_harnesses_clippy.log",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KaniArtifactDigest {
    pub path: String,
    pub sha256: String,
    pub byte_len: u64,
    pub modified_unix_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KaniHarnessEvidence {
    pub descriptor: KaniHarnessEvidenceDescriptor,
    pub status_code: Option<i32>,
    pub log_artifact: Option<KaniArtifactDigest>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KaniEvidenceReport {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub verdict: KaniEvidenceVerdict,
    pub hash_algorithm: String,
    pub git_sha: String,
    pub git_dirty: bool,
    pub binary_provenance_report_path: Option<String>,
    pub binary_provenance_git_sha: Option<String>,
    pub evidence_oldest_modified_unix_seconds: Option<u64>,
    pub evidence_newest_modified_unix_seconds: Option<u64>,
    pub evidence_root: String,
    pub harness_crate_path: String,
    pub cargo_kani_version: Option<String>,
    pub aggregate_status: Option<i32>,
    pub evidence_bundle_sha256: String,
    pub required_artifacts: Vec<KaniArtifactDigest>,
    pub harnesses: Vec<KaniHarnessEvidence>,
    pub diagnostics: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KaniEvidenceContractError {
    UnsupportedSchema {
        expected: u32,
        observed: u32,
    },
    UnsupportedHashAlgorithm {
        expected: &'static str,
        observed: String,
    },
    EmptyGitSha,
    MissingBinaryProvenanceGitSha,
    MismatchedBinaryProvenanceGitSha {
        report_git_sha: String,
        binary_provenance_git_sha: String,
    },
    FutureEvidenceTimestamp {
        newest_modified_unix_seconds: u64,
        generated_at_unix_seconds: u64,
    },
    EmptyEvidenceRoot,
    EmptyHarnessCratePath,
    EmptyBundleHash,
    EmptyHarnessSet,
    MissingRequiredArtifact {
        path: String,
    },
    MissingHarnessLog {
        harness_name: &'static str,
    },
    MissingHarnessStatus {
        harness_name: &'static str,
    },
    FailingHarness {
        harness_name: &'static str,
        status: i32,
    },
    PassingReportHasDiagnostics,
}

pub fn validate_kani_evidence_report(
    report: &KaniEvidenceReport,
) -> Result<(), KaniEvidenceContractError> {
    if report.schema_version != MVA1_KANI_EVIDENCE_SCHEMA_VERSION {
        return Err(KaniEvidenceContractError::UnsupportedSchema {
            expected: MVA1_KANI_EVIDENCE_SCHEMA_VERSION,
            observed: report.schema_version,
        });
    }
    if report.hash_algorithm != MVA1_KANI_HASH_ALGORITHM {
        return Err(KaniEvidenceContractError::UnsupportedHashAlgorithm {
            expected: MVA1_KANI_HASH_ALGORITHM,
            observed: report.hash_algorithm.clone(),
        });
    }
    if report.git_sha.is_empty() {
        return Err(KaniEvidenceContractError::EmptyGitSha);
    }
    let Some(binary_provenance_git_sha) = &report.binary_provenance_git_sha else {
        return Err(KaniEvidenceContractError::MissingBinaryProvenanceGitSha);
    };
    if binary_provenance_git_sha != &report.git_sha {
        return Err(
            KaniEvidenceContractError::MismatchedBinaryProvenanceGitSha {
                report_git_sha: report.git_sha.clone(),
                binary_provenance_git_sha: binary_provenance_git_sha.clone(),
            },
        );
    }
    if let Some(newest_modified_unix_seconds) = report.evidence_newest_modified_unix_seconds {
        if newest_modified_unix_seconds > report.generated_at_unix_seconds {
            return Err(KaniEvidenceContractError::FutureEvidenceTimestamp {
                newest_modified_unix_seconds,
                generated_at_unix_seconds: report.generated_at_unix_seconds,
            });
        }
    }
    if report.evidence_root.is_empty() {
        return Err(KaniEvidenceContractError::EmptyEvidenceRoot);
    }
    if report.harness_crate_path.is_empty() {
        return Err(KaniEvidenceContractError::EmptyHarnessCratePath);
    }
    if report.evidence_bundle_sha256.is_empty() {
        return Err(KaniEvidenceContractError::EmptyBundleHash);
    }
    if report.harnesses.is_empty() {
        return Err(KaniEvidenceContractError::EmptyHarnessSet);
    }
    for required in MVA1_REQUIRED_KANI_ARTIFACTS {
        if !report
            .required_artifacts
            .iter()
            .any(|artifact| artifact.path.ends_with(required))
        {
            return Err(KaniEvidenceContractError::MissingRequiredArtifact {
                path: required.to_string(),
            });
        }
    }
    for descriptor in MVA1_KANI_HARNESS_DESCRIPTORS {
        let Some(harness) = report
            .harnesses
            .iter()
            .find(|entry| entry.descriptor.harness_name == descriptor.harness_name)
        else {
            return Err(KaniEvidenceContractError::MissingHarnessStatus {
                harness_name: descriptor.harness_name,
            });
        };
        if harness.log_artifact.is_none() {
            return Err(KaniEvidenceContractError::MissingHarnessLog {
                harness_name: descriptor.harness_name,
            });
        }
        match harness.status_code {
            Some(0) => {}
            Some(status) => {
                return Err(KaniEvidenceContractError::FailingHarness {
                    harness_name: descriptor.harness_name,
                    status,
                });
            }
            None => {
                return Err(KaniEvidenceContractError::MissingHarnessStatus {
                    harness_name: descriptor.harness_name,
                });
            }
        }
    }
    if report.verdict == KaniEvidenceVerdict::Pass && !report.diagnostics.is_empty() {
        return Err(KaniEvidenceContractError::PassingReportHasDiagnostics);
    }
    Ok(())
}
