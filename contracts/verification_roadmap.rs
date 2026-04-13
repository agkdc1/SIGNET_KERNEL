pub const VERIFICATION_ROADMAP_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceLane {
    EvidenceInventory,
    KaniHarnessCoverage,
    CoqModeling,
    AeneasModeling,
    RefinementPlanning,
    QemuHardwareBoundary,
    CorrectnessTraceability,
}

impl EvidenceLane {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EvidenceInventory => "evidence_inventory",
            Self::KaniHarnessCoverage => "kani_harness_coverage",
            Self::CoqModeling => "coq_modeling",
            Self::AeneasModeling => "aeneas_modeling",
            Self::RefinementPlanning => "refinement_planning",
            Self::QemuHardwareBoundary => "qemu_hardware_boundary",
            Self::CorrectnessTraceability => "correctness_traceability",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoadmapStatus {
    Planned,
    Active,
    BlockedOnTooling,
    BlockedOnProofDesign,
    EvidenceRecorded,
}

impl RoadmapStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Active => "active",
            Self::BlockedOnTooling => "blocked_on_tooling",
            Self::BlockedOnProofDesign => "blocked_on_proof_design",
            Self::EvidenceRecorded => "evidence_recorded",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceabilityLink {
    pub source_artifact: &'static str,
    pub obligation: &'static str,
    pub consumer_artifact: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoadmapMilestone {
    pub order: u8,
    pub milestone_id: &'static str,
    pub lane: EvidenceLane,
    pub status: RoadmapStatus,
    pub objective: &'static str,
    pub non_claim_boundary: &'static str,
    pub exit_criteria: &'static [&'static str],
    pub required_outputs: &'static [&'static str],
    pub traceability: &'static [TraceabilityLink],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationRoadmap {
    pub schema_version: u32,
    pub assurance_target: &'static str,
    pub se_l4_equivalent_claimed: bool,
    pub milestones: &'static [RoadmapMilestone],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationRoadmapError {
    SchemaVersionMismatch { expected: u32, observed: u32 },
    EmptyMilestones,
    SeL4EquivalentClaimed,
    NonIncreasingMilestoneOrder { previous: u8, observed: u8 },
    MissingMilestoneId { order: u8 },
    MissingObjective { milestone_id: &'static str },
    MissingNonClaimBoundary { milestone_id: &'static str },
    MissingExitCriteria { milestone_id: &'static str },
    MissingRequiredOutput { milestone_id: &'static str },
    OutputOutsideMicrokernel { milestone_id: &'static str },
    MissingTraceability { milestone_id: &'static str },
    MissingTraceabilityField { milestone_id: &'static str },
}

const M0_EXIT: &[&str] = &[
    "Inventory records checked Coq artifacts, QEMU evidence, audited TCB assumptions, and explicit gaps.",
    "Inventory distinguishes present evidence from missing Kani or refinement claims.",
];
const M0_OUTPUTS: &[&str] = &[
    "verification_roadmap/artifacts/latest/roadmap.md",
    "verification_roadmap/artifacts/latest/roadmap.json",
    "verification_evidence_inventory/evidence_inventory.json",
];
const M0_TRACE: &[TraceabilityLink] = &[TraceabilityLink {
    source_artifact: "verification_evidence_inventory/evidence_inventory.json",
    obligation: "baseline evidence inventory",
    consumer_artifact: "verification_roadmap/artifacts/latest/roadmap.json",
}];

const M1_EXIT: &[&str] = &[
    "Kani harness descriptors cover panic freedom, overflow absence, bounds safety, unwrap elimination, bounded state machines, ticket-lock edges, epoch edges, and CSpace lookup preconditions.",
    "cargo kani execution evidence is captured before any Rust-level verification claim is promoted.",
];
const M1_OUTPUTS: &[&str] = &[
    "verification_roadmap/artifacts/latest/roadmap.md",
    "kani_rust_safety_harnesses/execution_report.md",
];
const M1_TRACE: &[TraceabilityLink] = &[TraceabilityLink {
    source_artifact: "contracts/kani_rust_safety_harnesses.rs",
    obligation: "Rust local safety preconditions for Coq/Aeneas trust",
    consumer_artifact: "verification_roadmap/artifacts/latest/traceability.tsv",
}];

const M2_EXIT: &[&str] = &[
    "Coq obligation set links capability isolation, epoch safety, IPC handoff, sequential proof lift, address-space invariants, and abstract refinement targets.",
    "Any admitted or axiomatized proof boundary is recorded as an audited assumption rather than a proved result.",
];
const M2_OUTPUTS: &[&str] = &[
    "verification_roadmap/artifacts/latest/roadmap.md",
    "coq_abstract_spec_obligations/proof/ObligationTraceability.v",
];
const M2_TRACE: &[TraceabilityLink] = &[TraceabilityLink {
    source_artifact: "coq_abstract_spec_obligations/proof/ObligationTraceability.v",
    obligation: "global semantic proof obligations",
    consumer_artifact: "verification_roadmap/artifacts/latest/traceability.tsv",
}];

const M3_EXIT: &[&str] = &[
    "Aeneas extraction manifest classifies extractable modules, model-shim modules, and blocked audited boundaries.",
    "Each extraction target links to Coq obligations and Kani preconditions before refinement use.",
];
const M3_OUTPUTS: &[&str] = &[
    "verification_roadmap/artifacts/latest/roadmap.md",
    "aeneas_extraction_model/artifacts/latest/extraction_manifest.tsv",
];
const M3_TRACE: &[TraceabilityLink] = &[TraceabilityLink {
    source_artifact: "aeneas_extraction_model/artifacts/latest/extraction_manifest.tsv",
    obligation: "Rust-to-Coq model bridge",
    consumer_artifact: "verification_roadmap/artifacts/latest/traceability.tsv",
}];

const M4_EXIT: &[&str] = &[
    "Abstract-to-concrete refinement plan names the state relation, simulation obligations, trusted boot boundary, and unsupported Rust pattern mitigations.",
    "Refinement evidence remains planned until mechanized proof artifacts exist and are linked.",
];
const M4_OUTPUTS: &[&str] = &[
    "verification_roadmap/artifacts/latest/roadmap.md",
    "verification_roadmap/artifacts/latest/refinement_plan.md",
];
const M4_TRACE: &[TraceabilityLink] = &[TraceabilityLink {
    source_artifact: "contracts/coq_abstract_spec_obligations.rs",
    obligation: "abstract-to-concrete refinement planning",
    consumer_artifact: "verification_roadmap/artifacts/latest/refinement_plan.md",
}];

const M5_EXIT: &[&str] = &[
    "QEMU evidence includes boot success, SMP bring-up, fail-stop negative cases, and safe-point behavior.",
    "QEMU evidence remains hardware-boundary evidence and is not promoted to a microarchitectural timing proof.",
];
const M5_OUTPUTS: &[&str] = &[
    "verification_roadmap/artifacts/latest/roadmap.md",
    "qemu_hardware_boundary_evidence/artifacts/latest/summary.md",
    "l7_phase2_qemu_ci_gate/artifacts/latest/report.json",
];
const M5_TRACE: &[TraceabilityLink] = &[TraceabilityLink {
    source_artifact: "qemu_hardware_boundary_evidence/artifacts/latest/summary.md",
    obligation: "QEMU hardware-boundary validation",
    consumer_artifact: "verification_roadmap/artifacts/latest/traceability.tsv",
}];

const M6_EXIT: &[&str] = &[
    "Final traceability map links each assurance obligation to evidence, gap status, and consumer gate.",
    "Release language states that seL4-equivalent assurance is a roadmap target until all mechanized refinement and runtime evidence gates pass.",
];
const M6_OUTPUTS: &[&str] = &[
    "verification_roadmap/artifacts/latest/roadmap.md",
    "verification_roadmap/artifacts/latest/roadmap.json",
    "verification_roadmap/artifacts/latest/traceability.tsv",
    "verification_roadmap/artifacts/latest/execution_report.md",
];
const M6_TRACE: &[TraceabilityLink] = &[TraceabilityLink {
    source_artifact: "verification_roadmap/artifacts/latest/roadmap.json",
    obligation: "final correctness roadmap traceability",
    consumer_artifact: "verification_roadmap/artifacts/latest/execution_report.md",
}];

pub const VERIFICATION_ROADMAP_MILESTONES: [RoadmapMilestone; 7] = [
    RoadmapMilestone {
        order: 0,
        milestone_id: "evidence_inventory_baseline",
        lane: EvidenceLane::EvidenceInventory,
        status: RoadmapStatus::EvidenceRecorded,
        objective: "Establish a machine-readable inventory of current verification evidence and known gaps.",
        non_claim_boundary: "Inventory presence does not prove full-kernel correctness.",
        exit_criteria: M0_EXIT,
        required_outputs: M0_OUTPUTS,
        traceability: M0_TRACE,
    },
    RoadmapMilestone {
        order: 1,
        milestone_id: "kani_harness_coverage",
        lane: EvidenceLane::KaniHarnessCoverage,
        status: RoadmapStatus::Active,
        objective: "Cover local Rust implementation obligations that support the Coq/Aeneas proof chain.",
        non_claim_boundary: "Harness descriptors do not claim passing Kani execution until cargo kani evidence is present.",
        exit_criteria: M1_EXIT,
        required_outputs: M1_OUTPUTS,
        traceability: M1_TRACE,
    },
    RoadmapMilestone {
        order: 2,
        milestone_id: "coq_obligation_closure",
        lane: EvidenceLane::CoqModeling,
        status: RoadmapStatus::Active,
        objective: "Close or explicitly bound the global semantic obligations owned by Coq.",
        non_claim_boundary: "Focused checked proofs do not establish complete abstract-to-concrete refinement.",
        exit_criteria: M2_EXIT,
        required_outputs: M2_OUTPUTS,
        traceability: M2_TRACE,
    },
    RoadmapMilestone {
        order: 3,
        milestone_id: "aeneas_model_bridge",
        lane: EvidenceLane::AeneasModeling,
        status: RoadmapStatus::Planned,
        objective: "Bridge Rust implementation fragments into Coq-facing models with unsupported-pattern mitigations.",
        non_claim_boundary: "A manifest of extraction candidates is not a successful extraction or refinement proof.",
        exit_criteria: M3_EXIT,
        required_outputs: M3_OUTPUTS,
        traceability: M3_TRACE,
    },
    RoadmapMilestone {
        order: 4,
        milestone_id: "refinement_plan",
        lane: EvidenceLane::RefinementPlanning,
        status: RoadmapStatus::BlockedOnProofDesign,
        objective: "Define the abstract-to-concrete simulation plan and the audited TCB assumptions it depends on.",
        non_claim_boundary: "A refinement plan does not claim mechanized refinement.",
        exit_criteria: M4_EXIT,
        required_outputs: M4_OUTPUTS,
        traceability: M4_TRACE,
    },
    RoadmapMilestone {
        order: 5,
        milestone_id: "qemu_hardware_boundary_evidence",
        lane: EvidenceLane::QemuHardwareBoundary,
        status: RoadmapStatus::EvidenceRecorded,
        objective: "Retain runnable QEMU evidence for boot, SMP, fail-stop, and safe-point behavior.",
        non_claim_boundary: "QEMU execution evidence does not prove all hardware timing or microarchitectural behavior.",
        exit_criteria: M5_EXIT,
        required_outputs: M5_OUTPUTS,
        traceability: M5_TRACE,
    },
    RoadmapMilestone {
        order: 6,
        milestone_id: "final_correctness_traceability",
        lane: EvidenceLane::CorrectnessTraceability,
        status: RoadmapStatus::Planned,
        objective: "Produce the final traceability matrix from obligations to evidence and release gates.",
        non_claim_boundary: "The final traceability milestone remains planned until all upstream evidence gates pass.",
        exit_criteria: M6_EXIT,
        required_outputs: M6_OUTPUTS,
        traceability: M6_TRACE,
    },
];

pub const VERIFICATION_ROADMAP: VerificationRoadmap = VerificationRoadmap {
    schema_version: VERIFICATION_ROADMAP_SCHEMA_VERSION,
    assurance_target: "full seL4-equivalent assurance campaign for the microkernel",
    se_l4_equivalent_claimed: false,
    milestones: &VERIFICATION_ROADMAP_MILESTONES,
};

pub fn validate_verification_roadmap(
    roadmap: &VerificationRoadmap,
) -> Result<(), VerificationRoadmapError> {
    if roadmap.schema_version != VERIFICATION_ROADMAP_SCHEMA_VERSION {
        return Err(VerificationRoadmapError::SchemaVersionMismatch {
            expected: VERIFICATION_ROADMAP_SCHEMA_VERSION,
            observed: roadmap.schema_version,
        });
    }
    if roadmap.se_l4_equivalent_claimed {
        return Err(VerificationRoadmapError::SeL4EquivalentClaimed);
    }
    if roadmap.milestones.is_empty() {
        return Err(VerificationRoadmapError::EmptyMilestones);
    }

    let mut previous_order = None;
    for milestone in roadmap.milestones {
        if let Some(previous) = previous_order {
            if milestone.order <= previous {
                return Err(VerificationRoadmapError::NonIncreasingMilestoneOrder {
                    previous,
                    observed: milestone.order,
                });
            }
        }
        previous_order = Some(milestone.order);

        if milestone.milestone_id.is_empty() {
            return Err(VerificationRoadmapError::MissingMilestoneId {
                order: milestone.order,
            });
        }
        if milestone.objective.is_empty() {
            return Err(VerificationRoadmapError::MissingObjective {
                milestone_id: milestone.milestone_id,
            });
        }
        if milestone.non_claim_boundary.is_empty() {
            return Err(VerificationRoadmapError::MissingNonClaimBoundary {
                milestone_id: milestone.milestone_id,
            });
        }
        if milestone.exit_criteria.is_empty() {
            return Err(VerificationRoadmapError::MissingExitCriteria {
                milestone_id: milestone.milestone_id,
            });
        }
        if milestone.required_outputs.is_empty() {
            return Err(VerificationRoadmapError::MissingRequiredOutput {
                milestone_id: milestone.milestone_id,
            });
        }
        if milestone
            .required_outputs
            .iter()
            .any(|path| path.starts_with("../") || path.starts_with('/') || !path.contains('/'))
        {
            return Err(VerificationRoadmapError::OutputOutsideMicrokernel {
                milestone_id: milestone.milestone_id,
            });
        }
        if milestone.traceability.is_empty() {
            return Err(VerificationRoadmapError::MissingTraceability {
                milestone_id: milestone.milestone_id,
            });
        }
        if milestone.traceability.iter().any(|link| {
            link.source_artifact.is_empty()
                || link.obligation.is_empty()
                || link.consumer_artifact.is_empty()
        }) {
            return Err(VerificationRoadmapError::MissingTraceabilityField {
                milestone_id: milestone.milestone_id,
            });
        }
    }

    Ok(())
}
