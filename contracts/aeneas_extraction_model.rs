pub const AENEAS_EXTRACTION_MODEL_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeneasExtractionEligibility {
    Extractable,
    ModelShimRequired,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedRustPattern {
    AtomicOperation,
    InlineAssemblyOrExternBoundary,
    HostOnlyStd,
    RuntimePanic,
    SaturatingArithmetic,
    HeaplessVec,
    DropGuardSideEffect,
    ArchitectureSpecificHal,
    TestOnlyPanic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeneasCoqObligation {
    CapabilityIsolation,
    EpochSafety,
    IpcHandoffCorrectness,
    SequentialProofLift,
    AddressSpaceInvariants,
    AbstractRefinement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeneasKaniPrecondition {
    PanicFreedom,
    ArithmeticOverflowAbsence,
    BoundsSafety,
    UnwrapElimination,
    BoundedStateMachine,
    TicketLockEdgeCases,
    EpochCounterEdgeCases,
    CapabilitySlotLookupPreconditions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeneasExtractionTarget {
    pub module_id: &'static str,
    pub rust_path: &'static str,
    pub extracted_coq_path: &'static str,
    pub eligibility: AeneasExtractionEligibility,
    pub unsupported_patterns: &'static [UnsupportedRustPattern],
    pub coq_obligations: &'static [AeneasCoqObligation],
    pub kani_preconditions: &'static [AeneasKaniPrecondition],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeneasUnsupportedPatternRecord {
    pub module_id: &'static str,
    pub rust_path: &'static str,
    pub pattern: UnsupportedRustPattern,
    pub mitigation: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeneasExtractionManifest {
    pub schema_version: u32,
    pub targets: &'static [AeneasExtractionTarget],
    pub unsupported_patterns: &'static [AeneasUnsupportedPatternRecord],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeneasExtractionManifestError {
    SchemaVersionMismatch { expected: u32, observed: u32 },
    EmptyTargets,
    MissingModuleId { rust_path: &'static str },
    MissingRustPath { module_id: &'static str },
    MissingExtractedCoqPath { module_id: &'static str },
    ExtractableHasUnsupportedPattern { module_id: &'static str },
    NonExtractableLacksUnsupportedPattern { module_id: &'static str },
    MissingCoqObligation { module_id: &'static str },
    MissingKaniPrecondition { module_id: &'static str },
    UnsupportedRecordHasNoTarget { module_id: &'static str },
    UnsupportedRecordMissingMitigation { module_id: &'static str },
}

const EMPTY_PATTERNS: &[UnsupportedRustPattern] = &[];
const EPOCH_PATTERNS: &[UnsupportedRustPattern] = &[UnsupportedRustPattern::HeaplessVec];
const TCB_PATTERNS: &[UnsupportedRustPattern] = &[UnsupportedRustPattern::SaturatingArithmetic];
const KGL_PATTERNS: &[UnsupportedRustPattern] = &[
    UnsupportedRustPattern::AtomicOperation,
    UnsupportedRustPattern::DropGuardSideEffect,
];
const PAGING_PATTERNS: &[UnsupportedRustPattern] = &[
    UnsupportedRustPattern::HostOnlyStd,
    UnsupportedRustPattern::SaturatingArithmetic,
    UnsupportedRustPattern::ArchitectureSpecificHal,
];
const ARCH_PATTERNS: &[UnsupportedRustPattern] = &[UnsupportedRustPattern::ArchitectureSpecificHal];

const CAPABILITY_OBLIGATIONS: &[AeneasCoqObligation] = &[
    AeneasCoqObligation::CapabilityIsolation,
    AeneasCoqObligation::AbstractRefinement,
];
const EPOCH_OBLIGATIONS: &[AeneasCoqObligation] = &[AeneasCoqObligation::EpochSafety];
const IPC_OBLIGATIONS: &[AeneasCoqObligation] = &[AeneasCoqObligation::IpcHandoffCorrectness];
const TCB_OBLIGATIONS: &[AeneasCoqObligation] = &[
    AeneasCoqObligation::IpcHandoffCorrectness,
    AeneasCoqObligation::SequentialProofLift,
];
const KGL_OBLIGATIONS: &[AeneasCoqObligation] = &[AeneasCoqObligation::SequentialProofLift];
const PAGING_OBLIGATIONS: &[AeneasCoqObligation] = &[AeneasCoqObligation::AddressSpaceInvariants];

const CAPABILITY_KANI: &[AeneasKaniPrecondition] = &[
    AeneasKaniPrecondition::BoundsSafety,
    AeneasKaniPrecondition::CapabilitySlotLookupPreconditions,
];
const EPOCH_KANI: &[AeneasKaniPrecondition] = &[
    AeneasKaniPrecondition::ArithmeticOverflowAbsence,
    AeneasKaniPrecondition::EpochCounterEdgeCases,
];
const IPC_KANI: &[AeneasKaniPrecondition] = &[
    AeneasKaniPrecondition::PanicFreedom,
    AeneasKaniPrecondition::BoundedStateMachine,
];
const TCB_KANI: &[AeneasKaniPrecondition] = &[
    AeneasKaniPrecondition::PanicFreedom,
    AeneasKaniPrecondition::BoundsSafety,
];
const KGL_KANI: &[AeneasKaniPrecondition] = &[
    AeneasKaniPrecondition::TicketLockEdgeCases,
    AeneasKaniPrecondition::BoundedStateMachine,
];
const PAGING_KANI: &[AeneasKaniPrecondition] = &[
    AeneasKaniPrecondition::BoundsSafety,
    AeneasKaniPrecondition::ArithmeticOverflowAbsence,
];

pub const AENEAS_EXTRACTION_TARGETS: [AeneasExtractionTarget; 7] = [
    AeneasExtractionTarget {
        module_id: "cap.bounded_cspace_layout",
        rust_path: "kernel/src/cap/bounded_cspace_layout.rs",
        extracted_coq_path: "aeneas_extraction_model/extracted/BoundedCspaceLayout.v",
        eligibility: AeneasExtractionEligibility::Extractable,
        unsupported_patterns: EMPTY_PATTERNS,
        coq_obligations: CAPABILITY_OBLIGATIONS,
        kani_preconditions: CAPABILITY_KANI,
    },
    AeneasExtractionTarget {
        module_id: "cap.revocation_and_epoch_safety",
        rust_path: "kernel/src/cap/revocation_and_epoch_safety.rs",
        extracted_coq_path: "aeneas_extraction_model/extracted/RevocationAndEpochSafety.v",
        eligibility: AeneasExtractionEligibility::ModelShimRequired,
        unsupported_patterns: EPOCH_PATTERNS,
        coq_obligations: EPOCH_OBLIGATIONS,
        kani_preconditions: EPOCH_KANI,
    },
    AeneasExtractionTarget {
        module_id: "ipc.fastpath_direct_switch",
        rust_path: "kernel/src/ipc/fastpath_direct_switch.rs",
        extracted_coq_path: "aeneas_extraction_model/extracted/FastpathDirectSwitch.v",
        eligibility: AeneasExtractionEligibility::Extractable,
        unsupported_patterns: EMPTY_PATTERNS,
        coq_obligations: IPC_OBLIGATIONS,
        kani_preconditions: IPC_KANI,
    },
    AeneasExtractionTarget {
        module_id: "mem.tcb_context_core",
        rust_path: "kernel/src/mem/tcb_context_core.rs",
        extracted_coq_path: "aeneas_extraction_model/extracted/TcbContextCore.v",
        eligibility: AeneasExtractionEligibility::ModelShimRequired,
        unsupported_patterns: TCB_PATTERNS,
        coq_obligations: TCB_OBLIGATIONS,
        kani_preconditions: TCB_KANI,
    },
    AeneasExtractionTarget {
        module_id: "smp.kernel_global_lock",
        rust_path: "kernel/src/smp/kernel_global_lock.rs",
        extracted_coq_path: "aeneas_extraction_model/extracted/KernelGlobalLockModel.v",
        eligibility: AeneasExtractionEligibility::ModelShimRequired,
        unsupported_patterns: KGL_PATTERNS,
        coq_obligations: KGL_OBLIGATIONS,
        kani_preconditions: KGL_KANI,
    },
    AeneasExtractionTarget {
        module_id: "mem.real_paging_bring_up",
        rust_path: "kernel/src/mem/real_paging_bring_up.rs",
        extracted_coq_path: "aeneas_extraction_model/extracted/RealPagingBringUpModel.v",
        eligibility: AeneasExtractionEligibility::ModelShimRequired,
        unsupported_patterns: PAGING_PATTERNS,
        coq_obligations: PAGING_OBLIGATIONS,
        kani_preconditions: PAGING_KANI,
    },
    AeneasExtractionTarget {
        module_id: "arch.riscv64.hal",
        rust_path: "kernel/src/arch/riscv64/hal.rs",
        extracted_coq_path: "aeneas_extraction_model/extracted/RiscvHalBoundary.v",
        eligibility: AeneasExtractionEligibility::Blocked,
        unsupported_patterns: ARCH_PATTERNS,
        coq_obligations: KGL_OBLIGATIONS,
        kani_preconditions: KGL_KANI,
    },
];

pub const AENEAS_UNSUPPORTED_PATTERN_RECORDS: [AeneasUnsupportedPatternRecord; 8] = [
    AeneasUnsupportedPatternRecord {
        module_id: "cap.revocation_and_epoch_safety",
        rust_path: "kernel/src/cap/revocation_and_epoch_safety.rs",
        pattern: UnsupportedRustPattern::HeaplessVec,
        mitigation: "extract a bounded list model and connect Vec capacity failures to Kani bounds preconditions",
    },
    AeneasUnsupportedPatternRecord {
        module_id: "mem.tcb_context_core",
        rust_path: "kernel/src/mem/tcb_context_core.rs",
        pattern: UnsupportedRustPattern::SaturatingArithmetic,
        mitigation: "model time and counter increments with explicit bounded arithmetic lemmas and retain Kani overflow checks",
    },
    AeneasUnsupportedPatternRecord {
        module_id: "smp.kernel_global_lock",
        rust_path: "kernel/src/smp/kernel_global_lock.rs",
        pattern: UnsupportedRustPattern::AtomicOperation,
        mitigation: "extract the sequential ticket transition model and leave atomics as a hardware-boundary assumption",
    },
    AeneasUnsupportedPatternRecord {
        module_id: "smp.kernel_global_lock",
        rust_path: "kernel/src/smp/kernel_global_lock.rs",
        pattern: UnsupportedRustPattern::DropGuardSideEffect,
        mitigation: "model acquire and release as explicit transitions instead of relying on Drop execution",
    },
    AeneasUnsupportedPatternRecord {
        module_id: "mem.real_paging_bring_up",
        rust_path: "kernel/src/mem/real_paging_bring_up.rs",
        pattern: UnsupportedRustPattern::HostOnlyStd,
        mitigation: "exclude cfg(test) host harnesses and extract only the no_std construction core",
    },
    AeneasUnsupportedPatternRecord {
        module_id: "mem.real_paging_bring_up",
        rust_path: "kernel/src/mem/real_paging_bring_up.rs",
        pattern: UnsupportedRustPattern::SaturatingArithmetic,
        mitigation: "state explicit address-range lemmas and pair them with Kani arithmetic checks",
    },
    AeneasUnsupportedPatternRecord {
        module_id: "mem.real_paging_bring_up",
        rust_path: "kernel/src/mem/real_paging_bring_up.rs",
        pattern: UnsupportedRustPattern::ArchitectureSpecificHal,
        mitigation: "extract construction logic while treating HAL activation as a TCB boundary",
    },
    AeneasUnsupportedPatternRecord {
        module_id: "arch.riscv64.hal",
        rust_path: "kernel/src/arch/riscv64/hal.rs",
        pattern: UnsupportedRustPattern::ArchitectureSpecificHal,
        mitigation: "represent architectural effects with sealed Coq primitives and explicit proof assumptions",
    },
];

pub const AENEAS_EXTRACTION_MANIFEST: AeneasExtractionManifest = AeneasExtractionManifest {
    schema_version: AENEAS_EXTRACTION_MODEL_SCHEMA_VERSION,
    targets: &AENEAS_EXTRACTION_TARGETS,
    unsupported_patterns: &AENEAS_UNSUPPORTED_PATTERN_RECORDS,
};

pub fn validate_aeneas_extraction_manifest(
    manifest: &AeneasExtractionManifest,
) -> Result<(), AeneasExtractionManifestError> {
    if manifest.schema_version != AENEAS_EXTRACTION_MODEL_SCHEMA_VERSION {
        return Err(AeneasExtractionManifestError::SchemaVersionMismatch {
            expected: AENEAS_EXTRACTION_MODEL_SCHEMA_VERSION,
            observed: manifest.schema_version,
        });
    }
    if manifest.targets.is_empty() {
        return Err(AeneasExtractionManifestError::EmptyTargets);
    }

    for target in manifest.targets {
        validate_target(target)?;
    }

    for record in manifest.unsupported_patterns {
        if !manifest.targets.iter().any(|target| {
            target.module_id == record.module_id && target.rust_path == record.rust_path
        }) {
            return Err(
                AeneasExtractionManifestError::UnsupportedRecordHasNoTarget {
                    module_id: record.module_id,
                },
            );
        }
        if record.mitigation.is_empty() {
            return Err(
                AeneasExtractionManifestError::UnsupportedRecordMissingMitigation {
                    module_id: record.module_id,
                },
            );
        }
    }

    Ok(())
}

fn validate_target(target: &AeneasExtractionTarget) -> Result<(), AeneasExtractionManifestError> {
    if target.module_id.is_empty() {
        return Err(AeneasExtractionManifestError::MissingModuleId {
            rust_path: target.rust_path,
        });
    }
    if target.rust_path.is_empty() {
        return Err(AeneasExtractionManifestError::MissingRustPath {
            module_id: target.module_id,
        });
    }
    if target.extracted_coq_path.is_empty() {
        return Err(AeneasExtractionManifestError::MissingExtractedCoqPath {
            module_id: target.module_id,
        });
    }
    if matches!(target.eligibility, AeneasExtractionEligibility::Extractable)
        && !target.unsupported_patterns.is_empty()
    {
        return Err(
            AeneasExtractionManifestError::ExtractableHasUnsupportedPattern {
                module_id: target.module_id,
            },
        );
    }
    if !matches!(target.eligibility, AeneasExtractionEligibility::Extractable)
        && target.unsupported_patterns.is_empty()
    {
        return Err(
            AeneasExtractionManifestError::NonExtractableLacksUnsupportedPattern {
                module_id: target.module_id,
            },
        );
    }
    if target.coq_obligations.is_empty() {
        return Err(AeneasExtractionManifestError::MissingCoqObligation {
            module_id: target.module_id,
        });
    }
    if target.kani_preconditions.is_empty() {
        return Err(AeneasExtractionManifestError::MissingKaniPrecondition {
            module_id: target.module_id,
        });
    }

    Ok(())
}
