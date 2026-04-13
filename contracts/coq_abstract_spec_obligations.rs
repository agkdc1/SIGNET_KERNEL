pub const COQ_ABSTRACT_SPEC_OBLIGATIONS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbstractSpecObligationFamily {
    CapabilityIsolation,
    EpochSafety,
    IpcHandoffCorrectness,
    SequentialProofLift,
    AddressSpaceInvariants,
    AbstractRefinement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbstractSpecObligationTrace {
    pub family: AbstractSpecObligationFamily,
    pub obligation_id: &'static str,
    pub proof_file: &'static str,
    pub primary_theorem: &'static str,
    pub rust_contract: &'static str,
    pub coq_owned: bool,
    pub kani_owned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbstractSpecObligationManifest {
    pub schema_version: u32,
    pub obligations: &'static [AbstractSpecObligationTrace],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbstractSpecObligationError {
    SchemaVersionMismatch { expected: u32, observed: u32 },
    EmptyManifest,
    MissingCoqOwnership { obligation_id: &'static str },
    KaniOwnsGlobalSemanticObligation { obligation_id: &'static str },
    MissingProofFile { obligation_id: &'static str },
    MissingPrimaryTheorem { obligation_id: &'static str },
    MissingRustContract { obligation_id: &'static str },
}

pub const COQ_ABSTRACT_SPEC_OBLIGATIONS: [AbstractSpecObligationTrace; 6] = [
    AbstractSpecObligationTrace {
        family: AbstractSpecObligationFamily::CapabilityIsolation,
        obligation_id: "CAPABILITY_ISOLATION",
        proof_file: "proof/CapabilityIsolation.v",
        primary_theorem: "unauthorized_thread_cannot_access_object",
        rust_contract: "contracts/coq_abstract_spec_obligations.rs",
        coq_owned: true,
        kani_owned: false,
    },
    AbstractSpecObligationTrace {
        family: AbstractSpecObligationFamily::EpochSafety,
        obligation_id: "EPOCH_SAFETY",
        proof_file: "proof/EpochSafetyObligations.v",
        primary_theorem: "expired_capability_never_authorizes_after_epoch_advance",
        rust_contract: "contracts/epoch_fail_stop.rs",
        coq_owned: true,
        kani_owned: false,
    },
    AbstractSpecObligationTrace {
        family: AbstractSpecObligationFamily::IpcHandoffCorrectness,
        obligation_id: "IPC_HANDOFF_CORRECTNESS",
        proof_file: "proof/IpcHandoffCorrectness.v",
        primary_theorem: "ipc_fastpath_direct_handoff_correct",
        rust_contract: "contracts/ipc_fastpath_correctness.rs",
        coq_owned: true,
        kani_owned: false,
    },
    AbstractSpecObligationTrace {
        family: AbstractSpecObligationFamily::SequentialProofLift,
        obligation_id: "SEQUENTIAL_PROOF_LIFT",
        proof_file: "proof/SequentialProofLiftObligations.v",
        primary_theorem: "kgl_and_hart_local_lift_sequential_precondition",
        rust_contract: "contracts/sequential_proof_lift.rs",
        coq_owned: true,
        kani_owned: false,
    },
    AbstractSpecObligationTrace {
        family: AbstractSpecObligationFamily::AddressSpaceInvariants,
        obligation_id: "ADDRESS_SPACE_INVARIANTS",
        proof_file: "proof/AddressSpaceInvariants.v",
        primary_theorem: "isolated_address_spaces_do_not_share_resolved_frames",
        rust_contract: "contracts/coq_abstract_spec_obligations.rs",
        coq_owned: true,
        kani_owned: false,
    },
    AbstractSpecObligationTrace {
        family: AbstractSpecObligationFamily::AbstractRefinement,
        obligation_id: "ABSTRACT_REFINEMENT",
        proof_file: "proof/AbstractRefinementObligations.v",
        primary_theorem: "concrete_refinement_preserves_abstract_invariant",
        rust_contract: "contracts/coq_abstract_spec_obligations.rs",
        coq_owned: true,
        kani_owned: false,
    },
];

pub const ABSTRACT_SPEC_OBLIGATION_MANIFEST: AbstractSpecObligationManifest =
    AbstractSpecObligationManifest {
        schema_version: COQ_ABSTRACT_SPEC_OBLIGATIONS_SCHEMA_VERSION,
        obligations: &COQ_ABSTRACT_SPEC_OBLIGATIONS,
    };

pub fn validate_abstract_spec_obligation_manifest(
    manifest: &AbstractSpecObligationManifest,
) -> Result<(), AbstractSpecObligationError> {
    if manifest.schema_version != COQ_ABSTRACT_SPEC_OBLIGATIONS_SCHEMA_VERSION {
        return Err(AbstractSpecObligationError::SchemaVersionMismatch {
            expected: COQ_ABSTRACT_SPEC_OBLIGATIONS_SCHEMA_VERSION,
            observed: manifest.schema_version,
        });
    }
    if manifest.obligations.is_empty() {
        return Err(AbstractSpecObligationError::EmptyManifest);
    }

    for obligation in manifest.obligations {
        if !obligation.coq_owned {
            return Err(AbstractSpecObligationError::MissingCoqOwnership {
                obligation_id: obligation.obligation_id,
            });
        }
        if obligation.kani_owned {
            return Err(
                AbstractSpecObligationError::KaniOwnsGlobalSemanticObligation {
                    obligation_id: obligation.obligation_id,
                },
            );
        }
        if obligation.proof_file.is_empty() {
            return Err(AbstractSpecObligationError::MissingProofFile {
                obligation_id: obligation.obligation_id,
            });
        }
        if obligation.primary_theorem.is_empty() {
            return Err(AbstractSpecObligationError::MissingPrimaryTheorem {
                obligation_id: obligation.obligation_id,
            });
        }
        if obligation.rust_contract.is_empty() {
            return Err(AbstractSpecObligationError::MissingRustContract {
                obligation_id: obligation.obligation_id,
            });
        }
    }

    Ok(())
}
