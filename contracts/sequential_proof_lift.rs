pub const SEQUENTIAL_PROOF_LIFT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequentialProofLiftEntry {
    TrapEntry,
    SchedulerEntry,
    IpcFastpath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequentialProofObligationKind {
    KglOwnership,
    HartLocalState,
    NoSchedulerQueueMutation,
    SameHartIpcFastpath,
    TrapDispatchUnderKgl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KglOwnershipAssumption {
    pub hart_id: usize,
    pub owner_hart_id: usize,
    pub ticket: usize,
    pub serving_ticket: usize,
    pub interrupts_disabled: bool,
}

impl KglOwnershipAssumption {
    #[must_use]
    pub const fn holds_for_current_hart(self) -> bool {
        self.owner_hart_id == self.hart_id
            && self.serving_ticket == self.ticket
            && self.interrupts_disabled
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HartLocalProofAssumption {
    pub hart_id: usize,
    pub record_hart_id: usize,
    pub record_initialized: bool,
    pub sscratch_established_once_before_validation: bool,
    pub supervisor_scratch_matches_record: bool,
    pub trap_stack_present: bool,
}

impl HartLocalProofAssumption {
    #[must_use]
    pub const fn isolates_current_hart(self) -> bool {
        self.record_initialized
            && self.hart_id == self.record_hart_id
            && self.sscratch_established_once_before_validation
            && self.supervisor_scratch_matches_record
            && self.trap_stack_present
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequentialProofObligation {
    pub entry: SequentialProofLiftEntry,
    pub kind: SequentialProofObligationKind,
    pub kgl: KglOwnershipAssumption,
    pub hart_local: HartLocalProofAssumption,
    pub preserves_existing_sequential_postcondition: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequentialProofLiftError {
    KernelGlobalLockNotHeld {
        hart_id: usize,
        owner_hart_id: usize,
    },
    KernelGlobalLockTicketNotServing {
        ticket: usize,
        serving_ticket: usize,
    },
    InterruptsEnabled {
        hart_id: usize,
    },
    HartLocalStateUnavailable {
        hart_id: usize,
    },
    SequentialPostconditionNotPreserved {
        entry: SequentialProofLiftEntry,
        kind: SequentialProofObligationKind,
    },
    InvalidObligationForEntry {
        entry: SequentialProofLiftEntry,
        kind: SequentialProofObligationKind,
    },
}

pub fn validate_kgl_ownership(kgl: KglOwnershipAssumption) -> Result<(), SequentialProofLiftError> {
    if kgl.owner_hart_id != kgl.hart_id {
        return Err(SequentialProofLiftError::KernelGlobalLockNotHeld {
            hart_id: kgl.hart_id,
            owner_hart_id: kgl.owner_hart_id,
        });
    }
    if kgl.serving_ticket != kgl.ticket {
        return Err(SequentialProofLiftError::KernelGlobalLockTicketNotServing {
            ticket: kgl.ticket,
            serving_ticket: kgl.serving_ticket,
        });
    }
    if !kgl.interrupts_disabled {
        return Err(SequentialProofLiftError::InterruptsEnabled {
            hart_id: kgl.hart_id,
        });
    }
    Ok(())
}

pub fn validate_hart_local_assumption(
    hart_local: HartLocalProofAssumption,
) -> Result<(), SequentialProofLiftError> {
    if hart_local.isolates_current_hart() {
        Ok(())
    } else {
        Err(SequentialProofLiftError::HartLocalStateUnavailable {
            hart_id: hart_local.hart_id,
        })
    }
}

#[must_use]
pub const fn obligation_kind_is_valid_for_entry(
    entry: SequentialProofLiftEntry,
    kind: SequentialProofObligationKind,
) -> bool {
    match entry {
        SequentialProofLiftEntry::TrapEntry => matches!(
            kind,
            SequentialProofObligationKind::KglOwnership
                | SequentialProofObligationKind::HartLocalState
                | SequentialProofObligationKind::TrapDispatchUnderKgl
        ),
        SequentialProofLiftEntry::SchedulerEntry => matches!(
            kind,
            SequentialProofObligationKind::KglOwnership
                | SequentialProofObligationKind::HartLocalState
        ),
        SequentialProofLiftEntry::IpcFastpath => matches!(
            kind,
            SequentialProofObligationKind::KglOwnership
                | SequentialProofObligationKind::HartLocalState
                | SequentialProofObligationKind::NoSchedulerQueueMutation
                | SequentialProofObligationKind::SameHartIpcFastpath
        ),
    }
}

pub fn validate_sequential_proof_obligation(
    obligation: SequentialProofObligation,
) -> Result<(), SequentialProofLiftError> {
    if !obligation_kind_is_valid_for_entry(obligation.entry, obligation.kind) {
        return Err(SequentialProofLiftError::InvalidObligationForEntry {
            entry: obligation.entry,
            kind: obligation.kind,
        });
    }
    validate_kgl_ownership(obligation.kgl)?;
    validate_hart_local_assumption(obligation.hart_local)?;
    if !obligation.preserves_existing_sequential_postcondition {
        return Err(
            SequentialProofLiftError::SequentialPostconditionNotPreserved {
                entry: obligation.entry,
                kind: obligation.kind,
            },
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequentialProofLiftEvidence {
    pub schema_version: u32,
    pub obligations: [SequentialProofObligation; 8],
    pub trap_entry_acquires_kgl_before_dispatch: bool,
    pub trap_entry_requires_hart_local_before_kgl: bool,
    pub kgl_snapshot_uses_acquire_release_ordering: bool,
    pub hart_local_sscratch_established_once_before_validation: bool,
    pub scheduler_entry_requires_kgl_claim: bool,
    pub ipc_fastpath_route_requires_kgl_owner: bool,
    pub ipc_fastpath_preserves_scheduler_queue: bool,
    pub ipc_fastpath_obligations_separated_from_trap_entry: bool,
    pub coq_proof_file: &'static str,
}

pub fn validate_sequential_proof_lift_evidence(
    evidence: &SequentialProofLiftEvidence,
) -> Result<(), SequentialProofLiftError> {
    for obligation in evidence.obligations {
        validate_sequential_proof_obligation(obligation)?;
    }

    if !evidence.trap_entry_acquires_kgl_before_dispatch {
        return Err(SequentialProofLiftError::InvalidObligationForEntry {
            entry: SequentialProofLiftEntry::TrapEntry,
            kind: SequentialProofObligationKind::TrapDispatchUnderKgl,
        });
    }
    if !evidence.trap_entry_requires_hart_local_before_kgl {
        return Err(SequentialProofLiftError::HartLocalStateUnavailable { hart_id: 0 });
    }
    if !evidence.kgl_snapshot_uses_acquire_release_ordering {
        return Err(SequentialProofLiftError::InvalidObligationForEntry {
            entry: SequentialProofLiftEntry::TrapEntry,
            kind: SequentialProofObligationKind::KglOwnership,
        });
    }
    if !evidence.hart_local_sscratch_established_once_before_validation {
        return Err(SequentialProofLiftError::HartLocalStateUnavailable { hart_id: 0 });
    }
    if !evidence.scheduler_entry_requires_kgl_claim {
        return Err(SequentialProofLiftError::InvalidObligationForEntry {
            entry: SequentialProofLiftEntry::SchedulerEntry,
            kind: SequentialProofObligationKind::KglOwnership,
        });
    }
    if !evidence.ipc_fastpath_route_requires_kgl_owner {
        return Err(SequentialProofLiftError::InvalidObligationForEntry {
            entry: SequentialProofLiftEntry::IpcFastpath,
            kind: SequentialProofObligationKind::SameHartIpcFastpath,
        });
    }
    if !evidence.ipc_fastpath_preserves_scheduler_queue {
        return Err(
            SequentialProofLiftError::SequentialPostconditionNotPreserved {
                entry: SequentialProofLiftEntry::IpcFastpath,
                kind: SequentialProofObligationKind::NoSchedulerQueueMutation,
            },
        );
    }
    if !evidence.ipc_fastpath_obligations_separated_from_trap_entry {
        return Err(
            SequentialProofLiftError::SequentialPostconditionNotPreserved {
                entry: SequentialProofLiftEntry::IpcFastpath,
                kind: SequentialProofObligationKind::SameHartIpcFastpath,
            },
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        validate_hart_local_assumption, validate_kgl_ownership,
        validate_sequential_proof_obligation, HartLocalProofAssumption, KglOwnershipAssumption,
        SequentialProofLiftEntry, SequentialProofLiftError, SequentialProofObligation,
        SequentialProofObligationKind,
    };

    #[test]
    fn kgl_ownership_replaces_in_kernel_assumption() {
        assert_eq!(
            validate_kgl_ownership(KglOwnershipAssumption {
                hart_id: 2,
                owner_hart_id: 2,
                ticket: 9,
                serving_ticket: 9,
                interrupts_disabled: true,
            }),
            Ok(())
        );
    }

    #[test]
    fn kgl_ownership_rejects_non_owner() {
        assert_eq!(
            validate_kgl_ownership(KglOwnershipAssumption {
                hart_id: 2,
                owner_hart_id: 1,
                ticket: 9,
                serving_ticket: 9,
                interrupts_disabled: true,
            }),
            Err(SequentialProofLiftError::KernelGlobalLockNotHeld {
                hart_id: 2,
                owner_hart_id: 1,
            })
        );
    }

    #[test]
    fn hart_local_assumption_requires_current_record() {
        assert_eq!(
            validate_hart_local_assumption(HartLocalProofAssumption {
                hart_id: 3,
                record_hart_id: 3,
                record_initialized: true,
                sscratch_established_once_before_validation: true,
                supervisor_scratch_matches_record: true,
                trap_stack_present: true,
            }),
            Ok(())
        );
    }

    #[test]
    fn ipc_scheduler_queue_obligation_is_valid_under_kgl() {
        assert_eq!(
            validate_sequential_proof_obligation(SequentialProofObligation {
                entry: SequentialProofLiftEntry::IpcFastpath,
                kind: SequentialProofObligationKind::NoSchedulerQueueMutation,
                kgl: KglOwnershipAssumption {
                    hart_id: 0,
                    owner_hart_id: 0,
                    ticket: 0,
                    serving_ticket: 0,
                    interrupts_disabled: true,
                },
                hart_local: HartLocalProofAssumption {
                    hart_id: 0,
                    record_hart_id: 0,
                    record_initialized: true,
                    sscratch_established_once_before_validation: true,
                    supervisor_scratch_matches_record: true,
                    trap_stack_present: true,
                },
                preserves_existing_sequential_postcondition: true,
            }),
            Ok(())
        );
    }
}
