use super::kernel_global_lock::{
    KernelGlobalLockInterruptState, KernelGlobalLockPreAcquireRegion, KernelGlobalLockSnapshot,
};

pub const SPINLOOP_TLB_SHOOTDOWN_SAFE_POINT_SCHEMA_VERSION: u32 = 1;
pub const DEFERRED_IPI_TLB_SHOOTDOWN_BIT: usize = 1 << 0;
pub const DEFERRED_IPI_SUPPORTED_SPINLOOP_BITS: usize = DEFERRED_IPI_TLB_SHOOTDOWN_BIT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreKglOperation {
    PollHartLocalDeferredIpi,
    LocalTlbShootdownFence,
    AcknowledgeTlbShootdown,
    AcquireKernelGlobalLock,
    MutateSchedulerRunqueue,
    TraverseCapabilitySpace,
    AdvanceGlobalEpoch,
    DispatchIpc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpinloopSafePointError {
    InterruptsEnabled {
        hart_id: usize,
    },
    WrongPreAcquireRegion {
        observed: KernelGlobalLockPreAcquireRegion,
    },
    KglAlreadyHeldByCurrentHart {
        hart_id: usize,
    },
    NotWaitingForTicket {
        hart_id: usize,
        ticket: usize,
    },
    UnsupportedDeferredIpiBits {
        bits: usize,
    },
    OperationRequiresKgl {
        operation: PreKglOperation,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpinloopSafePointInput {
    pub hart_id: usize,
    pub waiting_ticket: usize,
    pub lock_snapshot: KernelGlobalLockSnapshot,
    pub interrupts: KernelGlobalLockInterruptState,
    pub pre_acquire_region: KernelGlobalLockPreAcquireRegion,
    pub deferred_ipi_bits: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpinloopSafePointOutcome {
    pub schema_version: u32,
    pub hart_id: usize,
    pub waiting_ticket: usize,
    pub polled_deferred_ipi_bits: usize,
    pub tlb_shootdown_requested: bool,
    pub local_tlb_fence_required: bool,
    pub acknowledge_required: bool,
    pub retained_deferred_ipi_bits: usize,
}

pub fn validate_pre_kgl_operation(
    operation: PreKglOperation,
) -> Result<(), SpinloopSafePointError> {
    match operation {
        PreKglOperation::PollHartLocalDeferredIpi
        | PreKglOperation::LocalTlbShootdownFence
        | PreKglOperation::AcknowledgeTlbShootdown
        | PreKglOperation::AcquireKernelGlobalLock => Ok(()),
        PreKglOperation::MutateSchedulerRunqueue
        | PreKglOperation::TraverseCapabilitySpace
        | PreKglOperation::AdvanceGlobalEpoch
        | PreKglOperation::DispatchIpc => {
            Err(SpinloopSafePointError::OperationRequiresKgl { operation })
        }
    }
}

pub fn validate_spinloop_tlb_shootdown_safe_point(
    input: SpinloopSafePointInput,
) -> Result<SpinloopSafePointOutcome, SpinloopSafePointError> {
    if input.interrupts == KernelGlobalLockInterruptState::Enabled {
        return Err(SpinloopSafePointError::InterruptsEnabled {
            hart_id: input.hart_id,
        });
    }

    if input.pre_acquire_region != KernelGlobalLockPreAcquireRegion::AcquireSpinLoopSafePoint {
        return Err(SpinloopSafePointError::WrongPreAcquireRegion {
            observed: input.pre_acquire_region,
        });
    }

    if input.lock_snapshot.owner_hart == input.hart_id {
        return Err(SpinloopSafePointError::KglAlreadyHeldByCurrentHart {
            hart_id: input.hart_id,
        });
    }

    if input.lock_snapshot.serving_ticket == input.waiting_ticket {
        return Err(SpinloopSafePointError::NotWaitingForTicket {
            hart_id: input.hart_id,
            ticket: input.waiting_ticket,
        });
    }

    let retained_deferred_ipi_bits =
        input.deferred_ipi_bits & !DEFERRED_IPI_SUPPORTED_SPINLOOP_BITS;
    if retained_deferred_ipi_bits != 0 {
        return Err(SpinloopSafePointError::UnsupportedDeferredIpiBits {
            bits: retained_deferred_ipi_bits,
        });
    }

    let tlb_shootdown_requested = input.deferred_ipi_bits & DEFERRED_IPI_TLB_SHOOTDOWN_BIT != 0;

    Ok(SpinloopSafePointOutcome {
        schema_version: SPINLOOP_TLB_SHOOTDOWN_SAFE_POINT_SCHEMA_VERSION,
        hart_id: input.hart_id,
        waiting_ticket: input.waiting_ticket,
        polled_deferred_ipi_bits: input.deferred_ipi_bits,
        tlb_shootdown_requested,
        local_tlb_fence_required: tlb_shootdown_requested,
        acknowledge_required: tlb_shootdown_requested,
        retained_deferred_ipi_bits,
    })
}

#[cfg(test)]
mod tests {
    use super::super::kernel_global_lock::{
        KernelGlobalLockInterruptState, KernelGlobalLockPreAcquireRegion, KernelGlobalLockSnapshot,
        KERNEL_GLOBAL_LOCK_NO_OWNER,
    };
    use super::{
        validate_pre_kgl_operation, validate_spinloop_tlb_shootdown_safe_point, PreKglOperation,
        SpinloopSafePointError, SpinloopSafePointInput, DEFERRED_IPI_TLB_SHOOTDOWN_BIT,
        SPINLOOP_TLB_SHOOTDOWN_SAFE_POINT_SCHEMA_VERSION,
    };

    #[test]
    fn tlb_shootdown_bit_requires_local_fence_and_ack() {
        let outcome = validate_spinloop_tlb_shootdown_safe_point(input(
            1,
            8,
            7,
            0,
            DEFERRED_IPI_TLB_SHOOTDOWN_BIT,
        ))
        .expect("waiting hart may process TLB shootdown IPI at spinloop safe point");

        assert_eq!(
            outcome.schema_version,
            SPINLOOP_TLB_SHOOTDOWN_SAFE_POINT_SCHEMA_VERSION
        );
        assert!(outcome.local_tlb_fence_required);
        assert!(outcome.acknowledge_required);
        assert_eq!(outcome.retained_deferred_ipi_bits, 0);
    }

    #[test]
    fn pre_kgl_restrictions_reject_kernel_mutation_paths() {
        assert_eq!(
            validate_pre_kgl_operation(PreKglOperation::MutateSchedulerRunqueue),
            Err(SpinloopSafePointError::OperationRequiresKgl {
                operation: PreKglOperation::MutateSchedulerRunqueue
            })
        );
        assert_eq!(
            validate_pre_kgl_operation(PreKglOperation::LocalTlbShootdownFence),
            Ok(())
        );
    }

    #[test]
    fn safe_point_requires_waiting_not_owner_state() {
        assert_eq!(
            validate_spinloop_tlb_shootdown_safe_point(input(
                1,
                7,
                7,
                KERNEL_GLOBAL_LOCK_NO_OWNER,
                0
            )),
            Err(SpinloopSafePointError::NotWaitingForTicket {
                hart_id: 1,
                ticket: 7
            })
        );

        assert_eq!(
            validate_spinloop_tlb_shootdown_safe_point(input(1, 8, 7, 1, 0)),
            Err(SpinloopSafePointError::KglAlreadyHeldByCurrentHart { hart_id: 1 })
        );
    }

    fn input(
        hart_id: usize,
        waiting_ticket: usize,
        serving_ticket: usize,
        owner_hart: usize,
        deferred_ipi_bits: usize,
    ) -> SpinloopSafePointInput {
        SpinloopSafePointInput {
            hart_id,
            waiting_ticket,
            lock_snapshot: KernelGlobalLockSnapshot {
                next_ticket: waiting_ticket + 1,
                serving_ticket,
                owner_hart,
            },
            interrupts: KernelGlobalLockInterruptState::Disabled,
            pre_acquire_region: KernelGlobalLockPreAcquireRegion::AcquireSpinLoopSafePoint,
            deferred_ipi_bits,
        }
    }
}
