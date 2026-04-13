use super::kernel_global_lock::{KernelGlobalLockSnapshot, KERNEL_GLOBAL_LOCK_NO_OWNER};

pub const DEFERRED_IPI_SAFE_POINTS_SCHEMA_VERSION: u32 = 1;

pub const DEFERRED_IPI_TLB_SHOOTDOWN: usize = 1 << 0;
pub const DEFERRED_IPI_EPOCH_OBSERVE: usize = 1 << 1;
pub const DEFERRED_IPI_RESCHEDULE: usize = 1 << 2;
pub const DEFERRED_IPI_CROSS_HART_IPC: usize = 1 << 3;

pub const DEFERRED_IPI_LOCAL_ONLY_MASK: usize =
    DEFERRED_IPI_TLB_SHOOTDOWN | DEFERRED_IPI_EPOCH_OBSERVE;
pub const DEFERRED_IPI_REQUIRES_KGL_MASK: usize =
    DEFERRED_IPI_RESCHEDULE | DEFERRED_IPI_CROSS_HART_IPC;
pub const DEFERRED_IPI_ALL_KNOWN_MASK: usize =
    DEFERRED_IPI_LOCAL_ONLY_MASK | DEFERRED_IPI_REQUIRES_KGL_MASK;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferredIpiSafePointKind {
    KglAcquireSpinLoop,
    KglHeldCheckpoint,
    ReturnToThread,
    HartIdle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeferredIpiSafePointContext {
    pub hart_id: usize,
    pub kind: DeferredIpiSafePointKind,
    pub kgl_snapshot: KernelGlobalLockSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeferredIpiPollDecision {
    pub schema_version: u32,
    pub hart_id: usize,
    pub safe_point: DeferredIpiSafePointKind,
    pub pending_bits: usize,
    pub process_now_bits: usize,
    pub remain_deferred_bits: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferredIpiContractError {
    UnknownIpiBits {
        bits: usize,
    },
    KglSpinLoopWhileOwner {
        hart_id: usize,
    },
    KglHeldCheckpointWithoutOwnership {
        hart_id: usize,
        observed_owner: usize,
    },
    ReturnOrIdleWhileKglHeld {
        hart_id: usize,
    },
}

impl DeferredIpiSafePointContext {
    #[must_use]
    pub const fn current_hart_holds_kgl(self) -> bool {
        self.kgl_snapshot.owner_hart == self.hart_id
    }

    #[must_use]
    pub const fn kgl_is_unowned(self) -> bool {
        self.kgl_snapshot.owner_hart == KERNEL_GLOBAL_LOCK_NO_OWNER
    }
}

pub fn validate_deferred_ipi_bits(bits: usize) -> Result<(), DeferredIpiContractError> {
    let unknown = bits & !DEFERRED_IPI_ALL_KNOWN_MASK;
    if unknown != 0 {
        return Err(DeferredIpiContractError::UnknownIpiBits { bits: unknown });
    }
    Ok(())
}

pub fn validate_deferred_ipi_safe_point(
    context: DeferredIpiSafePointContext,
) -> Result<(), DeferredIpiContractError> {
    match context.kind {
        DeferredIpiSafePointKind::KglAcquireSpinLoop => {
            if context.current_hart_holds_kgl() {
                return Err(DeferredIpiContractError::KglSpinLoopWhileOwner {
                    hart_id: context.hart_id,
                });
            }
        }
        DeferredIpiSafePointKind::KglHeldCheckpoint => {
            if !context.current_hart_holds_kgl() {
                return Err(
                    DeferredIpiContractError::KglHeldCheckpointWithoutOwnership {
                        hart_id: context.hart_id,
                        observed_owner: context.kgl_snapshot.owner_hart,
                    },
                );
            }
        }
        DeferredIpiSafePointKind::ReturnToThread | DeferredIpiSafePointKind::HartIdle => {
            if context.current_hart_holds_kgl() {
                return Err(DeferredIpiContractError::ReturnOrIdleWhileKglHeld {
                    hart_id: context.hart_id,
                });
            }
        }
    }
    Ok(())
}

pub fn build_deferred_ipi_poll_decision(
    context: DeferredIpiSafePointContext,
    pending_bits: usize,
) -> Result<DeferredIpiPollDecision, DeferredIpiContractError> {
    validate_deferred_ipi_bits(pending_bits)?;
    validate_deferred_ipi_safe_point(context)?;

    let process_now_bits = match context.kind {
        DeferredIpiSafePointKind::KglAcquireSpinLoop
        | DeferredIpiSafePointKind::ReturnToThread
        | DeferredIpiSafePointKind::HartIdle => pending_bits & DEFERRED_IPI_LOCAL_ONLY_MASK,
        DeferredIpiSafePointKind::KglHeldCheckpoint => pending_bits,
    };

    Ok(DeferredIpiPollDecision {
        schema_version: DEFERRED_IPI_SAFE_POINTS_SCHEMA_VERSION,
        hart_id: context.hart_id,
        safe_point: context.kind,
        pending_bits,
        process_now_bits,
        remain_deferred_bits: pending_bits & !process_now_bits,
    })
}

#[cfg(test)]
mod tests {
    use super::super::kernel_global_lock::{KernelGlobalLockSnapshot, KERNEL_GLOBAL_LOCK_NO_OWNER};
    use super::{
        build_deferred_ipi_poll_decision, DeferredIpiContractError, DeferredIpiSafePointContext,
        DeferredIpiSafePointKind, DEFERRED_IPI_CROSS_HART_IPC, DEFERRED_IPI_EPOCH_OBSERVE,
        DEFERRED_IPI_RESCHEDULE, DEFERRED_IPI_TLB_SHOOTDOWN,
    };

    #[test]
    fn kgl_spin_loop_processes_only_local_ipi_work() {
        let decision = build_deferred_ipi_poll_decision(
            context(1, DeferredIpiSafePointKind::KglAcquireSpinLoop, 0),
            DEFERRED_IPI_TLB_SHOOTDOWN | DEFERRED_IPI_RESCHEDULE,
        )
        .expect("spin-loop safe point should validate");

        assert_eq!(decision.process_now_bits, DEFERRED_IPI_TLB_SHOOTDOWN);
        assert_eq!(decision.remain_deferred_bits, DEFERRED_IPI_RESCHEDULE);
    }

    #[test]
    fn kgl_held_checkpoint_can_process_global_ipi_work() {
        let decision = build_deferred_ipi_poll_decision(
            context(0, DeferredIpiSafePointKind::KglHeldCheckpoint, 0),
            DEFERRED_IPI_EPOCH_OBSERVE | DEFERRED_IPI_CROSS_HART_IPC,
        )
        .expect("owner checkpoint should validate");

        assert_eq!(
            decision.process_now_bits,
            DEFERRED_IPI_EPOCH_OBSERVE | DEFERRED_IPI_CROSS_HART_IPC
        );
        assert_eq!(decision.remain_deferred_bits, 0);
    }

    #[test]
    fn rejects_owner_polling_as_kgl_waiter() {
        assert_eq!(
            build_deferred_ipi_poll_decision(
                context(0, DeferredIpiSafePointKind::KglAcquireSpinLoop, 0),
                DEFERRED_IPI_TLB_SHOOTDOWN,
            ),
            Err(DeferredIpiContractError::KglSpinLoopWhileOwner { hart_id: 0 })
        );
    }

    fn context(
        hart_id: usize,
        kind: DeferredIpiSafePointKind,
        owner_hart: usize,
    ) -> DeferredIpiSafePointContext {
        DeferredIpiSafePointContext {
            hart_id,
            kind,
            kgl_snapshot: KernelGlobalLockSnapshot {
                next_ticket: 2,
                serving_ticket: 0,
                owner_hart: if owner_hart == usize::MAX {
                    KERNEL_GLOBAL_LOCK_NO_OWNER
                } else {
                    owner_hart
                },
            },
        }
    }
}
