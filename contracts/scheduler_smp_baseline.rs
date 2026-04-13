#![cfg_attr(test, allow(clippy::expect_used))]

use super::kernel_global_lock::{
    KernelGlobalLockInterruptState, KernelGlobalLockSnapshot, KernelGlobalLockTicket,
    KERNEL_GLOBAL_LOCK_NO_OWNER,
};

pub const SCHEDULER_SMP_BASELINE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerSmpPhase {
    KernelEntry,
    RunqueueMutation,
    ReturnToThread,
    HartIdle,
    KglWaitSpin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerIdleState {
    RunnableAvailable,
    HartIdle,
    /// The concrete KGL acquisition spin loop. This is also an IPI safe point:
    /// a hart in this state may poll and defer IPI work without mutating the
    /// scheduler runqueue because it does not hold the KGL.
    KglWaitSpin,
    /// Reserved for future explicit safe points that are not the KGL wait
    /// loop. L5 reports the wait loop as `KglWaitSpin` rather than double
    /// encoding it as this generic state.
    DeferredIpiSafePoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerSmpEntryClaim {
    pub hart_id: usize,
    pub lock_ticket: KernelGlobalLockTicket,
    pub lock_snapshot: KernelGlobalLockSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerSmpRunqueueSnapshot {
    pub hart_id: usize,
    pub lock_ticket: usize,
    pub runnable_depth: usize,
    pub idle_state: SchedulerIdleState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerSmpTransition {
    pub schema_version: u32,
    pub hart_id: usize,
    pub phase: SchedulerSmpPhase,
    pub lock_ticket: usize,
    pub runnable_depth_before: usize,
    pub runnable_depth_after: usize,
    pub idle_state: SchedulerIdleState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerSmpError {
    KglNotHeld {
        hart_id: usize,
        observed_owner: usize,
    },
    TicketHartMismatch {
        expected_hart: usize,
        observed_hart: usize,
    },
    TicketNotServing {
        expected_ticket: usize,
        observed_serving: usize,
    },
    InterruptsEnabled {
        hart_id: usize,
    },
    InvalidIdleState {
        runnable_depth: usize,
        idle_state: SchedulerIdleState,
    },
}

pub fn validate_scheduler_entry_claim(
    claim: SchedulerSmpEntryClaim,
) -> Result<(), SchedulerSmpError> {
    if claim.lock_ticket.acquired_with_interrupts == KernelGlobalLockInterruptState::Enabled {
        return Err(SchedulerSmpError::InterruptsEnabled {
            hart_id: claim.hart_id,
        });
    }

    if claim.lock_ticket.hart_id != claim.hart_id {
        return Err(SchedulerSmpError::TicketHartMismatch {
            expected_hart: claim.hart_id,
            observed_hart: claim.lock_ticket.hart_id,
        });
    }

    if claim.lock_snapshot.owner_hart != claim.hart_id {
        return Err(SchedulerSmpError::KglNotHeld {
            hart_id: claim.hart_id,
            observed_owner: claim.lock_snapshot.owner_hart,
        });
    }

    if claim.lock_snapshot.serving_ticket != claim.lock_ticket.ticket {
        return Err(SchedulerSmpError::TicketNotServing {
            expected_ticket: claim.lock_ticket.ticket,
            observed_serving: claim.lock_snapshot.serving_ticket,
        });
    }

    Ok(())
}

pub fn idle_state_for_runnable_depth(runnable_depth: usize) -> SchedulerIdleState {
    if runnable_depth == 0 {
        SchedulerIdleState::HartIdle
    } else {
        SchedulerIdleState::RunnableAvailable
    }
}

pub fn validate_runqueue_idle_state(
    runnable_depth: usize,
    idle_state: SchedulerIdleState,
) -> Result<(), SchedulerSmpError> {
    match (runnable_depth, idle_state) {
        (0, SchedulerIdleState::HartIdle) => Ok(()),
        (1.., SchedulerIdleState::RunnableAvailable) => Ok(()),
        (_, SchedulerIdleState::KglWaitSpin | SchedulerIdleState::DeferredIpiSafePoint) => Ok(()),
        _ => Err(SchedulerSmpError::InvalidIdleState {
            runnable_depth,
            idle_state,
        }),
    }
}

pub fn build_scheduler_smp_transition(
    claim: SchedulerSmpEntryClaim,
    phase: SchedulerSmpPhase,
    runnable_depth_before: usize,
    runnable_depth_after: usize,
    idle_state: SchedulerIdleState,
) -> Result<SchedulerSmpTransition, SchedulerSmpError> {
    validate_scheduler_entry_claim(claim)?;
    validate_runqueue_idle_state(runnable_depth_after, idle_state)?;

    Ok(SchedulerSmpTransition {
        schema_version: SCHEDULER_SMP_BASELINE_SCHEMA_VERSION,
        hart_id: claim.hart_id,
        phase,
        lock_ticket: claim.lock_ticket.ticket,
        runnable_depth_before,
        runnable_depth_after,
        idle_state,
    })
}

pub fn kgl_wait_spin_snapshot(
    hart_id: usize,
    lock_snapshot: KernelGlobalLockSnapshot,
) -> Result<SchedulerSmpRunqueueSnapshot, SchedulerSmpError> {
    if lock_snapshot.owner_hart == hart_id
        || lock_snapshot.owner_hart == KERNEL_GLOBAL_LOCK_NO_OWNER
    {
        return Err(SchedulerSmpError::InvalidIdleState {
            runnable_depth: 0,
            idle_state: SchedulerIdleState::KglWaitSpin,
        });
    }

    Ok(SchedulerSmpRunqueueSnapshot {
        hart_id,
        lock_ticket: lock_snapshot.serving_ticket,
        runnable_depth: 0,
        idle_state: SchedulerIdleState::KglWaitSpin,
    })
}

#[cfg(test)]
mod tests {
    use super::super::kernel_global_lock::{
        KernelGlobalLockInterruptState, KernelGlobalLockSnapshot, KernelGlobalLockTicket,
        KERNEL_GLOBAL_LOCK_NO_OWNER,
    };
    use super::{
        build_scheduler_smp_transition, idle_state_for_runnable_depth, kgl_wait_spin_snapshot,
        validate_scheduler_entry_claim, SchedulerIdleState, SchedulerSmpEntryClaim,
        SchedulerSmpError, SchedulerSmpPhase, SCHEDULER_SMP_BASELINE_SCHEMA_VERSION,
    };

    #[test]
    fn entry_claim_requires_kgl_owner_and_serving_ticket() {
        let valid_claim = claim(1, 7, 7, 1);

        assert_eq!(validate_scheduler_entry_claim(valid_claim), Ok(()));

        assert_eq!(
            validate_scheduler_entry_claim(claim(1, 7, 8, 1)),
            Err(SchedulerSmpError::TicketNotServing {
                expected_ticket: 7,
                observed_serving: 8,
            })
        );
        assert_eq!(
            validate_scheduler_entry_claim(claim(1, 7, 7, KERNEL_GLOBAL_LOCK_NO_OWNER)),
            Err(SchedulerSmpError::KglNotHeld {
                hart_id: 1,
                observed_owner: KERNEL_GLOBAL_LOCK_NO_OWNER,
            })
        );
    }

    #[test]
    fn transition_makes_idle_state_explicit() {
        let transition = build_scheduler_smp_transition(
            claim(0, 0, 0, 0),
            SchedulerSmpPhase::HartIdle,
            1,
            0,
            idle_state_for_runnable_depth(0),
        )
        .expect("idle transition should validate");

        assert_eq!(
            transition.schema_version,
            SCHEDULER_SMP_BASELINE_SCHEMA_VERSION
        );
        assert_eq!(transition.idle_state, SchedulerIdleState::HartIdle);
        assert_eq!(transition.runnable_depth_after, 0);
    }

    #[test]
    fn kgl_wait_spin_is_only_for_non_owner_waiting_hart() {
        let snapshot = kgl_wait_spin_snapshot(
            2,
            KernelGlobalLockSnapshot {
                next_ticket: 4,
                serving_ticket: 3,
                owner_hart: 1,
            },
        )
        .expect("hart 2 is waiting while hart 1 owns KGL");

        assert_eq!(snapshot.idle_state, SchedulerIdleState::KglWaitSpin);
        assert_eq!(
            kgl_wait_spin_snapshot(
                1,
                KernelGlobalLockSnapshot {
                    next_ticket: 4,
                    serving_ticket: 3,
                    owner_hart: 1,
                },
            ),
            Err(SchedulerSmpError::InvalidIdleState {
                runnable_depth: 0,
                idle_state: SchedulerIdleState::KglWaitSpin,
            })
        );
    }

    fn claim(
        hart_id: usize,
        ticket: usize,
        serving_ticket: usize,
        owner_hart: usize,
    ) -> SchedulerSmpEntryClaim {
        SchedulerSmpEntryClaim {
            hart_id,
            lock_ticket: KernelGlobalLockTicket {
                hart_id,
                ticket,
                acquired_with_interrupts: KernelGlobalLockInterruptState::Disabled,
            },
            lock_snapshot: KernelGlobalLockSnapshot {
                next_ticket: ticket + 1,
                serving_ticket,
                owner_hart,
            },
        }
    }
}
