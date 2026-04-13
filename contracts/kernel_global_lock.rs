use core::mem::{align_of, size_of};

pub const KERNEL_GLOBAL_LOCK_SCHEMA_VERSION: u32 = 1;
pub const KERNEL_GLOBAL_LOCK_NO_OWNER: usize = usize::MAX;
pub const KERNEL_GLOBAL_LOCK_ALIGNMENT_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelGlobalLockInterruptState {
    Enabled,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelGlobalLockPreAcquireRegion {
    AuditedBootShim,
    HartLocalSetup,
    TrapEntryStateSave,
    AcquireSpinLoopSafePoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelGlobalLockProtectedRegion {
    KernelCriticalSection,
    IpcSlowPath,
    SchedulerSlowPath,
    CapabilityMutation,
    EpochOrTlbShootdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelGlobalLockTicket {
    pub hart_id: usize,
    pub ticket: usize,
    pub acquired_with_interrupts: KernelGlobalLockInterruptState,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelGlobalLockSnapshot {
    pub next_ticket: usize,
    pub serving_ticket: usize,
    pub owner_hart: usize,
}

impl KernelGlobalLockSnapshot {
    #[must_use]
    pub const fn is_unlocked(self) -> bool {
        self.owner_hart == KERNEL_GLOBAL_LOCK_NO_OWNER
    }

    #[must_use]
    pub const fn is_owned_by(self, hart_id: usize) -> bool {
        self.owner_hart == hart_id
    }

    #[must_use]
    pub const fn queued_waiters(self) -> Option<usize> {
        self.next_ticket.checked_sub(self.serving_ticket)
    }
}

pub const KERNEL_GLOBAL_LOCK_SNAPSHOT_SIZE: usize = size_of::<KernelGlobalLockSnapshot>();
pub const KERNEL_GLOBAL_LOCK_SNAPSHOT_ALIGNMENT: usize = align_of::<KernelGlobalLockSnapshot>();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelGlobalLockError {
    InterruptsEnabledOnAcquire {
        hart_id: usize,
    },
    RecursiveAcquire {
        hart_id: usize,
    },
    TicketOverflow {
        observed_ticket: usize,
    },
    TicketOrderViolation {
        expected_ticket: usize,
        observed_ticket: usize,
    },
    OwnerInvariantViolation {
        expected_owner: usize,
        observed_owner: usize,
    },
    ReleaseByNonOwner {
        releasing_hart: usize,
        owner_hart: usize,
    },
    ReleaseWhenUnlocked {
        releasing_hart: usize,
    },
}

#[allow(clippy::result_unit_err)]
pub fn validate_pre_acquire_region(_region: KernelGlobalLockPreAcquireRegion) -> Result<(), ()> {
    Ok(())
}

pub fn validate_kgl_acquire_preconditions(
    snapshot: KernelGlobalLockSnapshot,
    hart_id: usize,
    interrupts: KernelGlobalLockInterruptState,
) -> Result<(), KernelGlobalLockError> {
    if interrupts == KernelGlobalLockInterruptState::Enabled {
        return Err(KernelGlobalLockError::InterruptsEnabledOnAcquire { hart_id });
    }

    if snapshot.is_owned_by(hart_id) {
        return Err(KernelGlobalLockError::RecursiveAcquire { hart_id });
    }

    if snapshot.next_ticket == usize::MAX {
        return Err(KernelGlobalLockError::TicketOverflow {
            observed_ticket: snapshot.next_ticket,
        });
    }

    if snapshot.next_ticket < snapshot.serving_ticket {
        return Err(KernelGlobalLockError::TicketOrderViolation {
            expected_ticket: snapshot.serving_ticket,
            observed_ticket: snapshot.next_ticket,
        });
    }

    Ok(())
}

pub fn validate_kgl_release_preconditions(
    snapshot: KernelGlobalLockSnapshot,
    ticket: KernelGlobalLockTicket,
) -> Result<(), KernelGlobalLockError> {
    if snapshot.is_unlocked() {
        return Err(KernelGlobalLockError::ReleaseWhenUnlocked {
            releasing_hart: ticket.hart_id,
        });
    }

    if snapshot.owner_hart != ticket.hart_id {
        return Err(KernelGlobalLockError::ReleaseByNonOwner {
            releasing_hart: ticket.hart_id,
            owner_hart: snapshot.owner_hart,
        });
    }

    if snapshot.serving_ticket != ticket.ticket {
        return Err(KernelGlobalLockError::TicketOrderViolation {
            expected_ticket: ticket.ticket,
            observed_ticket: snapshot.serving_ticket,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        validate_kgl_acquire_preconditions, validate_kgl_release_preconditions,
        KernelGlobalLockError, KernelGlobalLockInterruptState, KernelGlobalLockSnapshot,
        KernelGlobalLockTicket, KERNEL_GLOBAL_LOCK_NO_OWNER, KERNEL_GLOBAL_LOCK_SNAPSHOT_ALIGNMENT,
        KERNEL_GLOBAL_LOCK_SNAPSHOT_SIZE,
    };

    #[test]
    fn snapshot_layout_is_word_sized_and_stable() {
        assert_eq!(
            KERNEL_GLOBAL_LOCK_SNAPSHOT_SIZE,
            3 * core::mem::size_of::<usize>()
        );
        assert_eq!(
            KERNEL_GLOBAL_LOCK_SNAPSHOT_ALIGNMENT,
            core::mem::align_of::<usize>()
        );
    }

    #[test]
    fn acquire_requires_interrupts_masked() {
        let snapshot = KernelGlobalLockSnapshot {
            next_ticket: 0,
            serving_ticket: 0,
            owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
        };

        assert_eq!(
            validate_kgl_acquire_preconditions(
                snapshot,
                0,
                KernelGlobalLockInterruptState::Enabled
            ),
            Err(KernelGlobalLockError::InterruptsEnabledOnAcquire { hart_id: 0 })
        );
    }

    #[test]
    fn release_requires_current_owner_and_ticket() {
        let snapshot = KernelGlobalLockSnapshot {
            next_ticket: 2,
            serving_ticket: 1,
            owner_hart: 1,
        };
        let ticket = KernelGlobalLockTicket {
            hart_id: 0,
            ticket: 1,
            acquired_with_interrupts: KernelGlobalLockInterruptState::Disabled,
        };

        assert_eq!(
            validate_kgl_release_preconditions(snapshot, ticket),
            Err(KernelGlobalLockError::ReleaseByNonOwner {
                releasing_hart: 0,
                owner_hart: 1
            })
        );
    }
}
