use core::sync::atomic::{AtomicUsize, Ordering};

use crate::microkernel_contracts::kernel_global_lock::KernelGlobalLockSnapshot;
use crate::smp::deferred_ipi::{
    poll_hart_idle_deferred_ipi, poll_kgl_acquire_spinloop_deferred_ipi,
    poll_kgl_held_checkpoint_deferred_ipi, poll_return_to_thread_deferred_ipi,
};

pub const KGL_NO_OWNER: usize = usize::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelGlobalLockError {
    TicketOverflow,
}

#[derive(Debug)]
pub struct TicketKernelGlobalLock {
    next_ticket: AtomicUsize,
    serving_ticket: AtomicUsize,
    owner_hart: AtomicUsize,
}

impl TicketKernelGlobalLock {
    pub const fn new() -> Self {
        Self {
            next_ticket: AtomicUsize::new(0),
            serving_ticket: AtomicUsize::new(0),
            owner_hart: AtomicUsize::new(KGL_NO_OWNER),
        }
    }

    pub fn acquire_for_trap(
        &'static self,
        hart_id: usize,
    ) -> Result<KernelGlobalLockGuard, KernelGlobalLockError> {
        let ticket = self.issue_ticket()?;
        while self.serving_ticket.load(Ordering::Acquire) != ticket {
            trap_kgl_ipi_safe_point(hart_id, ticket, self.observed_state());
            core::hint::spin_loop();
        }
        self.owner_hart.store(hart_id, Ordering::Release);
        kgl_held_deferred_ipi_checkpoint(hart_id, self.observed_state());
        Ok(KernelGlobalLockGuard {
            lock: self,
            hart_id,
            ticket,
            released: false,
        })
    }

    #[must_use]
    pub fn observed_state(&self) -> KernelGlobalLockState {
        KernelGlobalLockState {
            next_ticket: self.next_ticket.load(Ordering::Acquire),
            serving_ticket: self.serving_ticket.load(Ordering::Acquire),
            owner_hart: self.owner_hart.load(Ordering::Acquire),
        }
    }

    fn issue_ticket(&self) -> Result<usize, KernelGlobalLockError> {
        let mut observed = self.next_ticket.load(Ordering::Acquire);
        loop {
            let next = observed
                .checked_add(1)
                .ok_or(KernelGlobalLockError::TicketOverflow)?;
            match self.next_ticket.compare_exchange_weak(
                observed,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(observed),
                Err(current) => observed = current,
            }
        }
    }

    fn release(&self, hart_id: usize, ticket: usize) {
        let _ = hart_id;
        self.owner_hart.store(KGL_NO_OWNER, Ordering::Release);
        let next_serving = match ticket.checked_add(1) {
            Some(value) => value,
            None => usize::MAX,
        };
        self.serving_ticket.store(next_serving, Ordering::Release);
    }
}

impl Default for TicketKernelGlobalLock {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelGlobalLockState {
    pub next_ticket: usize,
    pub serving_ticket: usize,
    pub owner_hart: usize,
}

#[derive(Debug)]
pub struct KernelGlobalLockGuard {
    lock: &'static TicketKernelGlobalLock,
    hart_id: usize,
    ticket: usize,
    released: bool,
}

impl KernelGlobalLockGuard {
    #[must_use]
    pub const fn ticket(&self) -> usize {
        self.ticket
    }

    fn release_once(&mut self) {
        if !self.released {
            self.lock.release(self.hart_id, self.ticket);
            self.released = true;
        }
    }
}

impl Drop for KernelGlobalLockGuard {
    fn drop(&mut self) {
        self.release_once();
    }
}

static KERNEL_GLOBAL_LOCK: TicketKernelGlobalLock = TicketKernelGlobalLock::new();

pub fn acquire_kernel_global_lock_for_trap(
    hart_id: usize,
) -> Result<KernelGlobalLockGuard, KernelGlobalLockError> {
    KERNEL_GLOBAL_LOCK.acquire_for_trap(hart_id)
}

#[must_use]
pub fn kernel_global_lock_state() -> KernelGlobalLockState {
    KERNEL_GLOBAL_LOCK.observed_state()
}

#[inline]
pub fn trap_kgl_ipi_safe_point(
    hart_id: usize,
    waiting_ticket: usize,
    lock_snapshot: KernelGlobalLockState,
) {
    let snapshot = KernelGlobalLockSnapshot {
        next_ticket: lock_snapshot.next_ticket,
        serving_ticket: lock_snapshot.serving_ticket,
        owner_hart: lock_snapshot.owner_hart,
    };
    let _ = waiting_ticket;
    let _ = poll_kgl_acquire_spinloop_deferred_ipi(hart_id, snapshot);
}

#[inline]
pub fn kgl_held_deferred_ipi_checkpoint(hart_id: usize, lock_snapshot: KernelGlobalLockState) {
    let snapshot = KernelGlobalLockSnapshot {
        next_ticket: lock_snapshot.next_ticket,
        serving_ticket: lock_snapshot.serving_ticket,
        owner_hart: lock_snapshot.owner_hart,
    };
    let _ = poll_kgl_held_checkpoint_deferred_ipi(hart_id, snapshot);
}

#[inline]
pub fn return_to_thread_deferred_ipi_safe_point(
    hart_id: usize,
    lock_snapshot: KernelGlobalLockState,
) {
    let snapshot = KernelGlobalLockSnapshot {
        next_ticket: lock_snapshot.next_ticket,
        serving_ticket: lock_snapshot.serving_ticket,
        owner_hart: lock_snapshot.owner_hart,
    };
    let _ = poll_return_to_thread_deferred_ipi(hart_id, snapshot);
}

#[inline]
pub fn hart_idle_deferred_ipi_safe_point(hart_id: usize, lock_snapshot: KernelGlobalLockState) {
    let snapshot = KernelGlobalLockSnapshot {
        next_ticket: lock_snapshot.next_ticket,
        serving_ticket: lock_snapshot.serving_ticket,
        owner_hart: lock_snapshot.owner_hart,
    };
    let _ = poll_hart_idle_deferred_ipi(hart_id, snapshot);
}
