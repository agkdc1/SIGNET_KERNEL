use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore;
use crate::microkernel_contracts::hart_local::{HartLocalError, HART_LOCAL_MAX_HARTS};
use crate::microkernel_contracts::kernel_global_lock::{
    KernelGlobalLockInterruptState, KernelGlobalLockPreAcquireRegion, KernelGlobalLockSnapshot,
};
use crate::microkernel_contracts::riscv_fence::FenceISync;
use crate::microkernel_contracts::riscv_hal::RiscvHal;
use crate::microkernel_contracts::spinloop_tlb_shootdown_safe_point::{
    validate_spinloop_tlb_shootdown_safe_point, SpinloopSafePointError, SpinloopSafePointInput,
    SpinloopSafePointOutcome, DEFERRED_IPI_SUPPORTED_SPINLOOP_BITS, DEFERRED_IPI_TLB_SHOOTDOWN_BIT,
};
use crate::smp::hart_local::{signal_deferred_ipi, take_deferred_ipi_bits};

static TLB_SHOOTDOWN_ACKS: [AtomicUsize; HART_LOCAL_MAX_HARTS] =
    [const { AtomicUsize::new(0) }; HART_LOCAL_MAX_HARTS];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpinloopTlbShootdownError {
    HartLocal(HartLocalError),
    Contract(SpinloopSafePointError),
    AckHartOutOfRange { hart_id: usize, max_harts: usize },
}

impl From<HartLocalError> for SpinloopTlbShootdownError {
    fn from(value: HartLocalError) -> Self {
        Self::HartLocal(value)
    }
}

impl From<SpinloopSafePointError> for SpinloopTlbShootdownError {
    fn from(value: SpinloopSafePointError) -> Self {
        Self::Contract(value)
    }
}

pub fn poll_spinloop_tlb_shootdown_safe_point(
    hart_id: usize,
    waiting_ticket: usize,
    lock_snapshot: KernelGlobalLockSnapshot,
) -> Result<SpinloopSafePointOutcome, SpinloopTlbShootdownError> {
    let pending_bits = take_deferred_ipi_bits(hart_id)?;
    let unsupported_bits = pending_bits & !DEFERRED_IPI_SUPPORTED_SPINLOOP_BITS;
    if unsupported_bits != 0 {
        signal_deferred_ipi(hart_id, unsupported_bits)?;
    }

    let spinloop_bits = pending_bits & DEFERRED_IPI_SUPPORTED_SPINLOOP_BITS;
    let outcome = validate_spinloop_tlb_shootdown_safe_point(SpinloopSafePointInput {
        hart_id,
        waiting_ticket,
        lock_snapshot,
        interrupts: KernelGlobalLockInterruptState::Disabled,
        pre_acquire_region: KernelGlobalLockPreAcquireRegion::AcquireSpinLoopSafePoint,
        deferred_ipi_bits: spinloop_bits,
    })?;

    if outcome.local_tlb_fence_required {
        execute_local_tlb_shootdown_fence();
    }
    if outcome.acknowledge_required {
        acknowledge_tlb_shootdown(hart_id)?;
    }

    Ok(outcome)
}

#[must_use]
pub fn tlb_shootdown_ack_count(hart_id: usize) -> Option<usize> {
    TLB_SHOOTDOWN_ACKS
        .get(hart_id)
        .map(|counter| counter.load(Ordering::Acquire))
}

pub fn request_deferred_tlb_shootdown(hart_id: usize) -> Result<usize, HartLocalError> {
    signal_deferred_ipi(hart_id, DEFERRED_IPI_TLB_SHOOTDOWN_BIT)
}

fn execute_local_tlb_shootdown_fence() {
    let hal = RiscvHalCore::new();
    hal.sfence_vma_all(FenceISync);
}

pub(crate) fn acknowledge_tlb_shootdown(hart_id: usize) -> Result<(), SpinloopTlbShootdownError> {
    let counter =
        TLB_SHOOTDOWN_ACKS
            .get(hart_id)
            .ok_or(SpinloopTlbShootdownError::AckHartOutOfRange {
                hart_id,
                max_harts: HART_LOCAL_MAX_HARTS,
            })?;
    let mut observed = counter.load(Ordering::Acquire);
    loop {
        let next = match observed.checked_add(1) {
            Some(next) => next,
            None => panic!("TLB shootdown acknowledgement counter exhausted"),
        };
        match counter.compare_exchange_weak(observed, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(()),
            Err(current) => observed = current,
        }
    }
}

#[cfg(all(test, not(any(target_arch = "riscv32", target_arch = "riscv64"))))]
mod tests {
    use super::{
        poll_spinloop_tlb_shootdown_safe_point, request_deferred_tlb_shootdown,
        tlb_shootdown_ack_count,
    };
    use crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore;
    use crate::microkernel_contracts::hart_local::HartLocalInit;
    use crate::microkernel_contracts::kernel_global_lock::KernelGlobalLockSnapshot;
    use crate::smp::hart_local::{install_hart_local_after_rust_entry, take_deferred_ipi_bits};

    #[test]
    fn spinloop_safe_point_drains_tlb_shootdown_and_acknowledges() {
        let hal = RiscvHalCore::new();
        install_hart_local_after_rust_entry(
            &hal,
            HartLocalInit {
                hart_id: 3,
                boot_stack_start: 0x8000,
                boot_stack_top: 0x9000,
                trap_stack_top: 0x9000,
            },
        )
        .expect("hart-local install should succeed");

        let before = tlb_shootdown_ack_count(3).expect("hart id should be in range");
        request_deferred_tlb_shootdown(3).expect("deferred IPI signal should succeed");
        let outcome = poll_spinloop_tlb_shootdown_safe_point(
            3,
            5,
            KernelGlobalLockSnapshot {
                next_ticket: 6,
                serving_ticket: 4,
                owner_hart: 0,
            },
        )
        .expect("waiting hart should process TLB shootdown at spinloop");

        assert!(outcome.local_tlb_fence_required);
        assert_eq!(tlb_shootdown_ack_count(3), Some(before + 1));
        assert_eq!(take_deferred_ipi_bits(3), Ok(0));
    }
}
