use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore;
use crate::microkernel_contracts::deferred_ipi_safe_points::{
    build_deferred_ipi_poll_decision, validate_deferred_ipi_bits, validate_deferred_ipi_safe_point,
    DeferredIpiContractError, DeferredIpiPollDecision, DeferredIpiSafePointContext,
    DeferredIpiSafePointKind, DEFERRED_IPI_CROSS_HART_IPC, DEFERRED_IPI_EPOCH_OBSERVE,
    DEFERRED_IPI_RESCHEDULE, DEFERRED_IPI_SAFE_POINTS_SCHEMA_VERSION, DEFERRED_IPI_TLB_SHOOTDOWN,
};
use crate::microkernel_contracts::hart_local::{HartLocalError, HART_LOCAL_MAX_HARTS};
use crate::microkernel_contracts::kernel_global_lock::KernelGlobalLockSnapshot;
use crate::microkernel_contracts::riscv_fence::FenceISync;
use crate::microkernel_contracts::riscv_hal::RiscvHal;
use crate::smp::hart_local::{
    pending_deferred_ipi_bits, signal_deferred_ipi, take_deferred_ipi_bits,
};
use crate::smp::tlb_shootdown::acknowledge_tlb_shootdown;

static EPOCH_OBSERVE_COUNT: [AtomicUsize; HART_LOCAL_MAX_HARTS] =
    [const { AtomicUsize::new(0) }; HART_LOCAL_MAX_HARTS];
static RESCHEDULE_COUNT: [AtomicUsize; HART_LOCAL_MAX_HARTS] =
    [const { AtomicUsize::new(0) }; HART_LOCAL_MAX_HARTS];
static CROSS_HART_IPC_COUNT: [AtomicUsize; HART_LOCAL_MAX_HARTS] =
    [const { AtomicUsize::new(0) }; HART_LOCAL_MAX_HARTS];
const DEFERRED_IPI_EVIDENCE_HART_ID: usize = HART_LOCAL_MAX_HARTS - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferredIpiError {
    HartLocal(HartLocalError),
    Contract(DeferredIpiContractError),
    CounterHartOutOfRange { hart_id: usize, max_harts: usize },
}

impl From<HartLocalError> for DeferredIpiError {
    fn from(value: HartLocalError) -> Self {
        Self::HartLocal(value)
    }
}

impl From<DeferredIpiContractError> for DeferredIpiError {
    fn from(value: DeferredIpiContractError) -> Self {
        Self::Contract(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeferredIpiPollReport {
    pub decision: DeferredIpiPollDecision,
    pub claimed_bits: usize,
    pub pending_after_claim: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeferredIpiSafePointEvidence {
    pub schema_version: u32,
    pub spin_processed_bits: usize,
    pub spin_deferred_bits: usize,
    pub held_checkpoint_processed_bits: usize,
    pub final_pending_bits: usize,
    pub tlb_ack_count: usize,
    pub epoch_observe_count: usize,
    pub cross_hart_ipc_count: usize,
}

pub fn signal_deferred_ipi_for_hart(
    hart_id: usize,
    bits: usize,
) -> Result<usize, DeferredIpiError> {
    validate_deferred_ipi_bits(bits)?;
    Ok(signal_deferred_ipi(hart_id, bits)? | bits)
}

pub fn pending_ipi_bits(hart_id: usize) -> Result<usize, DeferredIpiError> {
    Ok(pending_deferred_ipi_bits(hart_id)?)
}

pub fn poll_deferred_ipi_safe_point(
    context: DeferredIpiSafePointContext,
) -> Result<DeferredIpiPollReport, DeferredIpiError> {
    validate_deferred_ipi_safe_point(context)?;

    let pending_bits = take_deferred_ipi_bits(context.hart_id)?;
    let decision = match build_deferred_ipi_poll_decision(context, pending_bits) {
        Ok(decision) => decision,
        Err(error) => {
            if pending_bits != 0 {
                restore_deferred_ipi_bits(context.hart_id, pending_bits)?;
            }
            return Err(error.into());
        }
    };

    if decision.remain_deferred_bits != 0 {
        restore_deferred_ipi_bits(context.hart_id, decision.remain_deferred_bits)?;
    }

    if decision.process_now_bits != 0 {
        process_deferred_ipi_bits(context.hart_id, decision.process_now_bits)?;
    }

    Ok(DeferredIpiPollReport {
        decision,
        claimed_bits: decision.process_now_bits,
        pending_after_claim: pending_ipi_bits(context.hart_id)?,
    })
}

fn restore_deferred_ipi_bits(hart_id: usize, bits: usize) -> Result<usize, DeferredIpiError> {
    // The hart-local primitive is a fetch_or with Release ordering, so restore
    // merges with concurrently delivered deferred IPI bits instead of replacing
    // them after the safe point's drain.
    Ok(signal_deferred_ipi(hart_id, bits)? | bits)
}

pub fn poll_kgl_acquire_spinloop_deferred_ipi(
    hart_id: usize,
    lock_snapshot: KernelGlobalLockSnapshot,
) -> Result<DeferredIpiPollReport, DeferredIpiError> {
    poll_deferred_ipi_safe_point(DeferredIpiSafePointContext {
        hart_id,
        kind: DeferredIpiSafePointKind::KglAcquireSpinLoop,
        kgl_snapshot: lock_snapshot,
    })
}

pub fn poll_kgl_held_checkpoint_deferred_ipi(
    hart_id: usize,
    lock_snapshot: KernelGlobalLockSnapshot,
) -> Result<DeferredIpiPollReport, DeferredIpiError> {
    poll_deferred_ipi_safe_point(DeferredIpiSafePointContext {
        hart_id,
        kind: DeferredIpiSafePointKind::KglHeldCheckpoint,
        kgl_snapshot: lock_snapshot,
    })
}

pub fn poll_return_to_thread_deferred_ipi(
    hart_id: usize,
    lock_snapshot: KernelGlobalLockSnapshot,
) -> Result<DeferredIpiPollReport, DeferredIpiError> {
    poll_deferred_ipi_safe_point(DeferredIpiSafePointContext {
        hart_id,
        kind: DeferredIpiSafePointKind::ReturnToThread,
        kgl_snapshot: lock_snapshot,
    })
}

pub fn poll_hart_idle_deferred_ipi(
    hart_id: usize,
    lock_snapshot: KernelGlobalLockSnapshot,
) -> Result<DeferredIpiPollReport, DeferredIpiError> {
    poll_deferred_ipi_safe_point(DeferredIpiSafePointContext {
        hart_id,
        kind: DeferredIpiSafePointKind::HartIdle,
        kgl_snapshot: lock_snapshot,
    })
}

pub fn run_deferred_ipi_safe_point_evidence(
) -> Result<DeferredIpiSafePointEvidence, DeferredIpiError> {
    reset_evidence_counters(DEFERRED_IPI_EVIDENCE_HART_ID)?;

    signal_deferred_ipi_for_hart(
        DEFERRED_IPI_EVIDENCE_HART_ID,
        DEFERRED_IPI_TLB_SHOOTDOWN | DEFERRED_IPI_CROSS_HART_IPC,
    )?;
    let spin = poll_kgl_acquire_spinloop_deferred_ipi(
        DEFERRED_IPI_EVIDENCE_HART_ID,
        KernelGlobalLockSnapshot {
            next_ticket: 2,
            serving_ticket: 0,
            owner_hart: 0,
        },
    )?;

    let after_spin = pending_ipi_bits(DEFERRED_IPI_EVIDENCE_HART_ID)?;
    let kgl_held = poll_kgl_held_checkpoint_deferred_ipi(
        DEFERRED_IPI_EVIDENCE_HART_ID,
        KernelGlobalLockSnapshot {
            next_ticket: 2,
            serving_ticket: DEFERRED_IPI_EVIDENCE_HART_ID,
            owner_hart: DEFERRED_IPI_EVIDENCE_HART_ID,
        },
    )?;

    Ok(DeferredIpiSafePointEvidence {
        schema_version: DEFERRED_IPI_SAFE_POINTS_SCHEMA_VERSION,
        spin_processed_bits: spin.claimed_bits,
        spin_deferred_bits: after_spin,
        held_checkpoint_processed_bits: kgl_held.claimed_bits,
        final_pending_bits: pending_ipi_bits(DEFERRED_IPI_EVIDENCE_HART_ID)?,
        tlb_ack_count: crate::smp::tlb_shootdown::tlb_shootdown_ack_count(
            DEFERRED_IPI_EVIDENCE_HART_ID,
        )
        .unwrap_or(0),
        epoch_observe_count: deferred_epoch_observe_count(DEFERRED_IPI_EVIDENCE_HART_ID)
            .unwrap_or(0),
        cross_hart_ipc_count: deferred_cross_hart_ipc_count(DEFERRED_IPI_EVIDENCE_HART_ID)
            .unwrap_or(0),
    })
}

#[must_use]
pub fn deferred_epoch_observe_count(hart_id: usize) -> Option<usize> {
    EPOCH_OBSERVE_COUNT
        .get(hart_id)
        .map(|counter| counter.load(Ordering::Acquire))
}

#[must_use]
pub fn deferred_reschedule_count(hart_id: usize) -> Option<usize> {
    RESCHEDULE_COUNT
        .get(hart_id)
        .map(|counter| counter.load(Ordering::Acquire))
}

#[must_use]
pub fn deferred_cross_hart_ipc_count(hart_id: usize) -> Option<usize> {
    CROSS_HART_IPC_COUNT
        .get(hart_id)
        .map(|counter| counter.load(Ordering::Acquire))
}

fn process_deferred_ipi_bits(hart_id: usize, bits: usize) -> Result<(), DeferredIpiError> {
    if bits & DEFERRED_IPI_TLB_SHOOTDOWN != 0 {
        let hal = RiscvHalCore::new();
        hal.sfence_vma_all(FenceISync);
        acknowledge_tlb_shootdown(hart_id).map_err(|_| {
            DeferredIpiError::CounterHartOutOfRange {
                hart_id,
                max_harts: HART_LOCAL_MAX_HARTS,
            }
        })?;
    }

    if bits & DEFERRED_IPI_EPOCH_OBSERVE != 0 {
        increment_counter(&EPOCH_OBSERVE_COUNT, hart_id)?;
    }
    if bits & DEFERRED_IPI_RESCHEDULE != 0 {
        increment_counter(&RESCHEDULE_COUNT, hart_id)?;
    }
    if bits & DEFERRED_IPI_CROSS_HART_IPC != 0 {
        increment_counter(&CROSS_HART_IPC_COUNT, hart_id)?;
    }

    Ok(())
}

fn reset_evidence_counters(hart_id: usize) -> Result<(), DeferredIpiError> {
    pending_ipi_bits(hart_id)?;
    EPOCH_OBSERVE_COUNT[hart_id].store(0, Ordering::Release);
    RESCHEDULE_COUNT[hart_id].store(0, Ordering::Release);
    CROSS_HART_IPC_COUNT[hart_id].store(0, Ordering::Release);
    let _ = take_deferred_ipi_bits(hart_id)?;
    Ok(())
}

fn increment_counter(
    counters: &[AtomicUsize; HART_LOCAL_MAX_HARTS],
    hart_id: usize,
) -> Result<(), DeferredIpiError> {
    let counter = counters
        .get(hart_id)
        .ok_or(DeferredIpiError::CounterHartOutOfRange {
            hart_id,
            max_harts: HART_LOCAL_MAX_HARTS,
        })?;
    let mut observed = counter.load(Ordering::Acquire);
    loop {
        let next = match observed.checked_add(1) {
            Some(next) => next,
            None => panic!("deferred IPI evidence counter exhausted"),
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
        deferred_cross_hart_ipc_count, pending_ipi_bits, poll_hart_idle_deferred_ipi,
        poll_kgl_acquire_spinloop_deferred_ipi, poll_kgl_held_checkpoint_deferred_ipi,
        poll_return_to_thread_deferred_ipi, restore_deferred_ipi_bits,
        run_deferred_ipi_safe_point_evidence, signal_deferred_ipi_for_hart, DeferredIpiError,
    };
    use crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore;
    use crate::microkernel_contracts::deferred_ipi_safe_points::{
        DeferredIpiContractError, DEFERRED_IPI_ALL_KNOWN_MASK, DEFERRED_IPI_CROSS_HART_IPC,
        DEFERRED_IPI_EPOCH_OBSERVE, DEFERRED_IPI_TLB_SHOOTDOWN,
    };
    use crate::microkernel_contracts::hart_local::HartLocalInit;
    use crate::microkernel_contracts::kernel_global_lock::KernelGlobalLockSnapshot;
    use crate::microkernel_contracts::kernel_global_lock::KERNEL_GLOBAL_LOCK_NO_OWNER;
    use crate::smp::hart_local::install_hart_local_after_rust_entry;

    #[test]
    fn spin_loop_claims_only_local_work_and_preserves_kgl_work() {
        install_hart(1);
        let _ = crate::smp::hart_local::take_deferred_ipi_bits(1);
        signal_deferred_ipi_for_hart(1, DEFERRED_IPI_TLB_SHOOTDOWN | DEFERRED_IPI_CROSS_HART_IPC)
            .expect("signal should accept known bits");

        let report = poll_kgl_acquire_spinloop_deferred_ipi(
            1,
            KernelGlobalLockSnapshot {
                next_ticket: 2,
                serving_ticket: 0,
                owner_hart: 0,
            },
        )
        .expect("spin loop safe point should poll");

        assert_eq!(report.claimed_bits, DEFERRED_IPI_TLB_SHOOTDOWN);
        assert_eq!(pending_ipi_bits(1), Ok(DEFERRED_IPI_CROSS_HART_IPC));
    }

    #[test]
    fn kgl_held_checkpoint_claims_remaining_global_work() {
        install_hart(1);
        let _ = crate::smp::hart_local::take_deferred_ipi_bits(1);
        let before = deferred_cross_hart_ipc_count(1).expect("hart id should be in range");
        signal_deferred_ipi_for_hart(1, DEFERRED_IPI_CROSS_HART_IPC)
            .expect("signal should accept known bits");

        let report = poll_kgl_held_checkpoint_deferred_ipi(
            1,
            KernelGlobalLockSnapshot {
                next_ticket: 2,
                serving_ticket: 1,
                owner_hart: 1,
            },
        )
        .expect("owner checkpoint should poll");

        assert_eq!(report.claimed_bits, DEFERRED_IPI_CROSS_HART_IPC);
        assert_eq!(pending_ipi_bits(1), Ok(0));
        assert_eq!(deferred_cross_hart_ipc_count(1), Some(before + 1));
    }

    #[test]
    fn return_to_thread_processes_local_work_and_keeps_global_work_deferred() {
        install_hart(1);
        let _ = crate::smp::hart_local::take_deferred_ipi_bits(1);
        signal_deferred_ipi_for_hart(1, DEFERRED_IPI_EPOCH_OBSERVE | DEFERRED_IPI_CROSS_HART_IPC)
            .expect("signal should accept known bits");

        let report = poll_return_to_thread_deferred_ipi(
            1,
            KernelGlobalLockSnapshot {
                next_ticket: 2,
                serving_ticket: 2,
                owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
            },
        )
        .expect("return safe point should poll outside KGL");

        assert_eq!(report.claimed_bits, DEFERRED_IPI_EPOCH_OBSERVE);
        assert_eq!(pending_ipi_bits(1), Ok(DEFERRED_IPI_CROSS_HART_IPC));
    }

    #[test]
    fn idle_safe_point_rejects_polling_while_current_hart_holds_kgl_without_losing_bits() {
        install_hart(1);
        let _ = crate::smp::hart_local::take_deferred_ipi_bits(1);
        signal_deferred_ipi_for_hart(1, DEFERRED_IPI_TLB_SHOOTDOWN)
            .expect("signal should accept known bits");

        let error = poll_hart_idle_deferred_ipi(
            1,
            KernelGlobalLockSnapshot {
                next_ticket: 2,
                serving_ticket: 1,
                owner_hart: 1,
            },
        )
        .expect_err("idle safe point must not run while current hart holds KGL");

        assert_eq!(
            error,
            DeferredIpiError::Contract(DeferredIpiContractError::ReturnOrIdleWhileKglHeld {
                hart_id: 1
            })
        );
        assert_eq!(pending_ipi_bits(1), Ok(DEFERRED_IPI_TLB_SHOOTDOWN));
    }

    #[test]
    fn unknown_pending_bits_are_restored_for_later_fail_stop_handling() {
        install_hart(1);
        let _ = crate::smp::hart_local::take_deferred_ipi_bits(1);
        crate::smp::hart_local::signal_deferred_ipi(1, !DEFERRED_IPI_ALL_KNOWN_MASK)
            .expect("hart-local primitive records pending machine state");

        let error = poll_return_to_thread_deferred_ipi(
            1,
            KernelGlobalLockSnapshot {
                next_ticket: 2,
                serving_ticket: 2,
                owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
            },
        )
        .expect_err("unknown pending bits must be rejected by the contract");

        assert_eq!(
            error,
            DeferredIpiError::Contract(DeferredIpiContractError::UnknownIpiBits {
                bits: !DEFERRED_IPI_ALL_KNOWN_MASK
            })
        );
        assert_eq!(pending_ipi_bits(1), Ok(!DEFERRED_IPI_ALL_KNOWN_MASK));
    }

    #[test]
    fn restore_merges_with_bits_delivered_after_safe_point_drain() {
        install_hart(1);
        let _ = crate::smp::hart_local::take_deferred_ipi_bits(1);
        crate::smp::hart_local::signal_deferred_ipi(1, DEFERRED_IPI_CROSS_HART_IPC)
            .expect("hart-local primitive records pending machine state");

        let drained = crate::smp::hart_local::take_deferred_ipi_bits(1)
            .expect("safe point drain should succeed");
        crate::smp::hart_local::signal_deferred_ipi(1, DEFERRED_IPI_EPOCH_OBSERVE)
            .expect("concurrent IPI delivery should be recorded");
        restore_deferred_ipi_bits(1, drained).expect("restore should merge pending bits");

        assert_eq!(
            pending_ipi_bits(1),
            Ok(DEFERRED_IPI_CROSS_HART_IPC | DEFERRED_IPI_EPOCH_OBSERVE)
        );
    }

    #[test]
    fn evidence_covers_spin_loop_and_kgl_checkpoint_rules() {
        install_hart(1);
        let evidence =
            run_deferred_ipi_safe_point_evidence().expect("evidence should be generated");

        assert_eq!(evidence.spin_processed_bits, DEFERRED_IPI_TLB_SHOOTDOWN);
        assert_eq!(evidence.spin_deferred_bits, DEFERRED_IPI_CROSS_HART_IPC);
        assert_eq!(
            evidence.held_checkpoint_processed_bits,
            DEFERRED_IPI_CROSS_HART_IPC
        );
        assert_eq!(evidence.final_pending_bits, 0);
        assert_eq!(evidence.cross_hart_ipc_count, 1);
    }

    fn install_hart(hart_id: usize) {
        let hal = RiscvHalCore::new();
        install_hart_local_after_rust_entry(
            &hal,
            HartLocalInit {
                hart_id,
                boot_stack_start: 0x8000,
                boot_stack_top: 0x9000,
                trap_stack_top: 0x9000,
            },
        )
        .expect("hart-local install should succeed");
    }
}
