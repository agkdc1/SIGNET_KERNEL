//! Signet QEMU `virt` boot entry crate.

#![cfg_attr(any(target_arch = "riscv32", target_arch = "riscv64"), no_std)]
#![cfg_attr(any(target_arch = "riscv32", target_arch = "riscv64"), no_main)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use core::panic::PanicInfo;

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use kernel::cap::global_epoch_saturation::GlobalEpochKernel;
#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use kernel::microkernel_contracts::hart_local::{HartLocalInit, HartLocalRecord};
#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use kernel::proof::sequential_proof_lift::validate_booted_sequential_proof_lift;
#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use kernel::smp::deferred_ipi::run_deferred_ipi_safe_point_evidence;
#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use kernel::smp::hart_local::install_hart_local_after_rust_entry;
#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use kernel::smp::kernel_global_lock::{
    acquire_kernel_global_lock_for_trap, kernel_global_lock_state,
};

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
fn main() {}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
const UART: *mut u8 = 0x1000_0000 as *mut u8;

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
unsafe extern "C" {
    static __supervisor_stack_start: u8;
    static __supervisor_stack_top: u8;
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
#[unsafe(no_mangle)]
pub extern "C" fn rust_boot_banner() {
    let hart_local = match install_primary_hart_local() {
        Some(record) => record,
        None => {
            write_bytes(b"L8|E001|FAIL|hart-local-install\n");
            write_bytes(b"HALT\n");
            return;
        }
    };
    write_bytes(b"BOOT OK\n");

    let epoch = GlobalEpochKernel::<32>::new().current_epoch();
    write_bytes(b"EPOCH: ");
    write_u64_decimal(epoch);
    write_bytes(b"\n");

    write_bytes(b"IPC: READY\n");
    write_sequential_proof_lift_evidence(&hart_local);
    write_deferred_ipi_evidence();
    write_bytes(b"HALT\n");
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
fn install_primary_hart_local() -> Option<HartLocalRecord> {
    let stack_start = core::ptr::addr_of!(__supervisor_stack_start) as usize;
    let stack_top = core::ptr::addr_of!(__supervisor_stack_top) as usize;
    let hal = kernel::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore::new();
    install_hart_local_after_rust_entry(
        &hal,
        HartLocalInit {
            hart_id: 0,
            boot_stack_start: stack_start,
            boot_stack_top: stack_top,
            trap_stack_top: stack_top,
        },
    )
    .ok()
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
fn write_sequential_proof_lift_evidence(hart_local: &HartLocalRecord) {
    let guard = match acquire_kernel_global_lock_for_trap(hart_local.hart_id) {
        Ok(guard) => guard,
        Err(_) => {
            write_bytes(b"L8|E002|FAIL|kgl-acquire\n");
            return;
        }
    };
    let kgl_state = kernel_global_lock_state();
    let evidence = validate_booted_sequential_proof_lift(
        hart_local.hart_id,
        hart_local.hart_id,
        hart_local.supervisor_scratch_value != 0,
        hart_local.trap_stack_top != 0,
        guard.ticket(),
        kgl_state.serving_ticket,
        kgl_state.owner_hart,
    );
    if evidence.passed() {
        write_bytes(b"L8|0001|PASS|sequential-proof-lift|hart=");
    } else {
        write_bytes(b"L8|E003|FAIL|sequential-proof-lift|hart=");
    }
    write_u64_decimal(evidence.hart_id as u64);
    write_bytes(b"|kgl=");
    write_bool(evidence.kgl_held_by_current_hart);
    write_bytes(b"|hart_local=");
    write_bool(evidence.hart_local_state_valid);
    write_bytes(b"|static=");
    write_bool(evidence.static_obligations_valid);
    write_bytes(b"|trap=");
    write_bool(evidence.trap_entry_obligation_live);
    write_bytes(b"|sched=");
    write_bool(evidence.scheduler_entry_obligation_live);
    write_bytes(b"|ipc=");
    write_bool(evidence.ipc_fastpath_preservation_live);
    write_bytes(b"\n");
    drop(guard);
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
fn write_deferred_ipi_evidence() {
    match run_deferred_ipi_safe_point_evidence() {
        Ok(evidence) => {
            write_bytes(b"DEFERRED_IPI: PASS schema=");
            write_u64_decimal(evidence.schema_version as u64);
            write_bytes(b" spin=");
            write_u64_decimal(evidence.spin_processed_bits as u64);
            write_bytes(b" deferred=");
            write_u64_decimal(evidence.spin_deferred_bits as u64);
            write_bytes(b" held=");
            write_u64_decimal(evidence.held_checkpoint_processed_bits as u64);
            write_bytes(b" final=");
            write_u64_decimal(evidence.final_pending_bits as u64);
            write_bytes(b" tlb_ack=");
            write_u64_decimal(evidence.tlb_ack_count as u64);
            write_bytes(b" cross_ipc=");
            write_u64_decimal(evidence.cross_hart_ipc_count as u64);
            write_bytes(b"\n");
        }
        Err(_) => {
            write_bytes(b"DEFERRED_IPI: FAIL\n");
        }
    }
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
fn write_bytes(bytes: &[u8]) {
    for &byte in bytes {
        // Early boot runs before any higher-level serial abstraction exists.
        unsafe {
            core::ptr::write_volatile(UART, byte);
        }
    }
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
fn write_bool(value: bool) {
    if value {
        write_bytes(b"1");
    } else {
        write_bytes(b"0");
    }
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
fn write_u64_decimal(mut value: u64) {
    if value == 0 {
        write_bytes(b"0");
        return;
    }

    let mut digits = [0_u8; 20];
    let mut len = 0;
    while value != 0 {
        digits[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }

    while len != 0 {
        len -= 1;
        write_bytes(&digits[len..len + 1]);
    }
}
