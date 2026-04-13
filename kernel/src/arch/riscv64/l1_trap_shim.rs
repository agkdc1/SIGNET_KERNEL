#![cfg_attr(any(target_arch = "riscv32", target_arch = "riscv64"), no_std)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![cfg_attr(test, allow(clippy::expect_used))]

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate std;

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use core::arch::global_asm;

use crate::arch::riscv64::risc_v_hal_csr_interface::RiscvCsrHal;
use crate::microkernel_contracts::csr::{Mscratch, Mtvec, Sscratch};
use crate::microkernel_contracts::hart_local::HART_LOCAL_RECORD_MAGIC;
use crate::microkernel_contracts::trap::{
    decode_machine_trap, DecodedMachineTrap, MachineTrapFrame, MachineTrapSnapshot,
};
use crate::microkernel_contracts::trap_kgl_integration::{
    validate_trap_kgl_handoff, TrapKglFrameContext, TrapKglHartLocalSnapshot,
    TRAP_KGL_FLAG_FAIL_STOP, TRAP_KGL_FLAG_HART_LOCAL_CONTEXT_PRESENT, TRAP_KGL_FLAG_KGL_ACQUIRED,
    TRAP_KGL_FLAG_KGL_RELEASED,
};
use crate::smp::hart_local::current_hart_local_from_scratch_value;
use crate::smp::kernel_global_lock::acquire_kernel_global_lock_for_trap;
use crate::trap::rust_trap_dispatch::{dispatch_machine_trap, TrapDispatchPolicy};

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
global_asm!(include_str!("../../trap/trap_entry.S"));

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
extern "C" {
    fn machine_trap_entry();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapVectorMode {
    Direct = 0,
}

impl TrapVectorMode {
    #[must_use]
    pub const fn bits(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapVectorBinding {
    pub base_address: usize,
    pub mtvec_value: usize,
    pub trap_stack_top: usize,
    pub mode: TrapVectorMode,
}

#[must_use]
pub fn machine_trap_vector_address() -> usize {
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    {
        machine_trap_entry as *const () as usize
    }

    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
    {
        host_machine_trap_entry_stub as *const () as usize
    }
}

pub fn install_machine_trap_vector(hal: &RiscvCsrHal, trap_stack_top: usize) -> TrapVectorBinding {
    let base_address = machine_trap_vector_address();
    let mode = TrapVectorMode::Direct;
    let mtvec_value = base_address | mode.bits();

    hal.write_csr::<Mscratch>(trap_stack_top);
    hal.write_csr::<Sscratch>(trap_stack_top);
    hal.write_csr::<Mtvec>(mtvec_value);

    TrapVectorBinding {
        base_address,
        mtvec_value,
        trap_stack_top,
        mode,
    }
}

#[must_use]
pub fn decode_saved_machine_trap(frame: &MachineTrapFrame) -> DecodedMachineTrap {
    decode_machine_trap(MachineTrapSnapshot::from(frame))
}

#[allow(clippy::ref_as_ptr)]
#[no_mangle]
pub extern "C" fn machine_trap_rust_entry(frame: &mut MachineTrapFrame) -> usize {
    let scratch_value = frame.trap_context;
    let Ok(hart_local) = current_hart_local_from_scratch_value(scratch_value) else {
        frame.trap_flags |= TRAP_KGL_FLAG_FAIL_STOP;
        return crate::microkernel_contracts::trap::MachineTrapDisposition::Park.bits();
    };
    frame.trap_flags |= TRAP_KGL_FLAG_HART_LOCAL_CONTEXT_PRESENT;

    let Ok(guard) = acquire_kernel_global_lock_for_trap(hart_local.hart_id) else {
        frame.trap_flags |= TRAP_KGL_FLAG_FAIL_STOP;
        return crate::microkernel_contracts::trap::MachineTrapDisposition::Park.bits();
    };

    let frame_address = frame as *const MachineTrapFrame as usize;
    let handoff = validate_trap_kgl_handoff(
        TrapKglFrameContext {
            frame_address,
            saved_scratch_value: scratch_value,
            saved_flags: frame.trap_flags,
        },
        TrapKglHartLocalSnapshot {
            magic: hart_local.magic,
            hart_id: hart_local.hart_id,
            trap_stack_top: hart_local.trap_stack_top,
            supervisor_scratch_value: hart_local.supervisor_scratch_value,
        },
        HART_LOCAL_RECORD_MAGIC,
        guard.ticket(),
    );
    if handoff.is_err() {
        frame.trap_flags |= TRAP_KGL_FLAG_FAIL_STOP;
        return crate::microkernel_contracts::trap::MachineTrapDisposition::Park.bits();
    }

    frame.trap_flags |= TRAP_KGL_FLAG_KGL_ACQUIRED;
    let disposition = dispatch_machine_trap(frame, &TrapDispatchPolicy::bring_up())
        .diagnostics()
        .disposition_bits;
    drop(guard);
    frame.trap_flags |= TRAP_KGL_FLAG_KGL_RELEASED;
    disposition
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern "C" fn host_machine_trap_entry_stub() {}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, size_of};

    use super::{
        decode_saved_machine_trap, install_machine_trap_vector, machine_trap_rust_entry,
        machine_trap_vector_address, TrapVectorMode,
    };
    use crate::arch::riscv64::risc_v_hal_csr_interface::RiscvCsrHal;
    use crate::microkernel_contracts::csr::{Mscratch, Mtvec, Sscratch};
    use crate::microkernel_contracts::trap::{
        MachineException, MachineTrapCause, MachineTrapFrame, MachineTrapPhase,
        MACHINE_TRAP_FRAME_MCAUSE_OFFSET, MACHINE_TRAP_FRAME_MEPC_OFFSET,
        MACHINE_TRAP_FRAME_MSCRATCH_OFFSET, MACHINE_TRAP_FRAME_MSTATUS_OFFSET,
        MACHINE_TRAP_FRAME_MTVAL_OFFSET,
    };

    #[test]
    fn installs_direct_vector_and_scratch_pointer() {
        let hal = RiscvCsrHal::new();
        let trap_stack_top = 0x8_0000usize;
        let binding = install_machine_trap_vector(&hal, trap_stack_top);

        assert_eq!(binding.mode, TrapVectorMode::Direct);
        assert_eq!(binding.base_address, machine_trap_vector_address());
        assert_eq!(hal.read_csr::<Mscratch>(), trap_stack_top);
        assert_eq!(hal.read_csr::<Sscratch>(), trap_stack_top);
        assert_eq!(hal.read_csr::<Mtvec>(), binding.mtvec_value);
    }

    #[test]
    fn decodes_saved_exception_frame() {
        let frame = MachineTrapFrame {
            mepc: 0x1000,
            mcause: 2,
            mtval: 0xfeed_face,
            mstatus: 3,
            ..MachineTrapFrame::default()
        };
        let decoded = decode_saved_machine_trap(&frame);

        assert_eq!(decoded.phase, MachineTrapPhase::Exception);
        assert_eq!(
            decoded.cause,
            MachineTrapCause::Exception(MachineException::IllegalInstruction)
        );
        assert_eq!(decoded.snapshot.program_counter, 0x1000);
    }

    #[test]
    fn rust_entry_fails_closed_without_hart_local_context() {
        let mut frame = MachineTrapFrame {
            mcause: 2,
            ..MachineTrapFrame::default()
        };

        assert_eq!(
            machine_trap_rust_entry(&mut frame),
            crate::microkernel_contracts::trap::MachineTrapDisposition::Park.bits()
        );
    }

    #[test]
    fn rust_entry_dispatches_only_after_hart_local_kgl_context() {
        let hal = crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore::new();
        let hart_local = crate::smp::hart_local::install_hart_local_after_rust_entry(
            &hal,
            crate::microkernel_contracts::hart_local::HartLocalInit {
                hart_id: 4,
                boot_stack_start: 0x10_0000,
                boot_stack_top: 0x11_0000,
                trap_stack_top: 0x11_0000,
            },
        )
        .expect("hart-local install should succeed");
        let mut frame = MachineTrapFrame {
            mepc: 0x1000,
            mcause: 8,
            a7: 2,
            trap_context: hart_local.supervisor_scratch_value,
            ..MachineTrapFrame::default()
        };

        assert_eq!(
            machine_trap_rust_entry(&mut frame),
            crate::microkernel_contracts::trap::MachineTrapDisposition::Resume.bits()
        );
        assert_eq!(frame.mepc, 0x1004);
        assert_ne!(
            frame.trap_flags
                & crate::microkernel_contracts::trap_kgl_integration::TRAP_KGL_FLAG_KGL_ACQUIRED,
            0
        );
        assert_ne!(
            frame.trap_flags
                & crate::microkernel_contracts::trap_kgl_integration::TRAP_KGL_FLAG_KGL_RELEASED,
            0
        );
    }

    #[test]
    fn frame_offsets_match_assembly_contract() {
        assert_eq!(
            MACHINE_TRAP_FRAME_MSTATUS_OFFSET,
            31 * core::mem::size_of::<usize>()
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_MEPC_OFFSET,
            32 * core::mem::size_of::<usize>()
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_MCAUSE_OFFSET,
            33 * core::mem::size_of::<usize>()
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_MTVAL_OFFSET,
            34 * core::mem::size_of::<usize>()
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_MSCRATCH_OFFSET,
            35 * core::mem::size_of::<usize>()
        );
    }

    #[test]
    fn frame_alignment_matches_trap_stack_contract() {
        assert_eq!(align_of::<MachineTrapFrame>(), 16);
        assert_eq!(
            size_of::<MachineTrapFrame>() % align_of::<MachineTrapFrame>(),
            0
        );
    }
}
