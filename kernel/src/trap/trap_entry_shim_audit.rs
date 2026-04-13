#![cfg_attr(any(target_arch = "riscv32", target_arch = "riscv64"), no_std)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate std;

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use core::arch::global_asm;

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
#[path = "audit.rs"]
pub mod audit;

use crate::arch::riscv64::risc_v_hal_csr_interface::RiscvCsrHal;
use crate::microkernel_contracts::csr::{Mscratch, Mtvec};
use crate::microkernel_contracts::trap::{
    decode_machine_trap, encode_machine_trap_entry, machine_trap_entry_from_frame,
    DecodedMachineTrap, MachineTrapDisposition, MachineTrapEntry, MachineTrapEntryMode,
    MachineTrapFrame, MachineTrapSnapshot,
};

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
global_asm!(include_str!("trap_entry.S"));

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
unsafe extern "C" {
    fn machine_trap_direct_entry();
    fn machine_trap_vectored_entry();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapVectorMode {
    Direct = 0,
    Vectored = 1,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditedTrapState {
    pub decoded: DecodedMachineTrap,
    pub entry: MachineTrapEntry,
}

#[must_use]
pub fn machine_trap_vector_address(mode: TrapVectorMode) -> usize {
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    {
        match mode {
            TrapVectorMode::Direct => machine_trap_direct_entry as *const () as usize,
            TrapVectorMode::Vectored => machine_trap_vectored_entry as *const () as usize,
        }
    }

    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
    {
        match mode {
            TrapVectorMode::Direct => host_machine_trap_direct_stub as *const () as usize,
            TrapVectorMode::Vectored => host_machine_trap_vectored_stub as *const () as usize,
        }
    }
}

pub fn install_machine_trap_vector(
    hal: &RiscvCsrHal,
    trap_stack_top: usize,
    mode: TrapVectorMode,
) -> TrapVectorBinding {
    let base_address = machine_trap_vector_address(mode);
    let mtvec_value = base_address | mode.bits();

    hal.write_csr::<Mscratch>(trap_stack_top);
    hal.write_csr::<Mtvec>(mtvec_value);

    TrapVectorBinding {
        base_address,
        mtvec_value,
        trap_stack_top,
        mode,
    }
}

#[must_use]
pub fn audited_trap_state(frame: &MachineTrapFrame) -> AuditedTrapState {
    let decoded = decode_machine_trap(MachineTrapSnapshot::from(frame));
    AuditedTrapState {
        decoded,
        entry: machine_trap_entry_from_frame(frame),
    }
}

#[must_use]
pub fn machine_trap_entry_tag(mode: TrapVectorMode, vector_slot: usize) -> usize {
    let entry_mode = match mode {
        TrapVectorMode::Direct => MachineTrapEntryMode::Direct,
        TrapVectorMode::Vectored => MachineTrapEntryMode::Vectored,
    };
    encode_machine_trap_entry(MachineTrapEntry {
        mode: entry_mode,
        vector_slot,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn machine_trap_rust_entry(frame: &mut MachineTrapFrame) -> usize {
    let trap_state = audited_trap_state(frame);
    frame.trap_entry = encode_machine_trap_entry(trap_state.entry);
    frame.trap_vector_slot = trap_state.entry.vector_slot;
    MachineTrapDisposition::Park.bits()
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern "C" fn host_machine_trap_direct_stub() {}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern "C" fn host_machine_trap_vectored_stub() {}

#[cfg(test)]
mod tests {
    use super::{
        audited_trap_state, install_machine_trap_vector, machine_trap_entry_tag,
        machine_trap_rust_entry, machine_trap_vector_address, TrapVectorMode,
    };
    use crate::arch::riscv64::risc_v_hal_csr_interface::RiscvCsrHal;
    use crate::microkernel_contracts::csr::{Mscratch, Mtvec};
    use crate::microkernel_contracts::trap::{
        decode_machine_trap_entry, MachineException, MachineTrapCause, MachineTrapDisposition,
        MachineTrapEntryMode, MachineTrapFrame, MachineTrapPhase,
    };

    #[test]
    fn installs_direct_vector_and_scratch_pointer() {
        let hal = RiscvCsrHal::new();
        let trap_stack_top = 0x8_0000usize;
        let binding = install_machine_trap_vector(&hal, trap_stack_top, TrapVectorMode::Direct);

        assert_eq!(binding.mode, TrapVectorMode::Direct);
        assert_eq!(
            binding.base_address,
            machine_trap_vector_address(TrapVectorMode::Direct)
        );
        assert_eq!(hal.read_csr::<Mscratch>(), trap_stack_top);
        assert_eq!(hal.read_csr::<Mtvec>(), binding.mtvec_value);
    }

    #[test]
    fn installs_vectored_vector_base() {
        let hal = RiscvCsrHal::new();
        let binding = install_machine_trap_vector(&hal, 0x9_0000, TrapVectorMode::Vectored);

        assert_eq!(binding.mode, TrapVectorMode::Vectored);
        assert_eq!(
            binding.base_address,
            machine_trap_vector_address(TrapVectorMode::Vectored)
        );
        assert_eq!(binding.mtvec_value & 1, 1);
    }

    #[test]
    fn audited_state_decodes_entry_provenance() {
        let frame = MachineTrapFrame {
            mepc: 0x1000,
            mcause: 2,
            mtval: 0xfeed_face,
            mstatus: 3,
            trap_entry: machine_trap_entry_tag(TrapVectorMode::Vectored, 7),
            trap_vector_slot: 7,
            ..MachineTrapFrame::default()
        };
        let state = audited_trap_state(&frame);

        assert_eq!(state.decoded.phase, MachineTrapPhase::Exception);
        assert_eq!(
            state.decoded.cause,
            MachineTrapCause::Exception(MachineException::IllegalInstruction)
        );
        assert_eq!(state.entry.mode, MachineTrapEntryMode::Vectored);
        assert_eq!(state.entry.vector_slot, 7);
    }

    #[test]
    fn rust_entry_returns_park_disposition() {
        let mut frame = MachineTrapFrame {
            mcause: 2,
            trap_entry: machine_trap_entry_tag(TrapVectorMode::Direct, 0),
            ..MachineTrapFrame::default()
        };

        assert_eq!(
            machine_trap_rust_entry(&mut frame),
            MachineTrapDisposition::Park.bits()
        );
        assert_eq!(
            decode_machine_trap_entry(frame.trap_entry).mode,
            MachineTrapEntryMode::Direct
        );
    }
}
