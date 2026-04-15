#![cfg_attr(any(target_arch = "riscv32", target_arch = "riscv64"), no_std)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![cfg_attr(test, allow(clippy::manual_let_else))]

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate std;

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use core::arch::global_asm;
use core::mem::size_of;

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore;
use crate::microkernel_contracts::boot::{
    BootAsmHandoff, BootFailureAction, BootFailureCode, BootFailureRecord, BootImageLayout,
    BootMilestone, BootMilestoneTrace, BootRegionKind, BootSuccessHandoff, BootTrapVectorMode,
    LinkerRegion, BOOT_ASM_HANDOFF_SIZE, BOOT_STACK_ALIGNMENT_BYTES, BOOT_TEXT_ALIGNMENT_BYTES,
};
#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use crate::microkernel_contracts::boot::{
    BOOT_ASM_HANDOFF_BOOT_HART_ID_OFFSET, BOOT_ASM_HANDOFF_BSS_END_OFFSET,
    BOOT_ASM_HANDOFF_BSS_START_OFFSET, BOOT_ASM_HANDOFF_DATA_END_OFFSET,
    BOOT_ASM_HANDOFF_DATA_START_OFFSET, BOOT_ASM_HANDOFF_MIE_OFFSET,
    BOOT_ASM_HANDOFF_MSCRATCH_OFFSET, BOOT_ASM_HANDOFF_MSTATUS_OFFSET,
    BOOT_ASM_HANDOFF_MTVEC_OFFSET, BOOT_ASM_HANDOFF_OBSERVED_HART_ID_OFFSET,
    BOOT_ASM_HANDOFF_RODATA_END_OFFSET, BOOT_ASM_HANDOFF_RODATA_START_OFFSET,
    BOOT_ASM_HANDOFF_RUST_ENTRY_OFFSET, BOOT_ASM_HANDOFF_SATP_OFFSET,
    BOOT_ASM_HANDOFF_STACK_END_OFFSET, BOOT_ASM_HANDOFF_STACK_POINTER_OFFSET,
    BOOT_ASM_HANDOFF_STACK_START_OFFSET, BOOT_ASM_HANDOFF_TEXT_END_OFFSET,
    BOOT_ASM_HANDOFF_TEXT_START_OFFSET, BOOT_ASM_HANDOFF_TRAP_VECTOR_OFFSET,
};
#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
use crate::microkernel_contracts::riscv_hal::RiscvHal;

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
global_asm!(include_str!("boot_entry.S"));

pub const BOOT_ENTRY_ASSEMBLY: &str = include_str!("boot_entry.S");
pub const BOOT_LINKER_SCRIPT: &str = include_str!("../linker/boot.ld");
pub const BOOT_PRIMARY_HART_ID: usize = 0;

#[must_use]
pub const fn boot_entry_source() -> &'static str {
    BOOT_ENTRY_ASSEMBLY
}

#[must_use]
pub const fn boot_linker_script() -> &'static str {
    BOOT_LINKER_SCRIPT
}

fn failure(code: BootFailureCode, milestone: BootMilestone) -> BootFailureRecord {
    BootFailureRecord {
        code,
        action: BootFailureAction::Park,
        milestone,
    }
}

fn record_milestone(
    trace: &mut BootMilestoneTrace,
    milestone: BootMilestone,
) -> Result<(), BootFailureRecord> {
    trace
        .push(milestone)
        .map_err(|code| failure(code, milestone))
}

fn validate_region(
    region: LinkerRegion,
    kind: BootRegionKind,
    required_alignment: usize,
) -> Result<(), BootFailureCode> {
    if region.is_empty() {
        return Err(BootFailureCode::EmptyRegion { region: kind });
    }
    if !region.is_aligned(required_alignment) {
        return Err(BootFailureCode::RegionAlignmentViolation {
            region: kind,
            required_alignment,
        });
    }
    Ok(())
}

fn validate_region_order(
    earlier: LinkerRegion,
    earlier_kind: BootRegionKind,
    later: LinkerRegion,
    later_kind: BootRegionKind,
) -> Result<(), BootFailureCode> {
    if earlier.end > later.start {
        return Err(BootFailureCode::RegionOrderViolation {
            earlier: earlier_kind,
            later: later_kind,
        });
    }
    Ok(())
}

/// Validates the linker-defined boot image layout before the Rust handoff.
///
/// # Errors
///
/// Returns a classified boot failure record when any linker region, ordering,
/// or trusted entry-point invariant is violated.
pub fn validate_linker_layout(layout: &BootImageLayout) -> Result<(), BootFailureRecord> {
    validate_region(layout.text, BootRegionKind::Text, BOOT_TEXT_ALIGNMENT_BYTES)
        .map_err(|code| failure(code, BootMilestone::LinkerLayoutValidated))?;
    validate_region(layout.rodata, BootRegionKind::Rodata, size_of::<usize>())
        .map_err(|code| failure(code, BootMilestone::LinkerLayoutValidated))?;
    validate_region(layout.data, BootRegionKind::Data, size_of::<usize>())
        .map_err(|code| failure(code, BootMilestone::LinkerLayoutValidated))?;
    validate_region(layout.bss, BootRegionKind::Bss, size_of::<usize>())
        .map_err(|code| failure(code, BootMilestone::LinkerLayoutValidated))?;
    validate_region(
        layout.stack,
        BootRegionKind::Stack,
        BOOT_STACK_ALIGNMENT_BYTES,
    )
    .map_err(|code| failure(code, BootMilestone::LinkerLayoutValidated))?;

    validate_region_order(
        layout.text,
        BootRegionKind::Text,
        layout.rodata,
        BootRegionKind::Rodata,
    )
    .map_err(|code| failure(code, BootMilestone::LinkerLayoutValidated))?;
    validate_region_order(
        layout.rodata,
        BootRegionKind::Rodata,
        layout.data,
        BootRegionKind::Data,
    )
    .map_err(|code| failure(code, BootMilestone::LinkerLayoutValidated))?;
    validate_region_order(
        layout.data,
        BootRegionKind::Data,
        layout.bss,
        BootRegionKind::Bss,
    )
    .map_err(|code| failure(code, BootMilestone::LinkerLayoutValidated))?;
    validate_region_order(
        layout.bss,
        BootRegionKind::Bss,
        layout.stack,
        BootRegionKind::Stack,
    )
    .map_err(|code| failure(code, BootMilestone::LinkerLayoutValidated))?;

    if !layout.text.contains(layout.trap_vector) {
        return Err(failure(
            BootFailureCode::TrapVectorOutsideBootText {
                trap_vector: layout.trap_vector,
                text_start: layout.text.start,
                text_end: layout.text.end,
            },
            BootMilestone::LinkerLayoutValidated,
        ));
    }
    if !layout.text.contains(layout.rust_entry) {
        return Err(failure(
            BootFailureCode::RustEntryOutsideBootText {
                rust_entry: layout.rust_entry,
                text_start: layout.text.start,
                text_end: layout.text.end,
            },
            BootMilestone::LinkerLayoutValidated,
        ));
    }

    Ok(())
}

fn validate_stack_pointer(
    handoff: &BootAsmHandoff,
    trace: &mut BootMilestoneTrace,
) -> Result<(), BootFailureRecord> {
    if !handoff
        .stack_pointer
        .is_multiple_of(BOOT_STACK_ALIGNMENT_BYTES)
    {
        return Err(failure(
            BootFailureCode::StackPointerMisaligned {
                required_alignment: BOOT_STACK_ALIGNMENT_BYTES,
                stack_pointer: handoff.stack_pointer,
            },
            BootMilestone::StackInstalled,
        ));
    }

    let stack_pointer_end = handoff.stack_pointer.saturating_add(BOOT_ASM_HANDOFF_SIZE);
    if handoff.stack_pointer < handoff.stack_start || stack_pointer_end > handoff.stack_end {
        return Err(failure(
            BootFailureCode::StackPointerOutsideBootStack {
                stack_pointer: handoff.stack_pointer,
                stack_start: handoff.stack_start,
                stack_end: handoff.stack_end,
            },
            BootMilestone::StackInstalled,
        ));
    }

    record_milestone(trace, BootMilestone::StackInstalled)
}

fn validate_hart_gate(
    handoff: &BootAsmHandoff,
    trace: &mut BootMilestoneTrace,
) -> Result<(), BootFailureRecord> {
    if handoff.observed_hart_id != handoff.boot_hart_id {
        return Err(failure(
            BootFailureCode::NonPrimaryHartEnteredRust {
                expected_boot_hart: handoff.boot_hart_id,
                observed_hart: handoff.observed_hart_id,
            },
            BootMilestone::PrimaryHartSelected,
        ));
    }

    record_milestone(trace, BootMilestone::PrimaryHartSelected)
}

fn validate_trap_vector(
    handoff: &BootAsmHandoff,
    trace: &mut BootMilestoneTrace,
) -> Result<(), BootFailureRecord> {
    let expected_mtvec = handoff.trap_vector | BootTrapVectorMode::Direct.bits();
    if handoff.mtvec != expected_mtvec {
        return Err(failure(
            BootFailureCode::TrapVectorStateMismatch {
                expected_mtvec,
                observed_mtvec: handoff.mtvec,
            },
            BootMilestone::TrapVectorInstalled,
        ));
    }

    record_milestone(trace, BootMilestone::TrapVectorInstalled)
}

fn validate_machine_state(
    handoff: &BootAsmHandoff,
    trace: &mut BootMilestoneTrace,
) -> Result<(), BootFailureRecord> {
    let machine_state = handoff.machine_state();
    if machine_state.machine_interrupts_enabled() {
        return Err(failure(
            BootFailureCode::MachineInterruptsEnabled {
                mstatus: machine_state.mstatus,
            },
            BootMilestone::MachineStateInitialized,
        ));
    }
    if machine_state.mie != 0 {
        return Err(failure(
            BootFailureCode::MachineInterruptMaskNonZero {
                mie: machine_state.mie,
            },
            BootMilestone::MachineStateInitialized,
        ));
    }
    if machine_state.satp != 0 {
        return Err(failure(
            BootFailureCode::AddressTranslationActive {
                satp: machine_state.satp,
            },
            BootMilestone::MachineStateInitialized,
        ));
    }
    if machine_state.mscratch != handoff.stack_end {
        return Err(failure(
            BootFailureCode::ScratchRegisterMismatch {
                expected_mscratch: handoff.stack_end,
                observed_mscratch: machine_state.mscratch,
            },
            BootMilestone::MachineStateInitialized,
        ));
    }

    record_milestone(trace, BootMilestone::MachineStateInitialized)
}

/// Resolves the audited assembly handoff into the validated Rust boot contract.
///
/// # Errors
///
/// Returns a classified boot failure record when any trusted handoff invariant
/// is violated before Rust takes control.
pub fn resolve_boot_handoff(
    handoff: &BootAsmHandoff,
) -> Result<BootSuccessHandoff, BootFailureRecord> {
    let layout = handoff.image_layout();
    let machine_state = handoff.machine_state();
    let mut trace = BootMilestoneTrace::new();

    validate_linker_layout(&layout)?;
    record_milestone(&mut trace, BootMilestone::LinkerLayoutValidated)?;
    validate_stack_pointer(handoff, &mut trace)?;
    validate_hart_gate(handoff, &mut trace)?;
    validate_trap_vector(handoff, &mut trace)?;
    validate_machine_state(handoff, &mut trace)?;
    record_milestone(&mut trace, BootMilestone::TransferToRust)?;

    Ok(BootSuccessHandoff {
        boot_hart_id: handoff.boot_hart_id,
        first_rust_instruction: handoff.rust_entry,
        initial_stack_pointer: handoff.stack_pointer,
        machine_state,
        milestones: trace,
    })
}

#[must_use]
pub fn sample_boot_handoff() -> BootAsmHandoff {
    BootAsmHandoff {
        text_start: 0x8020_0000,
        text_end: 0x8020_1000,
        rodata_start: 0x8020_1000,
        rodata_end: 0x8020_1800,
        data_start: 0x8020_1800,
        data_end: 0x8020_1c00,
        bss_start: 0x8020_1c00,
        bss_end: 0x8020_2000,
        stack_start: 0x8020_2000,
        stack_end: 0x8020_3000,
        trap_vector: 0x8020_0040,
        rust_entry: 0x8020_0080,
        stack_pointer: 0x8020_2f60,
        boot_hart_id: BOOT_PRIMARY_HART_ID,
        observed_hart_id: BOOT_PRIMARY_HART_ID,
        mstatus: 0,
        mie: 0,
        mtvec: 0x8020_0040,
        mscratch: 0x8020_3000,
        satp: 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn boot_rust_entry(handoff: &BootAsmHandoff) -> ! {
    match resolve_boot_handoff(handoff) {
        Ok(success) => boot_first_rust_instruction(&success),
        Err(failure_record) => boot_boundary_failure(&failure_record),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn boot_first_rust_instruction(_success: &BootSuccessHandoff) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn boot_boundary_failure(_failure: &BootFailureRecord) -> ! {
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    {
        let hal = RiscvHalCore::new();
        loop {
            hal.wfi();
        }
    }

    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        resolve_boot_handoff, sample_boot_handoff, validate_linker_layout, BOOT_ENTRY_ASSEMBLY,
        BOOT_LINKER_SCRIPT,
    };
    use crate::microkernel_contracts::boot::{
        BootFailureCode, BootMilestone, BOOT_ASM_HANDOFF_SIZE,
    };

    #[test]
    fn linker_layout_accepts_canonical_boot_image() {
        let handoff = sample_boot_handoff();
        assert!(validate_linker_layout(&handoff.image_layout()).is_ok());
    }

    #[test]
    fn full_boot_handoff_returns_canonical_milestones() {
        let handoff = sample_boot_handoff();
        let success = match resolve_boot_handoff(&handoff) {
            Ok(success) => success,
            Err(error) => panic!("sample boot handoff should validate: {error:?}"),
        };

        assert_eq!(success.first_rust_instruction, handoff.rust_entry);
        assert_eq!(success.initial_stack_pointer, handoff.stack_pointer);
        assert_eq!(
            success.milestones.as_slice(),
            &[
                BootMilestone::LinkerLayoutValidated,
                BootMilestone::StackInstalled,
                BootMilestone::PrimaryHartSelected,
                BootMilestone::TrapVectorInstalled,
                BootMilestone::MachineStateInitialized,
                BootMilestone::TransferToRust,
            ]
        );
    }

    #[test]
    fn rejects_secondary_hart_at_rust_boundary() {
        let mut handoff = sample_boot_handoff();
        handoff.observed_hart_id = 1;

        let failure = match resolve_boot_handoff(&handoff) {
            Ok(_) => panic!("secondary hart should be rejected"),
            Err(error) => error,
        };
        assert_eq!(failure.milestone, BootMilestone::PrimaryHartSelected);
        assert_eq!(
            failure.code,
            BootFailureCode::NonPrimaryHartEnteredRust {
                expected_boot_hart: 0,
                observed_hart: 1,
            }
        );
    }

    #[test]
    fn rejects_interrupt_enabled_machine_state() {
        let mut handoff = sample_boot_handoff();
        handoff.mstatus = 1 << 3;

        let failure = match resolve_boot_handoff(&handoff) {
            Ok(_) => panic!("interrupt-enabled machine state should fail"),
            Err(error) => error,
        };
        assert_eq!(failure.milestone, BootMilestone::MachineStateInitialized);
        assert_eq!(
            failure.code,
            BootFailureCode::MachineInterruptsEnabled { mstatus: 1 << 3 }
        );
    }

    #[test]
    fn rejects_stack_pointer_that_cannot_hold_handoff() {
        let mut handoff = sample_boot_handoff();
        handoff.stack_pointer = handoff.stack_end - BOOT_ASM_HANDOFF_SIZE + 16;

        let failure = match resolve_boot_handoff(&handoff) {
            Ok(_) => panic!("oversized handoff should not fit on stack"),
            Err(error) => error,
        };
        assert_eq!(failure.milestone, BootMilestone::StackInstalled);
    }

    #[test]
    fn assembly_source_keeps_trusted_surface_small() {
        assert!(BOOT_ENTRY_ASSEMBLY.contains("_start:"));
        assert!(BOOT_ENTRY_ASSEMBLY.contains("boot_tcb_entry:"));
        assert!(BOOT_ENTRY_ASSEMBLY.contains("boot_secondary_hart_park:"));
        assert!(BOOT_ENTRY_ASSEMBLY.contains("boot_trap_vector:"));
        assert!(BOOT_ENTRY_ASSEMBLY.contains("call boot_rust_entry"));
        assert!(BOOT_ENTRY_ASSEMBLY.contains("j boot_failure_park"));
    }

    #[test]
    fn linker_script_declares_required_boot_symbols() {
        for symbol in [
            "__boot_text_start",
            "__boot_text_end",
            "__boot_rodata_start",
            "__boot_rodata_end",
            "__boot_data_start",
            "__boot_data_end",
            "__boot_bss_start",
            "__boot_bss_end",
            "__boot_stack_start",
            "__boot_stack_end",
        ] {
            assert!(BOOT_LINKER_SCRIPT.contains(symbol));
        }
    }
}
