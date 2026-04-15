#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::expect_used, clippy::panic, clippy::unwrap_used)
)]
#![allow(clippy::result_large_err)]
#![cfg_attr(test, allow(clippy::manual_contains))]

#[cfg(test)]
extern crate std;

use core::convert::TryFrom;

use crate::boot::bring_up_failure_matrix::{
    BringUpReporter, ClassifiedBringUpFailure, ReporterError,
};
use crate::boot::qemu_evidence_channel::EvidenceWrite;
use crate::cap::address_space_activation::{
    AddressSpaceAuthority, AddressSpaceId, Sv39ActivationState, Sv39Satp,
};
use crate::cap::page_grant::WardId;
use crate::mem::real_paging_bring_up::{RealPagingBringUp, Translation};
use crate::mem::rust_kernel_constructor::KernelBootImage;
use crate::microkernel_contracts::bring_up::{BringUpFailureCode, BringUpMilestoneId};
use crate::microkernel_contracts::paging::{
    ObjectBackedVirtualRegion, PagingBootstrapLayout, PagingPermissions, PagingRegionKind,
    PAGE_SIZE_BYTES,
};
use crate::microkernel_contracts::qemu_evidence::QemuTerminalStatus;
use crate::microkernel_contracts::scheduler_transfer::BootScheduleClaim;
use crate::microkernel_contracts::user_entry::{
    validate_user_entry_eligibility, FirstUserContext, FirstUserExecutionReport,
    FirstUserImageLayout, FirstUserTrapExpectation, UserEntryAddressBounds, UserEntryContext,
    UserEntryEligibilityError, FIRST_USER_STACK_ALIGNMENT_BYTES, SSTATUS_SPIE_BIT,
};

pub const FIRST_USER_TEXT_BASE: u64 = 0x0000_0000_0040_0000;
pub const FIRST_USER_DATA_BASE: u64 = FIRST_USER_TEXT_BASE + PAGE_SIZE_BYTES;
// Keep the initial bring-up layout contiguous; later loaders should reserve
// an unmapped guard page before the user stack to fault on overflow.
pub const FIRST_USER_STACK_TOP: u64 = FIRST_USER_DATA_BASE + PAGE_SIZE_BYTES;
pub const FIRST_USER_REGION_BYTES: usize = PAGE_SIZE_BYTES as usize;
pub const FIRST_USER_SUCCESS_SYSCALL_SELECTOR: usize = 0x25;
pub const FIRST_USER_SUCCESS_EXIT_CODE: usize = 0;
// This instruction ceiling exists only to prove the demo handoff terminates;
// scheduler/timer preemption should replace it once P26+ owns time slicing.
pub const FIRST_USER_MAX_INSTRUCTIONS: u16 = 16;
pub const FIRST_USER_KERNEL_BASE: u64 = 0xffff_ffc0_0000_0000;
pub const FIRST_USER_WARD: WardId = WardId(0);

const OPCODE_OP_IMM: u32 = 0b001_0011;
const OPCODE_SYSTEM: u32 = 0b111_0011;
const FUNCT3_ADDI: u32 = 0b000;
const REGISTER_ZERO: usize = 0;
const REGISTER_SP: usize = 2;
const REGISTER_A0: usize = 10;
const REGISTER_A1: usize = 11;
const REGISTER_A7: usize = 17;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstUserBinary<const TEXT_BYTES: usize> {
    pub text_bytes: [u8; TEXT_BYTES],
    pub expected_trap: FirstUserTrapExpectation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstUserLaunchPlan<const TEXT_BYTES: usize> {
    pub image_layout: FirstUserImageLayout,
    pub context: FirstUserContext,
    pub schedule_claim: BootScheduleClaim,
    pub entry_translation: Translation,
    pub stack_translation: Translation,
    pub loaded_text: [u8; FIRST_USER_REGION_BYTES],
    pub loaded_data: [u8; FIRST_USER_REGION_BYTES],
    pub expected_trap: FirstUserTrapExpectation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstUserEntryError {
    FixedMappingCapacityExceeded {
        capacity: usize,
    },
    TextRegionMustBeUserExecutable,
    DataRegionMustBeUserWritable,
    RegionSizeMustBeSinglePage {
        kind: PagingRegionKind,
        size_bytes: u64,
    },
    BinaryTooLarge {
        binary_bytes: usize,
        text_capacity_bytes: usize,
    },
    EntryPointOutsideUserText {
        entry_point: u64,
    },
    StackPointerOutsideUserData {
        stack_pointer: u64,
    },
    StackPointerMisaligned {
        stack_pointer: u64,
        required_alignment: u64,
    },
    ScheduledThreadMismatch,
    PagingTranslationMissing {
        address: u64,
    },
    PagingPermissionsRejected {
        address: u64,
    },
    SupervisorScratchMissing,
    UserModeStatusInvalid {
        sstatus: usize,
    },
    UserEntryEligibilityRejected {
        error: UserEntryEligibilityError,
    },
    InstructionFetchOutOfBounds {
        program_counter: u64,
    },
    UnsupportedInstruction {
        program_counter: u64,
        instruction: u32,
    },
    InstructionBudgetExceeded {
        budget: u16,
    },
    UnexpectedUserTrap {
        observed_selector: usize,
        observed_exit_code: usize,
    },
}

impl FirstUserEntryError {
    #[must_use]
    pub const fn bring_up_code(self) -> BringUpFailureCode {
        match self {
            Self::FixedMappingCapacityExceeded { .. }
            | Self::TextRegionMustBeUserExecutable
            | Self::DataRegionMustBeUserWritable
            | Self::RegionSizeMustBeSinglePage { .. }
            | Self::BinaryTooLarge { .. }
            | Self::EntryPointOutsideUserText { .. }
            | Self::StackPointerOutsideUserData { .. }
            | Self::StackPointerMisaligned { .. } => BringUpFailureCode::UserImageInvalid,
            Self::ScheduledThreadMismatch
            | Self::PagingTranslationMissing { .. }
            | Self::PagingPermissionsRejected { .. }
            | Self::SupervisorScratchMissing
            | Self::UserModeStatusInvalid { .. }
            | Self::UserEntryEligibilityRejected { .. } => BringUpFailureCode::UserContextInvalid,
            Self::InstructionFetchOutOfBounds { .. }
            | Self::UnsupportedInstruction { .. }
            | Self::InstructionBudgetExceeded { .. }
            | Self::UnexpectedUserTrap { .. } => BringUpFailureCode::UserBinaryTrapUnexpected,
        }
    }
}

#[must_use]
pub fn demo_first_user_binary() -> FirstUserBinary<12> {
    let instructions = [
        encode_addi(REGISTER_A0 as u32, REGISTER_ZERO as u32, 0),
        encode_addi(
            REGISTER_A7 as u32,
            REGISTER_ZERO as u32,
            FIRST_USER_SUCCESS_SYSCALL_SELECTOR as i16,
        ),
        0x0000_0073_u32,
    ];
    let mut text_bytes = [0_u8; 12];
    for (index, word) in instructions.into_iter().enumerate() {
        let offset = index * 4;
        text_bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    FirstUserBinary {
        text_bytes,
        expected_trap: FirstUserTrapExpectation {
            syscall_selector: FIRST_USER_SUCCESS_SYSCALL_SELECTOR,
            exit_code: FIRST_USER_SUCCESS_EXIT_CODE,
        },
    }
}

#[must_use]
pub fn default_first_user_layout(
    thread_object_id: crate::microkernel_contracts::KernelObjectId,
    paging_mode: crate::microkernel_contracts::paging::PagingMode,
    text_region: ObjectBackedVirtualRegion,
    data_region: ObjectBackedVirtualRegion,
) -> FirstUserImageLayout {
    FirstUserImageLayout {
        thread_object_id,
        paging_mode,
        text_region,
        data_region,
        entry_point: FIRST_USER_TEXT_BASE,
        stack_pointer: FIRST_USER_STACK_TOP,
    }
}

pub fn append_first_user_mappings<
    const THREAD_CAPACITY: usize,
    const FIXED_MAPPING_CAPACITY: usize,
    const PAGE_TABLE_CAPACITY: usize,
>(
    layout: &mut PagingBootstrapLayout<
        THREAD_CAPACITY,
        FIXED_MAPPING_CAPACITY,
        PAGE_TABLE_CAPACITY,
    >,
    image_layout: &FirstUserImageLayout,
) -> Result<(), FirstUserEntryError> {
    validate_image_layout(image_layout)?;
    layout
        .fixed_mappings
        .push(image_layout.text_region.clone())
        .map_err(|_| FirstUserEntryError::FixedMappingCapacityExceeded {
            capacity: FIXED_MAPPING_CAPACITY,
        })?;
    layout
        .fixed_mappings
        .push(image_layout.data_region.clone())
        .map_err(|_| FirstUserEntryError::FixedMappingCapacityExceeded {
            capacity: FIXED_MAPPING_CAPACITY,
        })?;
    Ok(())
}

pub fn prepare_first_user_launch<
    const TEXT_BYTES: usize,
    const OBJECT_CAPACITY: usize,
    const THREAD_CAPACITY: usize,
    const RETYPE_CAPACITY: usize,
    const ROOT_SLOTS: usize,
    const PLAN_THREAD_CAPACITY: usize,
    const FIXED_MAPPING_CAPACITY: usize,
    const PAGE_TABLE_CAPACITY: usize,
    const MAPPING_RECORD_CAPACITY: usize,
    const PROOF_CAPACITY: usize,
>(
    boot_image: &KernelBootImage<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>,
    bringup: &RealPagingBringUp<
        OBJECT_CAPACITY,
        THREAD_CAPACITY,
        RETYPE_CAPACITY,
        ROOT_SLOTS,
        PLAN_THREAD_CAPACITY,
        FIXED_MAPPING_CAPACITY,
        PAGE_TABLE_CAPACITY,
        MAPPING_RECORD_CAPACITY,
        PROOF_CAPACITY,
    >,
    image_layout: &FirstUserImageLayout,
    binary: FirstUserBinary<TEXT_BYTES>,
    supervisor_scratch: usize,
    arguments: (usize, usize),
) -> Result<FirstUserLaunchPlan<TEXT_BYTES>, FirstUserEntryError> {
    validate_image_layout(image_layout)?;
    if TEXT_BYTES > FIRST_USER_REGION_BYTES {
        return Err(FirstUserEntryError::BinaryTooLarge {
            binary_bytes: TEXT_BYTES,
            text_capacity_bytes: FIRST_USER_REGION_BYTES,
        });
    }
    if boot_image.manifest.boot_schedule_claim.initial_thread_id != image_layout.thread_object_id {
        return Err(FirstUserEntryError::ScheduledThreadMismatch);
    }
    if supervisor_scratch == 0 {
        return Err(FirstUserEntryError::SupervisorScratchMissing);
    }

    let entry_translation = bringup.translate(image_layout.entry_point).ok_or(
        FirstUserEntryError::PagingTranslationMissing {
            address: image_layout.entry_point,
        },
    )?;
    ensure_user_execute_translation(image_layout.entry_point, entry_translation)?;

    let stack_probe_address = image_layout.stack_pointer.saturating_sub(1);
    let stack_translation = bringup.translate(stack_probe_address).ok_or(
        FirstUserEntryError::PagingTranslationMissing {
            address: stack_probe_address,
        },
    )?;
    ensure_user_write_translation(stack_probe_address, stack_translation)?;

    let context = FirstUserContext {
        program_counter: image_layout.entry_point,
        stack_pointer: image_layout.stack_pointer,
        sstatus: SSTATUS_SPIE_BIT,
        satp: bringup.satp_value(),
        supervisor_scratch,
        argument0: arguments.0,
        argument1: arguments.1,
    };
    if !context.enters_user_mode()
        || !context.supervisor_interrupts_masked_during_entry()
        || !context.user_interrupts_enabled_after_sret()
    {
        return Err(FirstUserEntryError::UserModeStatusInvalid {
            sstatus: context.sstatus,
        });
    }
    validate_first_user_eligibility(image_layout, &context)?;

    let mut loaded_text = [0_u8; FIRST_USER_REGION_BYTES];
    loaded_text[..TEXT_BYTES].copy_from_slice(&binary.text_bytes);

    Ok(FirstUserLaunchPlan {
        image_layout: image_layout.clone(),
        context,
        schedule_claim: boot_image.manifest.boot_schedule_claim.clone(),
        entry_translation,
        stack_translation,
        loaded_text,
        loaded_data: [0_u8; FIRST_USER_REGION_BYTES],
        expected_trap: binary.expected_trap,
    })
}

pub fn simulate_first_user_execution<const TEXT_BYTES: usize>(
    plan: &FirstUserLaunchPlan<TEXT_BYTES>,
) -> Result<FirstUserExecutionReport, FirstUserEntryError> {
    let mut registers = [0_u64; 32];
    registers[REGISTER_SP] = plan.context.stack_pointer;
    registers[REGISTER_A0] = plan.context.argument0 as u64;
    registers[REGISTER_A1] = plan.context.argument1 as u64;

    let mut program_counter = plan.context.program_counter;
    let mut executed_instructions = 0_u16;
    while executed_instructions < FIRST_USER_MAX_INSTRUCTIONS {
        let instruction = fetch_instruction(plan, program_counter)?;
        executed_instructions = executed_instructions.saturating_add(1);

        match instruction & 0x7f {
            OPCODE_OP_IMM if ((instruction >> 12) & 0x7) == FUNCT3_ADDI => {
                let rd = ((instruction >> 7) & 0x1f) as usize;
                let rs1 = ((instruction >> 15) & 0x1f) as usize;
                let imm = sign_extend_12(instruction >> 20);
                let value = registers[rs1].wrapping_add_signed(i64::from(imm));
                if rd != REGISTER_ZERO {
                    registers[rd] = value;
                }
                program_counter = program_counter.saturating_add(4);
            }
            OPCODE_SYSTEM if instruction == 0x0000_0073 => {
                let report = FirstUserExecutionReport {
                    executed_instructions,
                    final_program_counter: program_counter,
                    syscall_selector: registers[REGISTER_A7] as usize,
                    exit_code: registers[REGISTER_A0] as usize,
                };
                if report.syscall_selector != plan.expected_trap.syscall_selector
                    || report.exit_code != plan.expected_trap.exit_code
                {
                    return Err(FirstUserEntryError::UnexpectedUserTrap {
                        observed_selector: report.syscall_selector,
                        observed_exit_code: report.exit_code,
                    });
                }
                return Ok(report);
            }
            _ => {
                return Err(FirstUserEntryError::UnsupportedInstruction {
                    program_counter,
                    instruction,
                });
            }
        }
    }

    Err(FirstUserEntryError::InstructionBudgetExceeded {
        budget: FIRST_USER_MAX_INSTRUCTIONS,
    })
}

pub fn emit_first_user_success<W: EvidenceWrite>(
    reporter: &mut BringUpReporter<'_, W>,
) -> Result<QemuTerminalStatus, ReporterError> {
    reporter.emit_milestone(BringUpMilestoneId::UserImageReady)?;
    reporter.emit_milestone(BringUpMilestoneId::UserContextReady)?;
    reporter.emit_milestone(BringUpMilestoneId::UserModeEntered)?;
    reporter.emit_milestone(BringUpMilestoneId::UserTrapHandled)?;
    reporter.emit_success()
}

pub fn emit_first_user_failure<W: EvidenceWrite>(
    reporter: &mut BringUpReporter<'_, W>,
    error: FirstUserEntryError,
) -> Result<QemuTerminalStatus, ReporterError> {
    reporter.emit_failure(ClassifiedBringUpFailure::new(error.bring_up_code()))
}

fn validate_image_layout(image_layout: &FirstUserImageLayout) -> Result<(), FirstUserEntryError> {
    if image_layout.text_region.size_bytes != PAGE_SIZE_BYTES {
        return Err(FirstUserEntryError::RegionSizeMustBeSinglePage {
            kind: image_layout.text_region.kind,
            size_bytes: image_layout.text_region.size_bytes,
        });
    }
    if image_layout.data_region.size_bytes != PAGE_SIZE_BYTES {
        return Err(FirstUserEntryError::RegionSizeMustBeSinglePage {
            kind: image_layout.data_region.kind,
            size_bytes: image_layout.data_region.size_bytes,
        });
    }
    if image_layout.text_region.kind != PagingRegionKind::UserText
        || image_layout.text_region.permissions != PagingPermissions::user_rx()
    {
        return Err(FirstUserEntryError::TextRegionMustBeUserExecutable);
    }
    if image_layout.data_region.kind != PagingRegionKind::UserData
        || image_layout.data_region.permissions != PagingPermissions::user_rw()
    {
        return Err(FirstUserEntryError::DataRegionMustBeUserWritable);
    }
    if !image_layout
        .text_region
        .contains_virtual_address(image_layout.entry_point)
    {
        return Err(FirstUserEntryError::EntryPointOutsideUserText {
            entry_point: image_layout.entry_point,
        });
    }
    if !image_layout
        .data_region
        .contains_virtual_address(image_layout.stack_pointer.saturating_sub(1))
    {
        return Err(FirstUserEntryError::StackPointerOutsideUserData {
            stack_pointer: image_layout.stack_pointer,
        });
    }
    if !image_layout
        .stack_pointer
        .is_multiple_of(FIRST_USER_STACK_ALIGNMENT_BYTES)
    {
        return Err(FirstUserEntryError::StackPointerMisaligned {
            stack_pointer: image_layout.stack_pointer,
            required_alignment: FIRST_USER_STACK_ALIGNMENT_BYTES,
        });
    }
    Ok(())
}

fn validate_first_user_eligibility(
    image_layout: &FirstUserImageLayout,
    context: &FirstUserContext,
) -> Result<(), FirstUserEntryError> {
    let satp = Sv39Satp::from_raw(context.satp as u64).map_err(|_| {
        FirstUserEntryError::UserEntryEligibilityRejected {
            error: UserEntryEligibilityError::InactiveAddressSpace,
        }
    })?;
    let address_space = AddressSpaceId::new(FIRST_USER_WARD, satp.asid());
    let mut activation = Sv39ActivationState::new();
    activation
        .switch_address_space(
            AddressSpaceAuthority::for_ward(FIRST_USER_WARD),
            address_space,
            satp,
        )
        .map_err(|_| FirstUserEntryError::UserEntryEligibilityRejected {
            error: UserEntryEligibilityError::InactiveAddressSpace,
        })?;
    activation.observe_sfence_vma(address_space).map_err(|_| {
        FirstUserEntryError::UserEntryEligibilityRejected {
            error: UserEntryEligibilityError::InactiveAddressSpace,
        }
    })?;

    validate_user_entry_eligibility(
        AddressSpaceAuthority::for_ward(FIRST_USER_WARD),
        &activation,
        &UserEntryContext {
            ward: FIRST_USER_WARD,
            thread_object_id: image_layout.thread_object_id.clone(),
            address_space,
            pc: context.program_counter,
            sp: context.stack_pointer,
            sstatus: context.sstatus,
            satp: context.satp,
        },
        user_entry_bounds(image_layout),
    )
    .map_err(|error| FirstUserEntryError::UserEntryEligibilityRejected { error })
}

fn user_entry_bounds(image_layout: &FirstUserImageLayout) -> UserEntryAddressBounds {
    let text_high = image_layout
        .text_region
        .virtual_address
        .saturating_add(image_layout.text_region.size_bytes);
    let data_high = image_layout
        .data_region
        .virtual_address
        .saturating_add(image_layout.data_region.size_bytes);
    UserEntryAddressBounds {
        user_low: image_layout
            .text_region
            .virtual_address
            .min(image_layout.data_region.virtual_address),
        user_high: text_high.max(data_high),
        kernel_base: FIRST_USER_KERNEL_BASE,
    }
}

fn ensure_user_execute_translation(
    address: u64,
    translation: Translation,
) -> Result<(), FirstUserEntryError> {
    if !translation.permissions.user || !translation.permissions.execute {
        return Err(FirstUserEntryError::PagingPermissionsRejected { address });
    }
    Ok(())
}

fn ensure_user_write_translation(
    address: u64,
    translation: Translation,
) -> Result<(), FirstUserEntryError> {
    if !translation.permissions.user || !translation.permissions.write {
        return Err(FirstUserEntryError::PagingPermissionsRejected { address });
    }
    Ok(())
}

fn fetch_instruction<const TEXT_BYTES: usize>(
    plan: &FirstUserLaunchPlan<TEXT_BYTES>,
    program_counter: u64,
) -> Result<u32, FirstUserEntryError> {
    if !plan
        .image_layout
        .text_region
        .contains_virtual_address(program_counter)
        || !plan
            .image_layout
            .text_region
            .contains_virtual_address(program_counter.saturating_add(3))
    {
        return Err(FirstUserEntryError::InstructionFetchOutOfBounds { program_counter });
    }
    let offset =
        usize::try_from(program_counter - plan.image_layout.text_region.virtual_address)
            .map_err(|_| FirstUserEntryError::InstructionFetchOutOfBounds { program_counter })?;
    let bytes = plan
        .loaded_text
        .get(offset..offset + 4)
        .ok_or(FirstUserEntryError::InstructionFetchOutOfBounds { program_counter })?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

const fn encode_addi(rd: u32, rs1: u32, imm: i16) -> u32 {
    (((imm as u16 as u32) & 0x0fff) << 20)
        | (rs1 << 15)
        | (FUNCT3_ADDI << 12)
        | (rd << 7)
        | OPCODE_OP_IMM
}

const fn sign_extend_12(value: u32) -> i32 {
    (((value & 0x0fff) << 20) as i32) >> 20
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;

    use crate::boot::bring_up_failure_matrix::{verify_transcript, BringUpReporter};
    use crate::boot::qemu_evidence_channel::{EvidenceChannelError, EvidenceWrite};
    use crate::cap::bounded_cspace_layout::{RootCNodeLayout, ThreadCspaceBinding};
    use crate::mem::real_paging_bring_up::RealPagingBringUp;
    use crate::mem::rust_kernel_constructor::{
        ConstructedThread, KernelBootImage, TypedKernelObject, TypedMemoryRegionObject,
    };
    use crate::mem::tcb_context_core::ThreadControlBlock;
    use crate::microkernel_contracts::bring_up::{BringUpFailureCode, BringUpMilestoneId};
    use crate::microkernel_contracts::paging::{
        ObjectBackedVirtualRegion, PageTableObjectDescriptor, PagingBootstrapLayout, PagingMode,
        PagingPermissions, PagingRegionKind, PagingTrapVectorMode, ThreadPagingBinding,
        TrapVectorRegion,
    };
    use crate::microkernel_contracts::scheduler_transfer::BootScheduleClaim;
    use crate::microkernel_contracts::scheduler_transfer::{
        BootRunnableThread, RunnableThreadState,
    };
    use crate::microkernel_contracts::user_entry::FirstUserImageLayout;
    use crate::microkernel_contracts::{
        parse_kernel_object_id, parse_thread_name, InitialThreadDescriptor,
        KernelConstructorManifest, KernelObjectKind, StaticKernelObjectDescriptor,
    };
    use heapless::Vec;

    use super::{
        append_first_user_mappings, default_first_user_layout, demo_first_user_binary,
        emit_first_user_failure, emit_first_user_success, prepare_first_user_launch,
        simulate_first_user_execution, FirstUserBinary, FIRST_USER_DATA_BASE, FIRST_USER_STACK_TOP,
        FIRST_USER_SUCCESS_SYSCALL_SELECTOR, FIRST_USER_TEXT_BASE,
    };

    type Bringup = RealPagingBringUp<20, 2, 4, 16, 2, 4, 8, 16, 16>;

    #[test]
    fn appends_user_mappings_into_layout() {
        let mut layout = sample_layout();

        assert!(append_first_user_mappings(&mut layout, &sample_user_layout()).is_ok());
        assert_eq!(layout.fixed_mappings.len(), 3);
        assert_eq!(layout.fixed_mappings[1].kind, PagingRegionKind::UserText);
        assert_eq!(layout.fixed_mappings[2].kind, PagingRegionKind::UserData);
    }

    #[test]
    fn prepares_and_executes_demo_user_binary() {
        let boot_image = boot_image();
        let mut layout = sample_layout();
        let user_layout = sample_user_layout();
        assert!(append_first_user_mappings(&mut layout, &user_layout).is_ok());
        let bringup = match Bringup::construct(&boot_image, layout) {
            Ok(bringup) => bringup,
            Err(error) => panic!("bringup should construct: {error:?}"),
        };

        let plan = match prepare_first_user_launch(
            &boot_image,
            &bringup,
            &user_layout,
            demo_first_user_binary(),
            0xffff_ffc0_0000_f000usize,
            (0, 0),
        ) {
            Ok(plan) => plan,
            Err(error) => panic!("launch plan should prepare: {error:?}"),
        };
        let report = match simulate_first_user_execution(&plan) {
            Ok(report) => report,
            Err(error) => panic!("demo binary should execute: {error:?}"),
        };

        assert_eq!(plan.context.program_counter, FIRST_USER_TEXT_BASE);
        assert_eq!(plan.context.stack_pointer, FIRST_USER_STACK_TOP);
        assert_eq!(report.syscall_selector, FIRST_USER_SUCCESS_SYSCALL_SELECTOR);
        assert_eq!(report.exit_code, 0);
    }

    #[test]
    fn rejects_unexpected_trap_payload() {
        let boot_image = boot_image();
        let mut layout = sample_layout();
        let user_layout = sample_user_layout();
        assert!(append_first_user_mappings(&mut layout, &user_layout).is_ok());
        let bringup = match Bringup::construct(&boot_image, layout) {
            Ok(bringup) => bringup,
            Err(error) => panic!("bringup should construct: {error:?}"),
        };

        let bad_binary = FirstUserBinary {
            text_bytes: [
                0x13, 0x05, 0x10, 0x00, 0x93, 0x08, 0x10, 0x00, 0x73, 0x00, 0x00, 0x00,
            ],
            expected_trap: demo_first_user_binary().expected_trap,
        };
        let plan = match prepare_first_user_launch(
            &boot_image,
            &bringup,
            &user_layout,
            bad_binary,
            0xffff_ffc0_0000_f000usize,
            (0, 0),
        ) {
            Ok(plan) => plan,
            Err(error) => panic!("launch plan should prepare: {error:?}"),
        };

        let error = match simulate_first_user_execution(&plan) {
            Ok(_) => panic!("unexpected trap should fail"),
            Err(error) => error,
        };
        assert_eq!(
            error.bring_up_code(),
            BringUpFailureCode::UserBinaryTrapUnexpected
        );
    }

    #[test]
    fn reporter_emits_user_entry_sequence() {
        let writer = RecordingWriter::default();
        let mut reporter = BringUpReporter::new(&writer);
        for milestone in [
            BringUpMilestoneId::ResetVector,
            BringUpMilestoneId::AssemblyEntry,
            BringUpMilestoneId::RustEntry,
            BringUpMilestoneId::ConstructorStart,
            BringUpMilestoneId::ConstructorComplete,
            BringUpMilestoneId::PagingActivated,
            BringUpMilestoneId::TrapsLive,
        ] {
            assert!(reporter.emit_milestone(milestone).is_ok());
        }

        assert!(emit_first_user_success(&mut reporter).is_ok());
        let transcript = writer.as_string();
        let verification = match verify_transcript(&transcript) {
            Ok(report) => report,
            Err(error) => panic!("transcript should verify: {error:?}"),
        };

        assert!(verification.terminal_status.is_success());
        assert!(verification
            .milestones
            .iter()
            .any(|milestone| *milestone == BringUpMilestoneId::UserTrapHandled));
    }

    #[test]
    fn reporter_emits_user_entry_failure() {
        let writer = RecordingWriter::default();
        let mut reporter = BringUpReporter::new(&writer);
        for milestone in [
            BringUpMilestoneId::ResetVector,
            BringUpMilestoneId::AssemblyEntry,
            BringUpMilestoneId::RustEntry,
            BringUpMilestoneId::ConstructorStart,
            BringUpMilestoneId::ConstructorComplete,
            BringUpMilestoneId::PagingActivated,
            BringUpMilestoneId::TrapsLive,
            BringUpMilestoneId::UserImageReady,
            BringUpMilestoneId::UserContextReady,
            BringUpMilestoneId::UserModeEntered,
        ] {
            assert!(reporter.emit_milestone(milestone).is_ok());
        }

        let status = match emit_first_user_failure(
            &mut reporter,
            super::FirstUserEntryError::UnexpectedUserTrap {
                observed_selector: 1,
                observed_exit_code: 7,
            },
        ) {
            Ok(status) => status,
            Err(error) => panic!("failure should emit: {error:?}"),
        };

        assert!(!status.is_success());
        assert_eq!(
            status.exit_code(),
            BringUpFailureCode::UserBinaryTrapUnexpected.code()
        );
    }

    #[test]
    fn qemu_docker_script_references_existing_workspace_manifests() {
        let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = crate_root
            .parent()
            .unwrap_or_else(|| panic!("kernel crate should live under the microkernel workspace"));
        let script = workspace_root.join("scripts/run_qemu_virt_docker.sh");
        let contents = match std::fs::read_to_string(&script) {
            Ok(contents) => contents,
            Err(error) => panic!("qemu docker script should read: {error}"),
        };

        let expected_host_boot_manifest = crate_root.join("qemu_virt_boot/Cargo.toml");
        let expected_host_kernel_manifest = crate_root.join("Cargo.toml");

        assert!(
            expected_host_boot_manifest.is_file(),
            "missing host boot manifest {}",
            expected_host_boot_manifest.display()
        );
        assert!(
            expected_host_kernel_manifest.is_file(),
            "missing host kernel manifest {}",
            expected_host_kernel_manifest.display()
        );
        assert!(contents.contains("BOOT_MANIFEST=\"${P25_DIR}/qemu_virt_boot/Cargo.toml\""));
        assert!(contents.contains("KERNEL_MANIFEST=\"${P25_DIR}/Cargo.toml\""));
        assert!(contents.contains(
            "KERNEL_PATH=\"${MICROKERNEL_DIR}/target/riscv64gc-unknown-none-elf/release/kernel-qemu-virt-boot\""
        ));
        assert!(contents.contains("test -f \"${KERNEL_MANIFEST}\""));
        assert!(contents.contains("test -f \"${HARNESS_MANIFEST}\""));
        assert!(contents.contains("test -f \"${KERNEL_PATH}\""));
    }

    #[test]
    fn qemu_boot_source_hardens_address_materialization_and_uart_return_flow() {
        let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let assembly_path = crate_root.join("qemu_virt_boot/src/qemu_virt.S");
        let build_script_path = crate_root.join("qemu_virt_boot/build.rs");

        let assembly = match std::fs::read_to_string(&assembly_path) {
            Ok(contents) => contents,
            Err(error) => panic!("qemu boot assembly should read: {error}"),
        };
        let build_script = match std::fs::read_to_string(&build_script_path) {
            Ok(contents) => contents,
            Err(error) => panic!("qemu build script should read: {error}"),
        };

        assert!(assembly.contains(".option nopic"));
        assert!(assembly.contains("lla gp, __global_pointer$"));
        assert!(assembly.contains("lla sp, __supervisor_stack_top"));
        assert!(assembly.contains("call initialize_first_user_runtime"));
        assert!(assembly.contains("call activate_sv39"));
        assert!(assembly.contains("li t0, FIRST_USER_TEXT_BASE"));
        assert!(assembly.contains("li sp, FIRST_USER_STACK_TOP"));
        assert!(assembly.contains("csrw satp, t0"));
        assert!(!assembly.contains("csrw satp, zero"));
        assert!(assembly.contains("root_page_table:"));
        assert!(assembly.contains("user_text_page:"));
        assert!(assembly.contains("user_data_page:"));
        assert!(assembly.contains(".word 0x02500893"));
        assert!(assembly.contains("fence.i"));
        assert!(!assembly.contains("call uart_wait_ready"));
        assert!(assembly.contains("beqz t4, 2f"));

        assert!(build_script.contains(".arg(\"-fno-pic\")"));
        assert!(build_script.contains(".arg(\"-fno-pie\")"));
        assert!(build_script.contains(".arg(\"-mno-relax\")"));
    }

    #[test]
    fn expected_success_fixture_is_canonical_transcript() {
        let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture_path = crate_root.join("qemu_virt_boot/fixtures/expected_success.raw.log");
        let transcript = match std::fs::read_to_string(&fixture_path) {
            Ok(contents) => contents,
            Err(error) => panic!("expected success fixture should read: {error}"),
        };

        let verification = match verify_transcript(&transcript) {
            Ok(report) => report,
            Err(error) => panic!("expected success fixture should verify: {error:?}"),
        };

        assert!(verification.terminal_status.is_success());
        assert_eq!(
            verification.milestones.last(),
            Some(&BringUpMilestoneId::BringUpSuccess)
        );
        assert!(verification
            .milestones
            .iter()
            .any(|milestone| *milestone == BringUpMilestoneId::UserModeEntered));
        assert!(verification
            .milestones
            .iter()
            .any(|milestone| *milestone == BringUpMilestoneId::UserTrapHandled));
    }

    fn boot_image() -> KernelBootImage<20, 2, 4, 16> {
        let mut objects = Vec::new();
        for descriptor in [
            memory_descriptor("root-vspace", 0x1000),
            memory_descriptor("kernel-text", 0x4000),
            memory_descriptor("kernel-data", 0x4000),
            memory_descriptor("trap-vectors", 0x1000),
            memory_descriptor("bootstrap-stack", 0x2000),
            memory_descriptor("bootstrap-context", 0x1000),
            memory_descriptor("device-window", 0x1000),
            memory_descriptor("user-text", 0x1000),
            memory_descriptor("user-data", 0x1000),
            memory_descriptor("pt-root", 0x1000),
            memory_descriptor("pt-l1", 0x1000),
            memory_descriptor("pt-l0", 0x1000),
            memory_descriptor("pt-lm", 0x1000),
            memory_descriptor("pt-user-1", 0x1000),
            memory_descriptor("pt-user-2", 0x1000),
            memory_descriptor("pt-user-3", 0x1000),
            memory_descriptor("pt-user-4", 0x1000),
        ] {
            assert!(objects
                .push(TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                    descriptor
                }))
                .is_ok());
        }

        let descriptor = InitialThreadDescriptor {
            thread_object_id: object_id("bootstrap-tcb"),
            thread_name: thread_name("bootstrap"),
            entry_point: 0xffff_ffc0_0000_0000,
            stack_pointer: 0xffff_ffc0_0000_f000,
            priority: 8,
            cspace_object_id: object_id("root-cspace"),
        };
        let tcb = match ThreadControlBlock::new(&descriptor, 32) {
            Ok(tcb) => tcb,
            Err(error) => panic!("tcb should initialize: {error:?}"),
        };
        let mut threads = Vec::new();
        assert!(threads
            .push(ConstructedThread {
                descriptor: descriptor.clone(),
                tcb,
                cspace_binding: ThreadCspaceBinding::new(
                    object_id("bootstrap-tcb"),
                    object_id("root-cspace"),
                ),
            })
            .is_ok());
        let root_cspace = match RootCNodeLayout::new(object_id("root-cspace")) {
            Ok(layout) => layout,
            Err(error) => panic!("root cspace should initialize: {error:?}"),
        };

        KernelBootImage {
            manifest: KernelConstructorManifest {
                root_cspace_id: object_id("root-cspace"),
                root_vspace_id: object_id("root-vspace"),
                ipc_endpoint_id: object_id("ipc-endpoint"),
                reply_endpoint_id: object_id("reply-endpoint"),
                initial_thread_id: object_id("bootstrap-tcb"),
                initial_thread_name: thread_name("bootstrap"),
                boot_schedule_claim: BootScheduleClaim {
                    initial_thread_id: object_id("bootstrap-tcb"),
                    runnable_thread_count: 1,
                    selected_thread: BootRunnableThread {
                        thread_object_id: object_id("bootstrap-tcb"),
                        state: RunnableThreadState::Ready,
                        effective_priority: 8,
                        remaining_ticks: 32,
                    },
                },
                object_count: 17,
                capability_count: 0,
                retype_source_count: 0,
            },
            objects,
            retyping_state: Vec::new(),
            root_cspace,
            threads,
        }
    }

    fn sample_layout() -> PagingBootstrapLayout<2, 4, 8> {
        let mut initial_threads = Vec::new();
        assert!(initial_threads
            .push(ThreadPagingBinding {
                thread_object_id: object_id("bootstrap-tcb"),
                stack_region: ObjectBackedVirtualRegion {
                    object_id: object_id("bootstrap-stack"),
                    kind: PagingRegionKind::InitialThreadStack,
                    virtual_address: 0xffff_ffc0_0000_d000,
                    physical_address: 0x18000,
                    size_bytes: 0x2000,
                    permissions: PagingPermissions::kernel_rw(),
                },
                context_region: ObjectBackedVirtualRegion {
                    object_id: object_id("bootstrap-context"),
                    kind: PagingRegionKind::InitialThreadContext,
                    virtual_address: 0xffff_ffc0_0000_f000,
                    physical_address: 0x1a000,
                    size_bytes: 0x1000,
                    permissions: PagingPermissions::kernel_rw(),
                },
            })
            .is_ok());
        let mut fixed_mappings = Vec::new();
        assert!(fixed_mappings
            .push(ObjectBackedVirtualRegion {
                object_id: object_id("device-window"),
                kind: PagingRegionKind::DeviceWindow,
                virtual_address: 0xffff_ffc0_0001_0000,
                physical_address: 0x1000_0000,
                size_bytes: 0x1000,
                permissions: PagingPermissions::kernel_rw(),
            })
            .is_ok());
        let mut page_table_objects = Vec::new();
        for descriptor in [
            PageTableObjectDescriptor {
                object_id: object_id("pt-root"),
                physical_address: 0x20000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-l1"),
                physical_address: 0x21000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-l0"),
                physical_address: 0x22000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-lm"),
                physical_address: 0x23000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-user-1"),
                physical_address: 0x24000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-user-2"),
                physical_address: 0x25000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-user-3"),
                physical_address: 0x26000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-user-4"),
                physical_address: 0x27000,
            },
        ] {
            assert!(page_table_objects.push(descriptor).is_ok());
        }

        PagingBootstrapLayout {
            root_vspace_id: object_id("root-vspace"),
            root_page_table_object_id: object_id("pt-root"),
            mode: PagingMode::Sv39,
            asid: 7,
            kernel_text: ObjectBackedVirtualRegion {
                object_id: object_id("kernel-text"),
                kind: PagingRegionKind::KernelText,
                virtual_address: 0xffff_ffc0_0000_0000,
                physical_address: 0x10000,
                size_bytes: 0x4000,
                permissions: PagingPermissions::kernel_text(),
            },
            kernel_data: ObjectBackedVirtualRegion {
                object_id: object_id("kernel-data"),
                kind: PagingRegionKind::KernelData,
                virtual_address: 0xffff_ffc0_0000_4000,
                physical_address: 0x14000,
                size_bytes: 0x4000,
                permissions: PagingPermissions::kernel_data(),
            },
            trap_vectors: TrapVectorRegion {
                region: ObjectBackedVirtualRegion {
                    object_id: object_id("trap-vectors"),
                    kind: PagingRegionKind::TrapVectors,
                    virtual_address: 0xffff_ffc0_0000_c000,
                    physical_address: 0x17000,
                    size_bytes: 0x1000,
                    permissions: PagingPermissions::trap_vectors(),
                },
                mode: PagingTrapVectorMode::Direct,
            },
            initial_threads,
            fixed_mappings,
            page_table_objects,
        }
    }

    fn sample_user_layout() -> FirstUserImageLayout {
        default_first_user_layout(
            object_id("bootstrap-tcb"),
            PagingMode::Sv39,
            ObjectBackedVirtualRegion {
                object_id: object_id("user-text"),
                kind: PagingRegionKind::UserText,
                virtual_address: FIRST_USER_TEXT_BASE,
                physical_address: 0x28000,
                size_bytes: 0x1000,
                permissions: PagingPermissions::user_rx(),
            },
            ObjectBackedVirtualRegion {
                object_id: object_id("user-data"),
                kind: PagingRegionKind::UserData,
                virtual_address: FIRST_USER_DATA_BASE,
                physical_address: 0x29000,
                size_bytes: 0x1000,
                permissions: PagingPermissions::user_rw(),
            },
        )
    }

    fn memory_descriptor(id: &str, size_bytes: u32) -> StaticKernelObjectDescriptor {
        StaticKernelObjectDescriptor {
            object_id: object_id(id),
            kind: KernelObjectKind::MemoryRegion,
            size_bytes,
            cap_slot_capacity: 0,
        }
    }

    fn object_id(value: &str) -> crate::microkernel_contracts::KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(value) => value,
            Err(error) => panic!("kernel object id should parse: {error:?}"),
        }
    }

    fn thread_name(value: &str) -> crate::microkernel_contracts::ThreadName {
        match parse_thread_name(value) {
            Ok(value) => value,
            Err(error) => panic!("thread name should parse: {error:?}"),
        }
    }

    #[derive(Default)]
    struct RecordingWriter {
        bytes: RefCell<std::vec::Vec<u8>>,
    }

    impl RecordingWriter {
        fn as_string(&self) -> std::string::String {
            match std::string::String::from_utf8(self.bytes.borrow().clone()) {
                Ok(text) => text,
                Err(error) => panic!("transcript should be utf8: {error}"),
            }
        }
    }

    impl EvidenceWrite for RecordingWriter {
        fn write_byte(&self, byte: u8) -> Result<(), EvidenceChannelError> {
            self.bytes.borrow_mut().push(byte);
            Ok(())
        }

        fn flush(&self) -> Result<(), EvidenceChannelError> {
            Ok(())
        }
    }
}
