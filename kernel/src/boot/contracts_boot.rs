use core::mem::{offset_of, size_of};

use heapless::Vec;

pub const MAX_BOOT_MILESTONES: usize = 6;
pub const BOOT_STACK_ALIGNMENT_BYTES: usize = 16;
pub const BOOT_TEXT_ALIGNMENT_BYTES: usize = 4;
pub const MSTATUS_MIE_BIT: usize = 1 << 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMilestone {
    LinkerLayoutValidated,
    StackInstalled,
    PrimaryHartSelected,
    TrapVectorInstalled,
    MachineStateInitialized,
    TransferToRust,
}

pub const CANONICAL_BOOT_MILESTONE_SEQUENCE: [BootMilestone; MAX_BOOT_MILESTONES] = [
    BootMilestone::LinkerLayoutValidated,
    BootMilestone::StackInstalled,
    BootMilestone::PrimaryHartSelected,
    BootMilestone::TrapVectorInstalled,
    BootMilestone::MachineStateInitialized,
    BootMilestone::TransferToRust,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootTrapVectorMode {
    Direct = 0,
}

impl BootTrapVectorMode {
    #[must_use]
    pub const fn bits(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootRegionKind {
    Text,
    Rodata,
    Data,
    Bss,
    Stack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkerRegion {
    pub start: usize,
    pub end: usize,
}

impl LinkerRegion {
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }

    #[must_use]
    pub const fn contains(self, address: usize) -> bool {
        address >= self.start && address < self.end
    }

    #[must_use]
    pub fn is_aligned(self, alignment: usize) -> bool {
        self.start.is_multiple_of(alignment) && self.end.is_multiple_of(alignment)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootImageLayout {
    pub text: LinkerRegion,
    pub rodata: LinkerRegion,
    pub data: LinkerRegion,
    pub bss: LinkerRegion,
    pub stack: LinkerRegion,
    pub trap_vector: usize,
    pub rust_entry: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootMachineState {
    pub mstatus: usize,
    pub mie: usize,
    pub mtvec: usize,
    pub mscratch: usize,
    pub satp: usize,
}

impl BootMachineState {
    #[must_use]
    pub const fn machine_interrupts_enabled(self) -> bool {
        (self.mstatus & MSTATUS_MIE_BIT) != 0
    }
}

#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BootAsmHandoff {
    pub text_start: usize,
    pub text_end: usize,
    pub rodata_start: usize,
    pub rodata_end: usize,
    pub data_start: usize,
    pub data_end: usize,
    pub bss_start: usize,
    pub bss_end: usize,
    pub stack_start: usize,
    pub stack_end: usize,
    pub trap_vector: usize,
    pub rust_entry: usize,
    pub stack_pointer: usize,
    pub boot_hart_id: usize,
    pub observed_hart_id: usize,
    pub mstatus: usize,
    pub mie: usize,
    pub mtvec: usize,
    pub mscratch: usize,
    pub satp: usize,
}

impl BootAsmHandoff {
    #[must_use]
    pub const fn image_layout(self) -> BootImageLayout {
        BootImageLayout {
            text: LinkerRegion {
                start: self.text_start,
                end: self.text_end,
            },
            rodata: LinkerRegion {
                start: self.rodata_start,
                end: self.rodata_end,
            },
            data: LinkerRegion {
                start: self.data_start,
                end: self.data_end,
            },
            bss: LinkerRegion {
                start: self.bss_start,
                end: self.bss_end,
            },
            stack: LinkerRegion {
                start: self.stack_start,
                end: self.stack_end,
            },
            trap_vector: self.trap_vector,
            rust_entry: self.rust_entry,
        }
    }

    #[must_use]
    pub const fn machine_state(self) -> BootMachineState {
        BootMachineState {
            mstatus: self.mstatus,
            mie: self.mie,
            mtvec: self.mtvec,
            mscratch: self.mscratch,
            satp: self.satp,
        }
    }
}

pub const BOOT_ASM_HANDOFF_TEXT_START_OFFSET: usize = offset_of!(BootAsmHandoff, text_start);
pub const BOOT_ASM_HANDOFF_TEXT_END_OFFSET: usize = offset_of!(BootAsmHandoff, text_end);
pub const BOOT_ASM_HANDOFF_RODATA_START_OFFSET: usize = offset_of!(BootAsmHandoff, rodata_start);
pub const BOOT_ASM_HANDOFF_RODATA_END_OFFSET: usize = offset_of!(BootAsmHandoff, rodata_end);
pub const BOOT_ASM_HANDOFF_DATA_START_OFFSET: usize = offset_of!(BootAsmHandoff, data_start);
pub const BOOT_ASM_HANDOFF_DATA_END_OFFSET: usize = offset_of!(BootAsmHandoff, data_end);
pub const BOOT_ASM_HANDOFF_BSS_START_OFFSET: usize = offset_of!(BootAsmHandoff, bss_start);
pub const BOOT_ASM_HANDOFF_BSS_END_OFFSET: usize = offset_of!(BootAsmHandoff, bss_end);
pub const BOOT_ASM_HANDOFF_STACK_START_OFFSET: usize = offset_of!(BootAsmHandoff, stack_start);
pub const BOOT_ASM_HANDOFF_STACK_END_OFFSET: usize = offset_of!(BootAsmHandoff, stack_end);
pub const BOOT_ASM_HANDOFF_TRAP_VECTOR_OFFSET: usize = offset_of!(BootAsmHandoff, trap_vector);
pub const BOOT_ASM_HANDOFF_RUST_ENTRY_OFFSET: usize = offset_of!(BootAsmHandoff, rust_entry);
pub const BOOT_ASM_HANDOFF_STACK_POINTER_OFFSET: usize = offset_of!(BootAsmHandoff, stack_pointer);
pub const BOOT_ASM_HANDOFF_BOOT_HART_ID_OFFSET: usize = offset_of!(BootAsmHandoff, boot_hart_id);
pub const BOOT_ASM_HANDOFF_OBSERVED_HART_ID_OFFSET: usize =
    offset_of!(BootAsmHandoff, observed_hart_id);
pub const BOOT_ASM_HANDOFF_MSTATUS_OFFSET: usize = offset_of!(BootAsmHandoff, mstatus);
pub const BOOT_ASM_HANDOFF_MIE_OFFSET: usize = offset_of!(BootAsmHandoff, mie);
pub const BOOT_ASM_HANDOFF_MTVEC_OFFSET: usize = offset_of!(BootAsmHandoff, mtvec);
pub const BOOT_ASM_HANDOFF_MSCRATCH_OFFSET: usize = offset_of!(BootAsmHandoff, mscratch);
pub const BOOT_ASM_HANDOFF_SATP_OFFSET: usize = offset_of!(BootAsmHandoff, satp);
pub const BOOT_ASM_HANDOFF_SIZE: usize = size_of::<BootAsmHandoff>();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFailureCode {
    EmptyRegion {
        region: BootRegionKind,
    },
    RegionOrderViolation {
        earlier: BootRegionKind,
        later: BootRegionKind,
    },
    RegionAlignmentViolation {
        region: BootRegionKind,
        required_alignment: usize,
    },
    StackPointerMisaligned {
        required_alignment: usize,
        stack_pointer: usize,
    },
    StackPointerOutsideBootStack {
        stack_pointer: usize,
        stack_start: usize,
        stack_end: usize,
    },
    NonPrimaryHartEnteredRust {
        expected_boot_hart: usize,
        observed_hart: usize,
    },
    TrapVectorOutsideBootText {
        trap_vector: usize,
        text_start: usize,
        text_end: usize,
    },
    TrapVectorStateMismatch {
        expected_mtvec: usize,
        observed_mtvec: usize,
    },
    RustEntryOutsideBootText {
        rust_entry: usize,
        text_start: usize,
        text_end: usize,
    },
    MachineInterruptsEnabled {
        mstatus: usize,
    },
    MachineInterruptMaskNonZero {
        mie: usize,
    },
    AddressTranslationActive {
        satp: usize,
    },
    ScratchRegisterMismatch {
        expected_mscratch: usize,
        observed_mscratch: usize,
    },
    MilestoneOutOfOrder {
        expected: BootMilestone,
        observed: BootMilestone,
    },
    MilestoneCapacityExceeded {
        capacity: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFailureAction {
    Park,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootFailureRecord {
    pub code: BootFailureCode,
    pub action: BootFailureAction,
    pub milestone: BootMilestone,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BootMilestoneTrace {
    milestones: Vec<BootMilestone, MAX_BOOT_MILESTONES>,
}

impl BootMilestoneTrace {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, milestone: BootMilestone) -> Result<(), BootFailureCode> {
        let expected_index = self.milestones.len();
        if expected_index >= MAX_BOOT_MILESTONES {
            return Err(BootFailureCode::MilestoneCapacityExceeded {
                capacity: MAX_BOOT_MILESTONES,
            });
        }
        let expected = CANONICAL_BOOT_MILESTONE_SEQUENCE[expected_index];
        if expected != milestone {
            return Err(BootFailureCode::MilestoneOutOfOrder {
                expected,
                observed: milestone,
            });
        }
        self.milestones
            .push(milestone)
            .map_err(|_| BootFailureCode::MilestoneCapacityExceeded {
                capacity: MAX_BOOT_MILESTONES,
            })
    }

    #[must_use]
    pub fn as_slice(&self) -> &[BootMilestone] {
        self.milestones.as_slice()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootSuccessHandoff {
    pub boot_hart_id: usize,
    pub first_rust_instruction: usize,
    pub initial_stack_pointer: usize,
    pub machine_state: BootMachineState,
    pub milestones: BootMilestoneTrace,
}

#[cfg(test)]
mod tests {
    use super::{
        BootAsmHandoff, BootFailureCode, BootMilestone, BootMilestoneTrace,
        BOOT_ASM_HANDOFF_BOOT_HART_ID_OFFSET, BOOT_ASM_HANDOFF_BSS_END_OFFSET,
        BOOT_ASM_HANDOFF_BSS_START_OFFSET, BOOT_ASM_HANDOFF_DATA_END_OFFSET,
        BOOT_ASM_HANDOFF_DATA_START_OFFSET, BOOT_ASM_HANDOFF_MIE_OFFSET,
        BOOT_ASM_HANDOFF_MSCRATCH_OFFSET, BOOT_ASM_HANDOFF_MSTATUS_OFFSET,
        BOOT_ASM_HANDOFF_MTVEC_OFFSET, BOOT_ASM_HANDOFF_OBSERVED_HART_ID_OFFSET,
        BOOT_ASM_HANDOFF_RODATA_END_OFFSET, BOOT_ASM_HANDOFF_RODATA_START_OFFSET,
        BOOT_ASM_HANDOFF_RUST_ENTRY_OFFSET, BOOT_ASM_HANDOFF_SATP_OFFSET, BOOT_ASM_HANDOFF_SIZE,
        BOOT_ASM_HANDOFF_STACK_END_OFFSET, BOOT_ASM_HANDOFF_STACK_POINTER_OFFSET,
        BOOT_ASM_HANDOFF_STACK_START_OFFSET, BOOT_ASM_HANDOFF_TEXT_END_OFFSET,
        BOOT_ASM_HANDOFF_TEXT_START_OFFSET, BOOT_ASM_HANDOFF_TRAP_VECTOR_OFFSET,
        BOOT_STACK_ALIGNMENT_BYTES, CANONICAL_BOOT_MILESTONE_SEQUENCE,
    };
    use core::mem::{align_of, size_of};

    #[test]
    fn boot_handoff_layout_matches_expected_offsets() {
        let word = size_of::<usize>();

        assert_eq!(BOOT_ASM_HANDOFF_TEXT_START_OFFSET, 0);
        assert_eq!(BOOT_ASM_HANDOFF_TEXT_END_OFFSET, word);
        assert_eq!(BOOT_ASM_HANDOFF_RODATA_START_OFFSET, 2 * word);
        assert_eq!(BOOT_ASM_HANDOFF_RODATA_END_OFFSET, 3 * word);
        assert_eq!(BOOT_ASM_HANDOFF_DATA_START_OFFSET, 4 * word);
        assert_eq!(BOOT_ASM_HANDOFF_DATA_END_OFFSET, 5 * word);
        assert_eq!(BOOT_ASM_HANDOFF_BSS_START_OFFSET, 6 * word);
        assert_eq!(BOOT_ASM_HANDOFF_BSS_END_OFFSET, 7 * word);
        assert_eq!(BOOT_ASM_HANDOFF_STACK_START_OFFSET, 8 * word);
        assert_eq!(BOOT_ASM_HANDOFF_STACK_END_OFFSET, 9 * word);
        assert_eq!(BOOT_ASM_HANDOFF_TRAP_VECTOR_OFFSET, 10 * word);
        assert_eq!(BOOT_ASM_HANDOFF_RUST_ENTRY_OFFSET, 11 * word);
        assert_eq!(BOOT_ASM_HANDOFF_STACK_POINTER_OFFSET, 12 * word);
        assert_eq!(BOOT_ASM_HANDOFF_BOOT_HART_ID_OFFSET, 13 * word);
        assert_eq!(BOOT_ASM_HANDOFF_OBSERVED_HART_ID_OFFSET, 14 * word);
        assert_eq!(BOOT_ASM_HANDOFF_MSTATUS_OFFSET, 15 * word);
        assert_eq!(BOOT_ASM_HANDOFF_MIE_OFFSET, 16 * word);
        assert_eq!(BOOT_ASM_HANDOFF_MTVEC_OFFSET, 17 * word);
        assert_eq!(BOOT_ASM_HANDOFF_MSCRATCH_OFFSET, 18 * word);
        assert_eq!(BOOT_ASM_HANDOFF_SATP_OFFSET, 19 * word);
        assert_eq!(BOOT_ASM_HANDOFF_SIZE, 20 * word);
        assert_eq!(size_of::<BootAsmHandoff>(), 20 * word);
        assert_eq!(align_of::<BootAsmHandoff>(), BOOT_STACK_ALIGNMENT_BYTES);
    }

    #[test]
    fn milestone_trace_rejects_out_of_order_steps() {
        let mut trace = BootMilestoneTrace::new();

        match trace.push(BootMilestone::StackInstalled) {
            Ok(()) => panic!("out-of-order milestone should fail"),
            Err(error) => assert_eq!(
                error,
                BootFailureCode::MilestoneOutOfOrder {
                    expected: BootMilestone::LinkerLayoutValidated,
                    observed: BootMilestone::StackInstalled,
                }
            ),
        }
    }

    #[test]
    fn milestone_trace_accepts_canonical_sequence() {
        let mut trace = BootMilestoneTrace::new();

        for milestone in CANONICAL_BOOT_MILESTONE_SEQUENCE {
            if let Err(error) = trace.push(milestone) {
                panic!("canonical milestone sequence should validate: {error:?}");
            }
        }

        assert_eq!(trace.as_slice(), &CANONICAL_BOOT_MILESTONE_SEQUENCE);
    }
}
