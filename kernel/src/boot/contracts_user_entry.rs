use crate::paging::{ObjectBackedVirtualRegion, PagingMode};
use crate::KernelObjectId;

pub const FIRST_USER_STACK_ALIGNMENT_BYTES: u64 = 16;
pub const SSTATUS_SIE_BIT: usize = 1 << 1;
pub const SSTATUS_SPIE_BIT: usize = 1 << 5;
pub const SSTATUS_SPP_BIT: usize = 1 << 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstUserTrapExpectation {
    pub syscall_selector: usize,
    pub exit_code: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstUserImageLayout {
    pub thread_object_id: KernelObjectId,
    pub paging_mode: PagingMode,
    pub text_region: ObjectBackedVirtualRegion,
    pub data_region: ObjectBackedVirtualRegion,
    pub entry_point: u64,
    pub stack_pointer: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstUserContext {
    pub program_counter: u64,
    pub stack_pointer: u64,
    pub sstatus: usize,
    pub satp: usize,
    pub supervisor_scratch: usize,
    pub argument0: usize,
    pub argument1: usize,
}

impl FirstUserContext {
    #[must_use]
    pub const fn enters_user_mode(self) -> bool {
        (self.sstatus & SSTATUS_SPP_BIT) == 0
    }

    #[must_use]
    pub const fn supervisor_interrupts_masked_during_entry(self) -> bool {
        (self.sstatus & SSTATUS_SIE_BIT) == 0
    }

    #[must_use]
    pub const fn user_interrupts_enabled_after_sret(self) -> bool {
        (self.sstatus & SSTATUS_SPIE_BIT) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstUserExecutionReport {
    pub executed_instructions: u16,
    pub final_program_counter: u64,
    pub syscall_selector: usize,
    pub exit_code: usize,
}
