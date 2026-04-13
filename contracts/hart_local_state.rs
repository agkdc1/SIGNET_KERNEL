use core::mem::{align_of, offset_of, size_of};

pub const HART_LOCAL_STATE_SCHEMA_VERSION: u32 = 1;
pub const HART_LOCAL_MAX_HARTS: usize = 8;
pub const HART_LOCAL_STACK_ALIGNMENT_BYTES: usize = 16;
pub const HART_LOCAL_RECORD_ALIGNMENT_BYTES: usize = 64;
pub const HART_LOCAL_RECORD_MAGIC: usize = 0x4841_5254_4c4f_434c;

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HartLocalRecord {
    pub magic: usize,
    pub hart_id: usize,
    pub boot_stack_start: usize,
    pub boot_stack_top: usize,
    pub trap_stack_top: usize,
    pub supervisor_scratch_value: usize,
    pub flags: usize,
    /// Snapshot of the per-hart deferred IPI bitmask. Runtime storage for this
    /// field must use atomic bitwise operations when remote harts can signal it.
    pub deferred_ipi_bits: usize,
}

impl HartLocalRecord {
    #[must_use]
    pub const fn uninitialized() -> Self {
        Self {
            magic: 0,
            hart_id: 0,
            boot_stack_start: 0,
            boot_stack_top: 0,
            trap_stack_top: 0,
            supervisor_scratch_value: 0,
            flags: 0,
            deferred_ipi_bits: 0,
        }
    }

    #[must_use]
    pub const fn is_initialized(self) -> bool {
        self.magic == HART_LOCAL_RECORD_MAGIC
    }
}

pub const HART_LOCAL_RECORD_SIZE: usize = size_of::<HartLocalRecord>();
pub const HART_LOCAL_RECORD_ALIGNMENT: usize = align_of::<HartLocalRecord>();
pub const HART_LOCAL_RECORD_MAGIC_OFFSET: usize = offset_of!(HartLocalRecord, magic);
pub const HART_LOCAL_RECORD_HART_ID_OFFSET: usize = offset_of!(HartLocalRecord, hart_id);
pub const HART_LOCAL_RECORD_BOOT_STACK_START_OFFSET: usize =
    offset_of!(HartLocalRecord, boot_stack_start);
pub const HART_LOCAL_RECORD_BOOT_STACK_TOP_OFFSET: usize =
    offset_of!(HartLocalRecord, boot_stack_top);
pub const HART_LOCAL_RECORD_TRAP_STACK_TOP_OFFSET: usize =
    offset_of!(HartLocalRecord, trap_stack_top);
pub const HART_LOCAL_RECORD_SUPERVISOR_SCRATCH_VALUE_OFFSET: usize =
    offset_of!(HartLocalRecord, supervisor_scratch_value);
pub const HART_LOCAL_RECORD_FLAGS_OFFSET: usize = offset_of!(HartLocalRecord, flags);
pub const HART_LOCAL_RECORD_DEFERRED_IPI_BITS_OFFSET: usize =
    offset_of!(HartLocalRecord, deferred_ipi_bits);

const _: [(); HART_LOCAL_RECORD_ALIGNMENT_BYTES] = [(); HART_LOCAL_RECORD_ALIGNMENT];
const _: [(); 0] = [(); HART_LOCAL_RECORD_SIZE % HART_LOCAL_RECORD_ALIGNMENT_BYTES];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HartLocalInit {
    pub hart_id: usize,
    pub boot_stack_start: usize,
    pub boot_stack_top: usize,
    pub trap_stack_top: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HartStackAssignment {
    pub hart_id: usize,
    pub stack_start: usize,
    pub stack_top: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HartLocalError {
    HartIdOutOfRange {
        hart_id: usize,
        max_harts: usize,
    },
    StackRangeInvalid {
        stack_start: usize,
        stack_top: usize,
    },
    StackMisaligned {
        address: usize,
        required_alignment: usize,
    },
    StackAssignmentOverflow {
        hart_id: usize,
        stack_bytes: usize,
    },
    ScratchPointerInvalid {
        scratch_value: usize,
    },
    RecordUninitialized {
        hart_id: usize,
    },
    RecordHartMismatch {
        expected_hart_id: usize,
        observed_hart_id: usize,
    },
}

#[must_use]
pub fn hart_local_record_pointer(record: &HartLocalRecord) -> usize {
    record as *const HartLocalRecord as usize
}

pub fn validate_hart_id(hart_id: usize) -> Result<(), HartLocalError> {
    if hart_id >= HART_LOCAL_MAX_HARTS {
        return Err(HartLocalError::HartIdOutOfRange {
            hart_id,
            max_harts: HART_LOCAL_MAX_HARTS,
        });
    }
    Ok(())
}

pub fn validate_stack_range(stack_start: usize, stack_top: usize) -> Result<(), HartLocalError> {
    if stack_start >= stack_top {
        return Err(HartLocalError::StackRangeInvalid {
            stack_start,
            stack_top,
        });
    }
    if !stack_start.is_multiple_of(HART_LOCAL_STACK_ALIGNMENT_BYTES) {
        return Err(HartLocalError::StackMisaligned {
            address: stack_start,
            required_alignment: HART_LOCAL_STACK_ALIGNMENT_BYTES,
        });
    }
    if !stack_top.is_multiple_of(HART_LOCAL_STACK_ALIGNMENT_BYTES) {
        return Err(HartLocalError::StackMisaligned {
            address: stack_top,
            required_alignment: HART_LOCAL_STACK_ALIGNMENT_BYTES,
        });
    }
    Ok(())
}

pub fn assign_hart_boot_stack(
    hart_id: usize,
    stack_region_start: usize,
    stack_region_top: usize,
    stack_bytes_per_hart: usize,
) -> Result<HartStackAssignment, HartLocalError> {
    validate_hart_id(hart_id)?;
    validate_stack_range(stack_region_start, stack_region_top)?;
    if stack_bytes_per_hart == 0
        || !stack_bytes_per_hart.is_multiple_of(HART_LOCAL_STACK_ALIGNMENT_BYTES)
    {
        return Err(HartLocalError::StackMisaligned {
            address: stack_bytes_per_hart,
            required_alignment: HART_LOCAL_STACK_ALIGNMENT_BYTES,
        });
    }

    let top_offset = hart_id.checked_mul(stack_bytes_per_hart).ok_or(
        HartLocalError::StackAssignmentOverflow {
            hart_id,
            stack_bytes: stack_bytes_per_hart,
        },
    )?;
    let stack_top = stack_region_top.checked_sub(top_offset).ok_or(
        HartLocalError::StackAssignmentOverflow {
            hart_id,
            stack_bytes: stack_bytes_per_hart,
        },
    )?;
    let stack_start = stack_top.checked_sub(stack_bytes_per_hart).ok_or(
        HartLocalError::StackAssignmentOverflow {
            hart_id,
            stack_bytes: stack_bytes_per_hart,
        },
    )?;
    if stack_start < stack_region_start {
        return Err(HartLocalError::StackRangeInvalid {
            stack_start,
            stack_top,
        });
    }

    Ok(HartStackAssignment {
        hart_id,
        stack_start,
        stack_top,
    })
}

pub fn validate_hart_local_init(init: HartLocalInit) -> Result<(), HartLocalError> {
    validate_hart_id(init.hart_id)?;
    validate_stack_range(init.boot_stack_start, init.boot_stack_top)?;
    if init.trap_stack_top < init.boot_stack_start || init.trap_stack_top > init.boot_stack_top {
        return Err(HartLocalError::StackRangeInvalid {
            stack_start: init.boot_stack_start,
            stack_top: init.trap_stack_top,
        });
    }
    if !init
        .trap_stack_top
        .is_multiple_of(HART_LOCAL_STACK_ALIGNMENT_BYTES)
    {
        return Err(HartLocalError::StackMisaligned {
            address: init.trap_stack_top,
            required_alignment: HART_LOCAL_STACK_ALIGNMENT_BYTES,
        });
    }
    Ok(())
}

pub fn validate_hart_local_record(
    record: HartLocalRecord,
    expected_hart_id: usize,
) -> Result<(), HartLocalError> {
    if !record.is_initialized() {
        return Err(HartLocalError::RecordUninitialized {
            hart_id: expected_hart_id,
        });
    }
    if record.hart_id != expected_hart_id {
        return Err(HartLocalError::RecordHartMismatch {
            expected_hart_id,
            observed_hart_id: record.hart_id,
        });
    }
    validate_hart_local_init(HartLocalInit {
        hart_id: record.hart_id,
        boot_stack_start: record.boot_stack_start,
        boot_stack_top: record.boot_stack_top,
        trap_stack_top: record.trap_stack_top,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        assign_hart_boot_stack, validate_hart_local_record, HartLocalError, HartLocalRecord,
        HART_LOCAL_MAX_HARTS, HART_LOCAL_RECORD_ALIGNMENT, HART_LOCAL_RECORD_ALIGNMENT_BYTES,
        HART_LOCAL_RECORD_HART_ID_OFFSET, HART_LOCAL_RECORD_MAGIC, HART_LOCAL_RECORD_MAGIC_OFFSET,
        HART_LOCAL_RECORD_SIZE, HART_LOCAL_RECORD_TRAP_STACK_TOP_OFFSET,
    };

    #[test]
    fn layout_is_stable_for_assembly_accessors() {
        assert_eq!(
            HART_LOCAL_RECORD_ALIGNMENT,
            HART_LOCAL_RECORD_ALIGNMENT_BYTES
        );
        assert_eq!(
            HART_LOCAL_RECORD_SIZE % HART_LOCAL_RECORD_ALIGNMENT_BYTES,
            0
        );
        assert_eq!(HART_LOCAL_RECORD_MAGIC_OFFSET, 0);
        assert_eq!(
            HART_LOCAL_RECORD_HART_ID_OFFSET,
            core::mem::size_of::<usize>()
        );
        assert_eq!(
            HART_LOCAL_RECORD_TRAP_STACK_TOP_OFFSET,
            4 * core::mem::size_of::<usize>()
        );
    }

    #[test]
    fn stack_assignment_is_per_hart_and_descends_from_top() {
        let hart0 =
            assign_hart_boot_stack(0, 0x8000, 0xA000, 0x1000).expect("hart 0 stack should assign");
        let hart1 =
            assign_hart_boot_stack(1, 0x8000, 0xA000, 0x1000).expect("hart 1 stack should assign");

        assert_eq!(hart0.stack_start, 0x9000);
        assert_eq!(hart0.stack_top, 0xA000);
        assert_eq!(hart1.stack_start, 0x8000);
        assert_eq!(hart1.stack_top, 0x9000);
    }

    #[test]
    fn out_of_range_hart_is_rejected() {
        let failure = assign_hart_boot_stack(HART_LOCAL_MAX_HARTS, 0x8000, 0xA000, 0x1000)
            .expect_err("hart outside bounded table must fail");
        assert_eq!(
            failure,
            HartLocalError::HartIdOutOfRange {
                hart_id: HART_LOCAL_MAX_HARTS,
                max_harts: HART_LOCAL_MAX_HARTS,
            }
        );
    }

    #[test]
    fn record_validation_checks_magic_and_identity() {
        let record = HartLocalRecord {
            magic: HART_LOCAL_RECORD_MAGIC,
            hart_id: 2,
            boot_stack_start: 0x8000,
            boot_stack_top: 0x9000,
            trap_stack_top: 0x9000,
            supervisor_scratch_value: 0x100,
            flags: 0,
            deferred_ipi_bits: 0,
        };

        assert!(validate_hart_local_record(record, 2).is_ok());
        assert!(matches!(
            validate_hart_local_record(HartLocalRecord::uninitialized(), 2),
            Err(HartLocalError::RecordUninitialized { hart_id: 2 })
        ));
    }
}
