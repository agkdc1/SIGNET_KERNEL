use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::microkernel_contracts::hart_local::{
    validate_hart_local_init, HartLocalError, HartLocalInit, HartLocalRecord, HART_LOCAL_MAX_HARTS,
    HART_LOCAL_RECORD_ALIGNMENT_BYTES, HART_LOCAL_RECORD_DEFERRED_IPI_BITS_OFFSET,
    HART_LOCAL_RECORD_MAGIC,
};
use crate::microkernel_contracts::riscv_csr::Sscratch;
use crate::microkernel_contracts::riscv_hal::RiscvHal;

#[repr(C, align(64))]
pub struct AtomicHartLocalRecord {
    magic: AtomicUsize,
    hart_id: AtomicUsize,
    boot_stack_start: AtomicUsize,
    boot_stack_top: AtomicUsize,
    trap_stack_top: AtomicUsize,
    supervisor_scratch_value: AtomicUsize,
    flags: AtomicUsize,
    deferred_ipi_bits: AtomicUsize,
}

impl AtomicHartLocalRecord {
    pub const fn new() -> Self {
        Self {
            magic: AtomicUsize::new(0),
            hart_id: AtomicUsize::new(0),
            boot_stack_start: AtomicUsize::new(0),
            boot_stack_top: AtomicUsize::new(0),
            trap_stack_top: AtomicUsize::new(0),
            supervisor_scratch_value: AtomicUsize::new(0),
            flags: AtomicUsize::new(0),
            deferred_ipi_bits: AtomicUsize::new(0),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> HartLocalRecord {
        HartLocalRecord {
            magic: self.magic.load(Ordering::Acquire),
            hart_id: self.hart_id.load(Ordering::Acquire),
            boot_stack_start: self.boot_stack_start.load(Ordering::Acquire),
            boot_stack_top: self.boot_stack_top.load(Ordering::Acquire),
            trap_stack_top: self.trap_stack_top.load(Ordering::Acquire),
            supervisor_scratch_value: self.supervisor_scratch_value.load(Ordering::Acquire),
            flags: self.flags.load(Ordering::Acquire),
            deferred_ipi_bits: self.deferred_ipi_bits.load(Ordering::Acquire),
        }
    }

    fn initialize(&self, init: HartLocalInit, scratch_value: usize) {
        self.hart_id.store(init.hart_id, Ordering::Release);
        self.boot_stack_start
            .store(init.boot_stack_start, Ordering::Release);
        self.boot_stack_top
            .store(init.boot_stack_top, Ordering::Release);
        self.trap_stack_top
            .store(init.trap_stack_top, Ordering::Release);
        self.supervisor_scratch_value
            .store(scratch_value, Ordering::Release);
        self.flags.store(0, Ordering::Release);
        self.deferred_ipi_bits.store(0, Ordering::Release);
        self.magic.store(HART_LOCAL_RECORD_MAGIC, Ordering::Release);
    }

    fn signal_deferred_ipi(&self, bits: usize) -> usize {
        self.deferred_ipi_bits.fetch_or(bits, Ordering::Release)
    }

    fn take_deferred_ipi_bits(&self) -> usize {
        self.deferred_ipi_bits.swap(0, Ordering::AcqRel)
    }

    fn pending_deferred_ipi_bits(&self) -> usize {
        self.deferred_ipi_bits.load(Ordering::Acquire)
    }
}

impl Default for AtomicHartLocalRecord {
    fn default() -> Self {
        Self::new()
    }
}

static HART_LOCAL_RECORDS: [AtomicHartLocalRecord; HART_LOCAL_MAX_HARTS] =
    [const { AtomicHartLocalRecord::new() }; HART_LOCAL_MAX_HARTS];

const _: [(); HART_LOCAL_RECORD_ALIGNMENT_BYTES] = [(); align_of::<AtomicHartLocalRecord>()];
const _: [(); 0] = [(); size_of::<AtomicHartLocalRecord>() % HART_LOCAL_RECORD_ALIGNMENT_BYTES];
const _: [(); HART_LOCAL_RECORD_DEFERRED_IPI_BITS_OFFSET] =
    [(); offset_of!(AtomicHartLocalRecord, deferred_ipi_bits)];

pub fn hart_local_record_address(hart_id: usize) -> Result<usize, HartLocalError> {
    let record = HART_LOCAL_RECORDS
        .get(hart_id)
        .ok_or(HartLocalError::HartIdOutOfRange {
            hart_id,
            max_harts: HART_LOCAL_MAX_HARTS,
        })?;
    Ok(record as *const AtomicHartLocalRecord as usize)
}

pub fn install_hart_local_after_rust_entry<H>(
    hal: &H,
    init: HartLocalInit,
) -> Result<HartLocalRecord, HartLocalError>
where
    H: RiscvHal,
{
    validate_hart_local_init(init)?;
    let record = HART_LOCAL_RECORDS
        .get(init.hart_id)
        .ok_or(HartLocalError::HartIdOutOfRange {
            hart_id: init.hart_id,
            max_harts: HART_LOCAL_MAX_HARTS,
        })?;
    let scratch_value = record as *const AtomicHartLocalRecord as usize;

    record.initialize(init, scratch_value);
    hal.write_csr::<Sscratch>(scratch_value);

    Ok(record.snapshot())
}

pub fn refresh_current_hart_scratch<H>(
    hal: &H,
    hart_id: usize,
) -> Result<HartLocalRecord, HartLocalError>
where
    H: RiscvHal,
{
    let scratch_value = hart_local_record_address(hart_id)?;
    hal.write_csr::<Sscratch>(scratch_value);
    current_hart_local_from_sscratch(hal)
}

pub fn current_hart_local_from_sscratch<H>(hal: &H) -> Result<HartLocalRecord, HartLocalError>
where
    H: RiscvHal,
{
    let scratch_value = hal.read_csr::<Sscratch>();
    current_hart_local_from_scratch_value(scratch_value)
}

pub fn current_hart_local_from_scratch_value(
    scratch_value: usize,
) -> Result<HartLocalRecord, HartLocalError> {
    for record in &HART_LOCAL_RECORDS {
        if record as *const AtomicHartLocalRecord as usize == scratch_value {
            let snapshot = record.snapshot();
            if !snapshot.is_initialized() {
                return Err(HartLocalError::RecordUninitialized {
                    hart_id: snapshot.hart_id,
                });
            }
            if snapshot.supervisor_scratch_value != scratch_value {
                return Err(HartLocalError::ScratchPointerInvalid { scratch_value });
            }
            return Ok(snapshot);
        }
    }
    Err(HartLocalError::ScratchPointerInvalid { scratch_value })
}

pub fn current_hart_id_from_sscratch<H>(hal: &H) -> Result<usize, HartLocalError>
where
    H: RiscvHal,
{
    current_hart_local_from_sscratch(hal).map(|record| record.hart_id)
}

pub fn signal_deferred_ipi(hart_id: usize, bits: usize) -> Result<usize, HartLocalError> {
    let record = HART_LOCAL_RECORDS
        .get(hart_id)
        .ok_or(HartLocalError::HartIdOutOfRange {
            hart_id,
            max_harts: HART_LOCAL_MAX_HARTS,
        })?;
    Ok(record.signal_deferred_ipi(bits))
}

pub fn take_deferred_ipi_bits(hart_id: usize) -> Result<usize, HartLocalError> {
    let record = HART_LOCAL_RECORDS
        .get(hart_id)
        .ok_or(HartLocalError::HartIdOutOfRange {
            hart_id,
            max_harts: HART_LOCAL_MAX_HARTS,
        })?;
    Ok(record.take_deferred_ipi_bits())
}

pub fn pending_deferred_ipi_bits(hart_id: usize) -> Result<usize, HartLocalError> {
    let record = HART_LOCAL_RECORDS
        .get(hart_id)
        .ok_or(HartLocalError::HartIdOutOfRange {
            hart_id,
            max_harts: HART_LOCAL_MAX_HARTS,
        })?;
    Ok(record.pending_deferred_ipi_bits())
}

#[cfg(all(test, not(any(target_arch = "riscv32", target_arch = "riscv64"))))]
mod tests {
    use super::{
        current_hart_id_from_sscratch, current_hart_local_from_scratch_value,
        current_hart_local_from_sscratch, install_hart_local_after_rust_entry,
        refresh_current_hart_scratch, signal_deferred_ipi, take_deferred_ipi_bits,
    };
    use crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore;
    use crate::microkernel_contracts::hart_local::{HartLocalInit, HART_LOCAL_RECORD_MAGIC};
    use crate::microkernel_contracts::riscv_csr::Sscratch;
    use crate::microkernel_contracts::riscv_hal::RiscvHal;

    #[test]
    fn install_programs_sscratch_to_hart_local_record() {
        let hal = RiscvHalCore::new();
        let record = install_hart_local_after_rust_entry(
            &hal,
            HartLocalInit {
                hart_id: 0,
                boot_stack_start: 0x8000,
                boot_stack_top: 0x9000,
                trap_stack_top: 0x9000,
            },
        )
        .expect("hart-local install should succeed");

        assert_eq!(record.magic, HART_LOCAL_RECORD_MAGIC);
        assert_eq!(record.hart_id, 0);
        assert_eq!(hal.read_csr::<Sscratch>(), record.supervisor_scratch_value);
        assert_eq!(current_hart_id_from_sscratch(&hal), Ok(0));
    }

    #[test]
    fn accessor_rejects_non_hart_local_scratch() {
        let hal = RiscvHalCore::new();
        hal.write_csr::<Sscratch>(0xDEAD_BEEF);

        assert!(current_hart_local_from_sscratch(&hal).is_err());
    }

    #[test]
    fn accessor_accepts_saved_scratch_value() {
        let hal = RiscvHalCore::new();
        let installed = install_hart_local_after_rust_entry(
            &hal,
            HartLocalInit {
                hart_id: 2,
                boot_stack_start: 0xC000,
                boot_stack_top: 0xD000,
                trap_stack_top: 0xD000,
            },
        )
        .expect("hart-local install should succeed");

        let restored = current_hart_local_from_scratch_value(installed.supervisor_scratch_value)
            .expect("saved scratch should resolve");

        assert_eq!(restored.hart_id, 2);
    }

    #[test]
    fn refresh_reinstalls_existing_hart_pointer() {
        let hal = RiscvHalCore::new();
        install_hart_local_after_rust_entry(
            &hal,
            HartLocalInit {
                hart_id: 1,
                boot_stack_start: 0xA000,
                boot_stack_top: 0xB000,
                trap_stack_top: 0xB000,
            },
        )
        .expect("hart-local install should succeed");

        hal.write_csr::<Sscratch>(0);
        let refreshed = refresh_current_hart_scratch(&hal, 1).expect("refresh should succeed");

        assert_eq!(refreshed.hart_id, 1);
        assert_eq!(
            hal.read_csr::<Sscratch>(),
            refreshed.supervisor_scratch_value
        );
    }

    #[test]
    fn deferred_ipi_bits_are_atomic_and_drained_at_safe_point() {
        let hal = RiscvHalCore::new();
        install_hart_local_after_rust_entry(
            &hal,
            HartLocalInit {
                hart_id: 2,
                boot_stack_start: 0xC000,
                boot_stack_top: 0xD000,
                trap_stack_top: 0xD000,
            },
        )
        .expect("hart-local install should succeed");

        assert_eq!(signal_deferred_ipi(2, 0b0010), Ok(0));
        assert_eq!(signal_deferred_ipi(2, 0b1000), Ok(0b0010));
        assert_eq!(take_deferred_ipi_bits(2), Ok(0b1010));
        assert_eq!(take_deferred_ipi_bits(2), Ok(0));
    }
}
