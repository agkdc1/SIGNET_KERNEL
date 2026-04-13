use core::marker::PhantomData;

use crate::microkernel_contracts::riscv_fence::DataFenceToken;
use crate::microkernel_contracts::riscv_hal::RiscvHal;
use vcell::VolatileCell;

pub struct MmioAccessor<'a, H: RiscvHal> {
    hal: &'a H,
    _marker: PhantomData<&'a H>,
}

impl<'a, H: RiscvHal> MmioAccessor<'a, H> {
    #[must_use]
    pub const fn new(hal: &'a H) -> Self {
        Self {
            hal,
            _marker: PhantomData,
        }
    }

    /// Performs a volatile 32-bit MMIO read bracketed by approved fences.
    /// `VolatileCell` is the audited boundary for volatile aliasing so this crate can
    /// keep `unsafe` and raw-pointer MMIO operations out of the HAL implementation.
    pub fn read32<Before, After>(
        &self,
        register: &VolatileCell<u32>,
        before: Before,
        after: After,
    ) -> u32
    where
        Before: DataFenceToken,
        After: DataFenceToken,
    {
        self.hal.fence(before);
        let value = register.get();
        self.hal.fence(after);
        value
    }

    /// Performs a volatile 32-bit MMIO write bracketed by approved fences.
    pub fn write32<Before, After>(
        &self,
        register: &VolatileCell<u32>,
        value: u32,
        before: Before,
        after: After,
    ) where
        Before: DataFenceToken,
        After: DataFenceToken,
    {
        self.hal.fence(before);
        register.set(value);
        self.hal.fence(after);
    }
}

#[cfg(all(test, not(any(target_arch = "riscv32", target_arch = "riscv64"))))]
mod tests {
    use crate::microkernel_contracts::riscv_fence::{
        DataFenceOrdering, FenceAcqRel, FenceLoadLoad,
    };
    use vcell::VolatileCell;

    use crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore;

    use super::MmioAccessor;

    #[test]
    fn host_mmio_accesses_round_trip_values() {
        let hal = RiscvHalCore::new();
        let accessor = MmioAccessor::new(&hal);
        let cell = VolatileCell::new(0_u32);

        accessor.write32(&cell, 0xDEAD_BEEF, FenceAcqRel, FenceAcqRel);
        let value = accessor.read32(&cell, FenceLoadLoad, FenceAcqRel);
        assert_eq!(value, 0xDEAD_BEEF);

        assert_eq!(
            hal.last_data_fence_ordering(),
            DataFenceOrdering::AcquireRelease
        );
    }
}
