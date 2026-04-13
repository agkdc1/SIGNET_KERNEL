use core::marker::PhantomData;
use core::ptr::{read_volatile, write_volatile};

use crate::microkernel_contracts::fence::DataFenceToken;
use crate::microkernel_contracts::hal::HalInterface;

pub struct MmioAccessor<'a, H: HalInterface> {
    hal: &'a H,
    _marker: PhantomData<&'a H>,
}

impl<'a, H: HalInterface> MmioAccessor<'a, H> {
    #[must_use]
    pub const fn new(hal: &'a H) -> Self {
        Self {
            hal,
            _marker: PhantomData,
        }
    }

    /// Performs a volatile 32-bit MMIO read bracketed by approved fence tokens.
    ///
    /// # Safety
    ///
    /// `address` must be valid for aligned 32-bit MMIO reads for the duration of
    /// the access, and the caller must ensure that the target register semantics
    /// permit a volatile read at this point in the execution.
    pub unsafe fn read32<Before, After>(
        &self,
        address: *const u32,
        before: Before,
        after: After,
    ) -> u32
    where
        Before: DataFenceToken,
        After: DataFenceToken,
    {
        self.hal.fence(before);
        let value = unsafe { read_volatile(address) };
        self.hal.fence(after);
        value
    }

    /// Performs a volatile 32-bit MMIO write bracketed by approved fence tokens.
    ///
    /// # Safety
    ///
    /// `address` must be valid for aligned 32-bit MMIO writes for the duration of
    /// the access, and the caller must ensure that writing `value` is valid for
    /// the target register at this point in the execution.
    pub unsafe fn write32<Before, After>(
        &self,
        address: *mut u32,
        value: u32,
        before: Before,
        after: After,
    ) where
        Before: DataFenceToken,
        After: DataFenceToken,
    {
        self.hal.fence(before);
        unsafe { write_volatile(address, value) };
        self.hal.fence(after);
    }

    /// Performs a volatile 64-bit MMIO read bracketed by approved fence tokens.
    ///
    /// # Safety
    ///
    /// `address` must be valid for aligned 64-bit MMIO reads for the duration of
    /// the access, and the caller must ensure that the target register semantics
    /// permit a volatile read at this point in the execution.
    pub unsafe fn read64<Before, After>(
        &self,
        address: *const u64,
        before: Before,
        after: After,
    ) -> u64
    where
        Before: DataFenceToken,
        After: DataFenceToken,
    {
        self.hal.fence(before);
        let value = unsafe { read_volatile(address) };
        self.hal.fence(after);
        value
    }

    /// Performs a volatile 64-bit MMIO write bracketed by approved fence tokens.
    ///
    /// # Safety
    ///
    /// `address` must be valid for aligned 64-bit MMIO writes for the duration of
    /// the access, and the caller must ensure that writing `value` is valid for
    /// the target register at this point in the execution.
    pub unsafe fn write64<Before, After>(
        &self,
        address: *mut u64,
        value: u64,
        before: Before,
        after: After,
    ) where
        Before: DataFenceToken,
        After: DataFenceToken,
    {
        self.hal.fence(before);
        unsafe { write_volatile(address, value) };
        self.hal.fence(after);
    }
}

#[cfg(test)]
mod tests {
    use crate::microkernel_contracts::fence::{
        DeviceInputFence, DeviceOutputFence, ReadWriteFence,
    };

    use crate::arch::riscv64::backend::RiscvCsrHal;

    use super::MmioAccessor;

    #[test]
    fn host_mmio_accesses_round_trip_values() {
        let hal = RiscvCsrHal::new();
        let accessor = MmioAccessor::new(&hal);
        let mut cell = 0_u32;

        unsafe {
            accessor.write32(
                core::ptr::addr_of_mut!(cell),
                0xDEAD_BEEF,
                DeviceOutputFence,
                ReadWriteFence,
            );
            let value =
                accessor.read32(core::ptr::addr_of!(cell), DeviceInputFence, ReadWriteFence);
            assert_eq!(value, 0xDEAD_BEEF);
        }
    }
}
