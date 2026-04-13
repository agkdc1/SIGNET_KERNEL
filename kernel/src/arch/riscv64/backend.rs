use crate::microkernel_contracts::csr::{CsrValue, ReadWriteCsr, ReadableCsr, WritableCsr};
use crate::microkernel_contracts::fence::{
    DataFenceToken, InstructionFenceToken, SupervisorFenceToken,
};
use crate::microkernel_contracts::hal::HalInterface;

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate std as host;

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
mod imp {
    use core::arch::asm;
    use core::marker::PhantomData;

    use crate::microkernel_contracts::csr::{CsrValue, ReadWriteCsr, ReadableCsr, WritableCsr};
    use crate::microkernel_contracts::fence::{
        DataFenceKind, DataFenceToken, InstructionFenceToken, SupervisorFenceToken,
    };

    pub struct RiscvCsrHal {
        _marker: PhantomData<()>,
    }

    impl Default for RiscvCsrHal {
        fn default() -> Self {
            Self::new()
        }
    }

    impl RiscvCsrHal {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                _marker: PhantomData,
            }
        }

        pub fn read_csr<R>(&self) -> CsrValue
        where
            R: ReadableCsr,
        {
            let value: usize;
            unsafe {
                asm!(
                    "csrrs {value}, {csr}, x0",
                    value = out(reg) value,
                    csr = const R::ADDRESS,
                    options(nostack, preserves_flags),
                );
            }
            value
        }

        pub fn write_csr<R>(&self, value: CsrValue)
        where
            R: WritableCsr,
        {
            unsafe {
                asm!(
                    "csrrw x0, {csr}, {value}",
                    csr = const R::ADDRESS,
                    value = in(reg) value,
                    options(nostack, preserves_flags),
                );
            }
        }

        pub fn swap_csr<R>(&self, value: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let previous: usize;
            unsafe {
                asm!(
                    "csrrw {previous}, {csr}, {value}",
                    previous = out(reg) previous,
                    csr = const R::ADDRESS,
                    value = in(reg) value,
                    options(nostack, preserves_flags),
                );
            }
            previous
        }

        pub fn set_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let previous: usize;
            unsafe {
                asm!(
                    "csrrs {previous}, {csr}, {mask}",
                    previous = out(reg) previous,
                    csr = const R::ADDRESS,
                    mask = in(reg) mask,
                    options(nostack, preserves_flags),
                );
            }
            previous
        }

        pub fn clear_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let previous: usize;
            unsafe {
                asm!(
                    "csrrc {previous}, {csr}, {mask}",
                    previous = out(reg) previous,
                    csr = const R::ADDRESS,
                    mask = in(reg) mask,
                    options(nostack, preserves_flags),
                );
            }
            previous
        }

        pub fn fence<F>(&self, _token: F)
        where
            F: DataFenceToken,
        {
            unsafe {
                match F::KIND {
                    DataFenceKind::Read => asm!("fence r, r", options(nostack, preserves_flags)),
                    DataFenceKind::Write => asm!("fence w, w", options(nostack, preserves_flags)),
                    DataFenceKind::ReadWrite => {
                        asm!("fence rw, rw", options(nostack, preserves_flags))
                    }
                    DataFenceKind::DeviceInput => {
                        asm!("fence i, i", options(nostack, preserves_flags))
                    }
                    DataFenceKind::DeviceOutput => {
                        asm!("fence o, o", options(nostack, preserves_flags))
                    }
                    DataFenceKind::DeviceIo => {
                        asm!("fence io, io", options(nostack, preserves_flags))
                    }
                    DataFenceKind::Full => {
                        asm!("fence iorw, iorw", options(nostack, preserves_flags))
                    }
                }
            }
        }

        pub fn fence_i<F>(&self, _token: F)
        where
            F: InstructionFenceToken,
        {
            unsafe {
                asm!("fence.i", options(nostack, preserves_flags));
            }
        }

        pub fn sfence_vma_all<F>(&self, _token: F)
        where
            F: SupervisorFenceToken,
        {
            unsafe {
                asm!("sfence.vma x0, x0", options(nostack, preserves_flags));
            }
        }

        pub fn sfence_vma_vaddr<F>(&self, _token: F, vaddr: usize)
        where
            F: SupervisorFenceToken,
        {
            unsafe {
                asm!(
                    "sfence.vma {vaddr}, x0",
                    vaddr = in(reg) vaddr,
                    options(nostack, preserves_flags),
                );
            }
        }

        pub fn sfence_vma_asid<F>(&self, _token: F, asid: usize)
        where
            F: SupervisorFenceToken,
        {
            unsafe {
                asm!(
                    "sfence.vma x0, {asid}",
                    asid = in(reg) asid,
                    options(nostack, preserves_flags),
                );
            }
        }

        pub fn sfence_vma<F>(&self, _token: F, vaddr: usize, asid: usize)
        where
            F: SupervisorFenceToken,
        {
            unsafe {
                asm!(
                    "sfence.vma {vaddr}, {asid}",
                    vaddr = in(reg) vaddr,
                    asid = in(reg) asid,
                    options(nostack, preserves_flags),
                );
            }
        }

        pub fn wfi(&self) {
            unsafe {
                // `wfi` itself does not perform a memory access, but claiming `nomem`
                // would permit the compiler to move surrounding memory operations across
                // the sleep boundary. Keep the compiler-side ordering conservative here.
                asm!("wfi", options(nostack, preserves_flags));
            }
        }
    }
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
mod imp {
    use super::host::collections::BTreeMap;
    use super::host::sync::RwLock;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use crate::microkernel_contracts::csr::{CsrValue, ReadWriteCsr, ReadableCsr, WritableCsr};
    use crate::microkernel_contracts::fence::{
        DataFenceKind, DataFenceToken, InstructionFenceToken, SupervisorFenceToken,
    };

    pub struct RiscvCsrHal {
        csrs: RwLock<BTreeMap<u16, usize>>,
        fence_i_count: AtomicUsize,
        sfence_vma_count: AtomicUsize,
        wfi_count: AtomicUsize,
        last_fence: AtomicUsize,
    }

    impl Default for RiscvCsrHal {
        fn default() -> Self {
            Self::new()
        }
    }

    impl RiscvCsrHal {
        #[must_use]
        pub fn new() -> Self {
            Self {
                csrs: RwLock::new(BTreeMap::new()),
                fence_i_count: AtomicUsize::new(0),
                sfence_vma_count: AtomicUsize::new(0),
                wfi_count: AtomicUsize::new(0),
                last_fence: AtomicUsize::new(DataFenceKind::Full as usize),
            }
        }

        pub fn read_csr<R>(&self) -> CsrValue
        where
            R: ReadableCsr,
        {
            let guard = match self.csrs.read() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.get(&R::ADDRESS).copied().unwrap_or_default()
        }

        pub fn write_csr<R>(&self, value: CsrValue)
        where
            R: WritableCsr,
        {
            let mut guard = match self.csrs.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.insert(R::ADDRESS, value);
        }

        pub fn swap_csr<R>(&self, value: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let mut guard = match self.csrs.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let previous = guard.get(&R::ADDRESS).copied().unwrap_or_default();
            guard.insert(R::ADDRESS, value);
            previous
        }

        pub fn set_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let mut guard = match self.csrs.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let previous = guard.get(&R::ADDRESS).copied().unwrap_or_default();
            guard.insert(R::ADDRESS, previous | mask);
            previous
        }

        pub fn clear_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let mut guard = match self.csrs.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let previous = guard.get(&R::ADDRESS).copied().unwrap_or_default();
            guard.insert(R::ADDRESS, previous & !mask);
            previous
        }

        pub fn fence<F>(&self, _token: F)
        where
            F: DataFenceToken,
        {
            self.last_fence.store(F::KIND as usize, Ordering::SeqCst);
        }

        pub fn fence_i<F>(&self, _token: F)
        where
            F: InstructionFenceToken,
        {
            self.fence_i_count.fetch_add(1, Ordering::SeqCst);
        }

        pub fn sfence_vma_all<F>(&self, _token: F)
        where
            F: SupervisorFenceToken,
        {
            self.sfence_vma_count.fetch_add(1, Ordering::SeqCst);
        }

        pub fn sfence_vma_vaddr<F>(&self, _token: F, _vaddr: usize)
        where
            F: SupervisorFenceToken,
        {
            self.sfence_vma_count.fetch_add(1, Ordering::SeqCst);
        }

        pub fn sfence_vma_asid<F>(&self, _token: F, _asid: usize)
        where
            F: SupervisorFenceToken,
        {
            self.sfence_vma_count.fetch_add(1, Ordering::SeqCst);
        }

        pub fn sfence_vma<F>(&self, _token: F, _vaddr: usize, _asid: usize)
        where
            F: SupervisorFenceToken,
        {
            self.sfence_vma_count.fetch_add(1, Ordering::SeqCst);
        }

        pub fn wfi(&self) {
            self.wfi_count.fetch_add(1, Ordering::SeqCst);
        }

        #[cfg(test)]
        pub fn last_fence_kind(&self) -> DataFenceKind {
            match self.last_fence.load(Ordering::SeqCst) {
                0 => DataFenceKind::Read,
                1 => DataFenceKind::Write,
                2 => DataFenceKind::ReadWrite,
                3 => DataFenceKind::DeviceInput,
                4 => DataFenceKind::DeviceOutput,
                5 => DataFenceKind::DeviceIo,
                _ => DataFenceKind::Full,
            }
        }

        #[cfg(test)]
        pub fn fence_i_count(&self) -> usize {
            self.fence_i_count.load(Ordering::SeqCst)
        }

        #[cfg(test)]
        pub fn sfence_vma_count(&self) -> usize {
            self.sfence_vma_count.load(Ordering::SeqCst)
        }

        #[cfg(test)]
        pub fn wfi_count(&self) -> usize {
            self.wfi_count.load(Ordering::SeqCst)
        }
    }
}

pub use imp::RiscvCsrHal;

impl HalInterface for RiscvCsrHal {
    fn read_csr<R>(&self) -> CsrValue
    where
        R: ReadableCsr,
    {
        imp::RiscvCsrHal::read_csr::<R>(self)
    }

    fn write_csr<R>(&self, value: CsrValue)
    where
        R: WritableCsr,
    {
        imp::RiscvCsrHal::write_csr::<R>(self, value);
    }

    fn swap_csr<R>(&self, value: CsrValue) -> CsrValue
    where
        R: ReadWriteCsr,
    {
        imp::RiscvCsrHal::swap_csr::<R>(self, value)
    }

    fn set_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
    where
        R: ReadWriteCsr,
    {
        imp::RiscvCsrHal::set_csr_bits::<R>(self, mask)
    }

    fn clear_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
    where
        R: ReadWriteCsr,
    {
        imp::RiscvCsrHal::clear_csr_bits::<R>(self, mask)
    }

    fn fence<F>(&self, token: F)
    where
        F: DataFenceToken,
    {
        imp::RiscvCsrHal::fence(self, token);
    }

    fn fence_i<F>(&self, token: F)
    where
        F: InstructionFenceToken,
    {
        imp::RiscvCsrHal::fence_i(self, token);
    }

    fn sfence_vma_all<F>(&self, token: F)
    where
        F: SupervisorFenceToken,
    {
        imp::RiscvCsrHal::sfence_vma_all(self, token);
    }

    fn sfence_vma_vaddr<F>(&self, token: F, vaddr: usize)
    where
        F: SupervisorFenceToken,
    {
        imp::RiscvCsrHal::sfence_vma_vaddr(self, token, vaddr);
    }

    fn sfence_vma_asid<F>(&self, token: F, asid: usize)
    where
        F: SupervisorFenceToken,
    {
        imp::RiscvCsrHal::sfence_vma_asid(self, token, asid);
    }

    fn sfence_vma<F>(&self, token: F, vaddr: usize, asid: usize)
    where
        F: SupervisorFenceToken,
    {
        imp::RiscvCsrHal::sfence_vma(self, token, vaddr, asid);
    }

    fn wfi(&self) {
        imp::RiscvCsrHal::wfi(self);
    }
}

#[cfg(test)]
mod tests {
    use super::RiscvCsrHal;
    use crate::microkernel_contracts::csr::{Mstatus, Satp};
    use crate::microkernel_contracts::fence::{
        FullFence, InstructionFence, ReadWriteFence, SupervisorFence,
    };

    #[test]
    fn host_backend_tracks_csr_mutations() {
        let hal = RiscvCsrHal::new();

        hal.write_csr::<Mstatus>(0b0011);
        assert_eq!(hal.read_csr::<Mstatus>(), 0b0011);
        assert_eq!(hal.set_csr_bits::<Mstatus>(0b0100), 0b0011);
        assert_eq!(hal.read_csr::<Mstatus>(), 0b0111);
        assert_eq!(hal.clear_csr_bits::<Mstatus>(0b0010), 0b0111);
        assert_eq!(hal.swap_csr::<Satp>(0xABCD), 0);
        assert_eq!(hal.read_csr::<Satp>(), 0xABCD);
    }

    #[test]
    fn host_backend_tracks_privileged_instruction_calls() {
        let hal = RiscvCsrHal::new();

        hal.fence(ReadWriteFence);
        hal.fence(FullFence);
        hal.fence_i(InstructionFence);
        hal.sfence_vma_all(SupervisorFence);
        hal.wfi();

        assert_eq!(
            hal.last_fence_kind(),
            crate::microkernel_contracts::fence::DataFenceKind::Full
        );
        assert_eq!(hal.fence_i_count(), 1);
        assert_eq!(hal.sfence_vma_count(), 1);
        assert_eq!(hal.wfi_count(), 1);
    }
}
