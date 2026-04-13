#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
mod imp {
    use core::sync::atomic::{fence, Ordering};

    use crate::microkernel_contracts::riscv_csr::{
        Csr, CsrValue, Cycle, Instret, Mcause, Mepc, Mie, Mip, Misa, Mscratch, Mstatus, Mtval,
        Mtvec, ReadWriteCsr, ReadableCsr, Satp, Scause, Sepc, Sie, Sip, Sscratch, Sstatus, Stval,
        Stvec, Time, WritableCsr,
    };
    use crate::microkernel_contracts::riscv_fence::{
        DataFenceOrdering, DataFenceToken, InstructionSyncToken, TranslationFenceToken,
    };
    use crate::microkernel_contracts::riscv_hal::RiscvHal;

    macro_rules! define_csr_accessor {
        ($module:ident, $addr:literal) => {
            mod $module {
                riscv::read_csr_as_usize!($addr);
                riscv::write_csr_as_usize!(safe $addr);
            }
        };
    }

    define_csr_accessor!(mstatus, 0x300);
    define_csr_accessor!(misa, 0x301);
    define_csr_accessor!(mie, 0x304);
    define_csr_accessor!(mtvec, 0x305);
    define_csr_accessor!(mscratch, 0x340);
    define_csr_accessor!(mepc, 0x341);
    define_csr_accessor!(mcause, 0x342);
    define_csr_accessor!(mtval, 0x343);
    define_csr_accessor!(mip, 0x344);
    define_csr_accessor!(sstatus, 0x100);
    define_csr_accessor!(sie, 0x104);
    define_csr_accessor!(stvec, 0x105);
    define_csr_accessor!(sscratch, 0x140);
    define_csr_accessor!(sepc, 0x141);
    define_csr_accessor!(scause, 0x142);
    define_csr_accessor!(stval, 0x143);
    define_csr_accessor!(sip, 0x144);
    define_csr_accessor!(satp, 0x180);
    define_csr_accessor!(cycle, 0xC00);
    define_csr_accessor!(time, 0xC01);
    define_csr_accessor!(instret, 0xC02);

    pub struct RiscvHalCore;

    impl Default for RiscvHalCore {
        fn default() -> Self {
            Self::new()
        }
    }

    impl RiscvHalCore {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    fn read_csr_raw<R>() -> CsrValue
    where
        R: ReadableCsr,
    {
        match R::ADDRESS {
            Mstatus::ADDRESS => mstatus::read(),
            Misa::ADDRESS => misa::read(),
            Mie::ADDRESS => mie::read(),
            Mtvec::ADDRESS => mtvec::read(),
            Mscratch::ADDRESS => mscratch::read(),
            Mepc::ADDRESS => mepc::read(),
            Mcause::ADDRESS => mcause::read(),
            Mtval::ADDRESS => mtval::read(),
            Mip::ADDRESS => mip::read(),
            Sstatus::ADDRESS => sstatus::read(),
            Sie::ADDRESS => sie::read(),
            Stvec::ADDRESS => stvec::read(),
            Sscratch::ADDRESS => sscratch::read(),
            Sepc::ADDRESS => sepc::read(),
            Scause::ADDRESS => scause::read(),
            Stval::ADDRESS => stval::read(),
            Sip::ADDRESS => sip::read(),
            Satp::ADDRESS => satp::read(),
            Cycle::ADDRESS => cycle::read(),
            Time::ADDRESS => time::read(),
            Instret::ADDRESS => instret::read(),
            _ => 0,
        }
    }

    fn write_csr_raw<R>(value: CsrValue)
    where
        R: WritableCsr,
    {
        match R::ADDRESS {
            Mstatus::ADDRESS => mstatus::write(value),
            Misa::ADDRESS => misa::write(value),
            Mie::ADDRESS => mie::write(value),
            Mtvec::ADDRESS => mtvec::write(value),
            Mscratch::ADDRESS => mscratch::write(value),
            Mepc::ADDRESS => mepc::write(value),
            Mcause::ADDRESS => mcause::write(value),
            Mtval::ADDRESS => mtval::write(value),
            Mip::ADDRESS => mip::write(value),
            Sstatus::ADDRESS => sstatus::write(value),
            Sie::ADDRESS => sie::write(value),
            Stvec::ADDRESS => stvec::write(value),
            Sscratch::ADDRESS => sscratch::write(value),
            Sepc::ADDRESS => sepc::write(value),
            Scause::ADDRESS => scause::write(value),
            Stval::ADDRESS => stval::write(value),
            Sip::ADDRESS => sip::write(value),
            Satp::ADDRESS => satp::write(value),
            _ => {}
        }
    }

    impl RiscvHal for RiscvHalCore {
        fn read_csr<R>(&self) -> CsrValue
        where
            R: ReadableCsr,
        {
            read_csr_raw::<R>()
        }

        fn write_csr<R>(&self, value: CsrValue)
        where
            R: WritableCsr,
        {
            write_csr_raw::<R>(value);
        }

        fn swap_csr<R>(&self, value: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let previous = read_csr_raw::<R>();
            write_csr_raw::<R>(value);
            previous
        }

        fn set_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let previous = read_csr_raw::<R>();
            write_csr_raw::<R>(previous | mask);
            previous
        }

        fn clear_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let previous = read_csr_raw::<R>();
            write_csr_raw::<R>(previous & !mask);
            previous
        }

        fn fence<F>(&self, _token: F)
        where
            F: DataFenceToken,
        {
            match F::ORDERING {
                DataFenceOrdering::LoadLoad => fence(Ordering::Acquire),
                DataFenceOrdering::AcquireRelease => fence(Ordering::AcqRel),
                DataFenceOrdering::Full => riscv::asm::fence(),
            }
        }

        fn fence_i<F>(&self, _token: F)
        where
            F: InstructionSyncToken,
        {
            riscv::asm::fence_i();
        }

        fn sfence_vma_all<F>(&self, _token: F)
        where
            F: TranslationFenceToken,
        {
            riscv::asm::sfence_vma_all();
        }

        fn sfence_vma_vaddr<F>(&self, _token: F, vaddr: usize)
        where
            F: TranslationFenceToken,
        {
            riscv::asm::sfence_vma(0, vaddr);
        }

        fn sfence_vma_asid<F>(&self, _token: F, asid: usize)
        where
            F: TranslationFenceToken,
        {
            riscv::asm::sfence_vma(asid, 0);
        }

        fn sfence_vma<F>(&self, _token: F, vaddr: usize, asid: usize)
        where
            F: TranslationFenceToken,
        {
            riscv::asm::sfence_vma(asid, vaddr);
        }

        fn wfi(&self) {
            riscv::asm::wfi();
        }
    }
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
mod imp {
    use core::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

    use crate::microkernel_contracts::riscv_csr::{
        Csr, CsrValue, Cycle, Instret, Mcause, Mepc, Mie, Mip, Misa, Mscratch, Mstatus, Mtval,
        Mtvec, ReadWriteCsr, ReadableCsr, Satp, Scause, Sepc, Sie, Sip, Sscratch, Sstatus, Stval,
        Stvec, Time, WritableCsr,
    };
    use crate::microkernel_contracts::riscv_fence::{
        DataFenceOrdering, DataFenceToken, InstructionSyncToken, TranslationFenceToken,
    };
    use crate::microkernel_contracts::riscv_hal::RiscvHal;

    /// Host-only deterministic backend for unit tests and non-RISC-V compilation.
    pub struct RiscvHalCore {
        mstatus: AtomicUsize,
        misa: AtomicUsize,
        mie: AtomicUsize,
        mtvec: AtomicUsize,
        mscratch: AtomicUsize,
        mepc: AtomicUsize,
        mcause: AtomicUsize,
        mtval: AtomicUsize,
        mip: AtomicUsize,
        sstatus: AtomicUsize,
        sie: AtomicUsize,
        stvec: AtomicUsize,
        sscratch: AtomicUsize,
        sepc: AtomicUsize,
        scause: AtomicUsize,
        stval: AtomicUsize,
        sip: AtomicUsize,
        satp: AtomicUsize,
        cycle: AtomicUsize,
        time: AtomicUsize,
        instret: AtomicUsize,
        unsupported_csr: AtomicUsize,
        last_data_fence: AtomicUsize,
        fence_i_count: AtomicUsize,
        sfence_vma_count: AtomicUsize,
        wfi_count: AtomicUsize,
        last_sfence_vaddr: AtomicUsize,
        last_sfence_asid: AtomicUsize,
        last_csr_address: AtomicU16,
    }

    impl Default for RiscvHalCore {
        fn default() -> Self {
            Self::new()
        }
    }

    impl RiscvHalCore {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                mstatus: AtomicUsize::new(0),
                misa: AtomicUsize::new(0),
                mie: AtomicUsize::new(0),
                mtvec: AtomicUsize::new(0),
                mscratch: AtomicUsize::new(0),
                mepc: AtomicUsize::new(0),
                mcause: AtomicUsize::new(0),
                mtval: AtomicUsize::new(0),
                mip: AtomicUsize::new(0),
                sstatus: AtomicUsize::new(0),
                sie: AtomicUsize::new(0),
                stvec: AtomicUsize::new(0),
                sscratch: AtomicUsize::new(0),
                sepc: AtomicUsize::new(0),
                scause: AtomicUsize::new(0),
                stval: AtomicUsize::new(0),
                sip: AtomicUsize::new(0),
                satp: AtomicUsize::new(0),
                cycle: AtomicUsize::new(0),
                time: AtomicUsize::new(0),
                instret: AtomicUsize::new(0),
                unsupported_csr: AtomicUsize::new(0),
                last_data_fence: AtomicUsize::new(DataFenceOrdering::Full as usize),
                fence_i_count: AtomicUsize::new(0),
                sfence_vma_count: AtomicUsize::new(0),
                wfi_count: AtomicUsize::new(0),
                last_sfence_vaddr: AtomicUsize::new(0),
                last_sfence_asid: AtomicUsize::new(0),
                last_csr_address: AtomicU16::new(0),
            }
        }

        fn csr_slot<R>(&self) -> &AtomicUsize
        where
            R: Csr,
        {
            match R::ADDRESS {
                Mstatus::ADDRESS => &self.mstatus,
                Misa::ADDRESS => &self.misa,
                Mie::ADDRESS => &self.mie,
                Mtvec::ADDRESS => &self.mtvec,
                Mscratch::ADDRESS => &self.mscratch,
                Mepc::ADDRESS => &self.mepc,
                Mcause::ADDRESS => &self.mcause,
                Mtval::ADDRESS => &self.mtval,
                Mip::ADDRESS => &self.mip,
                Sstatus::ADDRESS => &self.sstatus,
                Sie::ADDRESS => &self.sie,
                Stvec::ADDRESS => &self.stvec,
                Sscratch::ADDRESS => &self.sscratch,
                Sepc::ADDRESS => &self.sepc,
                Scause::ADDRESS => &self.scause,
                Stval::ADDRESS => &self.stval,
                Sip::ADDRESS => &self.sip,
                Satp::ADDRESS => &self.satp,
                Cycle::ADDRESS => &self.cycle,
                Time::ADDRESS => &self.time,
                Instret::ADDRESS => &self.instret,
                _ => &self.unsupported_csr,
            }
        }

        fn remember_csr<R>(&self)
        where
            R: Csr,
        {
            self.last_csr_address.store(R::ADDRESS, Ordering::SeqCst);
        }

        #[cfg(test)]
        pub fn last_data_fence_ordering(&self) -> DataFenceOrdering {
            match self.last_data_fence.load(Ordering::SeqCst) {
                0 => DataFenceOrdering::LoadLoad,
                1 => DataFenceOrdering::AcquireRelease,
                _ => DataFenceOrdering::Full,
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

        #[cfg(test)]
        pub fn last_sfence_vaddr(&self) -> usize {
            self.last_sfence_vaddr.load(Ordering::SeqCst)
        }

        #[cfg(test)]
        pub fn last_sfence_asid(&self) -> usize {
            self.last_sfence_asid.load(Ordering::SeqCst)
        }

        #[cfg(test)]
        pub fn last_csr_address(&self) -> u16 {
            self.last_csr_address.load(Ordering::SeqCst)
        }
    }

    impl RiscvHal for RiscvHalCore {
        fn read_csr<R>(&self) -> CsrValue
        where
            R: ReadableCsr,
        {
            self.remember_csr::<R>();
            self.csr_slot::<R>().load(Ordering::SeqCst)
        }

        fn write_csr<R>(&self, value: CsrValue)
        where
            R: WritableCsr,
        {
            self.remember_csr::<R>();
            self.csr_slot::<R>().store(value, Ordering::SeqCst);
        }

        fn swap_csr<R>(&self, value: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            self.remember_csr::<R>();
            self.csr_slot::<R>().swap(value, Ordering::SeqCst)
        }

        fn set_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            self.remember_csr::<R>();
            self.csr_slot::<R>().fetch_or(mask, Ordering::SeqCst)
        }

        fn clear_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            self.remember_csr::<R>();
            self.csr_slot::<R>().fetch_and(!mask, Ordering::SeqCst)
        }

        fn fence<F>(&self, _token: F)
        where
            F: DataFenceToken,
        {
            self.last_data_fence
                .store(F::ORDERING as usize, Ordering::SeqCst);
        }

        fn fence_i<F>(&self, _token: F)
        where
            F: InstructionSyncToken,
        {
            self.fence_i_count.fetch_add(1, Ordering::SeqCst);
        }

        fn sfence_vma_all<F>(&self, _token: F)
        where
            F: TranslationFenceToken,
        {
            self.last_sfence_vaddr.store(0, Ordering::SeqCst);
            self.last_sfence_asid.store(0, Ordering::SeqCst);
            self.sfence_vma_count.fetch_add(1, Ordering::SeqCst);
        }

        fn sfence_vma_vaddr<F>(&self, _token: F, vaddr: usize)
        where
            F: TranslationFenceToken,
        {
            self.last_sfence_vaddr.store(vaddr, Ordering::SeqCst);
            self.last_sfence_asid.store(0, Ordering::SeqCst);
            self.sfence_vma_count.fetch_add(1, Ordering::SeqCst);
        }

        fn sfence_vma_asid<F>(&self, _token: F, asid: usize)
        where
            F: TranslationFenceToken,
        {
            self.last_sfence_vaddr.store(0, Ordering::SeqCst);
            self.last_sfence_asid.store(asid, Ordering::SeqCst);
            self.sfence_vma_count.fetch_add(1, Ordering::SeqCst);
        }

        fn sfence_vma<F>(&self, _token: F, vaddr: usize, asid: usize)
        where
            F: TranslationFenceToken,
        {
            self.last_sfence_vaddr.store(vaddr, Ordering::SeqCst);
            self.last_sfence_asid.store(asid, Ordering::SeqCst);
            self.sfence_vma_count.fetch_add(1, Ordering::SeqCst);
        }

        fn wfi(&self) {
            self.wfi_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    mod tests {
        use crate::microkernel_contracts::riscv_csr::{Csr, Cycle, Satp, Sstatus};
        use crate::microkernel_contracts::riscv_fence::{
            DataFenceOrdering, FenceAcqRel, FenceISync,
        };

        use super::RiscvHalCore;
        use crate::microkernel_contracts::riscv_hal::RiscvHal;

        #[test]
        fn typed_csrs_drive_stable_storage_slots() {
            let hal = RiscvHalCore::new();

            hal.write_csr::<Sstatus>(0x12);
            hal.write_csr::<Satp>(0x34);

            assert_eq!(hal.read_csr::<Sstatus>(), 0x12);
            assert_eq!(hal.read_csr::<Satp>(), 0x34);
            assert_eq!(hal.last_csr_address(), Satp::ADDRESS);
        }

        #[test]
        fn read_only_csrs_remain_addressable_without_panics() {
            let hal = RiscvHalCore::new();

            assert_eq!(hal.read_csr::<Cycle>(), 0);
            assert_eq!(hal.last_csr_address(), Cycle::ADDRESS);
        }

        #[test]
        fn synchronization_operations_are_recorded_safely() {
            let hal = RiscvHalCore::new();

            hal.fence(FenceAcqRel);
            hal.fence_i(FenceISync);
            hal.sfence_vma(FenceISync, 0x1000, 7);
            hal.wfi();

            assert_eq!(
                hal.last_data_fence_ordering(),
                DataFenceOrdering::AcquireRelease
            );
            assert_eq!(hal.fence_i_count(), 1);
            assert_eq!(hal.sfence_vma_count(), 1);
            assert_eq!(hal.last_sfence_vaddr(), 0x1000);
            assert_eq!(hal.last_sfence_asid(), 7);
            assert_eq!(hal.wfi_count(), 1);
        }
    }
}

pub use imp::RiscvHalCore;
