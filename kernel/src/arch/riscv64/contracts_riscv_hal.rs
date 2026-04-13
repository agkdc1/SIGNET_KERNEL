use crate::riscv_csr::{CsrValue, ReadWriteCsr, ReadableCsr, WritableCsr};
use crate::riscv_fence::{DataFenceToken, InstructionSyncToken, TranslationFenceToken};

pub trait RiscvHal {
    fn read_csr<R>(&self) -> CsrValue
    where
        R: ReadableCsr;

    fn write_csr<R>(&self, value: CsrValue)
    where
        R: WritableCsr;

    fn swap_csr<R>(&self, value: CsrValue) -> CsrValue
    where
        R: ReadWriteCsr;

    fn set_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
    where
        R: ReadWriteCsr;

    fn clear_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
    where
        R: ReadWriteCsr;

    fn fence<F>(&self, token: F)
    where
        F: DataFenceToken;

    fn fence_i<F>(&self, token: F)
    where
        F: InstructionSyncToken;

    fn sfence_vma_all<F>(&self, token: F)
    where
        F: TranslationFenceToken;

    fn sfence_vma_vaddr<F>(&self, token: F, vaddr: usize)
    where
        F: TranslationFenceToken;

    fn sfence_vma_asid<F>(&self, token: F, asid: usize)
    where
        F: TranslationFenceToken;

    fn sfence_vma<F>(&self, token: F, vaddr: usize, asid: usize)
    where
        F: TranslationFenceToken;

    fn wfi(&self);
}
