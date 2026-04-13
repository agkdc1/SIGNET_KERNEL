use super::csr::{CsrValue, ReadWriteCsr, ReadableCsr, WritableCsr};
use super::fence::{DataFenceToken, InstructionFenceToken, SupervisorFenceToken};

pub trait HalInterface {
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
        F: InstructionFenceToken;

    fn sfence_vma_all<F>(&self, token: F)
    where
        F: SupervisorFenceToken;

    fn sfence_vma_vaddr<F>(&self, token: F, vaddr: usize)
    where
        F: SupervisorFenceToken;

    fn sfence_vma_asid<F>(&self, token: F, asid: usize)
    where
        F: SupervisorFenceToken;

    fn sfence_vma<F>(&self, token: F, vaddr: usize, asid: usize)
    where
        F: SupervisorFenceToken;

    fn wfi(&self);
}
