//! Signet kernel crate.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod microkernel_contracts;

pub mod arch;
pub mod boot;
pub mod cap;
pub mod ipc;
pub mod mem;
pub mod proof;
pub mod sched;
pub mod smp;
pub mod trap;

pub use crate::microkernel_contracts::{
    parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityId,
    CapabilityIdError, CapabilityRights, KernelObjectId, KernelObjectIdError, KernelObjectKind,
    StaticKernelObjectDescriptor, ThreadName, ThreadNameError,
};

pub mod riscv_csr {
    pub use crate::microkernel_contracts::riscv_csr::*;
}

pub mod riscv_fence {
    pub use crate::microkernel_contracts::riscv_fence::*;
}

pub mod paging {
    pub use crate::microkernel_contracts::paging::*;
}

pub mod mmio {
    pub use crate::boot::qemu_mmio::*;
}
