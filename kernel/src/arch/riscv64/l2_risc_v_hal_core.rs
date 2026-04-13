#![cfg_attr(any(target_arch = "riscv32", target_arch = "riscv64"), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::duplicate_mod)]

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate std;

pub use crate::microkernel_contracts as contracts;

#[path = "l2_backend.rs"]
mod backend;
#[path = "l2_mmio.rs"]
mod mmio;
#[path = "privileged.rs"]
mod privileged;

pub use backend::RiscvHalCore;
pub use mmio::MmioAccessor;
pub use privileged::{
    PrivilegedKernelHal, SupervisorInterruptState, SupervisorTrapSnapshot,
    SupervisorTrapVectorMode, SupervisorTrapVectorRegister, SupervisorTrapVectorSlot, SSTATUS_SIE,
    SSTATUS_SPIE,
};
