#![allow(clippy::duplicate_mod)]

pub mod backend;
pub mod contracts_riscv_csr;
pub mod contracts_riscv_fence;
pub mod contracts_riscv_hal;
pub mod l1_trap_shim;
pub mod l2_backend;
pub mod l2_mmio;
pub mod l2_risc_v_hal_core;
pub mod mmio;
pub mod privileged;
pub mod risc_v_hal_csr_interface;
