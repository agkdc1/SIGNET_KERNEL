#![cfg_attr(any(target_arch = "riscv32", target_arch = "riscv64"), no_std)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::duplicate_mod)]

pub use crate::microkernel_contracts as contracts;

#[path = "backend.rs"]
mod backend;
#[path = "mmio.rs"]
mod mmio;

pub use backend::RiscvCsrHal;
pub use mmio::MmioAccessor;
