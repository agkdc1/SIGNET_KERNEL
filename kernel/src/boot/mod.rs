#![allow(clippy::duplicate_mod)]

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
pub mod boot_tcb_contract;
pub mod bring_up_failure_matrix;
pub mod contracts_boot;
pub mod contracts_bring_up;
pub mod contracts_qemu_evidence;
pub mod contracts_user_entry;
pub mod first_user_entry;
pub mod l3_static_boot_objects;
pub mod qemu_channel;
pub mod qemu_evidence_channel;
pub mod qemu_mmio;
pub mod qemu_platform;
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
pub mod qemu_verify;
