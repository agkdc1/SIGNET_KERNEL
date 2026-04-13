#![forbid(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::duplicate_mod)]

#[cfg(feature = "std")]
extern crate std;

#[path = "qemu_channel.rs"]
pub mod channel;
#[path = "qemu_mmio.rs"]
pub mod mmio;
#[path = "qemu_platform.rs"]
pub mod platform;

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
#[path = "qemu_verify.rs"]
pub mod verify;

pub use channel::{
    EvidenceChannelError, EvidenceWrite, Ns16550Uart, QemuEvidenceChannel, SifiveTestDevice,
};
pub use mmio::{Ns16550RegisterBlock, SifiveTestRegisterBlock};
pub use platform::{
    QemuVirtPlatform, UART0_BASE, UART0_SIZE_BYTES, VIRT_TEST_BASE, VIRT_TEST_SIZE_BYTES,
};
