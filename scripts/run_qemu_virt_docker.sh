#!/usr/bin/env bash
set -euo pipefail

MICROKERNEL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
P25_DIR="${MICROKERNEL_DIR}/kernel"
BOOT_MANIFEST="${P25_DIR}/qemu_virt_boot/Cargo.toml"
KERNEL_MANIFEST="${P25_DIR}/Cargo.toml"
HARNESS_MANIFEST="${KERNEL_MANIFEST}"

BOOT_DIR="${P25_DIR}"
KERNEL_PATH="${MICROKERNEL_DIR}/target/riscv64gc-unknown-none-elf/release/kernel-qemu-virt-boot"

test -f "${BOOT_MANIFEST}"
test -f "${KERNEL_MANIFEST}"
test -f "${HARNESS_MANIFEST}"
test -f "${KERNEL_PATH}"

exec qemu-system-riscv64 -machine virt -nographic -kernel "${KERNEL_PATH}"
