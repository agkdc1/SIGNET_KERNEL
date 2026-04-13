# MVA-1 Binary Provenance

Collects host-side binary provenance for the release kernel ELF without modifying
the optimized image.

Default inputs:

- release ELF: `../target/riscv64gc-unknown-none-elf/release/kernel-qemu-virt-boot`
- linker script: `../kernel/qemu_virt_boot/linker/qemu_virt.ld`
- package identity: `kernel-qemu-virt-boot`
- target identity: `riscv64gc-unknown-none-elf`

Generated artifacts under `artifacts/latest/`:

- `binary-provenance.json`: structured MVA-1 provenance evidence
- `toolchain-identity.txt`: normalized `rust-toolchain.toml` or `rust-toolchain`
  contents when present, plus `rustc -Vv` and `cargo -Vv` input text
- `summary.md`: compact human-readable summary

Example:

```sh
cargo run -p mva1_binary_provenance -- \
  --release-elf ../target/riscv64gc-unknown-none-elf/release/kernel-qemu-virt-boot \
  --linker-script ../kernel/qemu_virt_boot/linker/qemu_virt.ld
```
