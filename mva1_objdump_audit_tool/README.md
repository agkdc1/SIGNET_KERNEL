# MVA1 Objdump Audit Tool

This component audits RISC-V fence obligations against the exact release ELF selected by the caller. It uses `objdump` symbol and section boundaries, emits a structured MVA-1 evidence report, and intentionally does not use DWARF line precision, Rust ZST token symbols, `#[no_mangle]`, `#[inline(never)]`, or synthetic audit anchors as the proof hinge.

Default use:

```sh
cargo run -- \
  --elf ../target/riscv64gc-unknown-none-elf/release/kernel-qemu-virt-boot
```

If the system `objdump` cannot disassemble the target, pass a cross objdump or LLVM objdump plus any needed arguments:

```sh
cargo run -- \
  --elf ../target/riscv64gc-unknown-none-elf/release/kernel-qemu-virt-boot \
  --objdump llvm-objdump \
  --objdump-arg --arch=riscv64
```

Outputs are written under `artifacts/latest/` by default:

- `report.json`
- `summary.md`
- `objdump-symbols.txt`
- `objdump-sections.txt`
- `disassembly/*.S`

The checked-in `audit-rules.json` is intentionally section/symbol based. Release rules can be narrowed from `.text` to stable implementation function symbols when those symbols are preserved in the shipped ELF.

Symbol boundary rules require the shipped release ELF to retain the minimal symbol table entries named by `audit-rules.json`. If the release policy requires a fully stripped ELF, use section boundary rules over `.text` offsets instead of symbol boundary rules.

Future CI coverage should add a tiny checked-in RISC-V `no_std` ELF fixture and run the end-to-end pipeline with `llvm-objdump`. The current unit tests cover parser and rule-evaluation behavior without depending on host cross-binutils availability.
