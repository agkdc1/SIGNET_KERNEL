# MVA-1 Fence Verification Rules

This component defines the MVA-1 disassembly acceptance rules for RISC-V fence placement. The audit boundary is the final symbol-bounded objdump text: DWARF/source-line context may be retained in diagnostics, but it never decides pass/fail.

## Rules

- `FenceFull`: accepts `fence iorw,iorw` and the MVA-1 full data-barrier form `fence rw,rw`.
- `FenceAcqRel`: accepts `fence rw,rw` or the stronger `fence iorw,iorw`.
- `FenceLoadLoad`: accepts `fence r,r` or stronger data fences.
- `FenceISync`: accepts `fence.i` or `sfence.vma`.

Supported rule kinds are symbol-wide presence, every basic block, before first load/store, between the first two loads, and between the first load and the next store. Basic blocks are split only inside a parsed symbol range, using branch targets and control-flow terminators found in objdump text.

The parser accepts common GNU `objdump` and LLVM `llvm-objdump` spacing variants, including byte words emitted as one field or separated byte tokens. When the release target enables the RISC-V `C` extension, compressed control-flow mnemonics such as `c.j`, `c.jalr`, `c.beqz`, and `c.bnez` split basic blocks, and compressed memory mnemonics such as `c.ld`, `c.lw`, `c.sd`, and `c.sw` are classified for memory-ordering checks.

MVA-1 ordering checks remain block- and first-memory-operation based. They do not yet prove register-dependent pairing between a fence and a specific memory instruction; that refinement is reserved for a future audit rule version.

## Usage

```sh
cargo run -p mva1-fence-verification-rules -- \
  --disassembly path/to/final.objdump \
  --rules path/to/rules.json \
  --artifacts-dir artifacts/latest
```

Without `--disassembly`, the tool writes a fixture disassembly under `artifacts/latest` so the contract can be exercised in isolation.
