# MVA-1 Refinement Manifest

This component emits the unified MVA-1 refinement manifest. The manifest cryptographically binds the current proof and execution evidence bundle:

- Coq proof artifact binding report
- Kani evidence report
- binary provenance record
- linker script hash
- final optimized ELF hash
- objdump disassembly audit report over the shipped ELF
- fence verification rule evidence
- QEMU transcript evidence
- bounded audited TCB manifest

The manifest is explicitly MVA-1 scaffolding. It does not claim completed seL4-level assurance or abstract-to-concrete refinement.

Default use from the microkernel workspace:

```sh
cargo run -p mva1_refinement_manifest
```

Outputs are written under `artifacts/latest/`:

- `refinement-manifest.json`
- `summary.md`
- `final-optimized.elf`
- `linker-script.ld`
