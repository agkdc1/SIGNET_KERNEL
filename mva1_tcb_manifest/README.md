# MVA-1 TCB Manifest

This component emits the bounded TCB manifest for MVA-1. It records the audited boot shim, the transition from assembly to the first proof-facing Rust instruction, the `kernel` crate boundary, toolchain assumptions, QEMU boundary assumptions, and explicit non-claims.

The generated manifest is release-auditable evidence, not a seL4-level assurance claim. It binds source digests and expected audit markers for the trusted boot/trap/MMIO boundary and references the adjacent MVA-1 evidence artifacts for provenance, Coq, Kani, objdump, fence, QEMU, and audited TCB reports.

Artifacts:

- `artifacts/latest/tcb-manifest.json`
- `artifacts/latest/bundle.sha256`
- `artifacts/latest/summary.md`

Run from the microkernel workspace when the workspace manifest is valid:

```sh
cargo run -p mva1_tcb_manifest
```

Verify an existing bundle after generation:

```sh
cargo run -p mva1_tcb_manifest -- verify
```

Release CI should run generation and then verification alongside the final optimized ELF, Coq/Kani evidence, provenance, objdump audit, and QEMU transcript jobs before publishing the MVA-1 bundle.
