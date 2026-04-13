# MVA-1 Release Bundle

This crate assembles the MVA-1 release assurance bundle root manifest.

The assembler binds:

- Coq artifact binding manifest
- Kani evidence report
- binary provenance report
- final optimized release ELF hash, recomputed from the configured shipped ELF path
- linker script hash
- objdump audit report
- QEMU transcript evidence
- audited TCB boundary manifest

The default `release` profile rejects any missing or non-passing required evidence. A rejected run still writes `artifacts/latest/mva1-release-bundle.json`, `artifacts/latest/mva1-release-bundle.sha256`, and `artifacts/latest/summary.md` so the reason for rejection is itself auditable.

Ingested evidence manifests are checked against the supported MVA-1 schema version before binding. The root bundle manifest records the UTC generation timestamp and exact bundle assembler version.

Run:

```sh
cargo run -p mva1_release_bundle --
```

The root bundle hash is computed over the sorted component report bindings, bound artifact hashes, final ELF identity, linker-script identity, and binary-provenance identity. It does not depend on DWARF line mapping or Rust proof-token survival in the optimized binary.
