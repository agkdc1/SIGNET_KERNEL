# MVA-1 Coq Artifact Binding

This component emits the MVA-1 binding manifest for the checked Coq proof boundaries recorded in `../VERIFY.md`.

The binder normalizes artifact paths relative to `src/microkernel`, hashes the exact artifact bytes with SHA-256, checks the expected `VERIFY.md` markers, and writes:

- `artifacts/latest/coq-artifact-bindings.json`
- `artifacts/latest/summary.md`

Covered boundaries:

- epoch safety
- sequential proof lifting under the Kernel Global Lock
- IPC fastpath direct handoff
- SMP proof-boundary support documents and QEMU evidence

Run from this directory:

```sh
cargo run -- --root . --fail-on-missing-marker
```

The reusable CI workflow in `ci/github-actions-mva1-coq-artifact-binding.yml` runs the same marker-enforcing check so `VERIFY.md` and the bound proof artifact files cannot drift silently.

Path boundary checks canonicalize existing paths and the nearest existing ancestor for output paths before enforcing the repository root boundary, including symlink targets and `..` traversal.

The SMP support entry binds audited proof-boundary documents and QEMU evidence used by the proof-lift boundary. It is intentionally labeled separately from mechanized Coq checked objects.

This component hashes Coq proof outputs and supporting evidence directly by file bytes. It does not use DWARF line mappings as an evidence hinge; MVA-1 runtime instruction audits remain symbol-bounded disassembly checks over the shipped ELF.
