# Signet Public Export Manifest

## Included

- Core kernel crate and QEMU boot crate.
- Verification/harness crates for Coq and Kani scoped evidence.
- MVA-1 evidence/tooling crates for provenance, Coq binding, Kani evidence, QEMU evidence, objdump audit, refinement manifest, release bundle, and TCB manifest.
- Public docs: `README.md`, `VERIFY.md`, `docs/ARCHITECTURE.md`, `LICENSE`, `NOTICE`, `.gitignore`, `RELEASE_EVIDENCE.md`.
- Curated evidence summaries under `evidence/`.

## Excluded

- Local state databases and operator notes.
- Temporary work files and private planning docs.
- `target/` directories.
- Coq generated products: `.aux`, `.vo`, `.vos`, `.vok`, `.glob`.
- Transient logs and bulky generated artifacts unless represented by curated summaries.
- Source workspace generated binary artifacts such as final optimized ELFs unless explicitly justified in future evidence manifests.

## Current Release Blockers

- Current MVA-1 release/refinement summaries record a failing objdump/fence audit item.
- No full-kernel refinement proof exists.
- QEMU evidence remains QEMU-only execution evidence, not hardware proof.
