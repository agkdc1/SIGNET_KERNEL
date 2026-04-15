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

- No full-kernel refinement proof exists.
- QEMU evidence remains QEMU-only execution evidence, not hardware proof.

## MVA12 Ready-Queue BKL Binding

- Bounded ready-queue mutation evidence is represented by `MVA12_READYQUEUE_BKL_AUDIT.md` and `MVA12_READYQUEUE_BKL_AUDIT.json`.
- Concrete Rust slice: `kernel/src/sched/ready_queue_bkl.rs`.
- Kani inventory and harness slice: `contracts/kani_rust_safety_harnesses.rs` and `kani_rust_safety_harnesses/src/lib.rs`, including `prove_mva12_ready_queue_enqueue_requires_bkl`, `prove_mva12_ready_queue_dequeue_requires_bkl`, `prove_mva12_ready_queue_capacity_bounded`, `prove_mva12_notification_wakeup_enqueues_same_ward_under_bkl`, `prove_mva12_no_cross_ward_wakeup_without_authority`, `prove_mva12_revoked_capability_prevents_ready_queue_mutation`, `prove_mva12_ready_queue_mutation_does_not_bypass_mva7_user_entry`, and `prove_mva12_ready_queue_mutation_does_not_bypass_mva10_reply_fault`.
- Coq obligation source: `coq_abstract_spec_obligations/proof/Mva12ReadyQueueBklRefinement.v`.
- Scope is bounded ready-queue enqueue/dequeue under the Big Kernel Lock and MVA11 notification wakeup interaction. It is not seL4 equivalence, not full scheduler correctness, not timing proof, and not hardware proof.
