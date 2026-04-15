# Signet Release Evidence

This file records verification run against this public staging export.

## Export Checks

```sh
cargo metadata --no-deps --format-version 1
cargo test --workspace --exclude kernel --exclude kernel-qemu-virt-boot
cargo fmt --check --all
find . -type f \( -name '*.vo' -o -name '*.vos' -o -name '*.vok' -o -name '*.glob' -o -name '*.log' \) -print
find . -type f \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \) -print
rg -n 'license = "(GPL|LGPL|AGPL)' -g 'Cargo.toml'
```

## Evidence Scope

The export includes curated evidence summaries under `evidence/`. The local correction rerun recorded passing Coq, Kani, QEMU `virt`, and final-ELF objdump/fence audit evidence. These results support the MVA-1 staging bundle as assurance scaffolding; they do not create a production-readiness, safety-certification, hardware-proof, timing-proof, or seL4-equivalence claim.

## MVA12 Ready-Queue BKL Binding

MVA12 adds bounded ready-queue enqueue/dequeue mutation under the Big Kernel Lock and binds the MVA11 notification wakeup path to an explicit ready-queue mutation gate. The evidence paths are `MVA12_READYQUEUE_BKL_AUDIT.md`, `MVA12_READYQUEUE_BKL_AUDIT.json`, `kernel/src/sched/ready_queue_bkl.rs`, `contracts/kani_rust_safety_harnesses.rs`, `kani_rust_safety_harnesses/src/lib.rs`, and `coq_abstract_spec_obligations/proof/Mva12ReadyQueueBklRefinement.v`.

The bounded claim is fail-closed ready-queue mutation under BKL with same-Ward or explicitly authorized notification wakeup, MVA9 revocation preservation, MVA7 user-entry preservation, and MVA10 reply/fault non-consumption. It is not seL4 equivalence, not a full scheduler proof, not timing proof, and not hardware proof.
