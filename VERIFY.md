# Signet Verification Status

This file describes the evidence included in the public staging export. It is a status report, not a certification claim.

## Coq

Current evidence summary: `verify/coq/summary.md` in the source workspace reported PASS for checked Coq proof suites on 2026-04-13T01:43:44Z. Exported proof sources include abstract specification obligations, epoch safety, sequential proof lift, and IPC fastpath correctness proof sources. Generated Coq build products (`.vo`, `.vos`, `.vok`, `.glob`) are intentionally excluded from the public export and represented by curated evidence summaries and manifests.

## Kani

Current evidence summary: `verify/kani/summary.md` in the source workspace reported PASS for checked Kani harnesses with aggregate `cargo kani` exit status 0. The export includes the `kani_rust_safety_harnesses` crate and MVA-1 Kani evidence tooling, not bulky raw generated logs by default.

## QEMU Evidence

QEMU/SMP evidence in the source workspace reported passing scoped scenarios for boot/SMP validation and spinloop TLB-shootdown safe-point behavior. QEMU evidence is target-scenario execution evidence under QEMU `virt`; it is not hardware proof or microarchitectural timing proof.

## TCB Assumptions and Unsafe Boundary

The trusted/audited boundary includes the boot shim, linker script, entry assembly, trap entry shim, UART/MMIO bring-up, machine initialization, and QEMU pass/fail exit path. Unsafe Rust remains concentrated around architectural CSR, MMIO, and assembly boundaries. Coq and Kani evidence do not eliminate these TCB assumptions.

## Current MVA-1 Status

MVA-1 is release-grade assurance scaffolding only. The current source evidence binds Coq proof artifacts, Kani evidence, binary provenance, linker configuration, final optimized ELF hash, disassembly audit evidence, QEMU transcript evidence, and bounded TCB evidence. The local correction rerun records passing Coq, Kani, QEMU `virt`, and final-ELF objdump/fence audit checks for this staging export, but the export must still not claim full-kernel abstract-to-concrete refinement, production readiness, safety certification, hardware proof, or microarchitectural timing proof.

## Known Gaps and Non-Claims

Signet is not seL4-equivalent, not production-ready, not safety-certified, and does not include a full-kernel abstract-to-concrete refinement proof. QEMU evidence is not hardware proof. Coq covers focused models and proof-boundary obligations, not every Rust and assembly behavior end-to-end. Kani covers checked local Rust harness obligations, not global semantic correctness.

## MVA12 Ready-Queue BKL Binding

MVA12 status: bounded ready-queue mutation under the Big Kernel Lock is represented by concrete Rust tests in `kernel/src/sched/ready_queue_bkl.rs`, Kani inventory and harness functions in `contracts/kani_rust_safety_harnesses.rs` and `kani_rust_safety_harnesses/src/lib.rs`, and Coq obligations in `coq_abstract_spec_obligations/proof/Mva12ReadyQueueBklRefinement.v`.

The slice covers enqueue/dequeue mutation requiring BKL authority, MVA11 notification wakeup enqueue for the delivered waiter, no cross-Ward wakeup without authority, MVA9 revoked/stale capability fail-closed behavior, MVA7 user-entry preservation, and MVA10 reply/fault non-consumption. It is not seL4 equivalence, not full scheduler correctness, not timing proof, and not hardware proof.
