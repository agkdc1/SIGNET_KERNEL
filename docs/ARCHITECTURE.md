# Signet Architecture

Signet is a research microkernel for a small, auditable RISC-V assurance boundary. The formal kernel begins at the first Rust instruction; the boot shim, linker configuration, trap entry shim, UART/MMIO bring-up, machine initialization, and QEMU pass/fail exit path remain trusted/audited TCB assumptions.

## Wards

A Ward is the formal Signet term for an isolated userspace environment. A Ward is represented by kernel-managed objects including address-space state, thread/control state, and capability-space roots. Ward isolation is capability governed: authority is explicit, positional fastpaths avoid arbitrary hot-path CSpace traversal, and slow paths handle general capability resolution.

## Proof Boundary

Coq owns global semantic obligations such as capability isolation, epoch safety, IPC handoff correctness, sequential proof lifting, address-space invariants, and future refinement targets. Kani owns local Rust implementation obligations such as panic freedom, arithmetic overflow absence, bounds checks, unwrap elimination, bounded state-machine behavior, ticket-lock edge cases, epoch edge cases, and capability slot lookup preconditions. QEMU evidence records runnable target behavior; it is not hardware proof.
