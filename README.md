# Signet

Signet is a research microkernel for RISC-V QEMU `virt`. It focuses on a small auditable kernel boundary, capability-governed isolation, positional IPC fastpaths, Phase 3a SMP with a Big Kernel Lock, and release evidence that binds proofs, harnesses, binary provenance, linker configuration, disassembly audit output, QEMU transcripts, and a bounded TCB manifest.

## Status

The kernel crate builds as `no_std` and the evidence tree records QEMU boot and SMP validation for scoped scenarios. Coq proof artifacts cover focused model obligations, and Kani evidence covers checked Rust-level harness obligations. The local correction rerun records passing Coq, Kani, QEMU `virt`, and final-ELF objdump/fence audit checks for this staging export. The current MVA-1 bundle remains assurance scaffolding, not a certification or seL4-equivalence claim.

## Workspace Layout

Core kernel crates:
- `kernel`
- `kernel/qemu_virt_boot`

Verification and harness crates:
- `coq_abstract_spec_obligations`
- `kani_rust_safety_harnesses`
- `l6_ipc_fastpath_correctness_proofs`
- `l8_sequential_proof_lift`

Evidence and tooling crates:
- `qemu_hardware_boundary_evidence`
- `aeneas_extraction_model`
- `mva1_binary_provenance`
- `mva1_coq_artifact_binding`
- `mva1_fence_verification_rules`
- `mva1_kani_evidence`
- `mva1_objdump_audit_tool`
- `mva1_qemu_evidence`
- `mva1_refinement_manifest`
- `mva1_release_bundle`
- `mva1_tcb_manifest`

## Build and Test

Use a recent stable Rust toolchain for host-side crates:

```sh
cargo test --workspace --exclude kernel --exclude kernel-qemu-virt-boot
cargo fmt --check --all
```

RISC-V/QEMU validation requires the local cross-toolchain and QEMU setup used by the source workspace. See `RELEASE_EVIDENCE.md` for commands run against this export.

## Evidence Meaning

Coq checks prove focused models and proof-boundary obligations. Kani checks local Rust implementation harnesses. QEMU transcripts show runnable behavior under QEMU `virt`. These are evidence artifacts, not a full hardware or safety certification claim.

## Non-Claims

Signet is not seL4-equivalent, not production-ready, not safety-certified, and does not include a full-kernel abstract-to-concrete refinement proof. QEMU evidence is not hardware proof.
