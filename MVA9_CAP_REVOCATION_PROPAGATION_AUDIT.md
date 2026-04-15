# MVA-9 Capability Revocation Propagation Audit

## Scope

MVA-9 adds a minimal bounded capability derivation and revocation propagation slice on top of the MVA-8 bounded endpoint transfer and MVA-6/MVA-7 activation/user-entry predicates.

## Claims

- Bounded parent/child derivation identity is represented by `CapabilityDerivationLink`.
- `RevocationEpochKernel::derive_capability` issues a bounded child only from a live current-epoch parent.
- `RevocationEpochKernel::revoke_capability` propagates parent revocation to bounded descendants and preserves double-revocation idempotence.
- IPC endpoint transfer rejects propagated revoked sender and receiver endpoint capabilities through the existing `FastpathCapability::validate_epoch` fail-closed boundary.
- Scheduler IPC handoff cannot bypass endpoint revocation because it calls `validate_endpoint_transfer_eligibility` before user-entry eligibility.
- Page grants and address-space activation reject revoked or stale capability-like state where those local models represent it.

## Non-Claims

- Not seL4-equivalent.
- Not a full capability derivation tree proof.
- Not a full scheduler proof.
- Not a timing proof.
- Not a hardware proof.

## Evidence

- `cargo fmt --all -- --check`: pass.
- `cargo test -p kernel cap::revocation_and_epoch_safety -- --nocapture`: pass, 12 tests.
- `cargo test -p kernel cap -- --nocapture`: pass, 61 tests.
- `cargo test -p kernel ipc -- --nocapture`: pass, 36 tests.
- `cargo test -p kernel scheduler -- --nocapture`: pass, 27 tests.
- `cargo test -p kani_rust_safety_harnesses`: pass, 21 tests.
- `cargo test -p kernel`: pass, 275 tests.
- `cargo test --workspace`: initial run exposed one unrelated transient SMP deferred-IPI assertion; isolated rerun of that test passed, and the full workspace rerun passed.
- `make -f Makefile.coq -C coq_abstract_spec_obligations`: pass.
- `cargo kani -p kani_rust_safety_harnesses --harness mva9_revoked_parent_invalidates_bounded_child`: successful.
- `cargo kani -p kani_rust_safety_harnesses --harness mva9_stale_epoch_endpoint_transfer_rejected`: successful.
- `cargo kani -p kani_rust_safety_harnesses --harness mva9_page_address_space_revoked_stale_rejected`: successful.
- `cargo kani -p kani_rust_safety_harnesses --harness mva9_scheduler_handoff_cannot_bypass_revocation`: successful.
- `cargo kani -p kani_rust_safety_harnesses --harness mva9_double_revocation_idempotent_fail_closed`: successful.
- `cargo kani -p kani_rust_safety_harnesses --harness mva9_bounded_derivation_length_prevents_unbounded_traversal`: successful.
- `./scripts/run_qemu_virt_docker.sh 2>&1 | tee mva9_qemu_smoke.log`: pass, transcript contains `BOOT OK`, `PASS`, and P18 success markers.

## Touched Files

- `kernel/src/microkernel_contracts.rs`
- `kernel/src/cap/revocation_and_epoch_safety.rs`
- `kernel/src/ipc/endpoint_transfer.rs`
- `kernel/src/sched/minimal_scheduler_transfer.rs`
- `kernel/src/cap/page_grant.rs`
- `kernel/src/cap/address_space_activation.rs`
- `kernel/src/cap/mmu_grant_table.rs`
- `kernel/src/boot/contracts_user_entry.rs`
- `kani_rust_safety_harnesses/src/lib.rs`
- `contracts/kani_rust_safety_harnesses.rs`
- `coq_abstract_spec_obligations/proof/Mva9CapRevocationPropagationRefinement.v`
- `coq_abstract_spec_obligations/_CoqProject`
- `MVA9_CAP_REVOCATION_PROPAGATION_AUDIT.md`
- `MVA9_CAP_REVOCATION_PROPAGATION_AUDIT.json`
- `mva9_qemu_smoke.log`
