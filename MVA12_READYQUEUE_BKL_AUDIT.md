# MVA12 Ready-Queue BKL Audit

Status: PASS

## Scope

MVA12 implements and verifies a bounded Signet microkernel slice for concrete ready-queue mutation under the Big Kernel Lock. The slice covers ready-queue enqueue/dequeue mutation requiring explicit BKL authority, MVA11 notification wakeup interaction for the delivered waiter, no cross-Ward wakeup without authority, MVA9 revoked/stale capability fail-closed behavior, MVA7 user-entry preservation, and MVA10 reply/fault non-consumption.

Nonclaims: not seL4 equivalence, not full scheduler correctness, not timing proof, not hardware proof, and not a production-readiness claim.

## Artifacts

- `kernel/src/sched/ready_queue_bkl.rs`
- `kernel/src/sched/mod.rs`
- `contracts/kani_rust_safety_harnesses.rs`
- `kani_rust_safety_harnesses/src/lib.rs`
- `coq_abstract_spec_obligations/proof/Mva12ReadyQueueBklRefinement.v`
- `coq_abstract_spec_obligations/_CoqProject`
- `RELEASE_MANIFEST.md`
- `RELEASE_EVIDENCE.md`
- `VERIFY.md`
- `MVA12_READYQUEUE_BKL_AUDIT.md`
- `MVA12_READYQUEUE_BKL_AUDIT.json`

## Commands And Results

- Baseline evidence capture: PASS. Wrote `mva12_baseline_git_status.txt`, `mva12_baseline_file_inventory.txt`, and `mva12_baseline_symbol_scan.txt`.
- `cargo test -p kernel ready_queue_bkl -- --nocapture`: PASS, 9 passed.
- `rg -n "ready_queue_bkl|ReadyQueue|Bkl|BKL|KernelGlobalLock|NotificationDelivery" kernel/src/sched kernel/src/ipc kernel/src/smp`: PASS, matched MVA12 ready-queue/KGL/notification symbols.
- `cargo test -p kani_rust_safety_harnesses mva12 -- --nocapture`: PASS, 1 passed.
- `cargo test -p kani_rust_safety_harnesses descriptor -- --nocapture`: PASS command exit, but matched 0 tests because no test name currently contains `descriptor`.
- `cargo test -p kani_rust_safety_harnesses harness_manifest_covers_required_obligations -- --nocapture`: PASS, 1 passed and descriptor count is 71.
- `make -f Makefile.coq proof/Mva12ReadyQueueBklRefinement.vo`: PASS.
- `make -f Makefile.coq`: PASS, no remaining Coq work.
- `cargo fmt --all --check`: initially reported formatting drift in touched Rust files; after `cargo fmt --all`, `cargo fmt --all --check` passed.
- Focused regression tests passed: `cargo test -p kernel notification`, `cargo test -p kernel minimal_scheduler_transfer`, `cargo test -p kernel mva10`, and `cargo test -p kernel endpoint_transfer`.
- Targeted Kani harnesses all returned `VERIFICATION:- SUCCESSFUL`: `prove_mva12_ready_queue_enqueue_requires_bkl`, `prove_mva12_ready_queue_dequeue_requires_bkl`, `prove_mva12_ready_queue_capacity_bounded`, `prove_mva12_notification_wakeup_enqueues_same_ward_under_bkl`, `prove_mva12_no_cross_ward_wakeup_without_authority`, `prove_mva12_revoked_capability_prevents_ready_queue_mutation`, `prove_mva12_ready_queue_mutation_does_not_bypass_mva7_user_entry`, and `prove_mva12_ready_queue_mutation_does_not_bypass_mva10_reply_fault`.
- `cargo test --workspace`: first default-thread run failed one non-MVA12 SMP deferred-IPI test: `unknown_pending_bits_are_restored_for_later_fail_stop_handling`, with `left: Ok(0)` and `right: Ok(18446744073709551600)`.
- `cargo test -p kernel smp::deferred_ipi::tests::unknown_pending_bits_are_restored_for_later_fail_stop_handling -- --nocapture`: PASS in isolation.
- `cargo test --workspace -- --test-threads=1`: PASS across the workspace, including 300 kernel tests.
- QEMU smoke command via `scripts/run_qemu_virt_docker.sh`: PASS evidence in `mva12_qemu_smoke.log`, including `BOOT OK`, `PASS|sequential-proof-lift`, `DEFERRED_IPI: PASS`, and terminal `success`.

## Manifest Binding

`RELEASE_MANIFEST.md`, `RELEASE_EVIDENCE.md`, and `VERIFY.md` now bind MVA12 as a bounded ready-queue mutation proof under the Big Kernel Lock and explicitly preserve the nonclaims: not seL4 equivalence, not full scheduler proof, not timing proof, and not hardware proof.

## Next Milestone

Investigate the default-thread workspace test ordering sensitivity in `smp::deferred_ipi::tests::unknown_pending_bits_are_restored_for_later_fail_stop_handling`; it passed in isolation and under `--test-threads=1`, but one default workspace run observed shared-state interference.
