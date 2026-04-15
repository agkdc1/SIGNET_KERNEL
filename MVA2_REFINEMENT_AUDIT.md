# Signet MVA-2 Refinement Audit

Status: MVA2_SLICE_PASS
Selected syscall: grant_page

## Scope
- Rust boundary: `kernel/src/cap/page_grant.rs`
- Kani boundary: `kani_rust_safety_harnesses/src/lib.rs`
- Kani manifest: `contracts/kani_rust_safety_harnesses.rs`
- Coq theorem file: `coq_abstract_spec_obligations/proof/Mva2GrantPageRefinement.v`
- Coq project binding: `coq_abstract_spec_obligations/_CoqProject`

## Syscall Contract
`grant_page` is modeled as an allocation-free bounded transition over wards, page capabilities, pages, rights, and target mappings. It succeeds only when:
- the source ward, target ward, and page exist,
- the source ward has a live capability to the page,
- the source capability has grant authority,
- requested rights are a pointwise subset of source rights,
- the target mapping address is not already occupied,
- the bounded mapping store has capacity.

Failure returns a structured error before mutation. The implementation does not add scheduling behavior, page-table programming, cross-core IPC, device mapping, or a broad kernel feature.

## Coq Claims
- `mva2_grant_page_authority_confinement`: a successful abstract transition requires source authority over the frame.
- `mva2_grant_page_transition_refines_mapping`: the transition creates the requested abstract mapping.
- `mva2_grant_page_preserves_capabilities`: the transition preserves the capability list.
- `mva2_grant_page_preserves_epoch`: the transition preserves the epoch.

The Coq file introduces no unchecked proof placeholders or new axiomatic assumptions.

## Kani Harnesses
- `prove_mva2_grant_page_authority_confinement`: proves successful Rust transitions preserve authority confinement and reject missing grant or rights escalation.
- `prove_mva2_grant_page_bounded_memory_safety`: proves duplicate mapping and capacity cases are bounded and fail without unchecked mutation.

## Verification Results
- `cargo test -p kernel page_grant -- --nocapture`: PASS, 4 passed.
- `cargo test -p kani_rust_safety_harnesses page_grant -- --nocapture`: PASS, no matching unit tests for that filter; command exited 0.
- `cargo test -p kani_rust_safety_harnesses mva2 -- --nocapture`: PASS, 2 passed.
- `cargo test -p kani_rust_safety_harnesses`: PASS, 9 passed.
- `cargo fmt --all -- --check`: PASS.
- `make -f Makefile.coq proof/Mva2GrantPageRefinement.vo`: PASS.
- `make -f Makefile.coq`: PASS.
- `cargo kani -p kani_rust_safety_harnesses --harness prove_mva2_grant_page_authority_confinement`: PASS, 0 of 799 checks failed.
- `cargo kani -p kani_rust_safety_harnesses --harness prove_mva2_grant_page_bounded_memory_safety`: PASS, 0 of 1058 checks failed.
- proof-placeholder scan over `proof/Mva2GrantPageRefinement.v`: PASS, no matches.
- `timeout 20s scripts/run_qemu_virt_docker.sh`: PASS, emitted `BOOT OK` and final success milestones.
- `cargo test -p kernel`: PASS, 226 passed and doc-tests passed.
- `cargo test --workspace`: PASS, workspace unit tests and doc-tests passed.

## Cleanup Notes
- Restored `kernel/qemu_virt_boot/fixtures/expected_success.raw.log` as the canonical success transcript fixture.
- Updated the boot user-entry QEMU Docker script path assertion to expect the `${MICROKERNEL_DIR}` target path.

## Non-Claims
- This is not seL4-equivalent assurance.
- This is not a full-kernel abstract-to-concrete refinement proof.
- This is not hardware proof.
- This is not a microarchitectural timing proof.
- This does not claim production readiness or safety certification.
- This does not prove real page-table mutation or runtime MMU programming for `grant_page`.

## Dirty Worktree Baseline
The pre-edit baseline was captured in the requested execution scratch directory as `baseline-git-status.txt`. Existing dirty files included release documentation, MVA-1 correction artifacts, boot files, the QEMU wrapper, and a pre-existing edit to the Kani harness crate.
