# Kani Verification Summary

Generated UTC: 2026-04-13T01:43:44Z

Verdict: PASS for checked Kani harnesses.

Aggregate status:
aggregate_cargo_kani_exit_status=0

Individual harness status:
- prove_epoch_advance_never_wraps	0
- prove_issued_capability_cannot_revalidate_after_epoch_change	0
- prove_kgl_ticket_edges_fail_stop	0
- prove_kgl_release_never_wraps_serving_ticket	0
- prove_uncontended_kgl_issue_acquire_release_sequence_completes	0
- prove_ipc_lookup_requires_fixed_slot_precondition	0
- prove_root_cnode_lookup_bounds_are_checked	0
- prove_bounded_capability_address_bounds	0
- prove_fallible_id_parsers_do_not_require_unwrap	0
- prove_fastpath_message_and_tcb_panic_freedom	0
- prove_slowpath_capability_resolution_bounds	0

Artifacts:
- verify/kani/cargo_fmt_after_kani_fix.log
- verify/kani/cargo_install_kani_verifier.log
- verify/kani/cargo_kani_version.txt
- verify/kani/cargo_search_cargo_kani.log
- verify/kani/cargo_search_kani_verifier.log
- verify/kani/individual/prove_bounded_capability_address_bounds.log
- verify/kani/individual/prove_epoch_advance_never_wraps.log
- verify/kani/individual/prove_fallible_id_parsers_do_not_require_unwrap.log
- verify/kani/individual/prove_fastpath_message_and_tcb_panic_freedom.log
- verify/kani/individual/prove_ipc_lookup_requires_fixed_slot_precondition.log
- verify/kani/individual/prove_issued_capability_cannot_revalidate_after_epoch_change.log
- verify/kani/individual/prove_kgl_release_never_wraps_serving_ticket.log
- verify/kani/individual/prove_kgl_ticket_edges_fail_stop.log
- verify/kani/individual/prove_root_cnode_lookup_bounds_are_checked.log
- verify/kani/individual/prove_slowpath_capability_resolution_bounds.log
- verify/kani/individual/prove_uncontended_kgl_issue_acquire_release_sequence_completes.log
- verify/kani/individual_harness_status.tsv
- verify/kani/kani_aggregate_status.txt
- verify/kani/kani_failure_triage.txt
- verify/kani/kani_formal_attempt_summary.txt
- verify/kani/kani_rust_safety_harnesses_cargo_kani.log
- verify/kani/kani_rust_safety_harnesses_cargo_test.log
- verify/kani/kani_rust_safety_harnesses_clippy.log
- verify/kani/kani_rust_safety_harnesses_clippy_status.txt
- verify/kani/summary.md
