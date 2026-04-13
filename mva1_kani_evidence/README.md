# MVA-1 Kani Evidence

This crate binds Rust-level Kani verification artifacts into an MVA-1 release evidence report.

It does not replace the Kani harness crate. The harnesses remain in `kani_rust_safety_harnesses`; this crate consumes the audited output under `verify/kani`, validates that required harnesses and status files are present, binds the evidence to the current Git SHA and binary provenance record, and emits:

- `artifacts/latest/kani-evidence.json`
- `artifacts/latest/summary.md`
- `artifacts/latest/bundle.sha256`

The report covers the local Rust obligations assigned to Kani:

- panic freedom
- arithmetic overflow absence
- bounds safety
- unwrap elimination
- bounded state-machine correctness
- ticket-lock edge cases
- epoch counter behavior
- capability slot lookup preconditions

Run:

```sh
cargo run -p mva1_kani_evidence --bin mva1-kani-evidence
```

For environments where `verify/kani` is intentionally incomplete, use:

```sh
cargo run -p mva1_kani_evidence --bin mva1-kani-evidence -- --allow-incomplete
```

An incomplete report is useful for scaffolding, but only a `Pass` report should be bound into a release manifest. Passing reports declare `hash_algorithm`, record artifact modification timestamps, and reject a mismatched binary-provenance `git_sha`.
