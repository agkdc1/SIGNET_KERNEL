# L8 Sequential Proof Lift

This component lifts the Aeneas-to-Coq sequential proof boundary from the old
`in_kernel` assumption to the Phase 3a SMP guard:

- the current hart owns the Kernel Global Lock ticket being served;
- hart-local state is initialized and tied to the current `sscratch` record;
- trap entry, scheduler entry, and IPC fastpath obligations preserve the
  existing sequential postconditions under that lifted guard.

The Rust side validates the shared `contracts/sequential_proof_lift.rs`
obligations against current kernel sources. The Coq side proves the small state
model used by the lift and records the lemmas consumed by the evidence checker.

Run:

```sh
cargo test --manifest-path Cargo.toml
cargo run --manifest-path Cargo.toml -- artifacts/latest
```
