# Kani Rust Safety Harnesses

This crate is the Rust-level verification layer for local implementation obligations that support the Coq/Aeneas proof boundary.

It provides Kani proof harnesses for:

- panic freedom on bounded TCB and IPC fastpath transitions
- arithmetic overflow absence for global epoch advancement and ticket transitions
- array, slice, and lookup bounds safety for capability paths and root CNode slots
- unwrap-free parsing of fallible identifiers
- bounded IPC state-machine routing and direct handoff behavior
- ticket-lock edge cases through the public KGL contract and a small transition model for private ticket issuance
- an explicit uncontended KGL state-machine sequence from ticket issue through acquire and release
- epoch counter fail-stop behavior at `u64::MAX`
- fixed-slot capability lookup preconditions for IPC fastpath dispatch

Normal Rust builds do not require Kani. Kani-specific code is gated behind `#[cfg(kani)]`.

Run:

```sh
cargo test -p kani_rust_safety_harnesses
```

When `cargo kani` is installed:

```sh
cargo kani -p kani_rust_safety_harnesses
```

The same Kani entrypoint is available through the local verification placeholder:

```sh
make kani
```
