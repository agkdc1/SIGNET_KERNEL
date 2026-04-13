# Coq Abstract Spec Obligations

This component is the Coq-owned obligation project for global semantic proof targets that Kani must not own.

The checked obligation families are:

- capability isolation;
- epoch safety;
- IPC handoff correctness;
- sequential proof lifting under the Kernel Global Lock and hart-local state;
- address-space invariants;
- abstract refinement boundaries.

Kani remains the Rust-local verification layer for panic freedom, bounds safety, local arithmetic, and bounded implementation state machines. The traceability manifest here deliberately marks all global semantic obligations as `coq_owned=true` and `kani_owned=false`.

## Layout

- `proof/AbstractSpec.v`: shared abstract kernel model.
- `proof/*Obligations.v`: checked proof files for the six global families.
- `proof/ObligationTraceability.v`: Coq-side traceability coverage.
- `src/lib.rs`: Rust evidence harness that checks the manifest, primary theorem coverage, and `coqc` results.
- `artifacts/latest/summary.md`: generated execution report.
- `artifacts/latest/traceability.manifest`: generated traceability manifest.

## Verify

```sh
coq_makefile -f _CoqProject -o Makefile.coq
make -f Makefile.coq
cargo test -p coq_abstract_spec_obligations
cargo run -p coq_abstract_spec_obligations -- artifacts/latest
```
