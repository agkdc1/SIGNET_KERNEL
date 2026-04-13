# Aeneas Extraction Model

This component records the Rust fragments that are candidates for Aeneas extraction and links each fragment to Coq proof obligations and Kani-owned Rust safety preconditions.

The model is intentionally conservative. It does not claim a successful Aeneas run. It classifies modules as directly extractable, requiring an explicit model shim, or blocked at an audited boundary.

## Outputs

- `artifacts/latest/summary.md`: extraction audit report
- `artifacts/latest/extraction_manifest.tsv`: target-to-obligation manifest

Run:

```sh
cargo run -p aeneas_extraction_model
```
