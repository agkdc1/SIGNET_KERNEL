# Signet Release Evidence

This file records verification run against this public staging export.

## Export Checks

```sh
cargo metadata --no-deps --format-version 1
cargo test --workspace --exclude kernel --exclude kernel-qemu-virt-boot
cargo fmt --check --all
find . -type f \( -name '*.vo' -o -name '*.vos' -o -name '*.vok' -o -name '*.glob' -o -name '*.log' \) -print
find . -type f \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \) -print
rg -n 'license = "UNLICENSED"|license = "(GPL|LGPL|AGPL)' -g 'Cargo.toml'
```

## Evidence Scope

The export includes curated evidence summaries under `evidence/`. The source workspace summaries reported passing Coq, Kani, and QEMU scoped evidence. The MVA-1 release/refinement summaries currently record a failing objdump/fence audit item, which remains a release blocker for stronger MVA-1 claims.
