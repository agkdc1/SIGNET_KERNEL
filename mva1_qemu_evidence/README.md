# MVA-1 QEMU Evidence

This component captures release-grade QEMU `virt` boot transcript evidence for MVA-1. It binds:

- the exact release ELF path, SHA-256 hash, size, package, and target
- the runnable QEMU command used for validation
- the raw serial log, filtered `P18` transcript, and their SHA-256 hashes
- the required `BOOT` serial signal
- the ordered `P18` boot milestones from `mva1-qemu-evidence-contract.json` through terminal `P18|0000000D|S|0000|success`
- the QEMU `virt` machine-profile contract and contract manifest SHA-256 hash
- explicit pass/fail behavior from the terminal `P18` record and QEMU process exit status

Default runnable validation:

```sh
cargo run -p mva1_qemu_evidence -- --artifacts-dir artifacts/latest
```

The default QEMU command uses QEMU's firmware path:

```sh
timeout --signal=TERM --kill-after=1s 10s qemu-system-riscv64 -machine virt -nographic -kernel <release-elf>
```

The required milestone sequence and QEMU machine profile are parameterized in:

- `mva1-qemu-evidence-contract.json`

The runner rejects a contract that changes the MVA-1 machine model away from `virt`, omits `-machine virt`, omits `-nographic`, or disagrees with the configured boot signal.

Use `--bios-none` only for an image linked and audited for the direct reset-vector path. The current release ELF entry point is `0x80200000`, and the runnable validation path relies on the QEMU/OpenSBI handoff to that ELF.

Generated artifacts:

- `artifacts/latest/qemu-transcript-evidence.json`
- `artifacts/latest/serial.log`
- `artifacts/latest/p18-transcript.log`
- `artifacts/latest/summary.md`
- `artifacts/latest/build.log` when the runner builds the release ELF
