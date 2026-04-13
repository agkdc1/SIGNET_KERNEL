# QEMU Hardware Boundary Evidence

This component preserves runnable QEMU serial evidence at the hardware boundary.
It records the raw serial transcript, emits a machine-readable report, and maps
observed evidence to proof assumptions without turning QEMU execution into a
formal verification claim.

Default fixture validation:

```bash
cargo run -p qemu-hardware-boundary-evidence
```

Runnable QEMU validation, when `qemu-system-riscv64` and the RISC-V Rust target
are available:

```bash
cargo run -p qemu-hardware-boundary-evidence -- --run-qemu
```

Artifacts are written under `qemu_hardware_boundary_evidence/artifacts/latest/`
by default:

- `serial.log`: preserved raw serial transcript
- `report.json`: full evidence report
- `evidence-map.json`: stable case-to-assumption map
- `summary.md`: human-readable execution summary
