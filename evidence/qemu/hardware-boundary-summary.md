# QEMU Hardware Boundary Evidence

- verdict: Pass
- generated_at_utc: 2026-04-12T21:05:39Z
- source: serial-input:kernel/qemu_virt_boot/fixtures/expected_success.raw.log
- serial_log: qemu_hardware_boundary_evidence/artifacts/latest/serial.log
- evidence_map: qemu_hardware_boundary_evidence/artifacts/latest/evidence-map.json

- boot-success-hardware-boundary: Pass, observed=13, missing=0, forbidden=0
- future-smp-secondary-hart-bringup: Planned, observed=0, missing=3, forbidden=0
- future-ipc-fastpath-direct-handoff: Planned, observed=0, missing=3, forbidden=0
