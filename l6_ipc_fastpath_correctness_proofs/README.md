# L6 IPC Fastpath Correctness Proofs

This component extends the microkernel formal verification work to cover
functional correctness of the endorsed positional IPC fastpath dispatch.

Authoritative implementation inputs:

- `src/microkernel/kernel/src/ipc/fastpath_direct_switch.rs`
- `src/microkernel/kernel/src/mem/tcb_context_core.rs`
- `src/microkernel/kernel/src/sched/minimal_scheduler_transfer.rs`
- `src/microkernel/kernel/src/trap/contracts_trap.rs`
- `src/microkernel/kernel/src/trap/trap_entry.S`

Proof scope:

- sender-to-receiver handoff preconditions are checked explicitly before
  executing the real `kernel::ipc::fastpath_direct_switch::direct_switch`
  implementation
- the endpoint capability assumption is tied to the fixed positional fastpath
  slot (`FastpathCapabilitySlot::IpcEndpoint == 2`) with a total slot budget of 4
- the Rust/assembly boundary is audited by asserting that the trap entry saves
  argument registers before `machine_trap_rust_entry`, and that the Rust
  fastpath writes message registers directly into the receiver trap frame
- the Rust/assembly boundary also has an ELF-level audit path that assembles
  `trap_entry.S` into a RISC-V object and parses `objdump -dr` output to confirm
  the `sd a0`..`sd a3` saves still precede the relocation-backed jump into
  `machine_trap_rust_entry`
- scheduler queue manipulation remains out of the hot path; the source audit
  rejects queue-oriented markers such as `VecDeque`, `push_back`, `pop_front`,
  and fallback scheduler dispatch from the direct-switch implementation

Local verification:

- `cargo test` runs the host-side harness against the live kernel code
- `cargo test compiled_trap_entry_object_preserves_argument_registers_before_rust`
  performs the ELF-level boundary audit through `riscv64-linux-gnu-gcc` and
  `riscv64-linux-gnu-objdump`
- `cargo run --bin ipc-fastpath-proof-harness` prints the proof evidence trace
- `scripts/verify-proof-artifacts.sh` is the CI-oriented entry point for
  running both the Rust harness and `coqc proof/IpcFastpathCorrectness.v`

Formal artifact:

- `proof/IpcFastpathCorrectness.v` models the same fixed-slot and direct-handoff
  invariants in Coq
