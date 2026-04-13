#![forbid(unsafe_code)]

#[path = "../../contracts/ipc_fastpath_correctness.rs"]
pub mod contracts;

use contracts::{
    FastpathExecutionEvidence, FastpathPreconditionsEvidence, FixedSlotCapabilityEvidence,
    IpcFastpathProofEvidence, RustAssemblyBoundaryEvidence, IPC_FASTPATH_PROOF_SCHEMA_VERSION,
};
use kernel::ipc::fastpath_direct_switch::{direct_switch, FastpathEndpoint, FastpathInvocation};
use kernel::mem::tcb_context_core::{
    FastpathCapability, FastpathCapabilitySlot, ThreadControlBlock, ThreadRunState,
    FASTPATH_CAPABILITY_SLOT_COUNT,
};
use kernel::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT;
use kernel::microkernel_contracts::trap::{
    MachineTrapFrame, MACHINE_TRAP_FRAME_A0_OFFSET, MACHINE_TRAP_FRAME_A1_OFFSET,
    MACHINE_TRAP_FRAME_A2_OFFSET, MACHINE_TRAP_FRAME_A3_OFFSET, MACHINE_TRAP_FRAME_A4_OFFSET,
};
use kernel::microkernel_contracts::InitialThreadDescriptor;
use kernel::{
    parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityRights,
    KernelObjectId,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const CURRENT_EPOCH: u64 = 7;
const MANIFEST_WORKSPACE_ROOT: &str = "..";
const MANIFEST_KERNEL_ROOT: &str = "../kernel";
const FASTPATH_SOURCE_PATH: &str = "src/ipc/fastpath_direct_switch.rs";
const TRAP_ENTRY_SOURCE_PATH: &str = "src/trap/trap_entry.S";
const COQ_PROOF_PATH: &str = "proof/IpcFastpathCorrectness.v";
const TRAP_ENTRY_SYMBOL: &str = "machine_trap_entry";
const RUST_TRAP_ENTRY_SYMBOL: &str = "machine_trap_rust_entry";
const DEFAULT_RISCV_ASSEMBLER: &str = "riscv64-linux-gnu-gcc";
const DEFAULT_RISCV_OBJDUMP: &str = "riscv64-linux-gnu-objdump";

pub fn run_ipc_fastpath_proof_evidence() -> Result<IpcFastpathProofEvidence, String> {
    let endpoint_object_id = kernel_object_id("endpoint-fastpath")?;
    let mut endpoint = FastpathEndpoint::new(endpoint_object_id.clone());
    let mut sender = thread("sender-fast", "tcb-s-fast", "cspace-s-fast", 11, 6)?;
    let mut receiver = thread("receiver-fast", "tcb-r-fast", "cspace-r-fast", 11, 6)?;

    install_endpoint_capability(
        &mut sender,
        "sender-endpoint-cap",
        &endpoint_object_id,
        CapabilityRights::read_write(),
        CURRENT_EPOCH,
    )?;
    install_endpoint_capability(
        &mut receiver,
        "receiver-endpoint-cap",
        &endpoint_object_id,
        CapabilityRights::read_only(),
        CURRENT_EPOCH,
    )?;

    sender.set_running();
    sender.arch.trap_frame = MachineTrapFrame {
        a0: 0x10,
        a1: 0x20,
        a2: 0x30,
        a3: 0x40,
        ..MachineTrapFrame::default()
    };
    receiver.wait_on_receive(&endpoint_object_id);
    endpoint
        .arm_waiting_receiver(&receiver)
        .map_err(|error| format!("failed to arm waiting receiver: {error:?}"))?;

    let preconditions =
        collect_preconditions(&sender, &receiver, &endpoint_object_id, CURRENT_EPOCH);
    ensure_preconditions_hold(&preconditions)?;

    let outcome = direct_switch(
        &mut endpoint,
        &mut sender,
        &mut receiver,
        &FastpathInvocation {
            message_word_count: FASTPATH_MESSAGE_REGISTER_COUNT as u8,
            reply_capability_id: capability_id("reply-cap-fast")?,
            requested_donated_ticks: 3,
        },
        CURRENT_EPOCH,
    )
    .map_err(|error| format!("kernel direct switch rejected proved preconditions: {error:?}"))?;

    let reply_target = match receiver.fastpath_caps.get(FastpathCapabilitySlot::Reply) {
        Some(capability) => capability.target_object_id.to_string(),
        None => return Err("receiver reply slot remained empty after direct switch".to_owned()),
    };

    let execution = FastpathExecutionEvidence {
        endpoint_object_id: outcome.endpoint_object_id.to_string(),
        sender_thread_id: outcome.sender_thread_id.to_string(),
        receiver_thread_id: outcome.receiver_thread_id.to_string(),
        transferred_words: outcome.transferred_message.words(),
        transferred_word_count: outcome.transferred_message.word_count(),
        donated_ticks: outcome.donated_ticks,
        receiver_reply_target_thread_id: reply_target,
    };
    let fixed_slots = FixedSlotCapabilityEvidence {
        fastpath_slot_count: FASTPATH_CAPABILITY_SLOT_COUNT,
        endpoint_slot_index: FastpathCapabilitySlot::IpcEndpoint.index(),
        reply_slot_index: FastpathCapabilitySlot::Reply.index(),
        endpoint_slot_is_fixed: FastpathCapabilitySlot::IpcEndpoint.index() == 2
            && FastpathCapabilitySlot::Reply.index() == 3
            && FASTPATH_CAPABILITY_SLOT_COUNT == 4,
    };
    let boundary = inspect_rust_assembly_boundary()?;

    ensure_execution_matches(&sender, &receiver, &execution)?;

    Ok(IpcFastpathProofEvidence {
        schema_version: IPC_FASTPATH_PROOF_SCHEMA_VERSION,
        preconditions,
        fixed_slots,
        boundary,
        execution,
    })
}

fn collect_preconditions(
    sender: &ThreadControlBlock,
    receiver: &ThreadControlBlock,
    endpoint_object_id: &KernelObjectId,
    current_epoch: u64,
) -> FastpathPreconditionsEvidence {
    let sender_capability = sender
        .fastpath_caps
        .get(FastpathCapabilitySlot::IpcEndpoint);
    let receiver_capability = receiver
        .fastpath_caps
        .get(FastpathCapabilitySlot::IpcEndpoint);

    FastpathPreconditionsEvidence {
        sender_running: sender.execution.state == ThreadRunState::Running,
        receiver_waiting: receiver.is_waiting_on_endpoint(endpoint_object_id),
        sender_has_endpoint_slot: sender_capability.is_some(),
        receiver_has_endpoint_slot: receiver_capability.is_some(),
        sender_capability_targets_endpoint: sender_capability
            .map(|capability| capability.target_object_id == *endpoint_object_id)
            .unwrap_or(false),
        receiver_capability_targets_endpoint: receiver_capability
            .map(|capability| capability.target_object_id == *endpoint_object_id)
            .unwrap_or(false),
        sender_epoch_valid: sender_capability
            .map(|capability| capability.validate_epoch(current_epoch).is_ok())
            .unwrap_or(false),
        receiver_epoch_valid: receiver_capability
            .map(|capability| capability.validate_epoch(current_epoch).is_ok())
            .unwrap_or(false),
        sender_has_send_rights: sender_capability
            .map(|capability| capability.rights.read && capability.rights.write)
            .unwrap_or(false),
        receiver_has_receive_rights: receiver_capability
            .map(|capability| capability.rights.read)
            .unwrap_or(false),
        receiver_priority_gte_sender: receiver.scheduling.effective_priority
            >= sender.scheduling.effective_priority,
        sender_budget_positive: sender.scheduling.remaining_ticks > 0,
    }
}

fn ensure_preconditions_hold(preconditions: &FastpathPreconditionsEvidence) -> Result<(), String> {
    if !preconditions.sender_running {
        return Err("sender must be running".to_owned());
    }
    if !preconditions.receiver_waiting {
        return Err("receiver must be blocked on the target endpoint".to_owned());
    }
    if !preconditions.sender_has_endpoint_slot || !preconditions.receiver_has_endpoint_slot {
        return Err("both endpoints require a fixed fastpath capability slot".to_owned());
    }
    if !preconditions.sender_capability_targets_endpoint
        || !preconditions.receiver_capability_targets_endpoint
    {
        return Err("endpoint capabilities must target the armed endpoint".to_owned());
    }
    if !preconditions.sender_epoch_valid || !preconditions.receiver_epoch_valid {
        return Err("endpoint capabilities must validate in the current epoch".to_owned());
    }
    if !preconditions.sender_has_send_rights || !preconditions.receiver_has_receive_rights {
        return Err("sender/receiver rights are insufficient for fastpath handoff".to_owned());
    }
    if !preconditions.receiver_priority_gte_sender {
        return Err(
            "receiver priority must dominate sender priority on the direct path".to_owned(),
        );
    }
    if !preconditions.sender_budget_positive {
        return Err("sender must have positive remaining budget".to_owned());
    }
    Ok(())
}

fn ensure_execution_matches(
    sender: &ThreadControlBlock,
    receiver: &ThreadControlBlock,
    execution: &FastpathExecutionEvidence,
) -> Result<(), String> {
    if execution.transferred_words != [0x10, 0x20, 0x30, 0x40] {
        return Err(format!(
            "transferred message words drifted from the sender trap frame: {:?}",
            execution.transferred_words
        ));
    }
    if execution.transferred_word_count != FASTPATH_MESSAGE_REGISTER_COUNT as u8 {
        return Err(format!(
            "word count mismatch: expected {}, got {}",
            FASTPATH_MESSAGE_REGISTER_COUNT, execution.transferred_word_count
        ));
    }
    if execution.donated_ticks != 3 {
        return Err(format!(
            "donated tick mismatch: expected 3, got {}",
            execution.donated_ticks
        ));
    }
    if sender.execution.state != ThreadRunState::BlockedOnSend {
        return Err("sender did not transition to blocked-on-send".to_owned());
    }
    if receiver.execution.state != ThreadRunState::Running {
        return Err("receiver did not become running after direct switch".to_owned());
    }
    if receiver.arch.trap_frame.a0 != 0x10
        || receiver.arch.trap_frame.a1 != 0x20
        || receiver.arch.trap_frame.a2 != 0x30
        || receiver.arch.trap_frame.a3 != 0x40
        || receiver.arch.trap_frame.a4 != FASTPATH_MESSAGE_REGISTER_COUNT
    {
        return Err(
            "receiver trap frame does not reflect the fastpath register handoff".to_owned(),
        );
    }
    Ok(())
}

fn inspect_rust_assembly_boundary() -> Result<RustAssemblyBoundaryEvidence, String> {
    let kernel_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(MANIFEST_KERNEL_ROOT);
    let fastpath_source = read_text(&kernel_root.join(FASTPATH_SOURCE_PATH))?;
    let trap_entry_source = read_text(&kernel_root.join(TRAP_ENTRY_SOURCE_PATH))?;

    let rust_write = fastpath_source
        .contains("transferred_message.write_to_trap_frame(&mut receiver.arch.trap_frame);");
    let scheduler_queue_absent = !fastpath_source.contains("push_back")
        && !fastpath_source.contains("pop_front")
        && !fastpath_source.contains("VecDeque")
        && !fastpath_source.contains("schedule_boot_thread")
        && !fastpath_source.contains("UseFallbackScheduler");
    let trap_entry_saves_argument_registers_before_rust =
        trap_entry_saves_argument_registers_before_rust(&trap_entry_source)?;

    Ok(RustAssemblyBoundaryEvidence {
        trap_frame_a0_offset: MACHINE_TRAP_FRAME_A0_OFFSET,
        trap_frame_a1_offset: MACHINE_TRAP_FRAME_A1_OFFSET,
        trap_frame_a2_offset: MACHINE_TRAP_FRAME_A2_OFFSET,
        trap_frame_a3_offset: MACHINE_TRAP_FRAME_A3_OFFSET,
        trap_frame_a4_offset: MACHINE_TRAP_FRAME_A4_OFFSET,
        trap_entry_saves_argument_registers_before_rust,
        rust_fastpath_writes_receiver_argument_registers: rust_write,
        scheduler_queue_manipulation_absent_from_fastpath: scheduler_queue_absent,
    })
}

pub fn verify_coq_proof_with_coqc() -> Result<(), String> {
    let proof_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let coqc = env::var("COQC_BIN").unwrap_or_else(|_| String::from("coqc"));
    let status = Command::new(&coqc)
        .arg(COQ_PROOF_PATH)
        .current_dir(&proof_root)
        .status()
        .map_err(|error| format!("failed to execute `{coqc}`: {error}"))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "`{coqc}` reported failure while checking {COQ_PROOF_PATH}"
        ))
    }
}

pub fn verify_trap_entry_object_boundary() -> Result<(), String> {
    let manifest_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_root.join(MANIFEST_WORKSPACE_ROOT);
    let kernel_root = manifest_root.join(MANIFEST_KERNEL_ROOT);
    let assembler = env::var("RISCV_AS_BIN").unwrap_or_else(|_| DEFAULT_RISCV_ASSEMBLER.to_owned());
    let objdump =
        env::var("RISCV_OBJDUMP_BIN").unwrap_or_else(|_| DEFAULT_RISCV_OBJDUMP.to_owned());
    let temp_root = env::temp_dir().join(format!("ipc-fastpath-proof-{}", std::process::id()));

    fs::create_dir_all(&temp_root)
        .map_err(|error| format!("failed to create {}: {error}", temp_root.display()))?;
    let object_path = temp_root.join("trap_entry.o");

    let assemble_status = Command::new(&assembler)
        .arg("-c")
        .arg(kernel_root.join(TRAP_ENTRY_SOURCE_PATH))
        .arg("-o")
        .arg(&object_path)
        .current_dir(&workspace_root)
        .status()
        .map_err(|error| format!("failed to execute `{assembler}`: {error}"))?;
    if !assemble_status.success() {
        return Err(format!(
            "`{assembler}` failed while assembling {}",
            kernel_root.join(TRAP_ENTRY_SOURCE_PATH).display()
        ));
    }

    let output = Command::new(&objdump)
        .arg("-dr")
        .arg(&object_path)
        .current_dir(&workspace_root)
        .output()
        .map_err(|error| format!("failed to execute `{objdump}`: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "`{objdump}` failed while disassembling {}",
            object_path.display()
        ));
    }

    let text = String::from_utf8(output.stdout)
        .map_err(|error| format!("objdump emitted invalid UTF-8: {error}"))?;
    ensure_compiled_trap_entry_preserves_register_handoff(&text)
}

fn trap_entry_saves_argument_registers_before_rust(source: &str) -> Result<bool, String> {
    let a0_index = line_index(source, "sd a0, 72(t0)")?;
    let a1_index = line_index(source, "sd a1, 80(t0)")?;
    let a2_index = line_index(source, "sd a2, 88(t0)")?;
    let a3_index = line_index(source, "sd a3, 96(t0)")?;
    let call_index = line_index(source, "call machine_trap_rust_entry")?;

    Ok(a0_index < call_index
        && a1_index < call_index
        && a2_index < call_index
        && a3_index < call_index)
}

fn line_index(source: &str, needle: &str) -> Result<usize, String> {
    source
        .lines()
        .position(|line| line.contains(needle))
        .ok_or_else(|| format!("source audit could not locate `{needle}`"))
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("failed to read {}: {error}", path.display()))
}

fn ensure_compiled_trap_entry_preserves_register_handoff(disassembly: &str) -> Result<(), String> {
    let lines = function_disassembly_lines(disassembly, TRAP_ENTRY_SYMBOL)?;
    let a0_index = instruction_index(&lines, "sd", "a0,72(t0)")?;
    let a1_index = instruction_index(&lines, "sd", "a1,80(t0)")?;
    let a2_index = instruction_index(&lines, "sd", "a2,88(t0)")?;
    let a3_index = instruction_index(&lines, "sd", "a3,96(t0)")?;
    let jump_index = relocation_index(&lines, "R_RISCV_CALL_PLT", RUST_TRAP_ENTRY_SYMBOL)?;

    if a0_index < jump_index
        && a1_index < jump_index
        && a2_index < jump_index
        && a3_index < jump_index
    {
        Ok(())
    } else {
        Err(String::from(
            "compiled trap_entry object does not preserve a0-a3 before the Rust boundary jump",
        ))
    }
}

fn function_disassembly_lines<'a>(
    disassembly: &'a str,
    function_name: &str,
) -> Result<Vec<&'a str>, String> {
    let header = format!("<{function_name}>:");
    let mut lines = Vec::new();
    let mut in_function = false;

    for line in disassembly.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with(">:") {
            if trimmed.ends_with(&header) {
                in_function = true;
                lines.push(line);
                continue;
            }
            if in_function {
                break;
            }
        }
        if in_function {
            if trimmed.is_empty() {
                break;
            }
            lines.push(line);
        }
    }

    if lines.is_empty() {
        Err(format!(
            "objdump output did not contain function `{function_name}`"
        ))
    } else {
        Ok(lines)
    }
}

fn instruction_index(lines: &[&str], mnemonic: &str, operands: &str) -> Result<usize, String> {
    lines
        .iter()
        .position(|line| {
            let normalized = line.split_whitespace().collect::<Vec<_>>();
            normalized.len() >= 4 && normalized[2] == mnemonic && normalized[3] == operands
        })
        .ok_or_else(|| format!("objdump did not contain `{mnemonic} {operands}`"))
}

fn relocation_index(lines: &[&str], relocation_kind: &str, symbol: &str) -> Result<usize, String> {
    lines
        .iter()
        .position(|line| line.contains(relocation_kind) && line.contains(symbol))
        .ok_or_else(|| format!("objdump did not contain `{relocation_kind} {symbol}`"))
}

fn thread(
    name: &str,
    thread_object_id: &str,
    cspace_object_id: &str,
    priority: u8,
    timeslice_ticks: u16,
) -> Result<ThreadControlBlock, String> {
    ThreadControlBlock::new(
        &InitialThreadDescriptor {
            thread_object_id: kernel_object_id(thread_object_id)?,
            thread_name: thread_name(name)?,
            entry_point: 0x1000,
            stack_pointer: 0x8000,
            priority,
            cspace_object_id: kernel_object_id(cspace_object_id)?,
        },
        timeslice_ticks,
    )
    .map_err(|error| format!("failed to build thread `{name}`: {error:?}"))
}

fn install_endpoint_capability(
    thread: &mut ThreadControlBlock,
    capability_name: &str,
    endpoint_object_id: &KernelObjectId,
    rights: CapabilityRights,
    current_epoch: u64,
) -> Result<(), String> {
    thread.bind_fastpath_capability(
        FastpathCapabilitySlot::IpcEndpoint,
        FastpathCapability {
            capability_id: capability_id(capability_name)?,
            target_object_id: endpoint_object_id.clone(),
            rights,
            issued_epoch: current_epoch,
            revoked_at_epoch: None,
        },
    );
    Ok(())
}

fn capability_id(raw: &str) -> Result<kernel::CapabilityId, String> {
    parse_capability_id(raw).map_err(|error| format!("invalid capability id `{raw}`: {error:?}"))
}

fn kernel_object_id(raw: &str) -> Result<KernelObjectId, String> {
    parse_kernel_object_id(raw)
        .map_err(|error| format!("invalid kernel object id `{raw}`: {error:?}"))
}

fn thread_name(raw: &str) -> Result<kernel::ThreadName, String> {
    parse_thread_name(raw).map_err(|error| format!("invalid thread name `{raw}`: {error:?}"))
}

#[cfg(test)]
mod tests {
    use super::{
        run_ipc_fastpath_proof_evidence, verify_coq_proof_with_coqc,
        verify_trap_entry_object_boundary, FASTPATH_MESSAGE_REGISTER_COUNT,
    };
    use std::io::ErrorKind;

    #[test]
    fn harness_proves_direct_handoff_against_kernel_path() {
        let evidence = match run_ipc_fastpath_proof_evidence() {
            Ok(evidence) => evidence,
            Err(error) => panic!("proof harness should succeed: {error}"),
        };

        assert!(evidence.preconditions.sender_running);
        assert!(evidence.preconditions.receiver_waiting);
        assert!(evidence.fixed_slots.endpoint_slot_is_fixed);
        assert!(
            evidence
                .boundary
                .trap_entry_saves_argument_registers_before_rust
        );
        assert!(
            evidence
                .boundary
                .rust_fastpath_writes_receiver_argument_registers
        );
        assert!(
            evidence
                .boundary
                .scheduler_queue_manipulation_absent_from_fastpath
        );
        assert_eq!(
            evidence.execution.transferred_word_count,
            FASTPATH_MESSAGE_REGISTER_COUNT as u8
        );
        assert_eq!(
            evidence.execution.transferred_words,
            [0x10, 0x20, 0x30, 0x40]
        );
    }

    #[test]
    fn compiled_trap_entry_object_preserves_argument_registers_before_rust() {
        match verify_trap_entry_object_boundary() {
            Ok(()) => {}
            Err(error) => panic!("compiled trap boundary verification should succeed: {error}"),
        }
    }

    #[test]
    fn coq_model_typechecks_when_coqc_is_available() {
        match verify_coq_proof_with_coqc() {
            Ok(()) => {}
            Err(error) if coqc_is_missing(&error) => {
                eprintln!("skipping coqc verification: {error}");
            }
            Err(error) => panic!("coq proof should typecheck: {error}"),
        }
    }

    fn coqc_is_missing(error: &str) -> bool {
        let missing = std::io::Error::from(ErrorKind::NotFound).to_string();
        error.contains("failed to execute `")
            && (error.contains(&missing)
                || error.contains("No such file or directory")
                || error.contains("os error 2"))
    }
}
