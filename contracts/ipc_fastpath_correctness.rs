pub const IPC_FASTPATH_PROOF_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastpathPreconditionsEvidence {
    pub sender_running: bool,
    pub receiver_waiting: bool,
    pub sender_has_endpoint_slot: bool,
    pub receiver_has_endpoint_slot: bool,
    pub sender_capability_targets_endpoint: bool,
    pub receiver_capability_targets_endpoint: bool,
    pub sender_epoch_valid: bool,
    pub receiver_epoch_valid: bool,
    pub sender_has_send_rights: bool,
    pub receiver_has_receive_rights: bool,
    pub receiver_priority_gte_sender: bool,
    pub sender_budget_positive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedSlotCapabilityEvidence {
    pub fastpath_slot_count: usize,
    pub endpoint_slot_index: usize,
    pub reply_slot_index: usize,
    pub endpoint_slot_is_fixed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustAssemblyBoundaryEvidence {
    pub trap_frame_a0_offset: usize,
    pub trap_frame_a1_offset: usize,
    pub trap_frame_a2_offset: usize,
    pub trap_frame_a3_offset: usize,
    pub trap_frame_a4_offset: usize,
    pub trap_entry_saves_argument_registers_before_rust: bool,
    pub rust_fastpath_writes_receiver_argument_registers: bool,
    pub scheduler_queue_manipulation_absent_from_fastpath: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastpathExecutionEvidence {
    pub endpoint_object_id: String,
    pub sender_thread_id: String,
    pub receiver_thread_id: String,
    pub transferred_words: [usize; 4],
    pub transferred_word_count: u8,
    pub donated_ticks: u16,
    pub receiver_reply_target_thread_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcFastpathProofEvidence {
    pub schema_version: u32,
    pub preconditions: FastpathPreconditionsEvidence,
    pub fixed_slots: FixedSlotCapabilityEvidence,
    pub boundary: RustAssemblyBoundaryEvidence,
    pub execution: FastpathExecutionEvidence,
}
