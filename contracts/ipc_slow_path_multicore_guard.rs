pub const IPC_SLOW_PATH_MULTICORE_GUARD_SCHEMA_VERSION: u32 = 1;
pub const IPC_FASTPATH_ENDPOINT_SLOT_INDEX: usize = 2;
pub const IPC_FASTPATH_REPLY_SLOT_INDEX: usize = 3;
pub const IPC_FASTPATH_SLOT_COUNT: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcFastpathRoute {
    Direct,
    SlowPath(IpcSlowPathReason),
}

impl IpcFastpathRoute {
    #[must_use]
    #[inline(always)]
    pub const fn is_direct(self) -> bool {
        matches!(self, Self::Direct)
    }

    #[must_use]
    #[inline(always)]
    pub const fn slow_path_reason(self) -> Option<IpcSlowPathReason> {
        match self {
            Self::Direct => None,
            Self::SlowPath(reason) => Some(reason),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcSlowPathReason {
    KernelGlobalLockNotHeldByCurrentHart {
        current_hart_id: usize,
        owner_hart_id: usize,
    },
    SenderOnDifferentHart {
        current_hart_id: usize,
        sender_hart_id: usize,
    },
    ReceiverOnDifferentHart {
        current_hart_id: usize,
        receiver_hart_id: usize,
    },
    SenderEndpointSlotMissing,
    ReceiverEndpointSlotMissing,
    SenderEndpointSlotMismatch,
    ReceiverEndpointSlotMismatch,
    SenderEndpointRightsInsufficient,
    ReceiverEndpointRightsInsufficient,
    SenderEndpointEpochInvalid,
    ReceiverEndpointEpochInvalid,
    SenderNotRunning,
    ReceiverNotWaiting,
    ReceiverPriorityTooLow,
    SenderBudgetEmpty,
    EndpointNotArmedForReceiver,
    MessageTooLarge,
    IdentityCollision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcMulticoreResidency {
    pub current_hart_id: usize,
    pub sender_hart_id: usize,
    pub receiver_hart_id: usize,
    pub kernel_global_lock_owner_hart_id: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcFixedEndpointSlotPreconditions {
    pub sender_has_endpoint_slot: bool,
    pub receiver_has_endpoint_slot: bool,
    pub sender_capability_targets_endpoint: bool,
    pub receiver_capability_targets_endpoint: bool,
    pub sender_epoch_valid: bool,
    pub receiver_epoch_valid: bool,
    pub sender_has_send_rights: bool,
    pub receiver_has_receive_rights: bool,
}

impl IpcFixedEndpointSlotPreconditions {
    #[must_use]
    #[inline(always)]
    pub const fn satisfied(self) -> bool {
        self.sender_has_endpoint_slot
            && self.receiver_has_endpoint_slot
            && self.sender_capability_targets_endpoint
            && self.receiver_capability_targets_endpoint
            && self.sender_epoch_valid
            && self.receiver_epoch_valid
            && self.sender_has_send_rights
            && self.receiver_has_receive_rights
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcFastpathRuntimePreconditions {
    pub sender_running: bool,
    pub receiver_waiting: bool,
    pub receiver_priority_gte_sender: bool,
    pub sender_budget_positive: bool,
    pub endpoint_armed_for_receiver: bool,
    pub sender_receiver_distinct: bool,
    pub message_register_count_ok: bool,
}

impl IpcFastpathRuntimePreconditions {
    #[must_use]
    #[inline(always)]
    pub const fn satisfied(self) -> bool {
        self.endpoint_armed_for_receiver
            && self.sender_running
            && self.receiver_waiting
            && self.receiver_priority_gte_sender
            && self.sender_budget_positive
            && self.sender_receiver_distinct
            && self.message_register_count_ok
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcSlowPathMulticoreGuardEvidence {
    pub schema_version: u32,
    pub residency: IpcMulticoreResidency,
    pub fixed_slots: IpcFixedEndpointSlotPreconditions,
    pub runtime: IpcFastpathRuntimePreconditions,
    pub route: IpcFastpathRoute,
    pub fastpath_slot_count: usize,
    pub endpoint_slot_index: usize,
    pub reply_slot_index: usize,
    pub scheduler_queue_manipulation_allowed: bool,
}

#[must_use]
#[inline(always)]
pub const fn route_ipc_fastpath(
    residency: IpcMulticoreResidency,
    fixed_slots: IpcFixedEndpointSlotPreconditions,
    runtime: IpcFastpathRuntimePreconditions,
) -> IpcFastpathRoute {
    if residency.kernel_global_lock_owner_hart_id != residency.current_hart_id {
        return IpcFastpathRoute::SlowPath(
            IpcSlowPathReason::KernelGlobalLockNotHeldByCurrentHart {
                current_hart_id: residency.current_hart_id,
                owner_hart_id: residency.kernel_global_lock_owner_hart_id,
            },
        );
    }
    if residency.sender_hart_id != residency.current_hart_id {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::SenderOnDifferentHart {
            current_hart_id: residency.current_hart_id,
            sender_hart_id: residency.sender_hart_id,
        });
    }
    if residency.receiver_hart_id != residency.current_hart_id {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::ReceiverOnDifferentHart {
            current_hart_id: residency.current_hart_id,
            receiver_hart_id: residency.receiver_hart_id,
        });
    }
    if !fixed_slots.sender_has_endpoint_slot {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::SenderEndpointSlotMissing);
    }
    if !fixed_slots.receiver_has_endpoint_slot {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::ReceiverEndpointSlotMissing);
    }
    if !fixed_slots.sender_capability_targets_endpoint {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::SenderEndpointSlotMismatch);
    }
    if !fixed_slots.receiver_capability_targets_endpoint {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::ReceiverEndpointSlotMismatch);
    }
    if !fixed_slots.sender_epoch_valid {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::SenderEndpointEpochInvalid);
    }
    if !fixed_slots.receiver_epoch_valid {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::ReceiverEndpointEpochInvalid);
    }
    if !fixed_slots.sender_has_send_rights {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::SenderEndpointRightsInsufficient);
    }
    if !fixed_slots.receiver_has_receive_rights {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::ReceiverEndpointRightsInsufficient);
    }
    if !runtime.endpoint_armed_for_receiver {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::EndpointNotArmedForReceiver);
    }
    if !runtime.sender_running {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::SenderNotRunning);
    }
    if !runtime.receiver_waiting {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::ReceiverNotWaiting);
    }
    if !runtime.receiver_priority_gte_sender {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::ReceiverPriorityTooLow);
    }
    if !runtime.sender_budget_positive {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::SenderBudgetEmpty);
    }
    if !runtime.sender_receiver_distinct {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::IdentityCollision);
    }
    if !runtime.message_register_count_ok {
        return IpcFastpathRoute::SlowPath(IpcSlowPathReason::MessageTooLarge);
    }

    IpcFastpathRoute::Direct
}

#[must_use]
#[inline(always)]
pub const fn build_ipc_slow_path_multicore_guard_evidence(
    residency: IpcMulticoreResidency,
    fixed_slots: IpcFixedEndpointSlotPreconditions,
    runtime: IpcFastpathRuntimePreconditions,
) -> IpcSlowPathMulticoreGuardEvidence {
    IpcSlowPathMulticoreGuardEvidence {
        schema_version: IPC_SLOW_PATH_MULTICORE_GUARD_SCHEMA_VERSION,
        residency,
        fixed_slots,
        runtime,
        route: route_ipc_fastpath(residency, fixed_slots, runtime),
        fastpath_slot_count: IPC_FASTPATH_SLOT_COUNT,
        endpoint_slot_index: IPC_FASTPATH_ENDPOINT_SLOT_INDEX,
        reply_slot_index: IPC_FASTPATH_REPLY_SLOT_INDEX,
        scheduler_queue_manipulation_allowed: false,
    }
}
