#![forbid(unsafe_code)]

use core::cmp::min;

use crate::mem::tcb_context_core::{
    FastpathCapability, FastpathCapabilitySlot, IpcPhase, IpcTransfer, ThreadControlBlock,
    ThreadRunState,
};
use crate::microkernel_contracts::ipc_fastpath::{FastpathMessage, FastpathMessageError};
use crate::microkernel_contracts::trap::{
    decode_machine_trap, DecodedMachineTrap, MachineException, MachineTrapCause, MachineTrapFrame,
    MachineTrapSnapshot,
};
use crate::microkernel_contracts::{
    CapabilityId, CapabilityRights, KernelObjectId, KernelObjectKind,
};
use heapless::{Deque, Vec};

pub const MAX_CAPABILITY_ADDRESS_DEPTH: usize = 8;

const INVOCATION_SEND_SELECTOR: usize = 1;
const INVOCATION_CALL_SELECTOR: usize = 2;
const INVOCATION_RECV_SELECTOR: usize = 3;
const INVOCATION_REPLY_SELECTOR: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvocationOpcode {
    Send,
    Call,
    Receive,
    Reply,
    Unknown(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvocationCauseHandoff {
    pub decoded_trap: DecodedMachineTrap,
    pub selector: usize,
    pub opcode: InvocationOpcode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvocationCause {
    Invocation(InvocationCauseHandoff),
    Exceptional(DecodedMachineTrap),
}

#[must_use]
pub fn decode_invocation_cause(trap_frame: &MachineTrapFrame) -> InvocationCause {
    let decoded_trap = decode_machine_trap(MachineTrapSnapshot::from(trap_frame));
    match decoded_trap.cause {
        MachineTrapCause::Exception(
            MachineException::UserEnvironmentCall
            | MachineException::SupervisorEnvironmentCall
            | MachineException::MachineEnvironmentCall,
        ) => {
            let selector = trap_frame.a7;
            InvocationCause::Invocation(InvocationCauseHandoff {
                decoded_trap,
                selector,
                opcode: decode_invocation_opcode(selector),
            })
        }
        _ => InvocationCause::Exceptional(decoded_trap),
    }
}

const fn decode_invocation_opcode(selector: usize) -> InvocationOpcode {
    match selector {
        INVOCATION_SEND_SELECTOR => InvocationOpcode::Send,
        INVOCATION_CALL_SELECTOR => InvocationOpcode::Call,
        INVOCATION_RECV_SELECTOR => InvocationOpcode::Receive,
        INVOCATION_REPLY_SELECTOR => InvocationOpcode::Reply,
        other => InvocationOpcode::Unknown(other),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityAddress {
    depth: u8,
    path: [u8; MAX_CAPABILITY_ADDRESS_DEPTH],
}

impl CapabilityAddress {
    pub fn new(path: &[u8]) -> Result<Self, SlowpathError> {
        if path.is_empty() {
            return Err(SlowpathError::CapabilityAddressEmpty);
        }
        if path.len() > MAX_CAPABILITY_ADDRESS_DEPTH {
            return Err(SlowpathError::CapabilityAddressTooDeep {
                requested_depth: path.len(),
                max_depth: MAX_CAPABILITY_ADDRESS_DEPTH,
            });
        }

        let mut stored_path = [0u8; MAX_CAPABILITY_ADDRESS_DEPTH];
        for (index, component) in path.iter().enumerate() {
            stored_path[index] = *component;
        }

        Ok(Self {
            depth: path.len() as u8,
            path: stored_path,
        })
    }

    #[must_use]
    pub fn components(&self) -> &[u8] {
        &self.path[..usize::from(self.depth)]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySlotRecord {
    pub parent_cspace_object_id: KernelObjectId,
    pub slot_index: u8,
    pub capability_id: CapabilityId,
    pub target_object_id: KernelObjectId,
    pub target_kind: KernelObjectKind,
    pub rights: CapabilityRights,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySpace<const MAX_SLOTS: usize> {
    pub root_cspace_object_id: KernelObjectId,
    slots: Vec<CapabilitySlotRecord, MAX_SLOTS>,
}

impl<const MAX_SLOTS: usize> CapabilitySpace<MAX_SLOTS> {
    #[must_use]
    pub fn new(root_cspace_object_id: KernelObjectId) -> Self {
        Self {
            root_cspace_object_id,
            slots: Vec::new(),
        }
    }

    pub fn insert(&mut self, slot: CapabilitySlotRecord) -> Result<(), SlowpathError> {
        self.slots
            .push(slot)
            .map_err(|_| SlowpathError::CapabilitySpaceCapacityExceeded {
                capacity: MAX_SLOTS,
            })
    }

    pub fn resolve(
        &self,
        address: &CapabilityAddress,
        required_kind: KernelObjectKind,
        required_rights: CapabilityRights,
    ) -> Result<&CapabilitySlotRecord, SlowpathError> {
        let mut current_cspace = self.root_cspace_object_id.clone();
        let mut visited: Vec<KernelObjectId, MAX_CAPABILITY_ADDRESS_DEPTH> = Vec::new();

        for (depth_index, slot_index) in address.components().iter().enumerate() {
            visited.push(current_cspace.clone()).map_err(|_| {
                SlowpathError::CapabilityTraversalTooDeep {
                    attempted_depth: depth_index.saturating_add(1),
                    max_depth: MAX_CAPABILITY_ADDRESS_DEPTH,
                }
            })?;

            let slot = self
                .find_slot(&current_cspace, *slot_index)
                .ok_or_else(|| SlowpathError::CapabilitySlotMissing {
                    cspace_object_id: current_cspace.clone(),
                    slot_index: *slot_index,
                })?;

            let terminal = depth_index + 1 == address.components().len();
            if terminal {
                validate_required_kind(slot, required_kind)?;
                validate_required_rights(slot, required_rights)?;
                return Ok(slot);
            }

            if slot.target_kind != KernelObjectKind::CSpace {
                return Err(SlowpathError::CapabilityTraversalHitLeaf {
                    slot_index: *slot_index,
                    observed_kind: slot.target_kind,
                });
            }

            if visited.contains(&slot.target_object_id) {
                return Err(SlowpathError::CapabilityTraversalCycle {
                    cspace_object_id: slot.target_object_id.clone(),
                });
            }
            current_cspace = slot.target_object_id.clone();
        }

        Err(SlowpathError::CapabilityAddressEmpty)
    }

    fn find_slot(
        &self,
        cspace_object_id: &KernelObjectId,
        slot_index: u8,
    ) -> Option<&CapabilitySlotRecord> {
        self.slots.iter().find(|slot| {
            slot.parent_cspace_object_id == *cspace_object_id && slot.slot_index == slot_index
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationRequest {
    pub endpoint_capability_address: CapabilityAddress,
    pub message_word_count: u8,
    pub requested_donated_ticks: u16,
    pub reply_capability_id: CapabilityId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointOperation {
    Send,
    Call,
    Receive,
    Reply,
}

#[derive(Debug, Clone)]
pub struct SlowpathEndpoint<const QUEUE_DEPTH: usize> {
    pub endpoint_object_id: KernelObjectId,
    // Slowpath queues remain bounded and allocation-free. Waiters are selected
    // by effective priority and preserve FIFO order within the same priority.
    queued_senders: Deque<KernelObjectId, QUEUE_DEPTH>,
    queued_receivers: Deque<KernelObjectId, QUEUE_DEPTH>,
}

impl<const QUEUE_DEPTH: usize> SlowpathEndpoint<QUEUE_DEPTH> {
    #[must_use]
    pub fn new(endpoint_object_id: KernelObjectId) -> Self {
        Self {
            endpoint_object_id,
            queued_senders: Deque::new(),
            queued_receivers: Deque::new(),
        }
    }

    #[must_use]
    pub fn queued_sender_count(&self) -> usize {
        self.queued_senders.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlowpathDispatchOutcome {
    Delivered {
        endpoint_object_id: KernelObjectId,
        sender_thread_id: KernelObjectId,
        receiver_thread_id: KernelObjectId,
        transferred_message: FastpathMessage,
        donated_ticks: u16,
        reply_installed: bool,
    },
    SenderQueued {
        endpoint_object_id: KernelObjectId,
        sender_thread_id: KernelObjectId,
        queue_depth: usize,
    },
    ReceiverQueued {
        endpoint_object_id: KernelObjectId,
        receiver_thread_id: KernelObjectId,
        queue_depth: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlowpathError {
    CapabilityAddressEmpty,
    CapabilityAddressTooDeep {
        requested_depth: usize,
        max_depth: usize,
    },
    CapabilitySpaceCapacityExceeded {
        capacity: usize,
    },
    CapabilitySlotMissing {
        cspace_object_id: KernelObjectId,
        slot_index: u8,
    },
    CapabilityTraversalTooDeep {
        attempted_depth: usize,
        max_depth: usize,
    },
    CapabilityTraversalHitLeaf {
        slot_index: u8,
        observed_kind: KernelObjectKind,
    },
    CapabilityTraversalCycle {
        cspace_object_id: KernelObjectId,
    },
    CapabilityKindMismatch {
        expected_kind: KernelObjectKind,
        observed_kind: KernelObjectKind,
    },
    CapabilityRightsInsufficient {
        required_rights: CapabilityRights,
        observed_rights: CapabilityRights,
    },
    EndpointNotRegistered {
        endpoint_object_id: KernelObjectId,
    },
    ThreadNotRegistered {
        thread_object_id: KernelObjectId,
    },
    QueueFull {
        endpoint_object_id: KernelObjectId,
        queue: EndpointQueueKind,
        capacity: usize,
    },
    QueueRebuildCapacityExceeded {
        capacity: usize,
    },
    RequestedDonationExceedsSenderBudget {
        sender_thread_id: KernelObjectId,
        requested_ticks: u16,
        available_ticks: u16,
    },
    SchedulingBudgetOverflow {
        receiver_thread_id: KernelObjectId,
        current_ticks: u16,
        donated_ticks: u16,
    },
    InvocationOpcodeUnsupported {
        selector: usize,
    },
    ReplyCapabilityMissing {
        thread_object_id: KernelObjectId,
    },
    ReplyCapabilityTargetMissing {
        thread_object_id: KernelObjectId,
    },
    InvalidEndpointCapabilityTarget {
        endpoint_object_id: KernelObjectId,
    },
    Message(FastpathMessageError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointQueueKind {
    Senders,
    Receivers,
}

impl From<FastpathMessageError> for SlowpathError {
    fn from(value: FastpathMessageError) -> Self {
        Self::Message(value)
    }
}

pub fn dispatch_slowpath_endpoint<const MAX_SLOTS: usize, const QUEUE_DEPTH: usize>(
    invoking_thread_id: &KernelObjectId,
    operation: EndpointOperation,
    request: &InvocationRequest,
    cspace: &CapabilitySpace<MAX_SLOTS>,
    endpoints: &mut [SlowpathEndpoint<QUEUE_DEPTH>],
    threads: &mut [ThreadControlBlock],
) -> Result<SlowpathDispatchOutcome, SlowpathError> {
    let required_rights = match operation {
        EndpointOperation::Send | EndpointOperation::Call => CapabilityRights::read_write(),
        EndpointOperation::Receive | EndpointOperation::Reply => CapabilityRights::read_only(),
    };
    let endpoint_cap = cspace.resolve(
        &request.endpoint_capability_address,
        KernelObjectKind::Endpoint,
        required_rights,
    )?;
    let endpoint = endpoints
        .iter_mut()
        .find(|endpoint| endpoint.endpoint_object_id == endpoint_cap.target_object_id)
        .ok_or_else(|| SlowpathError::EndpointNotRegistered {
            endpoint_object_id: endpoint_cap.target_object_id.clone(),
        })?;

    match operation {
        EndpointOperation::Send | EndpointOperation::Call => {
            let sender_index = find_thread_index(threads, invoking_thread_id)?;
            if let Some(receiver_thread_id) =
                pop_next_waiter_by_priority(&mut endpoint.queued_receivers, threads)?
            {
                let receiver_index = find_thread_index(threads, &receiver_thread_id)?;
                transfer_between_threads(
                    threads,
                    sender_index,
                    receiver_index,
                    &endpoint.endpoint_object_id,
                    request,
                    operation == EndpointOperation::Call,
                )
            } else {
                queue_sender(endpoint, threads, sender_index)
            }
        }
        EndpointOperation::Receive => {
            let receiver_index = find_thread_index(threads, invoking_thread_id)?;
            if let Some(sender_thread_id) =
                pop_next_waiter_by_priority(&mut endpoint.queued_senders, threads)?
            {
                let sender_index = find_thread_index(threads, &sender_thread_id)?;
                transfer_between_threads(
                    threads,
                    sender_index,
                    receiver_index,
                    &endpoint.endpoint_object_id,
                    request,
                    false,
                )
            } else {
                queue_receiver(endpoint, threads, receiver_index)
            }
        }
        EndpointOperation::Reply => dispatch_reply(invoking_thread_id, request, threads),
    }
}

fn dispatch_reply(
    invoking_thread_id: &KernelObjectId,
    request: &InvocationRequest,
    threads: &mut [ThreadControlBlock],
) -> Result<SlowpathDispatchOutcome, SlowpathError> {
    let replier_index = find_thread_index(threads, invoking_thread_id)?;
    let reply_target_id = {
        let replier = &threads[replier_index];
        let reply_cap = replier
            .fastpath_caps
            .get(FastpathCapabilitySlot::Reply)
            .ok_or_else(|| SlowpathError::ReplyCapabilityMissing {
                thread_object_id: invoking_thread_id.clone(),
            })?;
        reply_cap.target_object_id.clone()
    };
    let reply_target_index = find_thread_index(threads, &reply_target_id)?;
    transfer_between_threads(
        threads,
        replier_index,
        reply_target_index,
        &reply_target_id,
        request,
        false,
    )
}

fn queue_sender<const QUEUE_DEPTH: usize>(
    endpoint: &mut SlowpathEndpoint<QUEUE_DEPTH>,
    threads: &mut [ThreadControlBlock],
    sender_index: usize,
) -> Result<SlowpathDispatchOutcome, SlowpathError> {
    let sender_thread_id = threads[sender_index].thread_object_id.clone();
    endpoint
        .queued_senders
        .push_back(sender_thread_id.clone())
        .map_err(|_| SlowpathError::QueueFull {
            endpoint_object_id: endpoint.endpoint_object_id.clone(),
            queue: EndpointQueueKind::Senders,
            capacity: QUEUE_DEPTH,
        })?;

    let sender = &mut threads[sender_index];
    sender.execution.state = ThreadRunState::BlockedOnSend;
    sender.execution.active_ipc = Some(IpcTransfer {
        endpoint_object_id: endpoint.endpoint_object_id.clone(),
        partner_thread_id: None,
        phase: IpcPhase::Send,
        donated_ticks: 0,
    });

    Ok(SlowpathDispatchOutcome::SenderQueued {
        endpoint_object_id: endpoint.endpoint_object_id.clone(),
        sender_thread_id,
        queue_depth: endpoint.queued_senders.len(),
    })
}

fn queue_receiver<const QUEUE_DEPTH: usize>(
    endpoint: &mut SlowpathEndpoint<QUEUE_DEPTH>,
    threads: &mut [ThreadControlBlock],
    receiver_index: usize,
) -> Result<SlowpathDispatchOutcome, SlowpathError> {
    let receiver_thread_id = threads[receiver_index].thread_object_id.clone();
    endpoint
        .queued_receivers
        .push_back(receiver_thread_id.clone())
        .map_err(|_| SlowpathError::QueueFull {
            endpoint_object_id: endpoint.endpoint_object_id.clone(),
            queue: EndpointQueueKind::Receivers,
            capacity: QUEUE_DEPTH,
        })?;

    threads[receiver_index].wait_on_receive(&endpoint.endpoint_object_id);

    Ok(SlowpathDispatchOutcome::ReceiverQueued {
        endpoint_object_id: endpoint.endpoint_object_id.clone(),
        receiver_thread_id,
        queue_depth: endpoint.queued_receivers.len(),
    })
}

fn transfer_between_threads(
    threads: &mut [ThreadControlBlock],
    sender_index: usize,
    receiver_index: usize,
    endpoint_object_id: &KernelObjectId,
    request: &InvocationRequest,
    install_reply: bool,
) -> Result<SlowpathDispatchOutcome, SlowpathError> {
    if sender_index == receiver_index {
        return Err(SlowpathError::ReplyCapabilityTargetMissing {
            thread_object_id: threads[sender_index].thread_object_id.clone(),
        });
    }

    let (sender, receiver) = split_two_threads_mut(threads, sender_index, receiver_index);
    let donated_ticks = validate_donation(sender, receiver, request.requested_donated_ticks)?;
    let transferred_message =
        FastpathMessage::from_trap_frame(sender.trap_return_frame(), request.message_word_count)?;

    sender.execution.state = ThreadRunState::BlockedOnSend;
    sender.execution.active_ipc = Some(IpcTransfer {
        endpoint_object_id: endpoint_object_id.clone(),
        partner_thread_id: Some(receiver.thread_object_id.clone()),
        phase: IpcPhase::Send,
        donated_ticks,
    });
    transferred_message.write_to_trap_frame(&mut receiver.arch.trap_frame);
    receiver.execution.state = ThreadRunState::Running;
    receiver.execution.active_ipc = Some(IpcTransfer {
        endpoint_object_id: endpoint_object_id.clone(),
        partner_thread_id: Some(sender.thread_object_id.clone()),
        phase: IpcPhase::Receive,
        donated_ticks,
    });
    receiver.execution.resume_count = receiver.execution.resume_count.saturating_add(1);
    receiver.scheduling.context_switches = receiver.scheduling.context_switches.saturating_add(1);
    receiver.scheduling.donate_budget(donated_ticks);

    if install_reply {
        receiver.bind_fastpath_capability(
            FastpathCapabilitySlot::Reply,
            FastpathCapability {
                capability_id: request.reply_capability_id.clone(),
                target_object_id: sender.thread_object_id.clone(),
                rights: CapabilityRights {
                    read: true,
                    write: true,
                    grant: true,
                    execute: false,
                    manage: false,
                },
                issued_epoch: 0,
                revoked_at_epoch: None,
            },
        );
    }

    Ok(SlowpathDispatchOutcome::Delivered {
        endpoint_object_id: endpoint_object_id.clone(),
        sender_thread_id: sender.thread_object_id.clone(),
        receiver_thread_id: receiver.thread_object_id.clone(),
        transferred_message,
        donated_ticks,
        reply_installed: install_reply,
    })
}

fn pop_next_waiter_by_priority<const QUEUE_DEPTH: usize>(
    queue: &mut Deque<KernelObjectId, QUEUE_DEPTH>,
    threads: &[ThreadControlBlock],
) -> Result<Option<KernelObjectId>, SlowpathError> {
    let original_len = queue.len();
    if original_len == 0 {
        return Ok(None);
    }

    let mut waiters: Vec<KernelObjectId, QUEUE_DEPTH> = Vec::new();
    for _ in 0..original_len {
        if let Some(thread_object_id) = queue.pop_front() {
            waiters.push(thread_object_id).map_err(|_| {
                SlowpathError::QueueRebuildCapacityExceeded {
                    capacity: QUEUE_DEPTH,
                }
            })?;
        }
    }

    let mut selected_index = 0usize;
    let mut selected_priority = thread_effective_priority(threads, &waiters[selected_index])?;
    for (index, thread_object_id) in waiters.iter().enumerate().skip(1) {
        let candidate_priority = thread_effective_priority(threads, thread_object_id)?;
        if candidate_priority > selected_priority {
            selected_index = index;
            selected_priority = candidate_priority;
        }
    }

    let selected = waiters[selected_index].clone();
    for (index, thread_object_id) in waiters.into_iter().enumerate() {
        if index != selected_index {
            let result = queue.push_back(thread_object_id);
            debug_assert!(result.is_ok(), "bounded queue rebuild should fit");
        }
    }

    Ok(Some(selected))
}

fn thread_effective_priority(
    threads: &[ThreadControlBlock],
    thread_object_id: &KernelObjectId,
) -> Result<u8, SlowpathError> {
    let thread_index = find_thread_index(threads, thread_object_id)?;
    Ok(threads[thread_index].scheduling.effective_priority)
}

fn validate_donation(
    sender: &ThreadControlBlock,
    receiver: &ThreadControlBlock,
    requested_donated_ticks: u16,
) -> Result<u16, SlowpathError> {
    if requested_donated_ticks > sender.scheduling.remaining_ticks {
        return Err(SlowpathError::RequestedDonationExceedsSenderBudget {
            sender_thread_id: sender.thread_object_id.clone(),
            requested_ticks: requested_donated_ticks,
            available_ticks: sender.scheduling.remaining_ticks,
        });
    }

    receiver
        .scheduling
        .remaining_ticks
        .checked_add(requested_donated_ticks)
        .ok_or_else(|| SlowpathError::SchedulingBudgetOverflow {
            receiver_thread_id: receiver.thread_object_id.clone(),
            current_ticks: receiver.scheduling.remaining_ticks,
            donated_ticks: requested_donated_ticks,
        })?;

    Ok(min(
        sender.scheduling.remaining_ticks,
        requested_donated_ticks,
    ))
}

fn split_two_threads_mut(
    threads: &mut [ThreadControlBlock],
    left_index: usize,
    right_index: usize,
) -> (&mut ThreadControlBlock, &mut ThreadControlBlock) {
    if left_index < right_index {
        let (left, right) = threads.split_at_mut(right_index);
        (&mut left[left_index], &mut right[0])
    } else {
        let (left, right) = threads.split_at_mut(left_index);
        (&mut right[0], &mut left[right_index])
    }
}

fn find_thread_index(
    threads: &[ThreadControlBlock],
    thread_object_id: &KernelObjectId,
) -> Result<usize, SlowpathError> {
    threads
        .iter()
        .position(|thread| thread.thread_object_id == *thread_object_id)
        .ok_or_else(|| SlowpathError::ThreadNotRegistered {
            thread_object_id: thread_object_id.clone(),
        })
}

fn validate_required_kind(
    slot: &CapabilitySlotRecord,
    required_kind: KernelObjectKind,
) -> Result<(), SlowpathError> {
    if slot.target_kind == required_kind {
        Ok(())
    } else {
        Err(SlowpathError::CapabilityKindMismatch {
            expected_kind: required_kind,
            observed_kind: slot.target_kind,
        })
    }
}

fn validate_required_rights(
    slot: &CapabilitySlotRecord,
    required_rights: CapabilityRights,
) -> Result<(), SlowpathError> {
    let rights_satisfied = (!required_rights.read || slot.rights.read)
        && (!required_rights.write || slot.rights.write)
        && (!required_rights.grant || slot.rights.grant)
        && (!required_rights.execute || slot.rights.execute)
        && (!required_rights.manage || slot.rights.manage);

    if rights_satisfied {
        Ok(())
    } else {
        Err(SlowpathError::CapabilityRightsInsufficient {
            required_rights,
            observed_rights: slot.rights,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decode_invocation_cause, dispatch_slowpath_endpoint, CapabilityAddress,
        CapabilitySlotRecord, CapabilitySpace, EndpointOperation, InvocationCause,
        InvocationOpcode, InvocationRequest, SlowpathDispatchOutcome, SlowpathEndpoint,
        SlowpathError,
    };
    use crate::mem::tcb_context_core::{
        FastpathCapability, FastpathCapabilitySlot, ThreadControlBlock,
    };
    use crate::microkernel_contracts::trap::MachineTrapFrame;
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityRights,
        InitialThreadDescriptor, KernelObjectKind,
    };

    #[test]
    fn decodes_environment_call_into_invocation_handoff() {
        let trap_frame = MachineTrapFrame {
            mcause: 8,
            a7: 2,
            ..MachineTrapFrame::default()
        };

        let cause = decode_invocation_cause(&trap_frame);

        match cause {
            InvocationCause::Invocation(handoff) => {
                assert_eq!(handoff.selector, 2);
                assert_eq!(handoff.opcode, InvocationOpcode::Call);
            }
            InvocationCause::Exceptional(other) => {
                panic!("expected invocation handoff, observed {other:?}")
            }
        }
    }

    #[test]
    fn bounded_capability_walk_resolves_nested_endpoint_capability() {
        let root_id = kernel_object_id("cspace-root");
        let level_one_id = kernel_object_id("cspace-level-1");
        let endpoint_id = kernel_object_id("endpoint-1");
        let mut cspace = CapabilitySpace::<8>::new(root_id.clone());
        match cspace.insert(CapabilitySlotRecord {
            parent_cspace_object_id: root_id,
            slot_index: 4,
            capability_id: capability_id("to-level-1"),
            target_object_id: level_one_id.clone(),
            target_kind: KernelObjectKind::CSpace,
            rights: CapabilityRights::full(),
        }) {
            Ok(()) => {}
            Err(error) => panic!("nested cspace slot should insert: {error:?}"),
        }
        match cspace.insert(CapabilitySlotRecord {
            parent_cspace_object_id: level_one_id,
            slot_index: 7,
            capability_id: capability_id("to-endpoint"),
            target_object_id: endpoint_id.clone(),
            target_kind: KernelObjectKind::Endpoint,
            rights: CapabilityRights::read_write(),
        }) {
            Ok(()) => {}
            Err(error) => panic!("endpoint slot should insert: {error:?}"),
        }

        let resolved = match cspace.resolve(
            &CapabilityAddress::new(&[4, 7])
                .unwrap_or_else(|error| panic!("capability address should be valid: {error:?}")),
            KernelObjectKind::Endpoint,
            CapabilityRights::read_write(),
        ) {
            Ok(slot) => slot,
            Err(error) => panic!("nested slot should resolve: {error:?}"),
        };

        assert_eq!(resolved.target_object_id, endpoint_id);
    }

    #[test]
    fn send_slowpath_queues_sender_when_no_waiting_receiver_exists() {
        let endpoint_id = kernel_object_id("endpoint-queue-send");
        let cspace = base_endpoint_cspace(endpoint_id.clone());
        let sender_id = kernel_object_id("sender");
        let mut endpoints = [SlowpathEndpoint::<4>::new(endpoint_id.clone())];
        let mut threads = [thread("sender", "sender", "cspace-s", 7, 8, &endpoint_id)];
        let request = InvocationRequest {
            endpoint_capability_address: match CapabilityAddress::new(&[1]) {
                Ok(address) => address,
                Err(error) => panic!("address should be valid: {error:?}"),
            },
            message_word_count: 2,
            requested_donated_ticks: 3,
            reply_capability_id: capability_id("reply-cap"),
        };

        let outcome = match dispatch_slowpath_endpoint(
            &sender_id,
            EndpointOperation::Send,
            &request,
            &cspace,
            &mut endpoints,
            &mut threads,
        ) {
            Ok(outcome) => outcome,
            Err(error) => panic!("sender should be queued: {error:?}"),
        };

        assert_eq!(
            outcome,
            SlowpathDispatchOutcome::SenderQueued {
                endpoint_object_id: endpoint_id,
                sender_thread_id: sender_id,
                queue_depth: 1,
            }
        );
        assert_eq!(
            threads[0].execution.state,
            crate::mem::tcb_context_core::ThreadRunState::BlockedOnSend
        );
    }

    #[test]
    fn call_slowpath_delivers_to_waiting_receiver_and_installs_reply_capability() {
        let endpoint_id = kernel_object_id("endpoint-call");
        let caller_id = kernel_object_id("caller");
        let receiver_id = kernel_object_id("receiver");
        let cspace = base_endpoint_cspace(endpoint_id.clone());
        let mut endpoints = [SlowpathEndpoint::<4>::new(endpoint_id.clone())];
        let mut caller = thread("caller", "caller", "cspace-c", 9, 8, &endpoint_id);
        let mut receiver = thread("receiver", "receiver", "cspace-r", 9, 8, &endpoint_id);
        receiver.wait_on_receive(&endpoint_id);
        match endpoints[0].queued_receivers.push_back(receiver_id.clone()) {
            Ok(()) => {}
            Err(_) => panic!("receiver queue should have capacity"),
        }
        caller.arch.trap_frame = MachineTrapFrame {
            a0: 10,
            a1: 20,
            a2: 30,
            a3: 40,
            ..MachineTrapFrame::default()
        };
        let mut threads = [caller, receiver];
        let request = InvocationRequest {
            endpoint_capability_address: match CapabilityAddress::new(&[1]) {
                Ok(address) => address,
                Err(error) => panic!("address should be valid: {error:?}"),
            },
            message_word_count: 4,
            requested_donated_ticks: 3,
            reply_capability_id: capability_id("reply-cap-call"),
        };

        let outcome = match dispatch_slowpath_endpoint(
            &caller_id,
            EndpointOperation::Call,
            &request,
            &cspace,
            &mut endpoints,
            &mut threads,
        ) {
            Ok(outcome) => outcome,
            Err(error) => panic!("call should deliver through slowpath: {error:?}"),
        };

        match outcome {
            SlowpathDispatchOutcome::Delivered {
                receiver_thread_id,
                donated_ticks,
                reply_installed,
                ..
            } => {
                assert_eq!(receiver_thread_id, receiver_id);
                assert_eq!(donated_ticks, 3);
                assert!(reply_installed);
            }
            other => panic!("expected delivery, observed {other:?}"),
        }
        assert_eq!(threads[1].arch.trap_frame.a0, 10);
        assert_eq!(threads[1].arch.trap_frame.a3, 40);
        match threads[1].fastpath_caps.get(FastpathCapabilitySlot::Reply) {
            Some(reply) => assert_eq!(reply.target_object_id, caller_id),
            None => panic!("reply capability should be installed"),
        }
    }

    #[test]
    fn capability_walk_rejects_cycles() {
        let root_id = kernel_object_id("cycle-root");
        let mut cspace = CapabilitySpace::<4>::new(root_id.clone());
        match cspace.insert(CapabilitySlotRecord {
            parent_cspace_object_id: root_id.clone(),
            slot_index: 1,
            capability_id: capability_id("cycle-cap"),
            target_object_id: root_id.clone(),
            target_kind: KernelObjectKind::CSpace,
            rights: CapabilityRights::full(),
        }) {
            Ok(()) => {}
            Err(error) => panic!("cycle slot should insert for test: {error:?}"),
        }

        let error = match cspace.resolve(
            &match CapabilityAddress::new(&[1, 1]) {
                Ok(address) => address,
                Err(error) => panic!("address should be valid: {error:?}"),
            },
            KernelObjectKind::Endpoint,
            CapabilityRights::read_only(),
        ) {
            Ok(_) => panic!("cyclic capability walk should fail"),
            Err(error) => error,
        };

        match error {
            SlowpathError::CapabilityTraversalCycle { cspace_object_id } => {
                assert_eq!(cspace_object_id, root_id);
            }
            other => panic!("expected cycle error, observed {other:?}"),
        }
    }

    #[test]
    fn receive_slowpath_selects_highest_priority_sender_and_preserves_fifo_for_ties() {
        let endpoint_id = kernel_object_id("endpoint-priority-queue");
        let receiver_id = kernel_object_id("receiver");
        let low_id = kernel_object_id("sender-low");
        let high_a_id = kernel_object_id("sender-high-a");
        let high_b_id = kernel_object_id("sender-high-b");
        let cspace = base_endpoint_cspace(endpoint_id.clone());
        let mut endpoints = [SlowpathEndpoint::<4>::new(endpoint_id.clone())];

        let mut sender_low = thread("sender-low", "sender-low", "cspace-low", 3, 6, &endpoint_id);
        let mut sender_high_a = thread(
            "sender-high-a",
            "sender-high-a",
            "cspace-ha",
            9,
            6,
            &endpoint_id,
        );
        let mut sender_high_b = thread(
            "sender-high-b",
            "sender-high-b",
            "cspace-hb",
            9,
            6,
            &endpoint_id,
        );
        sender_low.arch.trap_frame.a0 = 11;
        sender_high_a.arch.trap_frame.a0 = 22;
        sender_high_b.arch.trap_frame.a0 = 33;
        sender_low.execution.state = crate::mem::tcb_context_core::ThreadRunState::BlockedOnSend;
        sender_high_a.execution.state = crate::mem::tcb_context_core::ThreadRunState::BlockedOnSend;
        sender_high_b.execution.state = crate::mem::tcb_context_core::ThreadRunState::BlockedOnSend;

        match endpoints[0].queued_senders.push_back(low_id.clone()) {
            Ok(()) => {}
            Err(_) => panic!("sender queue should accept low priority waiter"),
        }
        match endpoints[0].queued_senders.push_back(high_a_id.clone()) {
            Ok(()) => {}
            Err(_) => panic!("sender queue should accept first high priority waiter"),
        }
        match endpoints[0].queued_senders.push_back(high_b_id.clone()) {
            Ok(()) => {}
            Err(_) => panic!("sender queue should accept second high priority waiter"),
        }

        let receiver = thread("receiver", "receiver", "cspace-r", 9, 8, &endpoint_id);
        let mut threads = [sender_low, sender_high_a, sender_high_b, receiver];
        let request = InvocationRequest {
            endpoint_capability_address: CapabilityAddress::new(&[1])
                .unwrap_or_else(|error| panic!("address should be valid: {error:?}")),
            message_word_count: 1,
            requested_donated_ticks: 2,
            reply_capability_id: capability_id("reply-cap-priority"),
        };

        let first = dispatch_slowpath_endpoint(
            &receiver_id,
            EndpointOperation::Receive,
            &request,
            &cspace,
            &mut endpoints,
            &mut threads,
        )
        .unwrap_or_else(|error| panic!("receiver should get highest priority sender: {error:?}"));
        let second = dispatch_slowpath_endpoint(
            &receiver_id,
            EndpointOperation::Receive,
            &request,
            &cspace,
            &mut endpoints,
            &mut threads,
        )
        .unwrap_or_else(|error| {
            panic!("receiver should preserve FIFO among same priority: {error:?}")
        });

        match first {
            SlowpathDispatchOutcome::Delivered {
                sender_thread_id, ..
            } => assert_eq!(sender_thread_id, high_a_id),
            other => panic!("expected first receive to deliver, observed {other:?}"),
        }
        match second {
            SlowpathDispatchOutcome::Delivered {
                sender_thread_id, ..
            } => assert_eq!(sender_thread_id, high_b_id),
            other => panic!("expected second receive to deliver, observed {other:?}"),
        }
        assert_eq!(endpoints[0].queued_sender_count(), 1);
        assert_eq!(threads[3].arch.trap_frame.a0, 33);
    }

    #[test]
    fn rejects_donation_request_larger_than_sender_budget() {
        let endpoint_id = kernel_object_id("endpoint-budget-check");
        let caller_id = kernel_object_id("caller");
        let receiver_id = kernel_object_id("receiver");
        let cspace = base_endpoint_cspace(endpoint_id.clone());
        let mut endpoints = [SlowpathEndpoint::<4>::new(endpoint_id.clone())];
        let caller = thread("caller", "caller", "cspace-c", 9, 2, &endpoint_id);
        let mut receiver = thread("receiver", "receiver", "cspace-r", 9, 8, &endpoint_id);
        receiver.wait_on_receive(&endpoint_id);
        match endpoints[0].queued_receivers.push_back(receiver_id) {
            Ok(()) => {}
            Err(_) => panic!("receiver queue should have capacity"),
        }
        let mut threads = [caller, receiver];
        let request = InvocationRequest {
            endpoint_capability_address: CapabilityAddress::new(&[1])
                .unwrap_or_else(|error| panic!("address should be valid: {error:?}")),
            message_word_count: 1,
            requested_donated_ticks: 3,
            reply_capability_id: capability_id("reply-cap-over-budget"),
        };

        let error = dispatch_slowpath_endpoint(
            &caller_id,
            EndpointOperation::Call,
            &request,
            &cspace,
            &mut endpoints,
            &mut threads,
        )
        .expect_err("oversized donation should be rejected");

        match error {
            SlowpathError::RequestedDonationExceedsSenderBudget {
                sender_thread_id,
                requested_ticks,
                available_ticks,
            } => {
                assert_eq!(sender_thread_id, caller_id);
                assert_eq!(requested_ticks, 3);
                assert_eq!(available_ticks, 2);
            }
            other => panic!("expected donation budget error, observed {other:?}"),
        }
    }

    fn base_endpoint_cspace(
        endpoint_id: crate::microkernel_contracts::KernelObjectId,
    ) -> CapabilitySpace<4> {
        let root_id = kernel_object_id("root-cspace");
        let mut cspace = CapabilitySpace::<4>::new(root_id.clone());
        match cspace.insert(CapabilitySlotRecord {
            parent_cspace_object_id: root_id,
            slot_index: 1,
            capability_id: capability_id("endpoint-cap"),
            target_object_id: endpoint_id,
            target_kind: KernelObjectKind::Endpoint,
            rights: CapabilityRights::read_write(),
        }) {
            Ok(()) => cspace,
            Err(error) => panic!("endpoint capability should insert: {error:?}"),
        }
    }

    fn thread(
        thread_name: &str,
        thread_id: &str,
        cspace_id: &str,
        priority: u8,
        ticks: u16,
        endpoint_id: &crate::microkernel_contracts::KernelObjectId,
    ) -> ThreadControlBlock {
        let descriptor = InitialThreadDescriptor {
            thread_object_id: kernel_object_id(thread_id),
            thread_name: parse_thread_name(thread_name)
                .unwrap_or_else(|error| panic!("thread name should parse: {error:?}")),
            entry_point: 0x1000,
            stack_pointer: 0x8000,
            priority,
            cspace_object_id: kernel_object_id(cspace_id),
        };
        let mut tcb = match ThreadControlBlock::new(&descriptor, ticks) {
            Ok(tcb) => tcb,
            Err(error) => panic!("tcb should initialize: {error:?}"),
        };
        tcb.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id("bound-endpoint-cap"),
                target_object_id: endpoint_id.clone(),
                rights: CapabilityRights::read_write(),
                issued_epoch: 0,
                revoked_at_epoch: None,
            },
        );
        tcb
    }

    fn capability_id(value: &str) -> crate::microkernel_contracts::CapabilityId {
        match parse_capability_id(value) {
            Ok(value) => value,
            Err(error) => panic!("capability id should parse: {error:?}"),
        }
    }

    fn kernel_object_id(value: &str) -> crate::microkernel_contracts::KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(value) => value,
            Err(error) => panic!("kernel object id should parse: {error:?}"),
        }
    }
}
