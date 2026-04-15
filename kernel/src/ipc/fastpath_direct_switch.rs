#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use core::cmp::min;

use crate::mem::tcb_context_core::{
    FastpathCapabilitySlot, TcbError, ThreadControlBlock, ThreadRunState,
};
use crate::microkernel_contracts::ipc_fastpath::{FastpathMessage, FastpathMessageError};
use crate::microkernel_contracts::{
    CapabilityId, CapabilityRights, CapabilityValidationError, KernelObjectId,
};
use crate::sched::minimal_scheduler_transfer::{
    direct_transfer_eligibility, MinimalSchedulerTransferError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastpathEndpoint {
    pub endpoint_object_id: KernelObjectId,
    // fastpath_assumption: l7.uniprocessor-armed-receiver
    // Uniprocessor fastpath state for the directly armed receiver.
    // fastpath_assumption: l7.smp-escalation-requires-cas
    // If this path is promoted to SMP, the arm/consume transition must become a
    // single atomic CAS-backed state machine so two senders cannot concurrently
    // consume the same waiting receiver slot.
    waiting_receiver: Option<KernelObjectId>,
}

impl FastpathEndpoint {
    #[must_use]
    pub fn new(endpoint_object_id: KernelObjectId) -> Self {
        Self {
            endpoint_object_id,
            waiting_receiver: None,
        }
    }

    pub fn arm_waiting_receiver(
        &mut self,
        receiver: &ThreadControlBlock,
    ) -> Result<(), FastpathSwitchError> {
        validate_waiting_receiver(receiver, &self.endpoint_object_id)?;
        validate_endpoint_slot(receiver, &self.endpoint_object_id, false)?;

        match &self.waiting_receiver {
            Some(waiting_thread_id) if *waiting_thread_id != receiver.thread_object_id => {
                Err(FastpathSwitchError::EndpointAlreadyArmed {
                    endpoint_object_id: self.endpoint_object_id.clone(),
                    receiver_thread_id: waiting_thread_id.clone(),
                })
            }
            Some(_) => Ok(()),
            None => {
                self.waiting_receiver = Some(receiver.thread_object_id.clone());
                Ok(())
            }
        }
    }

    #[must_use]
    pub fn is_armed_for_receiver(&self, receiver_thread_id: &KernelObjectId) -> bool {
        matches!(
            &self.waiting_receiver,
            Some(waiting_thread_id) if *waiting_thread_id == *receiver_thread_id
        )
    }

    fn consume_waiting_receiver(
        &mut self,
        receiver_thread_id: &KernelObjectId,
    ) -> Result<(), FastpathSwitchError> {
        match &self.waiting_receiver {
            Some(waiting_thread_id) if *waiting_thread_id == *receiver_thread_id => {
                self.waiting_receiver = None;
                Ok(())
            }
            Some(waiting_thread_id) => Err(FastpathSwitchError::ReceiverNotArmedOnEndpoint {
                endpoint_object_id: self.endpoint_object_id.clone(),
                receiver_thread_id: waiting_thread_id.clone(),
            }),
            None => Err(FastpathSwitchError::EndpointHasNoWaitingReceiver {
                endpoint_object_id: self.endpoint_object_id.clone(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastpathInvocation {
    pub message_word_count: u8,
    pub reply_capability_id: CapabilityId,
    pub requested_donated_ticks: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastpathSwitchOutcome {
    pub endpoint_object_id: KernelObjectId,
    pub sender_thread_id: KernelObjectId,
    pub receiver_thread_id: KernelObjectId,
    pub transferred_message: FastpathMessage,
    pub donated_ticks: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastpathSwitchError {
    EndpointAlreadyArmed {
        endpoint_object_id: KernelObjectId,
        receiver_thread_id: KernelObjectId,
    },
    EndpointHasNoWaitingReceiver {
        endpoint_object_id: KernelObjectId,
    },
    ReceiverNotArmedOnEndpoint {
        endpoint_object_id: KernelObjectId,
        receiver_thread_id: KernelObjectId,
    },
    SenderEndpointCapabilityMissing,
    ReceiverEndpointCapabilityMissing,
    EndpointCapabilityMissing {
        thread_object_id: KernelObjectId,
    },
    EndpointCapabilityExpired {
        thread_object_id: KernelObjectId,
        capability_id: CapabilityId,
        capability_epoch: u64,
        current_epoch: u64,
    },
    EndpointCapabilityRevoked {
        thread_object_id: KernelObjectId,
        capability_id: CapabilityId,
        revoked_at_epoch: u64,
    },
    EndpointCapabilityMismatch {
        thread_object_id: KernelObjectId,
        endpoint_object_id: KernelObjectId,
        capability_target_object_id: KernelObjectId,
    },
    EndpointCapabilityInsufficient {
        thread_object_id: KernelObjectId,
        required_rights: CapabilityRights,
        observed_rights: CapabilityRights,
    },
    ReceiverNotWaiting {
        receiver_thread_id: KernelObjectId,
    },
    SenderNotRunning {
        sender_thread_id: KernelObjectId,
        observed_state: ThreadRunState,
    },
    ReceiverPriorityTooLow {
        sender_thread_id: KernelObjectId,
        receiver_thread_id: KernelObjectId,
        sender_priority: u8,
        receiver_priority: u8,
    },
    SenderHasNoBudget {
        sender_thread_id: KernelObjectId,
    },
    SenderReceiverIdentityCollision {
        thread_object_id: KernelObjectId,
    },
    Message(FastpathMessageError),
    Tcb(TcbError),
}

impl From<FastpathMessageError> for FastpathSwitchError {
    fn from(value: FastpathMessageError) -> Self {
        Self::Message(value)
    }
}

impl From<TcbError> for FastpathSwitchError {
    fn from(value: TcbError) -> Self {
        Self::Tcb(value)
    }
}

pub fn direct_switch(
    endpoint: &mut FastpathEndpoint,
    sender: &mut ThreadControlBlock,
    receiver: &mut ThreadControlBlock,
    invocation: &FastpathInvocation,
    current_epoch: u64,
) -> Result<FastpathSwitchOutcome, FastpathSwitchError> {
    if sender.thread_object_id == receiver.thread_object_id {
        return Err(FastpathSwitchError::SenderReceiverIdentityCollision {
            thread_object_id: sender.thread_object_id.clone(),
        });
    }

    match &endpoint.waiting_receiver {
        Some(waiting_thread_id) if *waiting_thread_id == receiver.thread_object_id => {}
        Some(waiting_thread_id) => {
            return Err(FastpathSwitchError::ReceiverNotArmedOnEndpoint {
                endpoint_object_id: endpoint.endpoint_object_id.clone(),
                receiver_thread_id: waiting_thread_id.clone(),
            });
        }
        None => {
            return Err(FastpathSwitchError::EndpointHasNoWaitingReceiver {
                endpoint_object_id: endpoint.endpoint_object_id.clone(),
            });
        }
    }
    validate_endpoint_slot(sender, &endpoint.endpoint_object_id, true)?;
    validate_endpoint_slot(receiver, &endpoint.endpoint_object_id, false)?;
    validate_waiting_receiver(receiver, &endpoint.endpoint_object_id)?;

    let transfer = direct_transfer_eligibility(
        sender,
        receiver,
        invocation.requested_donated_ticks,
        current_epoch,
    )
    .map_err(map_direct_transfer_error)?;
    if !transfer.sender_running {
        endpoint.waiting_receiver = Some(receiver.thread_object_id.clone());
        return Err(FastpathSwitchError::SenderNotRunning {
            sender_thread_id: sender.thread_object_id.clone(),
            observed_state: sender.execution.state,
        });
    }

    let sender_priority = transfer.sender_effective_priority;
    let receiver_priority = transfer.receiver_effective_priority;
    if receiver_priority < sender_priority {
        endpoint.waiting_receiver = Some(receiver.thread_object_id.clone());
        return Err(FastpathSwitchError::ReceiverPriorityTooLow {
            sender_thread_id: sender.thread_object_id.clone(),
            receiver_thread_id: receiver.thread_object_id.clone(),
            sender_priority,
            receiver_priority,
        });
    }

    if transfer.sender_remaining_ticks == 0 {
        endpoint.waiting_receiver = Some(receiver.thread_object_id.clone());
        return Err(FastpathSwitchError::SenderHasNoBudget {
            sender_thread_id: sender.thread_object_id.clone(),
        });
    }

    endpoint.consume_waiting_receiver(&receiver.thread_object_id)?;

    let donated_ticks = min(
        transfer.sender_remaining_ticks,
        transfer.donated_ticks_ceiling,
    );
    let transferred_message = FastpathMessage::from_trap_frame(
        sender.trap_return_frame(),
        invocation.message_word_count,
    )?;

    sender.prepare_send(
        &endpoint.endpoint_object_id,
        &receiver.thread_object_id,
        donated_ticks,
    )?;
    // fastpath_assumption: l7.direct-trap-frame-write
    // The fastpath writes directly into the receiver trap frame. L5 must only
    // invoke this path when the destination TCB/trap-frame mapping invariant is
    // already satisfied for the current core.
    transferred_message.write_to_trap_frame(&mut receiver.arch.trap_frame);
    receiver.complete_direct_receive(
        &sender.thread_object_id,
        &endpoint.endpoint_object_id,
        donated_ticks,
    )?;
    receiver.install_reply_capability_for(
        invocation.reply_capability_id.clone(),
        &sender.thread_object_id,
        current_epoch,
    );

    Ok(FastpathSwitchOutcome {
        endpoint_object_id: endpoint.endpoint_object_id.clone(),
        sender_thread_id: sender.thread_object_id.clone(),
        receiver_thread_id: receiver.thread_object_id.clone(),
        transferred_message,
        donated_ticks,
    })
}

fn map_direct_transfer_error(error: MinimalSchedulerTransferError) -> FastpathSwitchError {
    match error {
        MinimalSchedulerTransferError::EndpointCapabilityMissing { thread_object_id } => {
            FastpathSwitchError::EndpointCapabilityMissing { thread_object_id }
        }
        MinimalSchedulerTransferError::EndpointCapabilityInvalid {
            thread_object_id,
            error,
        } => match error {
            CapabilityValidationError::CapabilityExpired {
                capability_id,
                capability_epoch,
                current_epoch,
            } => FastpathSwitchError::EndpointCapabilityExpired {
                thread_object_id,
                capability_id,
                capability_epoch,
                current_epoch,
            },
            CapabilityValidationError::CapabilityRevoked {
                capability_id,
                revoked_at_epoch,
            } => FastpathSwitchError::EndpointCapabilityRevoked {
                thread_object_id,
                capability_id,
                revoked_at_epoch,
            },
            CapabilityValidationError::UnknownCapability { .. }
            | CapabilityValidationError::KernelHalted(_)
            | CapabilityValidationError::CapabilityIdInvalid(_) => {
                FastpathSwitchError::EndpointCapabilityMissing { thread_object_id }
            }
        },
        MinimalSchedulerTransferError::Scheduler(_)
        | MinimalSchedulerTransferError::InitialThreadNotRunnable { .. }
        | MinimalSchedulerTransferError::RunnableThreadCountOutOfRange { .. }
        | MinimalSchedulerTransferError::InitialThreadNotFound { .. }
        | MinimalSchedulerTransferError::ScheduledThreadMismatch { .. }
        | MinimalSchedulerTransferError::UserEntryEligibilityRejected { .. }
        | MinimalSchedulerTransferError::ReplyCapabilityRejected { .. } => {
            FastpathSwitchError::SenderEndpointCapabilityMissing
        }
    }
}

fn validate_endpoint_slot(
    thread: &ThreadControlBlock,
    endpoint_object_id: &KernelObjectId,
    require_write: bool,
) -> Result<(), FastpathSwitchError> {
    let capability = match thread
        .fastpath_caps
        .get(FastpathCapabilitySlot::IpcEndpoint)
    {
        Some(capability) => capability,
        None => {
            return Err(if require_write {
                FastpathSwitchError::SenderEndpointCapabilityMissing
            } else {
                FastpathSwitchError::ReceiverEndpointCapabilityMissing
            });
        }
    };

    if capability.target_object_id != *endpoint_object_id {
        return Err(FastpathSwitchError::EndpointCapabilityMismatch {
            thread_object_id: thread.thread_object_id.clone(),
            endpoint_object_id: endpoint_object_id.clone(),
            capability_target_object_id: capability.target_object_id.clone(),
        });
    }

    let rights_satisfied = capability.rights.read && (!require_write || capability.rights.write);
    if !rights_satisfied {
        return Err(FastpathSwitchError::EndpointCapabilityInsufficient {
            thread_object_id: thread.thread_object_id.clone(),
            required_rights: CapabilityRights {
                read: true,
                write: require_write,
                grant: false,
                execute: false,
                manage: false,
            },
            observed_rights: capability.rights,
        });
    }

    Ok(())
}

fn validate_waiting_receiver(
    receiver: &ThreadControlBlock,
    endpoint_object_id: &KernelObjectId,
) -> Result<(), FastpathSwitchError> {
    if receiver.is_waiting_on_endpoint(endpoint_object_id) {
        Ok(())
    } else {
        Err(FastpathSwitchError::ReceiverNotWaiting {
            receiver_thread_id: receiver.thread_object_id.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{direct_switch, FastpathEndpoint, FastpathInvocation, FastpathSwitchError};
    use crate::mem::tcb_context_core::{
        FastpathCapability, FastpathCapabilitySlot, ThreadControlBlock, ThreadRunState,
    };
    use crate::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT;
    use crate::microkernel_contracts::trap::MachineTrapFrame;
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityRights,
        InitialThreadDescriptor,
    };

    #[test]
    fn direct_switch_hands_message_to_waiting_receiver() {
        let endpoint_id = kernel_object_id("endpoint-1");
        let mut endpoint = FastpathEndpoint::new(endpoint_id.clone());
        let mut sender = thread("sender", "tcb-s", "cspace-s", 9, 6);
        let mut receiver = thread("receiver", "tcb-r", "cspace-r", 9, 6);

        install_endpoint_cap(
            &mut sender,
            "send-cap",
            &endpoint_id,
            CapabilityRights::read_write(),
        );
        install_endpoint_cap(
            &mut receiver,
            "recv-cap",
            &endpoint_id,
            CapabilityRights::read_only(),
        );
        sender.set_running();
        sender.arch.trap_frame = MachineTrapFrame {
            a0: 10,
            a1: 20,
            a2: 30,
            a3: 40,
            ..MachineTrapFrame::default()
        };
        receiver.wait_on_receive(&endpoint_id);
        match endpoint.arm_waiting_receiver(&receiver) {
            Ok(()) => {}
            Err(error) => panic!("receiver should arm endpoint: {error:?}"),
        }

        let outcome = match direct_switch(
            &mut endpoint,
            &mut sender,
            &mut receiver,
            &FastpathInvocation {
                message_word_count: FASTPATH_MESSAGE_REGISTER_COUNT as u8,
                reply_capability_id: capability_id("reply-cap"),
                requested_donated_ticks: 3,
            },
            0,
        ) {
            Ok(outcome) => outcome,
            Err(error) => panic!("fastpath switch should succeed: {error:?}"),
        };

        assert_eq!(outcome.transferred_message.words(), [10, 20, 30, 40]);
        assert_eq!(outcome.donated_ticks, 3);
        assert_eq!(receiver.arch.trap_frame.a0, 10);
        assert_eq!(receiver.arch.trap_frame.a3, 40);
        assert_eq!(receiver.arch.trap_frame.a4, FASTPATH_MESSAGE_REGISTER_COUNT);
        assert_eq!(
            receiver.execution.state,
            crate::mem::tcb_context_core::ThreadRunState::Running
        );
        assert_eq!(
            sender.execution.state,
            crate::mem::tcb_context_core::ThreadRunState::BlockedOnSend
        );
        match receiver.fastpath_caps.get(FastpathCapabilitySlot::Reply) {
            Some(reply) => assert_eq!(reply.target_object_id, sender.thread_object_id),
            None => panic!("reply capability should be installed"),
        }
    }

    #[test]
    fn rejects_unarmed_endpoint_receiver() {
        let endpoint_id = kernel_object_id("endpoint-2");
        let mut endpoint = FastpathEndpoint::new(endpoint_id.clone());
        let mut sender = thread("sender", "tcb-s2", "cspace-s2", 8, 5);
        let mut receiver = thread("receiver", "tcb-r2", "cspace-r2", 8, 5);

        install_endpoint_cap(
            &mut sender,
            "send-cap-2",
            &endpoint_id,
            CapabilityRights::read_write(),
        );
        install_endpoint_cap(
            &mut receiver,
            "recv-cap-2",
            &endpoint_id,
            CapabilityRights::read_only(),
        );
        receiver.wait_on_receive(&endpoint_id);

        let error = match direct_switch(
            &mut endpoint,
            &mut sender,
            &mut receiver,
            &FastpathInvocation {
                message_word_count: 1,
                reply_capability_id: capability_id("reply-cap-2"),
                requested_donated_ticks: 1,
            },
            0,
        ) {
            Ok(_) => panic!("switch should require endpoint arming"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            FastpathSwitchError::EndpointHasNoWaitingReceiver {
                endpoint_object_id: endpoint_id,
            }
        );
    }

    #[test]
    fn rejects_priority_drop_that_would_need_scheduler_fallback() {
        let endpoint_id = kernel_object_id("endpoint-3");
        let mut endpoint = FastpathEndpoint::new(endpoint_id.clone());
        let mut sender = thread("sender", "tcb-s3", "cspace-s3", 12, 5);
        let mut receiver = thread("receiver", "tcb-r3", "cspace-r3", 7, 5);

        install_endpoint_cap(
            &mut sender,
            "send-cap-3",
            &endpoint_id,
            CapabilityRights::read_write(),
        );
        install_endpoint_cap(
            &mut receiver,
            "recv-cap-3",
            &endpoint_id,
            CapabilityRights::read_only(),
        );
        sender.set_running();
        receiver.wait_on_receive(&endpoint_id);
        match endpoint.arm_waiting_receiver(&receiver) {
            Ok(()) => {}
            Err(error) => panic!("receiver should arm endpoint: {error:?}"),
        }

        let error = match direct_switch(
            &mut endpoint,
            &mut sender,
            &mut receiver,
            &FastpathInvocation {
                message_word_count: 1,
                reply_capability_id: capability_id("reply-cap-3"),
                requested_donated_ticks: 1,
            },
            0,
        ) {
            Ok(_) => panic!("priority inversion should reject fastpath"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            FastpathSwitchError::ReceiverPriorityTooLow {
                sender_thread_id: sender.thread_object_id,
                receiver_thread_id: receiver.thread_object_id,
                sender_priority: 12,
                receiver_priority: 7,
            }
        );
    }

    #[test]
    fn rejects_message_sizes_above_register_fastpath_budget() {
        let endpoint_id = kernel_object_id("endpoint-4");
        let mut endpoint = FastpathEndpoint::new(endpoint_id.clone());
        let mut sender = thread("sender", "tcb-s4", "cspace-s4", 6, 4);
        let mut receiver = thread("receiver", "tcb-r4", "cspace-r4", 6, 4);

        install_endpoint_cap(
            &mut sender,
            "send-cap-4",
            &endpoint_id,
            CapabilityRights::read_write(),
        );
        install_endpoint_cap(
            &mut receiver,
            "recv-cap-4",
            &endpoint_id,
            CapabilityRights::read_only(),
        );
        sender.set_running();
        receiver.wait_on_receive(&endpoint_id);
        match endpoint.arm_waiting_receiver(&receiver) {
            Ok(()) => {}
            Err(error) => panic!("receiver should arm endpoint: {error:?}"),
        }

        let error = match direct_switch(
            &mut endpoint,
            &mut sender,
            &mut receiver,
            &FastpathInvocation {
                message_word_count: (FASTPATH_MESSAGE_REGISTER_COUNT as u8).saturating_add(1),
                reply_capability_id: capability_id("reply-cap-4"),
                requested_donated_ticks: 1,
            },
            0,
        ) {
            Ok(_) => panic!("oversized message should reject fastpath"),
            Err(error) => error,
        };

        assert!(matches!(
            error,
            FastpathSwitchError::Message(
                crate::microkernel_contracts::ipc_fastpath::FastpathMessageError::WordCountExceedsRegisterLimit {
                    requested_words: 5,
                    max_words: FASTPATH_MESSAGE_REGISTER_COUNT,
                }
            )
        ));
    }

    #[test]
    fn preserves_waiting_receiver_after_message_validation_failure() {
        let endpoint_id = kernel_object_id("endpoint-4b");
        let mut endpoint = FastpathEndpoint::new(endpoint_id.clone());
        let mut sender = thread("sender", "tcb-s4b", "cspace-s4b", 6, 4);
        let mut receiver = thread("receiver", "tcb-r4b", "cspace-r4b", 6, 4);

        install_endpoint_cap(
            &mut sender,
            "send-cap-4b",
            &endpoint_id,
            CapabilityRights::read_write(),
        );
        install_endpoint_cap(
            &mut receiver,
            "recv-cap-4b",
            &endpoint_id,
            CapabilityRights::read_only(),
        );
        sender.set_running();
        receiver.wait_on_receive(&endpoint_id);
        match endpoint.arm_waiting_receiver(&receiver) {
            Ok(()) => {}
            Err(error) => panic!("receiver should arm endpoint: {error:?}"),
        }

        let first_error = match direct_switch(
            &mut endpoint,
            &mut sender,
            &mut receiver,
            &FastpathInvocation {
                message_word_count: (FASTPATH_MESSAGE_REGISTER_COUNT as u8).saturating_add(1),
                reply_capability_id: capability_id("reply-cap-4b"),
                requested_donated_ticks: 1,
            },
            0,
        ) {
            Ok(_) => panic!("oversized message should reject fastpath"),
            Err(error) => error,
        };
        assert!(matches!(first_error, FastpathSwitchError::Message(_)));

        match endpoint.arm_waiting_receiver(&receiver) {
            Ok(()) => {}
            Err(error) => panic!("endpoint should remain armed for the same receiver: {error:?}"),
        }

        let outcome = match direct_switch(
            &mut endpoint,
            &mut sender,
            &mut receiver,
            &FastpathInvocation {
                message_word_count: 1,
                reply_capability_id: capability_id("reply-cap-4b-ok"),
                requested_donated_ticks: 1,
            },
            0,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                panic!("endpoint should remain fastpath-armed after validation failure: {error:?}")
            }
        };

        assert_eq!(outcome.receiver_thread_id, receiver.thread_object_id);
        assert_eq!(receiver.arch.trap_frame.a4, 1);
    }

    #[test]
    fn rejects_receiver_with_mismatched_endpoint_slot() {
        let endpoint_id = kernel_object_id("endpoint-5");
        let wrong_endpoint_id = kernel_object_id("endpoint-wrong");
        let mut endpoint = FastpathEndpoint::new(endpoint_id.clone());
        let mut sender = thread("sender", "tcb-s5", "cspace-s5", 10, 5);
        let mut receiver = thread("receiver", "tcb-r5", "cspace-r5", 10, 5);

        install_endpoint_cap(
            &mut sender,
            "send-cap-5",
            &endpoint_id,
            CapabilityRights::read_write(),
        );
        sender.set_running();
        install_endpoint_cap(
            &mut receiver,
            "recv-cap-5",
            &wrong_endpoint_id,
            CapabilityRights::read_only(),
        );
        receiver.wait_on_receive(&endpoint_id);

        let error = match endpoint.arm_waiting_receiver(&receiver) {
            Ok(_) => panic!("arming should reject mismatched receiver endpoint"),
            Err(error) => error,
        };

        assert!(matches!(
            error,
            FastpathSwitchError::EndpointCapabilityMismatch { .. }
        ));
    }

    #[test]
    fn rejects_sender_that_is_not_running() {
        let endpoint_id = kernel_object_id("endpoint-6");
        let mut endpoint = FastpathEndpoint::new(endpoint_id.clone());
        let mut sender = thread("sender", "tcb-s6", "cspace-s6", 10, 5);
        let mut receiver = thread("receiver", "tcb-r6", "cspace-r6", 10, 5);

        install_endpoint_cap(
            &mut sender,
            "send-cap-6",
            &endpoint_id,
            CapabilityRights::read_write(),
        );
        install_endpoint_cap(
            &mut receiver,
            "recv-cap-6",
            &endpoint_id,
            CapabilityRights::read_only(),
        );
        receiver.wait_on_receive(&endpoint_id);
        match endpoint.arm_waiting_receiver(&receiver) {
            Ok(()) => {}
            Err(error) => panic!("receiver should arm endpoint: {error:?}"),
        }

        let error = match direct_switch(
            &mut endpoint,
            &mut sender,
            &mut receiver,
            &FastpathInvocation {
                message_word_count: 1,
                reply_capability_id: capability_id("reply-cap-6"),
                requested_donated_ticks: 1,
            },
            0,
        ) {
            Ok(_) => panic!("non-running sender should reject fastpath"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            FastpathSwitchError::SenderNotRunning {
                sender_thread_id: kernel_object_id("tcb-s6"),
                observed_state: ThreadRunState::Ready,
            }
        );
    }

    fn install_endpoint_cap(
        thread: &mut ThreadControlBlock,
        capability_name: &str,
        endpoint_object_id: &crate::microkernel_contracts::KernelObjectId,
        rights: CapabilityRights,
    ) {
        thread.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id(capability_name),
                target_object_id: endpoint_object_id.clone(),
                rights,
                issued_epoch: 0,
                revoked_at_epoch: None,
            },
        );
    }

    fn thread(
        thread_name: &str,
        thread_object_id: &str,
        cspace_object_id: &str,
        priority: u8,
        timeslice_ticks: u16,
    ) -> ThreadControlBlock {
        match ThreadControlBlock::new(
            &InitialThreadDescriptor {
                thread_object_id: kernel_object_id(thread_object_id),
                thread_name: thread_name_value(thread_name),
                entry_point: 0x1000,
                stack_pointer: 0x8000,
                priority,
                cspace_object_id: kernel_object_id(cspace_object_id),
            },
            timeslice_ticks,
        ) {
            Ok(thread) => thread,
            Err(error) => panic!("thread should initialize: {error:?}"),
        }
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

    fn thread_name_value(value: &str) -> crate::microkernel_contracts::ThreadName {
        match parse_thread_name(value) {
            Ok(value) => value,
            Err(error) => panic!("thread name should parse: {error:?}"),
        }
    }
}
