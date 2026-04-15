#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use crate::cap::page_grant::WardId;
use crate::mem::tcb_context_core::{
    FastpathCapability, FastpathCapabilitySlot, ThreadControlBlock,
};
use crate::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT;
use crate::microkernel_contracts::{
    CapabilityId, CapabilityRights, CapabilityValidationError, KernelObjectId,
};
use crate::sched::minimal_scheduler_transfer::{
    direct_transfer_eligibility, MinimalSchedulerTransferError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointAuthority {
    pub ward: WardId,
    pub endpoint_object_id: KernelObjectId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointTransferRequest {
    pub authority: EndpointAuthority,
    pub endpoint_object_id: KernelObjectId,
    pub sender_ward: WardId,
    pub receiver_ward: WardId,
    pub message_word_count: u8,
    pub current_epoch: u64,
    pub requested_donated_ticks: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultDeliveryRequest {
    pub authority: EndpointAuthority,
    pub fault_endpoint_object_id: KernelObjectId,
    pub faulted_ward: WardId,
    pub handler_ward: WardId,
    pub payload_word_count: u8,
    pub current_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultObjectIdentity {
    pub fault_endpoint_object_id: KernelObjectId,
    pub faulted_thread_id: KernelObjectId,
    pub handler_thread_id: KernelObjectId,
    pub faulted_ward: WardId,
    pub handler_ward: WardId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultPayload {
    pub word_count: u8,
}

impl FaultPayload {
    pub fn new(word_count: u8) -> Result<Self, FaultDeliveryError> {
        if usize::from(word_count) > FASTPATH_MESSAGE_REGISTER_COUNT {
            return Err(FaultDeliveryError::Endpoint(
                EndpointTransferError::MessageWordCountExceedsRegisterLimit {
                    requested_words: word_count,
                    max_words: FASTPATH_MESSAGE_REGISTER_COUNT,
                },
            ));
        }
        Ok(Self { word_count })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyCapabilityLifecycle {
    pub reply_capability_id: CapabilityId,
    pub reply_object_id: KernelObjectId,
    pub faulted_thread_id: KernelObjectId,
    pub handler_thread_id: KernelObjectId,
    pub faulted_ward: WardId,
    pub handler_ward: WardId,
    pub issued_epoch: u64,
    pub revoked_at_epoch: Option<u64>,
    pub consumed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyConsumptionRequest {
    pub authority: EndpointAuthority,
    pub reply_object_id: KernelObjectId,
    pub faulted_thread_id: KernelObjectId,
    pub handler_thread_id: KernelObjectId,
    pub faulted_ward: WardId,
    pub handler_ward: WardId,
    pub current_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyConsumptionEligibility {
    pub reply_capability_id: CapabilityId,
    pub reply_object_id: KernelObjectId,
    pub faulted_thread_id: KernelObjectId,
    pub handler_thread_id: KernelObjectId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointTransferEligibility {
    pub endpoint_object_id: KernelObjectId,
    pub sender_thread_id: KernelObjectId,
    pub receiver_thread_id: KernelObjectId,
    pub message_word_count: u8,
    pub donated_ticks_ceiling: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointTransferError {
    InvalidEndpointIdentity,
    SenderReceiverIdentityCollision {
        thread_object_id: KernelObjectId,
    },
    CrossWardEndpointAuthorityMismatch {
        authority: WardId,
        sender: WardId,
        receiver: WardId,
    },
    EndpointAuthorityMismatch {
        authority_endpoint_object_id: KernelObjectId,
        requested_endpoint_object_id: KernelObjectId,
    },
    EndpointCapabilityMissing {
        thread_object_id: KernelObjectId,
        slot: FastpathCapabilitySlot,
    },
    EndpointCapabilityInvalid {
        thread_object_id: KernelObjectId,
        error: CapabilityValidationError,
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
    MessageWordCountExceedsRegisterLimit {
        requested_words: u8,
        max_words: usize,
    },
    SchedulerTransferRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultDeliveryError {
    Endpoint(EndpointTransferError),
    FaultEndpointMissing { handler_thread_id: KernelObjectId },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyCapabilityError {
    ReplyObjectIdentityMismatch {
        lifecycle_reply_object_id: KernelObjectId,
        requested_reply_object_id: KernelObjectId,
    },
    ReplyThreadIdentityMismatch {
        lifecycle_faulted_thread_id: KernelObjectId,
        requested_faulted_thread_id: KernelObjectId,
        lifecycle_handler_thread_id: KernelObjectId,
        requested_handler_thread_id: KernelObjectId,
    },
    CrossWardReplyAuthorityMismatch {
        authority: WardId,
        faulted: WardId,
        handler: WardId,
    },
    ReplyAuthorityObjectMismatch {
        authority_reply_object_id: KernelObjectId,
        requested_reply_object_id: KernelObjectId,
    },
    ReplyCapabilityInvalid {
        error: CapabilityValidationError,
    },
    ReplyCapabilityAlreadyConsumed {
        reply_capability_id: CapabilityId,
    },
}

pub fn validate_endpoint_transfer_eligibility(
    sender: &ThreadControlBlock,
    receiver: &ThreadControlBlock,
    request: &EndpointTransferRequest,
) -> Result<EndpointTransferEligibility, EndpointTransferError> {
    if request.endpoint_object_id.is_empty() || request.authority.endpoint_object_id.is_empty() {
        return Err(EndpointTransferError::InvalidEndpointIdentity);
    }
    if sender.thread_object_id == receiver.thread_object_id {
        return Err(EndpointTransferError::SenderReceiverIdentityCollision {
            thread_object_id: sender.thread_object_id.clone(),
        });
    }
    if request.sender_ward != request.authority.ward
        || request.receiver_ward != request.authority.ward
    {
        return Err(EndpointTransferError::CrossWardEndpointAuthorityMismatch {
            authority: request.authority.ward,
            sender: request.sender_ward,
            receiver: request.receiver_ward,
        });
    }
    if request.endpoint_object_id != request.authority.endpoint_object_id {
        return Err(EndpointTransferError::EndpointAuthorityMismatch {
            authority_endpoint_object_id: request.authority.endpoint_object_id.clone(),
            requested_endpoint_object_id: request.endpoint_object_id.clone(),
        });
    }
    if usize::from(request.message_word_count) > FASTPATH_MESSAGE_REGISTER_COUNT {
        return Err(
            EndpointTransferError::MessageWordCountExceedsRegisterLimit {
                requested_words: request.message_word_count,
                max_words: FASTPATH_MESSAGE_REGISTER_COUNT,
            },
        );
    }

    validate_endpoint_capability(
        sender,
        FastpathCapabilitySlot::IpcEndpoint,
        &request.endpoint_object_id,
        CapabilityRights::read_write(),
        request.current_epoch,
    )?;
    validate_endpoint_capability(
        receiver,
        FastpathCapabilitySlot::IpcEndpoint,
        &request.endpoint_object_id,
        CapabilityRights::read_only(),
        request.current_epoch,
    )?;

    let transfer = direct_transfer_eligibility(
        sender,
        receiver,
        request.requested_donated_ticks,
        request.current_epoch,
    )
    .map_err(map_scheduler_rejection)?;

    Ok(EndpointTransferEligibility {
        endpoint_object_id: request.endpoint_object_id.clone(),
        sender_thread_id: sender.thread_object_id.clone(),
        receiver_thread_id: receiver.thread_object_id.clone(),
        message_word_count: request.message_word_count,
        donated_ticks_ceiling: transfer.donated_ticks_ceiling,
    })
}

pub fn validate_fault_delivery_eligibility(
    faulted: &ThreadControlBlock,
    handler: &ThreadControlBlock,
    request: &FaultDeliveryRequest,
) -> Result<FaultObjectIdentity, FaultDeliveryError> {
    let _payload = FaultPayload::new(request.payload_word_count)?;
    if request.faulted_ward != request.authority.ward
        || request.handler_ward != request.authority.ward
    {
        return Err(FaultDeliveryError::Endpoint(
            EndpointTransferError::CrossWardEndpointAuthorityMismatch {
                authority: request.authority.ward,
                sender: request.faulted_ward,
                receiver: request.handler_ward,
            },
        ));
    }
    if request.fault_endpoint_object_id != request.authority.endpoint_object_id {
        return Err(FaultDeliveryError::Endpoint(
            EndpointTransferError::EndpointAuthorityMismatch {
                authority_endpoint_object_id: request.authority.endpoint_object_id.clone(),
                requested_endpoint_object_id: request.fault_endpoint_object_id.clone(),
            },
        ));
    }
    if handler
        .fastpath_caps
        .get(FastpathCapabilitySlot::Reply)
        .is_none()
    {
        return Err(FaultDeliveryError::FaultEndpointMissing {
            handler_thread_id: handler.thread_object_id.clone(),
        });
    }
    validate_endpoint_capability(
        handler,
        FastpathCapabilitySlot::Reply,
        &request.fault_endpoint_object_id,
        CapabilityRights::read_write(),
        request.current_epoch,
    )
    .map_err(FaultDeliveryError::Endpoint)?;

    if faulted.thread_object_id == handler.thread_object_id {
        return Err(FaultDeliveryError::Endpoint(
            EndpointTransferError::SenderReceiverIdentityCollision {
                thread_object_id: faulted.thread_object_id.clone(),
            },
        ));
    }

    Ok(FaultObjectIdentity {
        fault_endpoint_object_id: request.fault_endpoint_object_id.clone(),
        faulted_thread_id: faulted.thread_object_id.clone(),
        handler_thread_id: handler.thread_object_id.clone(),
        faulted_ward: request.faulted_ward,
        handler_ward: request.handler_ward,
    })
}

pub fn issue_fault_reply_capability(
    faulted: &ThreadControlBlock,
    handler: &ThreadControlBlock,
    request: &FaultDeliveryRequest,
    reply_capability_id: CapabilityId,
    reply_object_id: KernelObjectId,
) -> Result<ReplyCapabilityLifecycle, FaultDeliveryError> {
    let identity = validate_fault_delivery_eligibility(faulted, handler, request)?;
    if reply_object_id != faulted.thread_object_id {
        return Err(FaultDeliveryError::Endpoint(
            EndpointTransferError::EndpointCapabilityMismatch {
                thread_object_id: handler.thread_object_id.clone(),
                endpoint_object_id: faulted.thread_object_id.clone(),
                capability_target_object_id: reply_object_id,
            },
        ));
    }

    Ok(ReplyCapabilityLifecycle {
        reply_capability_id,
        reply_object_id: identity.faulted_thread_id.clone(),
        faulted_thread_id: identity.faulted_thread_id,
        handler_thread_id: identity.handler_thread_id,
        faulted_ward: identity.faulted_ward,
        handler_ward: identity.handler_ward,
        issued_epoch: request.current_epoch,
        revoked_at_epoch: None,
        consumed: false,
    })
}

pub fn validate_reply_consumption_eligibility(
    lifecycle: &mut ReplyCapabilityLifecycle,
    request: &ReplyConsumptionRequest,
) -> Result<ReplyConsumptionEligibility, ReplyCapabilityError> {
    if lifecycle.reply_object_id != request.reply_object_id {
        return Err(ReplyCapabilityError::ReplyObjectIdentityMismatch {
            lifecycle_reply_object_id: lifecycle.reply_object_id.clone(),
            requested_reply_object_id: request.reply_object_id.clone(),
        });
    }
    if lifecycle.faulted_thread_id != request.faulted_thread_id
        || lifecycle.handler_thread_id != request.handler_thread_id
    {
        return Err(ReplyCapabilityError::ReplyThreadIdentityMismatch {
            lifecycle_faulted_thread_id: lifecycle.faulted_thread_id.clone(),
            requested_faulted_thread_id: request.faulted_thread_id.clone(),
            lifecycle_handler_thread_id: lifecycle.handler_thread_id.clone(),
            requested_handler_thread_id: request.handler_thread_id.clone(),
        });
    }
    if request.faulted_ward != request.authority.ward
        || request.handler_ward != request.authority.ward
        || lifecycle.faulted_ward != request.faulted_ward
        || lifecycle.handler_ward != request.handler_ward
    {
        return Err(ReplyCapabilityError::CrossWardReplyAuthorityMismatch {
            authority: request.authority.ward,
            faulted: request.faulted_ward,
            handler: request.handler_ward,
        });
    }
    if request.authority.endpoint_object_id != request.reply_object_id {
        return Err(ReplyCapabilityError::ReplyAuthorityObjectMismatch {
            authority_reply_object_id: request.authority.endpoint_object_id.clone(),
            requested_reply_object_id: request.reply_object_id.clone(),
        });
    }
    if lifecycle.consumed {
        return Err(ReplyCapabilityError::ReplyCapabilityAlreadyConsumed {
            reply_capability_id: lifecycle.reply_capability_id.clone(),
        });
    }

    FastpathCapability {
        capability_id: lifecycle.reply_capability_id.clone(),
        target_object_id: lifecycle.reply_object_id.clone(),
        rights: CapabilityRights::read_write(),
        issued_epoch: lifecycle.issued_epoch,
        revoked_at_epoch: lifecycle.revoked_at_epoch,
    }
    .validate_epoch(request.current_epoch)
    .map_err(|error| ReplyCapabilityError::ReplyCapabilityInvalid { error })?;

    lifecycle.consumed = true;
    lifecycle.revoked_at_epoch = Some(request.current_epoch);
    Ok(ReplyConsumptionEligibility {
        reply_capability_id: lifecycle.reply_capability_id.clone(),
        reply_object_id: lifecycle.reply_object_id.clone(),
        faulted_thread_id: lifecycle.faulted_thread_id.clone(),
        handler_thread_id: lifecycle.handler_thread_id.clone(),
    })
}

fn validate_endpoint_capability(
    thread: &ThreadControlBlock,
    slot: FastpathCapabilitySlot,
    endpoint_object_id: &KernelObjectId,
    required_rights: CapabilityRights,
    current_epoch: u64,
) -> Result<(), EndpointTransferError> {
    let capability = thread.fastpath_caps.get(slot).ok_or_else(|| {
        EndpointTransferError::EndpointCapabilityMissing {
            thread_object_id: thread.thread_object_id.clone(),
            slot,
        }
    })?;

    if capability.target_object_id != *endpoint_object_id {
        return Err(EndpointTransferError::EndpointCapabilityMismatch {
            thread_object_id: thread.thread_object_id.clone(),
            endpoint_object_id: endpoint_object_id.clone(),
            capability_target_object_id: capability.target_object_id.clone(),
        });
    }
    if !rights_satisfy(capability.rights, required_rights) {
        return Err(EndpointTransferError::EndpointCapabilityInsufficient {
            thread_object_id: thread.thread_object_id.clone(),
            required_rights,
            observed_rights: capability.rights,
        });
    }
    capability.validate_epoch(current_epoch).map_err(|error| {
        EndpointTransferError::EndpointCapabilityInvalid {
            thread_object_id: thread.thread_object_id.clone(),
            error,
        }
    })
}

const fn rights_satisfy(observed: CapabilityRights, required: CapabilityRights) -> bool {
    (!required.read || observed.read)
        && (!required.write || observed.write)
        && (!required.grant || observed.grant)
        && (!required.execute || observed.execute)
        && (!required.manage || observed.manage)
}

fn map_scheduler_rejection(error: MinimalSchedulerTransferError) -> EndpointTransferError {
    match error {
        MinimalSchedulerTransferError::EndpointCapabilityMissing { .. }
        | MinimalSchedulerTransferError::EndpointCapabilityInvalid { .. }
        | MinimalSchedulerTransferError::Scheduler(_)
        | MinimalSchedulerTransferError::InitialThreadNotRunnable { .. }
        | MinimalSchedulerTransferError::RunnableThreadCountOutOfRange { .. }
        | MinimalSchedulerTransferError::InitialThreadNotFound { .. }
        | MinimalSchedulerTransferError::ScheduledThreadMismatch { .. }
        | MinimalSchedulerTransferError::UserEntryEligibilityRejected { .. }
        | MinimalSchedulerTransferError::ReplyCapabilityRejected { .. } => {
            EndpointTransferError::SchedulerTransferRejected
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::tcb_context_core::{FastpathCapability, ThreadRunState};
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityId,
        InitialThreadDescriptor,
    };

    #[test]
    fn ipc_send_rejected_without_send_write_right() {
        let endpoint = object_id("endpoint-1");
        let mut sender = thread("sender", "tcb-mva8-send", 9, 4);
        let mut receiver = thread("receiver", "tcb-mva8-recv", 9, 4);
        install_endpoint_cap(
            &mut sender,
            "sender-cap",
            &endpoint,
            CapabilityRights::read_only(),
            0,
        );
        install_endpoint_cap(
            &mut receiver,
            "receiver-cap",
            &endpoint,
            CapabilityRights::read_only(),
            0,
        );
        sender.set_running();
        receiver.wait_on_receive(&endpoint);

        assert_eq!(
            validate_endpoint_transfer_eligibility(
                &sender,
                &receiver,
                &request(endpoint.clone(), 2, 2, 1, 0)
            ),
            Err(EndpointTransferError::EndpointCapabilityInsufficient {
                thread_object_id: object_id("tcb-mva8-send"),
                required_rights: CapabilityRights::read_write(),
                observed_rights: CapabilityRights::read_only(),
            })
        );
    }

    #[test]
    fn receive_rejected_without_receive_read_right() {
        let endpoint = object_id("endpoint-2");
        let mut sender = thread("sender", "tcb-mva8-send2", 9, 4);
        let mut receiver = thread("receiver", "tcb-mva8-recv2", 9, 4);
        install_endpoint_cap(
            &mut sender,
            "sender-cap2",
            &endpoint,
            CapabilityRights::read_write(),
            0,
        );
        install_endpoint_cap(&mut receiver, "receiver-cap2", &endpoint, no_rights(), 0);
        sender.set_running();
        receiver.wait_on_receive(&endpoint);

        assert_eq!(
            validate_endpoint_transfer_eligibility(
                &sender,
                &receiver,
                &request(endpoint.clone(), 2, 2, 1, 0)
            ),
            Err(EndpointTransferError::EndpointCapabilityInsufficient {
                thread_object_id: object_id("tcb-mva8-recv2"),
                required_rights: CapabilityRights::read_only(),
                observed_rights: no_rights(),
            })
        );
    }

    #[test]
    fn cross_ward_transfer_rejected_without_endpoint_authority() {
        let endpoint = object_id("endpoint-3");
        let mut sender = thread("sender", "tcb-mva8-send3", 9, 4);
        let mut receiver = thread("receiver", "tcb-mva8-recv3", 9, 4);
        install_endpoint_cap(
            &mut sender,
            "sender-cap3",
            &endpoint,
            CapabilityRights::read_write(),
            0,
        );
        install_endpoint_cap(
            &mut receiver,
            "receiver-cap3",
            &endpoint,
            CapabilityRights::read_only(),
            0,
        );
        sender.set_running();
        receiver.wait_on_receive(&endpoint);

        assert!(matches!(
            validate_endpoint_transfer_eligibility(
                &sender,
                &receiver,
                &request(endpoint, 2, 3, 1, 0)
            ),
            Err(EndpointTransferError::CrossWardEndpointAuthorityMismatch { .. })
        ));
    }

    #[test]
    fn stale_revoked_endpoint_capability_rejected() {
        let endpoint = object_id("endpoint-4");
        let mut sender = thread("sender", "tcb-mva8-send4", 9, 4);
        let mut receiver = thread("receiver", "tcb-mva8-recv4", 9, 4);
        install_endpoint_cap(
            &mut sender,
            "sender-cap4",
            &endpoint,
            CapabilityRights::read_write(),
            0,
        );
        install_endpoint_cap(
            &mut receiver,
            "receiver-cap4",
            &endpoint,
            CapabilityRights::read_only(),
            0,
        );
        sender.set_running();
        receiver.wait_on_receive(&endpoint);

        assert!(matches!(
            validate_endpoint_transfer_eligibility(
                &sender,
                &receiver,
                &request(endpoint.clone(), 2, 2, 1, 1)
            ),
            Err(EndpointTransferError::EndpointCapabilityInvalid {
                error: CapabilityValidationError::CapabilityExpired { .. },
                ..
            })
        ));

        install_revoked_endpoint_cap(
            &mut sender,
            "sender-cap4-revoked",
            &endpoint,
            CapabilityRights::read_write(),
            1,
            1,
        );
        assert!(matches!(
            validate_endpoint_transfer_eligibility(
                &sender,
                &receiver,
                &request(endpoint, 2, 2, 1, 1)
            ),
            Err(EndpointTransferError::EndpointCapabilityInvalid {
                error: CapabilityValidationError::CapabilityRevoked { .. },
                ..
            })
        ));
    }

    #[test]
    fn mva9_propagated_sender_endpoint_revocation_rejects_transfer() {
        let endpoint = object_id("endpoint-mva9-sender-revoked");
        let mut revocation =
            crate::cap::revocation_and_epoch_safety::RevocationEpochKernel::<8>::new();
        assert!(revocation.issue_capability("sender-parent-cap").is_ok());
        assert!(revocation
            .derive_capability("sender-parent-cap", "sender-child-cap")
            .is_ok());
        assert!(revocation.revoke_capability("sender-parent-cap").is_ok());

        let mut sender = thread("sender", "tcb-mva9-send-revoked", 9, 4);
        let mut receiver = thread("receiver", "tcb-mva9-recv-live", 9, 4);
        install_revoked_endpoint_cap(
            &mut sender,
            "sender-child-cap",
            &endpoint,
            CapabilityRights::read_write(),
            0,
            0,
        );
        install_endpoint_cap(
            &mut receiver,
            "receiver-live-cap",
            &endpoint,
            CapabilityRights::read_only(),
            0,
        );
        sender.set_running();
        receiver.wait_on_receive(&endpoint);

        assert!(matches!(
            validate_endpoint_transfer_eligibility(
                &sender,
                &receiver,
                &request(endpoint, 2, 2, 1, 0)
            ),
            Err(EndpointTransferError::EndpointCapabilityInvalid {
                thread_object_id,
                error: CapabilityValidationError::CapabilityRevoked { .. },
            }) if thread_object_id == object_id("tcb-mva9-send-revoked")
        ));
    }

    #[test]
    fn mva9_propagated_receiver_endpoint_revocation_rejects_transfer() {
        let endpoint = object_id("endpoint-mva9-receiver-revoked");
        let mut sender = thread("sender", "tcb-mva9-send-live", 9, 4);
        let mut receiver = thread("receiver", "tcb-mva9-recv-revoked", 9, 4);
        install_endpoint_cap(
            &mut sender,
            "sender-live-cap",
            &endpoint,
            CapabilityRights::read_write(),
            0,
        );
        install_revoked_endpoint_cap(
            &mut receiver,
            "receiver-child-cap",
            &endpoint,
            CapabilityRights::read_only(),
            0,
            0,
        );
        sender.set_running();
        receiver.wait_on_receive(&endpoint);

        assert!(matches!(
            validate_endpoint_transfer_eligibility(
                &sender,
                &receiver,
                &request(endpoint, 2, 2, 1, 0)
            ),
            Err(EndpointTransferError::EndpointCapabilityInvalid {
                thread_object_id,
                error: CapabilityValidationError::CapabilityRevoked { .. },
            }) if thread_object_id == object_id("tcb-mva9-recv-revoked")
        ));
    }

    #[test]
    fn message_register_count_bound_preserved() {
        let endpoint = object_id("endpoint-5");
        let mut sender = thread("sender", "tcb-mva8-send5", 9, 4);
        let mut receiver = thread("receiver", "tcb-mva8-recv5", 9, 4);
        install_endpoint_cap(
            &mut sender,
            "sender-cap5",
            &endpoint,
            CapabilityRights::read_write(),
            0,
        );
        install_endpoint_cap(
            &mut receiver,
            "receiver-cap5",
            &endpoint,
            CapabilityRights::read_only(),
            0,
        );
        sender.set_running();
        receiver.wait_on_receive(&endpoint);

        assert_eq!(
            validate_endpoint_transfer_eligibility(
                &sender,
                &receiver,
                &request(
                    endpoint,
                    2,
                    2,
                    (FASTPATH_MESSAGE_REGISTER_COUNT as u8).saturating_add(1),
                    0
                )
            ),
            Err(
                EndpointTransferError::MessageWordCountExceedsRegisterLimit {
                    requested_words: (FASTPATH_MESSAGE_REGISTER_COUNT as u8).saturating_add(1),
                    max_words: FASTPATH_MESSAGE_REGISTER_COUNT,
                }
            )
        );
    }

    #[test]
    fn fault_delivery_uses_bounded_reply_endpoint_or_fails_closed() {
        let endpoint = object_id("fault-endpoint");
        let faulted = thread("faulted", "tcb-mva8-faulted", 7, 4);
        let mut handler = thread("handler", "tcb-mva8-handler", 7, 4);
        let fault = FaultDeliveryRequest {
            authority: EndpointAuthority {
                ward: WardId(2),
                endpoint_object_id: endpoint.clone(),
            },
            fault_endpoint_object_id: endpoint.clone(),
            faulted_ward: WardId(2),
            handler_ward: WardId(2),
            payload_word_count: 1,
            current_epoch: 0,
        };

        assert_eq!(
            validate_fault_delivery_eligibility(&faulted, &handler, &fault),
            Err(FaultDeliveryError::FaultEndpointMissing {
                handler_thread_id: object_id("tcb-mva8-handler"),
            })
        );

        install_reply_cap(
            &mut handler,
            "fault-reply-cap",
            &endpoint,
            CapabilityRights::read_write(),
            0,
        );
        assert_eq!(
            validate_fault_delivery_eligibility(&faulted, &handler, &fault),
            Ok(FaultObjectIdentity {
                fault_endpoint_object_id: endpoint,
                faulted_thread_id: object_id("tcb-mva8-faulted"),
                handler_thread_id: object_id("tcb-mva8-handler"),
                faulted_ward: WardId(2),
                handler_ward: WardId(2),
            })
        );
    }

    #[test]
    fn mva10_reply_capability_is_one_shot() {
        let endpoint = object_id("fault-endpoint-mva10-one-shot");
        let faulted = thread("faulted", "tcb-mva10-faulted", 7, 4);
        let mut handler = thread("handler", "tcb-mva10-handler", 7, 4);
        install_reply_cap(
            &mut handler,
            "fault-endpoint-cap-mva10",
            &endpoint,
            CapabilityRights::read_write(),
            3,
        );
        let fault = fault_request(endpoint, WardId(2), WardId(2), 1, 3);
        let mut lifecycle = match issue_fault_reply_capability(
            &faulted,
            &handler,
            &fault,
            capability_id("reply-cap-mva10"),
            faulted.thread_object_id.clone(),
        ) {
            Ok(lifecycle) => lifecycle,
            Err(error) => panic!("fault delivery should issue reply lifecycle: {error:?}"),
        };
        let request = reply_request(&lifecycle, WardId(2), WardId(2), 3);

        assert!(validate_reply_consumption_eligibility(&mut lifecycle, &request).is_ok());
        assert!(matches!(
            validate_reply_consumption_eligibility(&mut lifecycle, &request),
            Err(ReplyCapabilityError::ReplyCapabilityAlreadyConsumed { .. })
                | Err(ReplyCapabilityError::ReplyCapabilityInvalid {
                    error: CapabilityValidationError::CapabilityRevoked { .. }
                })
        ));
    }

    #[test]
    fn mva10_stale_revoked_reply_capability_rejected() {
        let mut lifecycle = reply_lifecycle("reply-cap-stale", "tcb-reply-stale", 2, None);
        let request = reply_request(&lifecycle, WardId(2), WardId(2), 3);
        assert!(matches!(
            validate_reply_consumption_eligibility(&mut lifecycle, &request),
            Err(ReplyCapabilityError::ReplyCapabilityInvalid {
                error: CapabilityValidationError::CapabilityExpired { .. }
            })
        ));

        let mut revoked = reply_lifecycle("reply-cap-revoked", "tcb-reply-revoked", 3, Some(3));
        let revoked_request = reply_request(&revoked, WardId(2), WardId(2), 3);
        assert!(matches!(
            validate_reply_consumption_eligibility(&mut revoked, &revoked_request),
            Err(ReplyCapabilityError::ReplyCapabilityInvalid {
                error: CapabilityValidationError::CapabilityRevoked { .. }
            })
        ));
    }

    #[test]
    fn mva10_reply_cannot_cross_ward_without_authority() {
        let mut lifecycle = reply_lifecycle("reply-cap-cross", "tcb-reply-cross", 4, None);
        let request = reply_request(&lifecycle, WardId(2), WardId(3), 4);
        assert!(matches!(
            validate_reply_consumption_eligibility(&mut lifecycle, &request),
            Err(ReplyCapabilityError::CrossWardReplyAuthorityMismatch { .. })
        ));
    }

    #[test]
    fn mva10_fault_payload_register_bounds_preserved() {
        assert_eq!(
            FaultPayload::new((FASTPATH_MESSAGE_REGISTER_COUNT as u8).saturating_add(1)),
            Err(FaultDeliveryError::Endpoint(
                EndpointTransferError::MessageWordCountExceedsRegisterLimit {
                    requested_words: (FASTPATH_MESSAGE_REGISTER_COUNT as u8).saturating_add(1),
                    max_words: FASTPATH_MESSAGE_REGISTER_COUNT,
                }
            ))
        );
    }

    fn request(
        endpoint_object_id: KernelObjectId,
        sender_ward: u8,
        receiver_ward: u8,
        message_word_count: u8,
        current_epoch: u64,
    ) -> EndpointTransferRequest {
        EndpointTransferRequest {
            authority: EndpointAuthority {
                ward: WardId(sender_ward),
                endpoint_object_id: endpoint_object_id.clone(),
            },
            endpoint_object_id,
            sender_ward: WardId(sender_ward),
            receiver_ward: WardId(receiver_ward),
            message_word_count,
            current_epoch,
            requested_donated_ticks: 2,
        }
    }

    fn fault_request(
        endpoint_object_id: KernelObjectId,
        faulted_ward: WardId,
        handler_ward: WardId,
        payload_word_count: u8,
        current_epoch: u64,
    ) -> FaultDeliveryRequest {
        FaultDeliveryRequest {
            authority: EndpointAuthority {
                ward: faulted_ward,
                endpoint_object_id: endpoint_object_id.clone(),
            },
            fault_endpoint_object_id: endpoint_object_id,
            faulted_ward,
            handler_ward,
            payload_word_count,
            current_epoch,
        }
    }

    fn reply_request(
        lifecycle: &ReplyCapabilityLifecycle,
        faulted_ward: WardId,
        handler_ward: WardId,
        current_epoch: u64,
    ) -> ReplyConsumptionRequest {
        ReplyConsumptionRequest {
            authority: EndpointAuthority {
                ward: faulted_ward,
                endpoint_object_id: lifecycle.reply_object_id.clone(),
            },
            reply_object_id: lifecycle.reply_object_id.clone(),
            faulted_thread_id: lifecycle.faulted_thread_id.clone(),
            handler_thread_id: lifecycle.handler_thread_id.clone(),
            faulted_ward,
            handler_ward,
            current_epoch,
        }
    }

    fn reply_lifecycle(
        capability: &str,
        reply_object_id: &str,
        issued_epoch: u64,
        revoked_at_epoch: Option<u64>,
    ) -> ReplyCapabilityLifecycle {
        ReplyCapabilityLifecycle {
            reply_capability_id: capability_id(capability),
            reply_object_id: object_id(reply_object_id),
            faulted_thread_id: object_id(reply_object_id),
            handler_thread_id: object_id("tcb-reply-handler"),
            faulted_ward: WardId(2),
            handler_ward: WardId(2),
            issued_epoch,
            revoked_at_epoch,
            consumed: false,
        }
    }

    fn thread(
        name: &str,
        thread_object_id: &str,
        priority: u8,
        timeslice_ticks: u16,
    ) -> ThreadControlBlock {
        let mut thread = match ThreadControlBlock::new(
            &InitialThreadDescriptor {
                thread_object_id: object_id(thread_object_id),
                thread_name: thread_name(name),
                entry_point: 0x1000,
                stack_pointer: 0x8000,
                priority,
                cspace_object_id: object_id("root-cspace"),
            },
            timeslice_ticks,
        ) {
            Ok(thread) => thread,
            Err(error) => panic!("thread should initialize: {error:?}"),
        };
        if thread.execution.state == ThreadRunState::Inactive {
            thread.mark_ready();
        }
        thread
    }

    fn install_endpoint_cap(
        thread: &mut ThreadControlBlock,
        capability: &str,
        endpoint_id: &KernelObjectId,
        rights: CapabilityRights,
        issued_epoch: u64,
    ) {
        thread.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id(capability),
                target_object_id: endpoint_id.clone(),
                rights,
                issued_epoch,
                revoked_at_epoch: None,
            },
        );
    }

    fn install_revoked_endpoint_cap(
        thread: &mut ThreadControlBlock,
        capability: &str,
        endpoint_id: &KernelObjectId,
        rights: CapabilityRights,
        issued_epoch: u64,
        revoked_at_epoch: u64,
    ) {
        thread.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id(capability),
                target_object_id: endpoint_id.clone(),
                rights,
                issued_epoch,
                revoked_at_epoch: Some(revoked_at_epoch),
            },
        );
    }

    fn install_reply_cap(
        thread: &mut ThreadControlBlock,
        capability: &str,
        endpoint_id: &KernelObjectId,
        rights: CapabilityRights,
        issued_epoch: u64,
    ) {
        thread.bind_fastpath_capability(
            FastpathCapabilitySlot::Reply,
            FastpathCapability {
                capability_id: capability_id(capability),
                target_object_id: endpoint_id.clone(),
                rights,
                issued_epoch,
                revoked_at_epoch: None,
            },
        );
    }

    const fn no_rights() -> CapabilityRights {
        CapabilityRights {
            read: false,
            write: false,
            grant: false,
            execute: false,
            manage: false,
        }
    }

    fn capability_id(value: &str) -> CapabilityId {
        match parse_capability_id(value) {
            Ok(value) => value,
            Err(error) => panic!("capability id should parse: {error:?}"),
        }
    }

    fn object_id(value: &str) -> KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(value) => value,
            Err(error) => panic!("kernel object id should parse: {error:?}"),
        }
    }

    fn thread_name(value: &str) -> crate::microkernel_contracts::ThreadName {
        match parse_thread_name(value) {
            Ok(value) => value,
            Err(error) => panic!("thread name should parse: {error:?}"),
        }
    }
}
