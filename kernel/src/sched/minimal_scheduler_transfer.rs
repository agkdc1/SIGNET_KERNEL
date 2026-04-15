#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use core::cmp::min;
use core::convert::TryFrom;

use crate::cap::address_space_activation::{AddressSpaceAuthority, Sv39ActivationState};
use crate::ipc::endpoint_transfer::{
    validate_endpoint_transfer_eligibility, validate_reply_consumption_eligibility,
    EndpointTransferError, EndpointTransferRequest, ReplyCapabilityError, ReplyCapabilityLifecycle,
    ReplyConsumptionRequest,
};
use crate::ipc::notification::{
    validate_notification_delivery, NotificationDelivery, NotificationError,
};
use crate::mem::tcb_context_core::{FastpathCapabilitySlot, ThreadControlBlock, ThreadRunState};
use crate::microkernel_contracts::scheduler_fallback::FallbackScheduleDecision;
use crate::microkernel_contracts::scheduler_transfer::{
    BootRunnableThread, BootScheduleClaim, DirectTransferEligibility,
};
use crate::microkernel_contracts::user_entry::{
    validate_user_entry_eligibility, UserEntryAddressBounds, UserEntryContext,
    UserEntryEligibilityError,
};
use crate::microkernel_contracts::{CapabilityValidationError, KernelObjectId};
use crate::sched::scheduler_fallback_core::{SchedulerError, SchedulerFallbackCore};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MinimalSchedulerTransferError {
    InitialThreadNotRunnable {
        thread_object_id: KernelObjectId,
        observed_state: ThreadRunState,
    },
    RunnableThreadCountOutOfRange {
        count: usize,
    },
    InitialThreadNotFound {
        thread_object_id: KernelObjectId,
    },
    ScheduledThreadMismatch {
        selected_thread_object_id: KernelObjectId,
        context_thread_object_id: KernelObjectId,
    },
    EndpointCapabilityMissing {
        thread_object_id: KernelObjectId,
    },
    EndpointCapabilityInvalid {
        thread_object_id: KernelObjectId,
        error: CapabilityValidationError,
    },
    Scheduler(SchedulerError),
    UserEntryEligibilityRejected {
        thread_object_id: KernelObjectId,
        error: UserEntryEligibilityError,
    },
    ReplyCapabilityRejected {
        thread_object_id: KernelObjectId,
        error: ReplyCapabilityError,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mva8IpcSchedulerTransferError {
    EndpointTransfer(EndpointTransferError),
    UserEntry(MinimalSchedulerTransferError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mva10FaultReplySchedulerTransferError {
    Reply(MinimalSchedulerTransferError),
    UserEntry(MinimalSchedulerTransferError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mva11NotificationSchedulerTransferError {
    Notification(NotificationError),
    UserEntry(MinimalSchedulerTransferError),
}

impl From<SchedulerError> for MinimalSchedulerTransferError {
    fn from(value: SchedulerError) -> Self {
        Self::Scheduler(value)
    }
}

pub fn boot_runnable_thread(
    thread: &ThreadControlBlock,
) -> Result<BootRunnableThread, MinimalSchedulerTransferError> {
    let state =
        thread
            .runnable_state()
            .ok_or(MinimalSchedulerTransferError::InitialThreadNotRunnable {
                thread_object_id: thread.thread_object_id.clone(),
                observed_state: thread.execution.state,
            })?;

    Ok(BootRunnableThread {
        thread_object_id: thread.thread_object_id.clone(),
        state,
        effective_priority: thread.scheduling.effective_priority,
        remaining_ticks: thread.scheduling.remaining_ticks,
    })
}

pub fn boot_schedule_claim(
    initial_thread: &ThreadControlBlock,
    runnable_thread_count: usize,
) -> Result<BootScheduleClaim, MinimalSchedulerTransferError> {
    let runnable_thread_count = u16::try_from(runnable_thread_count).map_err(|_| {
        MinimalSchedulerTransferError::RunnableThreadCountOutOfRange {
            count: runnable_thread_count,
        }
    })?;

    Ok(BootScheduleClaim {
        initial_thread_id: initial_thread.thread_object_id.clone(),
        runnable_thread_count,
        selected_thread: boot_runnable_thread(initial_thread)?,
    })
}

pub fn count_runnable_threads<'a>(
    threads: impl IntoIterator<Item = &'a ThreadControlBlock>,
) -> usize {
    threads
        .into_iter()
        .filter(|thread| thread.is_runnable())
        .count()
}

pub fn direct_transfer_eligibility(
    sender: &ThreadControlBlock,
    receiver: &ThreadControlBlock,
    requested_donated_ticks: u16,
    current_epoch: u64,
) -> Result<DirectTransferEligibility, MinimalSchedulerTransferError> {
    validate_direct_transfer_capability(sender, current_epoch)?;
    validate_direct_transfer_capability(receiver, current_epoch)?;

    Ok(DirectTransferEligibility {
        sender_thread_id: sender.thread_object_id.clone(),
        receiver_thread_id: receiver.thread_object_id.clone(),
        sender_running: sender.execution.state == ThreadRunState::Running,
        receiver_waiting: receiver.execution.state == ThreadRunState::BlockedOnReceive,
        sender_effective_priority: sender.scheduling.effective_priority,
        receiver_effective_priority: receiver.scheduling.effective_priority,
        sender_remaining_ticks: sender.scheduling.remaining_ticks,
        donated_ticks_ceiling: min(sender.scheduling.remaining_ticks, requested_donated_ticks),
    })
}

pub fn schedule_user_entry_eligibility(
    thread: &ThreadControlBlock,
    authority: AddressSpaceAuthority,
    activation: &Sv39ActivationState,
    context: &UserEntryContext,
    bounds: UserEntryAddressBounds,
) -> Result<(), MinimalSchedulerTransferError> {
    if thread.runnable_state().is_none() {
        return Err(MinimalSchedulerTransferError::InitialThreadNotRunnable {
            thread_object_id: thread.thread_object_id.clone(),
            observed_state: thread.execution.state,
        });
    }
    if thread.thread_object_id != context.thread_object_id {
        return Err(MinimalSchedulerTransferError::ScheduledThreadMismatch {
            selected_thread_object_id: thread.thread_object_id.clone(),
            context_thread_object_id: context.thread_object_id.clone(),
        });
    }
    validate_user_entry_eligibility(authority, activation, context, bounds).map_err(|error| {
        MinimalSchedulerTransferError::UserEntryEligibilityRejected {
            thread_object_id: thread.thread_object_id.clone(),
            error,
        }
    })
}

pub fn schedule_ipc_endpoint_user_entry_eligibility(
    sender: &ThreadControlBlock,
    receiver: &ThreadControlBlock,
    endpoint_request: &EndpointTransferRequest,
    authority: AddressSpaceAuthority,
    activation: &Sv39ActivationState,
    receiver_context: &UserEntryContext,
    bounds: UserEntryAddressBounds,
) -> Result<(), Mva8IpcSchedulerTransferError> {
    validate_endpoint_transfer_eligibility(sender, receiver, endpoint_request)
        .map_err(Mva8IpcSchedulerTransferError::EndpointTransfer)?;
    schedule_user_entry_eligibility(receiver, authority, activation, receiver_context, bounds)
        .map_err(Mva8IpcSchedulerTransferError::UserEntry)
}

pub fn schedule_fault_reply_user_entry_eligibility(
    lifecycle: &mut ReplyCapabilityLifecycle,
    reply_request: &ReplyConsumptionRequest,
    target: &ThreadControlBlock,
    authority: AddressSpaceAuthority,
    activation: &Sv39ActivationState,
    target_context: &UserEntryContext,
    bounds: UserEntryAddressBounds,
) -> Result<(), Mva10FaultReplySchedulerTransferError> {
    validate_reply_consumption_eligibility(lifecycle, reply_request).map_err(|error| {
        Mva10FaultReplySchedulerTransferError::Reply(
            MinimalSchedulerTransferError::ReplyCapabilityRejected {
                thread_object_id: target.thread_object_id.clone(),
                error,
            },
        )
    })?;
    schedule_user_entry_eligibility(target, authority, activation, target_context, bounds)
        .map_err(Mva10FaultReplySchedulerTransferError::UserEntry)
}

pub fn schedule_notification_user_entry_eligibility(
    delivery: &NotificationDelivery,
    notification_object_id: &KernelObjectId,
    awakened_thread: &ThreadControlBlock,
    authority: AddressSpaceAuthority,
    activation: &Sv39ActivationState,
    awakened_context: &UserEntryContext,
    bounds: UserEntryAddressBounds,
) -> Result<(), Mva11NotificationSchedulerTransferError> {
    validate_notification_delivery(delivery, notification_object_id, awakened_thread)
        .map_err(Mva11NotificationSchedulerTransferError::Notification)?;
    schedule_user_entry_eligibility(
        awakened_thread,
        authority,
        activation,
        awakened_context,
        bounds,
    )
    .map_err(Mva11NotificationSchedulerTransferError::UserEntry)
}

fn validate_direct_transfer_capability(
    thread: &ThreadControlBlock,
    current_epoch: u64,
) -> Result<(), MinimalSchedulerTransferError> {
    let capability = thread
        .fastpath_caps
        .get(FastpathCapabilitySlot::IpcEndpoint)
        .ok_or_else(
            || MinimalSchedulerTransferError::EndpointCapabilityMissing {
                thread_object_id: thread.thread_object_id.clone(),
            },
        )?;

    capability.validate_epoch(current_epoch).map_err(|error| {
        MinimalSchedulerTransferError::EndpointCapabilityInvalid {
            thread_object_id: thread.thread_object_id.clone(),
            error,
        }
    })
}

pub fn schedule_boot_thread<const CAPACITY: usize>(
    scheduler: &mut SchedulerFallbackCore<CAPACITY>,
    initial_thread: &ThreadControlBlock,
) -> Result<FallbackScheduleDecision, MinimalSchedulerTransferError> {
    scheduler
        .schedule_boot_thread(initial_thread)
        .map_err(MinimalSchedulerTransferError::Scheduler)
}

pub fn find_initial_thread<'a>(
    threads: impl IntoIterator<Item = &'a ThreadControlBlock>,
    initial_thread_id: &KernelObjectId,
) -> Result<&'a ThreadControlBlock, MinimalSchedulerTransferError> {
    threads
        .into_iter()
        .find(|thread| thread.thread_object_id == *initial_thread_id)
        .ok_or_else(|| MinimalSchedulerTransferError::InitialThreadNotFound {
            thread_object_id: initial_thread_id.clone(),
        })
}

#[cfg(test)]
mod tests {
    use super::{
        boot_schedule_claim, count_runnable_threads, direct_transfer_eligibility,
        schedule_boot_thread, schedule_fault_reply_user_entry_eligibility,
        schedule_ipc_endpoint_user_entry_eligibility, schedule_notification_user_entry_eligibility,
        schedule_user_entry_eligibility,
    };
    use crate::cap::address_space_activation::{
        AddressSpaceAuthority, AddressSpaceId, Sv39ActivationState, Sv39Asid, Sv39RootPpn,
        Sv39Satp, SV39_SATP_MODE,
    };
    use crate::cap::page_grant::WardId;
    use crate::ipc::endpoint_transfer::{
        EndpointAuthority, EndpointTransferError, EndpointTransferRequest, ReplyCapabilityError,
        ReplyCapabilityLifecycle, ReplyConsumptionRequest,
    };
    use crate::ipc::notification::NotificationDelivery;
    use crate::mem::tcb_context_core::{
        FastpathCapability, FastpathCapabilitySlot, ThreadControlBlock,
    };
    use crate::microkernel_contracts::scheduler_fallback::FallbackScheduleReason;
    use crate::microkernel_contracts::scheduler_transfer::RunnableThreadState;
    use crate::microkernel_contracts::user_entry::{
        UserEntryAddressBounds, UserEntryContext, UserEntryEligibilityError, SSTATUS_SPIE_BIT,
    };
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityRights,
        CapabilityValidationError, InitialThreadDescriptor,
    };
    use crate::sched::scheduler_fallback_core::SchedulerFallbackCore;

    #[test]
    fn boot_claim_reports_ready_initial_thread() {
        let initial = thread("init", "tcb-init", 8, 4);
        let runnable = count_runnable_threads([&initial]);
        let claim = match boot_schedule_claim(&initial, runnable) {
            Ok(claim) => claim,
            Err(error) => panic!("boot claim should succeed: {error:?}"),
        };

        assert_eq!(claim.initial_thread_id, kernel_object_id("tcb-init"));
        assert_eq!(claim.runnable_thread_count, 1);
        assert_eq!(claim.selected_thread.state, RunnableThreadState::Ready);
        assert_eq!(claim.selected_thread.remaining_ticks, 4);
    }

    #[test]
    fn direct_transfer_requires_running_sender_and_waiting_receiver() {
        let mut sender = thread("sender", "tcb-sender", 10, 5);
        let mut receiver = thread("receiver", "tcb-receiver", 9, 5);
        bind_endpoint_capability(&mut sender, "ep-cap");
        bind_endpoint_capability(&mut receiver, "ep-cap");
        sender.set_running();
        receiver.wait_on_receive(&kernel_object_id("endpoint-1"));

        let claim = match direct_transfer_eligibility(&sender, &receiver, 3, 0) {
            Ok(claim) => claim,
            Err(error) => panic!("direct transfer should be eligible: {error:?}"),
        };

        assert!(claim.sender_running);
        assert!(claim.receiver_waiting);
        assert_eq!(claim.donated_ticks_ceiling, 3);
    }

    #[test]
    fn direct_transfer_rejects_expired_endpoint_capability() {
        let mut sender = thread("sender", "tcb-sender-expired", 10, 5);
        let mut receiver = thread("receiver", "tcb-receiver-expired", 10, 5);
        bind_endpoint_capability_at_epoch(&mut sender, "ep-cap-expired", 0);
        bind_endpoint_capability(&mut receiver, "ep-cap-live");
        sender.set_running();
        receiver.wait_on_receive(&kernel_object_id("endpoint-1"));

        let error = match direct_transfer_eligibility(&sender, &receiver, 3, 1) {
            Ok(_) => panic!("expired endpoint capability must reject direct transfer"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            super::MinimalSchedulerTransferError::EndpointCapabilityInvalid {
                thread_object_id: kernel_object_id("tcb-sender-expired"),
                error: CapabilityValidationError::CapabilityExpired {
                    capability_id: capability_id("ep-cap-expired"),
                    capability_epoch: 0,
                    current_epoch: 1,
                },
            }
        );
    }

    #[test]
    fn boot_scheduler_primes_kernel_entry_with_initial_thread() {
        let initial = thread("init", "tcb-kernel-entry", 7, 4);
        let mut scheduler = SchedulerFallbackCore::<2>::new();

        let decision = match schedule_boot_thread(&mut scheduler, &initial) {
            Ok(decision) => decision,
            Err(error) => panic!("boot scheduling should succeed: {error:?}"),
        };

        assert_eq!(decision.reason, FallbackScheduleReason::KernelEntry);
        assert_eq!(
            decision.next_thread_id,
            Some(kernel_object_id("tcb-kernel-entry"))
        );
        assert_eq!(
            scheduler.pending_return_thread_id(),
            Some(&kernel_object_id("tcb-kernel-entry"))
        );
    }

    #[test]
    fn mva7_scheduler_transfer_cannot_bypass_activation_preconditions() {
        let selected = thread("init", "tcb-mva7-sched", 7, 4);
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
            .is_ok());
        let context = user_context(&selected, target, satp);

        assert_eq!(
            schedule_user_entry_eligibility(
                &selected,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &context,
                user_bounds()
            ),
            Err(
                super::MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    thread_object_id: kernel_object_id("tcb-mva7-sched"),
                    error: UserEntryEligibilityError::FlushRequired,
                }
            )
        );
    }

    #[test]
    fn mva7_scheduler_accepts_matching_activated_observed_flush_context() {
        let selected = thread("init", "tcb-mva7-sched-ok", 7, 4);
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
            .is_ok());
        assert!(activation.observe_sfence_vma(target).is_ok());

        assert_eq!(
            schedule_user_entry_eligibility(
                &selected,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&selected, target, satp),
                user_bounds()
            ),
            Ok(())
        );
    }

    #[test]
    fn mva8_ipc_scheduler_handoff_cannot_bypass_missing_observed_flush() {
        let endpoint = kernel_object_id("endpoint-mva8-sched");
        let mut sender = thread("sender", "tcb-mva8-sender-sched", 7, 4);
        let mut receiver = thread("receiver", "tcb-mva8-receiver-sched", 7, 4);
        bind_endpoint_capability_for(&mut sender, "sender-mva8-sched-cap", &endpoint);
        bind_endpoint_capability_for(&mut receiver, "receiver-mva8-sched-cap", &endpoint);
        sender.set_running();
        receiver.wait_on_receive(&endpoint);
        receiver.set_running();

        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
            .is_ok());
        let context = user_context(&receiver, target, satp);

        assert_eq!(
            schedule_ipc_endpoint_user_entry_eligibility(
                &sender,
                &receiver,
                &endpoint_request(endpoint, WardId(2), WardId(2), 1, 0),
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &context,
                user_bounds()
            ),
            Err(super::Mva8IpcSchedulerTransferError::UserEntry(
                super::MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    thread_object_id: kernel_object_id("tcb-mva8-receiver-sched"),
                    error: UserEntryEligibilityError::FlushRequired,
                }
            ))
        );
    }

    #[test]
    fn mva8_ipc_scheduler_handoff_accepts_matching_ward_active_address_space() {
        let endpoint = kernel_object_id("endpoint-mva8-sched-ok");
        let mut sender = thread("sender", "tcb-mva8-sender-sched-ok", 7, 4);
        let mut receiver = thread("receiver", "tcb-mva8-receiver-sched-ok", 7, 4);
        bind_endpoint_capability_for(&mut sender, "sender-mva8-sched-ok-cap", &endpoint);
        bind_endpoint_capability_for(&mut receiver, "receiver-mva8-sched-ok-cap", &endpoint);
        sender.set_running();
        receiver.wait_on_receive(&endpoint);
        receiver.set_running();

        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
            .is_ok());
        assert!(activation.observe_sfence_vma(target).is_ok());

        assert_eq!(
            schedule_ipc_endpoint_user_entry_eligibility(
                &sender,
                &receiver,
                &endpoint_request(endpoint, WardId(2), WardId(2), 1, 0),
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&receiver, target, satp),
                user_bounds()
            ),
            Ok(())
        );
    }

    #[test]
    fn mva8_ipc_scheduler_handoff_rejects_endpoint_before_user_entry_gate() {
        let endpoint = kernel_object_id("endpoint-mva8-sched-cross-ward");
        let mut sender = thread("sender", "tcb-mva8-sender-cross", 7, 4);
        let mut receiver = thread("receiver", "tcb-mva8-receiver-cross", 7, 4);
        bind_endpoint_capability_for(&mut sender, "sender-mva8-cross-cap", &endpoint);
        bind_endpoint_capability_for(&mut receiver, "receiver-mva8-cross-cap", &endpoint);
        sender.set_running();
        receiver.wait_on_receive(&endpoint);

        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let activation = activated_and_flushed(target, satp);

        assert!(matches!(
            schedule_ipc_endpoint_user_entry_eligibility(
                &sender,
                &receiver,
                &endpoint_request(endpoint, WardId(2), WardId(3), 1, 0),
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&receiver, target, satp),
                user_bounds()
            ),
            Err(super::Mva8IpcSchedulerTransferError::EndpointTransfer(
                EndpointTransferError::CrossWardEndpointAuthorityMismatch { .. }
            ))
        ));
    }

    #[test]
    fn mva9_scheduler_handoff_cannot_bypass_propagated_endpoint_revocation() {
        let endpoint = kernel_object_id("endpoint-mva9-sched-revoked");
        let mut sender = thread("sender", "tcb-mva9-sender-revoked", 7, 4);
        let mut receiver = thread("receiver", "tcb-mva9-receiver-live", 7, 4);
        bind_revoked_endpoint_capability_for(&mut sender, "sender-mva9-revoked-cap", &endpoint);
        bind_endpoint_capability_for(&mut receiver, "receiver-mva9-live-cap", &endpoint);
        sender.set_running();
        receiver.wait_on_receive(&endpoint);
        receiver.set_running();

        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let activation = activated_and_flushed(target, satp);

        assert!(matches!(
            schedule_ipc_endpoint_user_entry_eligibility(
                &sender,
                &receiver,
                &endpoint_request(endpoint, WardId(2), WardId(2), 1, 0),
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&receiver, target, satp),
                user_bounds()
            ),
            Err(super::Mva8IpcSchedulerTransferError::EndpointTransfer(
                EndpointTransferError::EndpointCapabilityInvalid { .. }
            ))
        ));
    }

    #[test]
    fn mva10_scheduler_reply_handoff_rejects_reply_before_user_entry() {
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let activation = activated_and_flushed(target, satp);
        let thread = thread("faulted", "tcb-mva10-reply-target", 7, 4);
        let mut lifecycle = reply_lifecycle("reply-cap-mva10-sched", "tcb-mva10-reply-target", 2);
        let request = reply_request(&lifecycle, WardId(2), WardId(2), 3);

        assert!(matches!(
            schedule_fault_reply_user_entry_eligibility(
                &mut lifecycle,
                &request,
                &thread,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&thread, target, satp),
                user_bounds()
            ),
            Err(super::Mva10FaultReplySchedulerTransferError::Reply(
                super::MinimalSchedulerTransferError::ReplyCapabilityRejected {
                    error: ReplyCapabilityError::ReplyCapabilityInvalid {
                        error: CapabilityValidationError::CapabilityExpired { .. }
                    },
                    ..
                }
            ))
        ));
    }

    #[test]
    fn mva10_scheduler_reply_handoff_cannot_bypass_mva7_preconditions() {
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
            .is_ok());
        let thread = thread("faulted", "tcb-mva10-reply-target-mva7", 7, 4);
        let mut lifecycle = reply_lifecycle(
            "reply-cap-mva10-sched-mva7",
            "tcb-mva10-reply-target-mva7",
            3,
        );
        let request = reply_request(&lifecycle, WardId(2), WardId(2), 3);

        assert!(matches!(
            schedule_fault_reply_user_entry_eligibility(
                &mut lifecycle,
                &request,
                &thread,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&thread, target, satp),
                user_bounds()
            ),
            Err(super::Mva10FaultReplySchedulerTransferError::UserEntry(
                super::MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    error: UserEntryEligibilityError::FlushRequired,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn mva11_notification_handoff_cannot_bypass_mva7_user_entry() {
        let notification = kernel_object_id("notification-mva11-user-entry");
        let awakened = thread("awakened", "tcb-mva11-notify-awakened", 7, 4);
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
            .is_ok());

        assert!(matches!(
            schedule_notification_user_entry_eligibility(
                &notification_delivery(&notification, &awakened, WardId(2)),
                &notification,
                &awakened,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&awakened, target, satp),
                user_bounds()
            ),
            Err(super::Mva11NotificationSchedulerTransferError::UserEntry(
                super::MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    error: UserEntryEligibilityError::FlushRequired,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn mva11_notification_handoff_accepts_after_mva7_preconditions() {
        let notification = kernel_object_id("notification-mva11-ok");
        let awakened = thread("awakened", "tcb-mva11-notify-ok", 7, 4);
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let activation = activated_and_flushed(target, satp);

        assert_eq!(
            schedule_notification_user_entry_eligibility(
                &notification_delivery(&notification, &awakened, WardId(2)),
                &notification,
                &awakened,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&awakened, target, satp),
                user_bounds()
            ),
            Ok(())
        );
    }

    #[test]
    fn mva11_notification_handoff_rejects_wrong_notification_before_user_entry() {
        let notification = kernel_object_id("notification-mva11-object");
        let wrong_notification = kernel_object_id("notification-mva11-wrong");
        let awakened = thread("awakened", "tcb-mva11-notify-wrong", 7, 4);
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let activation = activated_and_flushed(target, satp);

        assert!(matches!(
            schedule_notification_user_entry_eligibility(
                &notification_delivery(&notification, &awakened, WardId(2)),
                &wrong_notification,
                &awakened,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&awakened, target, satp),
                user_bounds()
            ),
            Err(super::Mva11NotificationSchedulerTransferError::Notification(_))
        ));
    }

    #[test]
    fn mva11_notification_handoff_does_not_consume_reply_capability() {
        let notification = kernel_object_id("notification-mva11-no-reply");
        let awakened = thread("awakened", "tcb-mva11-no-reply", 7, 4);
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let activation = activated_and_flushed(target, satp);
        let mut lifecycle = reply_lifecycle("reply-cap-mva11-unrelated", "tcb-mva11-no-reply", 2);
        let request = reply_request(&lifecycle, WardId(2), WardId(2), 3);

        assert_eq!(
            schedule_notification_user_entry_eligibility(
                &notification_delivery(&notification, &awakened, WardId(2)),
                &notification,
                &awakened,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&awakened, target, satp),
                user_bounds()
            ),
            Ok(())
        );
        assert!(matches!(
            schedule_fault_reply_user_entry_eligibility(
                &mut lifecycle,
                &request,
                &awakened,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&awakened, target, satp),
                user_bounds()
            ),
            Err(super::Mva10FaultReplySchedulerTransferError::Reply(
                super::MinimalSchedulerTransferError::ReplyCapabilityRejected {
                    error: ReplyCapabilityError::ReplyCapabilityInvalid {
                        error: CapabilityValidationError::CapabilityExpired { .. }
                    },
                    ..
                }
            ))
        ));
    }

    fn thread(
        name: &str,
        thread_object_id: &str,
        priority: u8,
        timeslice_ticks: u16,
    ) -> ThreadControlBlock {
        match ThreadControlBlock::new(
            &InitialThreadDescriptor {
                thread_object_id: kernel_object_id(thread_object_id),
                thread_name: thread_name(name),
                entry_point: 0x1000,
                stack_pointer: 0x8000,
                priority,
                cspace_object_id: kernel_object_id("root-cspace"),
            },
            timeslice_ticks,
        ) {
            Ok(thread) => thread,
            Err(error) => panic!("thread should initialize: {error:?}"),
        }
    }

    fn kernel_object_id(value: &str) -> crate::microkernel_contracts::KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(value) => value,
            Err(error) => panic!("kernel object id should parse: {error:?}"),
        }
    }

    fn bind_endpoint_capability(thread: &mut ThreadControlBlock, capability_name: &str) {
        bind_endpoint_capability_at_epoch(thread, capability_name, 0);
    }

    fn bind_endpoint_capability_for(
        thread: &mut ThreadControlBlock,
        capability_name: &str,
        endpoint: &crate::microkernel_contracts::KernelObjectId,
    ) {
        thread.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id(capability_name),
                target_object_id: endpoint.clone(),
                rights: CapabilityRights::read_write(),
                issued_epoch: 0,
                revoked_at_epoch: None,
            },
        );
    }

    fn bind_revoked_endpoint_capability_for(
        thread: &mut ThreadControlBlock,
        capability_name: &str,
        endpoint: &crate::microkernel_contracts::KernelObjectId,
    ) {
        thread.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id(capability_name),
                target_object_id: endpoint.clone(),
                rights: CapabilityRights::read_write(),
                issued_epoch: 0,
                revoked_at_epoch: Some(0),
            },
        );
    }

    fn bind_endpoint_capability_at_epoch(
        thread: &mut ThreadControlBlock,
        capability_name: &str,
        issued_epoch: u64,
    ) {
        thread.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id(capability_name),
                target_object_id: kernel_object_id("endpoint-1"),
                rights: CapabilityRights::read_write(),
                issued_epoch,
                revoked_at_epoch: None,
            },
        );
    }

    fn capability_id(value: &str) -> crate::microkernel_contracts::CapabilityId {
        match parse_capability_id(value) {
            Ok(value) => value,
            Err(error) => panic!("capability id should parse: {error:?}"),
        }
    }

    fn thread_name(value: &str) -> crate::microkernel_contracts::ThreadName {
        match parse_thread_name(value) {
            Ok(value) => value,
            Err(error) => panic!("thread name should parse: {error:?}"),
        }
    }

    fn user_context(
        thread: &ThreadControlBlock,
        address_space: AddressSpaceId,
        satp: Sv39Satp,
    ) -> UserEntryContext {
        UserEntryContext {
            ward: address_space.ward,
            thread_object_id: thread.thread_object_id.clone(),
            address_space,
            pc: 0x4000,
            sp: 0x5000,
            sstatus: SSTATUS_SPIE_BIT,
            satp: satp.raw() as usize,
        }
    }

    fn user_bounds() -> UserEntryAddressBounds {
        UserEntryAddressBounds {
            user_low: 0x4000,
            user_high: 0x6000,
            kernel_base: 0xffff_ffc0_0000_0000,
        }
    }

    fn endpoint_request(
        endpoint_object_id: crate::microkernel_contracts::KernelObjectId,
        sender_ward: WardId,
        receiver_ward: WardId,
        message_word_count: u8,
        current_epoch: u64,
    ) -> EndpointTransferRequest {
        EndpointTransferRequest {
            authority: EndpointAuthority {
                ward: sender_ward,
                endpoint_object_id: endpoint_object_id.clone(),
            },
            endpoint_object_id,
            sender_ward,
            receiver_ward,
            message_word_count,
            current_epoch,
            requested_donated_ticks: 2,
        }
    }

    fn reply_lifecycle(
        capability_name: &str,
        reply_object_id: &str,
        issued_epoch: u64,
    ) -> ReplyCapabilityLifecycle {
        ReplyCapabilityLifecycle {
            reply_capability_id: capability_id(capability_name),
            reply_object_id: kernel_object_id(reply_object_id),
            faulted_thread_id: kernel_object_id(reply_object_id),
            handler_thread_id: kernel_object_id("tcb-mva10-reply-handler"),
            faulted_ward: WardId(2),
            handler_ward: WardId(2),
            issued_epoch,
            revoked_at_epoch: None,
            consumed: false,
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

    fn notification_delivery(
        notification_object_id: &crate::microkernel_contracts::KernelObjectId,
        awakened: &ThreadControlBlock,
        waiter_ward: WardId,
    ) -> NotificationDelivery {
        NotificationDelivery {
            notification_object_id: notification_object_id.clone(),
            signaler_thread_id: kernel_object_id("tcb-mva11-notify-signaler"),
            waiter_thread_id: awakened.thread_object_id.clone(),
            waiter_ward,
        }
    }

    fn activated_and_flushed(target: AddressSpaceId, satp: Sv39Satp) -> Sv39ActivationState {
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(target.ward), target, satp)
            .is_ok());
        assert!(activation.observe_sfence_vma(target).is_ok());
        activation
    }

    fn fixed_satp() -> Sv39Satp {
        let root = match Sv39RootPpn::new(2) {
            Ok(root) => root,
            Err(error) => panic!("fixed root PPN must be valid: {error:?}"),
        };
        match Sv39Satp::from_fields(SV39_SATP_MODE, fixed_asid(), root) {
            Ok(satp) => satp,
            Err(error) => panic!("fixed SATP must be valid: {error:?}"),
        }
    }

    fn fixed_asid() -> Sv39Asid {
        match Sv39Asid::new(2) {
            Ok(asid) => asid,
            Err(error) => panic!("fixed ASID must be valid: {error:?}"),
        }
    }
}
