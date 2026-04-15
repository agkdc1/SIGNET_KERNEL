#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use heapless::Vec;

use crate::cap::page_grant::WardId;
use crate::ipc::notification::{
    validate_notification_delivery, NotificationAuthority, NotificationDelivery, NotificationError,
};
use crate::mem::tcb_context_core::{FastpathCapabilitySlot, ThreadControlBlock, ThreadRunState};
use crate::microkernel_contracts::kernel_global_lock::{
    KernelGlobalLockSnapshot, KERNEL_GLOBAL_LOCK_NO_OWNER,
};
use crate::microkernel_contracts::{CapabilityValidationError, KernelObjectId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadyQueueMutationAuthority {
    pub hart_id: usize,
    pub lock_snapshot: KernelGlobalLockSnapshot,
}

impl ReadyQueueMutationAuthority {
    #[must_use]
    pub const fn is_bkl_held(self) -> bool {
        self.lock_snapshot.owner_hart == self.hart_id
            && self.lock_snapshot.owner_hart != KERNEL_GLOBAL_LOCK_NO_OWNER
            && self.lock_snapshot.serving_ticket < self.lock_snapshot.next_ticket
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyQueueEntry {
    pub thread_object_id: KernelObjectId,
    pub ward: WardId,
    pub effective_priority: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadyQueueMutation {
    Enqueued {
        entry: ReadyQueueEntry,
        depth_before: usize,
        depth_after: usize,
    },
    Dequeued {
        entry: ReadyQueueEntry,
        depth_before: usize,
        depth_after: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadyQueueBklError {
    BklNotHeld {
        hart_id: usize,
        owner_hart: usize,
    },
    ThreadNotReady {
        thread_object_id: KernelObjectId,
        observed_state: ThreadRunState,
    },
    ThreadAlreadyQueued {
        thread_object_id: KernelObjectId,
    },
    ReadyQueueFull {
        capacity: usize,
    },
    ReadyQueueEmpty,
    Notification(NotificationError),
    CrossWardWakeupWithoutAuthority {
        authority_ward: WardId,
        waiter_ward: WardId,
    },
    NotificationWaiterNotBlocked {
        thread_object_id: KernelObjectId,
        notification_object_id: KernelObjectId,
        observed_state: ThreadRunState,
    },
    NotificationCapabilityMissing {
        thread_object_id: KernelObjectId,
        slot: FastpathCapabilitySlot,
    },
    NotificationCapabilityMismatch {
        thread_object_id: KernelObjectId,
        notification_object_id: KernelObjectId,
        capability_target_object_id: KernelObjectId,
    },
    NotificationCapabilityInvalid {
        thread_object_id: KernelObjectId,
        error: CapabilityValidationError,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyQueueBkl<const CAPACITY: usize> {
    entries: Vec<ReadyQueueEntry, CAPACITY>,
}

impl<const CAPACITY: usize> Default for ReadyQueueBkl<CAPACITY> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<const CAPACITY: usize> ReadyQueueBkl<CAPACITY> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn contains(&self, thread_object_id: &KernelObjectId) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.thread_object_id == *thread_object_id)
    }

    #[must_use]
    pub fn front(&self) -> Option<&ReadyQueueEntry> {
        self.entries.first()
    }

    pub fn enqueue_ready_thread(
        &mut self,
        authority: ReadyQueueMutationAuthority,
        thread: &ThreadControlBlock,
        ward: WardId,
    ) -> Result<ReadyQueueMutation, ReadyQueueBklError> {
        self.validate_enqueue_preconditions(authority, thread)?;
        let entry = ReadyQueueEntry {
            thread_object_id: thread.thread_object_id.clone(),
            ward,
            effective_priority: thread.scheduling.effective_priority,
        };
        let depth_before = self.entries.len();
        self.entries
            .push(entry.clone())
            .map_err(|_| ReadyQueueBklError::ReadyQueueFull { capacity: CAPACITY })?;
        Ok(ReadyQueueMutation::Enqueued {
            entry,
            depth_before,
            depth_after: self.entries.len(),
        })
    }

    pub fn dequeue_oldest_ready_thread(
        &mut self,
        authority: ReadyQueueMutationAuthority,
    ) -> Result<ReadyQueueMutation, ReadyQueueBklError> {
        validate_bkl_held(authority)?;
        if self.entries.is_empty() {
            return Err(ReadyQueueBklError::ReadyQueueEmpty);
        }
        let depth_before = self.entries.len();
        let entry = self.entries.remove(0);
        Ok(ReadyQueueMutation::Dequeued {
            entry,
            depth_before,
            depth_after: self.entries.len(),
        })
    }

    pub fn enqueue_notification_wakeup(
        &mut self,
        authority: ReadyQueueMutationAuthority,
        notification_authority: &NotificationAuthority,
        delivery: &NotificationDelivery,
        notification_object_id: &KernelObjectId,
        awakened_thread: &mut ThreadControlBlock,
        current_epoch: u64,
    ) -> Result<ReadyQueueMutation, ReadyQueueBklError> {
        validate_bkl_held(authority)?;
        validate_notification_delivery(delivery, notification_object_id, awakened_thread)
            .map_err(ReadyQueueBklError::Notification)?;
        validate_notification_authority(notification_authority, delivery, notification_object_id)?;
        validate_awakened_thread_is_waiting(awakened_thread, notification_object_id)?;
        validate_live_notification_capability(
            awakened_thread,
            notification_object_id,
            current_epoch,
        )?;
        if self.contains(&awakened_thread.thread_object_id) {
            return Err(ReadyQueueBklError::ThreadAlreadyQueued {
                thread_object_id: awakened_thread.thread_object_id.clone(),
            });
        }
        if self.entries.len() == CAPACITY {
            return Err(ReadyQueueBklError::ReadyQueueFull { capacity: CAPACITY });
        }

        awakened_thread.mark_ready();
        self.enqueue_ready_thread(authority, awakened_thread, delivery.waiter_ward)
    }

    fn validate_enqueue_preconditions(
        &self,
        authority: ReadyQueueMutationAuthority,
        thread: &ThreadControlBlock,
    ) -> Result<(), ReadyQueueBklError> {
        validate_bkl_held(authority)?;
        if thread.execution.state != ThreadRunState::Ready {
            return Err(ReadyQueueBklError::ThreadNotReady {
                thread_object_id: thread.thread_object_id.clone(),
                observed_state: thread.execution.state,
            });
        }
        if self.contains(&thread.thread_object_id) {
            return Err(ReadyQueueBklError::ThreadAlreadyQueued {
                thread_object_id: thread.thread_object_id.clone(),
            });
        }
        if self.entries.len() == CAPACITY {
            return Err(ReadyQueueBklError::ReadyQueueFull { capacity: CAPACITY });
        }
        Ok(())
    }
}

fn validate_bkl_held(authority: ReadyQueueMutationAuthority) -> Result<(), ReadyQueueBklError> {
    if authority.is_bkl_held() {
        return Ok(());
    }
    Err(ReadyQueueBklError::BklNotHeld {
        hart_id: authority.hart_id,
        owner_hart: authority.lock_snapshot.owner_hart,
    })
}

fn validate_notification_authority(
    authority: &NotificationAuthority,
    delivery: &NotificationDelivery,
    notification_object_id: &KernelObjectId,
) -> Result<(), ReadyQueueBklError> {
    if authority.notification_object_id != *notification_object_id {
        return Err(ReadyQueueBklError::Notification(
            NotificationError::NotificationAuthorityMismatch {
                authority_notification_object_id: authority.notification_object_id.clone(),
                requested_notification_object_id: notification_object_id.clone(),
            },
        ));
    }
    if authority.ward == delivery.waiter_ward || authority.allow_cross_ward_delivery {
        return Ok(());
    }
    Err(ReadyQueueBklError::CrossWardWakeupWithoutAuthority {
        authority_ward: authority.ward,
        waiter_ward: delivery.waiter_ward,
    })
}

fn validate_awakened_thread_is_waiting(
    awakened_thread: &ThreadControlBlock,
    notification_object_id: &KernelObjectId,
) -> Result<(), ReadyQueueBklError> {
    if awakened_thread.is_waiting_on_endpoint(notification_object_id) {
        return Ok(());
    }
    Err(ReadyQueueBklError::NotificationWaiterNotBlocked {
        thread_object_id: awakened_thread.thread_object_id.clone(),
        notification_object_id: notification_object_id.clone(),
        observed_state: awakened_thread.execution.state,
    })
}

fn validate_live_notification_capability(
    awakened_thread: &ThreadControlBlock,
    notification_object_id: &KernelObjectId,
    current_epoch: u64,
) -> Result<(), ReadyQueueBklError> {
    let capability = awakened_thread
        .fastpath_caps
        .get(FastpathCapabilitySlot::IpcEndpoint)
        .ok_or_else(|| ReadyQueueBklError::NotificationCapabilityMissing {
            thread_object_id: awakened_thread.thread_object_id.clone(),
            slot: FastpathCapabilitySlot::IpcEndpoint,
        })?;
    if capability.target_object_id != *notification_object_id {
        return Err(ReadyQueueBklError::NotificationCapabilityMismatch {
            thread_object_id: awakened_thread.thread_object_id.clone(),
            notification_object_id: notification_object_id.clone(),
            capability_target_object_id: capability.target_object_id.clone(),
        });
    }
    capability.validate_epoch(current_epoch).map_err(|error| {
        ReadyQueueBklError::NotificationCapabilityInvalid {
            thread_object_id: awakened_thread.thread_object_id.clone(),
            error,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap::address_space_activation::{
        AddressSpaceAuthority, AddressSpaceId, Sv39ActivationState, Sv39Asid, Sv39RootPpn,
        Sv39Satp, SV39_SATP_MODE,
    };
    use crate::ipc::endpoint_transfer::{
        EndpointAuthority, ReplyCapabilityError, ReplyCapabilityLifecycle, ReplyConsumptionRequest,
    };
    use crate::mem::tcb_context_core::FastpathCapability;
    use crate::microkernel_contracts::kernel_global_lock::KERNEL_GLOBAL_LOCK_NO_OWNER;
    use crate::microkernel_contracts::user_entry::{
        UserEntryAddressBounds, UserEntryContext, UserEntryEligibilityError, SSTATUS_SPIE_BIT,
    };
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityId,
        CapabilityRights, InitialThreadDescriptor,
    };
    use crate::sched::minimal_scheduler_transfer::{
        schedule_fault_reply_user_entry_eligibility, schedule_user_entry_eligibility,
        MinimalSchedulerTransferError, Mva10FaultReplySchedulerTransferError,
    };

    #[test]
    fn enqueue_under_bkl_mutates_depth_and_preserves_identity() {
        let mut queue = ReadyQueueBkl::<2>::new();
        let thread = thread("ready", "tcb-ready");

        let mutation = queue
            .enqueue_ready_thread(held_authority(0), &thread, WardId(2))
            .expect("ready enqueue under BKL should succeed");

        assert_eq!(queue.len(), 1);
        assert_eq!(
            mutation,
            ReadyQueueMutation::Enqueued {
                entry: ReadyQueueEntry {
                    thread_object_id: object_id("tcb-ready"),
                    ward: WardId(2),
                    effective_priority: 7,
                },
                depth_before: 0,
                depth_after: 1,
            }
        );
    }

    #[test]
    fn dequeue_under_bkl_removes_oldest_entry() {
        let mut queue = ReadyQueueBkl::<3>::new();
        let first = thread("first", "tcb-first");
        let second = thread("second", "tcb-second");
        assert!(queue
            .enqueue_ready_thread(held_authority(0), &first, WardId(2))
            .is_ok());
        assert!(queue
            .enqueue_ready_thread(held_authority(0), &second, WardId(2))
            .is_ok());

        let mutation = queue
            .dequeue_oldest_ready_thread(held_authority(0))
            .expect("dequeue under BKL should succeed");

        assert_eq!(queue.len(), 1);
        assert_eq!(
            queue.front().map(|entry| &entry.thread_object_id),
            Some(&object_id("tcb-second"))
        );
        assert_eq!(
            mutation,
            ReadyQueueMutation::Dequeued {
                entry: ReadyQueueEntry {
                    thread_object_id: object_id("tcb-first"),
                    ward: WardId(2),
                    effective_priority: 7,
                },
                depth_before: 2,
                depth_after: 1,
            }
        );
    }

    #[test]
    fn enqueue_without_bkl_fails_closed() {
        let mut queue = ReadyQueueBkl::<2>::new();
        let thread = thread("ready", "tcb-no-bkl");

        assert_eq!(
            queue.enqueue_ready_thread(unheld_authority(0), &thread, WardId(2)),
            Err(ReadyQueueBklError::BklNotHeld {
                hart_id: 0,
                owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
            })
        );
        assert_eq!(queue.len(), 0);
    }

    #[test]
    fn bounded_capacity_is_enforced() {
        let mut queue = ReadyQueueBkl::<1>::new();
        let first = thread("first", "tcb-capacity-first");
        let second = thread("second", "tcb-capacity-second");
        assert!(queue
            .enqueue_ready_thread(held_authority(0), &first, WardId(2))
            .is_ok());

        assert_eq!(
            queue.enqueue_ready_thread(held_authority(0), &second, WardId(2)),
            Err(ReadyQueueBklError::ReadyQueueFull { capacity: 1 })
        );
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn notification_wakeup_enqueues_only_delivered_same_ward_waiter() {
        let notification = object_id("notification-mva12");
        let mut queue = ReadyQueueBkl::<2>::new();
        let mut waiter = waiting_thread("waiter", "tcb-mva12-waiter", &notification);
        install_notification_cap(&mut waiter, "mva12-waiter-cap", &notification, 0, None);

        let mutation = queue
            .enqueue_notification_wakeup(
                held_authority(0),
                &notification_authority(notification.clone(), WardId(2), false),
                &delivery(&notification, &waiter, WardId(2)),
                &notification,
                &mut waiter,
                0,
            )
            .expect("same-Ward notification wakeup should enqueue waiter");

        assert_eq!(waiter.execution.state, ThreadRunState::Ready);
        assert_eq!(queue.len(), 1);
        assert!(matches!(
            mutation,
            ReadyQueueMutation::Enqueued {
                entry: ReadyQueueEntry {
                    thread_object_id,
                    ward: WardId(2),
                    ..
                },
                depth_before: 0,
                depth_after: 1,
            } if thread_object_id == object_id("tcb-mva12-waiter")
        ));
    }

    #[test]
    fn cross_ward_notification_wakeup_without_authority_is_rejected() {
        let notification = object_id("notification-mva12-cross");
        let mut queue = ReadyQueueBkl::<2>::new();
        let mut waiter = waiting_thread("waiter", "tcb-mva12-cross", &notification);
        install_notification_cap(&mut waiter, "mva12-cross-cap", &notification, 0, None);

        assert_eq!(
            queue.enqueue_notification_wakeup(
                held_authority(0),
                &notification_authority(notification.clone(), WardId(2), false),
                &delivery(&notification, &waiter, WardId(3)),
                &notification,
                &mut waiter,
                0,
            ),
            Err(ReadyQueueBklError::CrossWardWakeupWithoutAuthority {
                authority_ward: WardId(2),
                waiter_ward: WardId(3),
            })
        );
        assert_eq!(queue.len(), 0);
        assert_eq!(waiter.execution.state, ThreadRunState::BlockedOnReceive);
    }

    #[test]
    fn revoked_stale_capability_blocks_notification_to_ready_mutation() {
        let notification = object_id("notification-mva12-revoked");
        let mut queue = ReadyQueueBkl::<2>::new();
        let mut waiter = waiting_thread("waiter", "tcb-mva12-revoked", &notification);
        install_notification_cap(&mut waiter, "mva12-revoked-cap", &notification, 0, Some(0));

        assert!(matches!(
            queue.enqueue_notification_wakeup(
                held_authority(0),
                &notification_authority(notification.clone(), WardId(2), false),
                &delivery(&notification, &waiter, WardId(2)),
                &notification,
                &mut waiter,
                0,
            ),
            Err(ReadyQueueBklError::NotificationCapabilityInvalid { .. })
        ));
        assert_eq!(queue.len(), 0);
        assert_eq!(waiter.execution.state, ThreadRunState::BlockedOnReceive);
    }

    #[test]
    fn ready_queue_mutation_does_not_bypass_user_entry_preconditions() {
        let mut queue = ReadyQueueBkl::<2>::new();
        let thread = thread("entry", "tcb-mva12-entry");
        assert!(queue
            .enqueue_ready_thread(held_authority(0), &thread, WardId(2))
            .is_ok());

        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
            .is_ok());

        assert_eq!(
            schedule_user_entry_eligibility(
                &thread,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&thread, target, satp),
                user_bounds(),
            ),
            Err(
                MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    thread_object_id: object_id("tcb-mva12-entry"),
                    error: UserEntryEligibilityError::FlushRequired,
                }
            )
        );
    }

    #[test]
    fn ready_queue_mutation_does_not_bypass_reply_fault_preconditions() {
        let mut queue = ReadyQueueBkl::<2>::new();
        let thread = thread("reply", "tcb-mva12-reply");
        assert!(queue
            .enqueue_ready_thread(held_authority(0), &thread, WardId(2))
            .is_ok());

        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let activation = activated_and_flushed(target, satp);
        let mut lifecycle = reply_lifecycle("mva12-stale-reply", "tcb-mva12-reply", 2);
        let request = reply_request(&lifecycle, WardId(2), WardId(2), 3);

        assert!(matches!(
            schedule_fault_reply_user_entry_eligibility(
                &mut lifecycle,
                &request,
                &thread,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(&thread, target, satp),
                user_bounds(),
            ),
            Err(Mva10FaultReplySchedulerTransferError::Reply(
                MinimalSchedulerTransferError::ReplyCapabilityRejected {
                    error: ReplyCapabilityError::ReplyCapabilityInvalid {
                        error: CapabilityValidationError::CapabilityExpired { .. },
                    },
                    ..
                }
            ))
        ));
    }

    fn held_authority(hart_id: usize) -> ReadyQueueMutationAuthority {
        ReadyQueueMutationAuthority {
            hart_id,
            lock_snapshot: KernelGlobalLockSnapshot {
                next_ticket: 1,
                serving_ticket: 0,
                owner_hart: hart_id,
            },
        }
    }

    fn unheld_authority(hart_id: usize) -> ReadyQueueMutationAuthority {
        ReadyQueueMutationAuthority {
            hart_id,
            lock_snapshot: KernelGlobalLockSnapshot {
                next_ticket: 0,
                serving_ticket: 0,
                owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
            },
        }
    }

    fn notification_authority(
        notification_object_id: KernelObjectId,
        ward: WardId,
        allow_cross_ward_delivery: bool,
    ) -> NotificationAuthority {
        NotificationAuthority {
            ward,
            notification_object_id,
            allow_cross_ward_delivery,
        }
    }

    fn delivery(
        notification_object_id: &KernelObjectId,
        waiter: &ThreadControlBlock,
        waiter_ward: WardId,
    ) -> NotificationDelivery {
        NotificationDelivery {
            notification_object_id: notification_object_id.clone(),
            signaler_thread_id: object_id("tcb-mva12-signaler"),
            waiter_thread_id: waiter.thread_object_id.clone(),
            waiter_ward,
        }
    }

    fn waiting_thread(
        name: &str,
        thread_object_id: &str,
        notification_object_id: &KernelObjectId,
    ) -> ThreadControlBlock {
        let mut thread = thread(name, thread_object_id);
        thread.wait_on_receive(notification_object_id);
        thread
    }

    fn thread(name: &str, thread_object_id: &str) -> ThreadControlBlock {
        ThreadControlBlock::new(
            &InitialThreadDescriptor {
                thread_object_id: object_id(thread_object_id),
                thread_name: thread_name(name),
                entry_point: 0x1000,
                stack_pointer: 0x8000,
                priority: 7,
                cspace_object_id: object_id("root-cspace"),
            },
            4,
        )
        .expect("thread descriptor should initialize")
    }

    fn install_notification_cap(
        thread: &mut ThreadControlBlock,
        capability: &str,
        notification_object_id: &KernelObjectId,
        issued_epoch: u64,
        revoked_at_epoch: Option<u64>,
    ) {
        thread.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id(capability),
                target_object_id: notification_object_id.clone(),
                rights: CapabilityRights::read_write(),
                issued_epoch,
                revoked_at_epoch,
            },
        );
    }

    fn fixed_satp() -> Sv39Satp {
        Sv39Satp::from_fields(
            SV39_SATP_MODE,
            Sv39Asid::new(9).expect("fixed ASID should be valid"),
            Sv39RootPpn::new(2).expect("fixed root PPN should be valid"),
        )
        .expect("fixed SATP should be valid")
    }

    fn activated_and_flushed(target: AddressSpaceId, satp: Sv39Satp) -> Sv39ActivationState {
        let mut activation = Sv39ActivationState::new();
        activation
            .switch_address_space(AddressSpaceAuthority::for_ward(target.ward), target, satp)
            .expect("activation should switch");
        activation
            .observe_sfence_vma(target)
            .expect("flush should be observed");
        activation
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

    fn reply_lifecycle(
        capability: &str,
        target_thread: &str,
        issued_epoch: u64,
    ) -> ReplyCapabilityLifecycle {
        ReplyCapabilityLifecycle {
            reply_capability_id: capability_id(capability),
            reply_object_id: object_id(target_thread),
            faulted_thread_id: object_id(target_thread),
            handler_thread_id: object_id("tcb-mva12-reply-handler"),
            faulted_ward: WardId(2),
            handler_ward: WardId(2),
            issued_epoch,
            revoked_at_epoch: None,
            consumed: false,
        }
    }

    fn reply_request(
        lifecycle: &ReplyCapabilityLifecycle,
        authority_ward: WardId,
        target_ward: WardId,
        current_epoch: u64,
    ) -> ReplyConsumptionRequest {
        ReplyConsumptionRequest {
            authority: EndpointAuthority {
                ward: authority_ward,
                endpoint_object_id: lifecycle.reply_object_id.clone(),
            },
            reply_object_id: lifecycle.reply_object_id.clone(),
            faulted_thread_id: lifecycle.faulted_thread_id.clone(),
            handler_thread_id: lifecycle.handler_thread_id.clone(),
            faulted_ward: target_ward,
            handler_ward: authority_ward,
            current_epoch,
        }
    }

    fn capability_id(value: &str) -> CapabilityId {
        parse_capability_id(value).expect("capability id should parse")
    }

    fn object_id(value: &str) -> KernelObjectId {
        parse_kernel_object_id(value).expect("kernel object id should parse")
    }

    fn thread_name(value: &str) -> crate::microkernel_contracts::ThreadName {
        parse_thread_name(value).expect("thread name should parse")
    }
}
