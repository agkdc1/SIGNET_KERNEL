#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use heapless::Vec;

use crate::cap::page_grant::WardId;
use crate::mem::tcb_context_core::{
    FastpathCapability, FastpathCapabilitySlot, ThreadControlBlock,
};
use crate::microkernel_contracts::{
    CapabilityId, CapabilityRights, CapabilityValidationError, KernelObjectId,
};

pub const NOTIFICATION_WAIT_QUEUE_CAPACITY: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationAuthority {
    pub ward: WardId,
    pub notification_object_id: KernelObjectId,
    pub allow_cross_ward_delivery: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationWaiter {
    pub thread_object_id: KernelObjectId,
    pub ward: WardId,
    pub capability_id: CapabilityId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationSignalRequest {
    pub authority: NotificationAuthority,
    pub notification_object_id: KernelObjectId,
    pub signaler_ward: WardId,
    pub current_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationReceiveRequest {
    pub authority: NotificationAuthority,
    pub notification_object_id: KernelObjectId,
    pub receiver_ward: WardId,
    pub current_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationDelivery {
    pub notification_object_id: KernelObjectId,
    pub signaler_thread_id: KernelObjectId,
    pub waiter_thread_id: KernelObjectId,
    pub waiter_ward: WardId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationCancellation {
    pub notification_object_id: KernelObjectId,
    pub revoked_capability_id: CapabilityId,
    pub cancelled_waiter_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationReceiveOutcome {
    SignalConsumed {
        notification_object_id: KernelObjectId,
        receiver_thread_id: KernelObjectId,
    },
    WaitQueued(NotificationWaiter),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationError {
    InvalidNotificationIdentity,
    NotificationAuthorityMismatch {
        authority_notification_object_id: KernelObjectId,
        requested_notification_object_id: KernelObjectId,
    },
    CrossWardNotificationAuthorityMismatch {
        authority: WardId,
        signaler: WardId,
        receiver: WardId,
    },
    NotificationCapabilityMissing {
        thread_object_id: KernelObjectId,
        slot: FastpathCapabilitySlot,
    },
    NotificationCapabilityInvalid {
        thread_object_id: KernelObjectId,
        error: CapabilityValidationError,
    },
    NotificationCapabilityMismatch {
        thread_object_id: KernelObjectId,
        notification_object_id: KernelObjectId,
        capability_target_object_id: KernelObjectId,
    },
    NotificationCapabilityInsufficient {
        thread_object_id: KernelObjectId,
        required_rights: CapabilityRights,
        observed_rights: CapabilityRights,
    },
    NotificationWaitQueueFull {
        capacity: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationObject<const CAPACITY: usize = NOTIFICATION_WAIT_QUEUE_CAPACITY> {
    pub notification_object_id: KernelObjectId,
    pending_signal: bool,
    wait_queue: Vec<NotificationWaiter, CAPACITY>,
}

impl<const CAPACITY: usize> NotificationObject<CAPACITY> {
    #[must_use]
    pub fn new(notification_object_id: KernelObjectId) -> Self {
        Self {
            notification_object_id,
            pending_signal: false,
            wait_queue: Vec::new(),
        }
    }

    #[must_use]
    pub fn pending_signal(&self) -> bool {
        self.pending_signal
    }

    #[must_use]
    pub fn wait_queue_len(&self) -> usize {
        self.wait_queue.len()
    }

    #[must_use]
    pub fn is_waiting(&self, thread_object_id: &KernelObjectId) -> bool {
        self.wait_queue
            .iter()
            .any(|waiter| waiter.thread_object_id == *thread_object_id)
    }

    pub fn enqueue_waiter(
        &mut self,
        receiver: &mut ThreadControlBlock,
        request: &NotificationReceiveRequest,
    ) -> Result<NotificationReceiveOutcome, NotificationError> {
        self.receive_or_wait(receiver, request)
    }

    pub fn receive_or_wait(
        &mut self,
        receiver: &mut ThreadControlBlock,
        request: &NotificationReceiveRequest,
    ) -> Result<NotificationReceiveOutcome, NotificationError> {
        validate_notification_identity(
            &self.notification_object_id,
            &request.notification_object_id,
            &request.authority,
        )?;
        validate_notification_capability(
            receiver,
            &self.notification_object_id,
            CapabilityRights::read_only(),
            request.current_epoch,
        )?;
        validate_same_ward_or_explicit_authority(
            &request.authority,
            request.receiver_ward,
            request.receiver_ward,
        )?;

        if self.pending_signal {
            self.pending_signal = false;
            return Ok(NotificationReceiveOutcome::SignalConsumed {
                notification_object_id: self.notification_object_id.clone(),
                receiver_thread_id: receiver.thread_object_id.clone(),
            });
        }

        let capability = notification_capability(receiver)?;
        let waiter = NotificationWaiter {
            thread_object_id: receiver.thread_object_id.clone(),
            ward: request.receiver_ward,
            capability_id: capability.capability_id.clone(),
        };
        self.wait_queue
            .push(waiter.clone())
            .map_err(|_| NotificationError::NotificationWaitQueueFull { capacity: CAPACITY })?;
        receiver.wait_on_receive(&self.notification_object_id);
        Ok(NotificationReceiveOutcome::WaitQueued(waiter))
    }

    pub fn signal(
        &mut self,
        signaler: &ThreadControlBlock,
        request: &NotificationSignalRequest,
    ) -> Result<Option<NotificationDelivery>, NotificationError> {
        validate_notification_identity(
            &self.notification_object_id,
            &request.notification_object_id,
            &request.authority,
        )?;
        validate_notification_capability(
            signaler,
            &self.notification_object_id,
            CapabilityRights::read_write(),
            request.current_epoch,
        )?;

        if let Some(waiter) = self.wait_queue.first() {
            validate_same_ward_or_explicit_authority(
                &request.authority,
                request.signaler_ward,
                waiter.ward,
            )?;
            let waiter = self.wait_queue.remove(0);
            return Ok(Some(NotificationDelivery {
                notification_object_id: self.notification_object_id.clone(),
                signaler_thread_id: signaler.thread_object_id.clone(),
                waiter_thread_id: waiter.thread_object_id,
                waiter_ward: waiter.ward,
            }));
        }

        validate_same_ward_or_explicit_authority(
            &request.authority,
            request.signaler_ward,
            request.signaler_ward,
        )?;
        self.pending_signal = true;
        Ok(None)
    }

    pub fn cancel_waiters_for_revoked_capability(
        &mut self,
        revoked_capability: &FastpathCapability,
        current_epoch: u64,
    ) -> Result<NotificationCancellation, NotificationError> {
        if revoked_capability.target_object_id != self.notification_object_id {
            return Err(NotificationError::NotificationCapabilityMismatch {
                thread_object_id: self.notification_object_id.clone(),
                notification_object_id: self.notification_object_id.clone(),
                capability_target_object_id: revoked_capability.target_object_id.clone(),
            });
        }
        if revoked_capability.validate_epoch(current_epoch).is_ok() {
            return Ok(NotificationCancellation {
                notification_object_id: self.notification_object_id.clone(),
                revoked_capability_id: revoked_capability.capability_id.clone(),
                cancelled_waiter_count: 0,
            });
        }

        let before = self.wait_queue.len();
        self.wait_queue
            .retain(|waiter| waiter.capability_id != revoked_capability.capability_id);
        Ok(NotificationCancellation {
            notification_object_id: self.notification_object_id.clone(),
            revoked_capability_id: revoked_capability.capability_id.clone(),
            cancelled_waiter_count: before.saturating_sub(self.wait_queue.len()),
        })
    }
}

pub fn validate_notification_delivery(
    delivery: &NotificationDelivery,
    notification_object_id: &KernelObjectId,
    awakened_thread: &ThreadControlBlock,
) -> Result<(), NotificationError> {
    if delivery.notification_object_id != *notification_object_id
        || notification_object_id.is_empty()
    {
        return Err(NotificationError::InvalidNotificationIdentity);
    }
    if delivery.waiter_thread_id != awakened_thread.thread_object_id {
        return Err(NotificationError::NotificationCapabilityMismatch {
            thread_object_id: awakened_thread.thread_object_id.clone(),
            notification_object_id: notification_object_id.clone(),
            capability_target_object_id: delivery.waiter_thread_id.clone(),
        });
    }
    Ok(())
}

fn validate_notification_identity(
    expected: &KernelObjectId,
    requested: &KernelObjectId,
    authority: &NotificationAuthority,
) -> Result<(), NotificationError> {
    if expected.is_empty() || requested.is_empty() || authority.notification_object_id.is_empty() {
        return Err(NotificationError::InvalidNotificationIdentity);
    }
    if expected != requested || authority.notification_object_id != *requested {
        return Err(NotificationError::NotificationAuthorityMismatch {
            authority_notification_object_id: authority.notification_object_id.clone(),
            requested_notification_object_id: requested.clone(),
        });
    }
    Ok(())
}

fn validate_same_ward_or_explicit_authority(
    authority: &NotificationAuthority,
    signaler_ward: WardId,
    receiver_ward: WardId,
) -> Result<(), NotificationError> {
    if signaler_ward == authority.ward && receiver_ward == authority.ward
        || authority.allow_cross_ward_delivery
    {
        return Ok(());
    }
    Err(NotificationError::CrossWardNotificationAuthorityMismatch {
        authority: authority.ward,
        signaler: signaler_ward,
        receiver: receiver_ward,
    })
}

fn notification_capability(
    thread: &ThreadControlBlock,
) -> Result<&FastpathCapability, NotificationError> {
    thread
        .fastpath_caps
        .get(FastpathCapabilitySlot::IpcEndpoint)
        .ok_or_else(|| NotificationError::NotificationCapabilityMissing {
            thread_object_id: thread.thread_object_id.clone(),
            slot: FastpathCapabilitySlot::IpcEndpoint,
        })
}

fn validate_notification_capability(
    thread: &ThreadControlBlock,
    notification_object_id: &KernelObjectId,
    required_rights: CapabilityRights,
    current_epoch: u64,
) -> Result<(), NotificationError> {
    let capability = notification_capability(thread)?;
    if capability.target_object_id != *notification_object_id {
        return Err(NotificationError::NotificationCapabilityMismatch {
            thread_object_id: thread.thread_object_id.clone(),
            notification_object_id: notification_object_id.clone(),
            capability_target_object_id: capability.target_object_id.clone(),
        });
    }
    if !rights_satisfy(capability.rights, required_rights) {
        return Err(NotificationError::NotificationCapabilityInsufficient {
            thread_object_id: thread.thread_object_id.clone(),
            required_rights,
            observed_rights: capability.rights,
        });
    }
    capability.validate_epoch(current_epoch).map_err(|error| {
        NotificationError::NotificationCapabilityInvalid {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::tcb_context_core::ThreadRunState;
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, parse_thread_name, InitialThreadDescriptor,
    };

    #[test]
    fn notification_signal_wakes_waiter_same_ward() {
        let notification = object_id("notification-same");
        let mut object = NotificationObject::<4>::new(notification.clone());
        let mut waiter = thread("waiter", "tcb-notify-waiter");
        let mut signaler = thread("signaler", "tcb-notify-signaler");
        install_notification_cap(
            &mut waiter,
            "waiter-notify-cap",
            &notification,
            CapabilityRights::read_only(),
            0,
            None,
        );
        install_notification_cap(
            &mut signaler,
            "signaler-notify-cap",
            &notification,
            CapabilityRights::read_write(),
            0,
            None,
        );

        assert!(matches!(
            object.receive_or_wait(
                &mut waiter,
                &receive_request(notification.clone(), WardId(7), 0)
            ),
            Ok(NotificationReceiveOutcome::WaitQueued(_))
        ));
        let delivery = match object.signal(
            &signaler,
            &signal_request(notification.clone(), WardId(7), false, 0),
        ) {
            Ok(Some(delivery)) => delivery,
            other => panic!("signal should wake queued waiter: {other:?}"),
        };

        assert_eq!(delivery.waiter_thread_id, object_id("tcb-notify-waiter"));
        assert_eq!(object.wait_queue_len(), 0);
    }

    #[test]
    fn notification_receive_consumes_pending_signal() {
        let notification = object_id("notification-pending");
        let mut object = NotificationObject::<4>::new(notification.clone());
        let mut receiver = thread("receiver", "tcb-notify-receiver");
        let signaler = thread("signaler", "tcb-notify-signal-pending");
        install_notification_cap(
            &mut receiver,
            "receiver-notify-cap",
            &notification,
            CapabilityRights::read_only(),
            0,
            None,
        );
        let mut signaler = signaler;
        install_notification_cap(
            &mut signaler,
            "signaler-notify-cap",
            &notification,
            CapabilityRights::read_write(),
            0,
            None,
        );

        assert_eq!(
            object.signal(
                &signaler,
                &signal_request(notification.clone(), WardId(7), false, 0)
            ),
            Ok(None)
        );
        assert!(object.pending_signal());
        assert!(matches!(
            object.receive_or_wait(&mut receiver, &receive_request(notification, WardId(7), 0)),
            Ok(NotificationReceiveOutcome::SignalConsumed { .. })
        ));
        assert!(!object.pending_signal());
    }

    #[test]
    fn notification_wait_queue_capacity_is_bounded() {
        let notification = object_id("notification-bounded");
        let mut object = NotificationObject::<1>::new(notification.clone());
        let mut first = thread("first", "tcb-notify-first");
        let mut second = thread("second", "tcb-notify-second");
        install_notification_cap(
            &mut first,
            "first-notify-cap",
            &notification,
            CapabilityRights::read_only(),
            0,
            None,
        );
        install_notification_cap(
            &mut second,
            "second-notify-cap",
            &notification,
            CapabilityRights::read_only(),
            0,
            None,
        );

        assert!(object
            .receive_or_wait(
                &mut first,
                &receive_request(notification.clone(), WardId(7), 0)
            )
            .is_ok());
        assert_eq!(
            object.receive_or_wait(&mut second, &receive_request(notification, WardId(7), 0)),
            Err(NotificationError::NotificationWaitQueueFull { capacity: 1 })
        );
    }

    #[test]
    fn notification_cross_ward_delivery_rejected_without_authority() {
        let notification = object_id("notification-cross");
        let mut object = NotificationObject::<4>::new(notification.clone());
        let mut waiter = thread("waiter", "tcb-notify-cross-waiter");
        let mut signaler = thread("signaler", "tcb-notify-cross-signaler");
        install_notification_cap(
            &mut waiter,
            "waiter-cross-cap",
            &notification,
            CapabilityRights::read_only(),
            0,
            None,
        );
        install_notification_cap(
            &mut signaler,
            "signaler-cross-cap",
            &notification,
            CapabilityRights::read_write(),
            0,
            None,
        );

        assert!(object
            .receive_or_wait(
                &mut waiter,
                &receive_request(notification.clone(), WardId(7), 0)
            )
            .is_ok());
        assert!(matches!(
            object.signal(
                &signaler,
                &signal_request(notification, WardId(8), false, 0)
            ),
            Err(NotificationError::CrossWardNotificationAuthorityMismatch { .. })
        ));
    }

    #[test]
    fn notification_revoked_stale_capability_rejected() {
        let notification = object_id("notification-revoked");
        let mut object = NotificationObject::<4>::new(notification.clone());
        let mut receiver = thread("receiver", "tcb-notify-revoked");
        install_notification_cap(
            &mut receiver,
            "receiver-stale-cap",
            &notification,
            CapabilityRights::read_only(),
            0,
            None,
        );

        assert!(matches!(
            object.receive_or_wait(
                &mut receiver,
                &receive_request(notification.clone(), WardId(7), 1)
            ),
            Err(NotificationError::NotificationCapabilityInvalid {
                error: CapabilityValidationError::CapabilityExpired { .. },
                ..
            })
        ));

        install_notification_cap(
            &mut receiver,
            "receiver-revoked-cap",
            &notification,
            CapabilityRights::read_only(),
            1,
            Some(1),
        );
        assert!(matches!(
            object.receive_or_wait(&mut receiver, &receive_request(notification, WardId(7), 1)),
            Err(NotificationError::NotificationCapabilityInvalid {
                error: CapabilityValidationError::CapabilityRevoked { .. },
                ..
            })
        ));
    }

    #[test]
    fn notification_revocation_cancels_matching_waiter() {
        let notification = object_id("notification-cancel");
        let mut object = NotificationObject::<4>::new(notification.clone());
        let mut waiter = thread("waiter", "tcb-notify-cancel");
        install_notification_cap(
            &mut waiter,
            "waiter-cancel-cap",
            &notification,
            CapabilityRights::read_only(),
            0,
            None,
        );
        assert!(object
            .receive_or_wait(
                &mut waiter,
                &receive_request(notification.clone(), WardId(7), 0)
            )
            .is_ok());

        let revoked = FastpathCapability {
            capability_id: capability_id("waiter-cancel-cap"),
            target_object_id: notification.clone(),
            rights: CapabilityRights::read_only(),
            issued_epoch: 0,
            revoked_at_epoch: Some(0),
        };
        assert_eq!(
            object.cancel_waiters_for_revoked_capability(&revoked, 0),
            Ok(NotificationCancellation {
                notification_object_id: notification,
                revoked_capability_id: capability_id("waiter-cancel-cap"),
                cancelled_waiter_count: 1,
            })
        );
        assert_eq!(object.wait_queue_len(), 0);
    }

    fn receive_request(
        notification_object_id: KernelObjectId,
        receiver_ward: WardId,
        current_epoch: u64,
    ) -> NotificationReceiveRequest {
        NotificationReceiveRequest {
            authority: NotificationAuthority {
                ward: receiver_ward,
                notification_object_id: notification_object_id.clone(),
                allow_cross_ward_delivery: false,
            },
            notification_object_id,
            receiver_ward,
            current_epoch,
        }
    }

    fn signal_request(
        notification_object_id: KernelObjectId,
        signaler_ward: WardId,
        allow_cross_ward_delivery: bool,
        current_epoch: u64,
    ) -> NotificationSignalRequest {
        NotificationSignalRequest {
            authority: NotificationAuthority {
                ward: WardId(7),
                notification_object_id: notification_object_id.clone(),
                allow_cross_ward_delivery,
            },
            notification_object_id,
            signaler_ward,
            current_epoch,
        }
    }

    fn thread(name: &str, thread_object_id: &str) -> ThreadControlBlock {
        let mut thread = match ThreadControlBlock::new(
            &InitialThreadDescriptor {
                thread_object_id: object_id(thread_object_id),
                thread_name: thread_name(name),
                entry_point: 0x1000,
                stack_pointer: 0x8000,
                priority: 7,
                cspace_object_id: object_id("root-cspace"),
            },
            4,
        ) {
            Ok(thread) => thread,
            Err(error) => panic!("thread should initialize: {error:?}"),
        };
        if thread.execution.state == ThreadRunState::Inactive {
            thread.mark_ready();
        }
        thread
    }

    fn install_notification_cap(
        thread: &mut ThreadControlBlock,
        capability: &str,
        notification_object_id: &KernelObjectId,
        rights: CapabilityRights,
        issued_epoch: u64,
        revoked_at_epoch: Option<u64>,
    ) {
        thread.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id(capability),
                target_object_id: notification_object_id.clone(),
                rights,
                issued_epoch,
                revoked_at_epoch,
            },
        );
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
