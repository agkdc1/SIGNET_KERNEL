#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use core::cmp::min;
use core::convert::TryFrom;

use crate::mem::tcb_context_core::{FastpathCapabilitySlot, ThreadControlBlock, ThreadRunState};
use crate::microkernel_contracts::scheduler_fallback::FallbackScheduleDecision;
use crate::microkernel_contracts::scheduler_transfer::{
    BootRunnableThread, BootScheduleClaim, DirectTransferEligibility,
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
    EndpointCapabilityMissing {
        thread_object_id: KernelObjectId,
    },
    EndpointCapabilityInvalid {
        thread_object_id: KernelObjectId,
        error: CapabilityValidationError,
    },
    Scheduler(SchedulerError),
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
        schedule_boot_thread,
    };
    use crate::mem::tcb_context_core::{
        FastpathCapability, FastpathCapabilitySlot, ThreadControlBlock,
    };
    use crate::microkernel_contracts::scheduler_fallback::FallbackScheduleReason;
    use crate::microkernel_contracts::scheduler_transfer::RunnableThreadState;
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
}
