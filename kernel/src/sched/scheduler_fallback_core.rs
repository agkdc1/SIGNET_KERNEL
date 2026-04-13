#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use crate::mem::tcb_context_core::{ThreadControlBlock, ThreadRunState};
use crate::microkernel_contracts::scheduler_fallback::{
    FallbackScheduleDecision, FallbackScheduleReason,
};
use crate::microkernel_contracts::scheduler_smp_baseline::{
    build_scheduler_smp_transition, idle_state_for_runnable_depth, kgl_wait_spin_snapshot,
    validate_scheduler_entry_claim, SchedulerIdleState, SchedulerSmpEntryClaim, SchedulerSmpError,
    SchedulerSmpPhase, SchedulerSmpRunqueueSnapshot, SchedulerSmpTransition,
};
use crate::microkernel_contracts::KernelObjectId;
use heapless::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunnableQueueEntry {
    thread_object_id: KernelObjectId,
    effective_priority: u8,
    sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnableQueue<const CAPACITY: usize> {
    entries: Vec<RunnableQueueEntry, CAPACITY>,
    next_sequence: u64,
}

impl<const CAPACITY: usize> Default for RunnableQueue<CAPACITY> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            next_sequence: 0,
        }
    }
}

impl<const CAPACITY: usize> RunnableQueue<CAPACITY> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue(&mut self, thread: &ThreadControlBlock) -> Result<(), SchedulerError> {
        ensure_thread_ready(thread)?;
        if self.contains(&thread.thread_object_id) {
            return Err(SchedulerError::ThreadAlreadyQueued {
                thread_object_id: thread.thread_object_id.clone(),
            });
        }

        if self.entries.is_empty() {
            self.next_sequence = 0;
        }

        let entry = RunnableQueueEntry {
            thread_object_id: thread.thread_object_id.clone(),
            effective_priority: thread.scheduling.effective_priority,
            sequence: self.next_sequence,
        };
        self.next_sequence = match self.next_sequence.checked_add(1) {
            Some(next_sequence) => next_sequence,
            None => panic!("runnable queue sequence counter exhausted"),
        };

        let mut insert_index = self.entries.len();
        for (index, queued) in self.entries.iter().enumerate() {
            if entry.effective_priority > queued.effective_priority {
                insert_index = index;
                break;
            }
        }

        self.entries
            .insert(insert_index, entry)
            .map_err(|_| SchedulerError::RunnableQueueFull { capacity: CAPACITY })?;
        Ok(())
    }

    pub fn remove(&mut self, thread_object_id: &KernelObjectId) -> bool {
        match self
            .entries
            .iter()
            .position(|entry| entry.thread_object_id == *thread_object_id)
        {
            Some(index) => {
                let _ = self.entries.remove(index);
                if self.entries.is_empty() {
                    self.next_sequence = 0;
                }
                true
            }
            None => false,
        }
    }

    pub fn pop_highest_priority(&mut self) -> Option<KernelObjectId> {
        if self.entries.is_empty() {
            return None;
        }

        let entry = self.entries.remove(0);
        if self.entries.is_empty() {
            self.next_sequence = 0;
        }
        Some(entry.thread_object_id)
    }

    #[must_use]
    pub fn contains(&self, thread_object_id: &KernelObjectId) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.thread_object_id == *thread_object_id)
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
    pub fn idle_state(&self) -> SchedulerIdleState {
        idle_state_for_runnable_depth(self.entries.len())
    }

    #[cfg(test)]
    fn next_sequence_for_test(&self) -> u64 {
        self.next_sequence
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerFallbackCore<const CAPACITY: usize> {
    runnable_queue: RunnableQueue<CAPACITY>,
    current_thread_id: Option<KernelObjectId>,
    pending_return_thread_id: Option<KernelObjectId>,
}

impl<const CAPACITY: usize> Default for SchedulerFallbackCore<CAPACITY> {
    fn default() -> Self {
        Self {
            runnable_queue: RunnableQueue::new(),
            current_thread_id: None,
            pending_return_thread_id: None,
        }
    }
}

impl<const CAPACITY: usize> SchedulerFallbackCore<CAPACITY> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn runnable_queue(&self) -> &RunnableQueue<CAPACITY> {
        &self.runnable_queue
    }

    #[must_use]
    pub fn current_thread_id(&self) -> Option<&KernelObjectId> {
        self.current_thread_id.as_ref()
    }

    #[must_use]
    pub fn pending_return_thread_id(&self) -> Option<&KernelObjectId> {
        self.pending_return_thread_id.as_ref()
    }

    pub fn enqueue_ready_thread(
        &mut self,
        thread: &ThreadControlBlock,
    ) -> Result<(), SchedulerError> {
        self.runnable_queue.enqueue(thread)
    }

    pub fn schedule_kernel_entry(&mut self) -> FallbackScheduleDecision {
        self.select_next_thread(FallbackScheduleReason::KernelEntry, None)
    }

    pub fn schedule_kernel_entry_under_kgl(
        &mut self,
        claim: SchedulerSmpEntryClaim,
    ) -> Result<SchedulerSmpScheduleDecision, SchedulerError> {
        validate_scheduler_entry_claim(claim).map_err(SchedulerError::SmpBaseline)?;
        let runnable_depth_before = self.runnable_queue.len();
        let fallback = self.schedule_kernel_entry();
        let phase = if fallback.next_thread_id.is_some() {
            SchedulerSmpPhase::ReturnToThread
        } else {
            SchedulerSmpPhase::HartIdle
        };
        let transition = build_scheduler_smp_transition(
            claim,
            phase,
            runnable_depth_before,
            fallback.runnable_queue_depth,
            self.runnable_queue.idle_state(),
        )
        .map_err(SchedulerError::SmpBaseline)?;

        Ok(SchedulerSmpScheduleDecision {
            fallback,
            transition,
        })
    }

    pub fn schedule_boot_thread(
        &mut self,
        thread: &ThreadControlBlock,
    ) -> Result<FallbackScheduleDecision, SchedulerError> {
        if self.current_thread_id.is_some() || self.pending_return_thread_id.is_some() {
            return Err(SchedulerError::KernelEntryAlreadyArmed);
        }

        self.runnable_queue.enqueue(thread)?;
        Ok(self.schedule_kernel_entry())
    }

    pub fn schedule_boot_thread_under_kgl(
        &mut self,
        claim: SchedulerSmpEntryClaim,
        thread: &ThreadControlBlock,
    ) -> Result<SchedulerSmpScheduleDecision, SchedulerError> {
        validate_scheduler_entry_claim(claim).map_err(SchedulerError::SmpBaseline)?;
        if self.current_thread_id.is_some() || self.pending_return_thread_id.is_some() {
            return Err(SchedulerError::KernelEntryAlreadyArmed);
        }

        let runnable_depth_before = self.runnable_queue.len();
        self.runnable_queue.enqueue(thread)?;
        let fallback = self.schedule_kernel_entry();
        let transition = build_scheduler_smp_transition(
            claim,
            SchedulerSmpPhase::ReturnToThread,
            runnable_depth_before,
            fallback.runnable_queue_depth,
            self.runnable_queue.idle_state(),
        )
        .map_err(SchedulerError::SmpBaseline)?;

        Ok(SchedulerSmpScheduleDecision {
            fallback,
            transition,
        })
    }

    #[must_use]
    pub fn kgl_wait_spin_snapshot(
        &self,
        hart_id: usize,
        lock_snapshot: crate::microkernel_contracts::kernel_global_lock::KernelGlobalLockSnapshot,
    ) -> Option<SchedulerSmpRunqueueSnapshot> {
        kgl_wait_spin_snapshot(hart_id, lock_snapshot).ok()
    }

    pub fn on_timeslice_expired(
        &mut self,
        current: &mut ThreadControlBlock,
    ) -> Result<FallbackScheduleDecision, SchedulerError> {
        self.retire_current(current)?;
        make_thread_ready(current);
        self.runnable_queue.enqueue(current)?;
        Ok(self.select_next_thread(
            FallbackScheduleReason::TimesliceExpired,
            Some(current.thread_object_id.clone()),
        ))
    }

    pub fn on_current_blocked(
        &mut self,
        current: &ThreadControlBlock,
    ) -> Result<FallbackScheduleDecision, SchedulerError> {
        ensure_thread_blocked(current)?;
        self.retire_current_id(&current.thread_object_id)?;
        Ok(self.select_next_thread(
            FallbackScheduleReason::CurrentThreadBlocked,
            Some(current.thread_object_id.clone()),
        ))
    }

    pub fn on_thread_readied(
        &mut self,
        thread: &mut ThreadControlBlock,
        current: Option<&mut ThreadControlBlock>,
    ) -> Result<Option<FallbackScheduleDecision>, SchedulerError> {
        make_thread_ready(thread);
        self.runnable_queue.enqueue(thread)?;

        match current {
            Some(current_thread)
                if current_thread.execution.state == ThreadRunState::Running
                    && current_thread.scheduling.effective_priority
                        >= thread.scheduling.effective_priority =>
            {
                Ok(None)
            }
            Some(current_thread) => {
                self.retire_current(current_thread)?;
                current_thread.mark_ready();
                make_thread_ready(current_thread);
                self.runnable_queue.enqueue(current_thread)?;
                Ok(Some(self.select_next_thread(
                    FallbackScheduleReason::ThreadReadied,
                    Some(current_thread.thread_object_id.clone()),
                )))
            }
            None => Ok(Some(
                self.select_next_thread(FallbackScheduleReason::ThreadReadied, None),
            )),
        }
    }

    pub fn activate_return_thread(
        &mut self,
        thread: &mut ThreadControlBlock,
    ) -> Result<(), SchedulerError> {
        let expected_thread_id = match &self.pending_return_thread_id {
            Some(thread_object_id) => thread_object_id,
            None => return Err(SchedulerError::NoPendingReturnThread),
        };

        if *expected_thread_id != thread.thread_object_id {
            return Err(SchedulerError::UnexpectedReturnThread {
                expected_thread_id: expected_thread_id.clone(),
                observed_thread_id: thread.thread_object_id.clone(),
            });
        }

        self.runnable_queue.remove(&thread.thread_object_id);
        thread.set_running();
        self.current_thread_id = Some(thread.thread_object_id.clone());
        self.pending_return_thread_id = None;
        Ok(())
    }

    fn retire_current(&mut self, current: &ThreadControlBlock) -> Result<(), SchedulerError> {
        self.retire_current_id(&current.thread_object_id)
    }

    fn retire_current_id(
        &mut self,
        current_thread_id: &KernelObjectId,
    ) -> Result<(), SchedulerError> {
        match &self.current_thread_id {
            Some(active_thread_id) if *active_thread_id == *current_thread_id => {
                self.current_thread_id = None;
                Ok(())
            }
            Some(active_thread_id) => Err(SchedulerError::CurrentThreadMismatch {
                expected_thread_id: active_thread_id.clone(),
                observed_thread_id: current_thread_id.clone(),
            }),
            None => Err(SchedulerError::NoRunningThread),
        }
    }

    fn select_next_thread(
        &mut self,
        reason: FallbackScheduleReason,
        previous_thread_id: Option<KernelObjectId>,
    ) -> FallbackScheduleDecision {
        let next_thread_id = self.runnable_queue.pop_highest_priority();
        self.pending_return_thread_id = next_thread_id.clone();
        FallbackScheduleDecision {
            reason,
            previous_thread_id,
            next_thread_id,
            runnable_queue_depth: self.runnable_queue.len(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulerError {
    RunnableQueueFull {
        capacity: usize,
    },
    ThreadAlreadyQueued {
        thread_object_id: KernelObjectId,
    },
    ThreadNotReady {
        thread_object_id: KernelObjectId,
        observed_state: ThreadRunState,
    },
    ThreadNotBlocked {
        thread_object_id: KernelObjectId,
        observed_state: ThreadRunState,
    },
    CurrentThreadMismatch {
        expected_thread_id: KernelObjectId,
        observed_thread_id: KernelObjectId,
    },
    NoRunningThread,
    NoPendingReturnThread,
    KernelEntryAlreadyArmed,
    UnexpectedReturnThread {
        expected_thread_id: KernelObjectId,
        observed_thread_id: KernelObjectId,
    },
    SmpBaseline(SchedulerSmpError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerSmpScheduleDecision {
    pub fallback: FallbackScheduleDecision,
    pub transition: SchedulerSmpTransition,
}

fn ensure_thread_ready(thread: &ThreadControlBlock) -> Result<(), SchedulerError> {
    if thread.execution.state != ThreadRunState::Ready {
        return Err(SchedulerError::ThreadNotReady {
            thread_object_id: thread.thread_object_id.clone(),
            observed_state: thread.execution.state,
        });
    }

    Ok(())
}

fn ensure_thread_blocked(thread: &ThreadControlBlock) -> Result<(), SchedulerError> {
    match thread.execution.state {
        ThreadRunState::BlockedOnSend | ThreadRunState::BlockedOnReceive => Ok(()),
        observed_state => Err(SchedulerError::ThreadNotBlocked {
            thread_object_id: thread.thread_object_id.clone(),
            observed_state,
        }),
    }
}

fn make_thread_ready(thread: &mut ThreadControlBlock) {
    if thread.execution.state != ThreadRunState::Ready {
        thread.mark_ready();
    }

    if thread.scheduling.remaining_ticks == 0 {
        thread.replenish_timeslice();
    }
}

#[cfg(test)]
mod tests {
    use super::{RunnableQueue, RunnableQueueEntry, SchedulerError, SchedulerFallbackCore};
    use crate::mem::tcb_context_core::ThreadControlBlock;
    use crate::microkernel_contracts::kernel_global_lock::{
        KernelGlobalLockInterruptState, KernelGlobalLockSnapshot, KernelGlobalLockTicket,
        KERNEL_GLOBAL_LOCK_NO_OWNER,
    };
    use crate::microkernel_contracts::scheduler_fallback::FallbackScheduleReason;
    use crate::microkernel_contracts::scheduler_smp_baseline::{
        SchedulerIdleState, SchedulerSmpEntryClaim, SchedulerSmpError, SchedulerSmpPhase,
    };
    use crate::microkernel_contracts::{
        parse_kernel_object_id, parse_thread_name, InitialThreadDescriptor,
    };

    #[test]
    fn runnable_queue_orders_by_priority_then_fifo() {
        let mut queue = RunnableQueue::<4>::new();
        let thread_a = thread("a", "tcb-a", 6, 3);
        let thread_b = thread("b", "tcb-b", 9, 3);
        let thread_c = thread("c", "tcb-c", 9, 3);

        match queue.enqueue(&thread_a) {
            Ok(()) => {}
            Err(error) => panic!("queue should accept first thread: {error:?}"),
        }
        match queue.enqueue(&thread_b) {
            Ok(()) => {}
            Err(error) => panic!("queue should accept higher priority thread: {error:?}"),
        }
        match queue.enqueue(&thread_c) {
            Ok(()) => {}
            Err(error) => panic!("queue should accept fifo peer thread: {error:?}"),
        }

        assert_eq!(
            queue.pop_highest_priority(),
            Some(kernel_object_id("tcb-b"))
        );
        assert_eq!(
            queue.pop_highest_priority(),
            Some(kernel_object_id("tcb-c"))
        );
        assert_eq!(
            queue.pop_highest_priority(),
            Some(kernel_object_id("tcb-a"))
        );
    }

    #[test]
    fn runnable_queue_resets_sequence_after_drain() {
        let mut queue = RunnableQueue::<2>::new();
        let thread_a = thread("a", "tcb-seq-a", 4, 3);

        match queue.enqueue(&thread_a) {
            Ok(()) => {}
            Err(error) => panic!("queue should accept first thread: {error:?}"),
        }
        assert_eq!(queue.next_sequence_for_test(), 1);

        assert_eq!(
            queue.pop_highest_priority(),
            Some(kernel_object_id("tcb-seq-a"))
        );
        assert_eq!(queue.next_sequence_for_test(), 0);

        match queue.enqueue(&thread_a) {
            Ok(()) => {}
            Err(error) => panic!("queue should accept re-enqueued thread: {error:?}"),
        }
        assert_eq!(queue.next_sequence_for_test(), 1);
    }

    #[test]
    #[should_panic(expected = "runnable queue sequence counter exhausted")]
    fn runnable_queue_sequence_overflow_is_fail_stop() {
        let mut queue = RunnableQueue::<2>::new();
        match queue.entries.push(RunnableQueueEntry {
            thread_object_id: kernel_object_id("tcb-seq-seed"),
            effective_priority: 1,
            sequence: 0,
        }) {
            Ok(()) => {}
            Err(entry) => panic!("test queue should accept seed entry: {entry:?}"),
        }
        queue.next_sequence = u64::MAX;

        let thread_b = thread("b", "tcb-seq-overflow", 2, 3);
        let _ = queue.enqueue(&thread_b);
    }

    #[test]
    fn timeslice_expiry_replenishes_and_requeues_current_thread() {
        let mut scheduler = SchedulerFallbackCore::<4>::new();
        let mut current = thread("current", "tcb-current", 6, 2);
        let ready = thread("ready", "tcb-ready", 8, 4);
        match scheduler.enqueue_ready_thread(&ready) {
            Ok(()) => {}
            Err(error) => panic!("ready thread should enqueue: {error:?}"),
        }
        current.set_running();
        match scheduler.activate_return_thread_from_test(&mut current) {
            Ok(()) => {}
            Err(error) => panic!("current activation should succeed: {error:?}"),
        }
        let _ = current.consume_scheduler_tick();
        let _ = current.consume_scheduler_tick();

        let decision = match scheduler.on_timeslice_expired(&mut current) {
            Ok(decision) => decision,
            Err(error) => panic!("timeslice fallback should schedule: {error:?}"),
        };

        assert_eq!(decision.reason, FallbackScheduleReason::TimesliceExpired);
        assert_eq!(
            decision.previous_thread_id,
            Some(kernel_object_id("tcb-current"))
        );
        assert_eq!(decision.next_thread_id, Some(kernel_object_id("tcb-ready")));
        assert_eq!(
            current.scheduling.remaining_ticks,
            current.scheduling.budget_ticks
        );
        assert!(scheduler
            .runnable_queue()
            .contains(&kernel_object_id("tcb-current")));
    }

    #[test]
    fn blocked_current_is_removed_from_return_path() {
        let mut scheduler = SchedulerFallbackCore::<4>::new();
        let mut current = thread("sender", "tcb-sender", 7, 4);
        let ready = thread("other", "tcb-other", 5, 4);
        match scheduler.enqueue_ready_thread(&ready) {
            Ok(()) => {}
            Err(error) => panic!("ready thread should enqueue: {error:?}"),
        }
        current.set_running();
        match scheduler.activate_return_thread_from_test(&mut current) {
            Ok(()) => {}
            Err(error) => panic!("current activation should succeed: {error:?}"),
        }
        current.wait_on_receive(&kernel_object_id("endpoint-1"));

        let decision = match scheduler.on_current_blocked(&current) {
            Ok(decision) => decision,
            Err(error) => panic!("blocked current should force reschedule: {error:?}"),
        };

        assert_eq!(
            decision.reason,
            FallbackScheduleReason::CurrentThreadBlocked
        );
        assert_eq!(decision.next_thread_id, Some(kernel_object_id("tcb-other")));
        assert!(!scheduler
            .runnable_queue()
            .contains(&kernel_object_id("tcb-sender")));
    }

    #[test]
    fn waking_higher_priority_thread_preempts_current() {
        let mut scheduler = SchedulerFallbackCore::<4>::new();
        let mut current = thread("current", "tcb-current-2", 4, 4);
        let mut awakened = thread("awakened", "tcb-awakened", 10, 4);

        current.set_running();
        match scheduler.activate_return_thread_from_test(&mut current) {
            Ok(()) => {}
            Err(error) => panic!("current activation should succeed: {error:?}"),
        }
        awakened.wait_on_receive(&kernel_object_id("endpoint-2"));

        let decision = match scheduler.on_thread_readied(&mut awakened, Some(&mut current)) {
            Ok(Some(decision)) => decision,
            Ok(None) => panic!("awakened thread should preempt current"),
            Err(error) => panic!("wake handling should succeed: {error:?}"),
        };

        assert_eq!(decision.reason, FallbackScheduleReason::ThreadReadied);
        assert_eq!(
            decision.previous_thread_id,
            Some(kernel_object_id("tcb-current-2"))
        );
        assert_eq!(
            decision.next_thread_id,
            Some(kernel_object_id("tcb-awakened"))
        );
        assert!(scheduler
            .runnable_queue()
            .contains(&kernel_object_id("tcb-current-2")));

        match scheduler.activate_return_thread(&mut awakened) {
            Ok(()) => {}
            Err(error) => panic!("awakened thread should activate: {error:?}"),
        }
        assert_eq!(
            scheduler.current_thread_id(),
            Some(&kernel_object_id("tcb-awakened"))
        );
    }

    #[test]
    fn activation_rejects_unexpected_thread_identity() {
        let mut scheduler = SchedulerFallbackCore::<4>::new();
        let ready = thread("ready", "tcb-ready-2", 3, 4);
        let mut wrong = thread("wrong", "tcb-wrong", 3, 4);

        match scheduler.enqueue_ready_thread(&ready) {
            Ok(()) => {}
            Err(error) => panic!("ready thread should enqueue: {error:?}"),
        }
        let _ = scheduler.schedule_kernel_entry();

        let error = match scheduler.activate_return_thread(&mut wrong) {
            Ok(()) => panic!("activation should reject the wrong thread"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            SchedulerError::UnexpectedReturnThread {
                expected_thread_id: kernel_object_id("tcb-ready-2"),
                observed_thread_id: kernel_object_id("tcb-wrong"),
            }
        );
    }

    #[test]
    fn lower_priority_wakeup_keeps_current_running() {
        let mut scheduler = SchedulerFallbackCore::<4>::new();
        let mut current = thread("current", "tcb-current-3", 9, 4);
        let mut awakened = thread("awakened", "tcb-awakened-2", 3, 4);

        current.set_running();
        match scheduler.activate_return_thread_from_test(&mut current) {
            Ok(()) => {}
            Err(error) => panic!("current activation should succeed: {error:?}"),
        }
        awakened.wait_on_receive(&kernel_object_id("endpoint-3"));

        let decision = match scheduler.on_thread_readied(&mut awakened, Some(&mut current)) {
            Ok(decision) => decision,
            Err(error) => panic!("wake handling should succeed: {error:?}"),
        };

        assert!(decision.is_none());
        assert_eq!(
            scheduler.current_thread_id(),
            Some(&kernel_object_id("tcb-current-3"))
        );
        assert!(scheduler
            .runnable_queue()
            .contains(&kernel_object_id("tcb-awakened-2")));
    }

    #[test]
    fn boot_thread_scheduling_arms_first_kernel_entry() {
        let ready = thread("ready", "tcb-kernel-entry", 3, 4);
        let mut scheduler = SchedulerFallbackCore::<2>::new();

        let decision = match scheduler.schedule_boot_thread(&ready) {
            Ok(decision) => decision,
            Err(error) => panic!("boot thread should schedule: {error:?}"),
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
    fn smp_kernel_entry_requires_current_hart_to_hold_kgl() {
        let mut scheduler = SchedulerFallbackCore::<2>::new();

        assert_eq!(
            scheduler.schedule_kernel_entry_under_kgl(kgl_claim(
                1,
                1,
                1,
                KERNEL_GLOBAL_LOCK_NO_OWNER
            )),
            Err(SchedulerError::SmpBaseline(SchedulerSmpError::KglNotHeld {
                hart_id: 1,
                observed_owner: KERNEL_GLOBAL_LOCK_NO_OWNER,
            }))
        );
    }

    #[test]
    fn smp_empty_runqueue_reports_explicit_hart_idle() {
        let mut scheduler = SchedulerFallbackCore::<2>::new();
        let decision = scheduler
            .schedule_kernel_entry_under_kgl(kgl_claim(0, 0, 0, 0))
            .expect("held KGL should admit scheduler entry");

        assert_eq!(decision.fallback.next_thread_id, None);
        assert_eq!(decision.transition.phase, SchedulerSmpPhase::HartIdle);
        assert_eq!(decision.transition.idle_state, SchedulerIdleState::HartIdle);
        assert_eq!(decision.transition.runnable_depth_after, 0);
    }

    impl<const CAPACITY: usize> SchedulerFallbackCore<CAPACITY> {
        fn activate_return_thread_from_test(
            &mut self,
            thread: &mut ThreadControlBlock,
        ) -> Result<(), SchedulerError> {
            self.pending_return_thread_id = Some(thread.thread_object_id.clone());
            self.activate_return_thread(thread)
        }
    }

    fn kgl_claim(
        hart_id: usize,
        ticket: usize,
        serving_ticket: usize,
        owner_hart: usize,
    ) -> SchedulerSmpEntryClaim {
        SchedulerSmpEntryClaim {
            hart_id,
            lock_ticket: KernelGlobalLockTicket {
                hart_id,
                ticket,
                acquired_with_interrupts: KernelGlobalLockInterruptState::Disabled,
            },
            lock_snapshot: KernelGlobalLockSnapshot {
                next_ticket: ticket + 1,
                serving_ticket,
                owner_hart,
            },
        }
    }

    fn thread(
        name: &str,
        thread_object_id: &str,
        priority: u8,
        timeslice_ticks: u16,
    ) -> ThreadControlBlock {
        let descriptor = InitialThreadDescriptor {
            thread_object_id: kernel_object_id(thread_object_id),
            thread_name: thread_name(name),
            entry_point: 0x1000,
            stack_pointer: 0x8000,
            priority,
            cspace_object_id: kernel_object_id("cspace-root"),
        };
        match ThreadControlBlock::new(&descriptor, timeslice_ticks) {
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

    fn thread_name(value: &str) -> crate::microkernel_contracts::ThreadName {
        match parse_thread_name(value) {
            Ok(value) => value,
            Err(error) => panic!("thread name should parse: {error:?}"),
        }
    }
}
