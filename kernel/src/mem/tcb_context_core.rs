#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use core::array;
use core::convert::TryFrom;

use crate::microkernel_contracts::scheduler_transfer::RunnableThreadState;
use crate::microkernel_contracts::trap::{MachineTrapFrame, MachineTrapSnapshot};
use crate::microkernel_contracts::{
    CapabilityId, CapabilityRights, CapabilityValidationError, InitialThreadDescriptor,
    KernelObjectId, ThreadName,
};

// fastpath_assumption: l5.fixed-slot-count
pub const FASTPATH_CAPABILITY_SLOT_COUNT: usize = 4;
pub const MAX_THREAD_PRIORITY: u8 = 63;
pub const MAX_TIMESLICE_TICKS: u16 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FastpathCapabilitySlot {
    CSpaceRoot = 0,
    VSpaceRoot = 1,
    IpcEndpoint = 2,
    Reply = 3,
}

impl FastpathCapabilitySlot {
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastpathCapability {
    pub capability_id: CapabilityId,
    pub target_object_id: KernelObjectId,
    pub rights: CapabilityRights,
    pub issued_epoch: u64,
    pub revoked_at_epoch: Option<u64>,
}

impl FastpathCapability {
    pub fn validate_epoch(&self, current_epoch: u64) -> Result<(), CapabilityValidationError> {
        if let Some(revoked_at_epoch) = self.revoked_at_epoch {
            return Err(CapabilityValidationError::CapabilityRevoked {
                capability_id: self.capability_id.clone(),
                revoked_at_epoch,
            });
        }

        if self.issued_epoch != current_epoch {
            return Err(CapabilityValidationError::CapabilityExpired {
                capability_id: self.capability_id.clone(),
                capability_epoch: self.issued_epoch,
                current_epoch,
            });
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastpathCapabilitySlots {
    slots: [Option<FastpathCapability>; FASTPATH_CAPABILITY_SLOT_COUNT],
}

impl Default for FastpathCapabilitySlots {
    fn default() -> Self {
        Self {
            slots: array::from_fn(|_| None),
        }
    }
}

impl FastpathCapabilitySlots {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn install(&mut self, slot: FastpathCapabilitySlot, capability: FastpathCapability) {
        self.slots[slot.index()] = Some(capability);
    }

    #[must_use]
    pub fn get(&self, slot: FastpathCapabilitySlot) -> Option<&FastpathCapability> {
        self.slots[slot.index()].as_ref()
    }

    pub fn clear(&mut self, slot: FastpathCapabilitySlot) {
        self.slots[slot.index()] = None;
    }

    #[must_use]
    pub fn all(&self) -> &[Option<FastpathCapability>; FASTPATH_CAPABILITY_SLOT_COUNT] {
        &self.slots
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadRunState {
    Ready,
    Running,
    BlockedOnSend,
    BlockedOnReceive,
    Inactive,
    Faulted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcPhase {
    Send,
    Receive,
    Reply,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcTransfer {
    pub endpoint_object_id: KernelObjectId,
    pub partner_thread_id: Option<KernelObjectId>,
    pub phase: IpcPhase,
    pub donated_ticks: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedArchitecturalState {
    pub trap_frame: MachineTrapFrame,
    pub last_trap_snapshot: Option<MachineTrapSnapshot>,
    pub trap_entries: u64,
}

impl SavedArchitecturalState {
    #[must_use]
    pub fn new(entry_point: usize, stack_pointer: usize) -> Self {
        let trap_frame = MachineTrapFrame {
            sp: stack_pointer,
            mepc: entry_point,
            ..MachineTrapFrame::default()
        };
        Self {
            trap_frame,
            last_trap_snapshot: None,
            trap_entries: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulingContext {
    pub base_priority: u8,
    pub effective_priority: u8,
    pub budget_ticks: u16,
    pub remaining_ticks: u16,
    pub context_switches: u64,
}

impl SchedulingContext {
    #[must_use]
    pub fn new(priority: u8, budget_ticks: u16) -> Self {
        Self {
            base_priority: priority,
            effective_priority: priority,
            budget_ticks,
            remaining_ticks: budget_ticks,
            context_switches: 0,
        }
    }

    pub fn replenish_budget(&mut self) {
        self.remaining_ticks = self.budget_ticks;
    }

    pub fn donate_budget(&mut self, donated_ticks: u16) {
        let replenished = self.remaining_ticks.saturating_add(donated_ticks);
        self.remaining_ticks = replenished.min(self.budget_ticks);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionMetadata {
    pub state: ThreadRunState,
    pub bound_cspace_object_id: KernelObjectId,
    pub active_ipc: Option<IpcTransfer>,
    pub resume_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerAction {
    ContinueCurrent,
    UseFallbackScheduler,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(C)]
pub struct ThreadControlBlock {
    pub thread_object_id: KernelObjectId,
    pub thread_name: ThreadName,
    pub arch: SavedArchitecturalState,
    pub execution: ExecutionMetadata,
    pub scheduling: SchedulingContext,
    pub fastpath_caps: FastpathCapabilitySlots,
}

impl ThreadControlBlock {
    pub fn new(
        descriptor: &InitialThreadDescriptor,
        timeslice_ticks: u16,
    ) -> Result<Self, TcbError> {
        if descriptor.priority > MAX_THREAD_PRIORITY {
            return Err(TcbError::InvalidPriority {
                priority: descriptor.priority,
                max_priority: MAX_THREAD_PRIORITY,
            });
        }
        if timeslice_ticks == 0 || timeslice_ticks > MAX_TIMESLICE_TICKS {
            return Err(TcbError::InvalidTimeslice {
                requested_ticks: timeslice_ticks,
                max_ticks: MAX_TIMESLICE_TICKS,
            });
        }

        let entry_point =
            usize::try_from(descriptor.entry_point).map_err(|_| TcbError::AddressOutOfRange {
                field: AddressField::EntryPoint,
            })?;
        let stack_pointer =
            usize::try_from(descriptor.stack_pointer).map_err(|_| TcbError::AddressOutOfRange {
                field: AddressField::StackPointer,
            })?;

        Ok(Self {
            thread_object_id: descriptor.thread_object_id.clone(),
            thread_name: descriptor.thread_name.clone(),
            arch: SavedArchitecturalState::new(entry_point, stack_pointer),
            execution: ExecutionMetadata {
                state: ThreadRunState::Ready,
                bound_cspace_object_id: descriptor.cspace_object_id.clone(),
                active_ipc: None,
                resume_count: 0,
            },
            scheduling: SchedulingContext::new(descriptor.priority, timeslice_ticks),
            fastpath_caps: FastpathCapabilitySlots::new(),
        })
    }

    #[must_use]
    pub fn trap_return_frame(&self) -> &MachineTrapFrame {
        &self.arch.trap_frame
    }

    pub fn save_trap_frame(&mut self, trap_frame: MachineTrapFrame) {
        self.arch.last_trap_snapshot = Some(MachineTrapSnapshot::from(&trap_frame));
        self.arch.trap_frame = trap_frame;
        self.arch.trap_entries = self.arch.trap_entries.saturating_add(1);
    }

    pub fn set_running(&mut self) {
        self.execution.state = ThreadRunState::Running;
        self.execution.resume_count = self.execution.resume_count.saturating_add(1);
        self.scheduling.context_switches = self.scheduling.context_switches.saturating_add(1);
    }

    #[must_use]
    pub fn runnable_state(&self) -> Option<RunnableThreadState> {
        match self.execution.state {
            ThreadRunState::Ready => Some(RunnableThreadState::Ready),
            ThreadRunState::Running => Some(RunnableThreadState::Running),
            ThreadRunState::BlockedOnSend
            | ThreadRunState::BlockedOnReceive
            | ThreadRunState::Inactive
            | ThreadRunState::Faulted => None,
        }
    }

    #[must_use]
    pub fn is_runnable(&self) -> bool {
        self.runnable_state().is_some()
    }

    #[must_use]
    pub fn is_waiting_on_endpoint(&self, endpoint_object_id: &KernelObjectId) -> bool {
        self.execution.state == ThreadRunState::BlockedOnReceive
            && matches!(
                &self.execution.active_ipc,
                Some(active) if active.endpoint_object_id == *endpoint_object_id
            )
    }

    pub fn mark_ready(&mut self) {
        self.execution.state = ThreadRunState::Ready;
        self.execution.active_ipc = None;
    }

    pub fn mark_faulted(&mut self) {
        self.execution.state = ThreadRunState::Faulted;
    }

    pub fn bind_fastpath_capability(
        &mut self,
        slot: FastpathCapabilitySlot,
        capability: FastpathCapability,
    ) {
        self.fastpath_caps.install(slot, capability);
    }

    pub fn wait_on_receive(&mut self, endpoint_object_id: &KernelObjectId) {
        self.execution.state = ThreadRunState::BlockedOnReceive;
        self.execution.active_ipc = Some(IpcTransfer {
            endpoint_object_id: endpoint_object_id.clone(),
            partner_thread_id: None,
            phase: IpcPhase::Receive,
            donated_ticks: 0,
        });
    }

    pub fn prepare_send(
        &mut self,
        endpoint_object_id: &KernelObjectId,
        receiver_thread_id: &KernelObjectId,
        donated_ticks: u16,
    ) -> Result<(), TcbError> {
        if self
            .fastpath_caps
            .get(FastpathCapabilitySlot::IpcEndpoint)
            .is_none()
        {
            return Err(TcbError::MissingFastpathCapability {
                slot: FastpathCapabilitySlot::IpcEndpoint,
            });
        }

        self.execution.state = ThreadRunState::BlockedOnSend;
        self.execution.active_ipc = Some(IpcTransfer {
            endpoint_object_id: endpoint_object_id.clone(),
            partner_thread_id: Some(receiver_thread_id.clone()),
            phase: IpcPhase::Send,
            donated_ticks,
        });
        Ok(())
    }

    pub fn complete_direct_receive(
        &mut self,
        sender_thread_id: &KernelObjectId,
        endpoint_object_id: &KernelObjectId,
        donated_ticks: u16,
    ) -> Result<(), TcbError> {
        match &self.execution.active_ipc {
            Some(active)
                if self.execution.state == ThreadRunState::BlockedOnReceive
                    && active.endpoint_object_id == *endpoint_object_id => {}
            Some(active) => {
                return Err(TcbError::UnexpectedIpcEndpoint {
                    expected: active.endpoint_object_id.clone(),
                    observed: endpoint_object_id.clone(),
                });
            }
            None => return Err(TcbError::ReceiveNotArmed),
        }

        self.execution.state = ThreadRunState::Running;
        self.execution.active_ipc = Some(IpcTransfer {
            endpoint_object_id: endpoint_object_id.clone(),
            partner_thread_id: Some(sender_thread_id.clone()),
            phase: IpcPhase::Receive,
            donated_ticks,
        });
        self.execution.resume_count = self.execution.resume_count.saturating_add(1);
        self.scheduling.context_switches = self.scheduling.context_switches.saturating_add(1);
        self.scheduling.donate_budget(donated_ticks);
        Ok(())
    }

    pub fn install_reply_capability_for(
        &mut self,
        capability_id: CapabilityId,
        sender_thread_id: &KernelObjectId,
        current_epoch: u64,
    ) {
        self.bind_fastpath_capability(
            FastpathCapabilitySlot::Reply,
            FastpathCapability {
                capability_id,
                target_object_id: sender_thread_id.clone(),
                rights: CapabilityRights {
                    read: true,
                    write: true,
                    grant: true,
                    execute: false,
                    manage: false,
                },
                issued_epoch: current_epoch,
                revoked_at_epoch: None,
            },
        );
    }

    pub fn consume_scheduler_tick(&mut self) -> SchedulerAction {
        if self.execution.state != ThreadRunState::Running {
            return SchedulerAction::UseFallbackScheduler;
        }

        if self.scheduling.remaining_ticks > 1 {
            self.scheduling.remaining_ticks -= 1;
            return SchedulerAction::ContinueCurrent;
        }

        self.scheduling.remaining_ticks = 0;
        self.execution.state = ThreadRunState::Ready;
        SchedulerAction::UseFallbackScheduler
    }

    pub fn replenish_timeslice(&mut self) {
        self.scheduling.replenish_budget();
        if self.execution.state == ThreadRunState::Inactive {
            self.execution.state = ThreadRunState::Ready;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressField {
    EntryPoint,
    StackPointer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcbError {
    InvalidPriority {
        priority: u8,
        max_priority: u8,
    },
    InvalidTimeslice {
        requested_ticks: u16,
        max_ticks: u16,
    },
    AddressOutOfRange {
        field: AddressField,
    },
    MissingFastpathCapability {
        slot: FastpathCapabilitySlot,
    },
    ReceiveNotArmed,
    UnexpectedIpcEndpoint {
        expected: KernelObjectId,
        observed: KernelObjectId,
    },
}

#[cfg(test)]
mod tests {
    use super::{
        FastpathCapability, FastpathCapabilitySlot, SchedulerAction, TcbError, ThreadControlBlock,
        ThreadRunState, FASTPATH_CAPABILITY_SLOT_COUNT,
    };
    use crate::microkernel_contracts::scheduler_transfer::RunnableThreadState;
    use crate::microkernel_contracts::trap::MachineTrapFrame;
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityRights,
        InitialThreadDescriptor,
    };

    #[test]
    fn tcb_initializes_trap_return_context() {
        let descriptor = initial_thread("thread-a", "tcb-a", "cspace-a", 0x1000, 0x8000, 10);
        let tcb = match ThreadControlBlock::new(&descriptor, 12) {
            Ok(tcb) => tcb,
            Err(error) => panic!("tcb should initialize: {error:?}"),
        };

        assert_eq!(tcb.thread_object_id, descriptor.thread_object_id);
        assert_eq!(tcb.execution.state, ThreadRunState::Ready);
        assert_eq!(tcb.trap_return_frame().mepc, 0x1000usize);
        assert_eq!(tcb.trap_return_frame().sp, 0x8000usize);
        assert_eq!(
            tcb.fastpath_caps.all().len(),
            FASTPATH_CAPABILITY_SLOT_COUNT
        );
        assert_eq!(tcb.runnable_state(), Some(RunnableThreadState::Ready));
        assert!(tcb.is_runnable());
    }

    #[test]
    fn trap_save_updates_snapshot_and_counter() {
        let descriptor = initial_thread("thread-b", "tcb-b", "cspace-b", 0x2000, 0x9000, 4);
        let mut tcb = match ThreadControlBlock::new(&descriptor, 8) {
            Ok(tcb) => tcb,
            Err(error) => panic!("tcb should initialize: {error:?}"),
        };
        let trap_frame = MachineTrapFrame {
            mepc: 0x2100,
            mtval: 0x44,
            mstatus: 0x88,
            mcause: 11,
            ..MachineTrapFrame::default()
        };

        tcb.save_trap_frame(trap_frame);

        assert_eq!(tcb.arch.trap_entries, 1);
        assert_eq!(tcb.trap_return_frame().mepc, 0x2100usize);
        match tcb.arch.last_trap_snapshot {
            Some(snapshot) => {
                assert_eq!(snapshot.program_counter, 0x2100usize);
                assert_eq!(snapshot.trap_value, 0x44usize);
            }
            None => panic!("trap snapshot should be recorded"),
        }
    }

    #[test]
    fn direct_receive_handoff_records_partner_and_reply_slot() {
        let sender_descriptor = initial_thread("sender", "tcb-s", "cspace-s", 0x3000, 0xa000, 5);
        let receiver_descriptor =
            initial_thread("receiver", "tcb-r", "cspace-r", 0x4000, 0xb000, 5);
        let endpoint_object_id = kernel_object_id("endpoint-1");
        let mut sender = match ThreadControlBlock::new(&sender_descriptor, 6) {
            Ok(tcb) => tcb,
            Err(error) => panic!("sender should initialize: {error:?}"),
        };
        let mut receiver = match ThreadControlBlock::new(&receiver_descriptor, 6) {
            Ok(tcb) => tcb,
            Err(error) => panic!("receiver should initialize: {error:?}"),
        };

        sender.bind_fastpath_capability(
            FastpathCapabilitySlot::IpcEndpoint,
            FastpathCapability {
                capability_id: capability_id("ep-cap"),
                target_object_id: endpoint_object_id.clone(),
                rights: CapabilityRights::read_write(),
                issued_epoch: 0,
                revoked_at_epoch: None,
            },
        );
        receiver.wait_on_receive(&endpoint_object_id);
        match sender.prepare_send(&endpoint_object_id, &receiver.thread_object_id, 3) {
            Ok(()) => {}
            Err(error) => panic!("send should arm: {error:?}"),
        }
        match receiver.complete_direct_receive(&sender.thread_object_id, &endpoint_object_id, 3) {
            Ok(()) => {}
            Err(error) => panic!("receive should complete: {error:?}"),
        }
        receiver.install_reply_capability_for(
            capability_id("reply-cap"),
            &sender.thread_object_id,
            0,
        );

        assert_eq!(receiver.execution.state, ThreadRunState::Running);
        match &receiver.execution.active_ipc {
            Some(ipc) => {
                assert_eq!(ipc.partner_thread_id, Some(sender.thread_object_id.clone()));
                assert_eq!(ipc.donated_ticks, 3);
            }
            None => panic!("receiver should retain active ipc state"),
        }
        assert_eq!(receiver.scheduling.remaining_ticks, 6);
        match receiver.fastpath_caps.get(FastpathCapabilitySlot::Reply) {
            Some(reply) => assert_eq!(reply.target_object_id, sender.thread_object_id),
            None => panic!("reply slot should be populated"),
        }
    }

    #[test]
    fn scheduler_tick_exhaustion_forces_fallback() {
        let descriptor = initial_thread("thread-c", "tcb-c", "cspace-c", 0x5000, 0xc000, 7);
        let mut tcb = match ThreadControlBlock::new(&descriptor, 2) {
            Ok(tcb) => tcb,
            Err(error) => panic!("tcb should initialize: {error:?}"),
        };
        tcb.set_running();

        assert_eq!(
            tcb.consume_scheduler_tick(),
            SchedulerAction::ContinueCurrent
        );
        assert_eq!(tcb.scheduling.remaining_ticks, 1);
        assert_eq!(
            tcb.consume_scheduler_tick(),
            SchedulerAction::UseFallbackScheduler
        );
        assert_eq!(tcb.execution.state, ThreadRunState::Ready);
        assert_eq!(tcb.scheduling.remaining_ticks, 0);

        tcb.replenish_timeslice();
        assert_eq!(tcb.scheduling.remaining_ticks, 2);
    }

    #[test]
    fn waiting_receiver_reports_endpoint_specific_blocked_state() {
        let descriptor = initial_thread("thread-w", "tcb-w", "cspace-w", 0x7000, 0xe000, 4);
        let endpoint_object_id = kernel_object_id("endpoint-w");
        let wrong_endpoint_object_id = kernel_object_id("endpoint-other");
        let mut tcb = match ThreadControlBlock::new(&descriptor, 4) {
            Ok(tcb) => tcb,
            Err(error) => panic!("tcb should initialize: {error:?}"),
        };

        assert!(!tcb.is_waiting_on_endpoint(&endpoint_object_id));
        tcb.wait_on_receive(&endpoint_object_id);

        assert!(tcb.is_waiting_on_endpoint(&endpoint_object_id));
        assert!(!tcb.is_waiting_on_endpoint(&wrong_endpoint_object_id));
        assert!(!tcb.is_runnable());
    }

    #[test]
    fn send_requires_ipc_fastpath_slot() {
        let descriptor = initial_thread("thread-d", "tcb-d", "cspace-d", 0x6000, 0xd000, 8);
        let endpoint_object_id = kernel_object_id("endpoint-2");
        let receiver_object_id = kernel_object_id("receiver-object");
        let mut tcb = match ThreadControlBlock::new(&descriptor, 4) {
            Ok(tcb) => tcb,
            Err(error) => panic!("tcb should initialize: {error:?}"),
        };

        let error = match tcb.prepare_send(&endpoint_object_id, &receiver_object_id, 1) {
            Ok(()) => panic!("send should require ipc capability"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            TcbError::MissingFastpathCapability {
                slot: FastpathCapabilitySlot::IpcEndpoint,
            }
        );
    }

    fn initial_thread(
        thread_name: &str,
        thread_object_id: &str,
        cspace_object_id: &str,
        entry_point: u64,
        stack_pointer: u64,
        priority: u8,
    ) -> InitialThreadDescriptor {
        InitialThreadDescriptor {
            thread_object_id: kernel_object_id(thread_object_id),
            thread_name: thread_name_value(thread_name),
            entry_point,
            stack_pointer,
            priority,
            cspace_object_id: kernel_object_id(cspace_object_id),
        }
    }

    fn capability_id(value: &str) -> crate::microkernel_contracts::CapabilityId {
        match parse_capability_id(value) {
            Ok(value) => value,
            Err(error) => panic!("test capability id should parse: {error:?}"),
        }
    }

    fn kernel_object_id(value: &str) -> crate::microkernel_contracts::KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(value) => value,
            Err(error) => panic!("test object id should parse: {error:?}"),
        }
    }

    fn thread_name_value(value: &str) -> crate::microkernel_contracts::ThreadName {
        match parse_thread_name(value) {
            Ok(value) => value,
            Err(error) => panic!("test thread name should parse: {error:?}"),
        }
    }
}
