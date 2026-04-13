use crate::KernelObjectId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnableThreadState {
    Ready,
    Running,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootRunnableThread {
    pub thread_object_id: KernelObjectId,
    pub state: RunnableThreadState,
    pub effective_priority: u8,
    pub remaining_ticks: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootScheduleClaim {
    pub initial_thread_id: KernelObjectId,
    pub runnable_thread_count: u16,
    pub selected_thread: BootRunnableThread,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectTransferEligibility {
    pub sender_thread_id: KernelObjectId,
    pub receiver_thread_id: KernelObjectId,
    pub sender_running: bool,
    pub receiver_waiting: bool,
    pub sender_effective_priority: u8,
    pub receiver_effective_priority: u8,
    pub sender_remaining_ticks: u16,
    pub donated_ticks_ceiling: u16,
}
