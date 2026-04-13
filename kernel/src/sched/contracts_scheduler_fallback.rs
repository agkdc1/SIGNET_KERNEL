use crate::KernelObjectId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackScheduleReason {
    KernelEntry,
    TimesliceExpired,
    VoluntaryYield,
    CurrentThreadBlocked,
    CurrentThreadFaulted,
    FastpathRejected,
    ThreadReadied,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackScheduleDecision {
    pub reason: FallbackScheduleReason,
    pub previous_thread_id: Option<KernelObjectId>,
    pub next_thread_id: Option<KernelObjectId>,
    pub runnable_queue_depth: usize,
}
