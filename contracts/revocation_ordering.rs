#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationOrderingState {
    Idle,
    EpochAdvanced {
        previous_epoch: u64,
        current_epoch: u64,
        pending_retirements: u16,
    },
}

impl RevocationOrderingState {
    #[must_use]
    pub const fn is_idle(self) -> bool {
        matches!(self, Self::Idle)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationCompletionOutcome {
    pub previous_epoch: u64,
    pub current_epoch: u64,
    pub retired_capability_count: u16,
    pub retired_revocation_log_entries: u16,
}
