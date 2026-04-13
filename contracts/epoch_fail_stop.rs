pub const MAX_CAPABILITY_ID_LEN: usize = 64;
pub const GLOBAL_EPOCH_SATURATION_WARNING_WINDOW: u64 = 1_000;
pub const EPOCH_FAIL_STOP_HARNESS_VERSION: u32 = 1;

pub type CapabilityId = String;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCapability {
    pub id: CapabilityId,
    pub issued_epoch: u64,
    pub revoked_at_epoch: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelHaltReason {
    GlobalEpochOverflow { observed_epoch: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelRuntimeAlert {
    GlobalEpochNearOverflow {
        observed_epoch: u64,
        remaining_advances: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelOperationalEvent {
    RuntimeAlert(KernelRuntimeAlert),
    FatalHalt(KernelHaltReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochAdvanceOutcome {
    pub previous_epoch: u64,
    pub current_epoch: u64,
    pub did_advance: bool,
    pub alert: Option<KernelRuntimeAlert>,
    pub halt_reason: Option<KernelHaltReason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelMutationError {
    KernelHalted(KernelHaltReason),
    CapabilityAlreadyExists { capability_id: CapabilityId },
    UnknownCapability { capability_id: CapabilityId },
    CapabilityIdInvalid(CapabilityIdError),
    CapacityExceeded { capacity: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityValidationError {
    KernelHalted(KernelHaltReason),
    UnknownCapability {
        capability_id: CapabilityId,
    },
    CapabilityRevoked {
        capability_id: CapabilityId,
        revoked_at_epoch: u64,
    },
    CapabilityExpired {
        capability_id: CapabilityId,
        capability_epoch: u64,
        current_epoch: u64,
    },
    CapabilityIdInvalid(CapabilityIdError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityIdError {
    Empty,
    TooLong { max_len: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochFailStopEvidence {
    pub schema_version: u32,
    pub issued_capability_id: CapabilityId,
    pub initial_epoch: u64,
    pub terminal_transition: EpochAdvanceOutcome,
    pub pre_overflow_validation_error: CapabilityValidationError,
    pub overflow_transition: EpochAdvanceOutcome,
    pub sticky_halt_reason: KernelHaltReason,
    pub post_overflow_validation_error: CapabilityValidationError,
    pub blocked_mutation_error: KernelMutationError,
    pub operational_events: Vec<KernelOperationalEvent>,
}

pub fn parse_capability_id(raw: &str) -> Result<CapabilityId, CapabilityIdError> {
    if raw.is_empty() {
        return Err(CapabilityIdError::Empty);
    }
    if raw.len() > MAX_CAPABILITY_ID_LEN {
        return Err(CapabilityIdError::TooLong {
            max_len: MAX_CAPABILITY_ID_LEN,
        });
    }
    Ok(raw.to_owned())
}
