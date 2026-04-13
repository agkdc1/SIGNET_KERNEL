#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BringUpStage {
    Reset = 0x01,
    Assembly = 0x02,
    Rust = 0x03,
    Constructor = 0x04,
    Paging = 0x05,
    Traps = 0x06,
    User = 0x07,
    Terminal = 0x08,
}

impl BringUpStage {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::Assembly => "assembly-entry",
            Self::Rust => "rust-entry",
            Self::Constructor => "constructor",
            Self::Paging => "paging",
            Self::Traps => "traps-live",
            Self::User => "user-entry",
            Self::Terminal => "terminal",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BringUpFaultClass {
    ControlFlow = 0x01,
    ImageLayout = 0x02,
    MachineState = 0x03,
    Constructor = 0x04,
    Capability = 0x05,
    Paging = 0x06,
    Trap = 0x07,
    Telemetry = 0x08,
}

impl BringUpFaultClass {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ControlFlow => "control-flow",
            Self::ImageLayout => "image-layout",
            Self::MachineState => "machine-state",
            Self::Constructor => "constructor",
            Self::Capability => "capability",
            Self::Paging => "paging",
            Self::Trap => "trap",
            Self::Telemetry => "telemetry",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum BringUpMilestoneId {
    ResetVector = 0x1000,
    AssemblyEntry = 0x1100,
    RustEntry = 0x1200,
    ConstructorStart = 0x1300,
    ConstructorComplete = 0x1310,
    PagingActivated = 0x1400,
    TrapsLive = 0x1500,
    UserImageReady = 0x1600,
    UserContextReady = 0x1610,
    UserModeEntered = 0x1700,
    UserTrapHandled = 0x1710,
    BringUpSuccess = 0x1fff,
}

impl BringUpMilestoneId {
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ResetVector => "reset-vector",
            Self::AssemblyEntry => "assembly-entry",
            Self::RustEntry => "rust-entry",
            Self::ConstructorStart => "constructor-start",
            Self::ConstructorComplete => "constructor-complete",
            Self::PagingActivated => "paging-activated",
            Self::TrapsLive => "traps-live",
            Self::UserImageReady => "user-image-ready",
            Self::UserContextReady => "user-context-ready",
            Self::UserModeEntered => "user-mode-entered",
            Self::UserTrapHandled => "user-trap-handled",
            Self::BringUpSuccess => "bring-up-success",
        }
    }

    #[must_use]
    pub const fn stage(self) -> BringUpStage {
        match self {
            Self::ResetVector => BringUpStage::Reset,
            Self::AssemblyEntry => BringUpStage::Assembly,
            Self::RustEntry => BringUpStage::Rust,
            Self::ConstructorStart | Self::ConstructorComplete => BringUpStage::Constructor,
            Self::PagingActivated => BringUpStage::Paging,
            Self::TrapsLive => BringUpStage::Traps,
            Self::UserImageReady
            | Self::UserContextReady
            | Self::UserModeEntered
            | Self::UserTrapHandled => BringUpStage::User,
            Self::BringUpSuccess => BringUpStage::Terminal,
        }
    }

    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x1000 => Some(Self::ResetVector),
            0x1100 => Some(Self::AssemblyEntry),
            0x1200 => Some(Self::RustEntry),
            0x1300 => Some(Self::ConstructorStart),
            0x1310 => Some(Self::ConstructorComplete),
            0x1400 => Some(Self::PagingActivated),
            0x1500 => Some(Self::TrapsLive),
            0x1600 => Some(Self::UserImageReady),
            0x1610 => Some(Self::UserContextReady),
            0x1700 => Some(Self::UserModeEntered),
            0x1710 => Some(Self::UserTrapHandled),
            0x1fff => Some(Self::BringUpSuccess),
            _ => None,
        }
    }
}

pub const CANONICAL_BRING_UP_SEQUENCE: [BringUpMilestoneId; 12] = [
    BringUpMilestoneId::ResetVector,
    BringUpMilestoneId::AssemblyEntry,
    BringUpMilestoneId::RustEntry,
    BringUpMilestoneId::ConstructorStart,
    BringUpMilestoneId::ConstructorComplete,
    BringUpMilestoneId::PagingActivated,
    BringUpMilestoneId::TrapsLive,
    BringUpMilestoneId::UserImageReady,
    BringUpMilestoneId::UserContextReady,
    BringUpMilestoneId::UserModeEntered,
    BringUpMilestoneId::UserTrapHandled,
    BringUpMilestoneId::BringUpSuccess,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum BringUpFailureCode {
    AssemblyLayoutInvalid = 0x2101,
    AssemblyStackContractInvalid = 0x2102,
    AssemblyHartRoutingInvalid = 0x2103,
    AssemblyTrapVectorInvalid = 0x2104,
    AssemblyMachineStateInvalid = 0x2105,
    RustTransferSequenceInvalid = 0x2201,
    ConstructorManifestInvalid = 0x2301,
    ConstructorRetypeInvalid = 0x2302,
    ConstructorCapabilityInvalid = 0x2303,
    ConstructorThreadBindingInvalid = 0x2304,
    ConstructorCapacityExceeded = 0x2305,
    PagingLayoutInvalid = 0x2401,
    PagingObjectBindingInvalid = 0x2402,
    PagingActivationRejected = 0x2403,
    PagingCapacityExceeded = 0x2404,
    TrapVectorInstallRejected = 0x2501,
    TrapVectorNotLive = 0x2502,
    UnexpectedMachineTrap = 0x2503,
    UserImageInvalid = 0x2701,
    UserContextInvalid = 0x2702,
    UserTransitionRejected = 0x2703,
    UserBinaryTrapUnexpected = 0x2704,
    TelemetryTransportFailure = 0x2601,
}

impl BringUpFailureCode {
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AssemblyLayoutInvalid => "assembly-layout-invalid",
            Self::AssemblyStackContractInvalid => "assembly-stack-contract-invalid",
            Self::AssemblyHartRoutingInvalid => "assembly-hart-routing-invalid",
            Self::AssemblyTrapVectorInvalid => "assembly-trap-vector-invalid",
            Self::AssemblyMachineStateInvalid => "assembly-machine-state-invalid",
            Self::RustTransferSequenceInvalid => "rust-transfer-sequence-invalid",
            Self::ConstructorManifestInvalid => "constructor-manifest-invalid",
            Self::ConstructorRetypeInvalid => "constructor-retype-invalid",
            Self::ConstructorCapabilityInvalid => "constructor-capability-invalid",
            Self::ConstructorThreadBindingInvalid => "constructor-thread-binding-invalid",
            Self::ConstructorCapacityExceeded => "constructor-capacity-exceeded",
            Self::PagingLayoutInvalid => "paging-layout-invalid",
            Self::PagingObjectBindingInvalid => "paging-object-binding-invalid",
            Self::PagingActivationRejected => "paging-activation-rejected",
            Self::PagingCapacityExceeded => "paging-capacity-exceeded",
            Self::TrapVectorInstallRejected => "trap-vector-install-rejected",
            Self::TrapVectorNotLive => "trap-vector-not-live",
            Self::UnexpectedMachineTrap => "unexpected-machine-trap",
            Self::UserImageInvalid => "user-image-invalid",
            Self::UserContextInvalid => "user-context-invalid",
            Self::UserTransitionRejected => "user-transition-rejected",
            Self::UserBinaryTrapUnexpected => "user-binary-trap-unexpected",
            Self::TelemetryTransportFailure => "telemetry-transport-failure",
        }
    }

    #[must_use]
    pub const fn stage(self) -> BringUpStage {
        match self {
            Self::AssemblyLayoutInvalid
            | Self::AssemblyStackContractInvalid
            | Self::AssemblyHartRoutingInvalid
            | Self::AssemblyTrapVectorInvalid
            | Self::AssemblyMachineStateInvalid => BringUpStage::Assembly,
            Self::RustTransferSequenceInvalid => BringUpStage::Rust,
            Self::ConstructorManifestInvalid
            | Self::ConstructorRetypeInvalid
            | Self::ConstructorCapabilityInvalid
            | Self::ConstructorThreadBindingInvalid
            | Self::ConstructorCapacityExceeded => BringUpStage::Constructor,
            Self::PagingLayoutInvalid
            | Self::PagingObjectBindingInvalid
            | Self::PagingActivationRejected
            | Self::PagingCapacityExceeded => BringUpStage::Paging,
            Self::TrapVectorInstallRejected
            | Self::TrapVectorNotLive
            | Self::UnexpectedMachineTrap => BringUpStage::Traps,
            Self::UserImageInvalid
            | Self::UserContextInvalid
            | Self::UserTransitionRejected
            | Self::UserBinaryTrapUnexpected => BringUpStage::User,
            Self::TelemetryTransportFailure => BringUpStage::Terminal,
        }
    }

    #[must_use]
    pub const fn fault_class(self) -> BringUpFaultClass {
        match self {
            Self::AssemblyLayoutInvalid => BringUpFaultClass::ImageLayout,
            Self::AssemblyStackContractInvalid
            | Self::AssemblyHartRoutingInvalid
            | Self::RustTransferSequenceInvalid => BringUpFaultClass::ControlFlow,
            Self::AssemblyTrapVectorInvalid
            | Self::TrapVectorInstallRejected
            | Self::TrapVectorNotLive => BringUpFaultClass::Trap,
            Self::AssemblyMachineStateInvalid => BringUpFaultClass::MachineState,
            Self::ConstructorManifestInvalid | Self::ConstructorRetypeInvalid => {
                BringUpFaultClass::Constructor
            }
            Self::ConstructorCapabilityInvalid | Self::ConstructorThreadBindingInvalid => {
                BringUpFaultClass::Capability
            }
            Self::ConstructorCapacityExceeded => BringUpFaultClass::Constructor,
            Self::PagingLayoutInvalid
            | Self::PagingObjectBindingInvalid
            | Self::PagingActivationRejected
            | Self::PagingCapacityExceeded => BringUpFaultClass::Paging,
            Self::UnexpectedMachineTrap => BringUpFaultClass::Trap,
            Self::UserImageInvalid => BringUpFaultClass::ImageLayout,
            Self::UserContextInvalid => BringUpFaultClass::MachineState,
            Self::UserTransitionRejected => BringUpFaultClass::ControlFlow,
            Self::UserBinaryTrapUnexpected => BringUpFaultClass::Trap,
            Self::TelemetryTransportFailure => BringUpFaultClass::Telemetry,
        }
    }

    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x2101 => Some(Self::AssemblyLayoutInvalid),
            0x2102 => Some(Self::AssemblyStackContractInvalid),
            0x2103 => Some(Self::AssemblyHartRoutingInvalid),
            0x2104 => Some(Self::AssemblyTrapVectorInvalid),
            0x2105 => Some(Self::AssemblyMachineStateInvalid),
            0x2201 => Some(Self::RustTransferSequenceInvalid),
            0x2301 => Some(Self::ConstructorManifestInvalid),
            0x2302 => Some(Self::ConstructorRetypeInvalid),
            0x2303 => Some(Self::ConstructorCapabilityInvalid),
            0x2304 => Some(Self::ConstructorThreadBindingInvalid),
            0x2305 => Some(Self::ConstructorCapacityExceeded),
            0x2401 => Some(Self::PagingLayoutInvalid),
            0x2402 => Some(Self::PagingObjectBindingInvalid),
            0x2403 => Some(Self::PagingActivationRejected),
            0x2404 => Some(Self::PagingCapacityExceeded),
            0x2501 => Some(Self::TrapVectorInstallRejected),
            0x2502 => Some(Self::TrapVectorNotLive),
            0x2503 => Some(Self::UnexpectedMachineTrap),
            0x2701 => Some(Self::UserImageInvalid),
            0x2702 => Some(Self::UserContextInvalid),
            0x2703 => Some(Self::UserTransitionRejected),
            0x2704 => Some(Self::UserBinaryTrapUnexpected),
            0x2601 => Some(Self::TelemetryTransportFailure),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BringUpFailureDescriptor {
    pub code: BringUpFailureCode,
    pub stage: BringUpStage,
    pub fault_class: BringUpFaultClass,
    pub label: &'static str,
}

impl BringUpFailureDescriptor {
    #[must_use]
    pub const fn from_code(code: BringUpFailureCode) -> Self {
        Self {
            code,
            stage: code.stage(),
            fault_class: code.fault_class(),
            label: code.label(),
        }
    }
}

pub const BRING_UP_FAILURE_MATRIX: [BringUpFailureDescriptor; 23] = [
    BringUpFailureDescriptor::from_code(BringUpFailureCode::AssemblyLayoutInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::AssemblyStackContractInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::AssemblyHartRoutingInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::AssemblyTrapVectorInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::AssemblyMachineStateInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::RustTransferSequenceInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::ConstructorManifestInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::ConstructorRetypeInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::ConstructorCapabilityInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::ConstructorThreadBindingInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::ConstructorCapacityExceeded),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::PagingLayoutInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::PagingObjectBindingInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::PagingActivationRejected),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::PagingCapacityExceeded),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::TrapVectorInstallRejected),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::TrapVectorNotLive),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::UnexpectedMachineTrap),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::UserImageInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::UserContextInvalid),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::UserTransitionRejected),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::UserBinaryTrapUnexpected),
    BringUpFailureDescriptor::from_code(BringUpFailureCode::TelemetryTransportFailure),
];

#[cfg(test)]
mod tests {
    use super::{
        BringUpFailureCode, BringUpMilestoneId, BRING_UP_FAILURE_MATRIX,
        CANONICAL_BRING_UP_SEQUENCE,
    };

    #[test]
    fn failure_matrix_codes_are_unique() {
        for (index, left) in BRING_UP_FAILURE_MATRIX.iter().enumerate() {
            for right in BRING_UP_FAILURE_MATRIX.iter().skip(index + 1) {
                assert_ne!(left.code.code(), right.code.code());
            }
        }
    }

    #[test]
    fn canonical_sequence_codes_are_unique_and_ordered() {
        for window in CANONICAL_BRING_UP_SEQUENCE.windows(2) {
            assert!(window[0].code() < window[1].code());
        }
        assert_eq!(
            CANONICAL_BRING_UP_SEQUENCE[0],
            BringUpMilestoneId::ResetVector
        );
        assert_eq!(
            CANONICAL_BRING_UP_SEQUENCE[CANONICAL_BRING_UP_SEQUENCE.len() - 1],
            BringUpMilestoneId::BringUpSuccess
        );
    }

    #[test]
    fn failure_code_round_trips() {
        for descriptor in BRING_UP_FAILURE_MATRIX {
            let decoded = BringUpFailureCode::from_code(descriptor.code.code());
            assert_eq!(decoded, Some(descriptor.code));
        }
    }
}
