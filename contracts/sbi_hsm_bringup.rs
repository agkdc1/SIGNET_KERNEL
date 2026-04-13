pub const SBI_HSM_BRINGUP_CONTRACT_VERSION: u32 = 1;

pub const SBI_EXT_BASE: usize = 0x10;
pub const SBI_BASE_PROBE_EXTENSION: usize = 3;
pub const SBI_EXT_HSM: usize = 0x0048_534d;
pub const SBI_HSM_HART_START: usize = 0;
pub const SBI_HSM_HART_GET_STATUS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(isize)]
pub enum SbiError {
    Success = 0,
    Failed = -1,
    NotSupported = -2,
    InvalidParam = -3,
    Denied = -4,
    InvalidAddress = -5,
    AlreadyAvailable = -6,
    AlreadyStarted = -7,
    AlreadyStopped = -8,
    NoSharedMemory = -9,
    Unknown = -127,
}

impl SbiError {
    #[must_use]
    pub const fn from_raw(error: isize) -> Self {
        match error {
            0 => Self::Success,
            -1 => Self::Failed,
            -2 => Self::NotSupported,
            -3 => Self::InvalidParam,
            -4 => Self::Denied,
            -5 => Self::InvalidAddress,
            -6 => Self::AlreadyAvailable,
            -7 => Self::AlreadyStarted,
            -8 => Self::AlreadyStopped,
            -9 => Self::NoSharedMemory,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::NotSupported => "not-supported",
            Self::InvalidParam => "invalid-param",
            Self::Denied => "denied",
            Self::InvalidAddress => "invalid-address",
            Self::AlreadyAvailable => "already-available",
            Self::AlreadyStarted => "already-started",
            Self::AlreadyStopped => "already-stopped",
            Self::NoSharedMemory => "no-shared-memory",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbiRet {
    pub error: SbiError,
    pub raw_error: isize,
    pub value: usize,
}

impl SbiRet {
    #[must_use]
    pub const fn from_raw(raw_error: isize, value: usize) -> Self {
        Self {
            error: SbiError::from_raw(raw_error),
            raw_error,
            value,
        }
    }

    #[must_use]
    pub const fn success(value: usize) -> Self {
        Self::from_raw(0, value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum HartState {
    Started = 0,
    Stopped = 1,
    StartPending = 2,
    StopPending = 3,
    Suspended = 4,
    SuspendPending = 5,
    ResumePending = 6,
}

impl HartState {
    #[must_use]
    pub const fn from_sbi_value(value: usize) -> Option<Self> {
        match value {
            0 => Some(Self::Started),
            1 => Some(Self::Stopped),
            2 => Some(Self::StartPending),
            3 => Some(Self::StopPending),
            4 => Some(Self::Suspended),
            5 => Some(Self::SuspendPending),
            6 => Some(Self::ResumePending),
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Stopped => "stopped",
            Self::StartPending => "start-pending",
            Self::StopPending => "stop-pending",
            Self::Suspended => "suspended",
            Self::SuspendPending => "suspend-pending",
            Self::ResumePending => "resume-pending",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HartStartRequest {
    pub hart_id: usize,
    pub start_addr: usize,
    pub opaque: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HartStartOutcome {
    Started { poll_count: usize },
    AlreadyStarted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HartBringupRecord {
    pub hart_id: usize,
    pub initial_state: HartState,
    pub outcome: HartStartOutcome,
    pub final_state: HartState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsmBringupFailure {
    HsmExtensionUnavailable,
    HsmProbeRejected {
        error: SbiError,
        raw_error: isize,
    },
    PrimaryHartRequested {
        hart_id: usize,
    },
    DuplicateHart {
        hart_id: usize,
    },
    InvalidStartAddress {
        hart_id: usize,
        start_addr: usize,
    },
    StatusCallRejected {
        hart_id: usize,
        error: SbiError,
        raw_error: isize,
    },
    UnknownHartState {
        hart_id: usize,
        raw_state: usize,
    },
    UnexpectedInitialState {
        hart_id: usize,
        state: HartState,
    },
    StartCallRejected {
        hart_id: usize,
        error: SbiError,
        raw_error: isize,
    },
    StartReturnInconsistent {
        hart_id: usize,
        error: SbiError,
        state: HartState,
    },
    StartDidNotComplete {
        hart_id: usize,
        last_state: HartState,
        poll_limit: usize,
    },
    RecordCapacityExceeded {
        capacity: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsmBringupSummary<const MAX_HARTS: usize> {
    pub primary_hart_id: usize,
    pub requested_harts: usize,
    pub started_harts: usize,
    pub records: [Option<HartBringupRecord>; MAX_HARTS],
}

impl<const MAX_HARTS: usize> HsmBringupSummary<MAX_HARTS> {
    #[must_use]
    pub const fn new(primary_hart_id: usize, requested_harts: usize) -> Self {
        Self {
            primary_hart_id,
            requested_harts,
            started_harts: 0,
            records: [None; MAX_HARTS],
        }
    }
}
