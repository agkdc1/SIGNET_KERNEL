pub const SMP_BOOT_VALIDATION_SCHEMA_VERSION: u32 = 1;
pub const SMP_BOOT_VALIDATION_REQUIRED_HARTS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmpBootValidationScenario {
    SecondaryBringup,
    MissingHartLocalState,
    KernelGlobalLockViolation,
}

impl SmpBootValidationScenario {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::SecondaryBringup => "secondary-bringup",
            Self::MissingHartLocalState => "missing-hart-local",
            Self::KernelGlobalLockViolation => "kgl-violation",
        }
    }

    #[must_use]
    pub const fn mode(self) -> u32 {
        match self {
            Self::SecondaryBringup => 0,
            Self::MissingHartLocalState => 1,
            Self::KernelGlobalLockViolation => 2,
        }
    }

    #[must_use]
    pub const fn expects_qemu_success(self) -> bool {
        matches!(self, Self::SecondaryBringup)
    }

    #[must_use]
    pub const fn expected_terminal_label(self) -> &'static str {
        match self {
            Self::SecondaryBringup => "PASS|smp-boot-validation",
            Self::MissingHartLocalState => "FAIL|missing-hart-local",
            Self::KernelGlobalLockViolation => "FAIL|kgl-violation",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmpBootValidationVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmpBootScenarioReport {
    pub schema_version: u32,
    pub scenario: SmpBootValidationScenario,
    pub verdict: SmpBootValidationVerdict,
    pub qemu_exit_code: Option<i32>,
    pub observed_terminal_label: Option<String>,
    pub observed_boot_harts: Option<usize>,
    pub observed_secondary_harts: usize,
    pub hart_local_state_ok: bool,
    pub kernel_global_lock_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmpBootValidationReport {
    pub schema_version: u32,
    pub verdict: SmpBootValidationVerdict,
    pub required_harts: usize,
    pub scenarios: Vec<SmpBootScenarioReport>,
}
