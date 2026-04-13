use serde::{Deserialize, Serialize};

pub const AUDITED_TCB_BOUNDARY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcbBoundaryVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcbBoundaryComponent {
    LinkerScript,
    BootEntryAssembly,
    TrapEntryShim,
    UartMmioBringup,
    MachineInitialization,
    QemuPassFailExit,
    FormalKernelEntry,
}

impl TcbBoundaryComponent {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinkerScript => "linker-script",
            Self::BootEntryAssembly => "boot-entry-assembly",
            Self::TrapEntryShim => "trap-entry-shim",
            Self::UartMmioBringup => "uart-mmio-bringup",
            Self::MachineInitialization => "machine-initialization",
            Self::QemuPassFailExit => "qemu-pass-fail-exit",
            Self::FormalKernelEntry => "formal-kernel-entry",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbBoundarySourceEvidence {
    pub path: String,
    pub required_markers: Vec<String>,
    pub observed_markers: Vec<String>,
    pub missing_markers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbBoundaryCheck {
    pub id: String,
    pub component: TcbBoundaryComponent,
    pub verdict: TcbBoundaryVerdict,
    pub claim: String,
    pub evidence: Vec<TcbBoundarySourceEvidence>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbBoundaryManifestEntry {
    pub component: TcbBoundaryComponent,
    pub trusted_scope: String,
    pub formal_boundary: String,
    pub source_paths: Vec<String>,
    pub audit_obligations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbBoundaryAuditReport {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub microkernel_root: String,
    pub verdict: TcbBoundaryVerdict,
    pub manifest: Vec<TcbBoundaryManifestEntry>,
    pub checks: Vec<TcbBoundaryCheck>,
}
