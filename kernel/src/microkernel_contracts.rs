#![forbid(unsafe_code)]
#![allow(clippy::duplicate_mod)]
use heapless::String as FixedString;

#[path = "boot/contracts_boot.rs"]
pub mod boot;
#[path = "boot/contracts_bring_up.rs"]
pub mod bring_up;
#[path = "arch/riscv64/csr.rs"]
pub mod csr;
#[path = "../../contracts/deferred_ipi_safe_points.rs"]
pub mod deferred_ipi_safe_points;
#[path = "arch/riscv64/fence.rs"]
pub mod fence;
#[path = "arch/riscv64/hal.rs"]
pub mod hal;
#[path = "../../contracts/hart_local_state.rs"]
pub mod hart_local;
#[path = "ipc/contracts_ipc_fastpath.rs"]
pub mod ipc_fastpath;
#[path = "../../contracts/ipc_slow_path_multicore_guard.rs"]
pub mod ipc_slow_path_multicore_guard;
#[path = "../../contracts/kernel_global_lock.rs"]
pub mod kernel_global_lock;
#[path = "mem/contracts_paging.rs"]
pub mod paging;
#[path = "boot/contracts_qemu_evidence.rs"]
pub mod qemu_evidence;
#[path = "../../contracts/revocation_ordering.rs"]
pub mod revocation_ordering;
#[path = "arch/riscv64/contracts_riscv_csr.rs"]
pub mod riscv_csr;
#[path = "arch/riscv64/contracts_riscv_fence.rs"]
pub mod riscv_fence;
#[path = "arch/riscv64/contracts_riscv_hal.rs"]
pub mod riscv_hal;
#[path = "sched/contracts_scheduler_fallback.rs"]
pub mod scheduler_fallback;
#[path = "../../contracts/scheduler_smp_baseline.rs"]
pub mod scheduler_smp_baseline;
#[path = "sched/contracts_scheduler_transfer.rs"]
pub mod scheduler_transfer;
#[path = "../../contracts/sequential_proof_lift.rs"]
pub mod sequential_proof_lift;
#[path = "../../contracts/spinloop_tlb_shootdown_safe_point.rs"]
pub mod spinloop_tlb_shootdown_safe_point;
#[path = "trap/contracts_trap.rs"]
pub mod trap;
#[path = "../../contracts/trap_kgl_integration.rs"]
pub mod trap_kgl_integration;
#[path = "boot/contracts_user_entry.rs"]
pub mod user_entry;

pub const MAX_CAPABILITY_ID_LEN: usize = 64;
pub const MAX_KERNEL_OBJECT_ID_LEN: usize = 64;
pub const MAX_THREAD_NAME_LEN: usize = 64;

pub type CapabilityId = FixedString<MAX_CAPABILITY_ID_LEN>;
pub type KernelObjectId = FixedString<MAX_KERNEL_OBJECT_ID_LEN>;
pub type ThreadName = FixedString<MAX_THREAD_NAME_LEN>;

const ZERO_U8: u8 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityIdError {
    Empty,
    TooLong { max_len: usize },
}

pub fn parse_capability_id(value: &str) -> Result<CapabilityId, CapabilityIdError> {
    parse_fixed_string::<MAX_CAPABILITY_ID_LEN>(value).map_err(|error| match error {
        ParseFixedStringError::Empty => CapabilityIdError::Empty,
        ParseFixedStringError::TooLong { max_len } => CapabilityIdError::TooLong { max_len },
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelObjectIdError {
    Empty,
    TooLong { max_len: usize },
}

pub fn parse_kernel_object_id(value: &str) -> Result<KernelObjectId, KernelObjectIdError> {
    parse_fixed_string::<MAX_KERNEL_OBJECT_ID_LEN>(value).map_err(|error| match error {
        ParseFixedStringError::Empty => KernelObjectIdError::Empty,
        ParseFixedStringError::TooLong { max_len } => KernelObjectIdError::TooLong { max_len },
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadNameError {
    Empty,
    TooLong { max_len: usize },
}

pub fn parse_thread_name(value: &str) -> Result<ThreadName, ThreadNameError> {
    parse_fixed_string::<MAX_THREAD_NAME_LEN>(value).map_err(|error| match error {
        ParseFixedStringError::Empty => ThreadNameError::Empty,
        ParseFixedStringError::TooLong { max_len } => ThreadNameError::TooLong { max_len },
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseFixedStringError {
    Empty,
    TooLong { max_len: usize },
}

#[cfg(not(kani))]
fn parse_fixed_string<const MAX_LEN: usize>(
    value: &str,
) -> Result<FixedString<MAX_LEN>, ParseFixedStringError> {
    let input = value.as_bytes();
    let input_len = input.len();
    let mut has_bytes = false;
    let mut buffer = [ZERO_U8; MAX_LEN];

    // Keep the copy pass bounded to the fixed maximum length so the parser's
    // work does not vary with capability contents.
    for (index, slot) in buffer.iter_mut().enumerate() {
        let in_bounds = index < input_len;
        let byte = if in_bounds { input[index] } else { ZERO_U8 };
        *slot = byte;
        has_bytes |= in_bounds;
    }

    if !has_bytes {
        return Err(ParseFixedStringError::Empty);
    }

    if input_len > MAX_LEN {
        return Err(ParseFixedStringError::TooLong { max_len: MAX_LEN });
    }

    let mut parsed_value = FixedString::<MAX_LEN>::new();
    parsed_value
        .push_str(value)
        .map_err(|_| ParseFixedStringError::TooLong { max_len: MAX_LEN })?;
    Ok(parsed_value)
}

#[cfg(kani)]
fn parse_fixed_string<const MAX_LEN: usize>(
    value: &str,
) -> Result<FixedString<MAX_LEN>, ParseFixedStringError> {
    if value.is_empty() {
        return Err(ParseFixedStringError::Empty);
    }

    if value.len() > MAX_LEN {
        return Err(ParseFixedStringError::TooLong { max_len: MAX_LEN });
    }

    let mut parsed_value = FixedString::<MAX_LEN>::new();
    parsed_value
        .push_str(value)
        .map_err(|_| ParseFixedStringError::TooLong { max_len: MAX_LEN })?;
    Ok(parsed_value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCapability {
    pub id: CapabilityId,
    pub issued_epoch: u64,
    pub revoked_at_epoch: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlowpathCapabilityOperation {
    Resolve,
    InvokeSend,
    InvokeCall,
    InvokeReceive,
    InvokeReply,
    Revoke,
    Delete,
    Move,
    Mint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlowpathCapabilityContext {
    pub capability_id: CapabilityId,
    pub operation: SlowpathCapabilityOperation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlowpathCapabilityCheck {
    pub capability_id: CapabilityId,
    pub operation: SlowpathCapabilityOperation,
    pub observed_epoch: u64,
    pub observed_revocation_ordering: revocation_ordering::RevocationOrderingState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationEpochSnapshot {
    pub current_epoch: u64,
    pub revocation_ordering: revocation_ordering::RevocationOrderingState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRevocationRecord {
    pub capability_id: CapabilityId,
    pub revoked_at_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityDerivationLink {
    pub parent_capability_id: CapabilityId,
    pub child_capability_id: CapabilityId,
    pub depth: u8,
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
    RevocationOrderingInProgress(revocation_ordering::RevocationOrderingState),
    CapabilityAlreadyExists {
        capability_id: CapabilityId,
    },
    UnknownCapability {
        capability_id: CapabilityId,
    },
    CapabilityIdInvalid(CapabilityIdError),
    CapacityExceeded {
        capacity: usize,
    },
    DuplicateDerivation {
        parent_capability_id: CapabilityId,
        child_capability_id: CapabilityId,
    },
    DerivationDepthExceeded {
        parent_capability_id: CapabilityId,
        requested_depth: u8,
        max_depth: u8,
    },
    DerivationCycle {
        capability_id: CapabilityId,
    },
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
pub enum SlowpathCapabilityError {
    Validation(CapabilityValidationError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelObjectKind {
    CSpace,
    Thread,
    Endpoint,
    Notification,
    MemoryRegion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityRights {
    pub read: bool,
    pub write: bool,
    pub grant: bool,
    pub execute: bool,
    pub manage: bool,
}

impl CapabilityRights {
    pub const fn read_only() -> Self {
        Self {
            read: true,
            write: false,
            grant: false,
            execute: false,
            manage: false,
        }
    }

    pub const fn read_write() -> Self {
        Self {
            read: true,
            write: true,
            grant: false,
            execute: false,
            manage: false,
        }
    }

    pub const fn thread_launch() -> Self {
        Self {
            read: true,
            write: false,
            grant: false,
            execute: true,
            manage: true,
        }
    }

    pub const fn full() -> Self {
        Self {
            read: true,
            write: true,
            grant: true,
            execute: true,
            manage: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticKernelObjectDescriptor {
    pub object_id: KernelObjectId,
    pub kind: KernelObjectKind,
    pub size_bytes: u32,
    pub cap_slot_capacity: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialThreadDescriptor {
    pub thread_object_id: KernelObjectId,
    pub thread_name: ThreadName,
    pub entry_point: u64,
    pub stack_pointer: u64,
    pub priority: u8,
    pub cspace_object_id: KernelObjectId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticCapabilityDescriptor {
    pub capability_id: CapabilityId,
    pub cspace_object_id: KernelObjectId,
    pub slot_index: u16,
    pub target_object_id: KernelObjectId,
    pub rights: CapabilityRights,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntypedMemoryDescriptor {
    pub untyped_object_id: KernelObjectId,
    pub size_bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstructorObjectRole {
    RootCspace,
    RootVSpace,
    InitialThread,
    InitialIpcEndpoint,
    InitialReplyEndpoint,
    General,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetypedKernelObjectDescriptor {
    pub parent_untyped_id: KernelObjectId,
    pub object: StaticKernelObjectDescriptor,
    pub role: ConstructorObjectRole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetypingWindowDescriptor {
    pub untyped_object_id: KernelObjectId,
    pub total_bytes: u32,
    pub consumed_bytes: u32,
    pub remaining_bytes: u32,
    pub produced_objects: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelConstructorManifest {
    pub root_cspace_id: KernelObjectId,
    pub root_vspace_id: KernelObjectId,
    pub ipc_endpoint_id: KernelObjectId,
    pub reply_endpoint_id: KernelObjectId,
    pub initial_thread_id: KernelObjectId,
    pub initial_thread_name: ThreadName,
    pub boot_schedule_claim: scheduler_transfer::BootScheduleClaim,
    pub object_count: u16,
    pub capability_count: u16,
    pub retype_source_count: u16,
}

#[cfg(feature = "std")]
pub mod audit {
    extern crate std as host;

    use super::{CapabilityId, MAX_CAPABILITY_ID_LEN};
    use host::error::Error;
    use host::fmt::{Display, Formatter};
    use host::fs;
    use host::path::{Path, PathBuf};
    use serde::{Deserialize, Serialize};
    use syn::{punctuated::Punctuated, Attribute, File, Meta, Token};

    const POLICY_FILE_NAME: &str = "kernel-lockdown.toml";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub enum AuditSeverity {
        Note,
        Warning,
        Error,
    }

    impl Display for AuditSeverity {
        fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
            let label = match self {
                Self::Note => "note",
                Self::Warning => "warning",
                Self::Error => "error",
            };
            write!(f, "{label}")
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub enum ShimControlTransferKind {
        ConditionalBranch,
        UnconditionalBranch,
        DirectCall,
        IndirectCall,
        DirectJump,
        IndirectJump,
        Return,
        PrivilegedReturn,
        TrapEnter,
        TrapExit,
        Halt,
        Unknown,
    }

    impl Display for ShimControlTransferKind {
        fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
            let label = match self {
                Self::ConditionalBranch => "conditional-branch",
                Self::UnconditionalBranch => "unconditional-branch",
                Self::DirectCall => "direct-call",
                Self::IndirectCall => "indirect-call",
                Self::DirectJump => "direct-jump",
                Self::IndirectJump => "indirect-jump",
                Self::Return => "return",
                Self::PrivilegedReturn => "privileged-return",
                Self::TrapEnter => "trap-enter",
                Self::TrapExit => "trap-exit",
                Self::Halt => "halt",
                Self::Unknown => "unknown",
            };
            write!(f, "{label}")
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub enum ShimFindingCode {
        HiddenBranchLogic,
        UndocumentedControlTransfer,
        NumericLocalLabel,
        IndirectControlTransfer,
        MacroExpansionRisk,
        MissingShimFiles,
        MultipleEntryPoints,
        UnknownTransferMnemonic,
        DenseTransferCluster,
    }

    impl Display for ShimFindingCode {
        fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
            let label = match self {
                Self::HiddenBranchLogic => "hidden-branch-logic",
                Self::UndocumentedControlTransfer => "undocumented-control-transfer",
                Self::NumericLocalLabel => "numeric-local-label",
                Self::IndirectControlTransfer => "indirect-control-transfer",
                Self::MacroExpansionRisk => "macro-expansion-risk",
                Self::MissingShimFiles => "missing-shim-files",
                Self::MultipleEntryPoints => "multiple-entry-points",
                Self::UnknownTransferMnemonic => "unknown-transfer-mnemonic",
                Self::DenseTransferCluster => "dense-transfer-cluster",
            };
            write!(f, "{label}")
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ShimControlTransfer {
        pub mnemonic: String,
        pub kind: ShimControlTransferKind,
        pub line: usize,
        pub column: usize,
        pub target: Option<String>,
        pub target_is_numeric_local: bool,
        pub documented: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ShimAuditFinding {
        pub code: ShimFindingCode,
        pub severity: AuditSeverity,
        pub message: String,
        pub relative_path: PathBuf,
        pub line: usize,
        pub column: usize,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ShimFileAudit {
        pub relative_path: PathBuf,
        pub entry_labels: Vec<String>,
        pub control_transfers: Vec<ShimControlTransfer>,
        pub findings: Vec<ShimAuditFinding>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ShimAuditSummary {
        pub files_scanned: usize,
        pub shim_files_detected: usize,
        pub total_control_transfers: usize,
        pub error_count: usize,
        pub warning_count: usize,
        pub note_count: usize,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ShimAuditReport {
        pub generated_at_utc: String,
        pub audit_root: PathBuf,
        pub summary: ShimAuditSummary,
        pub files: Vec<ShimFileAudit>,
        pub global_findings: Vec<ShimAuditFinding>,
        pub remediation_recommendations: Vec<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub enum KernelInvariantId {
        ReleaseProfileDistributionHardening,
        RuntimeCratesDeclareNoStd,
        UnsafeBoundaryLimitedToHal,
        NoAllocByDefault,
        NoCoreCellByDefault,
        TrustedMachineTrapEntryBoundary,
        TrustedBootTcbBoundary,
        NarrowFastpathAssumptions,
    }

    impl Display for KernelInvariantId {
        fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
            let label = match self {
                Self::ReleaseProfileDistributionHardening => {
                    "release-profile-distribution-hardening"
                }
                Self::RuntimeCratesDeclareNoStd => "runtime-crates-declare-no-std",
                Self::UnsafeBoundaryLimitedToHal => "unsafe-boundary-limited-to-hal",
                Self::NoAllocByDefault => "no-alloc-by-default",
                Self::NoCoreCellByDefault => "no-core-cell-by-default",
                Self::TrustedMachineTrapEntryBoundary => "trusted-machine-trap-entry-boundary",
                Self::TrustedBootTcbBoundary => "trusted-boot-tcb-boundary",
                Self::NarrowFastpathAssumptions => "narrow-fastpath-assumptions",
            };
            write!(f, "{label}")
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KernelAuditFinding {
        pub invariant: KernelInvariantId,
        pub severity: AuditSeverity,
        pub message: String,
        pub relative_path: PathBuf,
        pub line: usize,
        pub column: usize,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KernelInvariantStatus {
        pub invariant: KernelInvariantId,
        pub passed: bool,
        pub evidence: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KernelAuditSummary {
        pub files_scanned: usize,
        pub manifests_scanned: usize,
        pub invariants_checked: usize,
        pub error_count: usize,
        pub warning_count: usize,
        pub note_count: usize,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub enum RuleId {
        NoStdRequired,
        UnsafeCodeForbidRequired,
        DefaultFeaturesMustBeDisabled,
        ReleaseProfileLtoRequired,
        ReleaseProfileStripRequired,
        ReleaseProfilePanicAbortRequired,
    }

    impl Display for RuleId {
        fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
            let label = match self {
                Self::NoStdRequired => "no-std-required",
                Self::UnsafeCodeForbidRequired => "unsafe-code-forbid-required",
                Self::DefaultFeaturesMustBeDisabled => "default-features-disabled-required",
                Self::ReleaseProfileLtoRequired => "release-profile-lto-required",
                Self::ReleaseProfileStripRequired => "release-profile-strip-required",
                Self::ReleaseProfilePanicAbortRequired => "release-profile-panic-abort-required",
            };
            write!(f, "{label}")
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Finding {
        pub rule: RuleId,
        pub relative_path: PathBuf,
        pub line: usize,
        pub snippet: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PolicyConfig {
        pub hal_unsafe_boundary: PathBuf,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct DiskPolicyConfig {
        hal_unsafe_boundary: String,
    }

    #[derive(Debug)]
    pub enum PolicyError {
        Io {
            path: PathBuf,
            source: host::io::Error,
        },
        TomlSerialize {
            path: PathBuf,
            source: toml::ser::Error,
        },
        TomlDeserialize {
            path: PathBuf,
            source: toml::de::Error,
        },
        RustParse {
            path: PathBuf,
            source: String,
        },
        InvalidUtf8Path {
            path: PathBuf,
        },
        MissingPolicyFile {
            path: PathBuf,
        },
        WorkspaceBoundaryUnknown,
    }

    impl Display for PolicyError {
        fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::Io { path, source } => write!(f, "io error at {}: {source}", path.display()),
                Self::TomlSerialize { path, source } => {
                    write!(f, "cannot serialize toml at {}: {source}", path.display())
                }
                Self::TomlDeserialize { path, source } => {
                    write!(f, "invalid toml at {}: {source}", path.display())
                }
                Self::RustParse { path, source } => {
                    write!(
                        f,
                        "failed to parse rust source {}: {source}",
                        path.display()
                    )
                }
                Self::InvalidUtf8Path { path } => {
                    write!(f, "path is not valid utf-8: {}", path.display())
                }
                Self::MissingPolicyFile { path } => {
                    write!(f, "missing policy file: {}", path.display())
                }
                Self::WorkspaceBoundaryUnknown => write!(f, "unable to infer workspace boundary"),
            }
        }
    }

    impl Error for PolicyError {}

    pub mod build {
        use super::host::env;
        use super::host::path::PathBuf;
        use super::{
            audit_crate_sources, load_policy_config, locate_policy_for_manifest, Finding, RuleId,
        };

        fn format_finding(finding: &Finding) -> String {
            format!(
                "  - {} {}:{} -> {}",
                finding.rule,
                finding.relative_path.display(),
                finding.line,
                finding.snippet.trim()
            )
        }

        #[allow(dead_code)]
        fn _rule_name(rule: RuleId) -> &'static str {
            match rule {
                RuleId::NoStdRequired => "no-std-required",
                RuleId::UnsafeCodeForbidRequired => "unsafe-code-forbid-required",
                RuleId::DefaultFeaturesMustBeDisabled => "default-features-disabled-required",
                RuleId::ReleaseProfileLtoRequired => "release-profile-lto-required",
                RuleId::ReleaseProfileStripRequired => "release-profile-strip-required",
                RuleId::ReleaseProfilePanicAbortRequired => "release-profile-panic-abort-required",
            }
        }
    }

    pub fn audit_crate_sources(
        manifest_dir: &Path,
        config: &PolicyConfig,
    ) -> Result<Vec<Finding>, PolicyError> {
        let workspace_root = find_workspace_root(manifest_dir)?;
        let crate_relative_dir = manifest_dir
            .strip_prefix(&workspace_root)
            .map(PathBuf::from)
            .map_err(|_| PolicyError::WorkspaceBoundaryUnknown)?;
        let hal_boundary = normalize_relative_path(&config.hal_unsafe_boundary);
        let crate_is_hal_boundary = crate_relative_dir == hal_boundary;

        let manifest_path = manifest_dir.join("Cargo.toml");
        let manifest_content =
            fs::read_to_string(&manifest_path).map_err(|source| PolicyError::Io {
                path: manifest_path.clone(),
                source,
            })?;
        let manifest: toml::Value =
            toml::from_str(&manifest_content).map_err(|source| PolicyError::TomlDeserialize {
                path: manifest_path.clone(),
                source,
            })?;

        let mut findings = audit_dependency_defaults(&manifest, &crate_relative_dir);
        for root_path in crate_root_files(manifest_dir, &manifest) {
            let source = fs::read_to_string(&root_path).map_err(|source| PolicyError::Io {
                path: root_path.clone(),
                source,
            })?;
            let syntax = syn::parse_file(&source).map_err(|source| PolicyError::RustParse {
                path: root_path.clone(),
                source: source.to_string(),
            })?;
            let relative_path = root_path
                .strip_prefix(&workspace_root)
                .map(PathBuf::from)
                .map_err(|_| PolicyError::WorkspaceBoundaryUnknown)?;
            findings.extend(audit_crate_root_attributes(
                &relative_path,
                &syntax,
                crate_is_hal_boundary,
            ));
        }

        Ok(findings)
    }

    pub fn load_policy_config(policy_path: &Path) -> Result<PolicyConfig, PolicyError> {
        let content = fs::read_to_string(policy_path).map_err(|source| PolicyError::Io {
            path: policy_path.to_path_buf(),
            source,
        })?;
        let parsed: DiskPolicyConfig =
            toml::from_str(&content).map_err(|source| PolicyError::TomlDeserialize {
                path: policy_path.to_path_buf(),
                source,
            })?;
        Ok(PolicyConfig {
            hal_unsafe_boundary: PathBuf::from(parsed.hal_unsafe_boundary),
        })
    }

    pub fn locate_policy_for_manifest(manifest_dir: &Path) -> Result<PathBuf, PolicyError> {
        let workspace_root = find_workspace_root(manifest_dir)?;
        let policy_path = workspace_root.join(POLICY_FILE_NAME);
        if policy_path.is_file() {
            Ok(policy_path)
        } else {
            Err(PolicyError::MissingPolicyFile { path: policy_path })
        }
    }

    fn collect_manifest_dirs(workspace_root: &Path) -> Result<Vec<PathBuf>, PolicyError> {
        let mut manifests = Vec::new();
        collect_manifest_dirs_recursive(workspace_root, &mut manifests)?;
        manifests.sort();
        manifests.dedup();
        Ok(manifests)
    }

    fn find_workspace_root(start: &Path) -> Result<PathBuf, PolicyError> {
        let mut cursor = Some(start);
        while let Some(path) = cursor {
            let candidate = path.join(POLICY_FILE_NAME);
            if candidate.is_file() {
                return Ok(path.to_path_buf());
            }
            cursor = path.parent();
        }
        Err(PolicyError::WorkspaceBoundaryUnknown)
    }

    fn collect_manifest_dirs_recursive(
        directory: &Path,
        manifests: &mut Vec<PathBuf>,
    ) -> Result<(), PolicyError> {
        let entries = fs::read_dir(directory).map_err(|source| PolicyError::Io {
            path: directory.to_path_buf(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| PolicyError::Io {
                path: directory.to_path_buf(),
                source,
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|source| PolicyError::Io {
                path: path.clone(),
                source,
            })?;
            if file_type.is_dir() {
                if matches!(entry.file_name().to_str(), Some("target" | ".git")) {
                    continue;
                }
                collect_manifest_dirs_recursive(&path, manifests)?;
                continue;
            }
            if file_type.is_file() && entry.file_name() == "Cargo.toml" {
                if let Some(parent) = path.parent() {
                    manifests.push(parent.to_path_buf());
                }
            }
        }
        Ok(())
    }

    fn audit_workspace_release_profile(workspace_root: &Path) -> Result<Vec<Finding>, PolicyError> {
        let manifest_path = workspace_root.join("Cargo.toml");
        let manifest_content =
            fs::read_to_string(&manifest_path).map_err(|source| PolicyError::Io {
                path: manifest_path.clone(),
                source,
            })?;
        let manifest: toml::Value =
            toml::from_str(&manifest_content).map_err(|source| PolicyError::TomlDeserialize {
                path: manifest_path.clone(),
                source,
            })?;
        let release = manifest
            .get("profile")
            .and_then(|value| value.get("release"));
        let mut findings = Vec::new();
        if release
            .and_then(|value| value.get("lto"))
            .and_then(toml::Value::as_bool)
            != Some(true)
        {
            findings.push(Finding {
                rule: RuleId::ReleaseProfileLtoRequired,
                relative_path: PathBuf::from("Cargo.toml"),
                line: 1,
                snippet: String::from("workspace release profile must set lto = true"),
            });
        }
        if release
            .and_then(|value| value.get("strip"))
            .and_then(toml::Value::as_bool)
            != Some(true)
        {
            findings.push(Finding {
                rule: RuleId::ReleaseProfileStripRequired,
                relative_path: PathBuf::from("Cargo.toml"),
                line: 1,
                snippet: String::from("workspace release profile must set strip = true"),
            });
        }
        if release
            .and_then(|value| value.get("panic"))
            .and_then(toml::Value::as_str)
            != Some("abort")
        {
            findings.push(Finding {
                rule: RuleId::ReleaseProfilePanicAbortRequired,
                relative_path: PathBuf::from("Cargo.toml"),
                line: 1,
                snippet: String::from("workspace release profile must set panic = \"abort\""),
            });
        }
        Ok(findings)
    }

    fn audit_dependency_defaults(
        manifest: &toml::Value,
        crate_relative_dir: &Path,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        if let Some(dependencies) = manifest.get("dependencies").and_then(toml::Value::as_table) {
            for (name, spec) in dependencies {
                if dependency_enables_default_features(spec) {
                    findings.push(Finding {
                        rule: RuleId::DefaultFeaturesMustBeDisabled,
                        relative_path: crate_relative_dir.join("Cargo.toml"),
                        line: 1,
                        snippet: format!(
                            "dependency `{name}` must declare default-features = false on the runtime path"
                        ),
                    });
                }
            }
        }
        findings
    }

    fn dependency_enables_default_features(spec: &toml::Value) -> bool {
        match spec {
            toml::Value::String(_) => true,
            toml::Value::Table(table) => {
                table.get("default-features").and_then(toml::Value::as_bool) != Some(false)
            }
            _ => false,
        }
    }

    fn crate_root_files(manifest_dir: &Path, manifest: &toml::Value) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        if let Some(lib) = manifest.get("lib").and_then(toml::Value::as_table) {
            let relative = lib
                .get("path")
                .and_then(toml::Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("src/lib.rs"));
            roots.push(manifest_dir.join(relative));
        } else {
            let implicit = manifest_dir.join("src/lib.rs");
            if implicit.is_file() {
                roots.push(implicit);
            }
        }

        if let Some(bins) = manifest.get("bin").and_then(toml::Value::as_array) {
            for bin in bins {
                if let Some(table) = bin.as_table() {
                    let relative = table
                        .get("path")
                        .and_then(toml::Value::as_str)
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("src/main.rs"));
                    roots.push(manifest_dir.join(relative));
                }
            }
        } else {
            let implicit = manifest_dir.join("src/main.rs");
            if implicit.is_file() {
                roots.push(implicit);
            }
        }
        roots.sort();
        roots.dedup();
        roots
    }

    fn audit_crate_root_attributes(
        relative_path: &Path,
        syntax: &File,
        crate_is_hal_boundary: bool,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !has_inner_attribute(&syntax.attrs, "no_std", None) {
            findings.push(Finding {
                rule: RuleId::NoStdRequired,
                relative_path: relative_path.to_path_buf(),
                line: 1,
                snippet: String::from("crate root must declare #![no_std]"),
            });
        }
        if !crate_is_hal_boundary
            && !has_inner_attribute(&syntax.attrs, "forbid", Some("unsafe_code"))
        {
            findings.push(Finding {
                rule: RuleId::UnsafeCodeForbidRequired,
                relative_path: relative_path.to_path_buf(),
                line: 1,
                snippet: String::from("crate root must declare #![forbid(unsafe_code)]"),
            });
        }
        findings
    }

    fn has_inner_attribute(
        attrs: &[Attribute],
        attribute_name: &str,
        nested_name: Option<&str>,
    ) -> bool {
        attrs.iter().any(|attr| {
            matches!(attr.style, syn::AttrStyle::Inner(_))
                && attribute_matches(attr, attribute_name, nested_name)
        })
    }

    fn attribute_matches(
        attr: &Attribute,
        attribute_name: &str,
        nested_name: Option<&str>,
    ) -> bool {
        if !attr.path().is_ident(attribute_name) {
            return attribute_name == "no_std"
                && attr.path().is_ident("cfg_attr")
                && nested_meta_contains(&attr.meta, "no_std");
        }

        match nested_name {
            None => true,
            Some(name) => nested_meta_contains(&attr.meta, name),
        }
    }

    fn nested_meta_contains(meta: &Meta, name: &str) -> bool {
        match meta {
            Meta::Path(path) => path.is_ident(name),
            Meta::List(list) => list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .map(|values| values.iter().any(|value| meta_contains_name(value, name)))
                .unwrap_or(false),
            Meta::NameValue(name_value) => name_value.path.is_ident(name),
        }
    }

    fn meta_contains_name(meta: &Meta, name: &str) -> bool {
        match meta {
            Meta::Path(path) => path.is_ident(name),
            Meta::List(_) => nested_meta_contains(meta, name),
            Meta::NameValue(name_value) => name_value.path.is_ident(name),
        }
    }

    fn normalize_relative_path(path: &Path) -> PathBuf {
        let mut normalized = PathBuf::new();
        for component in path.components() {
            normalized.push(component.as_os_str());
        }
        normalized
    }

    #[allow(dead_code)]
    fn _capacity_hint(_id: &CapabilityId) -> usize {
        MAX_CAPABILITY_ID_LEN
    }
}

#[cfg(feature = "std")]
pub use audit::*;
pub use revocation_ordering::{RevocationCompletionOutcome, RevocationOrderingState};
pub use riscv_csr::{
    Csr, CsrValue, Cycle, Instret, Mcause, Mepc, Mie, Mip, Misa, Mscratch, Mstatus, Mtval, Mtvec,
    ReadWriteCsr, ReadableCsr, Satp, Scause, Sepc, Sie, Sip, Sscratch, Sstatus, Stval, Stvec, Time,
    WritableCsr,
};
pub use riscv_fence::{
    DataFenceOrdering, DataFenceToken, FenceAcqRel, FenceFull, FenceISync, FenceLoadLoad,
    InstructionSyncToken, TranslationFenceToken,
};
pub use riscv_hal::RiscvHal;
