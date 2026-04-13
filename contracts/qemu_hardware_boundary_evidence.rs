use serde::{Deserialize, Serialize};

pub const QEMU_HARDWARE_BOUNDARY_SCHEMA_VERSION: u32 = 1;
pub const QEMU_HARDWARE_BOUNDARY_EVIDENCE_MAGIC: &str = "P18";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HardwareBoundaryVerdict {
    Pass,
    Fail,
    Planned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HardwareBoundaryEvidenceKind {
    Milestone,
    Success,
    Failure,
}

impl HardwareBoundaryEvidenceKind {
    #[must_use]
    pub const fn from_tag(tag: &str) -> Option<Self> {
        match tag.as_bytes() {
            b"M" => Some(Self::Milestone),
            b"S" => Some(Self::Success),
            b"F" => Some(Self::Failure),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Milestone => "M",
            Self::Success => "S",
            Self::Failure => "F",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareBoundaryEvidenceEvent {
    pub sequence: u32,
    pub kind: HardwareBoundaryEvidenceKind,
    pub code_hex: String,
    pub label: String,
    pub raw_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareBoundaryEvidenceRequirement {
    pub sequence: Option<u32>,
    pub kind: Option<HardwareBoundaryEvidenceKind>,
    pub code_hex: Option<String>,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareBoundaryEvidenceCase {
    pub id: String,
    pub description: String,
    pub status: HardwareBoundaryVerdict,
    pub proof_assumption_refs: Vec<String>,
    pub required_events: Vec<HardwareBoundaryEvidenceRequirement>,
    pub forbidden_labels: Vec<String>,
    pub evidence_artifact_paths: Vec<String>,
    pub verification_claim: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareBoundaryCaseResult {
    pub case_id: String,
    pub verdict: HardwareBoundaryVerdict,
    pub observed_events: Vec<HardwareBoundaryEvidenceEvent>,
    pub missing_labels: Vec<String>,
    pub forbidden_labels_seen: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareBoundaryEvidenceReport {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub verdict: HardwareBoundaryVerdict,
    pub source: String,
    pub qemu_command: Vec<String>,
    pub qemu_exit_code: Option<i32>,
    pub serial_log_path: String,
    pub evidence_map_path: String,
    pub case_results: Vec<HardwareBoundaryCaseResult>,
    pub evidence_map: Vec<HardwareBoundaryEvidenceCase>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryProvenanceRecord {
    pub git_sha: String,
    pub toolchain_hash: String,
    pub linker_script_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryProvenanceEvidenceReport {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub record: BinaryProvenanceRecord,
    pub release_elf_path: String,
    pub release_elf_hash: String,
    pub linker_script_path: String,
    pub toolchain_identity: String,
    pub git_dirty: bool,
    pub collection_notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QemuTranscriptBinaryIdentity {
    pub release_elf_path: String,
    pub release_elf_hash: String,
    pub release_elf_size_bytes: u64,
    pub package: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QemuTranscriptTerminalEvidence {
    pub terminal_kind: HardwareBoundaryEvidenceKind,
    pub terminal_code_hex: String,
    pub terminal_label: String,
    pub terminal_raw_line: String,
    pub qemu_exit_code: Option<i32>,
    pub pass_status_observed: bool,
    pub fail_status_observed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QemuVirtMachineProfile {
    pub qemu_binary: String,
    pub machine: String,
    pub nographic: bool,
    pub bios: Option<String>,
    pub kernel_path: String,
    pub validated_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QemuTranscriptEvidenceReport {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub verdict: HardwareBoundaryVerdict,
    pub source: String,
    pub qemu_command: Vec<String>,
    pub qemu_machine_profile: Option<QemuVirtMachineProfile>,
    pub evidence_contract_path: String,
    pub evidence_contract_sha256: String,
    pub binary_identity: QemuTranscriptBinaryIdentity,
    pub terminal_evidence: Option<QemuTranscriptTerminalEvidence>,
    pub boot_signal_observed: bool,
    pub boot_signal: String,
    pub required_labels_observed: Vec<String>,
    pub missing_required_labels: Vec<String>,
    pub ordered_transcript: Vec<HardwareBoundaryEvidenceEvent>,
    pub serial_log_path: String,
    pub transcript_log_path: String,
    pub report_path: String,
    pub serial_sha256: String,
    pub transcript_sha256: String,
    pub collection_notes: Vec<String>,
}
