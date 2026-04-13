use serde::{Deserialize, Serialize};

pub const EXTERNAL_COUNTER_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CounterBackend {
    QemuTcgPlugin,
    ExternalEquivalent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCounterArtifact {
    pub schema_version: u32,
    pub backend: CounterBackend,
    pub target_name: String,
    pub system_emulation: bool,
    pub retired_instructions: u64,
    pub plugin_api_min_version: i32,
    pub plugin_api_cur_version: i32,
    pub vcpu_count_hint: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MeasurementVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureReason {
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialEvidenceSummary {
    pub raw_output_sha256: String,
    pub transcript_sha256: String,
    pub transcript_record_count: usize,
    pub first_sequence: Option<u32>,
    pub last_sequence: Option<u32>,
    pub terminal_kind: String,
    pub terminal_code: u16,
    pub terminal_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasuredBinarySummary {
    pub kernel_image: String,
    pub kernel_image_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodologySummary {
    pub kernel_hooks_forbidden: bool,
    pub measures_shipped_binary: bool,
    pub serial_correlation_required: bool,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QemuInvocationSummary {
    pub program: String,
    pub args: Vec<String>,
    pub command_line: String,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasurementReport {
    pub schema_version: u32,
    pub measured_at_unix_ms: u128,
    pub methodology: MethodologySummary,
    pub qemu: QemuInvocationSummary,
    pub binary: MeasuredBinarySummary,
    pub counter_artifact: ExternalCounterArtifact,
    pub serial: SerialEvidenceSummary,
    pub verdict: MeasurementVerdict,
    pub failure_reason: Option<FailureReason>,
}
