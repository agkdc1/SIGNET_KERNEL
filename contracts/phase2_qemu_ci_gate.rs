use serde::{Deserialize, Serialize};

pub const PHASE2_QEMU_CI_GATE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckVerdict {
    Pass,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedArtifact {
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionGateResult {
    pub gate_id: String,
    pub observed: u64,
    pub threshold: u64,
    pub unit: String,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub name: String,
    pub verdict: CheckVerdict,
    pub summary: String,
    pub details: Vec<String>,
    pub artifacts: Vec<PublishedArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phase2QemuCiGateReport {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub workspace_root: String,
    pub artifacts_root: String,
    pub verdict: GateVerdict,
    pub checks: Vec<CheckReport>,
    pub regressions: Vec<RegressionGateResult>,
    pub published_artifacts: Vec<PublishedArtifact>,
}
