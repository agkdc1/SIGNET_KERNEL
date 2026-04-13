use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioManifest {
    pub version: u32,
    pub scenarios: Vec<ScenarioDefinition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioDefinition {
    pub id: String,
    pub description: String,
    pub machine: String,
    pub cpu: String,
    pub memory: String,
    pub timeout_ms: u64,
    #[serde(default)]
    pub execution_budget: Option<ExecutionBudget>,
    pub expected: EvidenceExpectation,
    pub symbol_sets: SymbolSets,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionBudget {
    #[serde(default)]
    pub max_trace_instructions: Option<u64>,
    #[serde(default)]
    pub max_evidence_events: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceExpectation {
    pub required_labels: Vec<String>,
    pub forbidden_labels: Vec<String>,
    pub terminal_success_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolSets {
    pub hotpath: Vec<String>,
    pub slowpath: Vec<String>,
    pub scheduler: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceEvent {
    pub sequence: u32,
    pub kind: String,
    pub code_hex: String,
    pub label: String,
    pub raw_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolTrace {
    pub symbol: String,
    pub start_address_hex: String,
    pub instruction_count_static: u64,
    pub executed_instructions: u64,
    pub executed_addresses_hex: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunClassification {
    pub fastpath_success: bool,
    pub accidental_slowpath: bool,
    pub scheduler_entry: bool,
    pub missing_required_labels: Vec<String>,
    pub forbidden_labels_seen: Vec<String>,
    pub slowpath_symbols_hit: Vec<String>,
    pub scheduler_symbols_hit: Vec<String>,
    pub budget_violations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunArtifact {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub scenario_id: String,
    pub description: String,
    pub qemu_command: Vec<String>,
    pub serial_log_path: String,
    pub trace_log_path: String,
    pub disassembly_path: String,
    pub evidence: Vec<EvidenceEvent>,
    pub classification: RunClassification,
    pub symbol_traces: Vec<SymbolTrace>,
    pub warnings: Vec<String>,
}
