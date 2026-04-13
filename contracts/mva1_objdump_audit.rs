use serde::{Deserialize, Serialize};

pub const MVA1_OBJDUMP_AUDIT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObjdumpAuditVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObjdumpBoundaryKind {
    Section,
    Symbol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObjdumpFenceObligationKind {
    FenceFull,
    FenceAcqRel,
    FenceLoadLoad,
    FenceISync,
    SfenceVma,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjdumpFencePatternRequirement {
    pub id: String,
    pub obligation: ObjdumpFenceObligationKind,
    pub accepted_patterns: Vec<String>,
    pub min_count: u32,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjdumpAuditRule {
    pub id: String,
    pub description: String,
    pub boundary_kind: ObjdumpBoundaryKind,
    pub boundary_name: String,
    pub requirements: Vec<ObjdumpFencePatternRequirement>,
    pub proof_assumption_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjdumpAuditRuleManifest {
    pub schema_version: u32,
    pub rules: Vec<ObjdumpAuditRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjdumpObservedInstruction {
    pub address_hex: String,
    pub mnemonic: String,
    pub operands: String,
    pub normalized: String,
    pub raw_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjdumpRequirementResult {
    pub requirement_id: String,
    pub obligation: ObjdumpFenceObligationKind,
    pub min_count: u32,
    pub observed_count: u32,
    pub accepted_patterns: Vec<String>,
    pub matched_instructions: Vec<ObjdumpObservedInstruction>,
    pub verdict: ObjdumpAuditVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjdumpSymbolBoundary {
    pub kind: ObjdumpBoundaryKind,
    pub name: String,
    pub start_address_hex: String,
    pub end_address_hex: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjdumpRuleResult {
    pub rule_id: String,
    pub description: String,
    pub boundary: Option<ObjdumpSymbolBoundary>,
    pub requirement_results: Vec<ObjdumpRequirementResult>,
    pub verdict: ObjdumpAuditVerdict,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjdumpAuditReport {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub verdict: ObjdumpAuditVerdict,
    pub elf_path: String,
    pub elf_sha256: String,
    pub objdump_program: String,
    pub rule_manifest_path: String,
    pub symbol_table_path: String,
    pub section_headers_path: String,
    pub disassembly_dir: String,
    pub rule_results: Vec<ObjdumpRuleResult>,
    pub notes: Vec<String>,
}
