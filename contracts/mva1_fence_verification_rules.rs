use serde::{Deserialize, Serialize};

pub const MVA1_FENCE_VERIFICATION_RULES_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FenceAuditVerdict {
    Pass,
    Fail,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FenceObligationKind {
    FenceFull,
    FenceAcqRel,
    FenceLoadLoad,
    FenceISync,
}

impl FenceObligationKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FenceFull => "FenceFull",
            Self::FenceAcqRel => "FenceAcqRel",
            Self::FenceLoadLoad => "FenceLoadLoad",
            Self::FenceISync => "FenceISync",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FenceRuleKind {
    RequiredInSymbol,
    RequiredInEveryBasicBlock,
    BeforeFirstStore,
    BeforeFirstLoad,
    BetweenLoads,
    BetweenLoadAndStore,
}

impl FenceRuleKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequiredInSymbol => "required-in-symbol",
            Self::RequiredInEveryBasicBlock => "required-in-every-basic-block",
            Self::BeforeFirstStore => "before-first-store",
            Self::BeforeFirstLoad => "before-first-load",
            Self::BetweenLoads => "between-loads",
            Self::BetweenLoadAndStore => "between-load-and-store",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceVerificationRule {
    pub rule_id: String,
    pub symbol: String,
    pub obligation: FenceObligationKind,
    pub rule_kind: FenceRuleKind,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceInstructionEvidence {
    pub address_hex: String,
    pub mnemonic: String,
    pub operands: String,
    pub raw_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicBlockEvidence {
    pub block_id: String,
    pub symbol: String,
    pub start_address_hex: String,
    pub end_address_hex: String,
    pub instruction_count: usize,
    pub fence_instructions: Vec<FenceInstructionEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceRuleResult {
    pub rule_id: String,
    pub symbol: String,
    pub obligation: FenceObligationKind,
    pub rule_kind: FenceRuleKind,
    pub verdict: FenceAuditVerdict,
    pub matching_blocks: Vec<BasicBlockEvidence>,
    pub diagnostics: Vec<String>,
    pub dwarf_diagnostic_context: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceVerificationReport {
    pub schema_version: u32,
    pub generated_at_unix_seconds: u64,
    pub generated_at_utc: String,
    pub verdict: FenceAuditVerdict,
    pub disassembly_path: String,
    pub rules_path: String,
    pub symbol_count: usize,
    pub basic_block_count: usize,
    pub rules: Vec<FenceVerificationRule>,
    pub results: Vec<FenceRuleResult>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FenceContractError {
    UnsupportedSchema { expected: u32, observed: u32 },
    EmptyDisassemblyPath,
    EmptyRulesPath,
    EmptyRuleId,
    EmptyRuleSymbol { rule_id: String },
    EmptyRuleRationale { rule_id: String },
}

pub fn validate_fence_verification_report(
    report: &FenceVerificationReport,
) -> Result<(), FenceContractError> {
    if report.schema_version != MVA1_FENCE_VERIFICATION_RULES_SCHEMA_VERSION {
        return Err(FenceContractError::UnsupportedSchema {
            expected: MVA1_FENCE_VERIFICATION_RULES_SCHEMA_VERSION,
            observed: report.schema_version,
        });
    }
    if report.disassembly_path.is_empty() {
        return Err(FenceContractError::EmptyDisassemblyPath);
    }
    if report.rules_path.is_empty() {
        return Err(FenceContractError::EmptyRulesPath);
    }
    for rule in &report.rules {
        if rule.rule_id.is_empty() {
            return Err(FenceContractError::EmptyRuleId);
        }
        if rule.symbol.is_empty() {
            return Err(FenceContractError::EmptyRuleSymbol {
                rule_id: rule.rule_id.clone(),
            });
        }
        if rule.rationale.is_empty() {
            return Err(FenceContractError::EmptyRuleRationale {
                rule_id: rule.rule_id.clone(),
            });
        }
    }
    Ok(())
}
