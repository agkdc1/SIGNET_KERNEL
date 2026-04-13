#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;

#[path = "../../contracts/mva1_fence_verification_rules.rs"]
pub mod contracts;

use contracts::{
    validate_fence_verification_report, BasicBlockEvidence, FenceAuditVerdict,
    FenceInstructionEvidence, FenceObligationKind, FenceRuleKind, FenceRuleResult,
    FenceVerificationReport, FenceVerificationRule, MVA1_FENCE_VERIFICATION_RULES_SCHEMA_VERSION,
};

const DEFAULT_ARTIFACTS_DIR: &str = "artifacts/latest";
const DEFAULT_RULES_FILE: &str = "rules.json";
const REPORT_FILE: &str = "report.json";
const SUMMARY_FILE: &str = "summary.md";
const DEFAULT_DISASSEMBLY_FILE: &str = "disassembly.fixture.objdump";

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
    #[arg(long)]
    pub disassembly: Option<PathBuf>,
    #[arg(long)]
    pub rules: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub write_default_rules: bool,
}

#[derive(Debug)]
pub enum FenceAuditError {
    Contract(String),
    InvalidConfig(String),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    ParseDisassembly {
        line: String,
        detail: String,
    },
    Time(std::time::SystemTimeError),
}

impl fmt::Display for FenceAuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(detail) => write!(f, "contract validation failed: {detail}"),
            Self::InvalidConfig(detail) => write!(f, "invalid fence audit config: {detail}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(
                    f,
                    "failed to parse or write JSON at {}: {source}",
                    path.display()
                )
            }
            Self::ParseDisassembly { line, detail } => {
                write!(f, "failed to parse disassembly line `{line}`: {detail}")
            }
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for FenceAuditError {}

pub fn run(cli: Cli) -> Result<FenceVerificationReport, FenceAuditError> {
    let component_root = component_root()?;
    let artifacts_dir = absolutize(&component_root, &cli.artifacts_dir);
    fs::create_dir_all(&artifacts_dir).map_err(|source| FenceAuditError::Io {
        path: artifacts_dir.clone(),
        source,
    })?;

    let disassembly_path = match cli.disassembly {
        Some(path) => absolutize(&component_root, &path),
        None => write_default_disassembly_fixture(&artifacts_dir)?,
    };
    let rules_path = match cli.rules {
        Some(path) => absolutize(&component_root, &path),
        None => artifacts_dir.join(DEFAULT_RULES_FILE),
    };

    if cli.write_default_rules || !rules_path.is_file() {
        write_json(&rules_path, &default_rules())?;
    }

    let disassembly_text =
        fs::read_to_string(&disassembly_path).map_err(|source| FenceAuditError::Io {
            path: disassembly_path.clone(),
            source,
        })?;
    let rule_text = fs::read_to_string(&rules_path).map_err(|source| FenceAuditError::Io {
        path: rules_path.clone(),
        source,
    })?;
    let rules: Vec<FenceVerificationRule> =
        serde_json::from_str(&rule_text).map_err(|source| FenceAuditError::Json {
            path: rules_path.clone(),
            source,
        })?;

    let disassembly = parse_disassembly(&disassembly_text)?;
    let basic_block_count = disassembly
        .symbols
        .values()
        .map(|symbol| symbol.basic_blocks.len())
        .sum();
    let results = evaluate_rules(&disassembly, &rules);
    let verdict = aggregate_verdict(&results);
    let generated_at = generated_at_now()?;
    let report = FenceVerificationReport {
        schema_version: MVA1_FENCE_VERIFICATION_RULES_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        verdict,
        disassembly_path: disassembly_path.display().to_string(),
        rules_path: rules_path.display().to_string(),
        symbol_count: disassembly.symbols.len(),
        basic_block_count,
        rules,
        results,
        notes: vec![
            "Acceptance is based on symbol-bounded disassembly only.".to_string(),
            "DWARF/source annotations are retained solely as diagnostic context.".to_string(),
        ],
    };
    validate_fence_verification_report(&report)
        .map_err(|error| FenceAuditError::Contract(format!("{error:?}")))?;

    let report_path = artifacts_dir.join(REPORT_FILE);
    let summary_path = artifacts_dir.join(SUMMARY_FILE);
    write_json(&report_path, &report)?;
    fs::write(&summary_path, render_summary(&report)).map_err(|source| FenceAuditError::Io {
        path: summary_path,
        source,
    })?;

    Ok(report)
}

#[derive(Debug, Clone)]
struct GeneratedAt {
    unix_seconds: u64,
    utc_iso8601: String,
}

fn generated_at_now() -> Result<GeneratedAt, FenceAuditError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(FenceAuditError::Time)?
        .as_secs();
    Ok(GeneratedAt {
        unix_seconds,
        utc_iso8601: format!("{unix_seconds}s since Unix epoch"),
    })
}

#[derive(Debug, Clone)]
pub struct ParsedDisassembly {
    symbols: BTreeMap<String, SymbolDisassembly>,
    dwarf_context: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
struct SymbolDisassembly {
    name: String,
    instructions: Vec<Instruction>,
    basic_blocks: Vec<BasicBlock>,
}

#[derive(Debug, Clone)]
struct BasicBlock {
    id: String,
    symbol: String,
    start: u64,
    end: u64,
    instruction_indexes: Vec<usize>,
}

#[derive(Debug, Clone)]
struct Instruction {
    address: u64,
    mnemonic: String,
    operands: String,
    raw_line: String,
}

impl Instruction {
    fn is_fence(&self) -> bool {
        matches!(self.mnemonic.as_str(), "fence" | "fence.i" | "sfence.vma")
    }

    fn is_load(&self) -> bool {
        let mnemonic = normalize_memory_mnemonic(&self.mnemonic);
        matches!(
            mnemonic.as_str(),
            "lb" | "lbu"
                | "lh"
                | "lhu"
                | "lw"
                | "lwu"
                | "ld"
                | "flw"
                | "fld"
                | "lr"
                | "amoadd"
                | "amoand"
                | "amoor"
                | "amoxor"
                | "amoswap"
                | "amomin"
                | "amomax"
                | "amominu"
                | "amomaxu"
        )
    }

    fn is_store(&self) -> bool {
        let mnemonic = normalize_memory_mnemonic(&self.mnemonic);
        matches!(
            mnemonic.as_str(),
            "sb" | "sh"
                | "sw"
                | "sd"
                | "fsw"
                | "fsd"
                | "sc"
                | "amoadd"
                | "amoand"
                | "amoor"
                | "amoxor"
                | "amoswap"
                | "amomin"
                | "amomax"
                | "amominu"
                | "amomaxu"
        )
    }

    fn is_control_flow_terminator(&self) -> bool {
        matches!(
            self.mnemonic.as_str(),
            "j" | "jal"
                | "jalr"
                | "ret"
                | "jr"
                | "beq"
                | "bne"
                | "blt"
                | "bge"
                | "bltu"
                | "bgeu"
                | "c.j"
                | "c.jal"
                | "c.jr"
                | "c.jalr"
                | "c.beqz"
                | "c.bnez"
                | "mret"
                | "sret"
                | "uret"
        )
    }

    fn fence_satisfies(&self, obligation: FenceObligationKind) -> bool {
        match obligation {
            FenceObligationKind::FenceFull => {
                self.mnemonic == "fence"
                    && matches!(
                        normalized_operands(&self.operands).as_str(),
                        "iorw,iorw" | "rw,rw"
                    )
            }
            FenceObligationKind::FenceAcqRel => {
                self.mnemonic == "fence"
                    && matches!(
                        normalized_operands(&self.operands).as_str(),
                        "rw,rw" | "iorw,iorw"
                    )
            }
            FenceObligationKind::FenceLoadLoad => {
                self.mnemonic == "fence"
                    && matches!(
                        normalized_operands(&self.operands).as_str(),
                        "r,r" | "rw,rw" | "iorw,iorw"
                    )
            }
            FenceObligationKind::FenceISync => {
                self.mnemonic == "fence.i" || self.mnemonic == "sfence.vma"
            }
        }
    }
}

pub fn parse_disassembly(text: &str) -> Result<ParsedDisassembly, FenceAuditError> {
    let mut symbols = BTreeMap::<String, SymbolDisassembly>::new();
    let mut current_symbol: Option<String> = None;
    let mut pending_dwarf_context = Vec::<String>::new();
    let mut dwarf_context = BTreeMap::<String, Vec<String>>::new();

    for line in text.lines() {
        if let Some((address, symbol_name)) = parse_symbol_header(line)? {
            let symbol = SymbolDisassembly {
                name: symbol_name.clone(),
                instructions: Vec::new(),
                basic_blocks: Vec::new(),
            };
            symbols.insert(symbol_name.clone(), symbol);
            dwarf_context.insert(
                symbol_name.clone(),
                std::mem::take(&mut pending_dwarf_context),
            );
            current_symbol = Some(symbol_name);
            let _ = address;
            continue;
        }

        if let Some(instruction) = parse_instruction(line)? {
            if let Some(symbol_name) = &current_symbol {
                if let Some(symbol) = symbols.get_mut(symbol_name) {
                    symbol.instructions.push(instruction);
                }
            }
            continue;
        }

        if looks_like_dwarf_context(line) {
            if let Some(symbol_name) = &current_symbol {
                dwarf_context
                    .entry(symbol_name.clone())
                    .or_default()
                    .push(line.trim().to_string());
            } else {
                pending_dwarf_context.push(line.trim().to_string());
            }
        }
    }

    for symbol in symbols.values_mut() {
        symbol.basic_blocks = build_basic_blocks(symbol);
    }

    Ok(ParsedDisassembly {
        symbols,
        dwarf_context,
    })
}

fn parse_symbol_header(line: &str) -> Result<Option<(u64, String)>, FenceAuditError> {
    let trimmed = line.trim();
    if !trimmed.ends_with(">:") || !trimmed.contains('<') {
        return Ok(None);
    }
    let Some((address_hex, rest)) = trimmed.split_once('<') else {
        return Ok(None);
    };
    let symbol = rest.trim_end_matches(">:").to_string();
    let Some(address_hex) = normalize_hex_address(address_hex) else {
        return Ok(None);
    };
    let address =
        u64::from_str_radix(address_hex, 16).map_err(|_| FenceAuditError::ParseDisassembly {
            line: line.to_string(),
            detail: "symbol address is not hexadecimal".to_string(),
        })?;
    Ok(Some((address, symbol)))
}

fn parse_instruction(line: &str) -> Result<Option<Instruction>, FenceAuditError> {
    let trimmed = line.trim_start();
    let Some((address_hex, rest)) = trimmed.split_once(':') else {
        return Ok(None);
    };
    let Some(address_hex) = normalize_hex_address(address_hex) else {
        return Ok(None);
    };
    let address =
        u64::from_str_radix(address_hex, 16).map_err(|_| FenceAuditError::ParseDisassembly {
            line: line.to_string(),
            detail: "instruction address is not hexadecimal".to_string(),
        })?;
    let without_bytes = strip_objdump_bytes(rest.trim_start());
    if without_bytes.is_empty() {
        return Ok(None);
    }
    let (mnemonic, operands) = split_mnemonic_operands(without_bytes);
    if mnemonic.is_empty() {
        return Ok(None);
    }
    Ok(Some(Instruction {
        address,
        mnemonic: mnemonic.to_string(),
        operands: operands.to_string(),
        raw_line: line.to_string(),
    }))
}

fn strip_objdump_bytes(rest: &str) -> &str {
    let mut remaining = rest;
    loop {
        let trimmed = remaining.trim_start();
        let Some(candidate_end) = trimmed.find(char::is_whitespace) else {
            return if is_objdump_byte_token(trimmed) {
                ""
            } else {
                trimmed
            };
        };
        let candidate = &trimmed[..candidate_end];
        let suffix = &trimmed[candidate_end..];
        let candidate = candidate.trim_end_matches(':');
        let is_hex_byte_word = candidate.len() >= 2
            && candidate.len() <= 8
            && candidate.len().is_multiple_of(2)
            && candidate.chars().all(|ch| ch.is_ascii_hexdigit());
        if !is_hex_byte_word {
            return trimmed;
        }
        remaining = suffix;
    }
}

fn is_objdump_byte_token(candidate: &str) -> bool {
    let candidate = candidate.trim_end_matches(':');
    candidate.len() >= 2
        && candidate.len() <= 8
        && candidate.len().is_multiple_of(2)
        && candidate.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn normalize_hex_address(address_field: &str) -> Option<&str> {
    let address = address_field
        .trim()
        .strip_prefix("0x")
        .unwrap_or_else(|| address_field.trim());
    if address.is_empty() || !address.chars().all(|ch| ch.is_ascii_hexdigit()) {
        None
    } else {
        Some(address)
    }
}

fn split_mnemonic_operands(text: &str) -> (&str, &str) {
    match text.split_once(char::is_whitespace) {
        Some((mnemonic, operands)) => (mnemonic.trim(), operands.trim()),
        None => (text.trim(), ""),
    }
}

fn build_basic_blocks(symbol: &SymbolDisassembly) -> Vec<BasicBlock> {
    if symbol.instructions.is_empty() {
        return Vec::new();
    }

    let mut starts = BTreeSet::<usize>::new();
    starts.insert(0);
    let address_to_index = symbol
        .instructions
        .iter()
        .enumerate()
        .map(|(index, instruction)| (instruction.address, index))
        .collect::<BTreeMap<_, _>>();

    for (index, instruction) in symbol.instructions.iter().enumerate() {
        if instruction.is_control_flow_terminator() && index + 1 < symbol.instructions.len() {
            starts.insert(index + 1);
        }
        for target in parse_branch_targets(&instruction.operands) {
            if let Some(target_index) = address_to_index.get(&target) {
                starts.insert(*target_index);
            }
        }
    }

    let start_indexes = starts.into_iter().collect::<Vec<_>>();
    let mut blocks = Vec::new();
    for (block_index, start_index) in start_indexes.iter().enumerate() {
        let end_exclusive = start_indexes
            .get(block_index + 1)
            .copied()
            .unwrap_or(symbol.instructions.len());
        let indexes = (*start_index..end_exclusive).collect::<Vec<_>>();
        let Some(first_index) = indexes.first().copied() else {
            continue;
        };
        let Some(last_index) = indexes.last().copied() else {
            continue;
        };
        let first = &symbol.instructions[first_index];
        let last = &symbol.instructions[last_index];
        blocks.push(BasicBlock {
            id: format!("{}::bb{block_index}", symbol.name),
            symbol: symbol.name.clone(),
            start: first.address,
            end: last.address,
            instruction_indexes: indexes,
        });
    }
    blocks
}

fn parse_branch_targets(operands: &str) -> Vec<u64> {
    operands
        .split(|ch: char| ch == ',' || ch.is_ascii_whitespace())
        .filter_map(|token| {
            let trimmed = token.trim().trim_start_matches("0x");
            if trimmed.is_empty() {
                return None;
            }
            u64::from_str_radix(trimmed, 16).ok()
        })
        .collect()
}

fn looks_like_dwarf_context(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.ends_with(".rs:")
        || trimmed.contains(".rs:")
        || trimmed.contains(".S:")
        || trimmed.contains(".c:")
        || trimmed.starts_with('/')
        || trimmed.starts_with("../")
}

fn evaluate_rules(
    disassembly: &ParsedDisassembly,
    rules: &[FenceVerificationRule],
) -> Vec<FenceRuleResult> {
    rules
        .iter()
        .map(|rule| evaluate_rule(disassembly, rule))
        .collect()
}

fn evaluate_rule(disassembly: &ParsedDisassembly, rule: &FenceVerificationRule) -> FenceRuleResult {
    let Some(symbol) = disassembly.symbols.get(&rule.symbol) else {
        return FenceRuleResult {
            rule_id: rule.rule_id.clone(),
            symbol: rule.symbol.clone(),
            obligation: rule.obligation,
            rule_kind: rule.rule_kind,
            verdict: FenceAuditVerdict::Fail,
            matching_blocks: Vec::new(),
            diagnostics: vec![format!(
                "symbol `{}` was not present in disassembly",
                rule.symbol
            )],
            dwarf_diagnostic_context: disassembly
                .dwarf_context
                .get(&rule.symbol)
                .cloned()
                .unwrap_or_default(),
        };
    };

    match rule.rule_kind {
        FenceRuleKind::RequiredInSymbol => evaluate_required_in_symbol(disassembly, rule, symbol),
        FenceRuleKind::RequiredInEveryBasicBlock => {
            evaluate_required_in_every_basic_block(disassembly, rule, symbol)
        }
        FenceRuleKind::BeforeFirstStore => {
            evaluate_before_first_memory(disassembly, rule, symbol, MemoryAccessKind::Store)
        }
        FenceRuleKind::BeforeFirstLoad => {
            evaluate_before_first_memory(disassembly, rule, symbol, MemoryAccessKind::Load)
        }
        FenceRuleKind::BetweenLoads => evaluate_between_loads(disassembly, rule, symbol),
        FenceRuleKind::BetweenLoadAndStore => {
            evaluate_between_load_and_store(disassembly, rule, symbol)
        }
    }
}

fn evaluate_required_in_symbol(
    disassembly: &ParsedDisassembly,
    rule: &FenceVerificationRule,
    symbol: &SymbolDisassembly,
) -> FenceRuleResult {
    let matching_blocks = symbol
        .basic_blocks
        .iter()
        .filter(|block| block_has_matching_fence(symbol, block, rule.obligation))
        .map(|block| block_evidence(symbol, block))
        .collect::<Vec<_>>();
    let verdict = if matching_blocks.is_empty() {
        FenceAuditVerdict::Fail
    } else {
        FenceAuditVerdict::Pass
    };
    let diagnostics = if matching_blocks.is_empty() {
        vec![format!(
            "no {} fence pattern found in symbol `{}`",
            rule.obligation.as_str(),
            rule.symbol
        )]
    } else {
        Vec::new()
    };
    result(disassembly, rule, verdict, matching_blocks, diagnostics)
}

fn evaluate_required_in_every_basic_block(
    disassembly: &ParsedDisassembly,
    rule: &FenceVerificationRule,
    symbol: &SymbolDisassembly,
) -> FenceRuleResult {
    let mut matching_blocks = Vec::new();
    let mut missing = Vec::new();
    for block in &symbol.basic_blocks {
        if block_has_matching_fence(symbol, block, rule.obligation) {
            matching_blocks.push(block_evidence(symbol, block));
        } else {
            missing.push(block.id.clone());
        }
    }
    let verdict = if missing.is_empty() {
        FenceAuditVerdict::Pass
    } else {
        FenceAuditVerdict::Fail
    };
    let diagnostics = missing
        .into_iter()
        .map(|block| {
            format!(
                "basic block `{block}` has no {} fence pattern",
                rule.obligation.as_str()
            )
        })
        .collect();
    result(disassembly, rule, verdict, matching_blocks, diagnostics)
}

#[derive(Debug, Clone, Copy)]
enum MemoryAccessKind {
    Load,
    Store,
}

fn evaluate_before_first_memory(
    disassembly: &ParsedDisassembly,
    rule: &FenceVerificationRule,
    symbol: &SymbolDisassembly,
    access: MemoryAccessKind,
) -> FenceRuleResult {
    let Some(first_memory_index) =
        symbol
            .instructions
            .iter()
            .position(|instruction| match access {
                MemoryAccessKind::Load => instruction.is_load(),
                MemoryAccessKind::Store => instruction.is_store(),
            })
    else {
        return result(
            disassembly,
            rule,
            FenceAuditVerdict::NotApplicable,
            Vec::new(),
            vec!["symbol has no matching memory access".to_string()],
        );
    };
    let has_prior_fence = symbol
        .instructions
        .iter()
        .take(first_memory_index)
        .any(|instruction| instruction.fence_satisfies(rule.obligation));
    let block = block_containing_instruction(symbol, first_memory_index)
        .map(|block| block_evidence(symbol, block))
        .into_iter()
        .collect::<Vec<_>>();
    let verdict = if has_prior_fence {
        FenceAuditVerdict::Pass
    } else {
        FenceAuditVerdict::Fail
    };
    let diagnostics = if has_prior_fence {
        Vec::new()
    } else {
        vec![format!(
            "first {:?} in symbol `{}` is not preceded by a {} fence",
            access,
            symbol.name,
            rule.obligation.as_str()
        )]
    };
    result(disassembly, rule, verdict, block, diagnostics)
}

fn evaluate_between_loads(
    disassembly: &ParsedDisassembly,
    rule: &FenceVerificationRule,
    symbol: &SymbolDisassembly,
) -> FenceRuleResult {
    let load_indexes = symbol
        .instructions
        .iter()
        .enumerate()
        .filter(|(_, instruction)| instruction.is_load())
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    let (Some(first_load), Some(second_load)) = (load_indexes.first(), load_indexes.get(1)) else {
        return result(
            disassembly,
            rule,
            FenceAuditVerdict::NotApplicable,
            Vec::new(),
            vec!["symbol has fewer than two load instructions".to_string()],
        );
    };
    let has_between_fence = symbol
        .instructions
        .iter()
        .skip(*first_load + 1)
        .take(second_load.saturating_sub(*first_load + 1))
        .any(|instruction| instruction.fence_satisfies(rule.obligation));
    let block = block_containing_instruction(symbol, *second_load)
        .map(|block| block_evidence(symbol, block))
        .into_iter()
        .collect::<Vec<_>>();
    let verdict = if has_between_fence {
        FenceAuditVerdict::Pass
    } else {
        FenceAuditVerdict::Fail
    };
    let diagnostics = if has_between_fence {
        Vec::new()
    } else {
        vec![format!(
            "load/load path in symbol `{}` is missing a {} fence",
            symbol.name,
            rule.obligation.as_str()
        )]
    };
    result(disassembly, rule, verdict, block, diagnostics)
}

fn evaluate_between_load_and_store(
    disassembly: &ParsedDisassembly,
    rule: &FenceVerificationRule,
    symbol: &SymbolDisassembly,
) -> FenceRuleResult {
    let Some(first_load) = symbol.instructions.iter().position(Instruction::is_load) else {
        return result(
            disassembly,
            rule,
            FenceAuditVerdict::NotApplicable,
            Vec::new(),
            vec!["symbol has no load instruction".to_string()],
        );
    };
    let Some(first_store_after_load) = symbol
        .instructions
        .iter()
        .enumerate()
        .skip(first_load + 1)
        .find(|(_, instruction)| instruction.is_store())
        .map(|(index, _)| index)
    else {
        return result(
            disassembly,
            rule,
            FenceAuditVerdict::NotApplicable,
            Vec::new(),
            vec!["symbol has no store after its first load".to_string()],
        );
    };
    let has_between_fence = symbol
        .instructions
        .iter()
        .skip(first_load + 1)
        .take(first_store_after_load.saturating_sub(first_load + 1))
        .any(|instruction| instruction.fence_satisfies(rule.obligation));
    let block = block_containing_instruction(symbol, first_store_after_load)
        .map(|block| block_evidence(symbol, block))
        .into_iter()
        .collect::<Vec<_>>();
    let verdict = if has_between_fence {
        FenceAuditVerdict::Pass
    } else {
        FenceAuditVerdict::Fail
    };
    let diagnostics = if has_between_fence {
        Vec::new()
    } else {
        vec![format!(
            "load-to-store path in symbol `{}` is missing a {} fence",
            symbol.name,
            rule.obligation.as_str()
        )]
    };
    result(disassembly, rule, verdict, block, diagnostics)
}

fn result(
    disassembly: &ParsedDisassembly,
    rule: &FenceVerificationRule,
    verdict: FenceAuditVerdict,
    matching_blocks: Vec<BasicBlockEvidence>,
    diagnostics: Vec<String>,
) -> FenceRuleResult {
    FenceRuleResult {
        rule_id: rule.rule_id.clone(),
        symbol: rule.symbol.clone(),
        obligation: rule.obligation,
        rule_kind: rule.rule_kind,
        verdict,
        matching_blocks,
        diagnostics,
        dwarf_diagnostic_context: disassembly
            .dwarf_context
            .get(&rule.symbol)
            .cloned()
            .unwrap_or_default(),
    }
}

fn block_containing_instruction(symbol: &SymbolDisassembly, index: usize) -> Option<&BasicBlock> {
    symbol
        .basic_blocks
        .iter()
        .find(|block| block.instruction_indexes.contains(&index))
}

fn block_has_matching_fence(
    symbol: &SymbolDisassembly,
    block: &BasicBlock,
    obligation: FenceObligationKind,
) -> bool {
    block
        .instruction_indexes
        .iter()
        .filter_map(|index| symbol.instructions.get(*index))
        .any(|instruction| instruction.fence_satisfies(obligation))
}

fn block_evidence(symbol: &SymbolDisassembly, block: &BasicBlock) -> BasicBlockEvidence {
    let fence_instructions = block
        .instruction_indexes
        .iter()
        .filter_map(|index| symbol.instructions.get(*index))
        .filter(|instruction| instruction.is_fence())
        .map(|instruction| FenceInstructionEvidence {
            address_hex: address_hex(instruction.address),
            mnemonic: instruction.mnemonic.clone(),
            operands: instruction.operands.clone(),
            raw_line: instruction.raw_line.clone(),
        })
        .collect();
    BasicBlockEvidence {
        block_id: block.id.clone(),
        symbol: block.symbol.clone(),
        start_address_hex: address_hex(block.start),
        end_address_hex: address_hex(block.end),
        instruction_count: block.instruction_indexes.len(),
        fence_instructions,
    }
}

fn aggregate_verdict(results: &[FenceRuleResult]) -> FenceAuditVerdict {
    if results
        .iter()
        .any(|result| result.verdict == FenceAuditVerdict::Fail)
    {
        FenceAuditVerdict::Fail
    } else if results
        .iter()
        .any(|result| result.verdict == FenceAuditVerdict::Pass)
    {
        FenceAuditVerdict::Pass
    } else {
        FenceAuditVerdict::NotApplicable
    }
}

fn default_rules() -> Vec<FenceVerificationRule> {
    vec![
        FenceVerificationRule {
            rule_id: "mva1.fencefull.required-in-symbol".to_string(),
            symbol: "mva1_demo_full_fence".to_string(),
            obligation: FenceObligationKind::FenceFull,
            rule_kind: FenceRuleKind::RequiredInSymbol,
            rationale: "FenceFull obligations require a full data barrier pattern in the final symbol-bounded disassembly.".to_string(),
        },
        FenceVerificationRule {
            rule_id: "mva1.acqrel.before-store".to_string(),
            symbol: "mva1_demo_acqrel_store".to_string(),
            obligation: FenceObligationKind::FenceAcqRel,
            rule_kind: FenceRuleKind::BeforeFirstStore,
            rationale: "Acquire/release publication must be visible before the first store in the audited block.".to_string(),
        },
        FenceVerificationRule {
            rule_id: "mva1.loadload.required-in-block".to_string(),
            symbol: "mva1_demo_loadload".to_string(),
            obligation: FenceObligationKind::FenceLoadLoad,
            rule_kind: FenceRuleKind::BetweenLoads,
            rationale: "Fastpath load/load handoff checks must show a load/load-or-stronger barrier in disassembly.".to_string(),
        },
        FenceVerificationRule {
            rule_id: "mva1.isync.required-in-symbol".to_string(),
            symbol: "mva1_demo_isync".to_string(),
            obligation: FenceObligationKind::FenceISync,
            rule_kind: FenceRuleKind::RequiredInSymbol,
            rationale: "Instruction/translation synchronization obligations require fence.i or sfence.vma in the final symbol range.".to_string(),
        },
    ]
}

fn write_default_disassembly_fixture(artifacts_dir: &Path) -> Result<PathBuf, FenceAuditError> {
    let path = artifacts_dir.join(DEFAULT_DISASSEMBLY_FILE);
    fs::write(&path, default_disassembly_fixture()).map_err(|source| FenceAuditError::Io {
        path: path.clone(),
        source,
    })?;
    Ok(path)
}

fn default_disassembly_fixture() -> &'static str {
    r#"
0000000080201000 <mva1_demo_full_fence>:
    80201000: 0330000f           fence rw,rw
    80201004: 8082               ret

0000000080201010 <mva1_demo_acqrel_store>:
    80201010: 0330000f           fence rw,rw
    80201014: e10c               c.sd a1,0(a0)
    80201016: 8082               ret

0000000080201020 <mva1_demo_loadload>:
    80201020: 6108               c.ld a0,0(a0)
    80201022: 0230000f           fence r,r
    80201026: 618c               c.ld a1,0(a1)
    80201028: 8082               ret

0000000080201030 <mva1_demo_isync>:
    80201030: 12000073           sfence.vma
    80201034: 8082               ret
"#
}

fn normalized_operands(operands: &str) -> String {
    operands
        .split('#')
        .next()
        .unwrap_or("")
        .split('<')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn normalize_memory_mnemonic(mnemonic: &str) -> String {
    let normalized = match mnemonic {
        "c.lw" | "c.lwsp" => "lw",
        "c.ld" | "c.ldsp" => "ld",
        "c.flw" | "c.flwsp" => "flw",
        "c.fld" | "c.fldsp" => "fld",
        "c.sw" | "c.swsp" => "sw",
        "c.sd" | "c.sdsp" => "sd",
        "c.fsw" | "c.fswsp" => "fsw",
        "c.fsd" | "c.fsdsp" => "fsd",
        _ => strip_width_suffix(mnemonic),
    };
    normalized.to_string()
}

fn strip_width_suffix(mnemonic: &str) -> &str {
    let Some((base, suffix)) = mnemonic.split_once('.') else {
        return mnemonic;
    };
    if matches!(suffix, "w" | "d" | "aq" | "rl" | "aqrl") {
        base
    } else {
        mnemonic
    }
}

fn address_hex(address: u64) -> String {
    format!("0x{address:016x}")
}

fn component_root() -> Result<PathBuf, FenceAuditError> {
    Ok(PathBuf::from(env!("CARGO_MANIFEST_DIR")))
}

fn absolutize(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), FenceAuditError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| FenceAuditError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, json).map_err(|source| FenceAuditError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn render_summary(report: &FenceVerificationReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# MVA-1 Fence Verification Rules\n");
    let _ = writeln!(out, "- verdict: `{:?}`", report.verdict);
    let _ = writeln!(out, "- disassembly: `{}`", report.disassembly_path);
    let _ = writeln!(out, "- rules: `{}`", report.rules_path);
    let _ = writeln!(out, "- symbols: `{}`", report.symbol_count);
    let _ = writeln!(out, "- basic_blocks: `{}`", report.basic_block_count);
    let _ = writeln!(out, "\n## Rule Results\n");
    for result in &report.results {
        let _ = writeln!(
            out,
            "- `{}`: `{:?}` symbol=`{}` obligation=`{}` rule=`{}`",
            result.rule_id,
            result.verdict,
            result.symbol,
            result.obligation.as_str(),
            result.rule_kind.as_str()
        );
        for diagnostic in &result.diagnostics {
            let _ = writeln!(out, "  - diagnostic: {diagnostic}");
        }
        for block in &result.matching_blocks {
            let _ = writeln!(
                out,
                "  - block `{}` {}..{} fences={}",
                block.block_id,
                block.start_address_hex,
                block.end_address_hex,
                block.fence_instructions.len()
            );
        }
    }
    let _ = writeln!(out, "\n## Acceptance Boundary\n");
    for note in &report.notes {
        let _ = writeln!(out, "- {note}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_symbols_and_blocks_without_dwarf_dependency() {
        let parsed = parse_disassembly(default_disassembly_fixture()).unwrap_or_else(|error| {
            panic!("parse failed: {error}");
        });
        assert_eq!(parsed.symbols.len(), 4);
        assert!(parsed.symbols.contains_key("mva1_demo_full_fence"));
        assert_eq!(parsed.symbols["mva1_demo_loadload"].basic_blocks.len(), 1);
    }

    #[test]
    fn default_rules_pass_against_fixture() {
        let parsed = parse_disassembly(default_disassembly_fixture()).unwrap_or_else(|error| {
            panic!("parse failed: {error}");
        });
        let results = evaluate_rules(&parsed, &default_rules());
        assert_eq!(aggregate_verdict(&results), FenceAuditVerdict::Pass);
        assert!(results
            .iter()
            .all(|result| result.verdict == FenceAuditVerdict::Pass));
    }

    #[test]
    fn missing_symbol_is_failure() {
        let parsed = parse_disassembly(default_disassembly_fixture()).unwrap_or_else(|error| {
            panic!("parse failed: {error}");
        });
        let rule = FenceVerificationRule {
            rule_id: "missing".to_string(),
            symbol: "not_present".to_string(),
            obligation: FenceObligationKind::FenceFull,
            rule_kind: FenceRuleKind::RequiredInSymbol,
            rationale: "test".to_string(),
        };
        let result = evaluate_rule(&parsed, &rule);
        assert_eq!(result.verdict, FenceAuditVerdict::Fail);
    }

    #[test]
    fn stronger_fences_satisfy_loadload() {
        let instruction = Instruction {
            address: 0,
            mnemonic: "fence".to_string(),
            operands: "iorw, iorw".to_string(),
            raw_line: String::new(),
        };
        assert!(instruction.fence_satisfies(FenceObligationKind::FenceLoadLoad));
    }

    #[test]
    fn compressed_memory_instructions_are_classified() {
        let load = Instruction {
            address: 0,
            mnemonic: "c.ld".to_string(),
            operands: "a0,0(a1)".to_string(),
            raw_line: String::new(),
        };
        let store = Instruction {
            address: 2,
            mnemonic: "c.sd".to_string(),
            operands: "a0,0(a1)".to_string(),
            raw_line: String::new(),
        };
        assert!(load.is_load());
        assert!(!load.is_store());
        assert!(store.is_store());
        assert!(!store.is_load());
    }

    #[test]
    fn parses_gnu_and_llvm_objdump_spacing_variants() {
        let fixture = r#"
0000000080202000 <gnu_style>:
    80202000: 0f 00 30 03           fence   rw, rw
    80202004: 8082                  ret

0x0000000080202010 <llvm_style>:
0x80202010: 0330000f        fence	rw, rw
0x80202014: e10c            c.sd	a1, 0(a0)
"#;
        let parsed = parse_disassembly(fixture).unwrap_or_else(|error| {
            panic!("parse failed: {error}");
        });
        assert_eq!(
            parsed.symbols["gnu_style"].instructions[0].mnemonic,
            "fence"
        );
        assert_eq!(
            parsed.symbols["llvm_style"].instructions[1].mnemonic,
            "c.sd"
        );
        assert!(parsed.symbols["llvm_style"].instructions[1].is_store());
    }
}
