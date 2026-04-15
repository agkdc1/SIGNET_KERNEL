#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use regex::Regex;
use sha2::{Digest, Sha256};

#[path = "../../contracts/mva1_objdump_audit.rs"]
pub mod contracts;

use contracts::{
    ObjdumpAuditReport, ObjdumpAuditRuleManifest, ObjdumpAuditVerdict, ObjdumpBoundaryKind,
    ObjdumpObservedInstruction, ObjdumpRequirementResult, ObjdumpRuleResult, ObjdumpSymbolBoundary,
    MVA1_OBJDUMP_AUDIT_SCHEMA_VERSION,
};

const DEFAULT_ARTIFACTS_DIR: &str = "artifacts/latest";
const DEFAULT_RULE_MANIFEST: &str = "audit-rules.json";
const REPORT_FILE: &str = "report.json";
const SUMMARY_FILE: &str = "summary.md";
const SYMBOLS_FILE: &str = "objdump-symbols.txt";
const SECTIONS_FILE: &str = "objdump-sections.txt";
const DISASSEMBLY_DIR: &str = "disassembly";

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long)]
    pub elf: PathBuf,
    #[arg(long, default_value = "objdump")]
    pub objdump: PathBuf,
    #[arg(long = "objdump-arg", allow_hyphen_values = true)]
    pub objdump_args: Vec<String>,
    #[arg(long, default_value = DEFAULT_RULE_MANIFEST)]
    pub rules: PathBuf,
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
}

#[derive(Debug)]
pub enum AuditError {
    InvalidConfig(String),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    CommandFailed {
        program: String,
        args: Vec<String>,
        code: Option<i32>,
        stderr: String,
    },
    Time(std::time::SystemTimeError),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(detail) => write!(f, "invalid audit config: {detail}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(f, "JSON failure at {}: {source}", path.display())
            }
            Self::CommandFailed {
                program,
                args,
                code,
                stderr,
            } => write!(
                f,
                "`{program} {}` failed with code {:?}: {}",
                args.join(" "),
                code,
                stderr.trim()
            ),
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for AuditError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Boundary {
    kind: ObjdumpBoundaryKind,
    name: String,
    start: u64,
    end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SectionHeader {
    name: String,
    start: u64,
    size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SymbolEntry {
    name: String,
    section: String,
    start: u64,
    size: u64,
}

pub fn run(cli: Cli) -> Result<ObjdumpAuditReport, AuditError> {
    let component_root = component_root()?;
    let artifacts_dir = absolutize(&component_root, &cli.artifacts_dir);
    let disassembly_dir = artifacts_dir.join(DISASSEMBLY_DIR);
    fs::create_dir_all(&disassembly_dir).map_err(|source| AuditError::Io {
        path: disassembly_dir.clone(),
        source,
    })?;

    let elf = absolutize(&component_root, &cli.elf);
    if !elf.is_file() {
        return Err(AuditError::InvalidConfig(format!(
            "ELF does not exist: {}",
            elf.display()
        )));
    }
    let rules_path = absolutize(&component_root, &cli.rules);
    let manifest = read_rule_manifest(&rules_path)?;
    if manifest.schema_version != MVA1_OBJDUMP_AUDIT_SCHEMA_VERSION {
        return Err(AuditError::InvalidConfig(format!(
            "unsupported rule manifest schema {}; expected {}",
            manifest.schema_version, MVA1_OBJDUMP_AUDIT_SCHEMA_VERSION
        )));
    }

    let elf_sha256 = sha256_file(&elf)?;
    let symbol_table = run_objdump_text(&cli, &["-t"], &elf)?;
    let section_headers = run_objdump_text(&cli, &["-h"], &elf)?;
    let symbol_table_path = artifacts_dir.join(SYMBOLS_FILE);
    let section_headers_path = artifacts_dir.join(SECTIONS_FILE);
    fs::write(&symbol_table_path, &symbol_table).map_err(|source| AuditError::Io {
        path: symbol_table_path.clone(),
        source,
    })?;
    fs::write(&section_headers_path, &section_headers).map_err(|source| AuditError::Io {
        path: section_headers_path.clone(),
        source,
    })?;

    let sections = parse_section_headers(&section_headers);
    let symbols = parse_symbol_table(&symbol_table);
    let mut rule_results = Vec::new();
    for rule in &manifest.rules {
        let boundary =
            resolve_boundary(rule.boundary_kind, &rule.boundary_name, &sections, &symbols);
        let result = match boundary {
            Some(boundary) => {
                let disassembly = run_disassembly(&cli, &elf, &boundary)?;
                let disassembly_path = disassembly_dir.join(format!("{}.S", sanitize_id(&rule.id)));
                fs::write(&disassembly_path, &disassembly).map_err(|source| AuditError::Io {
                    path: disassembly_path,
                    source,
                })?;
                let instructions = parse_disassembly(&disassembly);
                evaluate_rule(rule, boundary, &instructions)
            }
            None => ObjdumpRuleResult {
                rule_id: rule.id.clone(),
                description: rule.description.clone(),
                boundary: None,
                requirement_results: Vec::new(),
                verdict: ObjdumpAuditVerdict::Fail,
                notes: vec![format!(
                    "boundary {:?} `{}` not found in objdump section/symbol tables",
                    rule.boundary_kind, rule.boundary_name
                )],
            },
        };
        rule_results.push(result);
    }

    let verdict = if rule_results
        .iter()
        .all(|result| result.verdict == ObjdumpAuditVerdict::Pass)
    {
        ObjdumpAuditVerdict::Pass
    } else {
        ObjdumpAuditVerdict::Fail
    };
    let generated_at = generated_at_now()?;
    let report = ObjdumpAuditReport {
        schema_version: MVA1_OBJDUMP_AUDIT_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        verdict,
        elf_path: elf.display().to_string(),
        elf_sha256,
        objdump_program: cli.objdump.display().to_string(),
        rule_manifest_path: rules_path.display().to_string(),
        symbol_table_path: symbol_table_path.display().to_string(),
        section_headers_path: section_headers_path.display().to_string(),
        disassembly_dir: disassembly_dir.display().to_string(),
        rule_results,
        notes: vec![
            "audit uses the exact ELF supplied by --elf".to_string(),
            "DWARF line data, Rust ZST proof tokens, no_mangle anchors, and inline controls are not used as audit requirements".to_string(),
            "symbol boundary rules require the release ELF to retain the required minimal symbol table; use section boundary rules when the shipped ELF is fully stripped".to_string(),
        ],
    };

    write_json(&artifacts_dir.join(REPORT_FILE), &report)?;
    fs::write(artifacts_dir.join(SUMMARY_FILE), render_summary(&report)).map_err(|source| {
        AuditError::Io {
            path: artifacts_dir.join(SUMMARY_FILE),
            source,
        }
    })?;
    Ok(report)
}

fn read_rule_manifest(path: &Path) -> Result<ObjdumpAuditRuleManifest, AuditError> {
    let json = fs::read_to_string(path).map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&json).map_err(|source| AuditError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn run_objdump_text(cli: &Cli, mode_args: &[&str], elf: &Path) -> Result<String, AuditError> {
    let mut args: Vec<String> = cli.objdump_args.clone();
    args.extend(mode_args.iter().map(|arg| (*arg).to_string()));
    args.push(elf.display().to_string());
    let output = Command::new(&cli.objdump)
        .args(&args)
        .output()
        .map_err(|source| AuditError::Io {
            path: cli.objdump.clone(),
            source,
        })?;
    if !output.status.success() {
        return Err(AuditError::CommandFailed {
            program: cli.objdump.display().to_string(),
            args,
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_disassembly(cli: &Cli, elf: &Path, boundary: &Boundary) -> Result<String, AuditError> {
    let start = format!("--start-address=0x{:x}", boundary.start);
    let stop = format!("--stop-address=0x{:x}", boundary.end);
    run_objdump_text(cli, &["-d", &start, &stop], elf)
}

fn parse_section_headers(output: &str) -> Vec<SectionHeader> {
    let mut sections = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 7 || fields[0].parse::<usize>().is_err() {
            continue;
        }
        let Some(size) = parse_hex(fields[2]) else {
            continue;
        };
        let Some(vma) = parse_hex(fields[3]) else {
            continue;
        };
        if size == 0 {
            continue;
        }
        sections.push(SectionHeader {
            name: fields[1].to_string(),
            start: vma,
            size,
        });
    }
    sections
}

fn parse_symbol_table(output: &str) -> Vec<SymbolEntry> {
    let mut symbols = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let Some(start) = parse_hex(fields[0]) else {
            continue;
        };
        let Some(name) = fields.last() else {
            continue;
        };
        let Some(name_index) = fields.len().checked_sub(1) else {
            continue;
        };
        let Some(size_index) = name_index.checked_sub(1) else {
            continue;
        };
        let Some(size) = parse_hex(fields[size_index]) else {
            continue;
        };
        let Some(section) = fields[..size_index]
            .iter()
            .rev()
            .find(|field| field.starts_with('.'))
        else {
            continue;
        };
        symbols.push(SymbolEntry {
            name: (*name).to_string(),
            section: (*section).to_string(),
            start,
            size,
        });
    }
    symbols.sort_by_key(|symbol| (symbol.section.clone(), symbol.start));
    symbols
}

fn resolve_boundary(
    kind: ObjdumpBoundaryKind,
    name: &str,
    sections: &[SectionHeader],
    symbols: &[SymbolEntry],
) -> Option<Boundary> {
    match kind {
        ObjdumpBoundaryKind::Section => {
            sections
                .iter()
                .find(|section| section.name == name)
                .map(|section| Boundary {
                    kind,
                    name: section.name.clone(),
                    start: section.start,
                    end: section.start.saturating_add(section.size),
                })
        }
        ObjdumpBoundaryKind::Symbol => resolve_symbol_boundary(name, sections, symbols),
    }
}

fn resolve_symbol_boundary(
    name: &str,
    sections: &[SectionHeader],
    symbols: &[SymbolEntry],
) -> Option<Boundary> {
    let symbol = symbols.iter().find(|symbol| symbol.name == name)?;
    let end = if symbol.size > 0 {
        symbol.start.saturating_add(symbol.size)
    } else {
        symbols
            .iter()
            .filter(|candidate| {
                candidate.section == symbol.section && candidate.start > symbol.start
            })
            .map(|candidate| candidate.start)
            .min()
            .or_else(|| {
                sections
                    .iter()
                    .find(|section| section.name == symbol.section)
                    .map(|section| section.start.saturating_add(section.size))
            })?
    };
    Some(Boundary {
        kind: ObjdumpBoundaryKind::Symbol,
        name: symbol.name.clone(),
        start: symbol.start,
        end,
    })
}

fn parse_disassembly(output: &str) -> Vec<ObjdumpObservedInstruction> {
    output.lines().filter_map(parse_instruction_line).collect()
}

fn parse_instruction_line(line: &str) -> Option<ObjdumpObservedInstruction> {
    let captures = instruction_regex().captures(line)?;
    let address_hex = captures.name("address")?.as_str();
    parse_hex(address_hex)?;

    let mnemonic = captures.name("mnemonic")?.as_str().trim();
    if mnemonic.is_empty() {
        return None;
    }
    let operands = captures
        .name("operands")
        .map(|operands| operands.as_str().trim())
        .unwrap_or("");
    let normalized = normalize_instruction(mnemonic, operands);
    Some(ObjdumpObservedInstruction {
        address_hex: format!("0x{}", address_hex.trim_start_matches("0x")),
        mnemonic: mnemonic.to_string(),
        operands: operands.to_string(),
        normalized,
        raw_line: line.to_string(),
    })
}

fn instruction_regex() -> &'static Regex {
    static REGEX: OnceLock<Regex> = OnceLock::new();
    REGEX.get_or_init(|| {
        Regex::new(
            r"(?x)
            ^\s*
            (?P<address>[0-9A-Fa-f]+):
            \s*
            (?:
                (?:[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{8}|[0-9A-Fa-f]{16})
                \s+
            )*
            (?P<mnemonic>[A-Za-z_.][A-Za-z0-9_.]*)
            (?:\s+(?P<operands>.*?))?
            \s*$
            ",
        )
        .unwrap_or_else(|error| panic!("invalid instruction regex: {error}"))
    })
}

fn normalize_instruction(mnemonic: &str, operands: &str) -> String {
    let mut rendered = mnemonic.trim().to_ascii_lowercase();
    let operands = operands
        .split('#')
        .next()
        .unwrap_or("")
        .replace(' ', "")
        .to_ascii_lowercase();
    if !operands.is_empty() {
        rendered.push(' ');
        rendered.push_str(&canonicalize_zero_registers(&operands));
    }
    rendered
}

fn canonicalize_zero_registers(operands: &str) -> String {
    operands.replace("x0", "zero")
}

fn normalize_pattern(pattern: &str) -> String {
    let mut parts = pattern.trim().splitn(2, char::is_whitespace);
    let mnemonic = parts.next().unwrap_or("");
    let operands = parts.next().unwrap_or("");
    normalize_instruction(mnemonic, operands)
}

fn evaluate_rule(
    rule: &contracts::ObjdumpAuditRule,
    boundary: Boundary,
    instructions: &[ObjdumpObservedInstruction],
) -> ObjdumpRuleResult {
    let requirement_results: Vec<ObjdumpRequirementResult> = rule
        .requirements
        .iter()
        .map(|requirement| {
            let accepted_patterns: Vec<String> = requirement
                .accepted_patterns
                .iter()
                .map(|pattern| normalize_pattern(pattern))
                .collect();
            let matched_instructions: Vec<ObjdumpObservedInstruction> = instructions
                .iter()
                .filter(|instruction| {
                    accepted_patterns
                        .iter()
                        .any(|pattern| instruction_matches_pattern(instruction, pattern))
                })
                .cloned()
                .collect();
            let observed_count = u32::try_from(matched_instructions.len()).unwrap_or(u32::MAX);
            let verdict = if observed_count >= requirement.min_count {
                ObjdumpAuditVerdict::Pass
            } else {
                ObjdumpAuditVerdict::Fail
            };
            ObjdumpRequirementResult {
                requirement_id: requirement.id.clone(),
                obligation: requirement.obligation,
                min_count: requirement.min_count,
                observed_count,
                accepted_patterns,
                matched_instructions,
                verdict,
            }
        })
        .collect();
    let verdict = if requirement_results
        .iter()
        .all(|requirement| requirement.verdict == ObjdumpAuditVerdict::Pass)
    {
        ObjdumpAuditVerdict::Pass
    } else {
        ObjdumpAuditVerdict::Fail
    };
    let size_bytes = boundary.end.saturating_sub(boundary.start);
    ObjdumpRuleResult {
        rule_id: rule.id.clone(),
        description: rule.description.clone(),
        boundary: Some(ObjdumpSymbolBoundary {
            kind: boundary.kind,
            name: boundary.name,
            start_address_hex: format!("0x{:x}", boundary.start),
            end_address_hex: format!("0x{:x}", boundary.end),
            size_bytes,
        }),
        requirement_results,
        verdict,
        notes: Vec::new(),
    }
}

fn instruction_matches_pattern(instruction: &ObjdumpObservedInstruction, pattern: &str) -> bool {
    instruction.normalized == pattern
        || (instruction.normalized == "fence" && pattern == "fence iorw,iorw")
        || (pattern == "sfence.vma" && instruction.normalized.starts_with("sfence.vma"))
        || (pattern == "fence.i" && instruction.normalized == "fence.i")
}

fn sha256_file(path: &Path) -> Result<String, AuditError> {
    let bytes = fs::read(path).map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let digest = Sha256::digest(bytes);
    Ok(format!("{digest:x}"))
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), AuditError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| AuditError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, json).map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn render_summary(report: &ObjdumpAuditReport) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "# MVA-1 Objdump Audit");
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "- verdict: {:?}", report.verdict);
    let _ = writeln!(rendered, "- generated_at_utc: {}", report.generated_at_utc);
    let _ = writeln!(rendered, "- elf: {}", report.elf_path);
    let _ = writeln!(rendered, "- elf_sha256: {}", report.elf_sha256);
    let _ = writeln!(rendered, "- rules: {}", report.rule_manifest_path);
    let _ = writeln!(rendered);
    for result in &report.rule_results {
        let matched: u32 = result
            .requirement_results
            .iter()
            .map(|requirement| requirement.observed_count)
            .sum();
        let _ = writeln!(
            rendered,
            "- {}: {:?}, matched_fence_instructions={}",
            result.rule_id, result.verdict, matched
        );
    }
    rendered
}

fn parse_hex(value: &str) -> Option<u64> {
    u64::from_str_radix(value.trim_start_matches("0x"), 16).ok()
}

fn sanitize_id(id: &str) -> String {
    id.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

struct GeneratedAt {
    unix_seconds: u64,
    utc_iso8601: String,
}

fn generated_at_now() -> Result<GeneratedAt, AuditError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(AuditError::Time)?
        .as_secs();
    Ok(GeneratedAt {
        unix_seconds,
        utc_iso8601: unix_seconds_to_utc_iso8601(unix_seconds),
    })
}

fn unix_seconds_to_utc_iso8601(unix_seconds: u64) -> String {
    let days = unix_seconds / 86_400;
    let seconds_in_day = unix_seconds % 86_400;
    let hour = seconds_in_day / 3_600;
    let minute = (seconds_in_day % 3_600) / 60;
    let second = seconds_in_day % 60;
    let (year, month, day) = civil_date_from_unix_days(days);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_date_from_unix_days(days: u64) -> (i128, u64, u64) {
    let z = i128::from(days) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_param = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_param + 2) / 5 + 1;
    let month = month_param + if month_param < 10 { 3 } else { -9 };
    let adjusted_year = year + if month <= 2 { 1 } else { 0 };

    (adjusted_year, month as u64, day as u64)
}

fn component_root() -> Result<PathBuf, AuditError> {
    std::env::current_dir()
        .map(|cwd| {
            if cwd.ends_with("mva1_objdump_audit_tool") {
                cwd
            } else {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            }
        })
        .map_err(|source| AuditError::Io {
            path: PathBuf::from("."),
            source,
        })
}

fn absolutize(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        evaluate_rule, instruction_matches_pattern, parse_disassembly, parse_section_headers,
        parse_symbol_table, resolve_boundary, unix_seconds_to_utc_iso8601, Boundary,
    };
    use crate::contracts::{
        ObjdumpAuditRule, ObjdumpAuditVerdict, ObjdumpBoundaryKind, ObjdumpFenceObligationKind,
        ObjdumpFencePatternRequirement, ObjdumpObservedInstruction,
    };

    const SECTIONS: &str = "
Idx Name          Size      VMA               LMA               File off  Algn
  0 .text         00000030  0000000080000000  0000000080000000  00001000  2**2
                  CONTENTS, ALLOC, LOAD, READONLY, CODE
";

    const SYMBOLS: &str = "
SYMBOL TABLE:
0000000080000000 g     F .text  0000000000000000 boot_entry
0000000080000010 g     F .text  0000000000000010 fenced_region
0000000080000020 g     F .text  0000000000000008 next_region
";

    const DISASSEMBLY: &str = "
0000000080000010 <fenced_region>:
    80000010:\t0ff0000f\tfence\tiorw,iorw
    80000014:\t0230000f\tfence\trw,rw
    80000018:\t0000100f\tfence.i
    8000001c:\t12000073\tsfence.vma\tzero,zero
";

    #[test]
    fn parses_section_headers_and_symbol_ranges() {
        let sections = parse_section_headers(SECTIONS);
        let symbols = parse_symbol_table(SYMBOLS);
        assert_eq!(sections.len(), 1);
        assert_eq!(symbols.len(), 3);

        let boundary = resolve_boundary(
            ObjdumpBoundaryKind::Symbol,
            "boot_entry",
            &sections,
            &symbols,
        )
        .unwrap_or_else(|| panic!("missing boot_entry boundary"));
        assert_eq!(boundary.start, 0x8000_0000);
        assert_eq!(boundary.end, 0x8000_0010);
    }

    #[test]
    fn normalizes_riscv_fence_disassembly() {
        let instructions = parse_disassembly(DISASSEMBLY);
        let normalized: Vec<&str> = instructions
            .iter()
            .map(|instruction| instruction.normalized.as_str())
            .collect();
        assert!(normalized.contains(&"fence iorw,iorw"));
        assert!(normalized.contains(&"fence rw,rw"));
        assert!(normalized.contains(&"fence.i"));
        assert!(normalized.contains(&"sfence.vma zero,zero"));
    }

    #[test]
    fn parses_space_aligned_objdump_disassembly() {
        let disassembly = "
0000000080000010 <fenced_region>:
    80000010: 0ff0000f    fence    iorw, iorw
    80000014: 0230000f    fence    rw, rw
";
        let normalized: Vec<String> = parse_disassembly(disassembly)
            .iter()
            .map(|instruction| instruction.normalized.clone())
            .collect();
        assert_eq!(normalized, vec!["fence iorw,iorw", "fence rw,rw"]);
    }

    #[test]
    fn accepts_gnu_objdump_bare_fence_as_default_full_barrier() {
        let instruction = ObjdumpObservedInstruction {
            address_hex: "0x802002fa".to_string(),
            mnemonic: "fence".to_string(),
            operands: String::new(),
            normalized: "fence".to_string(),
            raw_line: "    802002fa:\t0ff0000f          \tfence".to_string(),
        };
        assert!(instruction_matches_pattern(&instruction, "fence iorw,iorw"));
    }

    #[test]
    fn parses_byte_aligned_llvm_objdump_disassembly() {
        let disassembly = "
0000000080000010 <fenced_region>:
    80000010: 0f 00 f0 0f    fence    iorw, iorw
    80000014: 0f 10 00 00    fence.i
";
        let normalized: Vec<String> = parse_disassembly(disassembly)
            .iter()
            .map(|instruction| instruction.normalized.clone())
            .collect();
        assert_eq!(normalized, vec!["fence iorw,iorw", "fence.i"]);
    }

    #[test]
    fn evaluates_requirements_inside_resolved_boundary() {
        let rule = ObjdumpAuditRule {
            id: "rule".to_string(),
            description: "test rule".to_string(),
            boundary_kind: ObjdumpBoundaryKind::Symbol,
            boundary_name: "fenced_region".to_string(),
            requirements: vec![
                ObjdumpFencePatternRequirement {
                    id: "full".to_string(),
                    obligation: ObjdumpFenceObligationKind::FenceFull,
                    accepted_patterns: vec!["fence iorw, iorw".to_string()],
                    min_count: 1,
                    rationale: "test".to_string(),
                },
                ObjdumpFencePatternRequirement {
                    id: "translation".to_string(),
                    obligation: ObjdumpFenceObligationKind::SfenceVma,
                    accepted_patterns: vec!["sfence.vma".to_string()],
                    min_count: 1,
                    rationale: "test".to_string(),
                },
            ],
            proof_assumption_refs: Vec::new(),
        };
        let result = evaluate_rule(
            &rule,
            Boundary {
                kind: ObjdumpBoundaryKind::Symbol,
                name: "fenced_region".to_string(),
                start: 0x8000_0010,
                end: 0x8000_0020,
            },
            &parse_disassembly(DISASSEMBLY),
        );
        assert_eq!(result.verdict, ObjdumpAuditVerdict::Pass);
        assert_eq!(result.requirement_results[0].observed_count, 1);
        assert_eq!(result.requirement_results[1].observed_count, 1);
    }

    #[test]
    fn missing_pattern_fails_requirement() {
        let rule = ObjdumpAuditRule {
            id: "rule".to_string(),
            description: "test rule".to_string(),
            boundary_kind: ObjdumpBoundaryKind::Section,
            boundary_name: ".text".to_string(),
            requirements: vec![ObjdumpFencePatternRequirement {
                id: "missing".to_string(),
                obligation: ObjdumpFenceObligationKind::FenceLoadLoad,
                accepted_patterns: vec!["fence r, r".to_string()],
                min_count: 1,
                rationale: "test".to_string(),
            }],
            proof_assumption_refs: Vec::new(),
        };
        let result = evaluate_rule(
            &rule,
            Boundary {
                kind: ObjdumpBoundaryKind::Section,
                name: ".text".to_string(),
                start: 0x8000_0000,
                end: 0x8000_0030,
            },
            &parse_disassembly(DISASSEMBLY),
        );
        assert_eq!(result.verdict, ObjdumpAuditVerdict::Fail);
    }

    #[test]
    fn renders_epoch_as_utc() {
        assert_eq!(unix_seconds_to_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            unix_seconds_to_utc_iso8601(1_704_067_200),
            "2024-01-01T00:00:00Z"
        );
    }
}
