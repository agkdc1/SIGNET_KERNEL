extern crate std as host;

use crate::microkernel_contracts::audit::{
    AuditSeverity, ShimAuditFinding, ShimAuditReport, ShimFindingCode,
};
use chrono::Utc;
use core::fmt::Write as _;
use host::fs;
use host::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

const AUDIT_SOURCE_FILE: &str = "src/trap_entry.S";
const BRANCHLESS_BEGIN: &str = "BRANCHLESS_SAVE_BEGIN";
const BRANCHLESS_END: &str = "BRANCHLESS_SAVE_END";
const CONTRACT_COMMENT: &str = "machine_trap_rust_entry owns policy";
const RESTORE_COMMENT: &str = "machine_trap_restore replays the saved machine context";
const RECOMMENDED_VECTORED_SLOT_COUNT: usize = 16;

#[derive(Debug)]
pub enum AuditError {
    Io {
        path: PathBuf,
        source: host::io::Error,
    },
    Serialize {
        source: serde_json::Error,
    },
    BaseAudit {
        source: layer_1_assembly_shim_audit::AuditError,
    },
}

impl core::fmt::Display for AuditError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "io error at {}: {source}", path.display()),
            Self::Serialize { source } => {
                write!(f, "failed to serialize p21 audit report: {source}")
            }
            Self::BaseAudit { source } => write!(f, "base shim audit failed: {source}"),
        }
    }
}

impl host::error::Error for AuditError {}

#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub audit_root: PathBuf,
    pub report_markdown_path: PathBuf,
    pub report_json_path: PathBuf,
}

impl AuditOptions {
    #[must_use]
    pub fn from_root(audit_root: PathBuf) -> Self {
        Self {
            report_markdown_path: audit_root.join("trap_entry_shim_audit_report.md"),
            report_json_path: audit_root.join("trap_entry_shim_audit_report.json"),
            audit_root,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrapEntryAuditReport {
    pub generated_at_utc: String,
    pub audit_root: PathBuf,
    pub base_report: ShimAuditReport,
    pub contract_findings: Vec<ShimAuditFinding>,
}

/// # Errors
///
/// Returns an error when the trap-entry source or the underlying Layer 1 audit
/// report cannot be loaded.
pub fn analyze_root(audit_root: &Path) -> Result<TrapEntryAuditReport, AuditError> {
    let base_report = layer_1_assembly_shim_audit::analyze_root(audit_root)
        .map_err(|source| AuditError::BaseAudit { source })?;
    let contract_findings = analyze_contract_file(audit_root)?;

    Ok(TrapEntryAuditReport {
        generated_at_utc: Utc::now().to_rfc3339(),
        audit_root: audit_root.to_path_buf(),
        base_report,
        contract_findings,
    })
}

/// # Errors
///
/// Returns an error when report generation or serialization fails.
pub fn write_report(options: &AuditOptions) -> Result<TrapEntryAuditReport, AuditError> {
    let report = analyze_root(&options.audit_root)?;
    let markdown = render_markdown_report(&report);
    let json =
        serde_json::to_string_pretty(&report).map_err(|source| AuditError::Serialize { source })?;

    fs::write(&options.report_markdown_path, markdown).map_err(|source| AuditError::Io {
        path: options.report_markdown_path.clone(),
        source,
    })?;
    fs::write(&options.report_json_path, json).map_err(|source| AuditError::Io {
        path: options.report_json_path.clone(),
        source,
    })?;

    Ok(report)
}

fn analyze_contract_file(audit_root: &Path) -> Result<Vec<ShimAuditFinding>, AuditError> {
    let source_path = audit_root.join(AUDIT_SOURCE_FILE);
    let source = fs::read_to_string(&source_path).map_err(|source| AuditError::Io {
        path: source_path.clone(),
        source,
    })?;
    let lines = source.lines().collect::<Vec<_>>();
    let mut findings = Vec::new();
    let mut branchless_open_line = None;

    if !source.contains(CONTRACT_COMMENT) {
        findings.push(finding(
            ShimFindingCode::UndocumentedControlTransfer,
            AuditSeverity::Error,
            "Assembly shim does not document that Rust owns post-save trap policy.",
            1,
        ));
    }
    if !source.contains(RESTORE_COMMENT) {
        findings.push(finding(
            ShimFindingCode::UndocumentedControlTransfer,
            AuditSeverity::Error,
            "Restore path is not explicitly documented in the assembly contract.",
            1,
        ));
    }

    for (index, line) in lines.iter().enumerate() {
        let line_number = index + 1;
        if line.contains(BRANCHLESS_BEGIN) {
            branchless_open_line = Some(line_number);
            continue;
        }
        if line.contains(BRANCHLESS_END) {
            branchless_open_line = None;
            continue;
        }
        if let Some(begin_line) = branchless_open_line {
            let trimmed = line.trim();
            if is_control_transfer(trimmed) {
                findings.push(finding(
                    ShimFindingCode::HiddenBranchLogic,
                    AuditSeverity::Error,
                    &format!(
                        "Control transfer appears inside branchless save window opened at line {begin_line}."
                    ),
                    line_number,
                ));
            }
        }
    }

    if branchless_open_line.is_some() {
        findings.push(finding(
            ShimFindingCode::HiddenBranchLogic,
            AuditSeverity::Error,
            "Unclosed branchless save window marker in trap_entry.S.",
            lines.len(),
        ));
    }

    let direct_entry_count = source.matches("machine_trap_direct_entry:").count();
    let vectored_slot_count = lines
        .iter()
        .filter(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("machine_trap_vector_slot_") && trimmed.ends_with(':')
        })
        .count();
    if direct_entry_count != 1 {
        findings.push(finding(
            ShimFindingCode::MultipleEntryPoints,
            AuditSeverity::Error,
            "Expected exactly one canonical direct trap entry label.",
            1,
        ));
    }
    if vectored_slot_count < 8 {
        findings.push(finding(
            ShimFindingCode::MissingShimFiles,
            AuditSeverity::Error,
            "Vectored trap entry table is incomplete; expected at least the architecturally common interrupt slots.",
            1,
        ));
    }
    if vectored_slot_count < RECOMMENDED_VECTORED_SLOT_COUNT {
        findings.push(finding(
            ShimFindingCode::MissingShimFiles,
            AuditSeverity::Warning,
            "Vectored trap entry table covers the common interrupt slots but remains representative; production CLINT/PLIC topologies may require 16+ or 32+ slots.",
            1,
        ));
    }

    Ok(findings)
}

fn is_control_transfer(line: &str) -> bool {
    let opcode = line
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_end_matches(':')
        .to_ascii_lowercase();
    matches!(
        opcode.as_str(),
        "beq"
            | "bne"
            | "blt"
            | "bge"
            | "bltu"
            | "bgeu"
            | "j"
            | "jr"
            | "jal"
            | "jalr"
            | "call"
            | "ret"
            | "mret"
    )
}

fn finding(
    code: ShimFindingCode,
    severity: AuditSeverity,
    message: &str,
    line: usize,
) -> ShimAuditFinding {
    ShimAuditFinding {
        code,
        severity,
        message: message.to_string(),
        relative_path: PathBuf::from(AUDIT_SOURCE_FILE),
        line,
        column: 1,
    }
}

#[must_use]
pub fn render_markdown_report(report: &TrapEntryAuditReport) -> String {
    let mut out = String::new();
    out.push_str("# P21 Trap Entry Shim Audit\n\n");
    let _ = write!(out, "Generated: `{}`\n\n", report.generated_at_utc);
    let _ = write!(
        out,
        "Base shim findings: errors `{}`, warnings `{}`, notes `{}`\n\n",
        report.base_report.summary.error_count,
        report.base_report.summary.warning_count,
        report.base_report.summary.note_count
    );
    out.push_str("## Contract Findings\n\n");
    if report.contract_findings.is_empty() {
        out.push_str("No contract findings.\n");
    } else {
        for finding in &report.contract_findings {
            let _ = writeln!(
                out,
                "- `{}` `{}` [line {}] {}",
                finding.code, finding.severity, finding.line, finding.message
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::host::fs;
    use super::{analyze_root, write_report, AuditOptions};
    use crate::microkernel_contracts::audit::AuditSeverity;
    use tempfile::tempdir;

    #[test]
    fn audit_flags_control_transfer_inside_branchless_window() {
        let dir = match tempdir() {
            Ok(dir) => dir,
            Err(error) => panic!("tempdir creation failed: {error}"),
        };
        let src_dir = dir.path().join("src");
        match fs::create_dir_all(&src_dir) {
            Ok(()) => {}
            Err(error) => panic!("source directory creation failed: {error}"),
        }
        let source = "\
            # machine_trap_rust_entry owns policy\n\
            # machine_trap_restore replays the saved machine context\n\
            machine_trap_direct_entry:\n\
            # BRANCHLESS_SAVE_BEGIN\n\
            j bad\n\
            # BRANCHLESS_SAVE_END\n\
            machine_trap_vector_slot_1:\n";
        match fs::write(src_dir.join("trap_entry.S"), source) {
            Ok(()) => {}
            Err(error) => panic!("fixture write failed: {error}"),
        }

        let report = match analyze_root(dir.path()) {
            Ok(report) => report,
            Err(error) => panic!("audit should complete: {error}"),
        };

        assert!(report
            .contract_findings
            .iter()
            .any(|finding| finding.message.contains("branchless save window")));
    }

    #[test]
    fn write_report_emits_markdown_and_json() {
        let dir = match tempdir() {
            Ok(dir) => dir,
            Err(error) => panic!("tempdir creation failed: {error}"),
        };
        let src_dir = dir.path().join("src");
        match fs::create_dir_all(&src_dir) {
            Ok(()) => {}
            Err(error) => panic!("source directory creation failed: {error}"),
        }
        let source = "\
            # machine_trap_rust_entry owns policy\n\
            # machine_trap_restore replays the saved machine context\n\
            machine_trap_direct_entry:\n\
            # BRANCHLESS_SAVE_BEGIN\n\
            addi t0, t0, -16\n\
            # BRANCHLESS_SAVE_END\n\
            machine_trap_vector_slot_1:\n\
            machine_trap_vector_slot_3:\n\
            machine_trap_vector_slot_5:\n\
            machine_trap_vector_slot_7:\n\
            machine_trap_vector_slot_9:\n\
            machine_trap_vector_slot_11:\n\
            machine_trap_vector_slot_13:\n\
            machine_trap_vector_slot_15:\n";
        match fs::write(src_dir.join("trap_entry.S"), source) {
            Ok(()) => {}
            Err(error) => panic!("fixture write failed: {error}"),
        }

        let options = AuditOptions::from_root(dir.path().to_path_buf());
        let report = match write_report(&options) {
            Ok(report) => report,
            Err(error) => panic!("report write should succeed: {error}"),
        };

        assert!(report
            .contract_findings
            .iter()
            .all(|finding| finding.severity != AuditSeverity::Error));
        assert!(options.report_markdown_path.exists());
        assert!(options.report_json_path.exists());
    }
}
