#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "../../contracts/coq_abstract_spec_obligations.rs"]
pub mod contract;

pub use contract::{
    validate_abstract_spec_obligation_manifest, AbstractSpecObligationError,
    AbstractSpecObligationFamily, AbstractSpecObligationManifest, AbstractSpecObligationTrace,
    ABSTRACT_SPEC_OBLIGATION_MANIFEST, COQ_ABSTRACT_SPEC_OBLIGATIONS,
    COQ_ABSTRACT_SPEC_OBLIGATIONS_SCHEMA_VERSION,
};

const ABSTRACT_SPEC_SOURCE: &str = include_str!("../proof/AbstractSpec.v");
const CAPABILITY_ISOLATION_SOURCE: &str = include_str!("../proof/CapabilityIsolation.v");
const EPOCH_SAFETY_SOURCE: &str = include_str!("../proof/EpochSafetyObligations.v");
const IPC_HANDOFF_SOURCE: &str = include_str!("../proof/IpcHandoffCorrectness.v");
const SEQUENTIAL_PROOF_LIFT_SOURCE: &str =
    include_str!("../proof/SequentialProofLiftObligations.v");
const ADDRESS_SPACE_SOURCE: &str = include_str!("../proof/AddressSpaceInvariants.v");
const ABSTRACT_REFINEMENT_SOURCE: &str = include_str!("../proof/AbstractRefinementObligations.v");
const TRACEABILITY_SOURCE: &str = include_str!("../proof/ObligationTraceability.v");

const COQ_PROJECT_FILES: [&str; 8] = [
    "proof/AbstractSpec.v",
    "proof/CapabilityIsolation.v",
    "proof/EpochSafetyObligations.v",
    "proof/IpcHandoffCorrectness.v",
    "proof/SequentialProofLiftObligations.v",
    "proof/AddressSpaceInvariants.v",
    "proof/AbstractRefinementObligations.v",
    "proof/ObligationTraceability.v",
];

const AUDITOR_FOLLOWUP_LINES: [&str; 2] = [
    "EPOCH_U64_REFINEMENT_BOUNDARY: proof=proof/EpochSafetyObligations.v theorems=checked_epoch_advance_preserves_bounded_u64_epoch,checked_epoch_advance_overflow_is_fail_stop_boundary rust_contract=contracts/epoch_fail_stop.rs coq_owned=true kani_owned=false",
    "IPC_POSITIONAL_SLOT_MATRIX: proof=proof/IpcHandoffCorrectness.v theorem=ipc_fastpath_slot_matrix_avoids_state_caps_traversal rust_contract=contracts/ipc_fastpath_correctness.rs coq_owned=true kani_owned=false",
];

const AUDITOR_FOLLOWUP_MANIFEST_LINES: [&str; 2] = [
    "auditor_followup id=EPOCH_U64_REFINEMENT_BOUNDARY family=EpochSafety proof=proof/EpochSafetyObligations.v theorem=checked_epoch_advance_preserves_bounded_u64_epoch theorem=checked_epoch_advance_overflow_is_fail_stop_boundary rust_contract=contracts/epoch_fail_stop.rs coq_owned=true kani_owned=false note=bounded_nat_to_u64_fail_stop_boundary",
    "auditor_followup id=IPC_POSITIONAL_SLOT_MATRIX family=IpcHandoffCorrectness proof=proof/IpcHandoffCorrectness.v theorem=ipc_fastpath_slot_matrix_avoids_state_caps_traversal rust_contract=contracts/ipc_fastpath_correctness.rs coq_owned=true kani_owned=false note=positional_endpoint_slot_matrix_no_state_caps_traversal",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoqCheckStatus {
    Checked,
    Unavailable(String),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoqFileCheck {
    pub proof_file: &'static str,
    pub status: CoqCheckStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbstractSpecObligationReport {
    pub schema_version: u32,
    pub manifest_valid: bool,
    pub source_traceability_valid: bool,
    pub coq_checks: Vec<CoqFileCheck>,
}

impl AbstractSpecObligationReport {
    #[must_use]
    pub fn passed(&self) -> bool {
        self.schema_version == COQ_ABSTRACT_SPEC_OBLIGATIONS_SCHEMA_VERSION
            && self.manifest_valid
            && self.source_traceability_valid
            && self
                .coq_checks
                .iter()
                .all(|check| matches!(check.status, CoqCheckStatus::Checked))
    }
}

#[derive(Debug)]
pub enum AbstractSpecObligationHarnessError {
    Contract(AbstractSpecObligationError),
    Traceability(String),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    CoqFailed(String),
}

impl fmt::Display for AbstractSpecObligationHarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(error) => write!(f, "contract validation failed: {error:?}"),
            Self::Traceability(error) => write!(f, "traceability validation failed: {error}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::CoqFailed(error) => write!(f, "Coq check failed: {error}"),
        }
    }
}

impl std::error::Error for AbstractSpecObligationHarnessError {}

impl From<AbstractSpecObligationError> for AbstractSpecObligationHarnessError {
    fn from(value: AbstractSpecObligationError) -> Self {
        Self::Contract(value)
    }
}

pub fn run_report(
    artifacts_dir: &Path,
) -> Result<AbstractSpecObligationReport, AbstractSpecObligationHarnessError> {
    validate_abstract_spec_obligation_manifest(&ABSTRACT_SPEC_OBLIGATION_MANIFEST)?;
    validate_source_traceability().map_err(AbstractSpecObligationHarnessError::Traceability)?;

    let coq_checks = check_coq_project();
    let report = AbstractSpecObligationReport {
        schema_version: COQ_ABSTRACT_SPEC_OBLIGATIONS_SCHEMA_VERSION,
        manifest_valid: true,
        source_traceability_valid: true,
        coq_checks,
    };

    fs::create_dir_all(artifacts_dir).map_err(|source| AbstractSpecObligationHarnessError::Io {
        path: artifacts_dir.to_path_buf(),
        source,
    })?;

    let report_path = artifacts_dir.join("summary.md");
    fs::write(&report_path, render_report(&report)).map_err(|source| {
        AbstractSpecObligationHarnessError::Io {
            path: report_path,
            source,
        }
    })?;

    let manifest_path = artifacts_dir.join("traceability.manifest");
    fs::write(&manifest_path, render_traceability_manifest()).map_err(|source| {
        AbstractSpecObligationHarnessError::Io {
            path: manifest_path,
            source,
        }
    })?;

    if report.passed() {
        Ok(report)
    } else {
        Err(AbstractSpecObligationHarnessError::CoqFailed(
            render_coq_failures(&report),
        ))
    }
}

pub fn validate_source_traceability() -> Result<(), String> {
    for obligation in COQ_ABSTRACT_SPEC_OBLIGATIONS {
        let source = proof_source(obligation.proof_file)
            .ok_or_else(|| format!("{} has no included proof source", obligation.proof_file))?;
        if !source.contains(obligation.primary_theorem) {
            return Err(format!(
                "{} is missing theorem {}",
                obligation.proof_file, obligation.primary_theorem
            ));
        }
        if obligation.kani_owned {
            return Err(format!(
                "{} incorrectly delegates a global semantic obligation to Kani",
                obligation.obligation_id
            ));
        }
    }

    for token in [
        "all_global_obligations_have_traceability_entries",
        "kani_does_not_own_global_semantic_obligations",
        "ObligationCapabilityIsolation",
        "ObligationEpochSafety",
        "ObligationIpcHandoffCorrectness",
        "ObligationSequentialProofLift",
        "ObligationAddressSpaceInvariants",
        "ObligationAbstractRefinement",
    ] {
        if !TRACEABILITY_SOURCE.contains(token) {
            return Err(format!("traceability proof is missing token {token}"));
        }
    }

    for token in [
        "bounded_u64_epoch",
        "checked_epoch_advance_preserves_bounded_u64_epoch",
        "checked_epoch_advance_overflow_is_fail_stop_boundary",
    ] {
        if !EPOCH_SAFETY_SOURCE.contains(token) {
            return Err(format!("epoch safety proof is missing token {token}"));
        }
    }

    for token in [
        "positional_endpoint_slot_matrix",
        "ipc_fastpath_slot_matrix_avoids_state_caps_traversal",
    ] {
        if !IPC_HANDOFF_SOURCE.contains(token) {
            return Err(format!("IPC handoff proof is missing token {token}"));
        }
    }

    if !ABSTRACT_SPEC_SOURCE.contains("Definition authorized")
        || !ABSTRACT_SPEC_SOURCE.contains("Definition abstract_invariant")
    {
        return Err(
            "abstract spec foundation is missing authorization or invariant definitions".to_owned(),
        );
    }

    Ok(())
}

#[must_use]
pub fn check_coq_project() -> Vec<CoqFileCheck> {
    COQ_PROJECT_FILES
        .iter()
        .map(|proof_file| CoqFileCheck {
            proof_file,
            status: check_coq_file(proof_file),
        })
        .collect()
}

#[must_use]
pub fn render_report(report: &AbstractSpecObligationReport) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "# Coq Abstract Spec Obligations");
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "- schema_version: {}", report.schema_version);
    let _ = writeln!(rendered, "- manifest_valid: {}", report.manifest_valid);
    let _ = writeln!(
        rendered,
        "- source_traceability_valid: {}",
        report.source_traceability_valid
    );
    let _ = writeln!(
        rendered,
        "- obligations_traced: {}",
        COQ_ABSTRACT_SPEC_OBLIGATIONS.len()
    );
    let _ = writeln!(
        rendered,
        "- verdict: {}",
        if report.passed() { "PASS" } else { "FAIL" }
    );
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "## Coq Checks");
    for check in &report.coq_checks {
        let _ = writeln!(
            rendered,
            "- {}: {}",
            check.proof_file,
            render_coq_status(&check.status)
        );
    }
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "## Obligation Traceability");
    for obligation in COQ_ABSTRACT_SPEC_OBLIGATIONS {
        let _ = writeln!(
            rendered,
            "- {}: proof={} theorem={} rust_contract={} coq_owned={} kani_owned={}",
            obligation.obligation_id,
            obligation.proof_file,
            obligation.primary_theorem,
            obligation.rust_contract,
            obligation.coq_owned,
            obligation.kani_owned
        );
    }
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "## Auditor Follow-up Notes");
    for line in AUDITOR_FOLLOWUP_LINES {
        let _ = writeln!(rendered, "- {line}");
    }
    rendered
}

#[must_use]
pub fn render_traceability_manifest() -> String {
    let mut rendered = String::new();
    let _ = writeln!(
        rendered,
        "schema_version={}",
        COQ_ABSTRACT_SPEC_OBLIGATIONS_SCHEMA_VERSION
    );
    for obligation in COQ_ABSTRACT_SPEC_OBLIGATIONS {
        let _ = writeln!(
            rendered,
            "obligation id={} family={:?} proof={} theorem={} rust_contract={} coq_owned={} kani_owned={}",
            obligation.obligation_id,
            obligation.family,
            obligation.proof_file,
            obligation.primary_theorem,
            obligation.rust_contract,
            obligation.coq_owned,
            obligation.kani_owned
        );
    }
    for line in AUDITOR_FOLLOWUP_MANIFEST_LINES {
        let _ = writeln!(rendered, "{line}");
    }
    rendered
}

fn check_coq_file(proof_file: &'static str) -> CoqCheckStatus {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let coqc = std::env::var("COQC_BIN").unwrap_or_else(|_| String::from("coqc"));
    let output = Command::new(&coqc)
        .args(["-Q", "proof", "CoqAbstractSpecObligations", proof_file])
        .current_dir(&manifest_dir)
        .output();

    match output {
        Ok(output) if output.status.success() => CoqCheckStatus::Checked,
        Ok(output) => CoqCheckStatus::Failed(format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            CoqCheckStatus::Unavailable(error.to_string())
        }
        Err(error) => CoqCheckStatus::Failed(error.to_string()),
    }
}

fn proof_source(proof_file: &str) -> Option<&'static str> {
    match proof_file {
        "proof/CapabilityIsolation.v" => Some(CAPABILITY_ISOLATION_SOURCE),
        "proof/EpochSafetyObligations.v" => Some(EPOCH_SAFETY_SOURCE),
        "proof/IpcHandoffCorrectness.v" => Some(IPC_HANDOFF_SOURCE),
        "proof/SequentialProofLiftObligations.v" => Some(SEQUENTIAL_PROOF_LIFT_SOURCE),
        "proof/AddressSpaceInvariants.v" => Some(ADDRESS_SPACE_SOURCE),
        "proof/AbstractRefinementObligations.v" => Some(ABSTRACT_REFINEMENT_SOURCE),
        _ => None,
    }
}

fn render_coq_status(status: &CoqCheckStatus) -> String {
    match status {
        CoqCheckStatus::Checked => "checked".to_owned(),
        CoqCheckStatus::Unavailable(error) => format!("unavailable ({error})"),
        CoqCheckStatus::Failed(error) => format!("failed ({})", error.replace('\n', " ")),
    }
}

fn render_coq_failures(report: &AbstractSpecObligationReport) -> String {
    let mut rendered = String::new();
    for check in &report.coq_checks {
        if !matches!(check.status, CoqCheckStatus::Checked) {
            let _ = writeln!(
                rendered,
                "{}: {}",
                check.proof_file,
                render_coq_status(&check.status)
            );
        }
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::{
        check_coq_project, render_traceability_manifest, validate_source_traceability,
        CoqCheckStatus, COQ_ABSTRACT_SPEC_OBLIGATIONS, COQ_PROJECT_FILES,
    };
    use crate::contract::{
        validate_abstract_spec_obligation_manifest, ABSTRACT_SPEC_OBLIGATION_MANIFEST,
    };

    #[test]
    fn manifest_assigns_all_global_semantic_obligations_to_coq() {
        assert_eq!(
            validate_abstract_spec_obligation_manifest(&ABSTRACT_SPEC_OBLIGATION_MANIFEST),
            Ok(())
        );
        assert_eq!(COQ_ABSTRACT_SPEC_OBLIGATIONS.len(), 6);
        assert!(COQ_ABSTRACT_SPEC_OBLIGATIONS
            .iter()
            .all(|obligation| obligation.coq_owned && !obligation.kani_owned));
    }

    #[test]
    fn source_traceability_mentions_each_primary_theorem() {
        assert_eq!(validate_source_traceability(), Ok(()));
        let manifest = render_traceability_manifest();
        for obligation in COQ_ABSTRACT_SPEC_OBLIGATIONS {
            assert!(manifest.contains(obligation.obligation_id));
            assert!(manifest.contains(obligation.primary_theorem));
        }
    }

    #[test]
    fn coq_project_checks_when_coqc_is_installed() {
        let checks = check_coq_project();
        assert_eq!(checks.len(), COQ_PROJECT_FILES.len());
        for check in checks {
            match check.status {
                CoqCheckStatus::Checked => {}
                CoqCheckStatus::Unavailable(_) => {}
                CoqCheckStatus::Failed(error) => {
                    panic!("{} failed Coq validation: {error}", check.proof_file);
                }
            }
        }
    }
}
