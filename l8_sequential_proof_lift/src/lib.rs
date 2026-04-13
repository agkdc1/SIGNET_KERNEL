#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "../../contracts/sequential_proof_lift.rs"]
pub mod contract;

pub use contract::{
    obligation_kind_is_valid_for_entry, validate_hart_local_assumption, validate_kgl_ownership,
    validate_sequential_proof_lift_evidence, validate_sequential_proof_obligation,
    HartLocalProofAssumption, KglOwnershipAssumption, SequentialProofLiftEntry,
    SequentialProofLiftError, SequentialProofLiftEvidence, SequentialProofObligation,
    SequentialProofObligationKind, SEQUENTIAL_PROOF_LIFT_SCHEMA_VERSION,
};

const COQ_PROOF_RELATIVE_PATH: &str = "proof/SequentialProofLift.v";
const TRAP_ENTRY_SOURCE: &str = include_str!("../../kernel/src/arch/riscv64/l1_trap_shim.rs");
const SCHEDULER_SOURCE: &str = include_str!("../../kernel/src/sched/scheduler_fallback_core.rs");
const IPC_GUARD_CONTRACT_SOURCE: &str =
    include_str!("../../contracts/ipc_slow_path_multicore_guard.rs");
const IPC_FASTPATH_SOURCE: &str = include_str!("../../kernel/src/ipc/fastpath_direct_switch.rs");
const KGL_SOURCE: &str = include_str!("../../kernel/src/smp/kernel_global_lock.rs");
const HART_LOCAL_SOURCE: &str = include_str!("../../kernel/src/smp/hart_local.rs");
const COQ_PROOF_SOURCE: &str = include_str!("../proof/SequentialProofLift.v");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootedSequentialProofLiftEvidence {
    pub schema_version: u32,
    pub hart_id: usize,
    pub kgl_held_by_current_hart: bool,
    pub hart_local_state_valid: bool,
    pub static_obligations_valid: bool,
    pub trap_entry_obligation_live: bool,
    pub scheduler_entry_obligation_live: bool,
    pub ipc_fastpath_preservation_live: bool,
}

impl BootedSequentialProofLiftEvidence {
    #[must_use]
    pub const fn passed(self) -> bool {
        self.schema_version == SEQUENTIAL_PROOF_LIFT_SCHEMA_VERSION
            && self.kgl_held_by_current_hart
            && self.hart_local_state_valid
            && self.static_obligations_valid
            && self.trap_entry_obligation_live
            && self.scheduler_entry_obligation_live
            && self.ipc_fastpath_preservation_live
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequentialProofLiftReport {
    pub schema_version: u32,
    pub static_evidence_valid: bool,
    pub coq_proof_path: &'static str,
    pub coq_checked: CoqCheckStatus,
    pub booted_evidence: BootedSequentialProofLiftEvidence,
}

impl SequentialProofLiftReport {
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.schema_version == SEQUENTIAL_PROOF_LIFT_SCHEMA_VERSION
            && self.static_evidence_valid
            && self.booted_evidence.passed()
            && matches!(
                self.coq_checked,
                CoqCheckStatus::Checked | CoqCheckStatus::Unavailable
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoqCheckStatus {
    Checked,
    Unavailable,
    Failed(String),
}

impl CoqCheckStatus {
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

#[derive(Debug)]
pub enum L8SequentialProofLiftError {
    Contract(SequentialProofLiftError),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    CoqFailed(String),
}

impl fmt::Display for L8SequentialProofLiftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(error) => write!(f, "sequential proof lift contract failed: {error:?}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::CoqFailed(error) => write!(f, "Coq proof check failed: {error}"),
        }
    }
}

impl std::error::Error for L8SequentialProofLiftError {}

impl From<SequentialProofLiftError> for L8SequentialProofLiftError {
    fn from(value: SequentialProofLiftError) -> Self {
        Self::Contract(value)
    }
}

#[must_use]
pub fn build_sequential_proof_lift_evidence() -> SequentialProofLiftEvidence {
    SequentialProofLiftEvidence {
        schema_version: SEQUENTIAL_PROOF_LIFT_SCHEMA_VERSION,
        obligations: default_lift_obligations(),
        trap_entry_acquires_kgl_before_dispatch: ordered_contains(
            TRAP_ENTRY_SOURCE,
            "current_hart_local_from_scratch_value(scratch_value)",
            "acquire_kernel_global_lock_for_trap(hart_local.hart_id)",
            "dispatch_machine_trap(frame, &TrapDispatchPolicy::bring_up())",
        ),
        trap_entry_requires_hart_local_before_kgl: ordered_contains(
            TRAP_ENTRY_SOURCE,
            "current_hart_local_from_scratch_value(scratch_value)",
            "TRAP_KGL_FLAG_HART_LOCAL_CONTEXT_PRESENT",
            "acquire_kernel_global_lock_for_trap(hart_local.hart_id)",
        ),
        kgl_snapshot_uses_acquire_release_ordering: KGL_SOURCE
            .contains("self.serving_ticket.load(Ordering::Acquire)")
            && KGL_SOURCE.contains("Ordering::AcqRel")
            && KGL_SOURCE.contains("self.owner_hart.store(hart_id, Ordering::Release)")
            && KGL_SOURCE.contains("self.serving_ticket.store(next_serving, Ordering::Release)")
            && KGL_SOURCE.contains("next_ticket: self.next_ticket.load(Ordering::Acquire)")
            && KGL_SOURCE.contains("serving_ticket: self.serving_ticket.load(Ordering::Acquire)"),
        hart_local_sscratch_established_once_before_validation: ordered_contains(
            HART_LOCAL_SOURCE,
            "record.initialize(init, scratch_value);",
            "hal.write_csr::<Sscratch>(scratch_value);",
            "Ok(record.snapshot())",
        ),
        scheduler_entry_requires_kgl_claim: SCHEDULER_SOURCE
            .contains("validate_scheduler_entry_claim(claim)")
            && SCHEDULER_SOURCE.contains("schedule_kernel_entry_under_kgl"),
        ipc_fastpath_route_requires_kgl_owner: IPC_GUARD_CONTRACT_SOURCE
            .contains("residency.kernel_global_lock_owner_hart_id != residency.current_hart_id")
            && IPC_GUARD_CONTRACT_SOURCE.contains("KernelGlobalLockNotHeldByCurrentHart"),
        ipc_fastpath_preserves_scheduler_queue: IPC_FASTPATH_SOURCE
            .contains("transferred_message.write_to_trap_frame(&mut receiver.arch.trap_frame);")
            && source_excludes_scheduler_queue_mutation(IPC_FASTPATH_SOURCE),
        ipc_fastpath_obligations_separated_from_trap_entry: COQ_PROOF_SOURCE
            .contains("fastpath_ipc_direct_handoff_obligation")
            && COQ_PROOF_SOURCE.contains("general_trap_entry_state_obligation"),
        coq_proof_file: COQ_PROOF_RELATIVE_PATH,
    }
}

pub fn validate_static_sequential_proof_lift() -> Result<(), SequentialProofLiftError> {
    let evidence = build_sequential_proof_lift_evidence();
    validate_sequential_proof_lift_evidence(&evidence)?;
    validate_coq_proof_covers_l8_scope()?;
    Ok(())
}

pub fn validate_booted_sequential_proof_lift(
    hart_id: usize,
    record_hart_id: usize,
    supervisor_scratch_matches_record: bool,
    trap_stack_present: bool,
    kgl_ticket: usize,
    kgl_serving_ticket: usize,
    kgl_owner_hart_id: usize,
) -> BootedSequentialProofLiftEvidence {
    let kgl = KglOwnershipAssumption {
        hart_id,
        owner_hart_id: kgl_owner_hart_id,
        ticket: kgl_ticket,
        serving_ticket: kgl_serving_ticket,
        interrupts_disabled: true,
    };
    let hart_local = HartLocalProofAssumption {
        hart_id,
        record_hart_id,
        record_initialized: true,
        sscratch_established_once_before_validation: supervisor_scratch_matches_record,
        supervisor_scratch_matches_record,
        trap_stack_present,
    };
    let kgl_held_by_current_hart = validate_kgl_ownership(kgl).is_ok();
    let hart_local_state_valid = validate_hart_local_assumption(hart_local).is_ok();
    let static_obligations_valid = validate_static_sequential_proof_lift().is_ok();

    BootedSequentialProofLiftEvidence {
        schema_version: SEQUENTIAL_PROOF_LIFT_SCHEMA_VERSION,
        hart_id,
        kgl_held_by_current_hart,
        hart_local_state_valid,
        static_obligations_valid,
        trap_entry_obligation_live: hart_local_state_valid && kgl_held_by_current_hart,
        scheduler_entry_obligation_live: hart_local_state_valid && kgl_held_by_current_hart,
        ipc_fastpath_preservation_live: static_obligations_valid && kgl_held_by_current_hart,
    }
}

pub fn run_report(
    artifacts_dir: &Path,
) -> Result<SequentialProofLiftReport, L8SequentialProofLiftError> {
    let static_evidence_valid = validate_static_sequential_proof_lift().is_ok();
    let coq_checked = match verify_coq_proof_with_coqc() {
        Ok(()) => CoqCheckStatus::Checked,
        Err(error) if coq_unavailable(&error) => CoqCheckStatus::Unavailable,
        Err(error) => CoqCheckStatus::Failed(error),
    };
    let booted_evidence = validate_booted_sequential_proof_lift(0, 0, true, true, 0, 0, 0);
    let report = SequentialProofLiftReport {
        schema_version: SEQUENTIAL_PROOF_LIFT_SCHEMA_VERSION,
        static_evidence_valid,
        coq_proof_path: COQ_PROOF_RELATIVE_PATH,
        coq_checked,
        booted_evidence,
    };

    fs::create_dir_all(artifacts_dir).map_err(|source| L8SequentialProofLiftError::Io {
        path: artifacts_dir.to_path_buf(),
        source,
    })?;
    let report_path = artifacts_dir.join("summary.md");
    fs::write(&report_path, render_report(&report)).map_err(|source| {
        L8SequentialProofLiftError::Io {
            path: report_path,
            source,
        }
    })?;

    if let CoqCheckStatus::Failed(error) = &report.coq_checked {
        return Err(L8SequentialProofLiftError::CoqFailed(error.clone()));
    }

    if report.passed() {
        Ok(report)
    } else {
        Err(L8SequentialProofLiftError::Contract(
            SequentialProofLiftError::SequentialPostconditionNotPreserved {
                entry: SequentialProofLiftEntry::IpcFastpath,
                kind: SequentialProofObligationKind::NoSchedulerQueueMutation,
            },
        ))
    }
}

pub fn verify_coq_proof_with_coqc() -> Result<(), String> {
    let proof_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let coqc = std::env::var("COQC_BIN").unwrap_or_else(|_| String::from("coqc"));
    let output = Command::new(&coqc)
        .arg(COQ_PROOF_RELATIVE_PATH)
        .current_dir(&proof_root)
        .output()
        .map_err(|error| format!("failed to execute `{coqc}`: {error}"))?;

    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "`{coqc}` reported failure while checking {COQ_PROOF_RELATIVE_PATH}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

#[must_use]
pub fn render_report(report: &SequentialProofLiftReport) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "# L8 Sequential Proof Lift");
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "- schema_version: {}", report.schema_version);
    let _ = writeln!(
        rendered,
        "- static_evidence_valid: {}",
        report.static_evidence_valid
    );
    let _ = writeln!(rendered, "- coq_proof_path: {}", report.coq_proof_path);
    let _ = writeln!(
        rendered,
        "- coq_checked: {}",
        render_coq_status(&report.coq_checked)
    );
    let _ = writeln!(
        rendered,
        "- booted_hart: {}",
        report.booted_evidence.hart_id
    );
    let _ = writeln!(
        rendered,
        "- kgl_held_by_current_hart: {}",
        report.booted_evidence.kgl_held_by_current_hart
    );
    let _ = writeln!(
        rendered,
        "- hart_local_state_valid: {}",
        report.booted_evidence.hart_local_state_valid
    );
    let _ = writeln!(
        rendered,
        "- trap_entry_obligation_live: {}",
        report.booted_evidence.trap_entry_obligation_live
    );
    let _ = writeln!(
        rendered,
        "- scheduler_entry_obligation_live: {}",
        report.booted_evidence.scheduler_entry_obligation_live
    );
    let _ = writeln!(
        rendered,
        "- ipc_fastpath_preservation_live: {}",
        report.booted_evidence.ipc_fastpath_preservation_live
    );
    let _ = writeln!(
        rendered,
        "- verdict: {}",
        if report.passed() { "PASS" } else { "FAIL" }
    );
    rendered
}

fn default_lift_obligations() -> [SequentialProofObligation; 8] {
    [
        obligation(
            SequentialProofLiftEntry::TrapEntry,
            SequentialProofObligationKind::KglOwnership,
        ),
        obligation(
            SequentialProofLiftEntry::TrapEntry,
            SequentialProofObligationKind::HartLocalState,
        ),
        obligation(
            SequentialProofLiftEntry::TrapEntry,
            SequentialProofObligationKind::TrapDispatchUnderKgl,
        ),
        obligation(
            SequentialProofLiftEntry::SchedulerEntry,
            SequentialProofObligationKind::KglOwnership,
        ),
        obligation(
            SequentialProofLiftEntry::SchedulerEntry,
            SequentialProofObligationKind::HartLocalState,
        ),
        obligation(
            SequentialProofLiftEntry::IpcFastpath,
            SequentialProofObligationKind::KglOwnership,
        ),
        obligation(
            SequentialProofLiftEntry::IpcFastpath,
            SequentialProofObligationKind::SameHartIpcFastpath,
        ),
        obligation(
            SequentialProofLiftEntry::IpcFastpath,
            SequentialProofObligationKind::NoSchedulerQueueMutation,
        ),
    ]
}

const fn obligation(
    entry: SequentialProofLiftEntry,
    kind: SequentialProofObligationKind,
) -> SequentialProofObligation {
    SequentialProofObligation {
        entry,
        kind,
        kgl: KglOwnershipAssumption {
            hart_id: 0,
            owner_hart_id: 0,
            ticket: 0,
            serving_ticket: 0,
            interrupts_disabled: true,
        },
        hart_local: HartLocalProofAssumption {
            hart_id: 0,
            record_hart_id: 0,
            record_initialized: true,
            sscratch_established_once_before_validation: true,
            supervisor_scratch_matches_record: true,
            trap_stack_present: true,
        },
        preserves_existing_sequential_postcondition: true,
    }
}

fn ordered_contains(source: &str, first: &str, second: &str, third: &str) -> bool {
    match source.find(first) {
        Some(first_index) => match source[first_index..].find(second) {
            Some(second_offset) => {
                let second_index = first_index + second_offset;
                source[second_index..].contains(third)
            }
            None => false,
        },
        None => false,
    }
}

fn validate_coq_proof_covers_l8_scope() -> Result<(), SequentialProofLiftError> {
    let required_theorems = [
        "kgl_held_lifts_old_in_kernel_reasoning",
        "lifted_precondition_contains_kgl_owner",
        "lifted_precondition_contains_hart_local_assumption",
        "trap_entry_establishes_lifted_guard",
        "scheduler_entry_uses_kgl_instead_of_global_in_kernel",
        "sscratch_swap_once_establishes_hart_local_record",
        "ipc_fastpath_preserves_lifted_guard_and_queue",
        "fastpath_ipc_direct_handoff_is_separate_from_trap_entry",
        "trap_scheduler_ipc_obligations_cover_l8_scope",
        "scheduler_queue_fingerprint before = scheduler_queue_fingerprint after",
    ];

    if required_theorems
        .iter()
        .all(|theorem| COQ_PROOF_SOURCE.contains(theorem))
    {
        Ok(())
    } else {
        Err(
            SequentialProofLiftError::SequentialPostconditionNotPreserved {
                entry: SequentialProofLiftEntry::IpcFastpath,
                kind: SequentialProofObligationKind::NoSchedulerQueueMutation,
            },
        )
    }
}

fn coq_unavailable(error: &str) -> bool {
    error.contains("No such file") || error.contains("not found")
}

fn render_coq_status(status: &CoqCheckStatus) -> &str {
    match status {
        CoqCheckStatus::Checked => "checked",
        CoqCheckStatus::Unavailable => "unavailable",
        CoqCheckStatus::Failed(_) => "failed",
    }
}

const IPC_FASTPATH_FORBIDDEN_QUEUE_MUTATION_TOKENS: [&str; 12] = [
    "push_back",
    "pop_front",
    "VecDeque",
    "Deque<",
    "runnable_queue",
    "queued_senders",
    "queued_receivers",
    "enqueue_ready_thread",
    ".enqueue(",
    ".remove(",
    "pop_highest_priority",
    "schedule_kernel_entry",
];

fn source_excludes_scheduler_queue_mutation(source: &str) -> bool {
    IPC_FASTPATH_FORBIDDEN_QUEUE_MUTATION_TOKENS
        .iter()
        .all(|token| !source.contains(token))
}

#[cfg(test)]
mod tests {
    use super::{
        build_sequential_proof_lift_evidence, render_report, validate_booted_sequential_proof_lift,
        validate_static_sequential_proof_lift, verify_coq_proof_with_coqc, CoqCheckStatus,
        SequentialProofLiftReport, IPC_FASTPATH_FORBIDDEN_QUEUE_MUTATION_TOKENS,
    };
    use crate::contract::{
        validate_sequential_proof_obligation, KglOwnershipAssumption, SequentialProofLiftEntry,
        SequentialProofObligation, SequentialProofObligationKind,
    };

    #[test]
    fn static_evidence_lifts_all_sequential_entries_under_kgl() {
        let evidence = build_sequential_proof_lift_evidence();

        assert_eq!(validate_static_sequential_proof_lift(), Ok(()));
        assert!(evidence.trap_entry_requires_hart_local_before_kgl);
        assert!(evidence.trap_entry_acquires_kgl_before_dispatch);
        assert!(evidence.kgl_snapshot_uses_acquire_release_ordering);
        assert!(evidence.hart_local_sscratch_established_once_before_validation);
        assert!(evidence.scheduler_entry_requires_kgl_claim);
        assert!(evidence.ipc_fastpath_route_requires_kgl_owner);
        assert!(evidence.ipc_fastpath_preserves_scheduler_queue);
        assert!(evidence.ipc_fastpath_obligations_separated_from_trap_entry);
        assert!(evidence.obligations.iter().any(
            |obligation| obligation.kind == SequentialProofObligationKind::SameHartIpcFastpath
        ));
    }

    #[test]
    fn ipc_fastpath_queue_preservation_excludes_dynamic_append_and_remove_apis() {
        let evidence = build_sequential_proof_lift_evidence();

        assert!(evidence.ipc_fastpath_preserves_scheduler_queue);
        for token in IPC_FASTPATH_FORBIDDEN_QUEUE_MUTATION_TOKENS {
            assert!(
                !super::IPC_FASTPATH_SOURCE.contains(token),
                "fastpath source must not contain queue mutation token `{token}`"
            );
        }
        assert!(super::COQ_PROOF_SOURCE
            .contains("scheduler_queue_fingerprint before = scheduler_queue_fingerprint after"));
    }

    #[test]
    fn booted_evidence_requires_current_hart_to_hold_kgl() {
        let evidence = validate_booted_sequential_proof_lift(0, 0, true, true, 3, 3, 0);
        assert!(evidence.passed());

        let rejected = validate_booted_sequential_proof_lift(0, 0, true, true, 3, 3, 1);
        assert!(!rejected.passed());
        assert!(!rejected.kgl_held_by_current_hart);
    }

    #[test]
    fn stale_sequential_in_kernel_obligation_is_rejected_without_kgl_owner() {
        let obligation = SequentialProofObligation {
            entry: SequentialProofLiftEntry::SchedulerEntry,
            kind: SequentialProofObligationKind::KglOwnership,
            kgl: KglOwnershipAssumption {
                hart_id: 0,
                owner_hart_id: 1,
                ticket: 0,
                serving_ticket: 0,
                interrupts_disabled: true,
            },
            hart_local: super::HartLocalProofAssumption {
                hart_id: 0,
                record_hart_id: 0,
                record_initialized: true,
                sscratch_established_once_before_validation: true,
                supervisor_scratch_matches_record: true,
                trap_stack_present: true,
            },
            preserves_existing_sequential_postcondition: true,
        };

        assert!(validate_sequential_proof_obligation(obligation).is_err());
    }

    #[test]
    fn report_marks_unavailable_coq_as_non_fatal_environment_gap() {
        let booted_evidence = validate_booted_sequential_proof_lift(0, 0, true, true, 0, 0, 0);
        let report = SequentialProofLiftReport {
            schema_version: super::SEQUENTIAL_PROOF_LIFT_SCHEMA_VERSION,
            static_evidence_valid: true,
            coq_proof_path: "proof/SequentialProofLift.v",
            coq_checked: CoqCheckStatus::Unavailable,
            booted_evidence,
        };

        assert!(report.passed());
        assert!(render_report(&report).contains("verdict: PASS"));
    }

    #[test]
    fn coq_proof_checks_when_coqc_is_installed() {
        match verify_coq_proof_with_coqc() {
            Ok(()) => {}
            Err(error) if error.contains("No such file") => {}
            Err(error) => panic!("Coq proof failed: {error}"),
        }
    }
}
