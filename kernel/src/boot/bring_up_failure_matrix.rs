#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

#[cfg(feature = "std")]
extern crate std;

use crate::boot::qemu_evidence_channel::{EvidenceChannelError, EvidenceWrite};
use crate::mem::real_paging_bring_up::BringupError;
use crate::mem::rust_kernel_constructor::ConstructorError;
use crate::microkernel_contracts::boot::{BootFailureCode, BootFailureRecord};
use crate::microkernel_contracts::bring_up::{
    BringUpFailureCode, BringUpFailureDescriptor, BringUpMilestoneId, BRING_UP_FAILURE_MATRIX,
    CANONICAL_BRING_UP_SEQUENCE,
};
use crate::microkernel_contracts::qemu_evidence::{
    QemuEvidenceKind, QemuEvidenceParseError, QemuEvidenceRecord, QemuTerminalStatus,
};
use crate::microkernel_contracts::trap::MachineTrapSnapshot;
use heapless::Vec;

pub const MAX_BRING_UP_RECORDS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassifiedBringUpFailure {
    pub descriptor: BringUpFailureDescriptor,
    pub terminal_status: QemuTerminalStatus,
}

impl ClassifiedBringUpFailure {
    #[must_use]
    pub const fn new(code: BringUpFailureCode) -> Self {
        Self {
            descriptor: BringUpFailureDescriptor::from_code(code),
            terminal_status: QemuTerminalStatus::failure(code.code()),
        }
    }
}

#[must_use]
pub const fn failure_matrix() -> &'static [BringUpFailureDescriptor] {
    &BRING_UP_FAILURE_MATRIX
}

#[must_use]
pub fn classify_boot_failure(record: &BootFailureRecord) -> ClassifiedBringUpFailure {
    match record.code {
        BootFailureCode::EmptyRegion { .. }
        | BootFailureCode::RegionOrderViolation { .. }
        | BootFailureCode::RegionAlignmentViolation { .. }
        | BootFailureCode::TrapVectorOutsideBootText { .. }
        | BootFailureCode::RustEntryOutsideBootText { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::AssemblyLayoutInvalid)
        }
        BootFailureCode::StackPointerMisaligned { .. }
        | BootFailureCode::StackPointerOutsideBootStack { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::AssemblyStackContractInvalid)
        }
        BootFailureCode::NonPrimaryHartEnteredRust { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::AssemblyHartRoutingInvalid)
        }
        BootFailureCode::TrapVectorStateMismatch { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::AssemblyTrapVectorInvalid)
        }
        BootFailureCode::MachineInterruptsEnabled { .. }
        | BootFailureCode::MachineInterruptMaskNonZero { .. }
        | BootFailureCode::AddressTranslationActive { .. }
        | BootFailureCode::ScratchRegisterMismatch { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::AssemblyMachineStateInvalid)
        }
        BootFailureCode::MilestoneOutOfOrder { .. }
        | BootFailureCode::MilestoneCapacityExceeded { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::RustTransferSequenceInvalid)
        }
    }
}

#[must_use]
pub fn classify_constructor_error(error: &ConstructorError) -> ClassifiedBringUpFailure {
    match error {
        ConstructorError::MissingUntypedSources
        | ConstructorError::MissingRootCspace
        | ConstructorError::MissingRootVspace
        | ConstructorError::MissingInitialThread
        | ConstructorError::MissingInitialIpcEndpoint
        | ConstructorError::MissingInitialReplyEndpoint
        | ConstructorError::DuplicateObjectId { .. }
        | ConstructorError::WrongObjectKind { .. }
        | ConstructorError::InvalidRoleKind { .. }
        | ConstructorError::InvalidObjectSize { .. }
        | ConstructorError::ZeroCapacityCspace { .. }
        | ConstructorError::NonCspaceHasSlots { .. }
        | ConstructorError::InitialThreadDescriptorMissing { .. }
        | ConstructorError::RootCspaceExceedsStaticLayout { .. }
        | ConstructorError::CountOutOfRange { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::ConstructorManifestInvalid)
        }
        ConstructorError::DuplicateUntypedSource { .. }
        | ConstructorError::UnknownUntypedSource { .. }
        | ConstructorError::RetypeBudgetExceeded { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::ConstructorRetypeInvalid)
        }
        ConstructorError::DuplicateCapabilityId { .. }
        | ConstructorError::UnknownObjectReference { .. }
        | ConstructorError::CapabilitySlotOutOfRange { .. }
        | ConstructorError::FixedSlotTargetMismatch { .. }
        | ConstructorError::FixedSlotRightsMismatch { .. }
        | ConstructorError::Layout(_)
        | ConstructorError::Lookup(_) => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::ConstructorCapabilityInvalid)
        }
        ConstructorError::ThreadBoundToUnexpectedCspace { .. }
        | ConstructorError::Thread(_)
        | ConstructorError::MinimalSchedulerTransfer(_) => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::ConstructorThreadBindingInvalid)
        }
        ConstructorError::ObjectCapacityExceeded { .. }
        | ConstructorError::ThreadCapacityExceeded { .. }
        | ConstructorError::CapabilityCapacityExceeded { .. }
        | ConstructorError::RetypeWindowCapacityExceeded { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::ConstructorCapacityExceeded)
        }
    }
}

#[must_use]
pub fn classify_paging_error(error: &BringupError) -> ClassifiedBringUpFailure {
    match error {
        BringupError::MissingRootVspaceObject
        | BringupError::RootVspaceManifestMismatch
        | BringupError::MissingInitialThread
        | BringupError::MissingThreadBinding
        | BringupError::RootPageTableObjectMissing
        | BringupError::DuplicatePageTableObject
        | BringupError::DuplicateMappedObject
        | BringupError::MissingMappedObject
        | BringupError::ObjectKindMismatch { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::PagingObjectBindingInvalid)
        }
        BringupError::UnsupportedWordSize { .. } | BringupError::AddressSpaceAlreadyActivated => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::PagingActivationRejected)
        }
        BringupError::PageTableCapacityExceeded { .. }
        | BringupError::MappingCapacityExceeded { .. }
        | BringupError::ProofCapacityExceeded { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::PagingCapacityExceeded)
        }
        BringupError::MissingPageTableObjects
        | BringupError::PageTableObjectTooSmall { .. }
        | BringupError::UnalignedAddress { .. }
        | BringupError::UnalignedSize { .. }
        | BringupError::EmptyRegion { .. }
        | BringupError::NonCanonicalVirtualAddress { .. }
        | BringupError::RegionOverlaps { .. }
        | BringupError::InvalidPermissions { .. }
        | BringupError::WriteExecutePermissions { .. }
        | BringupError::ThreadEntryOutsideExecutableRegion { .. }
        | BringupError::ThreadStackPointerOutsideStackRegion { .. }
        | BringupError::MappingExceedsObject { .. }
        | BringupError::MappingConflict { .. } => {
            ClassifiedBringUpFailure::new(BringUpFailureCode::PagingLayoutInvalid)
        }
    }
}

#[must_use]
pub const fn classify_trap_install_failure() -> ClassifiedBringUpFailure {
    ClassifiedBringUpFailure::new(BringUpFailureCode::TrapVectorInstallRejected)
}

#[must_use]
pub const fn classify_unexpected_machine_trap(
    _snapshot: &MachineTrapSnapshot,
) -> ClassifiedBringUpFailure {
    ClassifiedBringUpFailure::new(BringUpFailureCode::UnexpectedMachineTrap)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReporterError {
    Channel(EvidenceChannelError),
    TerminalAlreadyEmitted,
    MilestoneOutOfOrder {
        expected: BringUpMilestoneId,
        observed: BringUpMilestoneId,
    },
    FailureBeforeStageReady {
        required: BringUpMilestoneId,
        failure: BringUpFailureCode,
    },
    SuccessBeforeFullSequence {
        expected: BringUpMilestoneId,
    },
}

pub struct BringUpReporter<'a, W: EvidenceWrite> {
    writer: &'a W,
    sequence: u32,
    milestones: Vec<BringUpMilestoneId, 12>,
    milestone_mask: u16,
    terminal: Option<QemuTerminalStatus>,
}

impl<'a, W: EvidenceWrite> BringUpReporter<'a, W> {
    #[must_use]
    pub fn new(writer: &'a W) -> Self {
        Self {
            writer,
            sequence: 0,
            milestones: Vec::new(),
            milestone_mask: 0,
            terminal: None,
        }
    }

    #[must_use]
    pub fn milestones(&self) -> &[BringUpMilestoneId] {
        self.milestones.as_slice()
    }

    #[must_use]
    pub const fn terminal_status(&self) -> Option<QemuTerminalStatus> {
        self.terminal
    }

    /// Emits the next canonical milestone record.
    ///
    /// # Errors
    ///
    /// Returns an error when the terminal record was already emitted, the
    /// milestone order is invalid, or the underlying evidence writer fails.
    pub fn emit_milestone(&mut self, milestone: BringUpMilestoneId) -> Result<(), ReporterError> {
        self.ensure_open_terminal()?;
        let expected = CANONICAL_BRING_UP_SEQUENCE[self.milestones.len()];
        if expected != milestone {
            return Err(ReporterError::MilestoneOutOfOrder {
                expected,
                observed: milestone,
            });
        }
        self.sequence = self.sequence.wrapping_add(1);
        let record =
            QemuEvidenceRecord::milestone_code(self.sequence, milestone.code(), milestone.label())
                .map_err(|_| ReporterError::Channel(EvidenceChannelError::EvidenceEncoding))?;
        self.write_record(&record)?;
        self.milestones
            .push(milestone)
            .map_err(|_| ReporterError::MilestoneOutOfOrder {
                expected,
                observed: milestone,
            })?;
        self.milestone_mask |= milestone_bit(milestone);
        Ok(())
    }

    /// Emits a terminal failure record once the required milestone prefix has
    /// been observed.
    ///
    /// # Errors
    ///
    /// Returns an error when the terminal record is already closed, the failure
    /// is reported before its required stage, or the underlying evidence writer
    /// cannot encode or write the terminal record.
    pub fn emit_failure(
        &mut self,
        failure: ClassifiedBringUpFailure,
    ) -> Result<QemuTerminalStatus, ReporterError> {
        self.ensure_open_terminal()?;
        let required = required_milestone_for_failure(failure.descriptor.code);
        if let Some(required) = required {
            if !has_milestone(self.milestone_mask, required) {
                return Err(ReporterError::FailureBeforeStageReady {
                    required,
                    failure: failure.descriptor.code,
                });
            }
        }

        self.sequence = self.sequence.wrapping_add(1);
        let record = QemuEvidenceRecord::failure(
            self.sequence,
            failure.descriptor.code.code(),
            failure.descriptor.label,
        )
        .map_err(|_| ReporterError::Channel(EvidenceChannelError::TerminalLabelInvalid))?;
        self.write_record(&record)?;
        self.terminal = Some(failure.terminal_status);
        Ok(failure.terminal_status)
    }

    /// Emits the canonical success milestone and terminal success record.
    ///
    /// # Errors
    ///
    /// Returns an error when the milestone sequence is incomplete, the terminal
    /// record was already emitted, or the underlying evidence writer fails.
    pub fn emit_success(&mut self) -> Result<QemuTerminalStatus, ReporterError> {
        self.ensure_open_terminal()?;
        let expected = CANONICAL_BRING_UP_SEQUENCE[self.milestones.len()];
        if expected != BringUpMilestoneId::BringUpSuccess {
            return Err(ReporterError::SuccessBeforeFullSequence { expected });
        }
        self.emit_milestone(BringUpMilestoneId::BringUpSuccess)?;
        self.sequence = self.sequence.wrapping_add(1);
        let record = QemuEvidenceRecord::success(self.sequence)
            .map_err(|_| ReporterError::Channel(EvidenceChannelError::EvidenceEncoding))?;
        self.write_record(&record)?;
        let status = QemuTerminalStatus::success();
        self.terminal = Some(status);
        Ok(status)
    }

    fn ensure_open_terminal(&self) -> Result<(), ReporterError> {
        if self.terminal.is_some() {
            return Err(ReporterError::TerminalAlreadyEmitted);
        }
        Ok(())
    }

    fn write_record(&self, record: &QemuEvidenceRecord) -> Result<(), ReporterError> {
        let line = record
            .encode()
            .map_err(|_| ReporterError::Channel(EvidenceChannelError::EvidenceEncoding))?;
        for byte in line.as_bytes() {
            self.writer
                .write_byte(*byte)
                .map_err(ReporterError::Channel)?;
        }
        self.writer.flush().map_err(ReporterError::Channel)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BringUpVerificationReport {
    pub records: Vec<QemuEvidenceRecord, MAX_BRING_UP_RECORDS>,
    pub milestones: Vec<BringUpMilestoneId, 12>,
    pub terminal_status: QemuTerminalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    Parse {
        line_number: usize,
        source: QemuEvidenceParseError,
    },
    EmptyTranscript,
    TooManyRecords {
        capacity: usize,
    },
    NonMonotonicSequence {
        previous: u32,
        current: u32,
    },
    UnknownMilestoneCode {
        code: u16,
    },
    UnknownFailureCode {
        code: u16,
    },
    MilestoneOutOfOrder {
        expected: BringUpMilestoneId,
        observed: BringUpMilestoneId,
    },
    TerminalRecordMissing,
    TerminalRecordNotLast,
    SuccessMissingBringUpSuccessMilestone,
    FailureBeforeStageReady {
        required: BringUpMilestoneId,
        failure: BringUpFailureCode,
    },
}

/// Verifies a bring-up transcript against the canonical milestone ordering.
///
/// # Errors
///
/// Returns an error when the transcript is empty, malformed, out of order, or
/// terminates without the required canonical success/failure structure.
pub fn verify_transcript(input: &str) -> Result<BringUpVerificationReport, VerifyError> {
    let mut records: Vec<QemuEvidenceRecord, MAX_BRING_UP_RECORDS> = Vec::new();
    let mut milestones: Vec<BringUpMilestoneId, 12> = Vec::new();
    let mut milestone_mask = 0_u16;

    for (index, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record = QemuEvidenceRecord::parse(line).map_err(|source| VerifyError::Parse {
            line_number: index + 1,
            source,
        })?;
        if let Some(previous) = records.last() {
            if record.sequence <= previous.sequence {
                return Err(VerifyError::NonMonotonicSequence {
                    previous: previous.sequence,
                    current: record.sequence,
                });
            }
            if matches!(
                previous.kind,
                QemuEvidenceKind::Success | QemuEvidenceKind::Failure
            ) {
                return Err(VerifyError::TerminalRecordNotLast);
            }
        }

        if record.kind == QemuEvidenceKind::Milestone {
            let milestone = BringUpMilestoneId::from_code(record.code)
                .ok_or(VerifyError::UnknownMilestoneCode { code: record.code })?;
            let expected = CANONICAL_BRING_UP_SEQUENCE[milestones.len()];
            if milestone != expected {
                return Err(VerifyError::MilestoneOutOfOrder {
                    expected,
                    observed: milestone,
                });
            }
            milestones
                .push(milestone)
                .map_err(|_| VerifyError::TooManyRecords {
                    capacity: MAX_BRING_UP_RECORDS,
                })?;
            milestone_mask |= milestone_bit(milestone);
        }

        records
            .push(record)
            .map_err(|_| VerifyError::TooManyRecords {
                capacity: MAX_BRING_UP_RECORDS,
            })?;
    }

    let last = records.last().ok_or(VerifyError::EmptyTranscript)?;
    let terminal_status = match last.kind {
        QemuEvidenceKind::Success => {
            if !has_milestone(milestone_mask, BringUpMilestoneId::BringUpSuccess) {
                return Err(VerifyError::SuccessMissingBringUpSuccessMilestone);
            }
            QemuTerminalStatus::success()
        }
        QemuEvidenceKind::Failure => {
            let failure = BringUpFailureCode::from_code(last.code)
                .ok_or(VerifyError::UnknownFailureCode { code: last.code })?;
            if let Some(required) = required_milestone_for_failure(failure) {
                if !has_milestone(milestone_mask, required) {
                    return Err(VerifyError::FailureBeforeStageReady { required, failure });
                }
            }
            QemuTerminalStatus::failure(last.code)
        }
        QemuEvidenceKind::Milestone => return Err(VerifyError::TerminalRecordMissing),
    };

    Ok(BringUpVerificationReport {
        records,
        milestones,
        terminal_status,
    })
}

const fn milestone_bit(milestone: BringUpMilestoneId) -> u16 {
    match milestone {
        BringUpMilestoneId::ResetVector => 1_u16 << 0,
        BringUpMilestoneId::AssemblyEntry => 1_u16 << 1,
        BringUpMilestoneId::RustEntry => 1_u16 << 2,
        BringUpMilestoneId::ConstructorStart => 1_u16 << 3,
        BringUpMilestoneId::ConstructorComplete => 1_u16 << 4,
        BringUpMilestoneId::PagingActivated => 1_u16 << 5,
        BringUpMilestoneId::TrapsLive => 1_u16 << 6,
        BringUpMilestoneId::UserImageReady => 1_u16 << 7,
        BringUpMilestoneId::UserContextReady => 1_u16 << 8,
        BringUpMilestoneId::UserModeEntered => 1_u16 << 9,
        BringUpMilestoneId::UserTrapHandled => 1_u16 << 10,
        BringUpMilestoneId::BringUpSuccess => 1_u16 << 11,
    }
}

const fn has_milestone(mask: u16, milestone: BringUpMilestoneId) -> bool {
    (mask & milestone_bit(milestone)) != 0
}

const fn required_milestone_for_failure(failure: BringUpFailureCode) -> Option<BringUpMilestoneId> {
    match failure {
        BringUpFailureCode::AssemblyLayoutInvalid
        | BringUpFailureCode::AssemblyStackContractInvalid
        | BringUpFailureCode::AssemblyHartRoutingInvalid
        | BringUpFailureCode::AssemblyTrapVectorInvalid
        | BringUpFailureCode::AssemblyMachineStateInvalid
        | BringUpFailureCode::RustTransferSequenceInvalid => {
            Some(BringUpMilestoneId::AssemblyEntry)
        }
        BringUpFailureCode::ConstructorManifestInvalid
        | BringUpFailureCode::ConstructorRetypeInvalid
        | BringUpFailureCode::ConstructorCapabilityInvalid
        | BringUpFailureCode::ConstructorThreadBindingInvalid
        | BringUpFailureCode::ConstructorCapacityExceeded => {
            Some(BringUpMilestoneId::ConstructorStart)
        }
        BringUpFailureCode::PagingLayoutInvalid
        | BringUpFailureCode::PagingObjectBindingInvalid
        | BringUpFailureCode::PagingActivationRejected
        | BringUpFailureCode::PagingCapacityExceeded => {
            Some(BringUpMilestoneId::ConstructorComplete)
        }
        BringUpFailureCode::TrapVectorInstallRejected
        | BringUpFailureCode::TrapVectorNotLive
        | BringUpFailureCode::UnexpectedMachineTrap => Some(BringUpMilestoneId::PagingActivated),
        BringUpFailureCode::UserImageInvalid => Some(BringUpMilestoneId::TrapsLive),
        BringUpFailureCode::UserContextInvalid | BringUpFailureCode::UserTransitionRejected => {
            Some(BringUpMilestoneId::UserImageReady)
        }
        BringUpFailureCode::UserBinaryTrapUnexpected => Some(BringUpMilestoneId::UserModeEntered),
        BringUpFailureCode::TelemetryTransportFailure => None,
    }
}

#[cfg(test)]
mod tests {
    use ::std::borrow::ToOwned;
    use core::cell::RefCell;

    use crate::microkernel_contracts::boot::{
        BootFailureAction, BootFailureCode, BootFailureRecord, BootMilestone,
    };

    use super::{
        classify_boot_failure, classify_constructor_error, classify_paging_error,
        verify_transcript, BringUpReporter, BringUpVerificationReport, ClassifiedBringUpFailure,
        ReporterError, VerifyError,
    };
    use crate::boot::qemu_evidence_channel::{EvidenceChannelError, EvidenceWrite};
    use crate::mem::real_paging_bring_up::BringupError;
    use crate::mem::rust_kernel_constructor::ConstructorError;
    use crate::microkernel_contracts::bring_up::{BringUpFailureCode, BringUpMilestoneId};

    struct RecordingWriter {
        bytes: RefCell<[u8; 1024]>,
        len: RefCell<usize>,
    }

    impl RecordingWriter {
        fn new() -> Self {
            Self {
                bytes: RefCell::new([0; 1024]),
                len: RefCell::new(0),
            }
        }

        fn transcript(&self) -> std::string::String {
            let len = *self.len.borrow();
            let bytes = self.bytes.borrow();
            match core::str::from_utf8(&bytes[..len]) {
                Ok(value) => value.to_owned(),
                Err(error) => panic!("writer should contain utf-8: {error}"),
            }
        }
    }

    impl EvidenceWrite for RecordingWriter {
        fn write_byte(&self, byte: u8) -> Result<(), EvidenceChannelError> {
            let mut len = self.len.borrow_mut();
            let mut bytes = self.bytes.borrow_mut();
            bytes[*len] = byte;
            *len += 1;
            Ok(())
        }

        fn flush(&self) -> Result<(), EvidenceChannelError> {
            Ok(())
        }
    }

    #[test]
    fn boot_failure_maps_to_assembly_machine_state_code() {
        let failure = classify_boot_failure(&BootFailureRecord {
            code: BootFailureCode::MachineInterruptsEnabled { mstatus: 8 },
            action: BootFailureAction::Park,
            milestone: BootMilestone::MachineStateInitialized,
        });

        assert_eq!(
            failure.descriptor.code,
            BringUpFailureCode::AssemblyMachineStateInvalid
        );
        assert_eq!(failure.terminal_status.exit_code(), 0x2105);
    }

    #[test]
    fn constructor_and_paging_failures_map_deterministically() {
        let constructor =
            classify_constructor_error(&ConstructorError::CapabilityCapacityExceeded {
                capacity: 16,
            });
        let paging = classify_paging_error(&BringupError::RootVspaceManifestMismatch);

        assert_eq!(
            constructor.descriptor.code,
            BringUpFailureCode::ConstructorCapacityExceeded
        );
        assert_eq!(
            paging.descriptor.code,
            BringUpFailureCode::PagingObjectBindingInvalid
        );
    }

    #[test]
    fn reporter_emits_canonical_success_transcript() {
        let writer = RecordingWriter::new();
        let mut reporter = BringUpReporter::new(&writer);

        for milestone in [
            BringUpMilestoneId::ResetVector,
            BringUpMilestoneId::AssemblyEntry,
            BringUpMilestoneId::RustEntry,
            BringUpMilestoneId::ConstructorStart,
            BringUpMilestoneId::ConstructorComplete,
            BringUpMilestoneId::PagingActivated,
            BringUpMilestoneId::TrapsLive,
            BringUpMilestoneId::UserImageReady,
            BringUpMilestoneId::UserContextReady,
            BringUpMilestoneId::UserModeEntered,
            BringUpMilestoneId::UserTrapHandled,
        ] {
            if let Err(error) = reporter.emit_milestone(milestone) {
                panic!("milestone should emit: {error:?}");
            }
        }
        let status = match reporter.emit_success() {
            Ok(status) => status,
            Err(error) => panic!("success should emit: {error:?}"),
        };

        assert!(status.is_success());
        let report = verify_transcript(&writer.transcript());
        match report {
            Ok(BringUpVerificationReport {
                terminal_status, ..
            }) => assert!(terminal_status.is_success()),
            Err(error) => panic!("transcript should verify: {error:?}"),
        }
    }

    #[test]
    fn reporter_rejects_constructor_failure_before_constructor_start() {
        let writer = RecordingWriter::new();
        let mut reporter = BringUpReporter::new(&writer);
        if let Err(error) = reporter.emit_milestone(BringUpMilestoneId::ResetVector) {
            panic!("reset should emit: {error:?}");
        }
        if let Err(error) = reporter.emit_milestone(BringUpMilestoneId::AssemblyEntry) {
            panic!("assembly should emit: {error:?}");
        }

        let error = reporter.emit_failure(ClassifiedBringUpFailure::new(
            BringUpFailureCode::ConstructorManifestInvalid,
        ));
        assert_eq!(
            error,
            Err(ReporterError::FailureBeforeStageReady {
                required: BringUpMilestoneId::ConstructorStart,
                failure: BringUpFailureCode::ConstructorManifestInvalid,
            })
        );
    }

    #[test]
    fn verifier_rejects_success_without_bring_up_success_milestone() {
        let transcript = concat!(
            "P18|00000001|M|1000|reset-vector\n",
            "P18|00000002|M|1100|assembly-entry\n",
            "P18|00000003|M|1200|rust-entry\n",
            "P18|00000004|M|1300|constructor-start\n",
            "P18|00000005|M|1310|constructor-complete\n",
            "P18|00000006|M|1400|paging-activated\n",
            "P18|00000007|M|1500|traps-live\n",
            "P18|00000008|M|1600|user-image-ready\n",
            "P18|00000009|M|1610|user-context-ready\n",
            "P18|0000000A|M|1700|user-mode-entered\n",
            "P18|0000000B|M|1710|user-trap-handled\n",
            "P18|0000000C|S|0000|success\n"
        );

        assert_eq!(
            verify_transcript(transcript),
            Err(VerifyError::SuccessMissingBringUpSuccessMilestone)
        );
    }

    #[test]
    fn verifier_accepts_known_failure_code_after_required_prefix() {
        let transcript = concat!(
            "P18|00000001|M|1000|reset-vector\n",
            "P18|00000002|M|1100|assembly-entry\n",
            "P18|00000003|M|1200|rust-entry\n",
            "P18|00000004|M|1300|constructor-start\n",
            "P18|00000005|F|2301|constructor-manifest-invalid\n"
        );

        let report = match verify_transcript(transcript) {
            Ok(report) => report,
            Err(error) => panic!("failure transcript should verify: {error:?}"),
        };
        assert_eq!(report.terminal_status.exit_code(), 0x2301);
    }
}
