extern crate std as host;

use host::vec::Vec;

use crate::microkernel_contracts::qemu_evidence::{
    QemuBootMilestone, QemuEvidenceKind, QemuEvidenceParseError, QemuEvidenceRecord,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub records: Vec<QemuEvidenceRecord>,
    pub terminal_success: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    Parse {
        line_number: usize,
        source: QemuEvidenceParseError,
    },
    EmptyTranscript,
    NonMonotonicSequence {
        previous: u32,
        current: u32,
    },
    MissingMilestone(QemuBootMilestone),
    TerminalRecordMissing,
    TerminalRecordNotLast,
}

/// Verifies a host-side QEMU transcript for the minimal boot channel.
///
/// # Errors
///
/// Returns an error when the transcript is empty, malformed, non-monotonic, or
/// missing the required terminal record and milestone prefix.
pub fn verify_transcript(input: &str) -> Result<VerificationReport, VerifyError> {
    let mut records: Vec<QemuEvidenceRecord> = Vec::new();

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
        }
        records.push(record);
    }

    if records.is_empty() {
        return Err(VerifyError::EmptyTranscript);
    }

    require_milestone(&records, QemuBootMilestone::ResetVector)?;
    require_milestone(&records, QemuBootMilestone::RustEntry)?;

    let Some(last) = records.last() else {
        return Err(VerifyError::EmptyTranscript);
    };

    match last.kind {
        QemuEvidenceKind::Success => Ok(VerificationReport {
            records,
            terminal_success: true,
        }),
        QemuEvidenceKind::Failure => Ok(VerificationReport {
            records,
            terminal_success: false,
        }),
        QemuEvidenceKind::Milestone => Err(VerifyError::TerminalRecordMissing),
    }
}

fn require_milestone(
    records: &[QemuEvidenceRecord],
    milestone: QemuBootMilestone,
) -> Result<(), VerifyError> {
    let present = records.iter().any(|record| {
        record.kind == QemuEvidenceKind::Milestone && record.code == milestone.code()
    });
    if present {
        Ok(())
    } else {
        Err(VerifyError::MissingMilestone(milestone))
    }
}

#[cfg(test)]
mod tests {
    use super::{verify_transcript, VerifyError};

    #[test]
    fn verifier_accepts_reset_rust_entry_and_success() {
        let transcript = concat!(
            "P18|00000001|M|0001|reset-vector\n",
            "P18|00000002|M|0002|rust-entry\n",
            "P18|00000003|S|0000|success\n"
        );

        let report = match verify_transcript(transcript) {
            Ok(report) => report,
            Err(error) => panic!("verification should succeed: {error:?}"),
        };

        assert!(report.terminal_success);
        assert_eq!(report.records.len(), 3);
    }

    #[test]
    fn verifier_rejects_missing_rust_entry() {
        let transcript = concat!(
            "P18|00000001|M|0001|reset-vector\n",
            "P18|00000002|S|0000|success\n"
        );

        let result = verify_transcript(transcript);
        assert_eq!(
            result,
            Err(VerifyError::MissingMilestone(
                crate::arch::riscv64::l2_risc_v_hal_core::contracts::qemu_evidence::QemuBootMilestone::RustEntry
            ))
        );
    }
}
