use heapless::String as FixedString;

pub const MAX_QEMU_EVIDENCE_LABEL_LEN: usize = 32;
pub const MAX_QEMU_EVIDENCE_LINE_LEN: usize = 96;
pub const QEMU_EVIDENCE_MAGIC: &str = "P18";

pub type QemuEvidenceLabel = FixedString<MAX_QEMU_EVIDENCE_LABEL_LEN>;
pub type QemuEvidenceLine = FixedString<MAX_QEMU_EVIDENCE_LINE_LEN>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum QemuBootMilestone {
    ResetVector = 0x0001,
    RustEntry = 0x0002,
    PlatformDevicesReady = 0x0003,
    KernelMain = 0x0004,
}

impl QemuBootMilestone {
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ResetVector => "reset-vector",
            Self::RustEntry => "rust-entry",
            Self::PlatformDevicesReady => "platform-mmio-ready",
            Self::KernelMain => "kernel-main",
        }
    }

    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(Self::ResetVector),
            0x0002 => Some(Self::RustEntry),
            0x0003 => Some(Self::PlatformDevicesReady),
            0x0004 => Some(Self::KernelMain),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QemuEvidenceKind {
    Milestone,
    Success,
    Failure,
}

impl QemuEvidenceKind {
    #[must_use]
    pub const fn tag(self) -> char {
        match self {
            Self::Milestone => 'M',
            Self::Success => 'S',
            Self::Failure => 'F',
        }
    }

    pub const fn from_tag(tag: char) -> Option<Self> {
        match tag {
            'M' => Some(Self::Milestone),
            'S' => Some(Self::Success),
            'F' => Some(Self::Failure),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QemuTerminalStatus {
    raw: u32,
    exit_code: u16,
    success: bool,
}

impl QemuTerminalStatus {
    pub const PASS_RAW: u32 = 0x0000_5555;
    pub const FAIL_SENTINEL: u32 = 0x0000_3333;
    pub const RESET_RAW: u32 = 0x0000_7777;

    #[must_use]
    pub const fn success() -> Self {
        Self {
            raw: Self::PASS_RAW,
            exit_code: 0,
            success: true,
        }
    }

    #[must_use]
    pub const fn failure(exit_code: u16) -> Self {
        Self {
            raw: ((exit_code as u32) << 16) | Self::FAIL_SENTINEL,
            exit_code,
            success: false,
        }
    }

    #[must_use]
    pub const fn reset() -> Self {
        Self {
            raw: Self::RESET_RAW,
            exit_code: 0,
            success: false,
        }
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.raw
    }

    #[must_use]
    pub const fn exit_code(self) -> u16 {
        self.exit_code
    }

    #[must_use]
    pub const fn is_success(self) -> bool {
        self.success
    }

    pub const fn from_raw(raw: u32) -> Option<Self> {
        if raw == Self::PASS_RAW {
            return Some(Self::success());
        }
        if raw == Self::RESET_RAW {
            return Some(Self::reset());
        }
        if (raw & 0xffff) == Self::FAIL_SENTINEL {
            return Some(Self::failure((raw >> 16) as u16));
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuEvidenceRecord {
    pub sequence: u32,
    pub kind: QemuEvidenceKind,
    pub code: u16,
    pub label: QemuEvidenceLabel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QemuEvidenceLabelError {
    Empty,
    TooLong { max_len: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QemuEvidenceParseError {
    InvalidPrefix,
    InvalidFieldCount,
    InvalidSequence,
    InvalidKind,
    InvalidCode,
    InvalidLabel(QemuEvidenceLabelError),
}

pub fn parse_qemu_evidence_label(value: &str) -> Result<QemuEvidenceLabel, QemuEvidenceLabelError> {
    if value.is_empty() {
        return Err(QemuEvidenceLabelError::Empty);
    }

    let mut label = QemuEvidenceLabel::new();
    label
        .push_str(value)
        .map_err(|_| QemuEvidenceLabelError::TooLong {
            max_len: MAX_QEMU_EVIDENCE_LABEL_LEN,
        })?;
    Ok(label)
}

impl QemuEvidenceRecord {
    pub fn named(
        sequence: u32,
        kind: QemuEvidenceKind,
        code: u16,
        label: &str,
    ) -> Result<Self, QemuEvidenceLabelError> {
        Ok(Self {
            sequence,
            kind,
            code,
            label: parse_qemu_evidence_label(label)?,
        })
    }

    pub fn milestone_code(
        sequence: u32,
        code: u16,
        label: &str,
    ) -> Result<Self, QemuEvidenceLabelError> {
        Self::named(sequence, QemuEvidenceKind::Milestone, code, label)
    }

    pub fn milestone(
        sequence: u32,
        milestone: QemuBootMilestone,
    ) -> Result<Self, QemuEvidenceLabelError> {
        Self::milestone_code(sequence, milestone.code(), milestone.label())
    }

    pub fn success(sequence: u32) -> Result<Self, QemuEvidenceLabelError> {
        Self::named(sequence, QemuEvidenceKind::Success, 0, "success")
    }

    pub fn failure(
        sequence: u32,
        exit_code: u16,
        label: &str,
    ) -> Result<Self, QemuEvidenceLabelError> {
        Self::named(sequence, QemuEvidenceKind::Failure, exit_code, label)
    }

    pub fn encode(&self) -> Result<QemuEvidenceLine, core::fmt::Error> {
        use core::fmt::Write;

        let mut line = QemuEvidenceLine::new();
        writeln!(
            line,
            "{QEMU_EVIDENCE_MAGIC}|{:08X}|{}|{:04X}|{}",
            self.sequence,
            self.kind.tag(),
            self.code,
            self.label
        )?;
        Ok(line)
    }

    pub fn parse(line: &str) -> Result<Self, QemuEvidenceParseError> {
        let trimmed = line.trim_end_matches('\n').trim_end_matches('\r');
        let mut fields = trimmed.split('|');

        let prefix = fields
            .next()
            .ok_or(QemuEvidenceParseError::InvalidFieldCount)?;
        if prefix != QEMU_EVIDENCE_MAGIC {
            return Err(QemuEvidenceParseError::InvalidPrefix);
        }

        let sequence = u32::from_str_radix(
            fields
                .next()
                .ok_or(QemuEvidenceParseError::InvalidFieldCount)?,
            16,
        )
        .map_err(|_| QemuEvidenceParseError::InvalidSequence)?;

        let kind_field = fields
            .next()
            .ok_or(QemuEvidenceParseError::InvalidFieldCount)?;
        let mut kind_chars = kind_field.chars();
        let tag = kind_chars
            .next()
            .ok_or(QemuEvidenceParseError::InvalidKind)?;
        if kind_chars.next().is_some() {
            return Err(QemuEvidenceParseError::InvalidKind);
        }
        let kind = QemuEvidenceKind::from_tag(tag).ok_or(QemuEvidenceParseError::InvalidKind)?;

        let code = u16::from_str_radix(
            fields
                .next()
                .ok_or(QemuEvidenceParseError::InvalidFieldCount)?,
            16,
        )
        .map_err(|_| QemuEvidenceParseError::InvalidCode)?;

        let label = parse_qemu_evidence_label(
            fields
                .next()
                .ok_or(QemuEvidenceParseError::InvalidFieldCount)?,
        )
        .map_err(QemuEvidenceParseError::InvalidLabel)?;

        if fields.next().is_some() {
            return Err(QemuEvidenceParseError::InvalidFieldCount);
        }

        Ok(Self {
            sequence,
            kind,
            code,
            label,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        QemuBootMilestone, QemuEvidenceKind, QemuEvidenceParseError, QemuEvidenceRecord,
        QemuTerminalStatus,
    };

    #[test]
    fn evidence_lines_round_trip() {
        let record = match QemuEvidenceRecord::milestone(1, QemuBootMilestone::RustEntry) {
            Ok(record) => record,
            Err(error) => panic!("milestone record should encode: {error:?}"),
        };

        let encoded = match record.encode() {
            Ok(line) => line,
            Err(error) => panic!("encoding should succeed: {error:?}"),
        };

        let parsed = match QemuEvidenceRecord::parse(encoded.as_str()) {
            Ok(record) => record,
            Err(error) => panic!("parsing should succeed: {error:?}"),
        };

        assert_eq!(parsed.sequence, 1);
        assert_eq!(parsed.kind, QemuEvidenceKind::Milestone);
        assert_eq!(parsed.code, QemuBootMilestone::RustEntry.code());
        assert_eq!(parsed.label.as_str(), "rust-entry");
    }

    #[test]
    fn invalid_prefix_is_rejected() {
        let parsed = QemuEvidenceRecord::parse("BAD|00000001|M|0001|reset-vector\n");
        assert_eq!(parsed, Err(QemuEvidenceParseError::InvalidPrefix));
    }

    #[test]
    fn sifive_terminal_status_round_trips() {
        let failure = QemuTerminalStatus::failure(7);
        assert_eq!(failure.raw(), 0x0007_3333);
        assert_eq!(QemuTerminalStatus::from_raw(failure.raw()), Some(failure));
        assert_eq!(
            QemuTerminalStatus::from_raw(QemuTerminalStatus::success().raw()),
            Some(QemuTerminalStatus::success())
        );
    }

    #[test]
    fn custom_milestone_code_round_trips() {
        let record = match QemuEvidenceRecord::milestone_code(7, 0x1500, "traps-live") {
            Ok(record) => record,
            Err(error) => panic!("custom milestone should encode: {error:?}"),
        };

        let encoded = match record.encode() {
            Ok(line) => line,
            Err(error) => panic!("encoding should succeed: {error:?}"),
        };
        let parsed = match QemuEvidenceRecord::parse(encoded.as_str()) {
            Ok(record) => record,
            Err(error) => panic!("parsing should succeed: {error:?}"),
        };

        assert_eq!(parsed.sequence, 7);
        assert_eq!(parsed.kind, QemuEvidenceKind::Milestone);
        assert_eq!(parsed.code, 0x1500);
        assert_eq!(parsed.label.as_str(), "traps-live");
    }
}
