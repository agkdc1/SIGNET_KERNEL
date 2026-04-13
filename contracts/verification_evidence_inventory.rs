pub const VERIFICATION_EVIDENCE_INVENTORY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationEvidenceCategory {
    CoqArtifact,
    KaniEvidence,
    QemuBootEvidence,
    AuditedTcbAssumption,
    VerificationGap,
}

impl VerificationEvidenceCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CoqArtifact => "coq_artifact",
            Self::KaniEvidence => "kani_evidence",
            Self::QemuBootEvidence => "qemu_boot_evidence",
            Self::AuditedTcbAssumption => "audited_tcb_assumption",
            Self::VerificationGap => "verification_gap",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationEvidenceStatus {
    Proven,
    Present,
    Missing,
    Audited,
    Open,
}

impl VerificationEvidenceStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Present => "present",
            Self::Missing => "missing",
            Self::Audited => "audited",
            Self::Open => "open",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationEvidenceEntry {
    pub id: String,
    pub category: VerificationEvidenceCategory,
    pub status: VerificationEvidenceStatus,
    pub summary: String,
    pub evidence_paths: Vec<String>,
    pub missing_paths: Vec<String>,
    pub verify_markers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationEvidenceInventorySummary {
    pub total_entries: usize,
    pub proven_coq_entries: usize,
    pub qemu_entries: usize,
    pub audited_tcb_entries: usize,
    pub missing_kani_entries: usize,
    pub open_gap_entries: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationEvidenceInventory {
    pub schema_version: u32,
    pub source_verify_md: String,
    pub entries: Vec<VerificationEvidenceEntry>,
    pub summary: VerificationEvidenceInventorySummary,
}
