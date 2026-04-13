#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write};
use std::fs;
use std::path::{Component, Path, PathBuf};

use regex::Regex;

#[path = "../../contracts/aeneas_extraction_model.rs"]
pub mod contract;

pub use contract::{
    validate_aeneas_extraction_manifest, AeneasCoqObligation, AeneasExtractionEligibility,
    AeneasExtractionManifest, AeneasExtractionManifestError, AeneasExtractionTarget,
    AeneasKaniPrecondition, AeneasUnsupportedPatternRecord, UnsupportedRustPattern,
    AENEAS_EXTRACTION_MANIFEST, AENEAS_EXTRACTION_MODEL_SCHEMA_VERSION, AENEAS_EXTRACTION_TARGETS,
    AENEAS_UNSUPPORTED_PATTERN_RECORDS,
};

const ABSTRACT_SPEC_OBLIGATIONS_SOURCE: &str =
    include_str!("../../contracts/coq_abstract_spec_obligations.rs");
const KANI_HARNESS_CONTRACT_SOURCE: &str =
    include_str!("../../contracts/kani_rust_safety_harnesses.rs");

const UNSUPPORTED_PATTERN_RULES: [UnsupportedPatternRule; 8] = [
    UnsupportedPatternRule {
        pattern: UnsupportedRustPattern::AtomicOperation,
        production_regexes: &[
            r"\bAtomic(?:Bool|I(?:8|16|32|64|size)|U(?:8|16|32|64|size)|Ptr)\b",
            r"\bcompare_exchange(?:_weak)?\s*\(",
            r"\bOrdering\s*::",
        ],
        test_regexes: &[],
    },
    UnsupportedPatternRule {
        pattern: UnsupportedRustPattern::InlineAssemblyOrExternBoundary,
        production_regexes: &[r"\b(?:asm|global_asm)\s*!", r"\bextern\s+(?:fn|\{)"],
        test_regexes: &[],
    },
    UnsupportedPatternRule {
        pattern: UnsupportedRustPattern::HostOnlyStd,
        production_regexes: &[r"\bextern\s+crate\s+std\b", r"\bstd\s*::"],
        test_regexes: &[r"\bextern\s+crate\s+std\b", r"\bstd\s*::"],
    },
    UnsupportedPatternRule {
        pattern: UnsupportedRustPattern::RuntimePanic,
        production_regexes: &[r"\bpanic\s*!", r"\.\s*(?:expect|unwrap)\s*\("],
        test_regexes: &[],
    },
    UnsupportedPatternRule {
        pattern: UnsupportedRustPattern::SaturatingArithmetic,
        production_regexes: &[r"\.\s*saturating_(?:add|sub|mul)\s*\("],
        test_regexes: &[],
    },
    UnsupportedPatternRule {
        pattern: UnsupportedRustPattern::HeaplessVec,
        production_regexes: &[r"\bheapless\s*::\s*Vec\b", r"\bVec\s*<"],
        test_regexes: &[],
    },
    UnsupportedPatternRule {
        pattern: UnsupportedRustPattern::DropGuardSideEffect,
        production_regexes: &[
            r"\bimpl(?:\s*<[^>]*>)?\s+Drop\s+for\b",
            r"\bfn\s+drop\s*\(\s*&\s*mut\s+self\s*\)",
        ],
        test_regexes: &[],
    },
    UnsupportedPatternRule {
        pattern: UnsupportedRustPattern::ArchitectureSpecificHal,
        production_regexes: &[
            r"\btrait\s+HalInterface\b",
            r"\bfn\s+read_csr\b",
            r"\bfn\s+write_csr\b",
            r"\bfn\s+sfence_vma\b",
            r"\bfn\s+wfi\b",
            r"\bPrivilegedKernelHal\b",
        ],
        test_regexes: &[],
    },
];

const TEST_PANIC_REGEXES: &[&str] = &[r"\bpanic\s*!", r"\.\s*(?:expect|unwrap)\s*\("];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnsupportedPatternRule {
    pattern: UnsupportedRustPattern,
    production_regexes: &'static [&'static str],
    test_regexes: &'static [&'static str],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePatternFinding {
    pub pattern: UnsupportedRustPattern,
    pub observed_in_production: bool,
    pub observed_in_tests: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AeneasTargetAudit {
    pub target: AeneasExtractionTarget,
    pub rust_source_present: bool,
    pub declared_patterns_observed: bool,
    pub undeclared_patterns: Vec<UnsupportedRustPattern>,
    pub source_patterns: Vec<SourcePatternFinding>,
    pub coq_obligations_linked: bool,
    pub kani_preconditions_linked: bool,
}

impl AeneasTargetAudit {
    #[must_use]
    pub fn passed(&self) -> bool {
        self.rust_source_present
            && self.declared_patterns_observed
            && self.undeclared_patterns.is_empty()
            && self.coq_obligations_linked
            && self.kani_preconditions_linked
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AeneasExtractionReport {
    pub schema_version: u32,
    pub manifest_valid: bool,
    pub targets: Vec<AeneasTargetAudit>,
}

impl AeneasExtractionReport {
    #[must_use]
    pub fn passed(&self) -> bool {
        self.schema_version == AENEAS_EXTRACTION_MODEL_SCHEMA_VERSION
            && self.manifest_valid
            && self.targets.iter().all(AeneasTargetAudit::passed)
    }
}

#[derive(Debug)]
pub enum AeneasExtractionModelError {
    Contract(AeneasExtractionManifestError),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    AuditFailed(String),
}

impl fmt::Display for AeneasExtractionModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(error) => write!(f, "Aeneas extraction manifest failed: {error:?}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::AuditFailed(error) => write!(f, "Aeneas extraction audit failed: {error}"),
        }
    }
}

impl std::error::Error for AeneasExtractionModelError {}

impl From<AeneasExtractionManifestError> for AeneasExtractionModelError {
    fn from(value: AeneasExtractionManifestError) -> Self {
        Self::Contract(value)
    }
}

pub fn run_report(
    artifacts_dir: &Path,
) -> Result<AeneasExtractionReport, AeneasExtractionModelError> {
    let report = build_report()?;

    fs::create_dir_all(artifacts_dir).map_err(|source| AeneasExtractionModelError::Io {
        path: artifacts_dir.to_path_buf(),
        source,
    })?;

    let summary_path = artifacts_dir.join("summary.md");
    fs::write(&summary_path, render_report(&report)).map_err(|source| {
        AeneasExtractionModelError::Io {
            path: summary_path,
            source,
        }
    })?;

    let manifest_path = artifacts_dir.join("extraction_manifest.tsv");
    fs::write(&manifest_path, render_manifest_tsv()).map_err(|source| {
        AeneasExtractionModelError::Io {
            path: manifest_path,
            source,
        }
    })?;

    if report.passed() {
        Ok(report)
    } else {
        Err(AeneasExtractionModelError::AuditFailed(render_failures(
            &report,
        )))
    }
}

pub fn build_report() -> Result<AeneasExtractionReport, AeneasExtractionModelError> {
    validate_aeneas_extraction_manifest(&AENEAS_EXTRACTION_MANIFEST)?;
    let targets = AENEAS_EXTRACTION_MANIFEST
        .targets
        .iter()
        .map(audit_target)
        .collect();

    Ok(AeneasExtractionReport {
        schema_version: AENEAS_EXTRACTION_MODEL_SCHEMA_VERSION,
        manifest_valid: true,
        targets,
    })
}

#[must_use]
pub fn render_report(report: &AeneasExtractionReport) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "# Aeneas Extraction Model");
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "- schema_version: {}", report.schema_version);
    let _ = writeln!(rendered, "- manifest_valid: {}", report.manifest_valid);
    let _ = writeln!(rendered, "- targets: {}", report.targets.len());
    let _ = writeln!(
        rendered,
        "- extractable: {}",
        count_eligibility(report, AeneasExtractionEligibility::Extractable)
    );
    let _ = writeln!(
        rendered,
        "- model_shim_required: {}",
        count_eligibility(report, AeneasExtractionEligibility::ModelShimRequired)
    );
    let _ = writeln!(
        rendered,
        "- blocked: {}",
        count_eligibility(report, AeneasExtractionEligibility::Blocked)
    );
    let _ = writeln!(rendered, "- passed: {}", report.passed());
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "## Targets");
    let _ = writeln!(rendered);

    for audit in &report.targets {
        let _ = writeln!(rendered, "### {}", audit.target.module_id);
        let _ = writeln!(rendered);
        let _ = writeln!(rendered, "- rust_path: {}", audit.target.rust_path);
        let _ = writeln!(
            rendered,
            "- extracted_coq_path: {}",
            audit.target.extracted_coq_path
        );
        let _ = writeln!(rendered, "- eligibility: {:?}", audit.target.eligibility);
        let _ = writeln!(
            rendered,
            "- rust_source_present: {}",
            audit.rust_source_present
        );
        let _ = writeln!(
            rendered,
            "- declared_patterns_observed: {}",
            audit.declared_patterns_observed
        );
        let _ = writeln!(
            rendered,
            "- coq_obligations_linked: {}",
            audit.coq_obligations_linked
        );
        let _ = writeln!(
            rendered,
            "- kani_preconditions_linked: {}",
            audit.kani_preconditions_linked
        );
        let _ = writeln!(
            rendered,
            "- unsupported_patterns: {}",
            render_patterns(audit.target.unsupported_patterns)
        );
        let _ = writeln!(
            rendered,
            "- undeclared_patterns: {}",
            render_owned_patterns(&audit.undeclared_patterns)
        );
        let _ = writeln!(
            rendered,
            "- coq_obligations: {}",
            render_coq_obligations(audit.target.coq_obligations)
        );
        let _ = writeln!(
            rendered,
            "- kani_preconditions: {}",
            render_kani_preconditions(audit.target.kani_preconditions)
        );
        let _ = writeln!(rendered, "- passed: {}", audit.passed());
        let _ = writeln!(rendered);
    }

    rendered
}

#[must_use]
pub fn render_manifest_tsv() -> String {
    let mut rendered = String::from(
        "module_id\trust_path\textracted_coq_path\teligibility\tunsupported_patterns\tcoq_obligations\tkani_preconditions\n",
    );
    for target in AENEAS_EXTRACTION_MANIFEST.targets {
        let _ = writeln!(
            rendered,
            "{}\t{}\t{}\t{:?}\t{}\t{}\t{}",
            target.module_id,
            target.rust_path,
            target.extracted_coq_path,
            target.eligibility,
            render_patterns(target.unsupported_patterns),
            render_coq_obligations(target.coq_obligations),
            render_kani_preconditions(target.kani_preconditions)
        );
    }
    rendered
}

#[must_use]
pub fn render_failures(report: &AeneasExtractionReport) -> String {
    let mut rendered = String::new();
    for audit in &report.targets {
        if audit.passed() {
            continue;
        }
        let _ = writeln!(rendered, "{} failed:", audit.target.module_id);
        if !audit.rust_source_present {
            let _ = writeln!(rendered, "- missing Rust source {}", audit.target.rust_path);
        }
        if !audit.declared_patterns_observed {
            let _ = writeln!(
                rendered,
                "- declared unsupported patterns were not observed"
            );
        }
        if !audit.undeclared_patterns.is_empty() {
            let _ = writeln!(
                rendered,
                "- undeclared unsupported patterns: {}",
                render_owned_patterns(&audit.undeclared_patterns)
            );
        }
        if !audit.coq_obligations_linked {
            let _ = writeln!(rendered, "- Coq obligation links are missing");
        }
        if !audit.kani_preconditions_linked {
            let _ = writeln!(rendered, "- Kani precondition links are missing");
        }
    }
    rendered
}

fn audit_target(target: &AeneasExtractionTarget) -> AeneasTargetAudit {
    let source = source_for_path(target.rust_path);
    let source_patterns = source
        .as_deref()
        .map_or_else(Vec::new, scan_source_patterns);
    let detected_production_patterns: Vec<UnsupportedRustPattern> = source_patterns
        .iter()
        .filter(|finding| finding.observed_in_production)
        .map(|finding| finding.pattern)
        .collect();

    let undeclared_patterns = detected_production_patterns
        .iter()
        .copied()
        .filter(|pattern| !target.unsupported_patterns.contains(pattern))
        .filter(|pattern| should_block_without_declaration(target, *pattern))
        .collect();

    AeneasTargetAudit {
        target: *target,
        rust_source_present: source.is_some(),
        declared_patterns_observed: target.unsupported_patterns.iter().all(|pattern| {
            source_patterns.iter().any(|finding| {
                finding.pattern == *pattern
                    && (finding.observed_in_production || finding.observed_in_tests)
            })
        }),
        undeclared_patterns,
        source_patterns,
        coq_obligations_linked: target
            .coq_obligations
            .iter()
            .all(|obligation| coq_obligation_is_linked(*obligation)),
        kani_preconditions_linked: target
            .kani_preconditions
            .iter()
            .all(|precondition| kani_precondition_is_linked(*precondition)),
    }
}

fn scan_source_patterns(source: &str) -> Vec<SourcePatternFinding> {
    let scrubbed_source = scrub_comments_and_string_literals(source);
    let production = production_source(&scrubbed_source);
    let tests = test_source(&scrubbed_source);
    let mut findings: Vec<SourcePatternFinding> = UNSUPPORTED_PATTERN_RULES
        .iter()
        .filter_map(|rule| {
            let observed_in_production = contains_any_regex(production, rule.production_regexes);
            let observed_in_tests = contains_any_regex(tests, rule.test_regexes);
            if observed_in_production || observed_in_tests {
                Some(SourcePatternFinding {
                    pattern: rule.pattern,
                    observed_in_production,
                    observed_in_tests,
                })
            } else {
                None
            }
        })
        .collect();

    if contains_any_regex(tests, TEST_PANIC_REGEXES) {
        findings.push(SourcePatternFinding {
            pattern: UnsupportedRustPattern::TestOnlyPanic,
            observed_in_production: false,
            observed_in_tests: true,
        });
    }

    findings
}

fn source_for_path(path: &str) -> Option<String> {
    let relative_path = Path::new(path);
    if relative_path.is_absolute()
        || relative_path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        || !relative_path.starts_with("kernel/src")
    {
        return None;
    }

    fs::read_to_string(microkernel_root().join(relative_path)).ok()
}

fn microkernel_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    match manifest_dir.parent() {
        Some(parent) => parent.to_path_buf(),
        None => manifest_dir.to_path_buf(),
    }
}

fn production_source(source: &str) -> &str {
    match source.find("#[cfg(test)]") {
        Some(index) => &source[..index],
        None => source,
    }
}

fn test_source(source: &str) -> &str {
    match source.find("#[cfg(test)]") {
        Some(index) => &source[index..],
        None => "",
    }
}

fn contains_any_regex(source: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|pattern| match Regex::new(pattern) {
        Ok(regex) => regex.is_match(source),
        Err(_) => false,
    })
}

fn scrub_comments_and_string_literals(source: &str) -> String {
    let mut scrubbed = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '/' if chars.peek() == Some(&'/') => {
                scrubbed.push(' ');
                scrubbed.push(' ');
                let _ = chars.next();
                for comment_ch in chars.by_ref() {
                    if comment_ch == '\n' {
                        scrubbed.push('\n');
                        break;
                    }
                    scrubbed.push(' ');
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                scrubbed.push(' ');
                scrubbed.push(' ');
                let _ = chars.next();
                let mut previous = '\0';
                for comment_ch in chars.by_ref() {
                    if comment_ch == '\n' {
                        scrubbed.push('\n');
                    } else {
                        scrubbed.push(' ');
                    }
                    if previous == '*' && comment_ch == '/' {
                        break;
                    }
                    previous = comment_ch;
                }
            }
            '"' => {
                scrubbed.push(' ');
                let mut escaped = false;
                for string_ch in chars.by_ref() {
                    if string_ch == '\n' {
                        scrubbed.push('\n');
                    } else {
                        scrubbed.push(' ');
                    }
                    if string_ch == '"' && !escaped {
                        break;
                    }
                    escaped = string_ch == '\\' && !escaped;
                    if string_ch != '\\' {
                        escaped = false;
                    }
                }
            }
            'r' => {
                let mut probe = chars.clone();
                let mut hash_count = 0;
                while probe.peek() == Some(&'#') {
                    hash_count += 1;
                    let _ = probe.next();
                }

                if probe.peek() == Some(&'"') {
                    scrubbed.push(' ');
                    for _ in 0..hash_count {
                        scrubbed.push(' ');
                        let _ = chars.next();
                    }
                    scrubbed.push(' ');
                    let _ = chars.next();
                    scrub_raw_string_body(&mut chars, hash_count, &mut scrubbed);
                } else {
                    scrubbed.push(ch);
                }
            }
            _ => scrubbed.push(ch),
        }
    }

    scrubbed
}

fn scrub_raw_string_body(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    hash_count: usize,
    scrubbed: &mut String,
) {
    let mut after_quote = false;
    let mut matched_hashes = 0;

    for raw_ch in chars.by_ref() {
        if raw_ch == '\n' {
            scrubbed.push('\n');
        } else {
            scrubbed.push(' ');
        }

        if hash_count == 0 && raw_ch == '"' {
            break;
        }

        if after_quote {
            if raw_ch == '#' {
                matched_hashes += 1;
                if matched_hashes == hash_count {
                    break;
                }
            } else {
                after_quote = raw_ch == '"';
                matched_hashes = 0;
            }
        } else if raw_ch == '"' {
            after_quote = true;
            matched_hashes = 0;
        }
    }
}

fn should_block_without_declaration(
    target: &AeneasExtractionTarget,
    pattern: UnsupportedRustPattern,
) -> bool {
    if matches!(pattern, UnsupportedRustPattern::HeaplessVec) {
        return false;
    }

    if matches!(pattern, UnsupportedRustPattern::ArchitectureSpecificHal) {
        return matches!(
            target.eligibility,
            AeneasExtractionEligibility::Blocked | AeneasExtractionEligibility::ModelShimRequired
        );
    }

    true
}

fn coq_obligation_is_linked(obligation: AeneasCoqObligation) -> bool {
    match obligation {
        AeneasCoqObligation::CapabilityIsolation => {
            ABSTRACT_SPEC_OBLIGATIONS_SOURCE.contains("CapabilityIsolation")
        }
        AeneasCoqObligation::EpochSafety => {
            ABSTRACT_SPEC_OBLIGATIONS_SOURCE.contains("EpochSafety")
        }
        AeneasCoqObligation::IpcHandoffCorrectness => {
            ABSTRACT_SPEC_OBLIGATIONS_SOURCE.contains("IpcHandoffCorrectness")
        }
        AeneasCoqObligation::SequentialProofLift => {
            ABSTRACT_SPEC_OBLIGATIONS_SOURCE.contains("SequentialProofLift")
        }
        AeneasCoqObligation::AddressSpaceInvariants => {
            ABSTRACT_SPEC_OBLIGATIONS_SOURCE.contains("AddressSpaceInvariants")
        }
        AeneasCoqObligation::AbstractRefinement => {
            ABSTRACT_SPEC_OBLIGATIONS_SOURCE.contains("AbstractRefinement")
        }
    }
}

fn kani_precondition_is_linked(precondition: AeneasKaniPrecondition) -> bool {
    match precondition {
        AeneasKaniPrecondition::PanicFreedom => {
            KANI_HARNESS_CONTRACT_SOURCE.contains("PanicFreedom")
        }
        AeneasKaniPrecondition::ArithmeticOverflowAbsence => {
            KANI_HARNESS_CONTRACT_SOURCE.contains("ArithmeticOverflowAbsence")
        }
        AeneasKaniPrecondition::BoundsSafety => {
            KANI_HARNESS_CONTRACT_SOURCE.contains("BoundsSafety")
        }
        AeneasKaniPrecondition::UnwrapElimination => {
            KANI_HARNESS_CONTRACT_SOURCE.contains("UnwrapElimination")
        }
        AeneasKaniPrecondition::BoundedStateMachine => {
            KANI_HARNESS_CONTRACT_SOURCE.contains("BoundedStateMachine")
        }
        AeneasKaniPrecondition::TicketLockEdgeCases => {
            KANI_HARNESS_CONTRACT_SOURCE.contains("TicketLockEdgeCases")
        }
        AeneasKaniPrecondition::EpochCounterEdgeCases => {
            KANI_HARNESS_CONTRACT_SOURCE.contains("EpochCounterEdgeCases")
        }
        AeneasKaniPrecondition::CapabilitySlotLookupPreconditions => {
            KANI_HARNESS_CONTRACT_SOURCE.contains("CapabilitySlotLookupPreconditions")
        }
    }
}

fn count_eligibility(
    report: &AeneasExtractionReport,
    eligibility: AeneasExtractionEligibility,
) -> usize {
    report
        .targets
        .iter()
        .filter(|audit| audit.target.eligibility == eligibility)
        .count()
}

fn render_patterns(patterns: &[UnsupportedRustPattern]) -> String {
    if patterns.is_empty() {
        return "none".to_owned();
    }
    let mut rendered = String::new();
    for (index, pattern) in patterns.iter().enumerate() {
        if index > 0 {
            rendered.push(',');
        }
        let _ = write!(rendered, "{pattern:?}");
    }
    rendered
}

fn render_owned_patterns(patterns: &[UnsupportedRustPattern]) -> String {
    render_patterns(patterns)
}

fn render_coq_obligations(obligations: &[AeneasCoqObligation]) -> String {
    let mut rendered = String::new();
    for (index, obligation) in obligations.iter().enumerate() {
        if index > 0 {
            rendered.push(',');
        }
        let _ = write!(rendered, "{obligation:?}");
    }
    rendered
}

fn render_kani_preconditions(preconditions: &[AeneasKaniPrecondition]) -> String {
    let mut rendered = String::new();
    for (index, precondition) in preconditions.iter().enumerate() {
        if index > 0 {
            rendered.push(',');
        }
        let _ = write!(rendered, "{precondition:?}");
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_is_valid() {
        assert!(validate_aeneas_extraction_manifest(&AENEAS_EXTRACTION_MANIFEST).is_ok());
    }

    #[test]
    fn report_passes_static_audit() {
        let report = match build_report() {
            Ok(report) => report,
            Err(error) => panic!("report should build: {error}"),
        };
        assert!(report.passed(), "{}", render_failures(&report));
    }

    #[test]
    fn manifest_records_blocked_hal_boundary() {
        let report = match build_report() {
            Ok(report) => report,
            Err(error) => panic!("report should build: {error}"),
        };
        assert!(report.targets.iter().any(|audit| {
            audit.target.module_id == "arch.riscv64.hal"
                && audit.target.eligibility == AeneasExtractionEligibility::Blocked
        }));
    }

    #[test]
    fn unsupported_pattern_scan_ignores_comments_and_strings() {
        let findings = scan_source_patterns(
            r##"
            // panic!("comment only");
            const MESSAGE: &str = "AtomicUsize in prose";
            const RAW_MESSAGE: &str = r#"Vec<usize> in prose"#;
            pub fn checked_increment(value: usize) -> Option<usize> {
                value.checked_add(1)
            }
            "##,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn unsupported_pattern_scan_matches_rust_syntax_shapes() {
        let findings = scan_source_patterns(
            r#"
            use core::sync::atomic::{AtomicUsize, Ordering};

            pub struct Guard;

            impl Drop for Guard {
                fn drop(&mut self) {}
            }

            extern "C" fn boundary() {}
            "#,
        );

        assert!(findings
            .iter()
            .any(|finding| finding.pattern == UnsupportedRustPattern::AtomicOperation));
        assert!(findings
            .iter()
            .any(|finding| finding.pattern == UnsupportedRustPattern::DropGuardSideEffect));
        assert!(findings.iter().any(|finding| {
            finding.pattern == UnsupportedRustPattern::InlineAssemblyOrExternBoundary
        }));
    }
}
