#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};

#[path = "../../contracts/mva1_tcb_manifest.rs"]
pub mod contract;

use contract::{
    validate_tcb_manifest_report, KernelCrateBoundary, TcbAssumption, TcbManifestEntry,
    TcbManifestEntryKind, TcbManifestReport, TcbManifestSourceDigest, TcbManifestVerdict,
    TcbNonClaim, TcbTransitionPoint, MVA1_TCB_MANIFEST_HASH_ALGORITHM,
    MVA1_TCB_MANIFEST_SCHEMA_VERSION,
};

const DEFAULT_ARTIFACTS_DIR: &str = "artifacts/latest";
const REPORT_FILE: &str = "tcb-manifest.json";
const SUMMARY_FILE: &str = "summary.md";
const BUNDLE_FILE: &str = "bundle.sha256";

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
    #[arg(long)]
    pub microkernel_root: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

#[derive(Debug, Subcommand)]
pub enum CliCommand {
    /// Verify an existing generated TCB manifest artifact directory.
    Verify {
        #[arg(default_value = DEFAULT_ARTIFACTS_DIR)]
        artifacts_dir: PathBuf,
    },
}

#[derive(Debug)]
pub enum CliOutcome {
    Generated(Box<TcbManifestReport>),
    Verified(TcbManifestVerificationReport),
}

#[derive(Debug)]
pub struct TcbManifestVerificationReport {
    pub artifacts_dir: PathBuf,
    pub verdict: TcbManifestVerdict,
    pub bundle_sha256: String,
    pub summary_bytes: usize,
}

pub fn run_cli(cli: Cli) -> Result<CliOutcome, TcbManifestError> {
    match cli.command {
        Some(CliCommand::Verify { artifacts_dir }) => {
            let component_root = component_root()?;
            let artifacts_dir = absolutize(&component_root, &artifacts_dir);
            verify_bundle(&artifacts_dir).map(CliOutcome::Verified)
        }
        None => run_generate(cli.artifacts_dir, cli.microkernel_root)
            .map(Box::new)
            .map(CliOutcome::Generated),
    }
}

#[derive(Debug)]
pub enum TcbManifestError {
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
    Time(std::time::SystemTimeError),
}

impl fmt::Display for TcbManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(detail) => write!(f, "TCB manifest contract failed: {detail}"),
            Self::InvalidConfig(detail) => write!(f, "invalid TCB manifest config: {detail}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(
                    f,
                    "failed to parse or write JSON at {}: {source}",
                    path.display()
                )
            }
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for TcbManifestError {}

pub fn run(cli: Cli) -> Result<TcbManifestReport, TcbManifestError> {
    if cli.command.is_some() {
        return Err(TcbManifestError::InvalidConfig(
            "run() only supports manifest generation; use run_cli() for subcommands".to_string(),
        ));
    }
    run_generate(cli.artifacts_dir, cli.microkernel_root)
}

fn run_generate(
    artifacts_dir: PathBuf,
    microkernel_root: Option<PathBuf>,
) -> Result<TcbManifestReport, TcbManifestError> {
    let component_root = component_root()?;
    let microkernel_root = match microkernel_root {
        Some(root) => canonicalize_if_present(root)?,
        None => workspace_root(&component_root)?,
    };
    validate_microkernel_root(&microkernel_root)?;
    let artifacts_dir = absolutize(&component_root, &artifacts_dir);
    fs::create_dir_all(&artifacts_dir).map_err(|source| TcbManifestError::Io {
        path: artifacts_dir.clone(),
        source,
    })?;

    let audited_entries = audited_entries(&microkernel_root)?;
    let diagnostics = diagnostics(&microkernel_root, &audited_entries);
    let generated_at = generated_at_now()?;
    let transition_point = transition_point();
    let kernel_crate_boundary = kernel_crate_boundary();
    let toolchain_assumptions = toolchain_assumptions();
    let qemu_boundary_assumptions = qemu_boundary_assumptions();
    let non_claims = non_claims();
    let verdict = if has_missing_source_evidence(&audited_entries) {
        TcbManifestVerdict::Fail
    } else {
        TcbManifestVerdict::Pass
    };
    let manifest_bundle_sha256 = manifest_bundle_hash(BundleHashInput {
        transition_point: &transition_point,
        kernel_crate_boundary: &kernel_crate_boundary,
        audited_entries: &audited_entries,
        toolchain_assumptions: &toolchain_assumptions,
        qemu_boundary_assumptions: &qemu_boundary_assumptions,
        non_claims: &non_claims,
    })?;

    let report = TcbManifestReport {
        schema_version: MVA1_TCB_MANIFEST_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        verdict,
        hash_algorithm: MVA1_TCB_MANIFEST_HASH_ALGORITHM.to_string(),
        manifest_bundle_sha256,
        microkernel_root: microkernel_root.display().to_string(),
        transition_point,
        kernel_crate_boundary,
        audited_entries,
        toolchain_assumptions,
        qemu_boundary_assumptions,
        non_claims,
        diagnostics,
    };

    if report.verdict == TcbManifestVerdict::Pass {
        validate_tcb_manifest_report(&report)
            .map_err(|error| TcbManifestError::Contract(format!("{error:?}")))?;
    }

    let report_path = artifacts_dir.join(REPORT_FILE);
    let summary_path = artifacts_dir.join(SUMMARY_FILE);
    let bundle_path = artifacts_dir.join(BUNDLE_FILE);
    write_json(&report_path, &report)?;
    fs::write(&summary_path, render_summary(&report)).map_err(|source| TcbManifestError::Io {
        path: summary_path,
        source,
    })?;
    fs::write(&bundle_path, format!("{}\n", report.manifest_bundle_sha256)).map_err(|source| {
        TcbManifestError::Io {
            path: bundle_path,
            source,
        }
    })?;

    Ok(report)
}

pub fn verify_bundle(
    artifacts_dir: &Path,
) -> Result<TcbManifestVerificationReport, TcbManifestError> {
    let report_path = artifacts_dir.join(REPORT_FILE);
    let summary_path = artifacts_dir.join(SUMMARY_FILE);
    let bundle_path = artifacts_dir.join(BUNDLE_FILE);

    let report = read_json_report(&report_path)?;
    if report.verdict == TcbManifestVerdict::Pass {
        validate_tcb_manifest_report(&report)
            .map_err(|error| TcbManifestError::Contract(format!("{error:?}")))?;
    }

    let recomputed_bundle_sha256 = manifest_bundle_hash(BundleHashInput {
        transition_point: &report.transition_point,
        kernel_crate_boundary: &report.kernel_crate_boundary,
        audited_entries: &report.audited_entries,
        toolchain_assumptions: &report.toolchain_assumptions,
        qemu_boundary_assumptions: &report.qemu_boundary_assumptions,
        non_claims: &report.non_claims,
    })?;
    if recomputed_bundle_sha256 != report.manifest_bundle_sha256 {
        return Err(TcbManifestError::InvalidConfig(format!(
            "manifest_bundle_sha256 mismatch in {}: recorded {} recomputed {}",
            report_path.display(),
            report.manifest_bundle_sha256,
            recomputed_bundle_sha256
        )));
    }

    let bundle_sha256 =
        fs::read_to_string(&bundle_path).map_err(|source| TcbManifestError::Io {
            path: bundle_path.clone(),
            source,
        })?;
    let observed_bundle_sha256 = bundle_sha256.trim();
    if observed_bundle_sha256 != report.manifest_bundle_sha256 {
        return Err(TcbManifestError::InvalidConfig(format!(
            "bundle hash mismatch in {}: recorded {} manifest {}",
            bundle_path.display(),
            observed_bundle_sha256,
            report.manifest_bundle_sha256
        )));
    }

    let summary = fs::read_to_string(&summary_path).map_err(|source| TcbManifestError::Io {
        path: summary_path.clone(),
        source,
    })?;
    let expected_summary = render_summary(&report);
    if summary != expected_summary {
        return Err(TcbManifestError::InvalidConfig(format!(
            "summary mismatch in {}; regenerate the TCB manifest bundle",
            summary_path.display()
        )));
    }

    Ok(TcbManifestVerificationReport {
        artifacts_dir: artifacts_dir.to_path_buf(),
        verdict: report.verdict,
        bundle_sha256: report.manifest_bundle_sha256,
        summary_bytes: summary.len(),
    })
}

fn audited_entries(root: &Path) -> Result<Vec<TcbManifestEntry>, TcbManifestError> {
    let entries = vec![
        EntryTemplate {
            id: "audited-boot-shim",
            kind: TcbManifestEntryKind::AuditedBootShim,
            title: "Audited Boot Shim",
            trusted_scope: "Linker scripts, reset entry assembly, trap entry assembly, early UART/MMIO bring-up, machine initialization, and QEMU pass/fail exit remain inside the bounded release TCB.",
            proof_boundary_role: "These sources are audited assumptions consumed before the formal capability-governed Rust kernel boundary; Coq/Aeneas/Kani evidence does not prove the assembly end-to-end in MVA-1.",
            sources: &[
                SourceTemplate {
                    path: "kernel/src/linker/boot.ld",
                    markers: &["ENTRY(_start)", "__boot_text_start", "__boot_stack_start"],
                },
                SourceTemplate {
                    path: "kernel/src/boot/boot_entry.S",
                    markers: &["_start:", "csrw mtvec", "fence.i", "sfence.vma", "call boot_rust_entry"],
                },
                SourceTemplate {
                    path: "kernel/src/trap/trap_entry.S",
                    markers: &["machine_trap_entry", "call machine_trap_rust_entry"],
                },
                SourceTemplate {
                    path: "kernel/src/boot/qemu_channel.rs",
                    markers: &["FenceAcqRel", "FenceLoadLoad"],
                },
                SourceTemplate {
                    path: "kernel/src/boot/qemu_platform.rs",
                    markers: &["UART0_BASE", "VIRT_TEST_BASE"],
                },
                SourceTemplate {
                    path: "kernel/qemu_virt_boot/src/qemu_virt.S",
                    markers: &["QEMU_PASS_STATUS", "QEMU_FAIL_STATUS", "sfence.vma", "fence iorw, iorw"],
                },
            ],
            obligations: &[
                "Audit boot entry state before Rust observes the handoff record.",
                "Audit trap entry assembly through full architectural frame save before Rust dispatch.",
                "Audit QEMU UART/test-device MMIO semantics as evidence plumbing, not Coq semantics.",
                "Audit machine-state synchronization around fence and sfence instructions in final shipped code.",
            ],
            bound_artifacts: &[
                "audited_tcb_boundary/artifacts/latest/audited_tcb_boundary_report.json",
                "mva1_fence_verification_rules/artifacts/latest/report.json",
                "mva1_qemu_evidence/artifacts/latest/qemu-transcript-evidence.json",
            ],
        },
        EntryTemplate {
            id: "first-rust-instruction-transition",
            kind: TcbManifestEntryKind::FirstRustInstruction,
            title: "Transition To First Rust Instruction",
            trusted_scope: "Assembly transfers to boot_rust_entry with a handoff record; Rust validation resolves the handoff before entering boot_first_rust_instruction.",
            proof_boundary_role: "The formal capability-governed kernel boundary begins only after resolve_boot_handoff returns BootSuccessHandoff and records BootMilestone::TransferToRust.",
            sources: &[SourceTemplate {
                path: "kernel/src/boot/p17_boot_tcb_contract.rs",
                markers: &[
                    "pub fn resolve_boot_handoff",
                    "BootMilestone::TransferToRust",
                    "BootSuccessHandoff",
                    "pub extern \"C\" fn boot_rust_entry",
                    "pub extern \"C\" fn boot_first_rust_instruction",
                ],
            }],
            obligations: &[
                "Bind the assembly-to-Rust handoff type and transition symbol names.",
                "Keep validation failures fail-stop before exposing BootSuccessHandoff to proof-facing code.",
            ],
            bound_artifacts: &[
                "audited_tcb_boundary/artifacts/latest/audited_tcb_boundary_report.json",
                "mva1_coq_artifact_binding/artifacts/latest/coq-artifact-bindings.json",
                "mva1_kani_evidence/artifacts/latest/kani-evidence.json",
            ],
        },
        EntryTemplate {
            id: "kernel-crate-boundary",
            kind: TcbManifestEntryKind::KernelCrateBoundary,
            title: "Kernel Crate Boundary",
            trusted_scope: "The single kernel crate is the Rust implementation boundary for capability, paging, IPC, scheduling, SMP, trap, and proof-facing modules.",
            proof_boundary_role: "Global semantic proof obligations are assigned to Coq; local Rust implementation obligations are bound through Kani evidence; final ELF behavior is bound separately by provenance, objdump, and QEMU evidence.",
            sources: &[
                SourceTemplate {
                    path: "kernel/Cargo.toml",
                    markers: &["name = \"kernel\"", "edition = \"2021\""],
                },
                SourceTemplate {
                    path: "kernel/src/lib.rs",
                    markers: &["#![no_std]", "pub mod cap;", "pub mod ipc;", "pub mod smp;"],
                },
                SourceTemplate {
                    path: "kernel/src/microkernel_contracts.rs",
                    markers: &["pub mod boot", "pub mod paging", "CapabilityRights"],
                },
            ],
            obligations: &[
                "Preserve the kernel crate as the Rust assurance boundary for MVA-1.",
                "Keep audited assembly and QEMU runner code outside the Coq-owned semantic claim.",
            ],
            bound_artifacts: &[
                "mva1_binary_provenance/artifacts/latest/binary-provenance.json",
                "mva1_objdump_audit_tool/artifacts/latest/report.json",
                "mva1_coq_artifact_binding/artifacts/latest/coq-artifact-bindings.json",
                "mva1_kani_evidence/artifacts/latest/kani-evidence.json",
            ],
        },
    ];

    entries
        .into_iter()
        .map(|template| materialize_entry(root, template))
        .collect()
}

fn transition_point() -> TcbTransitionPoint {
    TcbTransitionPoint {
        transition_id: "boot-asm-to-rust-contract".to_string(),
        from_boundary: "audited boot shim TCB".to_string(),
        to_boundary: "formal capability-governed Rust kernel boundary".to_string(),
        rust_entry_symbol: "boot_rust_entry".to_string(),
        first_formal_instruction_symbol: "boot_first_rust_instruction".to_string(),
        handoff_contract_type: "BootSuccessHandoff".to_string(),
        source_path: "kernel/src/boot/p17_boot_tcb_contract.rs".to_string(),
        evidence_markers: vec![
            "resolve_boot_handoff".to_string(),
            "BootMilestone::TransferToRust".to_string(),
            "BootSuccessHandoff".to_string(),
        ],
    }
}

fn kernel_crate_boundary() -> KernelCrateBoundary {
    KernelCrateBoundary {
        crate_name: "kernel".to_string(),
        crate_path: "kernel".to_string(),
        formal_kernel_begins_after:
            "boot_first_rust_instruction receives a validated BootSuccessHandoff".to_string(),
        proof_owned_semantics: vec![
            "capability isolation and epoch safety".to_string(),
            "sequential proof lifting under the Kernel Global Lock".to_string(),
            "IPC fastpath direct sender-to-receiver handoff".to_string(),
            "SMP proof-boundary support for Phase 3a BKL multicore behavior".to_string(),
        ],
        explicitly_trusted_outside_coq: vec![
            "linker scripts and reset entry assembly".to_string(),
            "Layer 1 trap entry assembly until architectural state is saved".to_string(),
            "early UART/MMIO and QEMU pass/fail exit path".to_string(),
            "host toolchain and final optimized ELF generation".to_string(),
        ],
    }
}

fn toolchain_assumptions() -> Vec<TcbAssumption> {
    vec![
        TcbAssumption {
            id: "toolchain-identity-bound-by-provenance".to_string(),
            scope: "release binary construction".to_string(),
            assumption: "The Rust/Cargo toolchain identity used to produce the final optimized ELF is captured by binary provenance and hashed into the release evidence bundle.".to_string(),
            release_binding: vec![
                "mva1_binary_provenance/artifacts/latest/binary-provenance.json".to_string(),
                "mva1_binary_provenance/artifacts/latest/toolchain-identity.txt".to_string(),
            ],
        },
        TcbAssumption {
            id: "linker-script-bound-by-provenance".to_string(),
            scope: "release memory layout".to_string(),
            assumption: "The shipped linker script is a trusted input and its SHA-256 hash is recorded in the binary provenance record.".to_string(),
            release_binding: vec![
                "kernel/qemu_virt_boot/linker/qemu_virt.ld".to_string(),
                "mva1_binary_provenance/artifacts/latest/binary-provenance.json".to_string(),
            ],
        },
    ]
}

fn qemu_boundary_assumptions() -> Vec<TcbAssumption> {
    vec![
        TcbAssumption {
            id: "qemu-virt-functional-boundary".to_string(),
            scope: "hardware-boundary execution evidence".to_string(),
            assumption: "QEMU virt execution is treated as functional boot-path evidence for the target machine profile, not as a hardware timing proof or microarchitectural proof.".to_string(),
            release_binding: vec![
                "mva1_qemu_evidence/artifacts/latest/qemu-transcript-evidence.json".to_string(),
                "qemu_hardware_boundary_evidence/artifacts/latest/report.json".to_string(),
            ],
        },
        TcbAssumption {
            id: "qemu-evidence-channel".to_string(),
            scope: "serial transcript and pass/fail device".to_string(),
            assumption: "P18 serial evidence labels and QEMU pass/fail status words are trusted only as host-observed boundary evidence for the shipped ELF.".to_string(),
            release_binding: vec![
                "mva1_qemu_evidence/artifacts/latest/p18-transcript.log".to_string(),
                "mva1_qemu_evidence/artifacts/latest/serial.log".to_string(),
            ],
        },
    ]
}

fn non_claims() -> Vec<TcbNonClaim> {
    vec![
        TcbNonClaim {
            id: "no-sel4-level-assurance".to_string(),
            statement: "MVA-1 is not a seL4-level or seL4 equivalent whole-system assurance claim.".to_string(),
            rationale: "The bundle makes proof boundaries and evidence explicit, but it does not provide a complete abstract-to-concrete refinement proof for the whole kernel and audited assembly.".to_string(),
        },
        TcbNonClaim {
            id: "no-dwarf-proof-hinge".to_string(),
            statement: "DWARF/source-line mapping is not the proof hinge for fence or binary audits.".to_string(),
            rationale: "MVA-1 binds final optimized ELF provenance and symbol-bounded disassembly evidence; DWARF may be used for diagnostics only.".to_string(),
        },
        TcbNonClaim {
            id: "no-qemu-timing-proof".to_string(),
            statement: "QEMU transcripts are not hardware cycle evidence and not a microarchitectural timing proof.".to_string(),
            rationale: "QEMU validation supports target boot-path functionality for the virt profile while preserving the hardware-boundary assumption.".to_string(),
        },
    ]
}

struct EntryTemplate {
    id: &'static str,
    kind: TcbManifestEntryKind,
    title: &'static str,
    trusted_scope: &'static str,
    proof_boundary_role: &'static str,
    sources: &'static [SourceTemplate],
    obligations: &'static [&'static str],
    bound_artifacts: &'static [&'static str],
}

struct SourceTemplate {
    path: &'static str,
    markers: &'static [&'static str],
}

fn materialize_entry(
    root: &Path,
    template: EntryTemplate,
) -> Result<TcbManifestEntry, TcbManifestError> {
    let mut source_digests = Vec::with_capacity(template.sources.len());
    for source in template.sources {
        source_digests.push(source_digest(root, source)?);
    }
    Ok(TcbManifestEntry {
        id: template.id.to_string(),
        kind: template.kind,
        title: template.title.to_string(),
        trusted_scope: template.trusted_scope.to_string(),
        proof_boundary_role: template.proof_boundary_role.to_string(),
        source_digests,
        audit_obligations: template
            .obligations
            .iter()
            .map(|obligation| (*obligation).to_string())
            .collect(),
        bound_evidence_artifacts: template
            .bound_artifacts
            .iter()
            .map(|artifact| (*artifact).to_string())
            .collect(),
    })
}

fn source_digest(
    root: &Path,
    template: &SourceTemplate,
) -> Result<TcbManifestSourceDigest, TcbManifestError> {
    let path = root.join(template.path);
    let bytes = fs::read(&path).map_err(|source| TcbManifestError::Io {
        path: path.clone(),
        source,
    })?;
    let text = String::from_utf8_lossy(&bytes);
    let required_markers: Vec<String> = template
        .markers
        .iter()
        .map(|marker| (*marker).to_string())
        .collect();
    let observed_markers: Vec<String> = template
        .markers
        .iter()
        .filter(|marker| text.contains(**marker))
        .map(|marker| (*marker).to_string())
        .collect();
    let missing_markers: Vec<String> = template
        .markers
        .iter()
        .filter(|marker| !text.contains(**marker))
        .map(|marker| (*marker).to_string())
        .collect();

    Ok(TcbManifestSourceDigest {
        path: template.path.to_string(),
        sha256: sha256_bytes_hex(&bytes),
        size_bytes: bytes.len() as u64,
        required_markers,
        observed_markers,
        missing_markers,
    })
}

fn diagnostics(root: &Path, entries: &[TcbManifestEntry]) -> Vec<String> {
    let mut diagnostics = Vec::new();
    for entry in entries {
        for source in &entry.source_digests {
            for marker in &source.missing_markers {
                diagnostics.push(format!(
                    "missing marker for {} at {}: {}",
                    entry.id, source.path, marker
                ));
            }
        }
        for artifact in &entry.bound_evidence_artifacts {
            if !root.join(artifact).is_file() {
                diagnostics.push(format!(
                    "bound evidence artifact is not present yet for {}: {}",
                    entry.id, artifact
                ));
            }
        }
    }
    if diagnostics.is_empty() {
        diagnostics.push("all required TCB manifest source markers were observed".to_string());
    }
    diagnostics
}

fn has_missing_source_evidence(entries: &[TcbManifestEntry]) -> bool {
    entries
        .iter()
        .flat_map(|entry| entry.source_digests.iter())
        .any(|source| !source.missing_markers.is_empty())
}

struct BundleHashInput<'a> {
    transition_point: &'a TcbTransitionPoint,
    kernel_crate_boundary: &'a KernelCrateBoundary,
    audited_entries: &'a [TcbManifestEntry],
    toolchain_assumptions: &'a [TcbAssumption],
    qemu_boundary_assumptions: &'a [TcbAssumption],
    non_claims: &'a [TcbNonClaim],
}

fn manifest_bundle_hash(input: BundleHashInput<'_>) -> Result<String, TcbManifestError> {
    let bytes = serde_json::to_vec(&(
        input.transition_point,
        input.kernel_crate_boundary,
        input.audited_entries,
        input.toolchain_assumptions,
        input.qemu_boundary_assumptions,
        input.non_claims,
    ))
    .map_err(|source| TcbManifestError::Json {
        path: PathBuf::from("<bundle-hash-input>"),
        source,
    })?;
    Ok(sha256_bytes_hex(&bytes))
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), TcbManifestError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| TcbManifestError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, json).map_err(|source| TcbManifestError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn read_json_report(path: &Path) -> Result<TcbManifestReport, TcbManifestError> {
    let bytes = fs::read(path).map_err(|source| TcbManifestError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|source| TcbManifestError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn render_summary(report: &TcbManifestReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# MVA-1 TCB Manifest");
    let _ = writeln!(out);
    let _ = writeln!(out, "- schema_version: {}", report.schema_version);
    let _ = writeln!(out, "- generated_at_utc: {}", report.generated_at_utc);
    let _ = writeln!(out, "- verdict: {:?}", report.verdict);
    let _ = writeln!(out, "- bundle_sha256: {}", report.manifest_bundle_sha256);
    let _ = writeln!(out, "- microkernel_root: {}", report.microkernel_root);
    let _ = writeln!(
        out,
        "- transition: {} -> {} via {}",
        report.transition_point.from_boundary,
        report.transition_point.to_boundary,
        report.transition_point.first_formal_instruction_symbol
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Audited Entries");
    for entry in &report.audited_entries {
        let _ = writeln!(out, "- {} ({:?})", entry.id, entry.kind);
        for source in &entry.source_digests {
            let _ = writeln!(
                out,
                "  - {} sha256={} missing_markers={}",
                source.path,
                source.sha256,
                source.missing_markers.len()
            );
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Non-Claims");
    for non_claim in &report.non_claims {
        let _ = writeln!(out, "- {}: {}", non_claim.id, non_claim.statement);
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Diagnostics");
    for diagnostic in &report.diagnostics {
        let _ = writeln!(out, "- {diagnostic}");
    }
    out
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut rendered = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(rendered, "{byte:02x}");
    }
    rendered
}

struct GeneratedAt {
    unix_seconds: u64,
    utc_iso8601: String,
}

fn generated_at_now() -> Result<GeneratedAt, TcbManifestError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(TcbManifestError::Time)?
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

fn component_root() -> Result<PathBuf, TcbManifestError> {
    let cwd = std::env::current_dir().map_err(|source| TcbManifestError::Io {
        path: PathBuf::from("."),
        source,
    })?;
    if cwd.ends_with("mva1_tcb_manifest") {
        Ok(cwd)
    } else {
        Ok(PathBuf::from(env!("CARGO_MANIFEST_DIR")))
    }
}

fn workspace_root(component_root: &Path) -> Result<PathBuf, TcbManifestError> {
    component_root
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| TcbManifestError::InvalidConfig("component root has no parent".to_string()))
}

fn validate_microkernel_root(root: &Path) -> Result<(), TcbManifestError> {
    if !root.join("kernel").is_dir() || !root.join("contracts").is_dir() {
        return Err(TcbManifestError::InvalidConfig(format!(
            "not a microkernel root: {}",
            root.display()
        )));
    }
    Ok(())
}

fn canonicalize_if_present(path: PathBuf) -> Result<PathBuf, TcbManifestError> {
    if path.exists() {
        path.canonicalize().map_err(|source| TcbManifestError::Io {
            path: path.clone(),
            source,
        })
    } else {
        Ok(path)
    }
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
        audited_entries, kernel_crate_boundary, manifest_bundle_hash, non_claims, sha256_bytes_hex,
        toolchain_assumptions, transition_point, unix_seconds_to_utc_iso8601, verify_bundle,
        BundleHashInput,
    };
    use crate::contract::{validate_tcb_manifest_report, TcbManifestReport, TcbManifestVerdict};
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn hashes_bytes_as_lowercase_sha256() {
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn timestamp_format_is_stable() {
        assert_eq!(unix_seconds_to_utc_iso8601(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn default_manifest_contract_validates_against_repo_sources() {
        let root = std::env::var("MICROKERNEL_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| panic!("manifest dir has parent"))
            });
        let audited_entries =
            audited_entries(&root).unwrap_or_else(|error| panic!("audited entries: {error}"));
        let transition_point = transition_point();
        let kernel_crate_boundary = kernel_crate_boundary();
        let toolchain_assumptions = toolchain_assumptions();
        let qemu_boundary_assumptions = super::qemu_boundary_assumptions();
        let non_claims = non_claims();
        let manifest_bundle_sha256 = manifest_bundle_hash(BundleHashInput {
            transition_point: &transition_point,
            kernel_crate_boundary: &kernel_crate_boundary,
            audited_entries: &audited_entries,
            toolchain_assumptions: &toolchain_assumptions,
            qemu_boundary_assumptions: &qemu_boundary_assumptions,
            non_claims: &non_claims,
        })
        .unwrap_or_else(|error| panic!("bundle hash: {error}"));

        let report = TcbManifestReport {
            schema_version: crate::contract::MVA1_TCB_MANIFEST_SCHEMA_VERSION,
            generated_at_unix_seconds: 0,
            generated_at_utc: "1970-01-01T00:00:00Z".to_string(),
            verdict: TcbManifestVerdict::Pass,
            hash_algorithm: crate::contract::MVA1_TCB_MANIFEST_HASH_ALGORITHM.to_string(),
            manifest_bundle_sha256,
            microkernel_root: root.display().to_string(),
            transition_point,
            kernel_crate_boundary,
            audited_entries,
            toolchain_assumptions,
            qemu_boundary_assumptions,
            non_claims,
            diagnostics: vec!["test".to_string()],
        };

        validate_tcb_manifest_report(&report)
            .unwrap_or_else(|error| panic!("contract validation: {error:?}"));
    }

    #[test]
    fn verify_bundle_accepts_matching_manifest_summary_and_bundle_hash() {
        let root = std::env::var("MICROKERNEL_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| panic!("manifest dir has parent"))
            });
        let audited_entries =
            audited_entries(&root).unwrap_or_else(|error| panic!("audited entries: {error}"));
        let transition_point = transition_point();
        let kernel_crate_boundary = kernel_crate_boundary();
        let toolchain_assumptions = toolchain_assumptions();
        let qemu_boundary_assumptions = super::qemu_boundary_assumptions();
        let non_claims = non_claims();
        let manifest_bundle_sha256 = manifest_bundle_hash(BundleHashInput {
            transition_point: &transition_point,
            kernel_crate_boundary: &kernel_crate_boundary,
            audited_entries: &audited_entries,
            toolchain_assumptions: &toolchain_assumptions,
            qemu_boundary_assumptions: &qemu_boundary_assumptions,
            non_claims: &non_claims,
        })
        .unwrap_or_else(|error| panic!("bundle hash: {error}"));

        let report = TcbManifestReport {
            schema_version: crate::contract::MVA1_TCB_MANIFEST_SCHEMA_VERSION,
            generated_at_unix_seconds: 0,
            generated_at_utc: "1970-01-01T00:00:00Z".to_string(),
            verdict: TcbManifestVerdict::Pass,
            hash_algorithm: crate::contract::MVA1_TCB_MANIFEST_HASH_ALGORITHM.to_string(),
            manifest_bundle_sha256,
            microkernel_root: root.display().to_string(),
            transition_point,
            kernel_crate_boundary,
            audited_entries,
            toolchain_assumptions,
            qemu_boundary_assumptions,
            non_claims,
            diagnostics: vec!["test".to_string()],
        };

        let test_dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/tcb_manifest_verify_test");
        fs::create_dir_all(&test_dir)
            .unwrap_or_else(|error| panic!("create test artifact dir: {error}"));
        let json = serde_json::to_string_pretty(&report)
            .unwrap_or_else(|error| panic!("serialize report: {error}"));
        fs::write(test_dir.join(super::REPORT_FILE), json)
            .unwrap_or_else(|error| panic!("write report: {error}"));
        fs::write(
            test_dir.join(super::SUMMARY_FILE),
            super::render_summary(&report),
        )
        .unwrap_or_else(|error| panic!("write summary: {error}"));
        fs::write(
            test_dir.join(super::BUNDLE_FILE),
            format!("{}\n", report.manifest_bundle_sha256),
        )
        .unwrap_or_else(|error| panic!("write bundle hash: {error}"));

        let verification =
            verify_bundle(&test_dir).unwrap_or_else(|error| panic!("verify bundle: {error}"));
        assert_eq!(verification.bundle_sha256, report.manifest_bundle_sha256);
    }
}
