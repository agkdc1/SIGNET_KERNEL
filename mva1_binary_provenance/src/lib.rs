#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::{self, Write};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use sha2::{Digest, Sha256};

#[path = "../../contracts/qemu_hardware_boundary_evidence.rs"]
pub mod contract;

use contract::{
    BinaryProvenanceEvidenceReport, BinaryProvenanceRecord, QEMU_HARDWARE_BOUNDARY_SCHEMA_VERSION,
};

const DEFAULT_ARTIFACTS_DIR: &str = "artifacts/latest";
const DEFAULT_RELEASE_ELF: &str =
    "../target/riscv64gc-unknown-none-elf/release/kernel-qemu-virt-boot";
const DEFAULT_LINKER_SCRIPT: &str = "../kernel/qemu_virt_boot/linker/qemu_virt.ld";
const DEFAULT_TARGET: &str = "riscv64gc-unknown-none-elf";
const DEFAULT_PACKAGE: &str = "kernel-qemu-virt-boot";

pub const REPORT_FILE: &str = "binary-provenance.json";
pub const TOOLCHAIN_IDENTITY_FILE: &str = "toolchain-identity.txt";
pub const SUMMARY_FILE: &str = "summary.md";

#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[arg(long, default_value = DEFAULT_ARTIFACTS_DIR)]
    pub artifacts_dir: PathBuf,
    #[arg(long, default_value = DEFAULT_RELEASE_ELF)]
    pub release_elf: PathBuf,
    #[arg(long, default_value = DEFAULT_LINKER_SCRIPT)]
    pub linker_script: PathBuf,
    #[arg(long, default_value = "git")]
    pub git: PathBuf,
    #[arg(long, default_value = "rustc")]
    pub rustc: PathBuf,
    #[arg(long, default_value = "cargo")]
    pub cargo: PathBuf,
    #[arg(long, default_value = DEFAULT_TARGET)]
    pub target: String,
    #[arg(long, default_value = DEFAULT_PACKAGE)]
    pub package: String,
}

#[derive(Debug)]
pub enum ProvenanceError {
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

impl fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(detail) => write!(f, "invalid provenance config: {detail}"),
            Self::Io { path, source } => write!(f, "I/O failure at {}: {source}", path.display()),
            Self::Json { path, source } => {
                write!(f, "failed to serialize {}: {source}", path.display())
            }
            Self::CommandFailed {
                program,
                args,
                code,
                stderr,
            } => write!(
                f,
                "command `{program} {}` failed with code {:?}: {}",
                args.join(" "),
                code,
                stderr.trim()
            ),
            Self::Time(source) => write!(f, "failed to read current time: {source}"),
        }
    }
}

impl std::error::Error for ProvenanceError {}

pub fn run(cli: Cli) -> Result<BinaryProvenanceEvidenceReport, ProvenanceError> {
    let component_root = component_root()?;
    let workspace_root = component_root
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            ProvenanceError::InvalidConfig("component root has no parent".to_string())
        })?;
    let artifacts_dir = absolutize(&component_root, &cli.artifacts_dir);
    let release_elf = absolutize(&component_root, &cli.release_elf);
    let linker_script = absolutize(&component_root, &cli.linker_script);
    validate_inputs(&release_elf, &linker_script)?;

    fs::create_dir_all(&artifacts_dir).map_err(|source| ProvenanceError::Io {
        path: artifacts_dir.clone(),
        source,
    })?;

    let git_sha = command_stdout(&cli.git, &["rev-parse", "HEAD"], &workspace_root)?;
    let git_status = command_stdout(&cli.git, &["status", "--porcelain"], &workspace_root)?;
    let git_dirty = !git_status.trim().is_empty();
    let rustc_version = command_stdout(&cli.rustc, &["-Vv"], &workspace_root)?;
    let cargo_version = command_stdout(&cli.cargo, &["-Vv"], &workspace_root)?;
    let toolchain_files = read_toolchain_files(&workspace_root)?;
    let toolchain_identity = render_toolchain_identity(ToolchainIdentityInput {
        rustc_version: &rustc_version,
        cargo_version: &cargo_version,
        toolchain_files: &toolchain_files,
        target: &cli.target,
        package: &cli.package,
    });
    let linker_script_hash = sha256_file_hex(&linker_script)?;
    let release_elf_hash = sha256_file_hex(&release_elf)?;
    let toolchain_hash = sha256_bytes_hex(toolchain_identity.as_bytes());
    let generated_at = generated_at_now()?;

    let mut collection_notes = Vec::new();
    collection_notes.push(
        "provenance was collected from host-side release artifacts without modifying the optimized kernel ELF".to_string(),
    );
    if git_dirty {
        collection_notes.push(
            "workspace had uncommitted changes at collection time; git_sha names HEAD, not a clean tree"
                .to_string(),
        );
    }

    let report = BinaryProvenanceEvidenceReport {
        schema_version: QEMU_HARDWARE_BOUNDARY_SCHEMA_VERSION,
        generated_at_unix_seconds: generated_at.unix_seconds,
        generated_at_utc: generated_at.utc_iso8601,
        record: BinaryProvenanceRecord {
            git_sha: git_sha.trim().to_string(),
            toolchain_hash,
            linker_script_hash,
        },
        release_elf_path: release_elf.display().to_string(),
        release_elf_hash,
        linker_script_path: linker_script.display().to_string(),
        toolchain_identity,
        git_dirty,
        collection_notes,
    };

    let report_path = artifacts_dir.join(REPORT_FILE);
    let toolchain_identity_path = artifacts_dir.join(TOOLCHAIN_IDENTITY_FILE);
    let summary_path = artifacts_dir.join(SUMMARY_FILE);
    write_json(&report_path, &report)?;
    fs::write(&toolchain_identity_path, &report.toolchain_identity).map_err(|source| {
        ProvenanceError::Io {
            path: toolchain_identity_path,
            source,
        }
    })?;
    fs::write(&summary_path, render_summary(&report)).map_err(|source| ProvenanceError::Io {
        path: summary_path,
        source,
    })?;

    Ok(report)
}

fn validate_inputs(release_elf: &Path, linker_script: &Path) -> Result<(), ProvenanceError> {
    if !release_elf.is_file() {
        return Err(ProvenanceError::InvalidConfig(format!(
            "release ELF does not exist: {}",
            release_elf.display()
        )));
    }
    if !linker_script.is_file() {
        return Err(ProvenanceError::InvalidConfig(format!(
            "linker script does not exist: {}",
            linker_script.display()
        )));
    }
    Ok(())
}

struct ToolchainIdentityInput<'a> {
    rustc_version: &'a str,
    cargo_version: &'a str,
    toolchain_files: &'a [ToolchainFile],
    target: &'a str,
    package: &'a str,
}

struct ToolchainFile {
    path: String,
    contents: String,
}

fn render_toolchain_identity(input: ToolchainIdentityInput<'_>) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "target={}", input.target);
    let _ = writeln!(rendered, "package={}", input.package);
    for file in input.toolchain_files {
        let _ = writeln!(rendered, "[{}]", file.path);
        rendered.push_str(file.contents.trim_end());
        rendered.push('\n');
    }
    let _ = writeln!(rendered, "[rustc -Vv]");
    rendered.push_str(input.rustc_version.trim_end());
    rendered.push('\n');
    let _ = writeln!(rendered, "[cargo -Vv]");
    rendered.push_str(input.cargo_version.trim_end());
    rendered.push('\n');
    rendered
}

fn read_toolchain_files(workspace_root: &Path) -> Result<Vec<ToolchainFile>, ProvenanceError> {
    let mut files = Vec::new();
    for relative in ["rust-toolchain.toml", "rust-toolchain"] {
        let path = workspace_root.join(relative);
        if path.is_file() {
            let contents = fs::read_to_string(&path).map_err(|source| ProvenanceError::Io {
                path: path.clone(),
                source,
            })?;
            files.push(ToolchainFile {
                path: relative.to_string(),
                contents,
            });
        }
    }
    Ok(files)
}

fn command_stdout(program: &Path, args: &[&str], cwd: &Path) -> Result<String, ProvenanceError> {
    let output = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|source| ProvenanceError::Io {
            path: program.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        return Err(ProvenanceError::CommandFailed {
            program: program.display().to_string(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn sha256_file_hex(path: &Path) -> Result<String, ProvenanceError> {
    let bytes = fs::read(path).map_err(|source| ProvenanceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(sha256_bytes_hex(&bytes))
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut rendered = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(rendered, "{byte:02x}");
    }
    rendered
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), ProvenanceError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| ProvenanceError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, json).map_err(|source| ProvenanceError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn render_summary(report: &BinaryProvenanceEvidenceReport) -> String {
    let mut rendered = String::new();
    let _ = writeln!(rendered, "# MVA-1 Binary Provenance");
    let _ = writeln!(rendered);
    let _ = writeln!(rendered, "- schema_version: {}", report.schema_version);
    let _ = writeln!(rendered, "- generated_at_utc: {}", report.generated_at_utc);
    let _ = writeln!(rendered, "- git_sha: {}", report.record.git_sha);
    let _ = writeln!(rendered, "- git_dirty: {}", report.git_dirty);
    let _ = writeln!(
        rendered,
        "- toolchain_hash: {}",
        report.record.toolchain_hash
    );
    let _ = writeln!(
        rendered,
        "- linker_script_hash: {}",
        report.record.linker_script_hash
    );
    let _ = writeln!(rendered, "- release_elf_hash: {}", report.release_elf_hash);
    let _ = writeln!(rendered, "- release_elf: {}", report.release_elf_path);
    let _ = writeln!(rendered, "- linker_script: {}", report.linker_script_path);
    for note in &report.collection_notes {
        let _ = writeln!(rendered, "- note: {note}");
    }
    rendered
}

struct GeneratedAt {
    unix_seconds: u64,
    utc_iso8601: String,
}

fn generated_at_now() -> Result<GeneratedAt, ProvenanceError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(ProvenanceError::Time)?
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

fn component_root() -> Result<PathBuf, ProvenanceError> {
    std::env::current_dir()
        .map(|cwd| {
            if cwd.ends_with("mva1_binary_provenance") {
                cwd
            } else {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            }
        })
        .map_err(|source| ProvenanceError::Io {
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
        render_toolchain_identity, sha256_bytes_hex, unix_seconds_to_utc_iso8601, ToolchainFile,
        ToolchainIdentityInput,
    };
    use crate::contract::{BinaryProvenanceEvidenceReport, BinaryProvenanceRecord};

    #[test]
    fn hashes_bytes_as_lowercase_sha256() {
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn toolchain_identity_is_stable_and_target_scoped() {
        let rendered = render_toolchain_identity(ToolchainIdentityInput {
            rustc_version: "rustc 1.90.0\nhost: x86_64-unknown-linux-gnu\n",
            cargo_version: "cargo 1.90.0\n",
            toolchain_files: &[],
            target: "riscv64gc-unknown-none-elf",
            package: "kernel-qemu-virt-boot",
        });

        assert!(rendered.starts_with("target=riscv64gc-unknown-none-elf\n"));
        assert!(rendered.contains("[rustc -Vv]\n"));
        assert!(rendered.contains("[cargo -Vv]\n"));
    }

    #[test]
    fn toolchain_identity_includes_toolchain_file_contents_when_present() {
        let toolchain_files = [ToolchainFile {
            path: "rust-toolchain.toml".to_string(),
            contents: "[toolchain]\nchannel = \"1.90.0\"\n".to_string(),
        }];
        let rendered = render_toolchain_identity(ToolchainIdentityInput {
            rustc_version: "rustc 1.90.0\n",
            cargo_version: "cargo 1.90.0\n",
            toolchain_files: &toolchain_files,
            target: "riscv64gc-unknown-none-elf",
            package: "kernel-qemu-virt-boot",
        });

        assert!(rendered.contains("[rust-toolchain.toml]\n"));
        assert!(rendered.contains("[toolchain]\nchannel = \"1.90.0\"\n"));
    }

    #[test]
    fn binary_provenance_report_serializes_contract_record() {
        let report = BinaryProvenanceEvidenceReport {
            schema_version: 1,
            generated_at_unix_seconds: 0,
            generated_at_utc: "1970-01-01T00:00:00Z".to_string(),
            record: BinaryProvenanceRecord {
                git_sha: "0123456789abcdef".to_string(),
                toolchain_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
                linker_script_hash:
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string(),
            },
            release_elf_path: "/signet-release/kernel-qemu-virt-boot".to_string(),
            release_elf_hash: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
                .to_string(),
            linker_script_path: "kernel/qemu_virt_boot/linker/qemu_virt.ld".to_string(),
            toolchain_identity: "target=riscv64gc-unknown-none-elf\n".to_string(),
            git_dirty: false,
            collection_notes: vec!["host-side only".to_string()],
        };

        let json =
            serde_json::to_string(&report).unwrap_or_else(|error| panic!("serialize: {error}"));
        assert!(json.contains("\"git_sha\""));
        assert!(json.contains("\"toolchain_hash\""));
        assert!(json.contains("\"linker_script_hash\""));
    }

    #[test]
    fn formats_unix_timestamp_as_utc_iso8601() {
        assert_eq!(unix_seconds_to_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            unix_seconds_to_utc_iso8601(1_714_984_496),
            "2024-05-06T08:34:56Z"
        );
    }
}
