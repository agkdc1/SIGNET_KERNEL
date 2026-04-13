use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = mva1_refinement_manifest::Cli::parse();
    match mva1_refinement_manifest::run(cli) {
        Ok(manifest) => {
            println!(
                "mva1-refinement-manifest verdict={:?} evidence={} report={}",
                manifest.verdict,
                manifest.evidence.len(),
                mva1_refinement_manifest::MANIFEST_FILE
            );
            match manifest.verdict {
                mva1_refinement_manifest::contract::RefinementManifestVerdict::Pass => {
                    ExitCode::SUCCESS
                }
                mva1_refinement_manifest::contract::RefinementManifestVerdict::Fail
                | mva1_refinement_manifest::contract::RefinementManifestVerdict::Incomplete => {
                    ExitCode::from(1)
                }
            }
        }
        Err(error) => {
            eprintln!("mva1 refinement manifest failed: {error}");
            ExitCode::from(1)
        }
    }
}
