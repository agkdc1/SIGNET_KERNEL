use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = mva1_release_bundle::Cli::parse();
    match mva1_release_bundle::run(cli) {
        Ok(manifest) => {
            println!(
                "mva1-release-bundle verdict={:?} bundle_sha256={} manifest={}",
                manifest.verdict,
                manifest.bundle_sha256,
                mva1_release_bundle::MANIFEST_FILE
            );
            match manifest.verdict {
                mva1_release_bundle::contract::Mva1BundleVerdict::Pass => ExitCode::SUCCESS,
                mva1_release_bundle::contract::Mva1BundleVerdict::Fail => ExitCode::from(1),
            }
        }
        Err(error) => {
            eprintln!("mva1 release bundle failed: {error}");
            ExitCode::from(1)
        }
    }
}
