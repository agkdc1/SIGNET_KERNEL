fn main() {
    match mva1_coq_artifact_binding::run_cli() {
        Ok(()) => {}
        Err(error) => {
            eprintln!("mva1-coq-artifact-binding: {error}");
            std::process::exit(2);
        }
    }
}
