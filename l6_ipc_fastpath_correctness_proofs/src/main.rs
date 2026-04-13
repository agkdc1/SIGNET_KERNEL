use l6_ipc_fastpath_correctness_proofs::run_ipc_fastpath_proof_evidence;

fn main() {
    match run_ipc_fastpath_proof_evidence() {
        Ok(evidence) => {
            println!(
                "PASS schema_version={} endpoint_slot={} transferred_word_count={} donated_ticks={}",
                evidence.schema_version,
                evidence.fixed_slots.endpoint_slot_index,
                evidence.execution.transferred_word_count,
                evidence.execution.donated_ticks
            );
            println!("preconditions={:?}", evidence.preconditions);
            println!("fixed_slots={:?}", evidence.fixed_slots);
            println!("boundary={:?}", evidence.boundary);
            println!("execution={:?}", evidence.execution);
        }
        Err(error) => {
            eprintln!("FAIL {error}");
            std::process::exit(1);
        }
    }
}
