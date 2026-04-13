.PHONY: evidence test clippy

evidence:
	cargo run -p mva1_kani_evidence --bin mva1-kani-evidence

test:
	cargo test -p mva1_kani_evidence

clippy:
	cargo clippy -p mva1_kani_evidence --all-targets -- -D warnings
