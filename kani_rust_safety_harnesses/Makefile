.PHONY: kani test clippy verify

kani:
	cargo kani -p kani_rust_safety_harnesses

test:
	cargo test -p kani_rust_safety_harnesses

clippy:
	cargo clippy -p kani_rust_safety_harnesses --all-targets -- -D warnings

verify: test clippy kani
