# MVA-1 Refinement Manifest

- verdict: Fail
- claim_scope: Mva1ScaffoldingOnly
- generated_at_utc: 2026-04-13T03:56:33Z
- git_sha: 9ac7702774ce1b1cae7942b608df41ed4530aced
- final_elf_hash: b8a8bf8b76cec4dc6bce612acbf88bac6d1cdbcd16e57d5b9c2af945404454ec
- linker_script_hash: 6bb572e3581ce0f4f9cd69d62635591db066cfcace0654353def88f416afa315

## Evidence

- mva1.coq_artifact_binding: kind=CoqProofArtifactBinding verdict=pass sha256=dfea1f75d76136d82f35790c1da8db3f9566242e54b1a52a82134de1da6671a0 path=mva1_coq_artifact_binding/artifacts/latest/coq-artifact-bindings.json
- mva1.kani_evidence: kind=KaniEvidence verdict=pass sha256=66c06ee2463fee5b7e6c7974e0302f3d39bf3e3701f177d4af5dec160b8f6e45 path=mva1_kani_evidence/artifacts/latest/kani-evidence.json
- mva1.binary_provenance: kind=BinaryProvenance verdict=n/a sha256=051d09843adfa180e7b935d59911dcb9ca8a384a8b63e9a1b68205174085e85e path=mva1_binary_provenance/artifacts/latest/binary-provenance.json
- mva1.objdump_disassembly_audit: kind=ObjdumpDisassemblyAudit verdict=fail sha256=d32a6bad894643fc846471319720f7365da6771f40553cfbcc98dcf8026c490e path=mva1_objdump_audit_tool/artifacts/latest/report.json
- mva1.fence_verification_rules: kind=FenceVerificationRules verdict=pass sha256=0b63931de3a9d5e638c2cd099181e6cc5d2c47a3f851402414f3d2bcd4a96b41 path=mva1_fence_verification_rules/artifacts/latest/report.json
- mva1.qemu_transcript_evidence: kind=QemuTranscriptEvidence verdict=pass sha256=7fbcce5a21cbb2eb172e08c26e5ed530372151a2620fffd726dba1f19623f232 path=mva1_qemu_evidence/artifacts/latest/qemu-transcript-evidence.json
- mva1.bounded_tcb_manifest: kind=BoundedTcbManifest verdict=pass sha256=82f26c9c2266d71a7730887008d55cc496a254769202866be9e91702fa92269c path=audited_tcb_boundary/artifacts/latest/audited_tcb_boundary_report.json
- mva1.linker_configuration: kind=LinkerConfiguration verdict=n/a sha256=6bb572e3581ce0f4f9cd69d62635591db066cfcace0654353def88f416afa315 path=mva1_refinement_manifest/artifacts/latest/linker-script.ld
- mva1.final_optimized_elf: kind=FinalOptimizedElf verdict=n/a sha256=b8a8bf8b76cec4dc6bce612acbf88bac6d1cdbcd16e57d5b9c2af945404454ec path=mva1_refinement_manifest/artifacts/latest/final-optimized.elf

## Consistency Checks

- binary.git-sha.nonempty: true (binary provenance git_sha=9ac7702774ce1b1cae7942b608df41ed4530aced)
- binary.linker-script.hash: true (linker script evidence hash matches BinaryProvenanceRecord.linker_script_hash)
- binary.final-elf.hash: true (final ELF evidence hash matches binary provenance release_elf_hash)
- kani.git-sha.matches-binary: true (Kani evidence git_sha matches binary provenance git_sha)
- qemu.elf-hash.matches-binary: true (QEMU transcript binary_identity.release_elf_hash matches final ELF hash)
- objdump.elf-hash.matches-binary: true (Objdump audit elf_sha256 matches final ELF hash)

## Non-Claims

- MVA-1 is release-grade assurance scaffolding, not a completed seL4-level assurance claim.
- This manifest does not claim completed abstract-to-concrete refinement.
- QEMU transcript evidence is hardware-boundary execution evidence, not a microarchitectural timing proof.
- DWARF may support diagnostics and traceability, but it is not a proof hinge for fence audit acceptance.

## Notes

- The manifest binds evidence by SHA-256 and records pass/fail verdicts from producer reports without rewriting them.
- A Fail verdict means at least one required evidence item or cross-check is failing; the bundle still records the exact evidence state.
- Missing full data-barrier or load/load fence evidence must keep the manifest in Fail until the shipped kernel ELF emits the required fence instructions.
- BinaryProvenanceRecord is release-evidence identity data inside RefinementBinaryIdentity; it is not a runtime kernel structure.
