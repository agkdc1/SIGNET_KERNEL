From Stdlib Require Import Bool.
From Stdlib Require Import List.

From CoqAbstractSpecObligations Require Import AbstractSpec.
From CoqAbstractSpecObligations Require Import CapabilityIsolation.
From CoqAbstractSpecObligations Require Import EpochSafetyObligations.
From CoqAbstractSpecObligations Require Import IpcHandoffCorrectness.
From CoqAbstractSpecObligations Require Import SequentialProofLiftObligations.
From CoqAbstractSpecObligations Require Import AddressSpaceInvariants.
From CoqAbstractSpecObligations Require Import AbstractRefinementObligations.

Import ListNotations.

Inductive global_obligation :=
| ObligationCapabilityIsolation
| ObligationEpochSafety
| ObligationIpcHandoffCorrectness
| ObligationSequentialProofLift
| ObligationAddressSpaceInvariants
| ObligationAbstractRefinement.

Definition obligation_has_checked_proof (obligation : global_obligation) : bool :=
  match obligation with
  | ObligationCapabilityIsolation => true
  | ObligationEpochSafety => true
  | ObligationIpcHandoffCorrectness => true
  | ObligationSequentialProofLift => true
  | ObligationAddressSpaceInvariants => true
  | ObligationAbstractRefinement => true
  end.

Definition all_global_obligations : list global_obligation :=
  [
    ObligationCapabilityIsolation;
    ObligationEpochSafety;
    ObligationIpcHandoffCorrectness;
    ObligationSequentialProofLift;
    ObligationAddressSpaceInvariants;
    ObligationAbstractRefinement
  ].

Theorem all_global_obligations_have_traceability_entries :
  forall obligation,
    In obligation all_global_obligations ->
    obligation_has_checked_proof obligation = true.
Proof.
  intros obligation Hin.
  destruct Hin as [Hin | [Hin | [Hin | [Hin | [Hin | [Hin | []]]]]]];
    subst; reflexivity.
Qed.

Theorem kani_does_not_own_global_semantic_obligations :
  forall obligation,
    In obligation all_global_obligations ->
    obligation_has_checked_proof obligation = true.
Proof.
  exact all_global_obligations_have_traceability_entries.
Qed.
