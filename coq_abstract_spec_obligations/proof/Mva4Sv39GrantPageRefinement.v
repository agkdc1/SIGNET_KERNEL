From Stdlib Require Import Bool.
From Stdlib Require Import List.

From CoqAbstractSpecObligations Require Import AbstractSpec.
From CoqAbstractSpecObligations Require Import Mva2GrantPageRefinement.
From CoqAbstractSpecObligations Require Import Mva3MmuGrantPageRefinement.

Import ListNotations.

(* MVA-4 binds the MVA-3 bounded concrete grant_page entry to a minimal
   Sv39 leaf-PTE abstraction.  It is not a page-table walker proof, not an
   Sv39/Sv48 runtime MMU proof, and not a timing or TLB model. *)

Record sv39_pte := {
  sv39_pte_ppn : frame_id;
  sv39_pte_valid : bool;
  sv39_pte_read : bool;
  sv39_pte_write : bool;
  sv39_pte_execute : bool;
  sv39_pte_user : bool;
  sv39_pte_global : bool;
  sv39_pte_accessed : bool;
  sv39_pte_dirty : bool;
  sv39_pte_reserved_zero : bool
}.

Definition sv39_pte_rights_preserved
  (entry : concrete_pte)
  (pte : sv39_pte) : Prop :=
  sv39_pte_read pte = right_read (concrete_pte_rights entry) /\
  sv39_pte_write pte = right_write (concrete_pte_rights entry) /\
  sv39_pte_execute pte = false.

Definition sv39_pte_matches_concrete_entry
  (entry : concrete_pte)
  (pte : sv39_pte) : Prop :=
  sv39_pte_ppn pte = concrete_pte_page entry /\
  sv39_pte_valid pte = true /\
  sv39_pte_user pte = true /\
  sv39_pte_accessed pte = true /\
  sv39_pte_dirty pte = right_write (concrete_pte_rights entry) /\
  sv39_pte_reserved_zero pte = true /\
  sv39_pte_rights_preserved entry pte.

Definition sv39_grant_page_pte (entry : concrete_pte) : sv39_pte :=
  {|
    sv39_pte_ppn := concrete_pte_page entry;
    sv39_pte_valid := true;
    sv39_pte_read := right_read (concrete_pte_rights entry);
    sv39_pte_write := right_write (concrete_pte_rights entry);
    sv39_pte_execute := false;
    sv39_pte_user := true;
    sv39_pte_global := false;
    sv39_pte_accessed := true;
    sv39_pte_dirty := right_write (concrete_pte_rights entry);
    sv39_pte_reserved_zero := true
  |}.

Definition sv39_reserved_bits_accepted (pte : sv39_pte) : Prop :=
  sv39_pte_reserved_zero pte = true.

Theorem mva4_sv39_grant_pte_matches_concrete_entry :
  forall entry,
    sv39_pte_matches_concrete_entry entry (sv39_grant_page_pte entry).
Proof.
  intros entry.
  unfold sv39_pte_matches_concrete_entry, sv39_pte_rights_preserved,
    sv39_grant_page_pte.
  simpl.
  repeat split; reflexivity.
Qed.

Theorem mva4_sv39_grant_pte_refines_mva3_concrete_entry :
  forall req,
    sv39_pte_matches_concrete_entry
      (concrete_grant_page_entry req)
      (sv39_grant_page_pte (concrete_grant_page_entry req)).
Proof.
  intros req.
  apply mva4_sv39_grant_pte_matches_concrete_entry.
Qed.

Theorem mva4_sv39_grant_pte_preserves_rights :
  forall entry,
    sv39_pte_rights_preserved entry (sv39_grant_page_pte entry).
Proof.
  intros entry.
  unfold sv39_pte_rights_preserved, sv39_grant_page_pte.
  simpl.
  repeat split; reflexivity.
Qed.

Theorem mva4_sv39_invalid_reserved_bit_rejected_by_predicate :
  forall pte,
    sv39_pte_reserved_zero pte = false ->
    ~ sv39_reserved_bits_accepted pte.
Proof.
  intros pte Hreserved Haccepted.
  unfold sv39_reserved_bits_accepted in Haccepted.
  rewrite Hreserved in Haccepted.
  discriminate Haccepted.
Qed.

Theorem mva4_sv39_duplicate_precondition_inherited_from_mva3 :
  forall concrete req entry,
    In entry (concrete_mmu_entries concrete) ->
    concrete_entry_targets_request entry req ->
    ~ no_existing_concrete_grant_page_entry concrete req.
Proof.
  intros concrete req entry Hin Htargets.
  apply (mva3_concrete_duplicate_precondition_blocks_existing_entry
    concrete req entry Hin Htargets).
Qed.
