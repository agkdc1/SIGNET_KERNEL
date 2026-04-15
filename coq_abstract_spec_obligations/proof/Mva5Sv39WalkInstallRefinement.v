From Stdlib Require Import Bool.
From Stdlib Require Import List.

From CoqAbstractSpecObligations Require Import AbstractSpec.
From CoqAbstractSpecObligations Require Import Mva2GrantPageRefinement.
From CoqAbstractSpecObligations Require Import Mva3MmuGrantPageRefinement.
From CoqAbstractSpecObligations Require Import Mva4Sv39GrantPageRefinement.

Import ListNotations.

(* MVA-5 relates the MVA-4 leaf-PTE model to a bounded three-level Sv39
   walk/install abstraction for grant_page.  It is not a runtime MMU proof,
   not a TLB or satp proof, and not a hardware refinement claim. *)

Record sv39_vpn := {
  sv39_vpn_l2 : nat;
  sv39_vpn_l1 : nat;
  sv39_vpn_l0 : nat
}.

Definition sv39_index_bounded (index : nat) : Prop := index < 512.

Definition sv39_vpn_bounded (vpn : sv39_vpn) : Prop :=
  sv39_index_bounded (sv39_vpn_l2 vpn) /\
  sv39_index_bounded (sv39_vpn_l1 vpn) /\
  sv39_index_bounded (sv39_vpn_l0 vpn).

Record bounded_sv39_leaf := {
  bounded_sv39_leaf_space : asid;
  bounded_sv39_leaf_vaddr : vaddr;
  bounded_sv39_leaf_vpn : sv39_vpn;
  bounded_sv39_leaf_pte : sv39_pte;
  bounded_sv39_leaf_concrete_entry : concrete_pte
}.

Record bounded_sv39_walk_state := {
  bounded_sv39_walk_leaves : list bounded_sv39_leaf
}.

Definition bounded_leaf_targets
  (leaf : bounded_sv39_leaf)
  (space : asid)
  (addr : vaddr) : Prop :=
  bounded_sv39_leaf_space leaf = space /\
  bounded_sv39_leaf_vaddr leaf = addr.

Definition bounded_sv39_no_existing_leaf
  (state : bounded_sv39_walk_state)
  (req : grant_page_request) : Prop :=
  ~ exists leaf,
    In leaf (bounded_sv39_walk_leaves state) /\
    bounded_leaf_targets leaf (grant_target_space req) (grant_target_vaddr req).

Definition bounded_sv39_leaf_for_request
  (req : grant_page_request)
  (vpn : sv39_vpn) : bounded_sv39_leaf :=
  let entry := concrete_grant_page_entry req in
  {|
    bounded_sv39_leaf_space := grant_target_space req;
    bounded_sv39_leaf_vaddr := grant_target_vaddr req;
    bounded_sv39_leaf_vpn := vpn;
    bounded_sv39_leaf_pte := sv39_grant_page_pte entry;
    bounded_sv39_leaf_concrete_entry := entry
  |}.

Definition bounded_sv39_install
  (state : bounded_sv39_walk_state)
  (req : grant_page_request)
  (vpn : sv39_vpn) : bounded_sv39_walk_state :=
  {|
    bounded_sv39_walk_leaves :=
      bounded_sv39_leaf_for_request req vpn :: bounded_sv39_walk_leaves state
  |}.

Definition bounded_sv39_intermediate_reserved_bits_accepted
  (pte : sv39_pte) : Prop :=
  sv39_reserved_bits_accepted pte.

Theorem mva5_sv39_install_creates_mva4_leaf :
  forall state req vpn,
    In (bounded_sv39_leaf_for_request req vpn)
      (bounded_sv39_walk_leaves (bounded_sv39_install state req vpn)) /\
    bounded_sv39_leaf_pte (bounded_sv39_leaf_for_request req vpn) =
      sv39_grant_page_pte (concrete_grant_page_entry req).
Proof.
  intros state req vpn.
  split.
  - simpl. left. reflexivity.
  - reflexivity.
Qed.

Theorem mva5_sv39_installed_leaf_preserves_mva4_rights :
  forall req vpn,
    sv39_pte_rights_preserved
      (bounded_sv39_leaf_concrete_entry (bounded_sv39_leaf_for_request req vpn))
      (bounded_sv39_leaf_pte (bounded_sv39_leaf_for_request req vpn)).
Proof.
  intros req vpn.
  simpl.
  apply mva4_sv39_grant_pte_preserves_rights.
Qed.

Theorem mva5_sv39_duplicate_leaf_rejects_existing_target :
  forall state req leaf,
    In leaf (bounded_sv39_walk_leaves state) ->
    bounded_leaf_targets leaf (grant_target_space req) (grant_target_vaddr req) ->
    ~ bounded_sv39_no_existing_leaf state req.
Proof.
  intros state req leaf Hin Htargets Hno_existing.
  unfold bounded_sv39_no_existing_leaf in Hno_existing.
  apply Hno_existing.
  exists leaf.
  split; assumption.
Qed.

Theorem mva5_sv39_vpn_constructor_preserves_bounded_indexes :
  forall l2 l1 l0,
    sv39_index_bounded l2 ->
    sv39_index_bounded l1 ->
    sv39_index_bounded l0 ->
    sv39_vpn_bounded
      {| sv39_vpn_l2 := l2; sv39_vpn_l1 := l1; sv39_vpn_l0 := l0 |}.
Proof.
  intros l2 l1 l0 Hl2 Hl1 Hl0.
  unfold sv39_vpn_bounded.
  repeat split; assumption.
Qed.

Theorem mva5_sv39_reserved_bit_rejection_inherited_from_mva4 :
  forall pte,
    sv39_pte_reserved_zero pte = false ->
    ~ bounded_sv39_intermediate_reserved_bits_accepted pte.
Proof.
  intros pte Hreserved.
  unfold bounded_sv39_intermediate_reserved_bits_accepted.
  apply mva4_sv39_invalid_reserved_bit_rejected_by_predicate.
  exact Hreserved.
Qed.
