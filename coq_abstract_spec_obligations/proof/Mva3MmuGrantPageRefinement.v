From Stdlib Require Import Bool.
From Stdlib Require Import List.

From CoqAbstractSpecObligations Require Import AbstractSpec.
From CoqAbstractSpecObligations Require Import Mva2GrantPageRefinement.

Import ListNotations.

(* MVA-3 models a bounded concrete software mapping table.  It is a
   relation to the MVA-2 grant_page abstract mapping, not hardware Sv39/Sv48
   page-table semantics and not a timing or TLB model. *)

Record concrete_pte := {
  concrete_pte_ward : ward_id;
  concrete_pte_page : frame_id;
  concrete_pte_space : asid;
  concrete_pte_vaddr : vaddr;
  concrete_pte_rights : capability_rights
}.

Record concrete_mmu_state := {
  concrete_mmu_entries : list concrete_pte
}.

Definition concrete_grant_page_entry (req : grant_page_request) : concrete_pte :=
  {|
    concrete_pte_ward := grant_target_ward req;
    concrete_pte_page := grant_page_id req;
    concrete_pte_space := grant_target_space req;
    concrete_pte_vaddr := grant_target_vaddr req;
    concrete_pte_rights := grant_requested_rights req
  |}.

Definition concrete_entry_matches_mapping
  (entry : concrete_pte)
  (mapping : address_mapping) : Prop :=
  concrete_pte_space entry = mapping_asid mapping /\
  concrete_pte_vaddr entry = mapping_vaddr mapping /\
  concrete_pte_page entry = mapping_frame mapping /\
  right_write (concrete_pte_rights entry) = mapping_writable mapping.

Definition concrete_entry_targets_request
  (entry : concrete_pte)
  (req : grant_page_request) : Prop :=
  concrete_pte_ward entry = grant_target_ward req /\
  concrete_pte_space entry = grant_target_space req /\
  concrete_pte_vaddr entry = grant_target_vaddr req.

Definition concrete_refines_abstract_mapping
  (concrete : concrete_mmu_state)
  (abstract : abstract_state) : Prop :=
  forall mapping,
    In mapping (state_mappings abstract) ->
    exists entry,
      In entry (concrete_mmu_entries concrete) /\
      concrete_entry_matches_mapping entry mapping.

Definition concrete_grant_page_transition
  (concrete : concrete_mmu_state)
  (req : grant_page_request) : concrete_mmu_state :=
  {|
    concrete_mmu_entries :=
      concrete_grant_page_entry req :: concrete_mmu_entries concrete
  |}.

Definition no_existing_concrete_grant_page_entry
  (concrete : concrete_mmu_state)
  (req : grant_page_request) : Prop :=
  ~ exists entry,
    In entry (concrete_mmu_entries concrete) /\
    concrete_entry_targets_request entry req.

Theorem mva3_concrete_transition_installs_matching_entry :
  forall concrete req,
    exists entry,
      In entry (concrete_mmu_entries (concrete_grant_page_transition concrete req)) /\
      entry = concrete_grant_page_entry req /\
      concrete_entry_matches_mapping entry (grant_page_mapping req).
Proof.
  intros concrete req.
  exists (concrete_grant_page_entry req).
  split.
  - simpl. left. reflexivity.
  - split.
    + reflexivity.
    + unfold concrete_entry_matches_mapping, concrete_grant_page_entry,
        grant_page_mapping.
      simpl.
      repeat split; reflexivity.
Qed.

Theorem mva3_concrete_transition_preserves_existing_entries :
  forall concrete req entry,
    In entry (concrete_mmu_entries concrete) ->
    In entry (concrete_mmu_entries (concrete_grant_page_transition concrete req)).
Proof.
  intros concrete req entry Hin.
  simpl.
  right.
  exact Hin.
Qed.

Theorem mva3_concrete_transition_refines_mva2_mapping :
  forall abstract concrete req,
    concrete_refines_abstract_mapping concrete abstract ->
    concrete_refines_abstract_mapping
      (concrete_grant_page_transition concrete req)
      (grant_page_transition abstract req).
Proof.
  intros abstract concrete req Hrefines.
  unfold concrete_refines_abstract_mapping in *.
  intros mapping Hin.
  simpl in Hin.
  destruct Hin as [Hnew | Hold].
  - subst mapping.
    exists (concrete_grant_page_entry req).
    split.
    + simpl. left. reflexivity.
    + unfold concrete_entry_matches_mapping, concrete_grant_page_entry,
        grant_page_mapping.
      simpl.
      repeat split; reflexivity.
  - destruct (Hrefines mapping Hold) as [entry [Hin_entry Hmatches]].
    exists entry.
    split.
    + simpl. right. exact Hin_entry.
    + exact Hmatches.
Qed.

Theorem mva3_concrete_duplicate_precondition_blocks_existing_entry :
  forall concrete req entry,
    In entry (concrete_mmu_entries concrete) ->
    concrete_entry_targets_request entry req ->
    ~ no_existing_concrete_grant_page_entry concrete req.
Proof.
  intros concrete req entry Hin Htargets Hno_existing.
  unfold no_existing_concrete_grant_page_entry in Hno_existing.
  apply Hno_existing.
  exists entry.
  split; assumption.
Qed.
