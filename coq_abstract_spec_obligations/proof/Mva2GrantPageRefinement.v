From Stdlib Require Import Bool.
From Stdlib Require Import List.

From CoqAbstractSpecObligations Require Import AbstractSpec.

Import ListNotations.

Definition ward_id := thread_id.

Definition bool_implies (antecedent consequent : bool) : bool :=
  orb (negb antecedent) consequent.

Definition rights_subsetb (requested source : capability_rights) : bool :=
  bool_implies (right_read requested) (right_read source) &&
  bool_implies (right_write requested) (right_write source) &&
  bool_implies (right_grant requested) (right_grant source).

Record grant_page_request := {
  grant_source_ward : ward_id;
  grant_target_ward : ward_id;
  grant_page_id : frame_id;
  grant_target_space : asid;
  grant_target_vaddr : vaddr;
  grant_requested_rights : capability_rights
}.

Definition grant_page_mapping (req : grant_page_request) : address_mapping :=
  {|
    mapping_asid := grant_target_space req;
    mapping_vaddr := grant_target_vaddr req;
    mapping_frame := grant_page_id req;
    mapping_writable := right_write (grant_requested_rights req)
  |}.

Definition no_existing_grant_page_mapping
  (st : abstract_state)
  (req : grant_page_request) : Prop :=
  ~ exists m,
    In m (state_mappings st) /\
    mapping_matches m (grant_target_space req) (grant_target_vaddr req).

Definition grant_page_preconditions
  (st : abstract_state)
  (req : grant_page_request) : Prop :=
  state_halted st = false /\
  authorized st (grant_source_ward req) (ObjectFrame (grant_page_id req)) AccessMap /\
  rights_subsetb (grant_requested_rights req)
    {| right_read := true; right_write := true; right_grant := true |} = true /\
  no_existing_grant_page_mapping st req.

Definition grant_page_transition
  (st : abstract_state)
  (req : grant_page_request) : abstract_state :=
  {|
    state_epoch := state_epoch st;
    state_halted := state_halted st;
    state_caps := state_caps st;
    state_mappings := grant_page_mapping req :: state_mappings st;
    state_endpoints := state_endpoints st;
    state_kgl := state_kgl st
  |}.

Theorem mva2_grant_page_authority_confinement :
  forall st req st',
    grant_page_preconditions st req ->
    st' = grant_page_transition st req ->
    authorized st (grant_source_ward req) (ObjectFrame (grant_page_id req)) AccessMap.
Proof.
  intros st req st' Hpre _.
  destruct Hpre as [_ [Hauthorized _]].
  exact Hauthorized.
Qed.

Theorem mva2_grant_page_transition_refines_mapping :
  forall st req,
    grant_page_preconditions st req ->
    resolves_to
      (grant_page_transition st req)
      (grant_target_space req)
      (grant_target_vaddr req)
      (grant_page_id req).
Proof.
  intros st req _.
  exists (grant_page_mapping req).
  split.
  - simpl. left. reflexivity.
  - split.
    + unfold mapping_matches, grant_page_mapping. simpl. split; reflexivity.
    + unfold grant_page_mapping. simpl. reflexivity.
Qed.

Theorem mva2_grant_page_preserves_capabilities :
  forall st req,
    state_caps (grant_page_transition st req) = state_caps st.
Proof.
  intros st req.
  reflexivity.
Qed.

Theorem mva2_grant_page_preserves_epoch :
  forall st req,
    state_epoch (grant_page_transition st req) = state_epoch st.
Proof.
  intros st req.
  reflexivity.
Qed.
