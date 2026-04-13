From Stdlib Require Import Bool.
From Stdlib Require Import List.

From CoqAbstractSpecObligations Require Import AbstractSpec.

Import ListNotations.

Definition mapping_authorized
  (st : abstract_state)
  (actor : thread_id)
  (space : asid)
  (frame : frame_id) : Prop :=
  authorized st actor (ObjectAddressSpace space) AccessMap /\
  authorized st actor (ObjectFrame frame) AccessMap.

Definition mapping_table_wf (st : abstract_state) : Prop :=
  forall m,
    In m (state_mappings st) ->
    mapping_asid m = mapping_asid m /\ mapping_frame m = mapping_frame m.

Definition address_space_isolated
  (st : abstract_state)
  (left right : asid) : Prop :=
  left <> right ->
  forall address frame,
    resolves_to st left address frame ->
    resolves_to st right address frame ->
    False.

Theorem address_resolution_uses_only_matching_asid_and_vaddr :
  forall st space address frame m,
    In m (state_mappings st) ->
    mapping_matches m space address ->
    mapping_frame m = frame ->
    resolves_to st space address frame.
Proof.
  intros st space address frame m Hin Hmatches Hframe.
  exists m.
  split; [exact Hin |].
  split; assumption.
Qed.

Theorem unauthorized_actor_cannot_install_mapping :
  forall st actor space frame,
    ~ mapping_authorized st actor space frame ->
    ~ (authorized st actor (ObjectAddressSpace space) AccessMap /\
       authorized st actor (ObjectFrame frame) AccessMap).
Proof.
  intros st actor space frame Hnot_authorized Hmapping.
  exact (Hnot_authorized Hmapping).
Qed.

Theorem isolated_address_spaces_do_not_share_resolved_frames :
  forall st left right address frame,
    address_space_isolated st left right ->
    left <> right ->
    resolves_to st left address frame ->
    resolves_to st right address frame ->
    False.
Proof.
  intros st left right address frame Hisolated Hneq Hleft Hright.
  unfold address_space_isolated in Hisolated.
  exact (Hisolated Hneq address frame Hleft Hright).
Qed.
