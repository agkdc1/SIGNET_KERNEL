From Stdlib Require Import Bool.
From Stdlib Require Import List.
From Stdlib Require Import PeanoNat.

From CoqAbstractSpecObligations Require Import AbstractSpec.
From CoqAbstractSpecObligations Require Import Mva5Sv39WalkInstallRefinement.

Import ListNotations.

(* MVA-6 adds a bounded abstract Sv39 address-space activation model above
   MVA-5 installed page-table roots.  It is not a real TLB proof, not a
   hardware satp write proof, not a timing proof, and not a full context-switch
   refinement. *)

Definition sv39_satp_mode := nat.
Definition sv39_root_ppn := nat.
Definition ward_id := nat.

Definition sv39_mode_value : nat := 8.
Definition sv39_asid_limit : nat := 65536.
Definition sv39_root_ppn_limit : nat := 2 ^ 44.

Definition sv39_mode_valid (mode : sv39_satp_mode) : Prop :=
  mode = sv39_mode_value.

Definition sv39_asid_bounded (space : asid) : Prop :=
  space < sv39_asid_limit.

Definition sv39_root_ppn_bounded (ppn : sv39_root_ppn) : Prop :=
  ppn < sv39_root_ppn_limit.

Record abstract_activation_candidate := {
  activation_candidate_space : asid;
  activation_candidate_mode : sv39_satp_mode;
  activation_candidate_root_ppn : sv39_root_ppn
}.

Record abstract_activation_state := {
  activation_active_space : option asid;
  activation_sfence_required : bool
}.

Definition candidate_valid (candidate : abstract_activation_candidate) : Prop :=
  sv39_mode_valid (activation_candidate_mode candidate) /\
  sv39_asid_bounded (activation_candidate_space candidate) /\
  sv39_root_ppn_bounded (activation_candidate_root_ppn candidate).

Definition activation_candidate_from_installed_leaf
  (leaf : bounded_sv39_leaf)
  (mode : sv39_satp_mode)
  (root : sv39_root_ppn) : abstract_activation_candidate :=
  {|
    activation_candidate_space := bounded_sv39_leaf_space leaf;
    activation_candidate_mode := mode;
    activation_candidate_root_ppn := root
  |}.

Definition switch_activation
  (_st : abstract_activation_state)
  (target : asid) : abstract_activation_state :=
  {|
    activation_active_space := Some target;
    activation_sfence_required := true
  |}.

Definition observe_flush
  (st : abstract_activation_state) : abstract_activation_state :=
  {|
    activation_active_space := activation_active_space st;
    activation_sfence_required := false
  |}.

Definition grant_install_against_active
  (st : abstract_activation_state)
  (target : asid) : abstract_activation_state :=
  match activation_active_space st with
  | Some active =>
      if Nat.eqb active target then
        {|
          activation_active_space := Some active;
          activation_sfence_required := true
        |}
      else st
  | None => st
  end.

Definition user_entry_permitted
  (st : abstract_activation_state)
  (target : asid) : Prop :=
  activation_active_space st = Some target /\
  activation_sfence_required st = false.

Definition mapping_use_permitted_after_install
  (st : abstract_activation_state)
  (target : asid) : Prop :=
  user_entry_permitted st target.

Definition activation_authorized
  (authority target : ward_id) : Prop :=
  authority = target.

Definition activation_rejected_without_authority
  (authority target : ward_id) : Prop :=
  authority <> target -> ~ activation_authorized authority target.

Theorem mva6_installed_bounded_root_constructs_activation_candidate :
  forall walk_state leaf mode root,
    In leaf (bounded_sv39_walk_leaves walk_state) ->
    sv39_mode_valid mode ->
    sv39_asid_bounded (bounded_sv39_leaf_space leaf) ->
    sv39_root_ppn_bounded root ->
    exists candidate,
      candidate =
        activation_candidate_from_installed_leaf leaf mode root /\
      candidate_valid candidate.
Proof.
  intros walk_state leaf mode root _Hin Hmode Hasid Hroot.
  exists (activation_candidate_from_installed_leaf leaf mode root).
  split.
  - reflexivity.
  - unfold candidate_valid, activation_candidate_from_installed_leaf.
    simpl.
    repeat split; assumption.
Qed.

Theorem mva6_activation_switch_requires_sfence_before_user_entry :
  forall st target,
    activation_sfence_required (switch_activation st target) = true /\
    ~ user_entry_permitted (switch_activation st target) target.
Proof.
  intros st target.
  split.
  - reflexivity.
  - unfold user_entry_permitted.
    intros [_Hactive Hflush].
    discriminate Hflush.
Qed.

Theorem mva6_observed_flush_permits_user_entry :
  forall st target,
    activation_active_space st = Some target ->
    user_entry_permitted (observe_flush st) target.
Proof.
  intros st target Hactive.
  unfold user_entry_permitted, observe_flush.
  simpl.
  split; assumption || reflexivity.
Qed.

Theorem mva6_grant_install_requires_flush_until_observed :
  forall st target,
    activation_active_space st = Some target ->
    activation_sfence_required (grant_install_against_active st target) = true /\
    ~ mapping_use_permitted_after_install
        (grant_install_against_active st target)
        target /\
    mapping_use_permitted_after_install
      (observe_flush (grant_install_against_active st target))
      target.
Proof.
  intros st target Hactive.
  unfold grant_install_against_active.
  rewrite Hactive.
  rewrite Nat.eqb_refl.
  split.
  - reflexivity.
  - split.
    + unfold mapping_use_permitted_after_install, user_entry_permitted.
      intros [_Hactive Hflush].
      discriminate Hflush.
    + unfold mapping_use_permitted_after_install, user_entry_permitted, observe_flush.
      simpl.
      split; reflexivity.
Qed.

Theorem mva6_cross_ward_activation_without_authority_rejected :
  forall authority target,
    authority <> target ->
    ~ activation_authorized authority target.
Proof.
  intros authority target Hneq.
  unfold activation_authorized.
  exact Hneq.
Qed.
