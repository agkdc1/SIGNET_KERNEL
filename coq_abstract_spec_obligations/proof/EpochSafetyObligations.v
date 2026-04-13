From Stdlib Require Import Bool.
From Stdlib Require Import List.
From Stdlib Require Import PeanoNat.
From Stdlib Require Import Lia.

From CoqAbstractSpecObligations Require Import AbstractSpec.

Import ListNotations.

Definition max_epoch : nat := Nat.pow 2 64 - 1.

Definition bounded_u64_epoch (value : epoch) : Prop :=
  value <= max_epoch.

Definition checked_epoch_advance (current : epoch) : option epoch :=
  if Nat.eqb current max_epoch then None else Some (S current).

Definition expire_capability (current : epoch) (cap : capability) : bool :=
  negb (Nat.eqb (cap_issued_epoch cap) current).

Definition advance_epoch_state (st : abstract_state) : abstract_state :=
  match checked_epoch_advance (state_epoch st) with
  | Some next_epoch =>
      {|
        state_epoch := next_epoch;
        state_halted := state_halted st;
        state_caps := state_caps st;
        state_mappings := state_mappings st;
        state_endpoints := state_endpoints st;
        state_kgl := state_kgl st
      |}
  | None =>
      {|
        state_epoch := state_epoch st;
        state_halted := true;
        state_caps := state_caps st;
        state_mappings := state_mappings st;
        state_endpoints := state_endpoints st;
        state_kgl := state_kgl st
      |}
  end.

Theorem checked_epoch_advance_at_max_fail_stops :
  forall st,
    state_epoch st = max_epoch ->
    state_halted (advance_epoch_state st) = true /\
    state_epoch (advance_epoch_state st) = max_epoch.
Proof.
  intros st Hmax.
  unfold advance_epoch_state, checked_epoch_advance.
  rewrite Hmax.
  rewrite Nat.eqb_refl.
  split; reflexivity.
Qed.

Theorem checked_epoch_advance_preserves_bounded_u64_epoch :
  forall current next,
    bounded_u64_epoch current ->
    checked_epoch_advance current = Some next ->
    bounded_u64_epoch next.
Proof.
  intros current next Hbounded Hadvance.
  unfold bounded_u64_epoch in *.
  unfold checked_epoch_advance in Hadvance.
  destruct (Nat.eqb current max_epoch) eqn:Hat_max.
  - discriminate.
  - inversion Hadvance; subst.
    apply Nat.eqb_neq in Hat_max.
    lia.
Qed.

Theorem checked_epoch_advance_overflow_is_fail_stop_boundary :
  forall current,
    bounded_u64_epoch current ->
    current = max_epoch ->
    checked_epoch_advance current = None.
Proof.
  intros current _ Hmax.
  unfold checked_epoch_advance.
  rewrite Hmax.
  rewrite Nat.eqb_refl.
  reflexivity.
Qed.

Theorem successful_epoch_advance_expires_previous_capability :
  forall st cap,
    checked_epoch_advance (state_epoch st) = Some (S (state_epoch st)) ->
    cap_issued_epoch cap = state_epoch st ->
    cap_revoked cap = false ->
    capability_live (advance_epoch_state st) cap = false.
Proof.
  intros st cap Hadvance Hissued Hrevoked.
  unfold advance_epoch_state.
  rewrite Hadvance.
  unfold capability_live.
  simpl.
  rewrite Hrevoked.
  rewrite Hissued.
  destruct (Nat.eqb (state_epoch st) (S (state_epoch st))) eqn:Heq.
  - apply Nat.eqb_eq in Heq.
    lia.
  - reflexivity.
Qed.

Theorem expired_capability_never_authorizes_after_epoch_advance :
  forall st cap actor object access,
    checked_epoch_advance (state_epoch st) = Some (S (state_epoch st)) ->
    cap_issued_epoch cap = state_epoch st ->
    cap_revoked cap = false ->
    ~ capability_authorizes (advance_epoch_state st) actor object access cap.
Proof.
  intros st cap actor object access Hadvance Hissued Hrevoked Hauth.
  unfold capability_authorizes in Hauth.
  destruct Hauth as [_ [_ [Hlive _]]].
  rewrite
    (successful_epoch_advance_expires_previous_capability st cap Hadvance Hissued Hrevoked)
    in Hlive.
  discriminate.
Qed.
