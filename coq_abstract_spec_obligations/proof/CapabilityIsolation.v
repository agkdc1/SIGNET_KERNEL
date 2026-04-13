From Stdlib Require Import Bool.
From Stdlib Require Import List.

From CoqAbstractSpecObligations Require Import AbstractSpec.

Import ListNotations.

Definition isolation_obligation
  (st : abstract_state)
  (actor : thread_id)
  (object : kernel_object)
  (access : access_kind) : Prop :=
  ~ authorized st actor object access ->
  ~ may_access st actor object access.

Theorem unauthorized_thread_cannot_access_object :
  forall st actor object access,
    isolation_obligation st actor object access.
Proof.
  unfold isolation_obligation, may_access.
  intros st actor object access Hnot_authorized Haccess.
  destruct Haccess as [_ Hauthorized].
  exact (Hnot_authorized Hauthorized).
Qed.

Theorem halted_kernel_blocks_capability_access :
  forall st actor object access,
    state_halted st = true ->
    ~ may_access st actor object access.
Proof.
  unfold may_access.
  intros st actor object access Hhalted Haccess.
  destruct Haccess as [Hrunning _].
  rewrite Hhalted in Hrunning.
  discriminate.
Qed.

Theorem capability_isolation_reduces_to_explicit_authority :
  forall st actor object access cap,
    may_access st actor object access ->
    In cap (state_caps st) ->
    capability_authorizes st actor object access cap ->
    authorized st actor object access.
Proof.
  intros st actor object access cap _ Hin Hauth.
  exists cap.
  split; assumption.
Qed.
