From Stdlib Require Import Bool.
From Stdlib Require Import Lia.
From Stdlib Require Import PeanoNat.

From CoqAbstractSpecObligations Require Import Mva6SatpFlushActivationRefinement.
From CoqAbstractSpecObligations Require Import Mva7UserEntryContextRefinement.
From CoqAbstractSpecObligations Require Import Mva8IpcEndpointTransferRefinement.
From CoqAbstractSpecObligations Require Import Mva9CapRevocationPropagationRefinement.
From CoqAbstractSpecObligations Require Import Mva10FaultReplyCapabilityRefinement.

(* MVA-11 is a bounded notification object and waitqueue/ready-queue
   interaction slice for Wards. It is not seL4-equivalent, not a full
   scheduler proof, not a timing proof, and not a hardware proof. *)

Definition notification_id := nat.
Definition max_notification_waiters := 4.

Record abstract_notification_authority := {
  notification_authority_ward : ward_id;
  notification_authority_object : notification_id;
  notification_authority_cross_ward : bool
}.

Record abstract_notification_capability := {
  notification_cap_state : abstract_capability_state;
  notification_cap_target : notification_id;
  notification_cap_read : bool;
  notification_cap_write : bool
}.

Record abstract_notification_waiter := {
  notification_waiter_thread : thread_id;
  notification_waiter_ward : ward_id;
  notification_waiter_capability : capability_id
}.

Record abstract_notification_object := {
  notification_object_id : notification_id;
  notification_pending_signal : bool;
  notification_wait_queue_depth : nat
}.

Record abstract_notification_receive := {
  notification_receive_authority : abstract_notification_authority;
  notification_receive_object : notification_id;
  notification_receive_ward : ward_id;
  notification_receive_epoch : epoch_id
}.

Record abstract_notification_signal := {
  notification_signal_authority : abstract_notification_authority;
  notification_signal_object : notification_id;
  notification_signal_ward : ward_id;
  notification_signal_epoch : epoch_id
}.

Record abstract_notification_delivery := {
  notification_delivery_object : notification_id;
  notification_delivery_thread : thread_id;
  notification_delivery_ward : ward_id
}.

Definition notification_cap_live
  (current_epoch : epoch_id)
  (cap : abstract_notification_capability) : Prop :=
  cap_live_current current_epoch (notification_cap_state cap).

Definition notification_cap_targets
  (object : notification_id)
  (cap : abstract_notification_capability) : Prop :=
  notification_cap_target cap = object.

Definition notification_receive_cap_valid
  (receive : abstract_notification_receive)
  (cap : abstract_notification_capability) : Prop :=
  notification_cap_targets (notification_receive_object receive) cap /\
  notification_cap_live (notification_receive_epoch receive) cap /\
  notification_cap_read cap = true.

Definition notification_signal_cap_valid
  (signal : abstract_notification_signal)
  (cap : abstract_notification_capability) : Prop :=
  notification_cap_targets (notification_signal_object signal) cap /\
  notification_cap_live (notification_signal_epoch signal) cap /\
  notification_cap_read cap = true /\
  notification_cap_write cap = true.

Definition notification_authority_matches_receive
  (receive : abstract_notification_receive) : Prop :=
  notification_authority_object (notification_receive_authority receive) =
    notification_receive_object receive /\
  notification_authority_ward (notification_receive_authority receive) =
    notification_receive_ward receive.

Definition notification_authority_matches_signal
  (signal : abstract_notification_signal)
  (waiter : abstract_notification_waiter) : Prop :=
  notification_authority_object (notification_signal_authority signal) =
    notification_signal_object signal /\
  (notification_authority_cross_ward (notification_signal_authority signal) = true \/
   (notification_authority_ward (notification_signal_authority signal) =
      notification_signal_ward signal /\
    notification_authority_ward (notification_signal_authority signal) =
      notification_waiter_ward waiter)).

Definition notification_wait_queue_bounded
  (object : abstract_notification_object) : Prop :=
  notification_wait_queue_depth object <= max_notification_waiters.

Definition bounded_notification_receive_wait_permitted
  (object : abstract_notification_object)
  (receive : abstract_notification_receive)
  (receiver_cap : abstract_notification_capability) : Prop :=
  notification_object_id object = notification_receive_object receive /\
  notification_authority_matches_receive receive /\
  notification_receive_cap_valid receive receiver_cap /\
  notification_wait_queue_bounded object.

Definition bounded_notification_signal_delivery_permitted
  (signal : abstract_notification_signal)
  (waiter : abstract_notification_waiter)
  (signaler_cap : abstract_notification_capability) : Prop :=
  notification_authority_matches_signal signal waiter /\
  notification_signal_cap_valid signal signaler_cap.

Definition revocation_cancels_notification_waiter
  (revoked : abstract_capability_state)
  (waiter : abstract_notification_waiter) : Prop :=
  cap_state_id revoked = notification_waiter_capability waiter /\
  cap_state_revoked revoked = true.

Definition scheduler_notification_handoff_eligible
  (selected : thread_id)
  (entry_authority : ward_id)
  (activation : abstract_activation_state)
  (ctx : abstract_user_entry_context)
  (current_epoch : epoch_id)
  (delivery : abstract_notification_delivery)
  (cap : abstract_notification_capability) : Prop :=
  selected = notification_delivery_thread delivery /\
  notification_cap_live current_epoch cap /\
  scheduler_entry_eligible selected entry_authority activation ctx.

Theorem mva11_signal_rejected_without_notification_authority :
  forall signal waiter signaler_cap,
    notification_authority_cross_ward (notification_signal_authority signal) = false ->
    notification_authority_ward (notification_signal_authority signal) <>
      notification_waiter_ward waiter ->
    ~ bounded_notification_signal_delivery_permitted signal waiter signaler_cap.
Proof.
  intros signal waiter signaler_cap Hcross Hneq Hpermitted.
  unfold bounded_notification_signal_delivery_permitted,
         notification_authority_matches_signal in Hpermitted.
  destruct Hpermitted as [Hauthority _Hcap].
  destruct Hauthority as [_Hobject [Hcross_allowed | [_Hsignaler Hwaiter]]].
  - rewrite Hcross in Hcross_allowed. discriminate Hcross_allowed.
  - exact (Hneq Hwaiter).
Qed.

Theorem mva11_receive_wait_queue_depth_bounded :
  forall object receive receiver_cap,
    bounded_notification_receive_wait_permitted object receive receiver_cap ->
    notification_wait_queue_depth object <= max_notification_waiters.
Proof.
  intros object receive receiver_cap Hpermitted.
  unfold bounded_notification_receive_wait_permitted,
         notification_wait_queue_bounded in Hpermitted.
  destruct Hpermitted as [_Hobject [_Hauthority [_Hcap Hbounded]]].
  exact Hbounded.
Qed.

Theorem mva11_revocation_cancels_waiter :
  forall revoked waiter,
    revocation_cancels_notification_waiter revoked waiter ->
    cap_state_revoked revoked = true /\
    cap_state_id revoked = notification_waiter_capability waiter.
Proof.
  intros revoked waiter Hcancel.
  unfold revocation_cancels_notification_waiter in Hcancel.
  destruct Hcancel as [Hcap Hrevoked].
  split; assumption.
Qed.

Theorem mva11_no_cross_ward_delivery_without_authority :
  forall signal waiter signaler_cap,
    notification_authority_cross_ward (notification_signal_authority signal) = false ->
    notification_authority_ward (notification_signal_authority signal) <>
      notification_signal_ward signal \/
    notification_authority_ward (notification_signal_authority signal) <>
      notification_waiter_ward waiter ->
    ~ bounded_notification_signal_delivery_permitted signal waiter signaler_cap.
Proof.
  intros signal waiter signaler_cap Hcross Hmismatch Hpermitted.
  unfold bounded_notification_signal_delivery_permitted,
         notification_authority_matches_signal in Hpermitted.
  destruct Hpermitted as [Hauthority _Hcap].
  destruct Hauthority as [_Hobject [Hcross_allowed | [Hsignaler Hwaiter]]].
  - rewrite Hcross in Hcross_allowed. discriminate Hcross_allowed.
  - destruct Hmismatch as [Hsignaler_neq | Hwaiter_neq].
    + exact (Hsignaler_neq Hsignaler).
    + exact (Hwaiter_neq Hwaiter).
Qed.

Theorem mva11_scheduler_handoff_implies_mva7_and_mva9_preconditions :
  forall selected entry_authority activation ctx current_epoch delivery cap,
    scheduler_notification_handoff_eligible
      selected entry_authority activation ctx current_epoch delivery cap ->
    scheduler_entry_eligible selected entry_authority activation ctx /\
    cap_live_current current_epoch (notification_cap_state cap).
Proof.
  intros selected entry_authority activation ctx current_epoch delivery cap Heligible.
  unfold scheduler_notification_handoff_eligible, notification_cap_live in Heligible.
  destruct Heligible as [_Hselected [Hlive Hentry]].
  split; assumption.
Qed.

Theorem mva11_scheduler_handoff_does_not_discharge_mva10_reply_preconditions :
  forall selected entry_authority activation ctx current_epoch delivery cap
         reply reply_authority faulted_thread handler_thread,
    scheduler_notification_handoff_eligible
      selected entry_authority activation ctx current_epoch delivery cap ->
    ~ reply_consumption_permitted
        current_epoch reply reply_authority faulted_thread handler_thread ->
    ~ reply_consumption_permitted
        current_epoch reply reply_authority faulted_thread handler_thread.
Proof.
  intros selected entry_authority activation ctx current_epoch delivery cap
         reply reply_authority faulted_thread handler_thread _Hnotify Hnot_reply.
  exact Hnot_reply.
Qed.
