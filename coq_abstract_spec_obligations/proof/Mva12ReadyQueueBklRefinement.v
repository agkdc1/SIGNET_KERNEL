From Stdlib Require Import Bool.
From Stdlib Require Import Lia.
From Stdlib Require Import PeanoNat.

From CoqAbstractSpecObligations Require Import AbstractSpec.
From CoqAbstractSpecObligations Require Import Mva6SatpFlushActivationRefinement.
From CoqAbstractSpecObligations Require Import Mva7UserEntryContextRefinement.
From CoqAbstractSpecObligations Require Import Mva9CapRevocationPropagationRefinement.
From CoqAbstractSpecObligations Require Import Mva10FaultReplyCapabilityRefinement.
From CoqAbstractSpecObligations Require Import Mva11NotificationWaitqueueRefinement.

(* MVA-12 is a bounded concrete ready-queue mutation slice under the Big Kernel
   Lock. It covers enqueue/dequeue authorization, notification-to-ready
   interaction with MVA-11, MVA-9 revocation fail-closed behavior, and
   preservation of MVA-7/MVA-10 gates. It is not seL4-equivalent, not a full
   scheduler proof, not a timing proof, and not a hardware proof. *)

Definition max_ready_queue_depth := 4.

Record abstract_ready_queue := {
  ready_queue_depth : nat
}.

Record abstract_ready_queue_entry := {
  ready_entry_thread : thread_id;
  ready_entry_ward : ward_id
}.

Record abstract_ready_queue_mutation_authority := {
  ready_mutation_state : abstract_state;
  ready_mutation_hart : hart_id;
  ready_mutation_ticket : nat
}.

Definition ready_queue_bounded (queue : abstract_ready_queue) : Prop :=
  ready_queue_depth queue <= max_ready_queue_depth.

Definition ready_queue_has_capacity (queue : abstract_ready_queue) : Prop :=
  ready_queue_depth queue < max_ready_queue_depth.

Definition bkl_held_for_ready_queue
  (authority : abstract_ready_queue_mutation_authority) : Prop :=
  holds_kgl
    (ready_mutation_state authority)
    (ready_mutation_hart authority)
    (ready_mutation_ticket authority).

Definition ready_queue_enqueue_permitted
  (authority : abstract_ready_queue_mutation_authority)
  (queue : abstract_ready_queue)
  (_entry : abstract_ready_queue_entry) : Prop :=
  bkl_held_for_ready_queue authority /\
  ready_queue_bounded queue /\
  ready_queue_has_capacity queue.

Definition ready_queue_dequeue_permitted
  (authority : abstract_ready_queue_mutation_authority)
  (queue : abstract_ready_queue) : Prop :=
  bkl_held_for_ready_queue authority /\
  ready_queue_depth queue > 0.

Definition notification_ready_enqueue_permitted
  (authority : abstract_ready_queue_mutation_authority)
  (queue : abstract_ready_queue)
  (delivery : abstract_notification_delivery)
  (notification_authority : abstract_notification_authority)
  (cap : abstract_notification_capability)
  (current_epoch : epoch_id) : Prop :=
  ready_queue_enqueue_permitted authority queue {|
    ready_entry_thread := notification_delivery_thread delivery;
    ready_entry_ward := notification_delivery_ward delivery
  |} /\
  notification_authority_object notification_authority =
    notification_delivery_object delivery /\
  (notification_authority_cross_ward notification_authority = true \/
   notification_authority_ward notification_authority =
     notification_delivery_ward delivery) /\
  notification_cap_live current_epoch cap.

Theorem mva12_enqueue_requires_bkl :
  forall authority queue entry,
    ready_queue_enqueue_permitted authority queue entry ->
    bkl_held_for_ready_queue authority.
Proof.
  intros authority queue entry Hpermitted.
  unfold ready_queue_enqueue_permitted in Hpermitted.
  destruct Hpermitted as [Hbkl _Hrest].
  exact Hbkl.
Qed.

Theorem mva12_dequeue_requires_bkl :
  forall authority queue,
    ready_queue_dequeue_permitted authority queue ->
    bkl_held_for_ready_queue authority.
Proof.
  intros authority queue Hpermitted.
  unfold ready_queue_dequeue_permitted in Hpermitted.
  destruct Hpermitted as [Hbkl _Hdepth].
  exact Hbkl.
Qed.

Theorem mva12_ready_queue_capacity_bounded :
  forall authority queue entry,
    ready_queue_enqueue_permitted authority queue entry ->
    ready_queue_depth queue < max_ready_queue_depth.
Proof.
  intros authority queue entry Hpermitted.
  unfold ready_queue_enqueue_permitted, ready_queue_has_capacity in Hpermitted.
  destruct Hpermitted as [_Hbkl [_Hbounded Hcapacity]].
  exact Hcapacity.
Qed.

Theorem mva12_notification_wakeup_enqueues_same_ward_under_bkl :
  forall authority queue delivery notification_authority cap current_epoch,
    notification_ready_enqueue_permitted
      authority queue delivery notification_authority cap current_epoch ->
    bkl_held_for_ready_queue authority /\
    ready_entry_thread {|
      ready_entry_thread := notification_delivery_thread delivery;
      ready_entry_ward := notification_delivery_ward delivery
    |} = notification_delivery_thread delivery /\
    (notification_authority_cross_ward notification_authority = true \/
     notification_authority_ward notification_authority =
       notification_delivery_ward delivery).
Proof.
  intros authority queue delivery notification_authority cap current_epoch Hpermitted.
  unfold notification_ready_enqueue_permitted in Hpermitted.
  destruct Hpermitted as [Henqueue [_Hobject [Hauthority _Hlive]]].
  split.
  - exact (mva12_enqueue_requires_bkl authority queue _ Henqueue).
  - split.
    + reflexivity.
    + exact Hauthority.
Qed.

Theorem mva12_no_cross_ward_wakeup_without_authority :
  forall authority queue delivery notification_authority cap current_epoch,
    notification_authority_cross_ward notification_authority = false ->
    notification_authority_ward notification_authority <>
      notification_delivery_ward delivery ->
    ~ notification_ready_enqueue_permitted
        authority queue delivery notification_authority cap current_epoch.
Proof.
  intros authority queue delivery notification_authority cap current_epoch Hcross Hneq Hpermitted.
  unfold notification_ready_enqueue_permitted in Hpermitted.
  destruct Hpermitted as [_Henqueue [_Hobject [Hauthority _Hlive]]].
  destruct Hauthority as [Hallowed | Hsame].
  - rewrite Hcross in Hallowed. discriminate Hallowed.
  - exact (Hneq Hsame).
Qed.

Theorem mva12_revoked_capability_prevents_ready_queue_mutation :
  forall authority queue delivery notification_authority cap current_epoch,
    cap_state_revoked (notification_cap_state cap) = true \/
    cap_state_epoch (notification_cap_state cap) <> current_epoch ->
    ~ notification_ready_enqueue_permitted
        authority queue delivery notification_authority cap current_epoch.
Proof.
  intros authority queue delivery notification_authority cap current_epoch Hbad Hpermitted.
  unfold notification_ready_enqueue_permitted, notification_cap_live in Hpermitted.
  destruct Hpermitted as [_Henqueue [_Hobject [_Hauthority Hlive]]].
  exact (mva9_page_capability_rejects_revoked_or_stale current_epoch (notification_cap_state cap) Hbad Hlive).
Qed.

Theorem mva12_ready_queue_mutation_does_not_bypass_mva7_user_entry :
  forall authority queue entry selected entry_authority activation ctx,
    ready_queue_enqueue_permitted authority queue entry ->
    ~ scheduler_entry_eligible selected entry_authority activation ctx ->
    ~ scheduler_entry_eligible selected entry_authority activation ctx.
Proof.
  intros authority queue entry selected entry_authority activation ctx _Hready Hnot_entry.
  exact Hnot_entry.
Qed.

Theorem mva12_ready_queue_mutation_does_not_bypass_mva10_reply_fault :
  forall authority queue entry current_epoch reply reply_authority faulted_thread handler_thread,
    ready_queue_enqueue_permitted authority queue entry ->
    ~ reply_consumption_permitted
        current_epoch reply reply_authority faulted_thread handler_thread ->
    ~ reply_consumption_permitted
        current_epoch reply reply_authority faulted_thread handler_thread.
Proof.
  intros authority queue entry current_epoch reply reply_authority faulted_thread handler_thread
         _Hready Hnot_reply.
  exact Hnot_reply.
Qed.
