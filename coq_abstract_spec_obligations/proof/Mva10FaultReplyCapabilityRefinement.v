From Stdlib Require Import Bool.
From Stdlib Require Import Lia.
From Stdlib Require Import PeanoNat.

From CoqAbstractSpecObligations Require Import Mva8IpcEndpointTransferRefinement.
From CoqAbstractSpecObligations Require Import Mva9CapRevocationPropagationRefinement.
From CoqAbstractSpecObligations Require Import Mva7UserEntryContextRefinement.
From CoqAbstractSpecObligations Require Import Mva6SatpFlushActivationRefinement.

(* MVA-10 is a bounded fault/reply capability refinement slice layered on
   MVA-8 endpoint authority, MVA-9 current-epoch revocation checks, and MVA-7
   user-entry preconditions. It is not seL4-equivalent, not a full fault
   subsystem proof, not a full scheduler proof, not a timing proof, and not a
   hardware proof. *)

Record abstract_fault_object_identity := {
  fault_identity_endpoint : endpoint_id;
  fault_identity_faulted_thread : thread_id;
  fault_identity_handler_thread : thread_id;
  fault_identity_faulted_ward : ward_id;
  fault_identity_handler_ward : ward_id
}.

Record abstract_fault_payload := {
  fault_payload_words : message_word_count
}.

Record abstract_reply_capability := {
  reply_cap_state : abstract_capability_state;
  reply_cap_object : thread_id;
  reply_cap_faulted_thread : thread_id;
  reply_cap_handler_thread : thread_id;
  reply_cap_faulted_ward : ward_id;
  reply_cap_handler_ward : ward_id;
  reply_cap_consumed : bool
}.

Definition fault_payload_bounded (payload : abstract_fault_payload) : Prop :=
  fault_payload_words payload <= max_fastpath_message_words.

Definition fault_endpoint_authority_matches
  (identity : abstract_fault_object_identity)
  (transfer : abstract_endpoint_transfer) : Prop :=
  endpoint_authority_matches transfer /\
  fault_identity_endpoint identity = endpoint_transfer_object transfer /\
  fault_identity_faulted_ward identity = endpoint_transfer_sender_ward transfer /\
  fault_identity_handler_ward identity = endpoint_transfer_receiver_ward transfer.

Definition bounded_fault_delivery_permitted
  (identity : abstract_fault_object_identity)
  (transfer : abstract_endpoint_transfer)
  (payload : abstract_fault_payload)
  (fault_endpoint_cap : abstract_endpoint_capability) : Prop :=
  fault_endpoint_authority_matches identity transfer /\
  endpoint_receive_cap_valid transfer fault_endpoint_cap /\
  endpoint_cap_write fault_endpoint_cap = true /\
  fault_payload_bounded payload.

Definition reply_cap_live_current
  (current_epoch : epoch_id)
  (reply : abstract_reply_capability) : Prop :=
  cap_live_current current_epoch (reply_cap_state reply) /\
  reply_cap_consumed reply = false.

Definition reply_authority_matches
  (reply : abstract_reply_capability)
  (authority : abstract_endpoint_authority) : Prop :=
  endpoint_authority_ward authority = reply_cap_faulted_ward reply /\
  endpoint_authority_ward authority = reply_cap_handler_ward reply /\
  endpoint_authority_object authority = reply_cap_object reply.

Definition reply_consumption_permitted
  (current_epoch : epoch_id)
  (reply : abstract_reply_capability)
  (authority : abstract_endpoint_authority)
  (faulted_thread handler_thread : thread_id) : Prop :=
  reply_cap_live_current current_epoch reply /\
  reply_authority_matches reply authority /\
  reply_cap_faulted_thread reply = faulted_thread /\
  reply_cap_handler_thread reply = handler_thread.

Definition reply_consumed_state
  (reply consumed_reply : abstract_reply_capability) : Prop :=
  reply_cap_state consumed_reply = reply_cap_state reply /\
  reply_cap_object consumed_reply = reply_cap_object reply /\
  reply_cap_faulted_thread consumed_reply = reply_cap_faulted_thread reply /\
  reply_cap_handler_thread consumed_reply = reply_cap_handler_thread reply /\
  reply_cap_faulted_ward consumed_reply = reply_cap_faulted_ward reply /\
  reply_cap_handler_ward consumed_reply = reply_cap_handler_ward reply /\
  reply_cap_consumed consumed_reply = true.

Definition scheduler_reply_handoff_eligible
  (selected : thread_id)
  (entry_authority : ward_id)
  (activation : abstract_activation_state)
  (ctx : abstract_user_entry_context)
  (current_epoch : epoch_id)
  (reply : abstract_reply_capability)
  (reply_authority : abstract_endpoint_authority)
  (faulted_thread handler_thread : thread_id) : Prop :=
  reply_consumption_permitted
    current_epoch reply reply_authority faulted_thread handler_thread /\
  scheduler_entry_eligible selected entry_authority activation ctx.

Theorem mva10_fault_delivery_rejected_without_fault_endpoint_authority :
  forall identity transfer payload fault_endpoint_cap,
    endpoint_authority_ward (endpoint_transfer_authority transfer) <>
      endpoint_transfer_receiver_ward transfer ->
    ~ bounded_fault_delivery_permitted identity transfer payload fault_endpoint_cap.
Proof.
  intros identity transfer payload fault_endpoint_cap Hneq Hpermitted.
  unfold bounded_fault_delivery_permitted, fault_endpoint_authority_matches in Hpermitted.
  destruct Hpermitted as [[Hauthority _Hidentity] _Hrest].
  unfold endpoint_authority_matches in Hauthority.
  destruct Hauthority as [_Hsender [Hreceiver _Hendpoint]].
  exact (Hneq Hreceiver).
Qed.

Theorem mva10_fault_payload_register_bound_preserved :
  forall identity transfer payload fault_endpoint_cap,
    bounded_fault_delivery_permitted identity transfer payload fault_endpoint_cap ->
    fault_payload_words payload <= max_fastpath_message_words.
Proof.
  intros identity transfer payload fault_endpoint_cap Hpermitted.
  unfold bounded_fault_delivery_permitted, fault_payload_bounded in Hpermitted.
  destruct Hpermitted as [_Hauthority [_Hcap [_Hwrite Hbound]]].
  exact Hbound.
Qed.

Theorem mva10_reply_cap_consumption_is_one_shot :
  forall current_epoch reply authority faulted_thread handler_thread consumed_reply,
    reply_consumption_permitted
      current_epoch reply authority faulted_thread handler_thread ->
    reply_consumed_state reply consumed_reply ->
    ~ reply_consumption_permitted
        current_epoch consumed_reply authority faulted_thread handler_thread.
Proof.
  intros current_epoch reply authority faulted_thread handler_thread consumed_reply _Huse Hconsumed.
  unfold reply_consumption_permitted, reply_cap_live_current.
  intros [[_Hlive Hnot_consumed] _Hrest].
  unfold reply_consumed_state in Hconsumed.
  destruct Hconsumed as [_Hstate [_Hobject [_Hfaulted [_Hhandler [_Hfward [_Hhward Hconsumed_flag]]]]]].
  rewrite Hconsumed_flag in Hnot_consumed.
  discriminate Hnot_consumed.
Qed.

Theorem mva10_stale_or_revoked_reply_cap_rejected :
  forall current_epoch reply authority faulted_thread handler_thread,
    cap_state_revoked (reply_cap_state reply) = true \/
    cap_state_epoch (reply_cap_state reply) <> current_epoch ->
    ~ reply_consumption_permitted current_epoch reply authority faulted_thread handler_thread.
Proof.
  intros current_epoch reply authority faulted_thread handler_thread Hbad Hpermitted.
  unfold reply_consumption_permitted, reply_cap_live_current in Hpermitted.
  destruct Hpermitted as [[Hlive _Hnot_consumed] _Hrest].
  exact (mva9_page_capability_rejects_revoked_or_stale current_epoch (reply_cap_state reply) Hbad Hlive).
Qed.

Theorem mva10_reply_cannot_cross_ward_without_authority :
  forall current_epoch reply authority faulted_thread handler_thread,
    endpoint_authority_ward authority <> reply_cap_handler_ward reply ->
    ~ reply_consumption_permitted current_epoch reply authority faulted_thread handler_thread.
Proof.
  intros current_epoch reply authority faulted_thread handler_thread Hneq Hpermitted.
  unfold reply_consumption_permitted, reply_authority_matches in Hpermitted.
  destruct Hpermitted as [_Hlive [Hauthority _Hrest]].
  destruct Hauthority as [_Hfaulted [Hhandler _Hobject]].
  exact (Hneq Hhandler).
Qed.

Theorem mva10_scheduler_reply_handoff_implies_mva7_and_mva9_preconditions :
  forall selected entry_authority activation ctx current_epoch reply reply_authority
         faulted_thread handler_thread,
    scheduler_reply_handoff_eligible
      selected entry_authority activation ctx current_epoch reply reply_authority
      faulted_thread handler_thread ->
    scheduler_entry_eligible selected entry_authority activation ctx /\
    cap_live_current current_epoch (reply_cap_state reply).
Proof.
  intros selected entry_authority activation ctx current_epoch reply reply_authority
         faulted_thread handler_thread Heligible.
  unfold scheduler_reply_handoff_eligible, reply_consumption_permitted,
         reply_cap_live_current in Heligible.
  destruct Heligible as [[[Hlive _Hnot_consumed] _Hreply_rest] Hentry].
  split.
  - exact Hentry.
  - exact Hlive.
Qed.
