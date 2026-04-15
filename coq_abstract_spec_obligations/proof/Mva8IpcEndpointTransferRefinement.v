From Stdlib Require Import Bool.
From Stdlib Require Import Lia.
From Stdlib Require Import PeanoNat.

From CoqAbstractSpecObligations Require Import Mva7UserEntryContextRefinement.
From CoqAbstractSpecObligations Require Import Mva6SatpFlushActivationRefinement.

(* MVA-8 is a bounded endpoint-transfer eligibility slice layered on MVA-7
   user-entry/context validation. It is not a seL4-equivalent IPC refinement,
   not a full scheduler proof, not a timing proof, and not a full trap/fault
   subsystem proof. *)

Definition endpoint_id := nat.
Definition message_word_count := nat.
Definition max_fastpath_message_words := 4.

Record abstract_endpoint_authority := {
  endpoint_authority_ward : ward_id;
  endpoint_authority_object : endpoint_id
}.

Record abstract_endpoint_capability := {
  endpoint_cap_target : endpoint_id;
  endpoint_cap_read : bool;
  endpoint_cap_write : bool;
  endpoint_cap_epoch : nat;
  endpoint_cap_revoked : bool
}.

Record abstract_endpoint_transfer := {
  endpoint_transfer_authority : abstract_endpoint_authority;
  endpoint_transfer_object : endpoint_id;
  endpoint_transfer_sender_ward : ward_id;
  endpoint_transfer_receiver_ward : ward_id;
  endpoint_transfer_words : message_word_count;
  endpoint_transfer_epoch : nat
}.

Definition endpoint_cap_current
  (epoch : nat)
  (cap : abstract_endpoint_capability) : Prop :=
  endpoint_cap_epoch cap = epoch /\ endpoint_cap_revoked cap = false.

Definition endpoint_cap_targets
  (endpoint : endpoint_id)
  (cap : abstract_endpoint_capability) : Prop :=
  endpoint_cap_target cap = endpoint.

Definition endpoint_send_cap_valid
  (transfer : abstract_endpoint_transfer)
  (cap : abstract_endpoint_capability) : Prop :=
  endpoint_cap_targets (endpoint_transfer_object transfer) cap /\
  endpoint_cap_current (endpoint_transfer_epoch transfer) cap /\
  endpoint_cap_read cap = true /\
  endpoint_cap_write cap = true.

Definition endpoint_receive_cap_valid
  (transfer : abstract_endpoint_transfer)
  (cap : abstract_endpoint_capability) : Prop :=
  endpoint_cap_targets (endpoint_transfer_object transfer) cap /\
  endpoint_cap_current (endpoint_transfer_epoch transfer) cap /\
  endpoint_cap_read cap = true.

Definition endpoint_authority_matches
  (transfer : abstract_endpoint_transfer) : Prop :=
  endpoint_authority_ward (endpoint_transfer_authority transfer) =
    endpoint_transfer_sender_ward transfer /\
  endpoint_authority_ward (endpoint_transfer_authority transfer) =
    endpoint_transfer_receiver_ward transfer /\
  endpoint_authority_object (endpoint_transfer_authority transfer) =
    endpoint_transfer_object transfer.

Definition endpoint_message_count_bounded
  (transfer : abstract_endpoint_transfer) : Prop :=
  endpoint_transfer_words transfer <= max_fastpath_message_words.

Definition bounded_endpoint_transfer_permitted
  (transfer : abstract_endpoint_transfer)
  (sender_cap receiver_cap : abstract_endpoint_capability) : Prop :=
  endpoint_authority_matches transfer /\
  endpoint_send_cap_valid transfer sender_cap /\
  endpoint_receive_cap_valid transfer receiver_cap /\
  endpoint_message_count_bounded transfer.

Definition ipc_scheduler_handoff_eligible
  (selected : thread_id)
  (authority : ward_id)
  (activation : abstract_activation_state)
  (ctx : abstract_user_entry_context)
  (transfer : abstract_endpoint_transfer)
  (sender_cap receiver_cap : abstract_endpoint_capability) : Prop :=
  bounded_endpoint_transfer_permitted transfer sender_cap receiver_cap /\
  scheduler_entry_eligible selected authority activation ctx.

Definition fault_delivery_permitted
  (transfer : abstract_endpoint_transfer)
  (fault_endpoint_cap : option abstract_endpoint_capability) : Prop :=
  match fault_endpoint_cap with
  | Some cap =>
      endpoint_authority_matches transfer /\
      endpoint_receive_cap_valid transfer cap /\
      endpoint_cap_write cap = true
  | None => False
  end.

Theorem mva8_send_without_send_right_rejected :
  forall transfer sender_cap receiver_cap,
    endpoint_cap_write sender_cap = false ->
    ~ bounded_endpoint_transfer_permitted transfer sender_cap receiver_cap.
Proof.
  intros transfer sender_cap receiver_cap Hwrite.
  unfold bounded_endpoint_transfer_permitted.
  intros [_Hauth [Hsend_valid _Hrest]].
  unfold endpoint_send_cap_valid in Hsend_valid.
  destruct Hsend_valid as [_Htargets [_Hcurrent [_Hread Hsend]]].
  rewrite Hwrite in Hsend.
  discriminate Hsend.
Qed.

Theorem mva8_receive_without_receive_right_rejected :
  forall transfer sender_cap receiver_cap,
    endpoint_cap_read receiver_cap = false ->
    ~ bounded_endpoint_transfer_permitted transfer sender_cap receiver_cap.
Proof.
  intros transfer sender_cap receiver_cap Hread.
  unfold bounded_endpoint_transfer_permitted.
  intros [_Hauth [_Hsend [Hrecv_valid _Hbound]]].
  unfold endpoint_receive_cap_valid in Hrecv_valid.
  destruct Hrecv_valid as [_Htargets [_Hcurrent Hrecv]].
  rewrite Hread in Hrecv.
  discriminate Hrecv.
Qed.

Theorem mva8_cross_ward_endpoint_transfer_rejected_without_authority :
  forall transfer sender_cap receiver_cap,
    endpoint_authority_ward (endpoint_transfer_authority transfer) <>
      endpoint_transfer_receiver_ward transfer ->
    ~ bounded_endpoint_transfer_permitted transfer sender_cap receiver_cap.
Proof.
  intros transfer sender_cap receiver_cap Hneq.
  unfold bounded_endpoint_transfer_permitted, endpoint_authority_matches.
  intros [[_Hsender [Hreceiver _Hendpoint]] _Hrest].
  exact (Hneq Hreceiver).
Qed.

Theorem mva8_stale_or_revoked_endpoint_capability_rejected :
  forall transfer sender_cap receiver_cap,
    endpoint_cap_epoch sender_cap <> endpoint_transfer_epoch transfer \/
    endpoint_cap_revoked sender_cap = true ->
    ~ bounded_endpoint_transfer_permitted transfer sender_cap receiver_cap.
Proof.
  intros transfer sender_cap receiver_cap Hstale.
  unfold bounded_endpoint_transfer_permitted.
  intros [_Hauth [Hsend_valid _Hrest]].
  unfold endpoint_send_cap_valid, endpoint_cap_current in Hsend_valid.
  destruct Hsend_valid as [_Htarget [[Hepoch Hrevoked] _Hrights]].
  destruct Hstale as [Hepoch_ne | Hrevoked_true].
  - apply Hepoch_ne. exact Hepoch.
  - rewrite Hrevoked_true in Hrevoked. discriminate Hrevoked.
Qed.

Theorem mva8_message_register_count_bound_preserved :
  forall transfer sender_cap receiver_cap,
    bounded_endpoint_transfer_permitted transfer sender_cap receiver_cap ->
    endpoint_transfer_words transfer <= max_fastpath_message_words.
Proof.
  intros transfer sender_cap receiver_cap Hpermitted.
  unfold bounded_endpoint_transfer_permitted, endpoint_message_count_bounded in Hpermitted.
  destruct Hpermitted as [_Hauth [_Hsend [_Hrecv Hbound]]].
  exact Hbound.
Qed.

Theorem mva8_scheduler_handoff_implies_mva7_user_entry_preconditions :
  forall selected authority activation ctx transfer sender_cap receiver_cap,
    ipc_scheduler_handoff_eligible
      selected authority activation ctx transfer sender_cap receiver_cap ->
    scheduler_entry_eligible selected authority activation ctx.
Proof.
  intros selected authority activation ctx transfer sender_cap receiver_cap Heligible.
  destruct Heligible as [_Htransfer Hentry].
  exact Hentry.
Qed.

Theorem mva8_fault_delivery_without_bounded_endpoint_fails_closed :
  forall transfer,
    ~ fault_delivery_permitted transfer None.
Proof.
  intros transfer.
  unfold fault_delivery_permitted.
  intros Hfalse.
  exact Hfalse.
Qed.
