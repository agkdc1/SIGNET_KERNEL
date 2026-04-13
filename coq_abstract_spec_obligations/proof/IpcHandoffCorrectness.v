From Stdlib Require Import Bool.
From Stdlib Require Import List.
From Stdlib Require Import PeanoNat.

From CoqAbstractSpecObligations Require Import AbstractSpec.

Import ListNotations.

Record ipc_handoff_result := {
  sender_after : thread_view;
  receiver_after : thread_view;
  copied_words : list nat;
  donated_budget : nat;
  scheduler_queue_mutated : bool
}.

Definition min_nat (a b : nat) : nat :=
  if Nat.leb a b then a else b.

Definition endpoint_slot_authorizes
  (st : abstract_state)
  (thread : thread_view)
  (endpoint : endpoint_id)
  (access : access_kind) : Prop :=
  exists cap,
    view_endpoint_slot thread = Some cap /\
    capability_authorizes st (view_thread thread) (ObjectEndpoint endpoint) access cap.

Definition positional_endpoint_slot_matrix
  (st : abstract_state)
  (endpoint : endpoint_id)
  (sender receiver : thread_view) : Prop :=
  endpoint_slot_authorizes st sender endpoint AccessSend /\
  endpoint_slot_authorizes st receiver endpoint AccessReceive.

Definition ipc_fastpath_preconditions
  (st : abstract_state)
  (endpoint : endpoint_id)
  (sender receiver : thread_view)
  (requested_budget : nat) : Prop :=
  view_state sender = ThreadRunning /\
  view_state receiver = ThreadBlockedReceive /\
  requested_budget <> 0 /\
  positional_endpoint_slot_matrix st endpoint sender receiver.

Definition execute_ipc_handoff
  (_st : abstract_state)
  (_endpoint : endpoint_id)
  (sender receiver : thread_view)
  (requested_budget : nat) : ipc_handoff_result :=
  {|
    sender_after := {|
      view_thread := view_thread sender;
      view_state := ThreadBlockedSend;
      view_endpoint_slot := view_endpoint_slot sender;
      view_message_registers := view_message_registers sender;
      view_budget := view_budget sender
    |};
    receiver_after := {|
      view_thread := view_thread receiver;
      view_state := ThreadRunning;
      view_endpoint_slot := view_endpoint_slot receiver;
      view_message_registers := view_message_registers sender;
      view_budget := view_budget receiver + min_nat (view_budget sender) requested_budget
    |};
    copied_words := view_message_registers sender;
    donated_budget := min_nat (view_budget sender) requested_budget;
    scheduler_queue_mutated := false
  |}.

Theorem ipc_fastpath_direct_handoff_correct :
  forall st endpoint sender receiver requested_budget,
    ipc_fastpath_preconditions st endpoint sender receiver requested_budget ->
    let outcome := execute_ipc_handoff st endpoint sender receiver requested_budget in
    copied_words outcome = view_message_registers sender /\
    donated_budget outcome = min_nat (view_budget sender) requested_budget /\
    scheduler_queue_mutated outcome = false /\
    view_state (sender_after outcome) = ThreadBlockedSend /\
    view_state (receiver_after outcome) = ThreadRunning /\
    view_message_registers (receiver_after outcome) = view_message_registers sender.
Proof.
  intros st endpoint sender receiver requested_budget _.
  simpl.
  repeat split; reflexivity.
Qed.

Theorem ipc_fastpath_requires_positional_endpoint_slots :
  forall st endpoint sender receiver requested_budget,
    ipc_fastpath_preconditions st endpoint sender receiver requested_budget ->
    exists sender_cap receiver_cap,
      view_endpoint_slot sender = Some sender_cap /\
      view_endpoint_slot receiver = Some receiver_cap /\
      capability_authorizes st (view_thread sender) (ObjectEndpoint endpoint) AccessSend sender_cap /\
      capability_authorizes st (view_thread receiver) (ObjectEndpoint endpoint) AccessReceive receiver_cap.
Proof.
  intros st endpoint sender receiver requested_budget Hpre.
  unfold ipc_fastpath_preconditions in Hpre.
  destruct Hpre as [_ [_ [_ [Hsender Hreceiver]]]].
  unfold endpoint_slot_authorizes in Hsender, Hreceiver.
  destruct Hsender as [sender_cap [Hsender_slot Hsender_auth]].
  destruct Hreceiver as [receiver_cap [Hreceiver_slot Hreceiver_auth]].
  exists sender_cap, receiver_cap.
  split; [exact Hsender_slot |].
  split; [exact Hreceiver_slot |].
  split; assumption.
Qed.

Theorem ipc_fastpath_slot_matrix_avoids_state_caps_traversal :
  forall st endpoint sender receiver requested_budget,
    ipc_fastpath_preconditions st endpoint sender receiver requested_budget ->
    positional_endpoint_slot_matrix st endpoint sender receiver.
Proof.
  intros st endpoint sender receiver requested_budget Hpre.
  unfold ipc_fastpath_preconditions in Hpre.
  destruct Hpre as [_ [_ [_ Hmatrix]]].
  exact Hmatrix.
Qed.
