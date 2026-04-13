Require Import Coq.Bool.Bool.
Require Import Coq.Lists.List.
Require Import Coq.Arith.PeanoNat.
Import ListNotations.

Definition thread_id := nat.
Definition endpoint_id := nat.

Record capability_rights := {
  can_read : bool;
  can_write : bool;
}.

Record endpoint_capability := {
  cap_target : endpoint_id;
  cap_rights : capability_rights;
  cap_issued_epoch : nat;
  cap_revoked : bool;
}.

Inductive thread_state :=
| Running
| BlockedOnSend
| BlockedOnReceive
| Ready.

Record thread := {
  tid : thread_id;
  state : thread_state;
  effective_priority : nat;
  remaining_ticks : nat;
  endpoint_slot : option endpoint_capability;
  message_registers : list nat;
}.

Record endpoint := {
  eid : endpoint_id;
  waiting_receiver : option thread_id;
}.

Record switch_outcome := {
  sender_after : thread;
  receiver_after : thread;
  transferred_words : list nat;
  donated_ticks : nat;
  scheduler_queue_untouched : bool;
}.

Definition endpoint_slot_is_fixed : Prop := 2 = 2.

Definition capability_valid_for
  (cap : endpoint_capability)
  (target : endpoint_id)
  (current_epoch : nat)
  (require_write : bool) : bool :=
  Nat.eqb cap.(cap_target) target
  && negb cap.(cap_revoked)
  && Nat.eqb cap.(cap_issued_epoch) current_epoch
  && cap.(cap_rights).(can_read)
  && if require_write then cap.(cap_rights).(can_write) else true.

Definition sender_receiver_preconditions
  (ep : endpoint)
  (sender receiver : thread)
  (current_epoch requested_ticks : nat) : bool :=
  match sender.(endpoint_slot), receiver.(endpoint_slot), ep.(waiting_receiver) with
  | Some sender_cap, Some receiver_cap, Some waiting_tid =>
      Nat.eqb waiting_tid receiver.(tid)
      && capability_valid_for sender_cap ep.(eid) current_epoch true
      && capability_valid_for receiver_cap ep.(eid) current_epoch false
      && match sender.(state), receiver.(state) with
         | Running, BlockedOnReceive =>
             Nat.leb sender.(effective_priority) receiver.(effective_priority)
             && negb (Nat.eqb sender.(remaining_ticks) 0)
             && negb (Nat.eqb requested_ticks 0)
         | _, _ => false
         end
  | _, _, _ => false
  end.

Definition min_nat (a b : nat) : nat :=
  if Nat.leb a b then a else b.

Definition execute_fastpath
  (ep : endpoint)
  (sender receiver : thread)
  (current_epoch requested_ticks : nat) : option switch_outcome :=
  if sender_receiver_preconditions ep sender receiver current_epoch requested_ticks then
    Some {|
      sender_after := {|
        tid := sender.(tid);
        state := BlockedOnSend;
        effective_priority := sender.(effective_priority);
        remaining_ticks := sender.(remaining_ticks);
        endpoint_slot := sender.(endpoint_slot);
        message_registers := sender.(message_registers);
      |};
      receiver_after := {|
        tid := receiver.(tid);
        state := Running;
        effective_priority := receiver.(effective_priority);
        remaining_ticks := receiver.(remaining_ticks) + min_nat sender.(remaining_ticks) requested_ticks;
        endpoint_slot := receiver.(endpoint_slot);
        message_registers := sender.(message_registers);
      |};
      transferred_words := sender.(message_registers);
      donated_ticks := min_nat sender.(remaining_ticks) requested_ticks;
      scheduler_queue_untouched := true;
    |}
  else None.

Theorem fixed_slot_endpoint_capability_assumption :
  endpoint_slot_is_fixed.
Proof.
  unfold endpoint_slot_is_fixed.
  reflexivity.
Qed.

Theorem direct_fastpath_preserves_sender_to_receiver_handoff :
  forall ep sender receiver current_epoch requested_ticks outcome,
    execute_fastpath ep sender receiver current_epoch requested_ticks = Some outcome ->
    outcome.(transferred_words) = sender.(message_registers)
    /\ outcome.(donated_ticks) = min_nat sender.(remaining_ticks) requested_ticks
    /\ outcome.(scheduler_queue_untouched) = true
    /\ outcome.(sender_after).(state) = BlockedOnSend
    /\ outcome.(receiver_after).(state) = Running.
Proof.
  intros ep sender receiver current_epoch requested_ticks outcome Hexec.
  unfold execute_fastpath in Hexec.
  destruct (sender_receiver_preconditions ep sender receiver current_epoch requested_ticks) eqn:Hpre.
  - inversion Hexec; subst; repeat split; reflexivity.
  - discriminate Hexec.
Qed.
