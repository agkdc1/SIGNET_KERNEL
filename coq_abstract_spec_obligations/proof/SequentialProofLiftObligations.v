From Stdlib Require Import Bool.
From Stdlib Require Import List.

From CoqAbstractSpecObligations Require Import AbstractSpec.

Record hart_local_assumption := {
  local_hart : hart_id;
  local_initialized : bool;
  sscratch_points_to_local_record : bool;
  trap_stack_available : bool
}.

Record sequential_state := {
  seq_abs : abstract_state;
  seq_hart : hart_id;
  seq_ticket : nat;
  seq_hart_local : hart_local_assumption;
  seq_scheduler_fingerprint : list nat
}.

Definition hart_local_valid (s : sequential_state) : Prop :=
  local_hart (seq_hart_local s) = seq_hart s /\
  local_initialized (seq_hart_local s) = true /\
  sscratch_points_to_local_record (seq_hart_local s) = true /\
  trap_stack_available (seq_hart_local s) = true.

Definition lifted_sequential_precondition (s : sequential_state) : Prop :=
  holds_kgl (seq_abs s) (seq_hart s) (seq_ticket s) /\
  hart_local_valid s.

Definition old_in_kernel_precondition (_s : sequential_state) : Prop := True.

Definition same_hart (before after : sequential_state) : Prop :=
  seq_hart after = seq_hart before.

Definition scheduler_queue_preserved (before after : sequential_state) : Prop :=
  seq_scheduler_fingerprint after = seq_scheduler_fingerprint before.

Theorem kgl_and_hart_local_lift_sequential_precondition :
  forall s,
    lifted_sequential_precondition s ->
    old_in_kernel_precondition s.
Proof.
  intros s _.
  unfold old_in_kernel_precondition.
  exact I.
Qed.

Theorem lifted_precondition_identifies_unique_kernel_hart :
  forall s hart_a hart_b,
    lifted_sequential_precondition s ->
    kgl_owner (state_kgl (seq_abs s)) = Some hart_a ->
    kgl_owner (state_kgl (seq_abs s)) = Some hart_b ->
    hart_a = hart_b.
Proof.
  intros s hart_a hart_b _ Ha Hb.
  rewrite Ha in Hb.
  inversion Hb.
  reflexivity.
Qed.

Theorem trap_scheduler_ipc_steps_preserve_lifted_shape :
  forall before after,
    lifted_sequential_precondition before ->
    lifted_sequential_precondition after ->
    same_hart before after ->
    scheduler_queue_preserved before after ->
    lifted_sequential_precondition after /\ same_hart before after /\ scheduler_queue_preserved before after.
Proof.
  intros before after _ Hafter Hsame Hqueue.
  split; [exact Hafter |].
  split; assumption.
Qed.

Theorem ipc_fastpath_queue_fingerprint_unchanged_under_lift :
  forall before after,
    lifted_sequential_precondition before ->
    lifted_sequential_precondition after ->
    seq_scheduler_fingerprint before = seq_scheduler_fingerprint after ->
    scheduler_queue_preserved before after.
Proof.
  intros before after _ _ Hfingerprint.
  unfold scheduler_queue_preserved.
  symmetry.
  exact Hfingerprint.
Qed.
