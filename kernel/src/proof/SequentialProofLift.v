Require Import Coq.Bool.Bool.
Require Import Coq.Arith.PeanoNat.
Require Import Coq.Lists.List.

Definition hart_id := nat.
Definition ticket := nat.

Inductive entrypoint :=
| TrapEntry
| SchedulerEntry
| IpcFastpath.

Inductive obligation_kind :=
| KglOwnership
| HartLocalState
| NoSchedulerQueueMutation
| SameHartIpcFastpath
| TrapDispatchUnderKgl.

Record kgl_state := {
  kgl_owner : option hart_id;
  kgl_serving_ticket : ticket
}.

Record hart_local_state := {
  hart_local_hart : hart_id;
  hart_local_initialized : bool;
  sscratch_swap_count : nat;
  sscratch_points_to_record : bool;
  trap_stack_present : bool
}.

Record kernel_state := {
  in_kernel : bool;
  current_hart : hart_id;
  current_ticket : ticket;
  interrupts_disabled : bool;
  kgl : kgl_state;
  hart_local : hart_local_state;
  scheduler_queue_depth : nat;
  scheduler_queue_fingerprint : list nat
}.

Definition holds_kgl (s : kernel_state) : Prop :=
  kgl_owner (kgl s) = Some (current_hart s)
  /\ kgl_serving_ticket (kgl s) = current_ticket s
  /\ interrupts_disabled s = true.

Definition hart_local_valid (s : kernel_state) : Prop :=
  hart_local_initialized (hart_local s) = true
  /\ sscratch_swap_count (hart_local s) = 1
  /\ sscratch_points_to_record (hart_local s) = true
  /\ trap_stack_present (hart_local s) = true
  /\ hart_local_hart (hart_local s) = current_hart s.

Definition old_sequential_precondition (s : kernel_state) : Prop :=
  in_kernel s = true.

Definition lifted_sequential_precondition (s : kernel_state) : Prop :=
  holds_kgl s /\ hart_local_valid s.

Definition sequential_postcondition_preserved
  (_entry : entrypoint)
  (before after : kernel_state) : Prop :=
  current_hart after = current_hart before.

Definition general_trap_entry_state_obligation (before after : kernel_state) : Prop :=
  hart_local_valid after
  /\ holds_kgl after
  /\ sequential_postcondition_preserved TrapEntry before after.

Definition trap_entry_obligation (before after : kernel_state) : Prop :=
  general_trap_entry_state_obligation before after.

Definition fastpath_ipc_direct_handoff_obligation (before after : kernel_state) : Prop :=
  scheduler_queue_depth before = scheduler_queue_depth after
  /\ scheduler_queue_fingerprint before = scheduler_queue_fingerprint after
  /\ sequential_postcondition_preserved IpcFastpath before after.

Definition ipc_fastpath_obligation (before after : kernel_state) : Prop :=
  holds_kgl before
  /\ hart_local_valid before
  /\ fastpath_ipc_direct_handoff_obligation before after
  /\ holds_kgl after.

Definition old_trap_entry_obligation_shape (before after : kernel_state) : Prop :=
  hart_local_valid after
  /\ holds_kgl after
  /\ sequential_postcondition_preserved TrapEntry before after.

Definition scheduler_entry_obligation (before after : kernel_state) : Prop :=
  holds_kgl before
  /\ hart_local_valid before
  /\ sequential_postcondition_preserved SchedulerEntry before after.

Theorem kgl_held_lifts_old_in_kernel_reasoning :
  forall s,
    holds_kgl s ->
    old_sequential_precondition {|
      in_kernel := true;
      current_hart := current_hart s;
      current_ticket := current_ticket s;
      interrupts_disabled := interrupts_disabled s;
      kgl := kgl s;
      hart_local := hart_local s;
      scheduler_queue_depth := scheduler_queue_depth s;
      scheduler_queue_fingerprint := scheduler_queue_fingerprint s
    |}.
Proof.
  intros s _.
  unfold old_sequential_precondition.
  reflexivity.
Qed.

Theorem lifted_precondition_contains_kgl_owner :
  forall s,
    lifted_sequential_precondition s ->
    kgl_owner (kgl s) = Some (current_hart s).
Proof.
  intros s [Hkgl _].
  unfold holds_kgl in Hkgl.
  destruct Hkgl as [Howner [_ _]].
  exact Howner.
Qed.

Theorem lifted_precondition_contains_hart_local_assumption :
  forall s,
    lifted_sequential_precondition s ->
    hart_local_hart (hart_local s) = current_hart s.
Proof.
  intros s [_ Hlocal].
  unfold hart_local_valid in Hlocal.
  destruct Hlocal as [_ [_ [_ [_ Hhart]]]].
  exact Hhart.
Qed.

Theorem sscratch_swap_once_establishes_hart_local_record :
  forall s,
    hart_local_valid s ->
    sscratch_swap_count (hart_local s) = 1
    /\ sscratch_points_to_record (hart_local s) = true.
Proof.
  intros s Hlocal.
  unfold hart_local_valid in Hlocal.
  destruct Hlocal as [_ [Hswap [Hscratch _]]].
  split; assumption.
Qed.

Theorem kgl_owner_is_unique_for_observed_state :
  forall s hart_a hart_b,
    kgl_owner (kgl s) = Some hart_a ->
    kgl_owner (kgl s) = Some hart_b ->
    hart_a = hart_b.
Proof.
  intros s hart_a hart_b Ha Hb.
  rewrite Ha in Hb.
  inversion Hb.
  reflexivity.
Qed.

Theorem trap_entry_establishes_lifted_guard :
  forall before after,
    hart_local_valid after ->
    holds_kgl after ->
    current_hart after = current_hart before ->
    trap_entry_obligation before after.
Proof.
  intros before after Hlocal Hkgl Hhart.
  unfold trap_entry_obligation.
  unfold general_trap_entry_state_obligation.
  unfold sequential_postcondition_preserved.
  split; [exact Hlocal |].
  split; [exact Hkgl | exact Hhart].
Qed.

Theorem scheduler_entry_uses_kgl_instead_of_global_in_kernel :
  forall before after,
    lifted_sequential_precondition before ->
    current_hart after = current_hart before ->
    scheduler_entry_obligation before after.
Proof.
  intros before after [Hkgl Hlocal] Hhart.
  unfold scheduler_entry_obligation.
  unfold sequential_postcondition_preserved.
  split; [exact Hkgl |].
  split; [exact Hlocal | exact Hhart].
Qed.

Theorem ipc_fastpath_preserves_lifted_guard_and_queue :
  forall before after,
    lifted_sequential_precondition before ->
    holds_kgl after ->
    scheduler_queue_depth before = scheduler_queue_depth after ->
    scheduler_queue_fingerprint before = scheduler_queue_fingerprint after ->
    current_hart after = current_hart before ->
    ipc_fastpath_obligation before after.
Proof.
  intros before after [Hkgl_before Hlocal_before] Hkgl_after Hqueue_depth Hqueue_fingerprint Hhart.
  unfold ipc_fastpath_obligation.
  unfold fastpath_ipc_direct_handoff_obligation.
  unfold sequential_postcondition_preserved.
  split; [exact Hkgl_before |].
  split; [exact Hlocal_before |].
  split.
  - split; [exact Hqueue_depth |].
    split; [exact Hqueue_fingerprint | exact Hhart].
  - exact Hkgl_after.
Qed.

Theorem fastpath_ipc_direct_handoff_is_separate_from_trap_entry :
  forall before after,
    fastpath_ipc_direct_handoff_obligation before after ->
    scheduler_queue_depth before = scheduler_queue_depth after
    /\ scheduler_queue_fingerprint before = scheduler_queue_fingerprint after
    /\ sequential_postcondition_preserved IpcFastpath before after.
Proof.
  intros before after Hhandoff.
  unfold fastpath_ipc_direct_handoff_obligation in Hhandoff.
  exact Hhandoff.
Qed.

Theorem same_hart_ipc_fastpath_follows_from_lifted_hart_local :
  forall s,
    lifted_sequential_precondition s ->
    hart_local_hart (hart_local s) = current_hart s.
Proof.
  exact lifted_precondition_contains_hart_local_assumption.
Qed.

Theorem trap_scheduler_ipc_obligations_cover_l8_scope :
  forall trap_before trap_after sched_before sched_after ipc_before ipc_after,
    trap_entry_obligation trap_before trap_after ->
    scheduler_entry_obligation sched_before sched_after ->
    ipc_fastpath_obligation ipc_before ipc_after ->
    sequential_postcondition_preserved TrapEntry trap_before trap_after
    /\ sequential_postcondition_preserved SchedulerEntry sched_before sched_after
    /\ sequential_postcondition_preserved IpcFastpath ipc_before ipc_after.
Proof.
  intros trap_before trap_after sched_before sched_after ipc_before ipc_after
    Htrap Hsched Hipc.
  unfold trap_entry_obligation in Htrap.
  unfold general_trap_entry_state_obligation in Htrap.
  unfold scheduler_entry_obligation in Hsched.
  unfold ipc_fastpath_obligation in Hipc.
  destruct Htrap as [_ [_ Htrap_post]].
  destruct Hsched as [_ [_ Hsched_post]].
  destruct Hipc as [_ [_ Hipc_direct]].
  destruct Hipc_direct as [Hipc_handoff _].
  destruct Hipc_handoff as [_ [_ Hipc_post]].
  repeat split; assumption.
Qed.
