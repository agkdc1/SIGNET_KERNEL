From Stdlib Require Import Bool.
From Stdlib Require Import Lia.
From Stdlib Require Import PeanoNat.

From CoqAbstractSpecObligations Require Import Mva6SatpFlushActivationRefinement.

(* MVA-7 is a bounded user-entry/context-switch eligibility slice layered on
   MVA-6 activation.  It is not a seL4-equivalent refinement, not a real TLB
   proof, not a full trap-return assembly proof, not a full scheduler proof,
   not a timing proof, and not a full runtime MMU/context-switch proof. *)

Definition thread_id := nat.
Definition machine_status := nat.

Definition user_status_valid (sstatus : machine_status) : Prop :=
  Nat.odd sstatus = true.

Record abstract_user_entry_context := {
  user_entry_ward : ward_id;
  user_entry_thread : thread_id;
  user_entry_target_space : nat;
  user_entry_pc : nat;
  user_entry_sp : nat;
  user_entry_low : nat;
  user_entry_high : nat;
  user_entry_kernel_base : nat;
  user_entry_status : machine_status
}.

Definition address_in_user_range
  (low high kernel_base address : nat) : Prop :=
  low <= address /\ address < high /\ address < kernel_base.

Definition stack_pointer_in_user_range
  (low high kernel_base stack_pointer : nat) : Prop :=
  low < stack_pointer /\ stack_pointer <= high /\ stack_pointer < kernel_base.

Definition context_addresses_valid (ctx : abstract_user_entry_context) : Prop :=
  address_in_user_range
    (user_entry_low ctx)
    (user_entry_high ctx)
    (user_entry_kernel_base ctx)
    (user_entry_pc ctx) /\
  stack_pointer_in_user_range
    (user_entry_low ctx)
    (user_entry_high ctx)
    (user_entry_kernel_base ctx)
    (user_entry_sp ctx).

Definition ward_context_authorized
  (authority : ward_id)
  (ctx : abstract_user_entry_context) : Prop :=
  authority = user_entry_ward ctx.

Definition bounded_user_entry_permitted
  (authority : ward_id)
  (activation : abstract_activation_state)
  (ctx : abstract_user_entry_context) : Prop :=
  ward_context_authorized authority ctx /\
  user_entry_permitted activation (user_entry_target_space ctx) /\
  context_addresses_valid ctx /\
  user_status_valid (user_entry_status ctx).

Definition scheduler_entry_eligible
  (selected : thread_id)
  (authority : ward_id)
  (activation : abstract_activation_state)
  (ctx : abstract_user_entry_context) : Prop :=
  selected = user_entry_thread ctx /\
  bounded_user_entry_permitted authority activation ctx.

Theorem mva7_user_entry_rejected_while_flush_pending :
  forall authority ctx target,
    user_entry_target_space ctx = target ->
    ~ bounded_user_entry_permitted authority (switch_activation {| activation_active_space := None; activation_sfence_required := false |} target) ctx.
Proof.
  intros authority ctx target Htarget.
  unfold bounded_user_entry_permitted, user_entry_permitted.
  intros [_Hward [[Hactive Hflush] _Hrest]].
  rewrite Htarget in Hactive.
  simpl in Hflush.
  discriminate Hflush.
Qed.

Theorem mva7_cross_ward_entry_rejected_without_authority :
  forall authority ctx activation,
    authority <> user_entry_ward ctx ->
    ~ bounded_user_entry_permitted authority activation ctx.
Proof.
  intros authority ctx activation Hneq.
  unfold bounded_user_entry_permitted, ward_context_authorized.
  intros [Hward _Hrest].
  exact (Hneq Hward).
Qed.

Theorem mva7_out_of_range_pc_rejected :
  forall authority activation ctx,
    user_entry_pc ctx < user_entry_low ctx ->
    ~ bounded_user_entry_permitted authority activation ctx.
Proof.
  intros authority activation ctx Hlt.
  unfold bounded_user_entry_permitted, context_addresses_valid, address_in_user_range.
  intros [_Hward [_Hentry [[Hlow _Hpc] _Hsp]]].
  lia.
Qed.

Theorem mva7_kernel_pc_rejected :
  forall authority activation ctx,
    user_entry_kernel_base ctx <= user_entry_pc ctx ->
    ~ bounded_user_entry_permitted authority activation ctx.
Proof.
  intros authority activation ctx Hkernel.
  unfold bounded_user_entry_permitted, context_addresses_valid, address_in_user_range.
  intros [_Hward [_Hentry [[_Hlow [_Hhigh Hbelow]] _Hsp]]].
  lia.
Qed.

Theorem mva7_matching_context_after_observed_flush_permits_entry :
  forall authority active ctx,
    authority = user_entry_ward ctx ->
    active = user_entry_target_space ctx ->
    context_addresses_valid ctx ->
    user_status_valid (user_entry_status ctx) ->
    bounded_user_entry_permitted
      authority
      (observe_flush {| activation_active_space := Some active; activation_sfence_required := true |})
      ctx.
Proof.
  intros authority active ctx Hward Hactive Haddr Hstatus.
  unfold bounded_user_entry_permitted, ward_context_authorized.
  split.
  - exact Hward.
  - split.
    + unfold user_entry_permitted, observe_flush.
      simpl.
      rewrite Hactive.
      split; reflexivity.
    + split.
      * exact Haddr.
      * exact Hstatus.
Qed.

Theorem mva7_trap_return_cannot_target_kernel_addresses :
  forall authority activation ctx,
    bounded_user_entry_permitted authority activation ctx ->
    user_entry_pc ctx < user_entry_kernel_base ctx /\
    user_entry_sp ctx < user_entry_kernel_base ctx.
Proof.
  intros authority activation ctx Hpermitted.
  unfold bounded_user_entry_permitted in Hpermitted.
  destruct Hpermitted as [_Hward [_Hentry [Haddr _Hstatus]]].
  unfold context_addresses_valid, address_in_user_range, stack_pointer_in_user_range in Haddr.
  destruct Haddr as [[_Hpc_low [_Hpc_high Hpc_kernel]] [_Hsp_low [_Hsp_high Hsp_kernel]]].
  split; assumption.
Qed.

Theorem mva7_scheduler_eligibility_implies_user_entry_preconditions :
  forall selected authority activation ctx,
    scheduler_entry_eligible selected authority activation ctx ->
    selected = user_entry_thread ctx /\
    bounded_user_entry_permitted authority activation ctx.
Proof.
  intros selected authority activation ctx Heligible.
  exact Heligible.
Qed.
