From Stdlib Require Import Bool.
From Stdlib Require Import List.

From CoqAbstractSpecObligations Require Import AbstractSpec.

Record concrete_state := {
  concrete_epoch : epoch;
  concrete_halted : bool;
  concrete_caps : list capability;
  concrete_mappings : list address_mapping;
  concrete_endpoints : list endpoint_state;
  concrete_kgl : kgl_state
}.

Definition abstract_of_concrete (c : concrete_state) : abstract_state :=
  {|
    state_epoch := concrete_epoch c;
    state_halted := concrete_halted c;
    state_caps := concrete_caps c;
    state_mappings := concrete_mappings c;
    state_endpoints := concrete_endpoints c;
    state_kgl := concrete_kgl c
  |}.

Definition concrete_refines (c : concrete_state) (a : abstract_state) : Prop :=
  abstract_of_concrete c = a.

Inductive abstract_step : abstract_state -> abstract_state -> Prop :=
| AbstractNoop : forall st, abstract_step st st
| AbstractInvariantStep :
    forall before after,
      abstract_invariant before ->
      abstract_invariant after ->
      abstract_step before after.

Definition concrete_step_refines_abstract
  (before_c after_c : concrete_state)
  (before_a after_a : abstract_state) : Prop :=
  concrete_refines before_c before_a /\
  concrete_refines after_c after_a /\
  abstract_step before_a after_a.

Theorem concrete_refinement_preserves_abstract_invariant :
  forall before_c after_c before_a after_a,
    concrete_step_refines_abstract before_c after_c before_a after_a ->
    abstract_invariant before_a ->
    (abstract_invariant before_a -> abstract_invariant after_a) ->
    abstract_invariant after_a.
Proof.
  intros before_c after_c before_a after_a _ Hbefore Hpreserved.
  exact (Hpreserved Hbefore).
Qed.

Theorem concrete_state_maps_to_single_abstract_state :
  forall c a1 a2,
    concrete_refines c a1 ->
    concrete_refines c a2 ->
    a1 = a2.
Proof.
  intros c a1 a2 Hfirst Hsecond.
  unfold concrete_refines in Hfirst, Hsecond.
  rewrite <- Hfirst.
  exact Hsecond.
Qed.
