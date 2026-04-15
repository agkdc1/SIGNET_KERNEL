From Stdlib Require Import Bool.
From Stdlib Require Import Lia.
From Stdlib Require Import PeanoNat.

From CoqAbstractSpecObligations Require Import Mva8IpcEndpointTransferRefinement.
From CoqAbstractSpecObligations Require Import Mva7UserEntryContextRefinement.
From CoqAbstractSpecObligations Require Import Mva6SatpFlushActivationRefinement.

(* MVA-9 is a minimal bounded derivation/revocation propagation slice layered
   on MVA-8 endpoint transfer and MVA-6/MVA-7 address-space/user-entry
   predicates. It is not seL4-equivalent, not a full capability derivation
   tree proof, not a full scheduler proof, not a timing proof, and not a
   hardware proof. *)

Definition capability_id := nat.
Definition epoch_id := nat.
Definition max_derivation_depth := 4.

Record abstract_capability_state := {
  cap_state_id : capability_id;
  cap_state_epoch : epoch_id;
  cap_state_revoked : bool
}.

Record abstract_derivation_link := {
  derivation_parent : capability_id;
  derivation_child : capability_id;
  derivation_depth : nat
}.

Definition bounded_derivation_link (link : abstract_derivation_link) : Prop :=
  derivation_depth link <= max_derivation_depth.

Definition derivation_connects_parent_child
  (parent child : abstract_capability_state)
  (link : abstract_derivation_link) : Prop :=
  derivation_parent link = cap_state_id parent /\
  derivation_child link = cap_state_id child /\
  bounded_derivation_link link.

Definition cap_live_current (current_epoch : epoch_id) (cap : abstract_capability_state) : Prop :=
  cap_state_epoch cap = current_epoch /\ cap_state_revoked cap = false.

Definition propagated_parent_revocation
  (parent child : abstract_capability_state)
  (link : abstract_derivation_link) : Prop :=
  derivation_connects_parent_child parent child link /\
  cap_state_revoked parent = true /\
  cap_state_revoked child = true.

Definition endpoint_cap_lifted_from_state
  (state : abstract_capability_state)
  (endpoint : endpoint_id)
  (read write : bool) : abstract_endpoint_capability :=
  {| endpoint_cap_target := endpoint;
     endpoint_cap_read := read;
     endpoint_cap_write := write;
     endpoint_cap_epoch := cap_state_epoch state;
     endpoint_cap_revoked := cap_state_revoked state |}.

Definition page_cap_use_allowed
  (current_epoch : epoch_id)
  (cap : abstract_capability_state) : Prop :=
  cap_live_current current_epoch cap.

Definition address_space_cap_use_allowed
  (current_epoch : epoch_id)
  (cap : abstract_capability_state) : Prop :=
  cap_live_current current_epoch cap.

Theorem mva9_propagated_parent_revocation_rejects_child_use :
  forall current_epoch parent child link,
    propagated_parent_revocation parent child link ->
    ~ cap_live_current current_epoch child.
Proof.
  intros current_epoch parent child link Hprop.
  unfold propagated_parent_revocation in Hprop.
  destruct Hprop as [_Hlink [_Hparent_revoked Hchild_revoked]].
  unfold cap_live_current.
  intros [_Hepoch Hlive].
  rewrite Hchild_revoked in Hlive.
  discriminate Hlive.
Qed.

Theorem mva9_stale_child_epoch_rejects_endpoint_transfer :
  forall transfer child sender_cap,
    cap_state_epoch child <> endpoint_transfer_epoch transfer ->
    let receiver_cap :=
      endpoint_cap_lifted_from_state
        child
        (endpoint_transfer_object transfer)
        true
        false in
    ~ bounded_endpoint_transfer_permitted transfer sender_cap receiver_cap.
Proof.
  intros transfer child sender_cap Hepoch_ne receiver_cap.
  unfold bounded_endpoint_transfer_permitted.
  intros [_Hauth [_Hsend [Hrecv _Hbound]]].
  unfold endpoint_receive_cap_valid, endpoint_cap_current in Hrecv.
  destruct Hrecv as [_Htarget [[Hepoch _Hrevoked] _Hread]].
  simpl in Hepoch.
  exact (Hepoch_ne Hepoch).
Qed.

Theorem mva9_scheduler_handoff_still_requires_endpoint_revocation_checks :
  forall selected authority activation ctx transfer sender_cap receiver_cap,
    ipc_scheduler_handoff_eligible
      selected authority activation ctx transfer sender_cap receiver_cap ->
    bounded_endpoint_transfer_permitted transfer sender_cap receiver_cap.
Proof.
  intros selected authority activation ctx transfer sender_cap receiver_cap Heligible.
  destruct Heligible as [Htransfer _Hentry].
  exact Htransfer.
Qed.

Theorem mva9_page_capability_rejects_revoked_or_stale :
  forall current_epoch cap,
    cap_state_revoked cap = true \/ cap_state_epoch cap <> current_epoch ->
    ~ page_cap_use_allowed current_epoch cap.
Proof.
  intros current_epoch cap Hbad.
  unfold page_cap_use_allowed, cap_live_current.
  intros [Hepoch Hrevoked].
  destruct Hbad as [Hrevoked_true | Hepoch_ne].
  - rewrite Hrevoked_true in Hrevoked. discriminate Hrevoked.
  - exact (Hepoch_ne Hepoch).
Qed.

Theorem mva9_address_space_capability_rejects_revoked_or_stale :
  forall current_epoch cap,
    cap_state_revoked cap = true \/ cap_state_epoch cap <> current_epoch ->
    ~ address_space_cap_use_allowed current_epoch cap.
Proof.
  intros current_epoch cap Hbad.
  unfold address_space_cap_use_allowed.
  exact (mva9_page_capability_rejects_revoked_or_stale current_epoch cap Hbad).
Qed.

Theorem mva9_derivation_depth_is_bounded :
  forall parent child link,
    derivation_connects_parent_child parent child link ->
    derivation_depth link <= max_derivation_depth.
Proof.
  intros parent child link Hconnects.
  unfold derivation_connects_parent_child, bounded_derivation_link in Hconnects.
  destruct Hconnects as [_Hparent [_Hchild Hbounded]].
  exact Hbounded.
Qed.
