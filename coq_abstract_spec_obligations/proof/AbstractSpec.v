From Stdlib Require Import Bool.
From Stdlib Require Import List.
From Stdlib Require Import PeanoNat.

Import ListNotations.

Definition thread_id := nat.
Definition endpoint_id := nat.
Definition frame_id := nat.
Definition asid := nat.
Definition vaddr := nat.
Definition epoch := nat.
Definition hart_id := nat.

Inductive access_kind :=
| AccessRead
| AccessWrite
| AccessMap
| AccessSend
| AccessReceive.

Inductive kernel_object :=
| ObjectEndpoint : endpoint_id -> kernel_object
| ObjectFrame : frame_id -> kernel_object
| ObjectAddressSpace : asid -> kernel_object.

Record capability_rights := {
  right_read : bool;
  right_write : bool;
  right_grant : bool
}.

Record capability := {
  cap_subject : thread_id;
  cap_object : kernel_object;
  cap_rights : capability_rights;
  cap_issued_epoch : epoch;
  cap_revoked : bool
}.

Record address_mapping := {
  mapping_asid : asid;
  mapping_vaddr : vaddr;
  mapping_frame : frame_id;
  mapping_writable : bool
}.

Record endpoint_state := {
  endpoint_name : endpoint_id;
  waiting_receiver : option thread_id
}.

Inductive thread_state :=
| ThreadRunning
| ThreadReady
| ThreadBlockedSend
| ThreadBlockedReceive.

Record thread_view := {
  view_thread : thread_id;
  view_state : thread_state;
  view_endpoint_slot : option capability;
  view_message_registers : list nat;
  view_budget : nat
}.

Record kgl_state := {
  kgl_owner : option hart_id;
  kgl_serving_ticket : nat
}.

Record abstract_state := {
  state_epoch : epoch;
  state_halted : bool;
  state_caps : list capability;
  state_mappings : list address_mapping;
  state_endpoints : list endpoint_state;
  state_kgl : kgl_state
}.

Definition object_eqb (a b : kernel_object) : bool :=
  match a, b with
  | ObjectEndpoint x, ObjectEndpoint y => Nat.eqb x y
  | ObjectFrame x, ObjectFrame y => Nat.eqb x y
  | ObjectAddressSpace x, ObjectAddressSpace y => Nat.eqb x y
  | _, _ => false
  end.

Definition rights_allow (rights : capability_rights) (access : access_kind) : bool :=
  match access with
  | AccessRead => right_read rights
  | AccessWrite => right_write rights
  | AccessMap => right_write rights && right_grant rights
  | AccessSend => right_write rights
  | AccessReceive => right_read rights
  end.

Definition capability_live (st : abstract_state) (cap : capability) : bool :=
  negb (cap_revoked cap) && Nat.eqb (cap_issued_epoch cap) (state_epoch st).

Definition capability_authorizes
  (st : abstract_state)
  (actor : thread_id)
  (object : kernel_object)
  (access : access_kind)
  (cap : capability) : Prop :=
  cap_subject cap = actor /\
  cap_object cap = object /\
  capability_live st cap = true /\
  rights_allow (cap_rights cap) access = true.

Definition authorized
  (st : abstract_state)
  (actor : thread_id)
  (object : kernel_object)
  (access : access_kind) : Prop :=
  exists cap,
    In cap (state_caps st) /\
    capability_authorizes st actor object access cap.

Definition may_access
  (st : abstract_state)
  (actor : thread_id)
  (object : kernel_object)
  (access : access_kind) : Prop :=
  state_halted st = false /\ authorized st actor object access.

Definition mapping_matches
  (m : address_mapping)
  (space : asid)
  (address : vaddr) : Prop :=
  mapping_asid m = space /\ mapping_vaddr m = address.

Definition resolves_to
  (st : abstract_state)
  (space : asid)
  (address : vaddr)
  (frame : frame_id) : Prop :=
  exists m,
    In m (state_mappings st) /\
    mapping_matches m space address /\
    mapping_frame m = frame.

Definition holds_kgl (st : abstract_state) (hart : hart_id) (ticket : nat) : Prop :=
  kgl_owner (state_kgl st) = Some hart /\
  kgl_serving_ticket (state_kgl st) = ticket.

Definition abstract_invariant (st : abstract_state) : Prop :=
  forall actor object access,
    may_access st actor object access ->
    authorized st actor object access.
