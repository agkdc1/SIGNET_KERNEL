From Coq Require Import ZArith.
From Coq Require Import List.
From Coq Require Import Bool.
From Coq Require Import Lia.

Import ListNotations.
Open Scope Z_scope.

Module EpochSafety.

Definition capability_id := nat.

Definition max_epoch : Z := (2 ^ 64) - 1.

Definition epoch_in_range (e : Z) : Prop :=
  0 <= e <= max_epoch.

Record capability := {
  issued_epoch : Z;
  revoked_at_epoch : option Z;
}.

Inductive halt_reason :=
| GlobalEpochOverflow : Z -> halt_reason.

Record kernel_state := {
  current_epoch : Z;
  halted_reason : option halt_reason;
  capability_table : list (capability_id * capability);
}.

Fixpoint lookup_capability (id : capability_id) (table : list (capability_id * capability))
  : option capability :=
  match table with
  | [] => None
  | (candidate_id, cap) :: rest =>
      if Nat.eqb id candidate_id then Some cap else lookup_capability id rest
  end.

Fixpoint insert_capability
  (id : capability_id)
  (cap : capability)
  (table : list (capability_id * capability))
  : list (capability_id * capability) :=
  match table with
  | [] => [(id, cap)]
  | (candidate_id, current) :: rest =>
      if Nat.eqb id candidate_id
      then (id, cap) :: rest
      else (candidate_id, current) :: insert_capability id cap rest
  end.

Definition checked_increment (epoch : Z) : option Z :=
  if Z.geb epoch max_epoch then None else Some (epoch + 1).

Inductive validation_result :=
| ValidationOk : capability -> validation_result
| ValidationKernelHalted : halt_reason -> validation_result
| ValidationUnknown : validation_result
| ValidationRevoked : Z -> validation_result
| ValidationExpired : Z -> Z -> validation_result.

Inductive step_result :=
| StepAdvanced : kernel_state -> step_result
| StepRejected : halt_reason -> step_result.

Definition issue_capability (st : kernel_state) (id : capability_id) : step_result :=
  match halted_reason st with
  | Some reason => StepRejected reason
  | None =>
      let cap := {| issued_epoch := current_epoch st; revoked_at_epoch := None |} in
      StepAdvanced
        {|
          current_epoch := current_epoch st;
          halted_reason := None;
          capability_table := insert_capability id cap (capability_table st);
        |}
  end.

Definition revoke_capability (st : kernel_state) (id : capability_id) : step_result :=
  match halted_reason st with
  | Some reason => StepRejected reason
  | None =>
      match lookup_capability id (capability_table st) with
      | None => StepAdvanced st
      | Some cap =>
          let revoked :=
            {|
              issued_epoch := issued_epoch cap;
              revoked_at_epoch := Some (current_epoch st);
            |}
          in
          StepAdvanced
            {|
              current_epoch := current_epoch st;
              halted_reason := None;
              capability_table := insert_capability id revoked (capability_table st);
            |}
      end
  end.

Definition advance_epoch (st : kernel_state) : step_result :=
  match halted_reason st with
  | Some reason => StepRejected reason
  | None =>
      match checked_increment (current_epoch st) with
      | Some next_epoch =>
          StepAdvanced
            {|
              current_epoch := next_epoch;
              halted_reason := None;
              capability_table := capability_table st;
            |}
      | None =>
          StepAdvanced
            {|
              current_epoch := current_epoch st;
              halted_reason := Some (GlobalEpochOverflow (current_epoch st));
              capability_table := capability_table st;
            |}
      end
  end.

Definition validate_capability (st : kernel_state) (id : capability_id) : validation_result :=
  match halted_reason st with
  | Some reason => ValidationKernelHalted reason
  | None =>
      match lookup_capability id (capability_table st) with
      | None => ValidationUnknown
      | Some cap =>
          match revoked_at_epoch cap with
          | Some revoked_epoch => ValidationRevoked revoked_epoch
          | None =>
              if Z.eqb (issued_epoch cap) (current_epoch st)
              then ValidationOk cap
              else ValidationExpired (issued_epoch cap) (current_epoch st)
          end
      end
  end.

Definition validation_denied (st : kernel_state) (id : capability_id) : Prop :=
  forall cap, validate_capability st id <> ValidationOk cap.

Record state_wf (st : kernel_state) : Prop := {
  wf_current_epoch_range :
    epoch_in_range (current_epoch st);
  wf_halt_consistency :
    match halted_reason st with
    | Some (GlobalEpochOverflow observed_epoch) =>
        current_epoch st = max_epoch /\ observed_epoch = max_epoch
    | None => current_epoch st <= max_epoch
    end;
  wf_capability_epochs :
    forall id cap,
      lookup_capability id (capability_table st) = Some cap ->
      epoch_in_range (issued_epoch cap) /\
      issued_epoch cap <= current_epoch st /\
      match revoked_at_epoch cap with
      | Some revoked_epoch =>
          epoch_in_range revoked_epoch /\
          issued_epoch cap <= revoked_epoch /\
          revoked_epoch <= current_epoch st
      | None => True
      end;
}.

Lemma checked_increment_some_below_max :
  forall epoch,
    epoch_in_range epoch ->
    epoch < max_epoch ->
    checked_increment epoch = Some (epoch + 1).
Proof.
  intros epoch Hrange Hlt.
  unfold checked_increment.
  destruct (Z.geb epoch max_epoch) eqn:Hgeb.
  - apply Z.geb_le in Hgeb.
    lia.
  - reflexivity.
Qed.

Lemma checked_increment_none_at_max :
  forall epoch,
    epoch_in_range epoch ->
    checked_increment epoch = None ->
    epoch = max_epoch.
Proof.
  intros epoch Hrange Hchecked.
  unfold checked_increment in Hchecked.
  destruct (Z.geb epoch max_epoch) eqn:Hgeb.
  - apply Z.geb_le in Hgeb.
    destruct Hrange as [_ Hrange_max].
    lia.
  - discriminate Hchecked.
Qed.

Lemma validate_halted_blocks_all_access :
  forall st id reason,
    halted_reason st = Some reason ->
    validate_capability st id = ValidationKernelHalted reason.
Proof.
  intros st id reason Hhalt.
  unfold validate_capability.
  rewrite Hhalt.
  reflexivity.
Qed.

Lemma advance_epoch_overflow_is_fail_stop :
  forall st st',
    halted_reason st = None ->
    current_epoch st = max_epoch ->
    advance_epoch st = StepAdvanced st' ->
    current_epoch st' = max_epoch /\
    halted_reason st' = Some (GlobalEpochOverflow max_epoch).
Proof.
  intros st st' Hhalt Hmax Hadvance.
  unfold advance_epoch in Hadvance.
  rewrite Hhalt in Hadvance.
  rewrite Hmax in Hadvance.
  unfold checked_increment in Hadvance.
  replace (Z.geb max_epoch max_epoch) with true in Hadvance by reflexivity.
  inversion Hadvance; subst; clear Hadvance.
  simpl.
  split; reflexivity.
Qed.

Lemma previously_live_capability_expires_after_successful_advance :
  forall st st' id cap,
    state_wf st ->
    halted_reason st = None ->
    current_epoch st < max_epoch ->
    lookup_capability id (capability_table st) = Some cap ->
    revoked_at_epoch cap = None ->
    issued_epoch cap = current_epoch st ->
    advance_epoch st = StepAdvanced st' ->
    validate_capability st' id =
      ValidationExpired (issued_epoch cap) (current_epoch st').
Proof.
  intros st st' id cap Hwf Hhalt Hbelow Hlookup Hrevoked Hissued Hadvance.
  unfold advance_epoch in Hadvance.
  rewrite Hhalt in Hadvance.
  rewrite checked_increment_some_below_max in Hadvance.
  2: exact (wf_current_epoch_range _ Hwf).
  2: exact Hbelow.
  inversion Hadvance; subst; clear Hadvance.
  unfold validate_capability.
  simpl.
  rewrite Hlookup.
  rewrite Hrevoked.
  rewrite Hissued.
  remember (Z.eqb (current_epoch st) (current_epoch st + 1)) as same_epoch.
  destruct same_epoch.
  - symmetry in Heqsame_epoch.
    apply Z.eqb_eq in Heqsame_epoch.
    lia.
  - reflexivity.
Qed.

Lemma overflow_halt_permanently_blocks_capability_validation :
  forall st st' id,
    halted_reason st = None ->
    current_epoch st = max_epoch ->
    advance_epoch st = StepAdvanced st' ->
    validation_denied st' id.
Proof.
  unfold validation_denied.
  intros st st' id Hhalt Hmax Hadvance cap.
  pose proof (advance_epoch_overflow_is_fail_stop st st' Hhalt Hmax Hadvance)
    as [_ Hhalted].
  rewrite (validate_halted_blocks_all_access st' id (GlobalEpochOverflow max_epoch) Hhalted).
  discriminate.
Qed.

End EpochSafety.
