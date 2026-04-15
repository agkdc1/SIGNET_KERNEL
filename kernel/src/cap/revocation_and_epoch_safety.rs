#![forbid(unsafe_code)]

use crate::ipc::invocation_slowpath::{
    CapabilityAddress, CapabilitySlotRecord, CapabilitySpace, SlowpathError,
};
use crate::microkernel_contracts::{
    parse_capability_id, CapabilityDerivationLink, CapabilityId, CapabilityRevocationRecord,
    CapabilityValidationError, EpochAdvanceOutcome, KernelCapability, KernelHaltReason,
    KernelMutationError, KernelObjectKind, KernelRuntimeAlert, RevocationCompletionOutcome,
    RevocationEpochSnapshot, RevocationOrderingState, SlowpathCapabilityCheck,
    SlowpathCapabilityContext, SlowpathCapabilityError, SlowpathCapabilityOperation,
};
use heapless::Vec;

pub const MAX_CAPABILITIES: usize = 64;
pub const MAX_CAPABILITY_DERIVATION_DEPTH: u8 = 4;
pub const GLOBAL_EPOCH_SATURATION_WARNING_WINDOW: u64 = 1_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlowpathCapabilityResolution<'a> {
    pub slot: &'a CapabilitySlotRecord,
    pub check: SlowpathCapabilityCheck,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlowpathCapabilityResolutionError {
    Slowpath(SlowpathError),
    Validation(SlowpathCapabilityError),
}

impl From<SlowpathError> for SlowpathCapabilityResolutionError {
    fn from(value: SlowpathError) -> Self {
        Self::Slowpath(value)
    }
}

impl From<SlowpathCapabilityError> for SlowpathCapabilityResolutionError {
    fn from(value: SlowpathCapabilityError) -> Self {
        Self::Validation(value)
    }
}

fn map_validation_to_mutation(error: CapabilityValidationError) -> KernelMutationError {
    match error {
        CapabilityValidationError::KernelHalted(reason) => {
            KernelMutationError::KernelHalted(reason)
        }
        CapabilityValidationError::UnknownCapability { capability_id }
        | CapabilityValidationError::CapabilityRevoked {
            capability_id,
            revoked_at_epoch: _,
        }
        | CapabilityValidationError::CapabilityExpired {
            capability_id,
            capability_epoch: _,
            current_epoch: _,
        } => KernelMutationError::UnknownCapability { capability_id },
        CapabilityValidationError::CapabilityIdInvalid(error) => {
            KernelMutationError::CapabilityIdInvalid(error)
        }
    }
}

#[derive(Debug, Clone)]
pub struct RevocationEpochKernel<const CAPACITY: usize = MAX_CAPABILITIES> {
    current_epoch: u64,
    halted: Option<KernelHaltReason>,
    revocation_ordering: RevocationOrderingState,
    capabilities: Vec<KernelCapability, CAPACITY>,
    revocation_log: Vec<CapabilityRevocationRecord, CAPACITY>,
    derivation_links: Vec<CapabilityDerivationLink, CAPACITY>,
}

impl<const CAPACITY: usize> Default for RevocationEpochKernel<CAPACITY> {
    fn default() -> Self {
        Self {
            current_epoch: 0,
            halted: None,
            revocation_ordering: RevocationOrderingState::Idle,
            capabilities: Vec::new(),
            revocation_log: Vec::new(),
            derivation_links: Vec::new(),
        }
    }
}

impl<const CAPACITY: usize> RevocationEpochKernel<CAPACITY> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn new_at_epoch(epoch: u64) -> Self {
        Self {
            current_epoch: epoch,
            halted: None,
            revocation_ordering: RevocationOrderingState::Idle,
            capabilities: Vec::new(),
            revocation_log: Vec::new(),
            derivation_links: Vec::new(),
        }
    }

    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    #[must_use]
    pub fn halt_reason(&self) -> Option<&KernelHaltReason> {
        self.halted.as_ref()
    }

    #[must_use]
    pub fn revocation_ordering(&self) -> RevocationOrderingState {
        self.revocation_ordering
    }

    #[must_use]
    pub fn revocation_log(&self) -> &[CapabilityRevocationRecord] {
        self.revocation_log.as_slice()
    }

    #[must_use]
    pub fn derivation_links(&self) -> &[CapabilityDerivationLink] {
        self.derivation_links.as_slice()
    }

    #[must_use]
    pub fn revocation_epoch_snapshot(&self) -> RevocationEpochSnapshot {
        RevocationEpochSnapshot {
            current_epoch: self.current_epoch,
            revocation_ordering: self.revocation_ordering,
        }
    }

    pub fn issue_capability(
        &mut self,
        capability_id: &str,
    ) -> Result<KernelCapability, KernelMutationError> {
        self.ensure_mutations_allowed_and_idle()?;

        let capability_id =
            parse_capability_id(capability_id).map_err(KernelMutationError::CapabilityIdInvalid)?;
        if self.find_capability(&capability_id).is_some() {
            return Err(KernelMutationError::CapabilityAlreadyExists { capability_id });
        }

        let capability = KernelCapability {
            id: capability_id,
            issued_epoch: self.current_epoch,
            revoked_at_epoch: None,
        };
        self.capabilities
            .push(capability.clone())
            .map_err(|_| KernelMutationError::CapacityExceeded { capacity: CAPACITY })?;
        Ok(capability)
    }

    pub fn validate_capability(
        &self,
        capability_id: &str,
    ) -> Result<&KernelCapability, CapabilityValidationError> {
        self.ensure_runtime_allowed()?;

        let capability_id = parse_capability_id(capability_id)
            .map_err(CapabilityValidationError::CapabilityIdInvalid)?;
        self.validate_capability_id(&capability_id)
    }

    pub fn derive_capability(
        &mut self,
        parent_capability_id: &str,
        child_capability_id: &str,
    ) -> Result<KernelCapability, KernelMutationError> {
        self.ensure_mutations_allowed_and_idle()?;

        let parent_capability_id = parse_capability_id(parent_capability_id)
            .map_err(KernelMutationError::CapabilityIdInvalid)?;
        let child_capability_id = parse_capability_id(child_capability_id)
            .map_err(KernelMutationError::CapabilityIdInvalid)?;
        if parent_capability_id == child_capability_id {
            return Err(KernelMutationError::DerivationCycle {
                capability_id: parent_capability_id,
            });
        }
        if self.find_capability(&child_capability_id).is_some() {
            return Err(KernelMutationError::CapabilityAlreadyExists {
                capability_id: child_capability_id,
            });
        }
        self.validate_capability_id(&parent_capability_id)
            .map_err(map_validation_to_mutation)?;

        let depth = self.child_derivation_depth(&parent_capability_id)?;
        if self.derivation_links.iter().any(|link| {
            link.parent_capability_id == parent_capability_id
                && link.child_capability_id == child_capability_id
        }) {
            return Err(KernelMutationError::DuplicateDerivation {
                parent_capability_id,
                child_capability_id,
            });
        }

        let capability = KernelCapability {
            id: child_capability_id.clone(),
            issued_epoch: self.current_epoch,
            revoked_at_epoch: None,
        };
        self.capabilities
            .push(capability.clone())
            .map_err(|_| KernelMutationError::CapacityExceeded { capacity: CAPACITY })?;
        self.derivation_links
            .push(CapabilityDerivationLink {
                parent_capability_id,
                child_capability_id,
                depth,
            })
            .map_err(|_| KernelMutationError::CapacityExceeded { capacity: CAPACITY })?;
        Ok(capability)
    }

    pub fn validate_revocation_hook(
        &self,
        capability_id: &str,
    ) -> Result<SlowpathCapabilityCheck, SlowpathCapabilityError> {
        let capability_id = parse_capability_id(capability_id).map_err(|error| {
            SlowpathCapabilityError::Validation(CapabilityValidationError::CapabilityIdInvalid(
                error,
            ))
        })?;
        self.validate_slowpath_capability(SlowpathCapabilityContext {
            capability_id,
            operation: SlowpathCapabilityOperation::Revoke,
        })
    }

    pub fn validate_slowpath_capability(
        &self,
        context: SlowpathCapabilityContext,
    ) -> Result<SlowpathCapabilityCheck, SlowpathCapabilityError> {
        self.validate_capability_id(&context.capability_id)
            .map_err(SlowpathCapabilityError::Validation)?;

        Ok(SlowpathCapabilityCheck {
            capability_id: context.capability_id,
            operation: context.operation,
            observed_epoch: self.current_epoch,
            observed_revocation_ordering: self.revocation_ordering,
        })
    }

    pub fn revoke_capability(
        &mut self,
        capability_id: &str,
    ) -> Result<CapabilityRevocationRecord, KernelMutationError> {
        self.ensure_mutations_allowed_and_idle()?;

        let capability_id =
            parse_capability_id(capability_id).map_err(KernelMutationError::CapabilityIdInvalid)?;
        let record = self.revoke_capability_id(&capability_id)?;
        self.propagate_revocation_from(&capability_id)?;
        Ok(record)
    }

    /// Advances the global capability epoch.
    ///
    /// Callers that use epoch rotation to invalidate memory-backed capabilities
    /// must pair this transition with the appropriate hardware ordering and
    /// translation-cache invalidation step, for example via the shared RISC-V
    /// HAL `fence` and `sfence_vma_*` hooks.
    pub fn advance_epoch(&mut self) -> Result<EpochAdvanceOutcome, KernelMutationError> {
        self.ensure_mutations_allowed_and_idle()?;

        let previous_epoch = self.current_epoch;
        match previous_epoch.checked_add(1) {
            Some(current_epoch) => {
                self.current_epoch = current_epoch;
                let pending_retirements =
                    self.count_capabilities_issued_before_epoch(self.current_epoch)?;
                self.revocation_ordering = if pending_retirements == 0 {
                    RevocationOrderingState::Idle
                } else {
                    RevocationOrderingState::EpochAdvanced {
                        previous_epoch,
                        current_epoch,
                        pending_retirements,
                    }
                };

                let alert = if current_epoch >= u64::MAX - GLOBAL_EPOCH_SATURATION_WARNING_WINDOW {
                    Some(KernelRuntimeAlert::GlobalEpochNearOverflow {
                        observed_epoch: current_epoch,
                        remaining_advances: u64::MAX - current_epoch,
                    })
                } else {
                    None
                };

                Ok(EpochAdvanceOutcome {
                    previous_epoch,
                    current_epoch,
                    did_advance: true,
                    alert,
                    halt_reason: None,
                })
            }
            None => {
                let halt_reason = KernelHaltReason::GlobalEpochOverflow {
                    observed_epoch: previous_epoch,
                };
                self.halted = Some(halt_reason);
                self.revocation_ordering = RevocationOrderingState::Idle;

                Ok(EpochAdvanceOutcome {
                    previous_epoch,
                    current_epoch: previous_epoch,
                    did_advance: false,
                    alert: None,
                    halt_reason: Some(halt_reason),
                })
            }
        }
    }

    pub fn complete_revocation_ordering(
        &mut self,
    ) -> Result<RevocationCompletionOutcome, KernelMutationError> {
        self.ensure_mutations_allowed()?;

        let ordering = self.revocation_ordering;
        match ordering {
            RevocationOrderingState::Idle => Ok(RevocationCompletionOutcome {
                previous_epoch: self.current_epoch,
                current_epoch: self.current_epoch,
                retired_capability_count: 0,
                retired_revocation_log_entries: 0,
            }),
            RevocationOrderingState::EpochAdvanced {
                previous_epoch,
                current_epoch,
                pending_retirements,
            } => {
                let retired_revocation_log_entries =
                    self.retain_revocation_log_for_epoch(current_epoch)?;
                self.retain_capabilities_for_epoch(current_epoch)?;
                self.revocation_ordering = RevocationOrderingState::Idle;

                Ok(RevocationCompletionOutcome {
                    previous_epoch,
                    current_epoch,
                    retired_capability_count: pending_retirements,
                    retired_revocation_log_entries,
                })
            }
        }
    }

    pub fn resolve_slowpath_capability<'a, const MAX_SLOTS: usize>(
        &self,
        cspace: &'a CapabilitySpace<MAX_SLOTS>,
        address: &CapabilityAddress,
        required_kind: KernelObjectKind,
        required_rights: crate::microkernel_contracts::CapabilityRights,
        operation: SlowpathCapabilityOperation,
    ) -> Result<SlowpathCapabilityResolution<'a>, SlowpathCapabilityResolutionError> {
        let slot = cspace.resolve(address, required_kind, required_rights)?;
        let check = self.validate_slowpath_capability(SlowpathCapabilityContext {
            capability_id: slot.capability_id.clone(),
            operation,
        })?;

        Ok(SlowpathCapabilityResolution { slot, check })
    }

    fn validate_capability_id(
        &self,
        capability_id: &CapabilityId,
    ) -> Result<&KernelCapability, CapabilityValidationError> {
        self.ensure_runtime_allowed()?;

        let capability = self.find_capability(capability_id).ok_or_else(|| {
            CapabilityValidationError::UnknownCapability {
                capability_id: capability_id.clone(),
            }
        })?;

        if let Some(revoked_at_epoch) = capability.revoked_at_epoch {
            return Err(CapabilityValidationError::CapabilityRevoked {
                capability_id: capability_id.clone(),
                revoked_at_epoch,
            });
        }

        if capability.issued_epoch != self.current_epoch {
            return Err(CapabilityValidationError::CapabilityExpired {
                capability_id: capability_id.clone(),
                capability_epoch: capability.issued_epoch,
                current_epoch: self.current_epoch,
            });
        }

        Ok(capability)
    }

    fn find_capability(&self, capability_id: &CapabilityId) -> Option<&KernelCapability> {
        self.capabilities
            .iter()
            .find(|capability| capability.id == *capability_id)
    }

    fn find_capability_mut(
        &mut self,
        capability_id: &CapabilityId,
    ) -> Option<&mut KernelCapability> {
        self.capabilities
            .iter_mut()
            .find(|capability| capability.id == *capability_id)
    }

    fn child_derivation_depth(
        &self,
        parent_capability_id: &CapabilityId,
    ) -> Result<u8, KernelMutationError> {
        let parent_depth = self
            .derivation_links
            .iter()
            .filter(|link| link.child_capability_id == *parent_capability_id)
            .map(|link| link.depth)
            .max()
            .unwrap_or(0);
        if parent_depth >= MAX_CAPABILITY_DERIVATION_DEPTH {
            return Err(KernelMutationError::DerivationDepthExceeded {
                parent_capability_id: parent_capability_id.clone(),
                requested_depth: MAX_CAPABILITY_DERIVATION_DEPTH + 1,
                max_depth: MAX_CAPABILITY_DERIVATION_DEPTH,
            });
        }
        let requested_depth = parent_depth + 1;
        Ok(requested_depth)
    }

    fn revoke_capability_id(
        &mut self,
        capability_id: &CapabilityId,
    ) -> Result<CapabilityRevocationRecord, KernelMutationError> {
        let current_epoch = self.current_epoch;
        let capability = self.find_capability_mut(capability_id).ok_or_else(|| {
            KernelMutationError::UnknownCapability {
                capability_id: capability_id.clone(),
            }
        })?;

        if let Some(revoked_at_epoch) = capability.revoked_at_epoch {
            return Ok(CapabilityRevocationRecord {
                capability_id: capability_id.clone(),
                revoked_at_epoch,
            });
        }

        capability.revoked_at_epoch = Some(current_epoch);
        let record = CapabilityRevocationRecord {
            capability_id: capability_id.clone(),
            revoked_at_epoch: current_epoch,
        };
        self.revocation_log
            .push(record.clone())
            .map_err(|_| KernelMutationError::CapacityExceeded { capacity: CAPACITY })?;
        Ok(record)
    }

    fn propagate_revocation_from(
        &mut self,
        root_capability_id: &CapabilityId,
    ) -> Result<(), KernelMutationError> {
        for _ in 0..MAX_CAPABILITY_DERIVATION_DEPTH {
            let mut progressed = false;
            let links = self.derivation_links.clone();
            for link in links.iter() {
                let parent_revoked = self
                    .find_capability(&link.parent_capability_id)
                    .and_then(|capability| capability.revoked_at_epoch)
                    .is_some();
                let child_live = self
                    .find_capability(&link.child_capability_id)
                    .map(|capability| capability.revoked_at_epoch.is_none())
                    .unwrap_or(false);
                if parent_revoked && child_live {
                    self.revoke_capability_id(&link.child_capability_id)?;
                    progressed = true;
                }
            }
            if !progressed {
                return Ok(());
            }
        }

        if self
            .derivation_links
            .iter()
            .any(|link| link.parent_capability_id == *root_capability_id)
        {
            Ok(())
        } else {
            Ok(())
        }
    }

    fn ensure_mutations_allowed(&self) -> Result<(), KernelMutationError> {
        if let Some(reason) = self.halted {
            return Err(KernelMutationError::KernelHalted(reason));
        }

        Ok(())
    }

    fn ensure_mutations_allowed_and_idle(&self) -> Result<(), KernelMutationError> {
        self.ensure_mutations_allowed()?;
        if !self.revocation_ordering.is_idle() {
            return Err(KernelMutationError::RevocationOrderingInProgress(
                self.revocation_ordering,
            ));
        }

        Ok(())
    }

    fn ensure_runtime_allowed(&self) -> Result<(), CapabilityValidationError> {
        if let Some(reason) = self.halted {
            return Err(CapabilityValidationError::KernelHalted(reason));
        }

        Ok(())
    }

    fn count_capabilities_issued_before_epoch(
        &self,
        epoch: u64,
    ) -> Result<u16, KernelMutationError> {
        let mut count = 0u16;
        for capability in self.capabilities.iter() {
            if capability.issued_epoch < epoch {
                count = count
                    .checked_add(1)
                    .ok_or(KernelMutationError::CapacityExceeded { capacity: CAPACITY })?;
            }
        }

        Ok(count)
    }

    fn retain_capabilities_for_epoch(&mut self, epoch: u64) -> Result<(), KernelMutationError> {
        let mut retained = Vec::<KernelCapability, CAPACITY>::new();
        for capability in self.capabilities.iter() {
            if capability.issued_epoch == epoch {
                retained
                    .push(capability.clone())
                    .map_err(|_| KernelMutationError::CapacityExceeded { capacity: CAPACITY })?;
            }
        }
        self.capabilities = retained;
        Ok(())
    }

    fn retain_revocation_log_for_epoch(&mut self, epoch: u64) -> Result<u16, KernelMutationError> {
        let mut retained = Vec::<CapabilityRevocationRecord, CAPACITY>::new();
        let mut retired = 0u16;

        for record in self.revocation_log.iter() {
            if record.revoked_at_epoch == epoch {
                retained
                    .push(record.clone())
                    .map_err(|_| KernelMutationError::CapacityExceeded { capacity: CAPACITY })?;
            } else {
                retired = retired
                    .checked_add(1)
                    .ok_or(KernelMutationError::CapacityExceeded { capacity: CAPACITY })?;
            }
        }

        self.revocation_log = retained;
        Ok(retired)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        RevocationEpochKernel, SlowpathCapabilityResolutionError,
        GLOBAL_EPOCH_SATURATION_WARNING_WINDOW,
    };
    use crate::ipc::invocation_slowpath::{
        CapabilityAddress, CapabilitySlotRecord, CapabilitySpace,
    };
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, CapabilityRevocationRecord, CapabilityRights,
        CapabilityValidationError, KernelHaltReason, KernelMutationError, KernelObjectKind,
        KernelRuntimeAlert, RevocationOrderingState, SlowpathCapabilityCheck,
        SlowpathCapabilityContext, SlowpathCapabilityError, SlowpathCapabilityOperation,
    };

    #[test]
    fn slowpath_resolution_accepts_live_capability_in_current_epoch() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new();
        let issued = match kernel.issue_capability("ep-send") {
            Ok(issued) => issued,
            Err(error) => panic!("capability should issue: {error:?}"),
        };
        let cspace = build_cspace(
            &issued.id,
            KernelObjectKind::Endpoint,
            CapabilityRights::read_write(),
        );
        let address = match CapabilityAddress::new(&[1]) {
            Ok(address) => address,
            Err(error) => panic!("capability address should build: {error:?}"),
        };

        let resolved = match kernel.resolve_slowpath_capability(
            &cspace,
            &address,
            KernelObjectKind::Endpoint,
            CapabilityRights::read_write(),
            SlowpathCapabilityOperation::InvokeSend,
        ) {
            Ok(resolved) => resolved,
            Err(error) => panic!("live capability should resolve: {error:?}"),
        };

        assert_eq!(resolved.slot.capability_id, issued.id);
        assert_eq!(
            resolved.check,
            SlowpathCapabilityCheck {
                capability_id: capability_id("ep-send"),
                operation: SlowpathCapabilityOperation::InvokeSend,
                observed_epoch: 0,
                observed_revocation_ordering: RevocationOrderingState::Idle,
            }
        );
    }

    #[test]
    fn epoch_advancement_expires_slowpath_capabilities() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new();
        let issued = match kernel.issue_capability("ep-recv") {
            Ok(issued) => issued,
            Err(error) => panic!("capability should issue: {error:?}"),
        };
        let cspace = build_cspace(
            &issued.id,
            KernelObjectKind::Endpoint,
            CapabilityRights::read_only(),
        );
        let address = match CapabilityAddress::new(&[1]) {
            Ok(address) => address,
            Err(error) => panic!("capability address should build: {error:?}"),
        };

        match kernel.advance_epoch() {
            Ok(_) => {}
            Err(error) => panic!("epoch should advance: {error:?}"),
        }
        assert_eq!(
            kernel.revocation_ordering(),
            RevocationOrderingState::EpochAdvanced {
                previous_epoch: 0,
                current_epoch: 1,
                pending_retirements: 1,
            }
        );

        let error = match kernel.resolve_slowpath_capability(
            &cspace,
            &address,
            KernelObjectKind::Endpoint,
            CapabilityRights::read_only(),
            SlowpathCapabilityOperation::InvokeReceive,
        ) {
            Ok(_) => panic!("stale capability must not resolve"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            SlowpathCapabilityResolutionError::Validation(SlowpathCapabilityError::Validation(
                CapabilityValidationError::CapabilityExpired {
                    capability_id: capability_id("ep-recv"),
                    capability_epoch: 0,
                    current_epoch: 1,
                }
            ))
        );
    }

    #[test]
    fn revocation_hook_and_log_reject_revoked_capabilities() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new_at_epoch(7);
        match kernel.issue_capability("retype-target") {
            Ok(_) => {}
            Err(error) => panic!("capability should issue: {error:?}"),
        }

        let hook = match kernel.validate_revocation_hook("retype-target") {
            Ok(hook) => hook,
            Err(error) => panic!("revocation hook should validate live capability: {error:?}"),
        };
        assert_eq!(
            hook,
            SlowpathCapabilityCheck {
                capability_id: capability_id("retype-target"),
                operation: SlowpathCapabilityOperation::Revoke,
                observed_epoch: 7,
                observed_revocation_ordering: RevocationOrderingState::Idle,
            }
        );

        let record = match kernel.revoke_capability("retype-target") {
            Ok(record) => record,
            Err(error) => panic!("revocation should succeed: {error:?}"),
        };
        assert_eq!(
            record,
            CapabilityRevocationRecord {
                capability_id: capability_id("retype-target"),
                revoked_at_epoch: 7,
            }
        );
        assert_eq!(kernel.revocation_log(), core::slice::from_ref(&record));

        let second = match kernel.revoke_capability("retype-target") {
            Ok(record) => record,
            Err(error) => panic!("duplicate revocation should be idempotent: {error:?}"),
        };
        assert_eq!(second, record);
        assert_eq!(kernel.revocation_log(), core::slice::from_ref(&record));

        let error = match kernel.validate_slowpath_capability(SlowpathCapabilityContext {
            capability_id: capability_id("retype-target"),
            operation: SlowpathCapabilityOperation::Delete,
        }) {
            Ok(_) => panic!("revoked capability must fail validation"),
            Err(error) => error,
        };
        assert_eq!(
            error,
            SlowpathCapabilityError::Validation(CapabilityValidationError::CapabilityRevoked {
                capability_id: capability_id("retype-target"),
                revoked_at_epoch: 7,
            })
        );
    }

    #[test]
    fn mva9_parent_revocation_invalidates_bounded_child() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new_at_epoch(9);
        assert!(kernel.issue_capability("parent-cap").is_ok());
        let child = match kernel.derive_capability("parent-cap", "child-cap") {
            Ok(child) => child,
            Err(error) => panic!("child derivation should succeed: {error:?}"),
        };
        assert_eq!(child.id, capability_id("child-cap"));
        assert_eq!(kernel.derivation_links().len(), 1);

        let record = match kernel.revoke_capability("parent-cap") {
            Ok(record) => record,
            Err(error) => panic!("parent revocation should propagate: {error:?}"),
        };

        assert_eq!(
            record,
            CapabilityRevocationRecord {
                capability_id: capability_id("parent-cap"),
                revoked_at_epoch: 9,
            }
        );
        assert_eq!(kernel.revocation_log().len(), 2);
        assert_eq!(
            kernel.validate_capability("child-cap"),
            Err(CapabilityValidationError::CapabilityRevoked {
                capability_id: capability_id("child-cap"),
                revoked_at_epoch: 9,
            })
        );
    }

    #[test]
    fn mva9_double_revocation_is_idempotent_and_keeps_child_revoked() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new_at_epoch(3);
        assert!(kernel.issue_capability("parent-cap").is_ok());
        assert!(kernel.derive_capability("parent-cap", "child-cap").is_ok());

        let first = kernel.revoke_capability("parent-cap").unwrap();
        let log_len = kernel.revocation_log().len();
        let second = kernel.revoke_capability("parent-cap").unwrap();

        assert_eq!(first, second);
        assert_eq!(kernel.revocation_log().len(), log_len);
        assert!(matches!(
            kernel.validate_capability("child-cap"),
            Err(CapabilityValidationError::CapabilityRevoked { .. })
        ));
    }

    #[test]
    fn mva9_derivation_depth_bound_prevents_unbounded_traversal() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new();
        assert!(kernel.issue_capability("cap-0").is_ok());
        assert!(kernel.derive_capability("cap-0", "cap-1").is_ok());
        assert!(kernel.derive_capability("cap-1", "cap-2").is_ok());
        assert!(kernel.derive_capability("cap-2", "cap-3").is_ok());
        assert!(kernel.derive_capability("cap-3", "cap-4").is_ok());

        assert_eq!(
            kernel.derive_capability("cap-4", "cap-5"),
            Err(KernelMutationError::DerivationDepthExceeded {
                parent_capability_id: capability_id("cap-4"),
                requested_depth: super::MAX_CAPABILITY_DERIVATION_DEPTH + 1,
                max_depth: super::MAX_CAPABILITY_DERIVATION_DEPTH,
            })
        );
    }

    #[test]
    fn epoch_advancement_prunes_stale_revocation_log_entries() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new_at_epoch(7);
        match kernel.issue_capability("revoke-then-prune") {
            Ok(_) => {}
            Err(error) => panic!("capability should issue: {error:?}"),
        }

        let record = match kernel.revoke_capability("revoke-then-prune") {
            Ok(record) => record,
            Err(error) => panic!("revocation should succeed: {error:?}"),
        };
        assert_eq!(kernel.revocation_log(), core::slice::from_ref(&record));

        match kernel.advance_epoch() {
            Ok(_) => {}
            Err(error) => panic!("epoch should advance: {error:?}"),
        }

        assert_eq!(kernel.revocation_log(), core::slice::from_ref(&record));
        let error = match kernel.validate_capability("revoke-then-prune") {
            Ok(_) => panic!("revoked capability must remain invalid after pruning"),
            Err(error) => error,
        };
        assert_eq!(
            error,
            CapabilityValidationError::CapabilityRevoked {
                capability_id: capability_id("revoke-then-prune"),
                revoked_at_epoch: 7,
            }
        );

        let completion = match kernel.complete_revocation_ordering() {
            Ok(outcome) => outcome,
            Err(error) => panic!("revocation ordering should complete: {error:?}"),
        };
        assert_eq!(completion.previous_epoch, 7);
        assert_eq!(completion.current_epoch, 8);
        assert_eq!(completion.retired_capability_count, 1);
        assert_eq!(completion.retired_revocation_log_entries, 1);
        assert!(kernel.revocation_log().is_empty());
        assert_eq!(kernel.revocation_ordering(), RevocationOrderingState::Idle);

        let error = match kernel.validate_capability("revoke-then-prune") {
            Ok(_) => panic!("retired capability must not reappear after completion"),
            Err(error) => error,
        };
        assert_eq!(
            error,
            CapabilityValidationError::UnknownCapability {
                capability_id: capability_id("revoke-then-prune"),
            }
        );
    }

    #[test]
    fn epoch_overflow_halts_runtime_before_any_wrap_can_revalidate_capabilities() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new_at_epoch(u64::MAX - 1);
        let issued = match kernel.issue_capability("terminal-cap") {
            Ok(issued) => issued,
            Err(error) => panic!("capability should issue before terminal advance: {error:?}"),
        };
        let cspace = build_cspace(
            &issued.id,
            KernelObjectKind::Endpoint,
            CapabilityRights::read_write(),
        );
        let address = match CapabilityAddress::new(&[1]) {
            Ok(address) => address,
            Err(error) => panic!("capability address should build: {error:?}"),
        };

        let outcome = match kernel.advance_epoch() {
            Ok(outcome) => outcome,
            Err(error) => panic!("terminal advance should succeed once: {error:?}"),
        };
        assert_eq!(outcome.previous_epoch, u64::MAX - 1);
        assert_eq!(outcome.current_epoch, u64::MAX);
        assert!(outcome.did_advance);
        assert_eq!(outcome.halt_reason, None);
        assert_eq!(
            kernel.revocation_ordering(),
            RevocationOrderingState::EpochAdvanced {
                previous_epoch: u64::MAX - 1,
                current_epoch: u64::MAX,
                pending_retirements: 1,
            }
        );

        let validation_error = match kernel.resolve_slowpath_capability(
            &cspace,
            &address,
            KernelObjectKind::Endpoint,
            CapabilityRights::read_write(),
            SlowpathCapabilityOperation::InvokeCall,
        ) {
            Ok(_) => panic!("halted kernel must block slowpath capability use"),
            Err(error) => error,
        };
        assert_eq!(
            validation_error,
            SlowpathCapabilityResolutionError::Validation(SlowpathCapabilityError::Validation(
                CapabilityValidationError::CapabilityExpired {
                    capability_id: capability_id("terminal-cap"),
                    capability_epoch: u64::MAX - 1,
                    current_epoch: u64::MAX,
                }
            ))
        );

        let blocked_advance = match kernel.advance_epoch() {
            Ok(_) => panic!("second advance must block until revocation ordering completes"),
            Err(error) => error,
        };
        assert_eq!(
            blocked_advance,
            KernelMutationError::RevocationOrderingInProgress(
                RevocationOrderingState::EpochAdvanced {
                    previous_epoch: u64::MAX - 1,
                    current_epoch: u64::MAX,
                    pending_retirements: 1,
                }
            )
        );

        let completion = match kernel.complete_revocation_ordering() {
            Ok(outcome) => outcome,
            Err(error) => {
                panic!("revocation ordering should complete before overflow check: {error:?}")
            }
        };
        assert_eq!(completion.retired_capability_count, 1);

        let overflow = match kernel.advance_epoch() {
            Ok(outcome) => outcome,
            Err(error) => panic!("overflow attempt should return halt outcome: {error:?}"),
        };
        assert_eq!(overflow.previous_epoch, u64::MAX);
        assert_eq!(overflow.current_epoch, u64::MAX);
        assert!(!overflow.did_advance);
        assert_eq!(
            overflow.halt_reason,
            Some(KernelHaltReason::GlobalEpochOverflow {
                observed_epoch: u64::MAX,
            })
        );

        let halted_validation = match kernel.resolve_slowpath_capability(
            &cspace,
            &address,
            KernelObjectKind::Endpoint,
            CapabilityRights::read_write(),
            SlowpathCapabilityOperation::InvokeCall,
        ) {
            Ok(_) => panic!("halted kernel must block slowpath capability use"),
            Err(error) => error,
        };
        assert_eq!(
            halted_validation,
            SlowpathCapabilityResolutionError::Validation(SlowpathCapabilityError::Validation(
                CapabilityValidationError::KernelHalted(KernelHaltReason::GlobalEpochOverflow {
                    observed_epoch: u64::MAX,
                })
            ))
        );

        let mutation_error = match kernel.advance_epoch() {
            Ok(_) => panic!("halted kernel must not advance again"),
            Err(error) => error,
        };
        assert_eq!(
            mutation_error,
            KernelMutationError::KernelHalted(KernelHaltReason::GlobalEpochOverflow {
                observed_epoch: u64::MAX,
            })
        );
    }

    #[test]
    fn warning_window_emits_alert_before_fail_stop_halt() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new_at_epoch(
            u64::MAX - GLOBAL_EPOCH_SATURATION_WARNING_WINDOW - 1,
        );

        let outcome = match kernel.advance_epoch() {
            Ok(outcome) => outcome,
            Err(error) => panic!("warning-window advance should succeed: {error:?}"),
        };

        assert_eq!(
            outcome.alert,
            Some(KernelRuntimeAlert::GlobalEpochNearOverflow {
                observed_epoch: u64::MAX - GLOBAL_EPOCH_SATURATION_WARNING_WINDOW,
                remaining_advances: GLOBAL_EPOCH_SATURATION_WARNING_WINDOW,
            })
        );
        assert!(outcome.did_advance);
        assert_eq!(kernel.halt_reason(), None);
    }

    #[test]
    fn epoch_advance_blocks_further_mutations_until_completion() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new();
        match kernel.issue_capability("cap-a") {
            Ok(_) => {}
            Err(error) => panic!("capability should issue: {error:?}"),
        }

        match kernel.advance_epoch() {
            Ok(_) => {}
            Err(error) => panic!("epoch should advance: {error:?}"),
        }

        let issue_error = match kernel.issue_capability("cap-b") {
            Ok(_) => panic!("mutations must block while revocation ordering is active"),
            Err(error) => error,
        };
        assert_eq!(
            issue_error,
            KernelMutationError::RevocationOrderingInProgress(
                RevocationOrderingState::EpochAdvanced {
                    previous_epoch: 0,
                    current_epoch: 1,
                    pending_retirements: 1,
                }
            )
        );

        let revoke_error = match kernel.revoke_capability("cap-a") {
            Ok(_) => panic!("revocation mutations must block while ordering is active"),
            Err(error) => error,
        };
        assert_eq!(revoke_error, issue_error);

        let completion = match kernel.complete_revocation_ordering() {
            Ok(outcome) => outcome,
            Err(error) => panic!("completion should succeed: {error:?}"),
        };
        assert_eq!(completion.retired_capability_count, 1);
        assert_eq!(completion.retired_revocation_log_entries, 0);

        match kernel.issue_capability("cap-b") {
            Ok(_) => {}
            Err(error) => panic!("mutations should resume after completion: {error:?}"),
        }
    }

    #[test]
    fn revocation_completion_is_idempotent_after_drain() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new();

        let completion = match kernel.complete_revocation_ordering() {
            Ok(outcome) => outcome,
            Err(error) => panic!("idle completion should be a no-op: {error:?}"),
        };

        assert_eq!(completion.previous_epoch, 0);
        assert_eq!(completion.current_epoch, 0);
        assert_eq!(completion.retired_capability_count, 0);
        assert_eq!(completion.retired_revocation_log_entries, 0);
        assert_eq!(kernel.revocation_ordering(), RevocationOrderingState::Idle);
    }

    #[test]
    fn epoch_snapshot_and_slowpath_check_share_same_ordering_observation() {
        let mut kernel: RevocationEpochKernel = RevocationEpochKernel::new();
        match kernel.issue_capability("cap-a") {
            Ok(_) => {}
            Err(error) => panic!("capability should issue: {error:?}"),
        }

        let snapshot = kernel.revocation_epoch_snapshot();
        assert_eq!(snapshot.current_epoch, 0);
        assert_eq!(snapshot.revocation_ordering, RevocationOrderingState::Idle);

        let check = match kernel.validate_slowpath_capability(SlowpathCapabilityContext {
            capability_id: capability_id("cap-a"),
            operation: SlowpathCapabilityOperation::Resolve,
        }) {
            Ok(check) => check,
            Err(error) => panic!("live capability should validate: {error:?}"),
        };
        assert_eq!(check.observed_epoch, snapshot.current_epoch);
        assert_eq!(
            check.observed_revocation_ordering,
            snapshot.revocation_ordering
        );

        match kernel.advance_epoch() {
            Ok(_) => {}
            Err(error) => panic!("epoch should advance: {error:?}"),
        }
        let ordering_snapshot = kernel.revocation_epoch_snapshot();
        assert_eq!(ordering_snapshot.current_epoch, 1);

        assert_eq!(
            ordering_snapshot.revocation_ordering,
            RevocationOrderingState::EpochAdvanced {
                previous_epoch: 0,
                current_epoch: 1,
                pending_retirements: 1,
            }
        );
    }

    fn build_cspace(
        capability_id: &crate::microkernel_contracts::CapabilityId,
        target_kind: KernelObjectKind,
        rights: CapabilityRights,
    ) -> CapabilitySpace<4> {
        let root_cspace = kernel_object_id("root-cspace");
        let mut cspace = CapabilitySpace::<4>::new(root_cspace.clone());
        match cspace.insert(CapabilitySlotRecord {
            parent_cspace_object_id: root_cspace,
            slot_index: 1,
            capability_id: capability_id.clone(),
            target_object_id: kernel_object_id("endpoint-0"),
            target_kind,
            rights,
        }) {
            Ok(()) => {}
            Err(error) => panic!("test cspace insert should succeed: {error:?}"),
        }
        cspace
    }

    fn capability_id(value: &str) -> crate::microkernel_contracts::CapabilityId {
        match parse_capability_id(value) {
            Ok(capability_id) => capability_id,
            Err(error) => panic!("test capability id should parse: {error:?}"),
        }
    }

    fn kernel_object_id(value: &str) -> crate::microkernel_contracts::KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(object_id) => object_id,
            Err(error) => panic!("test kernel object id should parse: {error:?}"),
        }
    }
}
