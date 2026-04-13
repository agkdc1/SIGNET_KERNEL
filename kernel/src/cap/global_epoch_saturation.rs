#![forbid(unsafe_code)]

use crate::microkernel_contracts::{
    parse_capability_id, CapabilityValidationError, EpochAdvanceOutcome, KernelCapability,
    KernelHaltReason, KernelMutationError, KernelRuntimeAlert,
};
use heapless::Vec;

pub const MAX_CAPABILITIES: usize = 32;
pub const GLOBAL_EPOCH_SATURATION_WARNING_WINDOW: u64 = 1_000;

#[derive(Debug, Clone)]
pub struct GlobalEpochKernel<const CAPACITY: usize = MAX_CAPABILITIES> {
    current_epoch: u64,
    halted: Option<KernelHaltReason>,
    capabilities: Vec<KernelCapability, CAPACITY>,
}

impl<const CAPACITY: usize> Default for GlobalEpochKernel<CAPACITY> {
    fn default() -> Self {
        Self {
            current_epoch: 0,
            halted: None,
            capabilities: Vec::new(),
        }
    }
}

impl<const CAPACITY: usize> GlobalEpochKernel<CAPACITY> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn new_at_epoch(epoch: u64) -> Self {
        Self {
            current_epoch: epoch,
            halted: None,
            capabilities: Vec::new(),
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

    pub fn issue_capability(
        &mut self,
        capability_id: &str,
    ) -> Result<KernelCapability, KernelMutationError> {
        self.ensure_mutations_allowed()?;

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
        let capability = self.find_capability(&capability_id).ok_or_else(|| {
            CapabilityValidationError::UnknownCapability {
                capability_id: capability_id.clone(),
            }
        })?;

        if let Some(revoked_at_epoch) = capability.revoked_at_epoch {
            return Err(CapabilityValidationError::CapabilityRevoked {
                capability_id,
                revoked_at_epoch,
            });
        }

        if capability.issued_epoch != self.current_epoch {
            return Err(CapabilityValidationError::CapabilityExpired {
                capability_id,
                capability_epoch: capability.issued_epoch,
                current_epoch: self.current_epoch,
            });
        }

        Ok(capability)
    }

    pub fn revoke_capability(
        &mut self,
        capability_id: &str,
    ) -> Result<KernelCapability, KernelMutationError> {
        self.ensure_mutations_allowed()?;

        let capability_id =
            parse_capability_id(capability_id).map_err(KernelMutationError::CapabilityIdInvalid)?;
        let current_epoch = self.current_epoch;
        let capability = self.find_capability_mut(&capability_id).ok_or_else(|| {
            KernelMutationError::UnknownCapability {
                capability_id: capability_id.clone(),
            }
        })?;

        capability.revoked_at_epoch = Some(current_epoch);
        Ok(capability.clone())
    }

    pub fn advance_epoch(&mut self) -> Result<EpochAdvanceOutcome, KernelMutationError> {
        self.ensure_mutations_allowed()?;

        let previous_epoch = self.current_epoch;
        match previous_epoch.checked_add(1) {
            Some(current_epoch) => {
                self.current_epoch = current_epoch;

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

    fn find_capability(
        &self,
        capability_id: &crate::microkernel_contracts::CapabilityId,
    ) -> Option<&KernelCapability> {
        self.capabilities
            .iter()
            .find(|capability| capability.id == *capability_id)
    }

    fn find_capability_mut(
        &mut self,
        capability_id: &crate::microkernel_contracts::CapabilityId,
    ) -> Option<&mut KernelCapability> {
        self.capabilities
            .iter_mut()
            .find(|capability| capability.id == *capability_id)
    }

    fn ensure_mutations_allowed(&self) -> Result<(), KernelMutationError> {
        if let Some(reason) = self.halted {
            return Err(KernelMutationError::KernelHalted(reason));
        }

        Ok(())
    }

    fn ensure_runtime_allowed(&self) -> Result<(), CapabilityValidationError> {
        if let Some(reason) = self.halted {
            return Err(CapabilityValidationError::KernelHalted(reason));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{GlobalEpochKernel, GLOBAL_EPOCH_SATURATION_WARNING_WINDOW};
    use crate::microkernel_contracts::{
        parse_capability_id, CapabilityValidationError, KernelHaltReason, KernelRuntimeAlert,
    };

    #[test]
    fn terminal_epoch_advance_is_valid_but_expires_prior_capabilities() {
        let mut kernel: GlobalEpochKernel = GlobalEpochKernel::new_at_epoch(u64::MAX - 1);
        match kernel.issue_capability("terminal-cap") {
            Ok(_) => {}
            Err(error) => panic!("capability should issue: {error:?}"),
        }

        let outcome = match kernel.advance_epoch() {
            Ok(outcome) => outcome,
            Err(error) => panic!("advance to terminal epoch should succeed: {error:?}"),
        };

        assert_eq!(outcome.previous_epoch, u64::MAX - 1);
        assert_eq!(outcome.current_epoch, u64::MAX);
        assert!(outcome.did_advance);
        assert_eq!(outcome.halt_reason, None);
        assert_eq!(
            outcome.alert,
            Some(KernelRuntimeAlert::GlobalEpochNearOverflow {
                observed_epoch: u64::MAX,
                remaining_advances: 0,
            })
        );

        let error = match kernel.validate_capability("terminal-cap") {
            Ok(_) => panic!("capability from previous epoch must expire"),
            Err(error) => error,
        };
        assert_eq!(
            error,
            CapabilityValidationError::CapabilityExpired {
                capability_id: capability_id("terminal-cap"),
                capability_epoch: u64::MAX - 1,
                current_epoch: u64::MAX,
            }
        );
    }

    #[test]
    fn overflow_attempt_halts_without_rolling_epoch_forward() {
        let mut kernel: GlobalEpochKernel = GlobalEpochKernel::new_at_epoch(u64::MAX);

        let outcome = match kernel.advance_epoch() {
            Ok(outcome) => outcome,
            Err(error) => panic!("overflow attempt should return halt outcome: {error:?}"),
        };

        assert_eq!(outcome.previous_epoch, u64::MAX);
        assert_eq!(outcome.current_epoch, u64::MAX);
        assert!(!outcome.did_advance);
        assert_eq!(outcome.alert, None);
        assert_eq!(
            outcome.halt_reason,
            Some(KernelHaltReason::GlobalEpochOverflow {
                observed_epoch: u64::MAX,
            })
        );
        assert_eq!(
            kernel.halt_reason(),
            Some(&KernelHaltReason::GlobalEpochOverflow {
                observed_epoch: u64::MAX,
            })
        );
    }

    #[test]
    fn warning_window_alerts_before_overflow_attempt() {
        let mut kernel: GlobalEpochKernel =
            GlobalEpochKernel::new_at_epoch(u64::MAX - GLOBAL_EPOCH_SATURATION_WARNING_WINDOW - 1);

        let outcome = match kernel.advance_epoch() {
            Ok(outcome) => outcome,
            Err(error) => panic!("warning-window advance should succeed: {error:?}"),
        };

        assert!(outcome.did_advance);
        assert_eq!(
            outcome.alert,
            Some(KernelRuntimeAlert::GlobalEpochNearOverflow {
                observed_epoch: u64::MAX - GLOBAL_EPOCH_SATURATION_WARNING_WINDOW,
                remaining_advances: GLOBAL_EPOCH_SATURATION_WARNING_WINDOW,
            })
        );
        assert_eq!(kernel.halt_reason(), None);
    }

    fn capability_id(value: &str) -> crate::microkernel_contracts::CapabilityId {
        match parse_capability_id(value) {
            Ok(value) => value,
            Err(error) => panic!("test capability id should parse: {error:?}"),
        }
    }
}
