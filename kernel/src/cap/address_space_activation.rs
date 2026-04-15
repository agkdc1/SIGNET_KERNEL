#![forbid(unsafe_code)]

use crate::cap::mmu_grant_table::{SV39_PAGE_MASK, SV39_PAGE_SIZE};
use crate::cap::page_grant::WardId;

pub const SV39_SATP_MODE: u64 = 8;
pub const SV39_SATP_MODE_SHIFT: u64 = 60;
pub const SV39_SATP_ASID_SHIFT: u64 = 44;
pub const SV39_SATP_ASID_BITS: u64 = 16;
pub const SV39_SATP_PPN_BITS: u64 = 44;

const SV39_SATP_ASID_LIMIT: u64 = 1 << SV39_SATP_ASID_BITS;
const SV39_SATP_PPN_LIMIT: u64 = 1 << SV39_SATP_PPN_BITS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sv39Asid(u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sv39RootPpn(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sv39Satp {
    raw: u64,
    asid: Sv39Asid,
    root_ppn: Sv39RootPpn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressSpaceId {
    pub ward: WardId,
    pub asid: Sv39Asid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressSpaceAuthority {
    pub ward: WardId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressSpaceCapability {
    pub ward: WardId,
    pub address_space: AddressSpaceId,
    pub issued_epoch: u64,
    pub revoked_at_epoch: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sv39ActivationState {
    active: Option<AddressSpaceId>,
    satp: Option<Sv39Satp>,
    sfence_required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sv39ActivationError {
    InvalidMode {
        mode: u64,
    },
    AsidOutOfBounds {
        asid: u64,
    },
    RootPpnOutOfBounds {
        ppn: u64,
    },
    UnalignedRootPhysicalAddress {
        address: u64,
    },
    CrossWardActivationWithoutAuthority {
        authority: WardId,
        target: WardId,
    },
    AddressSpaceCapabilityRevoked {
        ward: WardId,
        target: AddressSpaceId,
        revoked_at_epoch: u64,
    },
    AddressSpaceCapabilityStale {
        ward: WardId,
        target: AddressSpaceId,
        capability_epoch: u64,
        current_epoch: u64,
    },
    AddressSpaceCapabilityTargetMismatch {
        capability_target: AddressSpaceId,
        requested_target: AddressSpaceId,
    },
    InactiveAddressSpace {
        target: AddressSpaceId,
    },
    SfenceRequired {
        target: AddressSpaceId,
    },
}

impl Sv39Asid {
    pub fn new(asid: u64) -> Result<Self, Sv39ActivationError> {
        if asid >= SV39_SATP_ASID_LIMIT {
            return Err(Sv39ActivationError::AsidOutOfBounds { asid });
        }
        Ok(Self(asid as u16))
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0 as u64
    }
}

impl Sv39RootPpn {
    pub fn new(ppn: u64) -> Result<Self, Sv39ActivationError> {
        if ppn >= SV39_SATP_PPN_LIMIT {
            return Err(Sv39ActivationError::RootPpnOutOfBounds { ppn });
        }
        Ok(Self(ppn))
    }

    pub fn from_root_physical_address(address: u64) -> Result<Self, Sv39ActivationError> {
        if address & SV39_PAGE_MASK != 0 {
            return Err(Sv39ActivationError::UnalignedRootPhysicalAddress { address });
        }
        Self::new(address / SV39_PAGE_SIZE)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl Sv39Satp {
    pub fn from_fields(
        mode: u64,
        asid: Sv39Asid,
        root_ppn: Sv39RootPpn,
    ) -> Result<Self, Sv39ActivationError> {
        if mode != SV39_SATP_MODE {
            return Err(Sv39ActivationError::InvalidMode { mode });
        }
        let raw =
            (mode << SV39_SATP_MODE_SHIFT) | (asid.raw() << SV39_SATP_ASID_SHIFT) | root_ppn.raw();
        Ok(Self {
            raw,
            asid,
            root_ppn,
        })
    }

    pub fn from_raw(raw: u64) -> Result<Self, Sv39ActivationError> {
        let mode = raw >> SV39_SATP_MODE_SHIFT;
        let asid = (raw >> SV39_SATP_ASID_SHIFT) & (SV39_SATP_ASID_LIMIT - 1);
        let ppn = raw & (SV39_SATP_PPN_LIMIT - 1);
        if mode != SV39_SATP_MODE {
            return Err(Sv39ActivationError::InvalidMode { mode });
        }
        Self::from_fields(mode, Sv39Asid::new(asid)?, Sv39RootPpn::new(ppn)?)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.raw
    }

    #[must_use]
    pub const fn asid(self) -> Sv39Asid {
        self.asid
    }

    #[must_use]
    pub const fn root_ppn(self) -> Sv39RootPpn {
        self.root_ppn
    }
}

impl AddressSpaceId {
    #[must_use]
    pub const fn new(ward: WardId, asid: Sv39Asid) -> Self {
        Self { ward, asid }
    }
}

impl AddressSpaceAuthority {
    #[must_use]
    pub const fn for_ward(ward: WardId) -> Self {
        Self { ward }
    }

    #[must_use]
    pub const fn authorizes(self, target: AddressSpaceId) -> bool {
        self.ward.0 == target.ward.0
    }
}

impl AddressSpaceCapability {
    pub fn validate(
        self,
        target: AddressSpaceId,
        current_epoch: u64,
    ) -> Result<AddressSpaceAuthority, Sv39ActivationError> {
        if self.address_space != target {
            return Err(Sv39ActivationError::AddressSpaceCapabilityTargetMismatch {
                capability_target: self.address_space,
                requested_target: target,
            });
        }
        if let Some(revoked_at_epoch) = self.revoked_at_epoch {
            return Err(Sv39ActivationError::AddressSpaceCapabilityRevoked {
                ward: self.ward,
                target,
                revoked_at_epoch,
            });
        }
        if self.issued_epoch != current_epoch {
            return Err(Sv39ActivationError::AddressSpaceCapabilityStale {
                ward: self.ward,
                target,
                capability_epoch: self.issued_epoch,
                current_epoch,
            });
        }
        Ok(AddressSpaceAuthority::for_ward(self.ward))
    }
}

impl Sv39ActivationState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: None,
            satp: None,
            sfence_required: false,
        }
    }

    #[must_use]
    pub const fn active_address_space(self) -> Option<AddressSpaceId> {
        self.active
    }

    #[must_use]
    pub const fn satp(self) -> Option<Sv39Satp> {
        self.satp
    }

    #[must_use]
    pub const fn sfence_required(self) -> bool {
        self.sfence_required
    }

    pub fn switch_address_space(
        &mut self,
        authority: AddressSpaceAuthority,
        target: AddressSpaceId,
        satp: Sv39Satp,
    ) -> Result<(), Sv39ActivationError> {
        if !authority.authorizes(target) {
            return Err(Sv39ActivationError::CrossWardActivationWithoutAuthority {
                authority: authority.ward,
                target: target.ward,
            });
        }
        self.active = Some(target);
        self.satp = Some(satp);
        self.sfence_required = true;
        Ok(())
    }

    pub fn switch_address_space_with_capability(
        &mut self,
        capability: AddressSpaceCapability,
        target: AddressSpaceId,
        satp: Sv39Satp,
        current_epoch: u64,
    ) -> Result<(), Sv39ActivationError> {
        let authority = capability.validate(target, current_epoch)?;
        self.switch_address_space(authority, target, satp)
    }

    pub fn observe_sfence_vma(
        &mut self,
        target: AddressSpaceId,
    ) -> Result<(), Sv39ActivationError> {
        self.require_active(target)?;
        self.sfence_required = false;
        Ok(())
    }

    pub fn observe_grant_page_install(
        &mut self,
        target: AddressSpaceId,
    ) -> Result<(), Sv39ActivationError> {
        self.require_active(target)?;
        self.sfence_required = true;
        Ok(())
    }

    pub fn permit_user_entry(&self, target: AddressSpaceId) -> Result<(), Sv39ActivationError> {
        self.require_active(target)?;
        if self.sfence_required {
            return Err(Sv39ActivationError::SfenceRequired { target });
        }
        Ok(())
    }

    pub fn permit_mapping_use_after_grant(
        &self,
        target: AddressSpaceId,
    ) -> Result<(), Sv39ActivationError> {
        self.permit_user_entry(target)
    }

    fn require_active(&self, target: AddressSpaceId) -> Result<(), Sv39ActivationError> {
        if self.active != Some(target) {
            return Err(Sv39ActivationError::InactiveAddressSpace { target });
        }
        Ok(())
    }
}

impl Default for Sv39ActivationState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asid(value: u64) -> Sv39Asid {
        match Sv39Asid::new(value) {
            Ok(asid) => asid,
            Err(error) => panic!("fixed ASID must be valid: {error:?}"),
        }
    }

    fn satp() -> Sv39Satp {
        let root = match Sv39RootPpn::from_root_physical_address(0x2000) {
            Ok(root) => root,
            Err(error) => panic!("fixed root must be valid: {error:?}"),
        };
        match Sv39Satp::from_fields(SV39_SATP_MODE, asid(7), root) {
            Ok(satp) => satp,
            Err(error) => panic!("fixed SATP must be valid: {error:?}"),
        }
    }

    #[test]
    fn mva6_satp_bitfields_are_bounded_and_decodable() {
        let root = Sv39RootPpn::from_root_physical_address(0x2000).unwrap();
        let satp = Sv39Satp::from_fields(SV39_SATP_MODE, asid(9), root).unwrap();
        assert_eq!(satp.raw() >> SV39_SATP_MODE_SHIFT, SV39_SATP_MODE);
        assert_eq!(satp.asid().raw(), 9);
        assert_eq!(satp.root_ppn(), root);
        assert_eq!(Sv39Satp::from_raw(satp.raw()), Ok(satp));
    }

    #[test]
    fn mva6_satp_rejects_invalid_mode_asid_ppn_and_alignment() {
        assert_eq!(
            Sv39Satp::from_fields(0, asid(1), Sv39RootPpn::new(1).unwrap()),
            Err(Sv39ActivationError::InvalidMode { mode: 0 })
        );
        assert_eq!(
            Sv39Asid::new(1 << SV39_SATP_ASID_BITS),
            Err(Sv39ActivationError::AsidOutOfBounds {
                asid: 1 << SV39_SATP_ASID_BITS
            })
        );
        assert_eq!(
            Sv39RootPpn::new(1 << SV39_SATP_PPN_BITS),
            Err(Sv39ActivationError::RootPpnOutOfBounds {
                ppn: 1 << SV39_SATP_PPN_BITS
            })
        );
        assert_eq!(
            Sv39RootPpn::from_root_physical_address(0x2001),
            Err(Sv39ActivationError::UnalignedRootPhysicalAddress { address: 0x2001 })
        );
    }

    #[test]
    fn mva6_switch_requires_flush_before_user_entry() {
        let target = AddressSpaceId::new(WardId(2), asid(2));
        let mut state = Sv39ActivationState::new();
        state
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp())
            .unwrap();
        assert_eq!(
            state.permit_user_entry(target),
            Err(Sv39ActivationError::SfenceRequired { target })
        );
        state.observe_sfence_vma(target).unwrap();
        assert_eq!(state.permit_user_entry(target), Ok(()));
    }

    #[test]
    fn mva6_grant_install_requires_flush_before_mapping_use() {
        let target = AddressSpaceId::new(WardId(2), asid(2));
        let mut state = Sv39ActivationState::new();
        state
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp())
            .unwrap();
        state.observe_sfence_vma(target).unwrap();
        assert_eq!(state.permit_mapping_use_after_grant(target), Ok(()));
        state.observe_grant_page_install(target).unwrap();
        assert_eq!(
            state.permit_mapping_use_after_grant(target),
            Err(Sv39ActivationError::SfenceRequired { target })
        );
        state.observe_sfence_vma(target).unwrap();
        assert_eq!(state.permit_mapping_use_after_grant(target), Ok(()));
    }

    #[test]
    fn mva6_cross_ward_activation_without_authority_is_rejected() {
        let target = AddressSpaceId::new(WardId(2), asid(2));
        let mut state = Sv39ActivationState::new();
        assert_eq!(
            state.switch_address_space(AddressSpaceAuthority::for_ward(WardId(1)), target, satp()),
            Err(Sv39ActivationError::CrossWardActivationWithoutAuthority {
                authority: WardId(1),
                target: WardId(2),
            })
        );
        assert_eq!(state.active_address_space(), None);
    }

    #[test]
    fn mva9_address_space_switch_rejects_revoked_and_stale_capability() {
        let target = AddressSpaceId::new(WardId(2), asid(2));
        let cap = AddressSpaceCapability {
            ward: WardId(2),
            address_space: target,
            issued_epoch: 9,
            revoked_at_epoch: None,
        };
        let mut stale_state = Sv39ActivationState::new();
        assert_eq!(
            stale_state.switch_address_space_with_capability(cap, target, satp(), 10),
            Err(Sv39ActivationError::AddressSpaceCapabilityStale {
                ward: WardId(2),
                target,
                capability_epoch: 9,
                current_epoch: 10,
            })
        );
        assert_eq!(stale_state.active_address_space(), None);

        let mut revoked_state = Sv39ActivationState::new();
        assert_eq!(
            revoked_state.switch_address_space_with_capability(
                AddressSpaceCapability {
                    revoked_at_epoch: Some(9),
                    ..cap
                },
                target,
                satp(),
                9,
            ),
            Err(Sv39ActivationError::AddressSpaceCapabilityRevoked {
                ward: WardId(2),
                target,
                revoked_at_epoch: 9,
            })
        );
        assert_eq!(revoked_state.active_address_space(), None);
    }
}
