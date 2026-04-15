#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use crate::microkernel_contracts::CapabilityRights;
use heapless::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WardId(pub u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageId(pub u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantAddress(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageCapability {
    pub owner: WardId,
    pub page: PageId,
    pub rights: CapabilityRights,
    pub live: bool,
    pub issued_epoch: u64,
    pub revoked_at_epoch: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageMapping {
    pub ward: WardId,
    pub page: PageId,
    pub address: GrantAddress,
    pub rights: CapabilityRights,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantPageRequest {
    pub source: WardId,
    pub target: WardId,
    pub page: PageId,
    pub address: GrantAddress,
    pub requested_rights: CapabilityRights,
    pub current_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantPageOutcome {
    pub mapping: PageMapping,
    pub mapping_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantPageError {
    SourceWardMissing {
        ward: WardId,
    },
    TargetWardMissing {
        ward: WardId,
    },
    PageMissing {
        page: PageId,
    },
    SourceCapabilityMissing {
        ward: WardId,
        page: PageId,
    },
    SourceCapabilityRevoked {
        ward: WardId,
        page: PageId,
    },
    SourceCapabilityStale {
        ward: WardId,
        page: PageId,
        capability_epoch: u64,
        current_epoch: u64,
    },
    GrantRightMissing {
        ward: WardId,
        page: PageId,
    },
    RequestedRightsEscalate,
    DuplicateMapping {
        ward: WardId,
        address: GrantAddress,
    },
    MappingCapacityExceeded {
        capacity: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageGrantState<const MAX_WARDS: usize, const MAX_PAGES: usize, const MAX_MAPPINGS: usize>
{
    wards: Vec<WardId, MAX_WARDS>,
    pages: Vec<PageId, MAX_PAGES>,
    capabilities: Vec<PageCapability, MAX_PAGES>,
    mappings: Vec<PageMapping, MAX_MAPPINGS>,
}

impl<const MAX_WARDS: usize, const MAX_PAGES: usize, const MAX_MAPPINGS: usize>
    PageGrantState<MAX_WARDS, MAX_PAGES, MAX_MAPPINGS>
{
    #[must_use]
    pub fn new() -> Self {
        Self {
            wards: Vec::new(),
            pages: Vec::new(),
            capabilities: Vec::new(),
            mappings: Vec::new(),
        }
    }

    pub fn add_ward(&mut self, ward: WardId) -> Result<(), GrantPageError> {
        if self.has_ward(ward) {
            return Ok(());
        }
        self.wards
            .push(ward)
            .map_err(|_| GrantPageError::MappingCapacityExceeded {
                capacity: MAX_WARDS,
            })
    }

    pub fn add_page(&mut self, page: PageId) -> Result<(), GrantPageError> {
        if self.has_page(page) {
            return Ok(());
        }
        self.pages
            .push(page)
            .map_err(|_| GrantPageError::MappingCapacityExceeded {
                capacity: MAX_PAGES,
            })
    }

    pub fn add_capability(&mut self, capability: PageCapability) -> Result<(), GrantPageError> {
        self.capabilities
            .push(capability)
            .map_err(|_| GrantPageError::MappingCapacityExceeded {
                capacity: MAX_PAGES,
            })
    }

    pub fn add_mapping(&mut self, mapping: PageMapping) -> Result<(), GrantPageError> {
        self.mappings
            .push(mapping)
            .map_err(|_| GrantPageError::MappingCapacityExceeded {
                capacity: MAX_MAPPINGS,
            })
    }

    #[must_use]
    pub fn mapping_count(&self) -> usize {
        self.mappings.len()
    }

    #[must_use]
    pub fn has_mapping(&self, ward: WardId, address: GrantAddress) -> bool {
        self.mappings
            .iter()
            .any(|mapping| mapping.ward == ward && mapping.address == address)
    }

    pub fn grant_page(
        &mut self,
        request: GrantPageRequest,
    ) -> Result<GrantPageOutcome, GrantPageError> {
        if !self.has_ward(request.source) {
            return Err(GrantPageError::SourceWardMissing {
                ward: request.source,
            });
        }
        if !self.has_ward(request.target) {
            return Err(GrantPageError::TargetWardMissing {
                ward: request.target,
            });
        }
        if !self.has_page(request.page) {
            return Err(GrantPageError::PageMissing { page: request.page });
        }

        let source_capability = self
            .capabilities
            .iter()
            .find(|capability| {
                capability.owner == request.source && capability.page == request.page
            })
            .ok_or(GrantPageError::SourceCapabilityMissing {
                ward: request.source,
                page: request.page,
            })?;

        if !source_capability.live || source_capability.revoked_at_epoch.is_some() {
            return Err(GrantPageError::SourceCapabilityRevoked {
                ward: request.source,
                page: request.page,
            });
        }
        if source_capability.issued_epoch != request.current_epoch {
            return Err(GrantPageError::SourceCapabilityStale {
                ward: request.source,
                page: request.page,
                capability_epoch: source_capability.issued_epoch,
                current_epoch: request.current_epoch,
            });
        }
        if !source_capability.rights.grant {
            return Err(GrantPageError::GrantRightMissing {
                ward: request.source,
                page: request.page,
            });
        }
        if !rights_subset(request.requested_rights, source_capability.rights) {
            return Err(GrantPageError::RequestedRightsEscalate);
        }
        if self.has_mapping(request.target, request.address) {
            return Err(GrantPageError::DuplicateMapping {
                ward: request.target,
                address: request.address,
            });
        }

        let mapping = PageMapping {
            ward: request.target,
            page: request.page,
            address: request.address,
            rights: request.requested_rights,
        };
        self.add_mapping(mapping)?;
        Ok(GrantPageOutcome {
            mapping,
            mapping_count: self.mapping_count(),
        })
    }

    fn has_ward(&self, ward: WardId) -> bool {
        self.wards.contains(&ward)
    }

    fn has_page(&self, page: PageId) -> bool {
        self.pages.contains(&page)
    }
}

impl<const MAX_WARDS: usize, const MAX_PAGES: usize, const MAX_MAPPINGS: usize> Default
    for PageGrantState<MAX_WARDS, MAX_PAGES, MAX_MAPPINGS>
{
    fn default() -> Self {
        Self::new()
    }
}

#[must_use]
pub const fn rights_subset(requested: CapabilityRights, source: CapabilityRights) -> bool {
    (!requested.read || source.read)
        && (!requested.write || source.write)
        && (!requested.grant || source.grant)
        && (!requested.execute || source.execute)
        && (!requested.manage || source.manage)
}

#[cfg(test)]
mod tests {
    use super::{
        rights_subset, GrantAddress, GrantPageError, GrantPageRequest, PageCapability,
        PageGrantState, PageId, PageMapping, WardId,
    };
    use crate::microkernel_contracts::CapabilityRights;

    #[test]
    fn grant_page_installs_requested_subset_mapping() {
        let mut state = valid_state(CapabilityRights::full());
        let outcome = state.grant_page(request(CapabilityRights::read_only()));

        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => panic!("grant should succeed: {error:?}"),
        };

        assert_eq!(outcome.mapping_count, 1);
        assert_eq!(outcome.mapping.ward, WardId(2));
        assert_eq!(outcome.mapping.page, PageId(7));
        assert!(outcome.mapping.rights.read);
        assert!(!outcome.mapping.rights.write);
    }

    #[test]
    fn grant_page_rejects_right_escalation_without_mutation() {
        let mut state = valid_state(CapabilityRights::read_only());
        let before = state.clone();

        assert_eq!(
            state.grant_page(request(CapabilityRights::read_write())),
            Err(GrantPageError::GrantRightMissing {
                ward: WardId(1),
                page: PageId(7)
            })
        );
        assert_eq!(state, before);
    }

    #[test]
    fn grant_page_rejects_duplicate_mapping_without_mutation() {
        let mut state = valid_state(CapabilityRights::full());
        match state.add_mapping(PageMapping {
            ward: WardId(2),
            page: PageId(7),
            address: GrantAddress(0x1000),
            rights: CapabilityRights::read_only(),
        }) {
            Ok(()) => {}
            Err(error) => panic!("setup mapping should fit: {error:?}"),
        }
        let before = state.clone();

        assert_eq!(
            state.grant_page(request(CapabilityRights::read_only())),
            Err(GrantPageError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
        assert_eq!(state, before);
    }

    #[test]
    fn subset_relation_is_pointwise() {
        assert!(rights_subset(
            CapabilityRights::read_only(),
            CapabilityRights::full()
        ));
        assert!(!rights_subset(
            CapabilityRights::read_write(),
            CapabilityRights::read_only()
        ));
    }

    fn valid_state(rights: CapabilityRights) -> PageGrantState<4, 4, 4> {
        let mut state = PageGrantState::<4, 4, 4>::new();
        match state.add_ward(WardId(1)) {
            Ok(()) => {}
            Err(error) => panic!("source ward should fit: {error:?}"),
        }
        match state.add_ward(WardId(2)) {
            Ok(()) => {}
            Err(error) => panic!("target ward should fit: {error:?}"),
        }
        match state.add_page(PageId(7)) {
            Ok(()) => {}
            Err(error) => panic!("page should fit: {error:?}"),
        }
        match state.add_capability(PageCapability {
            owner: WardId(1),
            page: PageId(7),
            rights,
            live: true,
            issued_epoch: 0,
            revoked_at_epoch: None,
        }) {
            Ok(()) => {}
            Err(error) => panic!("capability should fit: {error:?}"),
        }
        state
    }

    fn request(requested_rights: CapabilityRights) -> GrantPageRequest {
        GrantPageRequest {
            source: WardId(1),
            target: WardId(2),
            page: PageId(7),
            address: GrantAddress(0x1000),
            requested_rights,
            current_epoch: 0,
        }
    }

    #[test]
    fn mva9_grant_page_rejects_revoked_and_stale_capabilities() {
        let mut revoked = valid_state(CapabilityRights::full());
        revoked.capabilities[0].revoked_at_epoch = Some(1);
        assert_eq!(
            revoked.grant_page(request(CapabilityRights::read_only())),
            Err(GrantPageError::SourceCapabilityRevoked {
                ward: WardId(1),
                page: PageId(7),
            })
        );

        let mut stale = valid_state(CapabilityRights::full());
        stale.capabilities[0].issued_epoch = 7;
        assert_eq!(
            stale.grant_page(request(CapabilityRights::read_only())),
            Err(GrantPageError::SourceCapabilityStale {
                ward: WardId(1),
                page: PageId(7),
                capability_epoch: 7,
                current_epoch: 0,
            })
        );
    }
}
