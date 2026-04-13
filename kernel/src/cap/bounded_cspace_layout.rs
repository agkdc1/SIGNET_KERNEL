#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use core::array;

use crate::microkernel_contracts::{
    CapabilityId, CapabilityRights, KernelObjectId, StaticCapabilityDescriptor,
};
use heapless::Vec;

// fastpath_assumption: l6.root-window-slot-count
pub const FASTPATH_ROOT_SLOT_COUNT: usize = 4;
// fastpath_assumption: l6.general-slot-base
pub const FASTPATH_GENERAL_SLOT_BASE: u16 = FASTPATH_ROOT_SLOT_COUNT as u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum RootCNodeSlot {
    CSpaceRoot = 0,
    VSpaceRoot = 1,
    IpcEndpoint = 2,
    Reply = 3,
}

impl RootCNodeSlot {
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    #[must_use]
    pub const fn slot_index(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub const fn all() -> [Self; FASTPATH_ROOT_SLOT_COUNT] {
        [
            Self::CSpaceRoot,
            Self::VSpaceRoot,
            Self::IpcEndpoint,
            Self::Reply,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbLocalSlotConvention;

impl TcbLocalSlotConvention {
    #[must_use]
    pub const fn cspace_root() -> u16 {
        RootCNodeSlot::CSpaceRoot.slot_index()
    }

    #[must_use]
    pub const fn vspace_root() -> u16 {
        RootCNodeSlot::VSpaceRoot.slot_index()
    }

    #[must_use]
    pub const fn ipc_endpoint() -> u16 {
        RootCNodeSlot::IpcEndpoint.slot_index()
    }

    #[must_use]
    pub const fn reply() -> u16 {
        RootCNodeSlot::Reply.slot_index()
    }

    #[must_use]
    pub const fn is_fastpath_visible(slot_index: u16) -> bool {
        slot_index < FASTPATH_GENERAL_SLOT_BASE
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySlotEntry {
    pub capability_id: CapabilityId,
    pub target_object_id: KernelObjectId,
    pub rights: CapabilityRights,
}

impl CapabilitySlotEntry {
    #[must_use]
    pub fn from_descriptor(descriptor: &StaticCapabilityDescriptor) -> Self {
        Self {
            capability_id: descriptor.capability_id.clone(),
            target_object_id: descriptor.target_object_id.clone(),
            rights: descriptor.rights,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadCspaceBinding {
    pub thread_object_id: KernelObjectId,
    pub cspace_root_object_id: KernelObjectId,
}

impl ThreadCspaceBinding {
    #[must_use]
    pub fn new(thread_object_id: KernelObjectId, cspace_root_object_id: KernelObjectId) -> Self {
        Self {
            thread_object_id,
            cspace_root_object_id,
        }
    }

    #[must_use]
    pub const fn ipc_slot_precondition(&self) -> IpcLookupPrecondition {
        IpcLookupPrecondition {
            ipc_endpoint_slot: TcbLocalSlotConvention::ipc_endpoint(),
            reply_slot: TcbLocalSlotConvention::reply(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcLookupPrecondition {
    pub ipc_endpoint_slot: u16,
    pub reply_slot: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastpathLayoutSummary {
    pub cspace_root_capability_id: CapabilityId,
    pub vspace_root_capability_id: CapabilityId,
    pub ipc_endpoint_capability_id: CapabilityId,
    pub reply_capability_id: CapabilityId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralCapabilityLookup {
    pub slot_index: u16,
    pub entry: CapabilitySlotEntry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityTraversalPath<const MAX_DEPTH: usize> {
    slots: Vec<u16, MAX_DEPTH>,
}

impl<const MAX_DEPTH: usize> Default for CapabilityTraversalPath<MAX_DEPTH> {
    fn default() -> Self {
        Self { slots: Vec::new() }
    }
}

impl<const MAX_DEPTH: usize> CapabilityTraversalPath<MAX_DEPTH> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_slot(&mut self, slot_index: u16) -> Result<(), CspaceLayoutError> {
        self.slots
            .push(slot_index)
            .map_err(|_| CspaceLayoutError::TraversalCapacityExceeded {
                capacity: MAX_DEPTH,
            })
    }

    #[must_use]
    pub fn depth(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u16] {
        self.slots.as_slice()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(align(64))]
pub struct RootCNodeLayout<const SLOT_COUNT: usize> {
    cspace_object_id: KernelObjectId,
    slots: [Option<CapabilitySlotEntry>; SLOT_COUNT],
}

impl<const SLOT_COUNT: usize> RootCNodeLayout<SLOT_COUNT> {
    pub fn new(cspace_object_id: KernelObjectId) -> Result<Self, CspaceLayoutError> {
        if SLOT_COUNT < FASTPATH_ROOT_SLOT_COUNT {
            return Err(CspaceLayoutError::InsufficientRootSlotCapacity {
                required: FASTPATH_ROOT_SLOT_COUNT,
                actual: SLOT_COUNT,
            });
        }

        Ok(Self {
            cspace_object_id,
            slots: array::from_fn(|_| None),
        })
    }

    pub fn from_static_capabilities(
        cspace_object_id: KernelObjectId,
        capabilities: &[StaticCapabilityDescriptor],
    ) -> Result<Self, CspaceLayoutError> {
        let mut layout = Self::new(cspace_object_id)?;
        layout.install_from_static_capabilities(capabilities)?;
        Ok(layout)
    }

    #[must_use]
    pub fn cspace_object_id(&self) -> &KernelObjectId {
        &self.cspace_object_id
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        SLOT_COUNT
    }

    pub fn install_fixed(
        &mut self,
        slot: RootCNodeSlot,
        entry: CapabilitySlotEntry,
    ) -> Result<(), CspaceLayoutError> {
        self.install_slot(slot.slot_index(), entry)
    }

    pub fn install_general(
        &mut self,
        slot_index: u16,
        entry: CapabilitySlotEntry,
    ) -> Result<(), CspaceLayoutError> {
        if TcbLocalSlotConvention::is_fastpath_visible(slot_index) {
            return Err(CspaceLayoutError::GeneralSlotOverlapsFastpath { slot_index });
        }
        self.install_slot(slot_index, entry)
    }

    pub fn install_from_static_capabilities(
        &mut self,
        capabilities: &[StaticCapabilityDescriptor],
    ) -> Result<(), CspaceLayoutError> {
        for descriptor in capabilities {
            if descriptor.cspace_object_id != self.cspace_object_id {
                continue;
            }

            self.install_slot(
                descriptor.slot_index,
                CapabilitySlotEntry::from_descriptor(descriptor),
            )?;
        }
        Ok(())
    }

    pub fn validate_fastpath_contract(&self) -> Result<FastpathLayoutSummary, CspaceLookupError> {
        Ok(FastpathLayoutSummary {
            cspace_root_capability_id: self
                .lookup_fixed(RootCNodeSlot::CSpaceRoot)?
                .capability_id
                .clone(),
            vspace_root_capability_id: self
                .lookup_fixed(RootCNodeSlot::VSpaceRoot)?
                .capability_id
                .clone(),
            ipc_endpoint_capability_id: self
                .lookup_fixed(RootCNodeSlot::IpcEndpoint)?
                .capability_id
                .clone(),
            reply_capability_id: self
                .lookup_fixed(RootCNodeSlot::Reply)?
                .capability_id
                .clone(),
        })
    }

    pub fn prepare_ipc_lookup(
        &self,
        binding: &ThreadCspaceBinding,
    ) -> Result<IpcLookupPrecondition, CspaceLookupError> {
        if binding.cspace_root_object_id != self.cspace_object_id {
            return Err(CspaceLookupError::ThreadBoundToDifferentCSpace {
                expected: self.cspace_object_id.clone(),
                observed: binding.cspace_root_object_id.clone(),
            });
        }

        let precondition = binding.ipc_slot_precondition();
        let ipc_slot = precondition.ipc_endpoint_slot;
        let reply_slot = precondition.reply_slot;

        if ipc_slot != TcbLocalSlotConvention::ipc_endpoint() {
            return Err(CspaceLookupError::InvalidIpcLookupPrecondition {
                expected_slot: TcbLocalSlotConvention::ipc_endpoint(),
                observed_slot: ipc_slot,
            });
        }
        if reply_slot != TcbLocalSlotConvention::reply() {
            return Err(CspaceLookupError::InvalidReplySlotPrecondition {
                expected_slot: TcbLocalSlotConvention::reply(),
                observed_slot: reply_slot,
            });
        }

        let _ = self.lookup_fixed(RootCNodeSlot::IpcEndpoint)?;
        let _ = self.lookup_fixed(RootCNodeSlot::Reply)?;
        Ok(precondition)
    }

    pub fn lookup_ipc_capability(
        &self,
        precondition: IpcLookupPrecondition,
    ) -> Result<&CapabilitySlotEntry, CspaceLookupError> {
        if precondition.ipc_endpoint_slot != TcbLocalSlotConvention::ipc_endpoint() {
            return Err(CspaceLookupError::InvalidIpcLookupPrecondition {
                expected_slot: TcbLocalSlotConvention::ipc_endpoint(),
                observed_slot: precondition.ipc_endpoint_slot,
            });
        }
        self.lookup_fixed(RootCNodeSlot::IpcEndpoint)
    }

    pub fn lookup_reply_capability(
        &self,
        precondition: IpcLookupPrecondition,
    ) -> Result<&CapabilitySlotEntry, CspaceLookupError> {
        if precondition.reply_slot != TcbLocalSlotConvention::reply() {
            return Err(CspaceLookupError::InvalidReplySlotPrecondition {
                expected_slot: TcbLocalSlotConvention::reply(),
                observed_slot: precondition.reply_slot,
            });
        }
        self.lookup_fixed(RootCNodeSlot::Reply)
    }

    pub fn lookup_fixed(
        &self,
        slot: RootCNodeSlot,
    ) -> Result<&CapabilitySlotEntry, CspaceLookupError> {
        self.lookup_slot(slot.slot_index())
    }

    pub fn lookup_slot(&self, slot_index: u16) -> Result<&CapabilitySlotEntry, CspaceLookupError> {
        let slot = self.slot_ref(slot_index)?;
        slot.as_ref()
            .ok_or(CspaceLookupError::SlotEmpty { slot_index })
    }

    pub fn traverse_general<const MAX_DEPTH: usize>(
        &self,
        path: &CapabilityTraversalPath<MAX_DEPTH>,
    ) -> Result<GeneralCapabilityLookup, CspaceLookupError> {
        let path_slots = path.as_slice();
        let first_slot = match path_slots.first() {
            Some(slot_index) => *slot_index,
            None => return Err(CspaceLookupError::EmptyTraversalPath),
        };

        if path_slots.len() > 1 {
            return Err(CspaceLookupError::GeneralTraversalDepthUnsupported {
                observed_depth: path_slots.len(),
                supported_depth: 1,
            });
        }

        Ok(GeneralCapabilityLookup {
            slot_index: first_slot,
            entry: self.lookup_slot(first_slot)?.clone(),
        })
    }

    fn install_slot(
        &mut self,
        slot_index: u16,
        entry: CapabilitySlotEntry,
    ) -> Result<(), CspaceLayoutError> {
        let slot = self.slot_mut(slot_index)?;
        if slot.is_some() {
            return Err(CspaceLayoutError::SlotOccupied { slot_index });
        }
        *slot = Some(entry);
        Ok(())
    }

    fn slot_ref(&self, slot_index: u16) -> Result<&Option<CapabilitySlotEntry>, CspaceLookupError> {
        self.slots
            .get(usize::from(slot_index))
            .ok_or(CspaceLookupError::SlotOutOfRange {
                slot_index,
                capacity: SLOT_COUNT as u16,
            })
    }

    fn slot_mut(
        &mut self,
        slot_index: u16,
    ) -> Result<&mut Option<CapabilitySlotEntry>, CspaceLayoutError> {
        self.slots
            .get_mut(usize::from(slot_index))
            .ok_or(CspaceLayoutError::SlotOutOfRange {
                slot_index,
                capacity: SLOT_COUNT as u16,
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CspaceLayoutError {
    InsufficientRootSlotCapacity { required: usize, actual: usize },
    SlotOutOfRange { slot_index: u16, capacity: u16 },
    SlotOccupied { slot_index: u16 },
    GeneralSlotOverlapsFastpath { slot_index: u16 },
    TraversalCapacityExceeded { capacity: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CspaceLookupError {
    ThreadBoundToDifferentCSpace {
        expected: KernelObjectId,
        observed: KernelObjectId,
    },
    InvalidIpcLookupPrecondition {
        expected_slot: u16,
        observed_slot: u16,
    },
    InvalidReplySlotPrecondition {
        expected_slot: u16,
        observed_slot: u16,
    },
    SlotOutOfRange {
        slot_index: u16,
        capacity: u16,
    },
    SlotEmpty {
        slot_index: u16,
    },
    EmptyTraversalPath,
    GeneralTraversalDepthUnsupported {
        observed_depth: usize,
        supported_depth: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::{
        CapabilitySlotEntry, CapabilityTraversalPath, CspaceLayoutError, CspaceLookupError,
        RootCNodeLayout, RootCNodeSlot, TcbLocalSlotConvention, ThreadCspaceBinding,
        FASTPATH_GENERAL_SLOT_BASE,
    };
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, CapabilityRights, StaticCapabilityDescriptor,
    };

    #[test]
    fn fixed_slot_numbering_is_stable_and_dense() {
        assert_eq!(RootCNodeSlot::CSpaceRoot.slot_index(), 0);
        assert_eq!(RootCNodeSlot::VSpaceRoot.slot_index(), 1);
        assert_eq!(RootCNodeSlot::IpcEndpoint.slot_index(), 2);
        assert_eq!(RootCNodeSlot::Reply.slot_index(), 3);
        assert_eq!(FASTPATH_GENERAL_SLOT_BASE, 4);
        assert!(TcbLocalSlotConvention::is_fastpath_visible(3));
        assert!(!TcbLocalSlotConvention::is_fastpath_visible(4));
    }

    #[test]
    fn root_cnode_layout_is_cacheline_aligned() {
        assert_eq!(core::mem::align_of::<RootCNodeLayout<8>>(), 64);
    }

    #[test]
    fn layout_rejects_general_slot_overlap_with_fastpath_window() {
        let mut layout = match RootCNodeLayout::<8>::new(object_id("root-cspace")) {
            Ok(layout) => layout,
            Err(error) => panic!("layout should initialize: {error:?}"),
        };

        let error = match layout
            .install_general(2, entry("ipc", "endpoint", CapabilityRights::read_write()))
        {
            Ok(()) => panic!("general slots must not overlap fastpath positions"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            CspaceLayoutError::GeneralSlotOverlapsFastpath { slot_index: 2 }
        );
    }

    #[test]
    fn static_descriptor_ingestion_and_fastpath_validation_succeed() {
        let descriptors = [
            capability(
                "root-cap",
                "root-cspace",
                0,
                "root-cspace",
                CapabilityRights::full(),
            ),
            capability(
                "vspace-cap",
                "root-cspace",
                1,
                "vspace-root",
                CapabilityRights::read_only(),
            ),
            capability(
                "ipc-cap",
                "root-cspace",
                2,
                "ep-1",
                CapabilityRights::read_write(),
            ),
            capability(
                "reply-cap",
                "root-cspace",
                3,
                "reply-ep",
                CapabilityRights::read_write(),
            ),
            capability(
                "general-cap",
                "root-cspace",
                6,
                "notify-1",
                CapabilityRights::read_only(),
            ),
            capability(
                "foreign-cap",
                "other-cspace",
                0,
                "other",
                CapabilityRights::read_only(),
            ),
        ];
        let layout = match RootCNodeLayout::<8>::from_static_capabilities(
            object_id("root-cspace"),
            &descriptors,
        ) {
            Ok(layout) => layout,
            Err(error) => panic!("layout should build from descriptors: {error:?}"),
        };

        let summary = match layout.validate_fastpath_contract() {
            Ok(summary) => summary,
            Err(error) => panic!("fastpath contract should validate: {error:?}"),
        };

        assert_eq!(summary.ipc_endpoint_capability_id, capability_id("ipc-cap"));
        match layout.lookup_slot(6) {
            Ok(entry) => assert_eq!(entry.target_object_id, object_id("notify-1")),
            Err(error) => panic!("general slot should resolve: {error:?}"),
        }
        match layout.lookup_slot(7) {
            Ok(_) => panic!("empty slot should not resolve"),
            Err(error) => assert_eq!(error, CspaceLookupError::SlotEmpty { slot_index: 7 }),
        }
    }

    #[test]
    fn ipc_lookup_is_positional_and_o1_after_precondition() {
        let descriptors = [
            capability(
                "root-cap",
                "root-cspace",
                0,
                "root-cspace",
                CapabilityRights::full(),
            ),
            capability(
                "vspace-cap",
                "root-cspace",
                1,
                "vspace-root",
                CapabilityRights::read_only(),
            ),
            capability(
                "ipc-cap",
                "root-cspace",
                2,
                "ep-fast",
                CapabilityRights::read_write(),
            ),
            capability(
                "reply-cap",
                "root-cspace",
                3,
                "reply-fast",
                CapabilityRights::read_write(),
            ),
        ];
        let layout = match RootCNodeLayout::<8>::from_static_capabilities(
            object_id("root-cspace"),
            &descriptors,
        ) {
            Ok(layout) => layout,
            Err(error) => panic!("layout should build: {error:?}"),
        };
        let binding = ThreadCspaceBinding::new(object_id("thread-1"), object_id("root-cspace"));

        let precondition = match layout.prepare_ipc_lookup(&binding) {
            Ok(precondition) => precondition,
            Err(error) => panic!("precondition should validate: {error:?}"),
        };

        assert_eq!(precondition.ipc_endpoint_slot, 2);
        assert_eq!(precondition.reply_slot, 3);
        match layout.lookup_ipc_capability(precondition) {
            Ok(entry) => assert_eq!(entry.target_object_id, object_id("ep-fast")),
            Err(error) => panic!("ipc slot should resolve directly: {error:?}"),
        }
        match layout.lookup_reply_capability(precondition) {
            Ok(entry) => assert_eq!(entry.target_object_id, object_id("reply-fast")),
            Err(error) => panic!("reply slot should resolve directly: {error:?}"),
        }
    }

    #[test]
    fn ipc_lookup_rejects_thread_bound_to_another_cspace() {
        let mut layout = match RootCNodeLayout::<8>::new(object_id("root-cspace")) {
            Ok(layout) => layout,
            Err(error) => panic!("layout should initialize: {error:?}"),
        };
        for slot in RootCNodeSlot::all() {
            let entry = entry("cap", "target", CapabilityRights::read_write());
            match layout.install_fixed(slot, entry) {
                Ok(()) => {}
                Err(error) => panic!("fixed slot should install: {error:?}"),
            }
        }

        let binding = ThreadCspaceBinding::new(object_id("thread-1"), object_id("other-cspace"));
        let error = match layout.prepare_ipc_lookup(&binding) {
            Ok(_) => panic!("foreign cspace binding should fail"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            CspaceLookupError::ThreadBoundToDifferentCSpace {
                expected: object_id("root-cspace"),
                observed: object_id("other-cspace"),
            }
        );
    }

    #[test]
    fn general_traversal_is_explicit_and_separate_from_fastpath_lookup() {
        let mut layout = match RootCNodeLayout::<8>::new(object_id("root-cspace")) {
            Ok(layout) => layout,
            Err(error) => panic!("layout should initialize: {error:?}"),
        };
        match layout.install_fixed(
            RootCNodeSlot::IpcEndpoint,
            entry("ipc-cap", "ep-fast", CapabilityRights::read_write()),
        ) {
            Ok(()) => {}
            Err(error) => panic!("ipc slot should install: {error:?}"),
        }
        match layout.install_general(
            5,
            entry("general-cap", "slow-object", CapabilityRights::read_only()),
        ) {
            Ok(()) => {}
            Err(error) => panic!("general slot should install: {error:?}"),
        }

        let mut path = CapabilityTraversalPath::<1>::new();
        match path.push_slot(5) {
            Ok(()) => {}
            Err(error) => panic!("path slot should append: {error:?}"),
        }

        let resolved = match layout.traverse_general(&path) {
            Ok(resolved) => resolved,
            Err(error) => panic!("general path should resolve: {error:?}"),
        };
        assert_eq!(resolved.slot_index, 5);
        assert_eq!(resolved.entry.target_object_id, object_id("slow-object"));
        match layout.lookup_fixed(RootCNodeSlot::IpcEndpoint) {
            Ok(entry) => assert_eq!(entry.target_object_id, object_id("ep-fast")),
            Err(error) => panic!("fastpath lookup should remain positional: {error:?}"),
        }
    }

    #[test]
    fn traversal_depth_is_bounded_until_recursive_walk_exists() {
        let mut layout = match RootCNodeLayout::<8>::new(object_id("root-cspace")) {
            Ok(layout) => layout,
            Err(error) => panic!("layout should initialize: {error:?}"),
        };
        match layout.install_general(
            4,
            entry("general-cap", "nested-root", CapabilityRights::read_only()),
        ) {
            Ok(()) => {}
            Err(error) => panic!("general slot should install: {error:?}"),
        }
        let mut path = CapabilityTraversalPath::<2>::new();
        match path.push_slot(4) {
            Ok(()) => {}
            Err(error) => panic!("first path slot should append: {error:?}"),
        }
        match path.push_slot(1) {
            Ok(()) => {}
            Err(error) => panic!("second path slot should append: {error:?}"),
        }

        let error = match layout.traverse_general(&path) {
            Ok(_) => panic!("depth-two traversal must remain off the fastpath"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            CspaceLookupError::GeneralTraversalDepthUnsupported {
                observed_depth: 2,
                supported_depth: 1,
            }
        );
    }

    fn capability(
        capability_name: &str,
        cspace_name: &str,
        slot_index: u16,
        target_name: &str,
        rights: CapabilityRights,
    ) -> StaticCapabilityDescriptor {
        StaticCapabilityDescriptor {
            capability_id: capability_id(capability_name),
            cspace_object_id: object_id(cspace_name),
            slot_index,
            target_object_id: object_id(target_name),
            rights,
        }
    }

    fn entry(
        capability_name: &str,
        target_name: &str,
        rights: CapabilityRights,
    ) -> CapabilitySlotEntry {
        CapabilitySlotEntry {
            capability_id: capability_id(capability_name),
            target_object_id: object_id(target_name),
            rights,
        }
    }

    fn capability_id(value: &str) -> crate::microkernel_contracts::CapabilityId {
        match parse_capability_id(value) {
            Ok(value) => value,
            Err(error) => panic!("test capability id should parse: {error:?}"),
        }
    }

    fn object_id(value: &str) -> crate::microkernel_contracts::KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(value) => value,
            Err(error) => panic!("test object id should parse: {error:?}"),
        }
    }
}
