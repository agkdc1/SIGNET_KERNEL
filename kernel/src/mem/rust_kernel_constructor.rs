#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use core::convert::TryFrom;

use crate::cap::bounded_cspace_layout::{
    CapabilitySlotEntry, CspaceLayoutError, CspaceLookupError, RootCNodeLayout, RootCNodeSlot,
    ThreadCspaceBinding,
};
use crate::mem::tcb_context_core::{
    FastpathCapability, FastpathCapabilitySlot, TcbError, ThreadControlBlock,
};
use crate::microkernel_contracts::{
    CapabilityId, CapabilityRights, ConstructorObjectRole, InitialThreadDescriptor,
    KernelConstructorManifest, KernelObjectId, KernelObjectKind, RetypedKernelObjectDescriptor,
    RetypingWindowDescriptor, StaticCapabilityDescriptor, StaticKernelObjectDescriptor, ThreadName,
    UntypedMemoryDescriptor,
};
use crate::sched::minimal_scheduler_transfer::{
    boot_schedule_claim, count_runnable_threads, find_initial_thread,
};
use heapless::Vec;

/// Fixed heapless envelope for the boot image. If this is too small for a
/// target platform, construction fails closed with `ObjectCapacityExceeded`
/// instead of allocating dynamically in the trusted boot path.
pub const MAX_CONSTRUCTED_OBJECTS: usize = 32;
pub const MAX_CONSTRUCTED_THREADS: usize = 8;
/// Fixed heapless envelope for distinct untyped retype sources. Keep this
/// aligned with the production boot manifest and hardware bring-up plan.
pub const MAX_RETYPE_WINDOWS: usize = 8;
pub const ROOT_CSPACE_LAYOUT_SLOTS: usize = 16;
pub const INITIAL_TIMESLICE_TICKS: u16 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstructorPhase {
    Reset,
    ObjectsRetyped,
    RootCspaceInstalled,
    ThreadsBound,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedCSpaceObject {
    pub descriptor: StaticKernelObjectDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedThreadObject {
    pub descriptor: StaticKernelObjectDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedEndpointObject {
    pub descriptor: StaticKernelObjectDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedNotificationObject {
    pub descriptor: StaticKernelObjectDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedMemoryRegionObject {
    pub descriptor: StaticKernelObjectDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedKernelObject {
    CSpace(TypedCSpaceObject),
    Thread(TypedThreadObject),
    Endpoint(TypedEndpointObject),
    Notification(TypedNotificationObject),
    MemoryRegion(TypedMemoryRegionObject),
}

impl TypedKernelObject {
    #[must_use]
    pub fn descriptor(&self) -> &StaticKernelObjectDescriptor {
        match self {
            Self::CSpace(object) => &object.descriptor,
            Self::Thread(object) => &object.descriptor,
            Self::Endpoint(object) => &object.descriptor,
            Self::Notification(object) => &object.descriptor,
            Self::MemoryRegion(object) => &object.descriptor,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstructedThread {
    pub descriptor: InitialThreadDescriptor,
    pub tcb: ThreadControlBlock,
    pub cspace_binding: ThreadCspaceBinding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelBootImage<
    const OBJECT_CAPACITY: usize,
    const THREAD_CAPACITY: usize,
    const RETYPE_CAPACITY: usize,
    const ROOT_SLOTS: usize,
> {
    pub manifest: KernelConstructorManifest,
    pub objects: Vec<TypedKernelObject, OBJECT_CAPACITY>,
    pub retyping_state: Vec<RetypingWindowDescriptor, RETYPE_CAPACITY>,
    pub root_cspace: RootCNodeLayout<ROOT_SLOTS>,
    pub threads: Vec<ConstructedThread, THREAD_CAPACITY>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelConstructor<
    const OBJECT_CAPACITY: usize,
    const THREAD_CAPACITY: usize,
    const RETYPE_CAPACITY: usize,
    const ROOT_SLOTS: usize,
> {
    phase: ConstructorPhase,
    objects: Vec<TypedKernelObject, OBJECT_CAPACITY>,
    retyping_state: Vec<RetypingWindowDescriptor, RETYPE_CAPACITY>,
    root_cspace: Option<RootCNodeLayout<ROOT_SLOTS>>,
    threads: Vec<ConstructedThread, THREAD_CAPACITY>,
    manifest: Option<KernelConstructorManifest>,
}

impl<
        const OBJECT_CAPACITY: usize,
        const THREAD_CAPACITY: usize,
        const RETYPE_CAPACITY: usize,
        const ROOT_SLOTS: usize,
    > Default for KernelConstructor<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>
{
    fn default() -> Self {
        Self {
            phase: ConstructorPhase::Reset,
            objects: Vec::new(),
            retyping_state: Vec::new(),
            root_cspace: None,
            threads: Vec::new(),
            manifest: None,
        }
    }
}

impl<
        const OBJECT_CAPACITY: usize,
        const THREAD_CAPACITY: usize,
        const RETYPE_CAPACITY: usize,
        const ROOT_SLOTS: usize,
    > KernelConstructor<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>
{
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn phase(&self) -> ConstructorPhase {
        self.phase
    }

    pub fn construct(
        &mut self,
        untyped_sources: &[UntypedMemoryDescriptor],
        retyped_objects: &[RetypedKernelObjectDescriptor],
        threads: &[InitialThreadDescriptor],
        capabilities: &[StaticCapabilityDescriptor],
    ) -> Result<
        KernelBootImage<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>,
        ConstructorError,
    > {
        self.reset();

        let special = self.build_retype_state(untyped_sources, retyped_objects)?;
        self.phase = ConstructorPhase::ObjectsRetyped;

        let root_cspace = self.build_root_cspace(&special, capabilities)?;
        self.root_cspace = Some(root_cspace.clone());
        self.phase = ConstructorPhase::RootCspaceInstalled;

        self.build_threads(&special, threads)?;
        self.phase = ConstructorPhase::ThreadsBound;

        let initial_thread = find_initial_thread(
            self.threads.iter().map(|thread| &thread.tcb),
            &special.initial_thread_id,
        )
        .map_err(|error| {
            match error {
            crate::sched::minimal_scheduler_transfer::MinimalSchedulerTransferError::InitialThreadNotFound {
                ..
            } => ConstructorError::InitialThreadDescriptorMissing {
                thread_object_id: special.initial_thread_id.clone(),
            },
            _ => ConstructorError::MissingInitialThread,
        }
        })?;
        let runnable_thread_count =
            count_runnable_threads(self.threads.iter().map(|thread| &thread.tcb));
        let boot_schedule_claim = boot_schedule_claim(initial_thread, runnable_thread_count)
            .map_err(ConstructorError::MinimalSchedulerTransfer)?;
        let manifest = KernelConstructorManifest {
            root_cspace_id: special.root_cspace_id.clone(),
            root_vspace_id: special.root_vspace_id.clone(),
            ipc_endpoint_id: special.ipc_endpoint_id.clone(),
            reply_endpoint_id: special.reply_endpoint_id.clone(),
            initial_thread_id: initial_thread.thread_object_id.clone(),
            initial_thread_name: initial_thread.thread_name.clone(),
            boot_schedule_claim,
            object_count: u16::try_from(self.objects.len()).map_err(|_| {
                ConstructorError::CountOutOfRange {
                    field: CountField::ObjectCount,
                    value: self.objects.len(),
                }
            })?,
            capability_count: u16::try_from(capabilities.len()).map_err(|_| {
                ConstructorError::CountOutOfRange {
                    field: CountField::CapabilityCount,
                    value: capabilities.len(),
                }
            })?,
            retype_source_count: u16::try_from(self.retyping_state.len()).map_err(|_| {
                ConstructorError::CountOutOfRange {
                    field: CountField::RetypeSourceCount,
                    value: self.retyping_state.len(),
                }
            })?,
        };
        self.manifest = Some(manifest.clone());
        self.phase = ConstructorPhase::Complete;

        Ok(KernelBootImage {
            manifest,
            objects: self.objects.clone(),
            retyping_state: self.retyping_state.clone(),
            root_cspace,
            threads: self.threads.clone(),
        })
    }

    fn reset(&mut self) {
        self.phase = ConstructorPhase::Reset;
        self.objects.clear();
        self.retyping_state.clear();
        self.root_cspace = None;
        self.threads.clear();
        self.manifest = None;
    }

    fn build_retype_state(
        &mut self,
        untyped_sources: &[UntypedMemoryDescriptor],
        retyped_objects: &[RetypedKernelObjectDescriptor],
    ) -> Result<SpecialObjectIds, ConstructorError> {
        if untyped_sources.is_empty() {
            return Err(ConstructorError::MissingUntypedSources);
        }

        let mut special = SpecialObjectIds::default();
        for source in untyped_sources {
            if self.find_window(&source.untyped_object_id).is_some() {
                return Err(ConstructorError::DuplicateUntypedSource {
                    untyped_object_id: source.untyped_object_id.clone(),
                });
            }

            self.retyping_state
                .push(RetypingWindowDescriptor {
                    untyped_object_id: source.untyped_object_id.clone(),
                    total_bytes: source.size_bytes,
                    consumed_bytes: 0,
                    remaining_bytes: source.size_bytes,
                    produced_objects: 0,
                })
                .map_err(|_| ConstructorError::RetypeWindowCapacityExceeded {
                    capacity: RETYPE_CAPACITY,
                })?;
        }

        for descriptor in retyped_objects {
            if self.find_object(&descriptor.object.object_id).is_some() {
                return Err(ConstructorError::DuplicateObjectId {
                    object_id: descriptor.object.object_id.clone(),
                });
            }

            validate_descriptor_shape(&descriptor.object)?;
            validate_role_kind(&descriptor.object, descriptor.role)?;
            special.observe(descriptor)?;

            let window_index = self
                .find_window_index(&descriptor.parent_untyped_id)
                .ok_or_else(|| ConstructorError::UnknownUntypedSource {
                    untyped_object_id: descriptor.parent_untyped_id.clone(),
                })?;
            let window = self
                .retyping_state
                .get_mut(window_index)
                .ok_or(ConstructorError::MissingUntypedSources)?;
            let next_consumed = window
                .consumed_bytes
                .checked_add(descriptor.object.size_bytes)
                .ok_or_else(|| ConstructorError::RetypeBudgetExceeded {
                    untyped_object_id: descriptor.parent_untyped_id.clone(),
                    requested_bytes: descriptor.object.size_bytes,
                    remaining_bytes: window.remaining_bytes,
                })?;
            if next_consumed > window.total_bytes {
                return Err(ConstructorError::RetypeBudgetExceeded {
                    untyped_object_id: descriptor.parent_untyped_id.clone(),
                    requested_bytes: descriptor.object.size_bytes,
                    remaining_bytes: window.remaining_bytes,
                });
            }
            window.consumed_bytes = next_consumed;
            window.remaining_bytes = window.total_bytes - next_consumed;
            window.produced_objects = window.produced_objects.saturating_add(1);

            self.objects
                .push(make_typed_object(&descriptor.object))
                .map_err(|_| ConstructorError::ObjectCapacityExceeded {
                    capacity: OBJECT_CAPACITY,
                })?;
        }

        special.validate()?;
        Ok(special)
    }

    fn build_root_cspace(
        &self,
        special: &SpecialObjectIds,
        capabilities: &[StaticCapabilityDescriptor],
    ) -> Result<RootCNodeLayout<ROOT_SLOTS>, ConstructorError> {
        let root_cspace_descriptor = self
            .find_object(&special.root_cspace_id)
            .ok_or_else(|| ConstructorError::UnknownObjectReference {
                object_id: special.root_cspace_id.clone(),
            })?
            .descriptor();
        if usize::from(root_cspace_descriptor.cap_slot_capacity) > ROOT_SLOTS {
            return Err(ConstructorError::RootCspaceExceedsStaticLayout {
                declared_slots: root_cspace_descriptor.cap_slot_capacity,
                layout_slots: ROOT_SLOTS,
            });
        }

        let mut layout = RootCNodeLayout::<ROOT_SLOTS>::new(special.root_cspace_id.clone())
            .map_err(ConstructorError::Layout)?;
        let mut seen_capabilities: Vec<CapabilityId, OBJECT_CAPACITY> = Vec::new();

        for descriptor in capabilities {
            if descriptor.cspace_object_id != special.root_cspace_id {
                continue;
            }

            if descriptor.slot_index >= root_cspace_descriptor.cap_slot_capacity {
                return Err(ConstructorError::CapabilitySlotOutOfRange {
                    cspace_object_id: descriptor.cspace_object_id.clone(),
                    slot_index: descriptor.slot_index,
                    capacity: root_cspace_descriptor.cap_slot_capacity,
                });
            }
            if !self.object_exists(&descriptor.target_object_id) {
                return Err(ConstructorError::UnknownObjectReference {
                    object_id: descriptor.target_object_id.clone(),
                });
            }
            if seen_capabilities.contains(&descriptor.capability_id) {
                return Err(ConstructorError::DuplicateCapabilityId {
                    capability_id: descriptor.capability_id.clone(),
                });
            }
            seen_capabilities
                .push(descriptor.capability_id.clone())
                .map_err(|_| ConstructorError::CapabilityCapacityExceeded {
                    capacity: OBJECT_CAPACITY,
                })?;

            let entry = CapabilitySlotEntry::from_descriptor(descriptor);
            match descriptor.slot_index {
                0 => layout
                    .install_fixed(RootCNodeSlot::CSpaceRoot, entry)
                    .map_err(ConstructorError::Layout)?,
                1 => layout
                    .install_fixed(RootCNodeSlot::VSpaceRoot, entry)
                    .map_err(ConstructorError::Layout)?,
                2 => layout
                    .install_fixed(RootCNodeSlot::IpcEndpoint, entry)
                    .map_err(ConstructorError::Layout)?,
                3 => layout
                    .install_fixed(RootCNodeSlot::Reply, entry)
                    .map_err(ConstructorError::Layout)?,
                _ => layout
                    .install_general(descriptor.slot_index, entry)
                    .map_err(ConstructorError::Layout)?,
            }
        }

        let _ = layout
            .validate_fastpath_contract()
            .map_err(ConstructorError::Lookup)?;
        validate_fixed_slot_target(
            &layout,
            RootCNodeSlot::CSpaceRoot,
            &special.root_cspace_id,
            CapabilityRights::full(),
        )?;
        validate_fixed_slot_target(
            &layout,
            RootCNodeSlot::VSpaceRoot,
            &special.root_vspace_id,
            CapabilityRights::read_only(),
        )?;
        validate_fixed_slot_target(
            &layout,
            RootCNodeSlot::IpcEndpoint,
            &special.ipc_endpoint_id,
            CapabilityRights::read_write(),
        )?;
        validate_fixed_slot_target(
            &layout,
            RootCNodeSlot::Reply,
            &special.reply_endpoint_id,
            CapabilityRights::read_write(),
        )?;

        Ok(layout)
    }

    fn build_threads(
        &mut self,
        special: &SpecialObjectIds,
        threads: &[InitialThreadDescriptor],
    ) -> Result<(), ConstructorError> {
        if threads.is_empty() {
            return Err(ConstructorError::MissingInitialThread);
        }

        let root_cspace = self
            .root_cspace
            .as_ref()
            .ok_or(ConstructorError::MissingRootCspace)?;

        for descriptor in threads {
            if descriptor.cspace_object_id != special.root_cspace_id {
                return Err(ConstructorError::ThreadBoundToUnexpectedCspace {
                    thread_name: descriptor.thread_name.clone(),
                    expected: special.root_cspace_id.clone(),
                    observed: descriptor.cspace_object_id.clone(),
                });
            }
            if !self.object_exists(&descriptor.thread_object_id) {
                return Err(ConstructorError::UnknownObjectReference {
                    object_id: descriptor.thread_object_id.clone(),
                });
            }
            let thread_object =
                self.find_object(&descriptor.thread_object_id)
                    .ok_or_else(|| ConstructorError::UnknownObjectReference {
                        object_id: descriptor.thread_object_id.clone(),
                    })?;
            if thread_object.descriptor().kind != KernelObjectKind::Thread {
                return Err(ConstructorError::WrongObjectKind {
                    object_id: descriptor.thread_object_id.clone(),
                    expected: KernelObjectKind::Thread,
                    actual: thread_object.descriptor().kind,
                });
            }

            let mut tcb = ThreadControlBlock::new(descriptor, INITIAL_TIMESLICE_TICKS)
                .map_err(ConstructorError::Thread)?;
            bind_fastpath_capabilities(&mut tcb, root_cspace)?;
            let binding = ThreadCspaceBinding::new(
                descriptor.thread_object_id.clone(),
                descriptor.cspace_object_id.clone(),
            );
            let _ = root_cspace
                .prepare_ipc_lookup(&binding)
                .map_err(ConstructorError::Lookup)?;

            self.threads
                .push(ConstructedThread {
                    descriptor: descriptor.clone(),
                    tcb,
                    cspace_binding: binding,
                })
                .map_err(|_| ConstructorError::ThreadCapacityExceeded {
                    capacity: THREAD_CAPACITY,
                })?;
        }

        if !self
            .threads
            .iter()
            .any(|thread| thread.descriptor.thread_object_id == special.initial_thread_id)
        {
            return Err(ConstructorError::InitialThreadDescriptorMissing {
                thread_object_id: special.initial_thread_id.clone(),
            });
        }

        Ok(())
    }

    fn find_object(&self, object_id: &KernelObjectId) -> Option<&TypedKernelObject> {
        self.objects
            .iter()
            .find(|object| object.descriptor().object_id == *object_id)
    }

    fn object_exists(&self, object_id: &KernelObjectId) -> bool {
        self.find_object(object_id).is_some()
    }

    fn find_window(&self, object_id: &KernelObjectId) -> Option<&RetypingWindowDescriptor> {
        self.retyping_state
            .iter()
            .find(|window| window.untyped_object_id == *object_id)
    }

    fn find_window_index(&self, object_id: &KernelObjectId) -> Option<usize> {
        self.retyping_state
            .iter()
            .position(|window| window.untyped_object_id == *object_id)
    }
}

pub type DefaultKernelConstructor = KernelConstructor<
    MAX_CONSTRUCTED_OBJECTS,
    MAX_CONSTRUCTED_THREADS,
    MAX_RETYPE_WINDOWS,
    ROOT_CSPACE_LAYOUT_SLOTS,
>;

pub fn construct_kernel(
    untyped_sources: &[UntypedMemoryDescriptor],
    retyped_objects: &[RetypedKernelObjectDescriptor],
    threads: &[InitialThreadDescriptor],
    capabilities: &[StaticCapabilityDescriptor],
) -> Result<
    KernelBootImage<
        MAX_CONSTRUCTED_OBJECTS,
        MAX_CONSTRUCTED_THREADS,
        MAX_RETYPE_WINDOWS,
        ROOT_CSPACE_LAYOUT_SLOTS,
    >,
    ConstructorError,
> {
    let mut constructor = DefaultKernelConstructor::new();
    constructor.construct(untyped_sources, retyped_objects, threads, capabilities)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountField {
    ObjectCount,
    CapabilityCount,
    RetypeSourceCount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstructorError {
    MissingUntypedSources,
    MissingRootCspace,
    MissingRootVspace,
    MissingInitialThread,
    MissingInitialIpcEndpoint,
    MissingInitialReplyEndpoint,
    DuplicateUntypedSource {
        untyped_object_id: KernelObjectId,
    },
    DuplicateObjectId {
        object_id: KernelObjectId,
    },
    DuplicateCapabilityId {
        capability_id: CapabilityId,
    },
    UnknownUntypedSource {
        untyped_object_id: KernelObjectId,
    },
    UnknownObjectReference {
        object_id: KernelObjectId,
    },
    WrongObjectKind {
        object_id: KernelObjectId,
        expected: KernelObjectKind,
        actual: KernelObjectKind,
    },
    InvalidRoleKind {
        object_id: KernelObjectId,
        role: ConstructorObjectRole,
        actual: KernelObjectKind,
    },
    InvalidObjectSize {
        object_id: KernelObjectId,
    },
    ZeroCapacityCspace {
        object_id: KernelObjectId,
    },
    NonCspaceHasSlots {
        object_id: KernelObjectId,
        kind: KernelObjectKind,
    },
    RetypeBudgetExceeded {
        untyped_object_id: KernelObjectId,
        requested_bytes: u32,
        remaining_bytes: u32,
    },
    CapabilitySlotOutOfRange {
        cspace_object_id: KernelObjectId,
        slot_index: u16,
        capacity: u16,
    },
    FixedSlotTargetMismatch {
        slot: RootCNodeSlot,
        expected: KernelObjectId,
        observed: KernelObjectId,
    },
    FixedSlotRightsMismatch {
        slot: RootCNodeSlot,
        expected: CapabilityRights,
        observed: CapabilityRights,
    },
    ThreadBoundToUnexpectedCspace {
        thread_name: ThreadName,
        expected: KernelObjectId,
        observed: KernelObjectId,
    },
    InitialThreadDescriptorMissing {
        thread_object_id: KernelObjectId,
    },
    RootCspaceExceedsStaticLayout {
        declared_slots: u16,
        layout_slots: usize,
    },
    CountOutOfRange {
        field: CountField,
        value: usize,
    },
    ObjectCapacityExceeded {
        capacity: usize,
    },
    ThreadCapacityExceeded {
        capacity: usize,
    },
    CapabilityCapacityExceeded {
        capacity: usize,
    },
    RetypeWindowCapacityExceeded {
        capacity: usize,
    },
    Layout(CspaceLayoutError),
    Lookup(CspaceLookupError),
    Thread(TcbError),
    MinimalSchedulerTransfer(
        crate::sched::minimal_scheduler_transfer::MinimalSchedulerTransferError,
    ),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SpecialObjectIds {
    root_cspace_id: KernelObjectId,
    root_vspace_id: KernelObjectId,
    initial_thread_id: KernelObjectId,
    ipc_endpoint_id: KernelObjectId,
    reply_endpoint_id: KernelObjectId,
    seen_root_cspace: bool,
    seen_root_vspace: bool,
    seen_initial_thread: bool,
    seen_ipc_endpoint: bool,
    seen_reply_endpoint: bool,
}

impl Default for SpecialObjectIds {
    fn default() -> Self {
        Self {
            root_cspace_id: KernelObjectId::new(),
            root_vspace_id: KernelObjectId::new(),
            initial_thread_id: KernelObjectId::new(),
            ipc_endpoint_id: KernelObjectId::new(),
            reply_endpoint_id: KernelObjectId::new(),
            seen_root_cspace: false,
            seen_root_vspace: false,
            seen_initial_thread: false,
            seen_ipc_endpoint: false,
            seen_reply_endpoint: false,
        }
    }
}

impl SpecialObjectIds {
    fn observe(
        &mut self,
        descriptor: &RetypedKernelObjectDescriptor,
    ) -> Result<(), ConstructorError> {
        match descriptor.role {
            ConstructorObjectRole::RootCspace => {
                if self.seen_root_cspace {
                    return Err(ConstructorError::DuplicateObjectId {
                        object_id: descriptor.object.object_id.clone(),
                    });
                }
                self.root_cspace_id = descriptor.object.object_id.clone();
                self.seen_root_cspace = true;
            }
            ConstructorObjectRole::RootVSpace => {
                if self.seen_root_vspace {
                    return Err(ConstructorError::DuplicateObjectId {
                        object_id: descriptor.object.object_id.clone(),
                    });
                }
                self.root_vspace_id = descriptor.object.object_id.clone();
                self.seen_root_vspace = true;
            }
            ConstructorObjectRole::InitialThread => {
                if self.seen_initial_thread {
                    return Err(ConstructorError::DuplicateObjectId {
                        object_id: descriptor.object.object_id.clone(),
                    });
                }
                self.initial_thread_id = descriptor.object.object_id.clone();
                self.seen_initial_thread = true;
            }
            ConstructorObjectRole::InitialIpcEndpoint => {
                if self.seen_ipc_endpoint {
                    return Err(ConstructorError::DuplicateObjectId {
                        object_id: descriptor.object.object_id.clone(),
                    });
                }
                self.ipc_endpoint_id = descriptor.object.object_id.clone();
                self.seen_ipc_endpoint = true;
            }
            ConstructorObjectRole::InitialReplyEndpoint => {
                if self.seen_reply_endpoint {
                    return Err(ConstructorError::DuplicateObjectId {
                        object_id: descriptor.object.object_id.clone(),
                    });
                }
                self.reply_endpoint_id = descriptor.object.object_id.clone();
                self.seen_reply_endpoint = true;
            }
            ConstructorObjectRole::General => {}
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), ConstructorError> {
        if !self.seen_root_cspace {
            return Err(ConstructorError::MissingRootCspace);
        }
        if !self.seen_root_vspace {
            return Err(ConstructorError::MissingRootVspace);
        }
        if !self.seen_initial_thread {
            return Err(ConstructorError::MissingInitialThread);
        }
        if !self.seen_ipc_endpoint {
            return Err(ConstructorError::MissingInitialIpcEndpoint);
        }
        if !self.seen_reply_endpoint {
            return Err(ConstructorError::MissingInitialReplyEndpoint);
        }
        Ok(())
    }
}

fn make_typed_object(descriptor: &StaticKernelObjectDescriptor) -> TypedKernelObject {
    match descriptor.kind {
        KernelObjectKind::CSpace => TypedKernelObject::CSpace(TypedCSpaceObject {
            descriptor: descriptor.clone(),
        }),
        KernelObjectKind::Thread => TypedKernelObject::Thread(TypedThreadObject {
            descriptor: descriptor.clone(),
        }),
        KernelObjectKind::Endpoint => TypedKernelObject::Endpoint(TypedEndpointObject {
            descriptor: descriptor.clone(),
        }),
        KernelObjectKind::Notification => {
            TypedKernelObject::Notification(TypedNotificationObject {
                descriptor: descriptor.clone(),
            })
        }
        KernelObjectKind::MemoryRegion => {
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor.clone(),
            })
        }
    }
}

fn validate_descriptor_shape(
    descriptor: &StaticKernelObjectDescriptor,
) -> Result<(), ConstructorError> {
    if descriptor.size_bytes == 0 {
        return Err(ConstructorError::InvalidObjectSize {
            object_id: descriptor.object_id.clone(),
        });
    }
    if descriptor.kind == KernelObjectKind::CSpace && descriptor.cap_slot_capacity == 0 {
        return Err(ConstructorError::ZeroCapacityCspace {
            object_id: descriptor.object_id.clone(),
        });
    }
    if descriptor.kind != KernelObjectKind::CSpace && descriptor.cap_slot_capacity != 0 {
        return Err(ConstructorError::NonCspaceHasSlots {
            object_id: descriptor.object_id.clone(),
            kind: descriptor.kind,
        });
    }
    Ok(())
}

fn validate_role_kind(
    descriptor: &StaticKernelObjectDescriptor,
    role: ConstructorObjectRole,
) -> Result<(), ConstructorError> {
    let valid = match role {
        ConstructorObjectRole::RootCspace => descriptor.kind == KernelObjectKind::CSpace,
        ConstructorObjectRole::RootVSpace => descriptor.kind == KernelObjectKind::MemoryRegion,
        ConstructorObjectRole::InitialThread => descriptor.kind == KernelObjectKind::Thread,
        ConstructorObjectRole::InitialIpcEndpoint | ConstructorObjectRole::InitialReplyEndpoint => {
            descriptor.kind == KernelObjectKind::Endpoint
        }
        ConstructorObjectRole::General => true,
    };

    if valid {
        Ok(())
    } else {
        Err(ConstructorError::InvalidRoleKind {
            object_id: descriptor.object_id.clone(),
            role,
            actual: descriptor.kind,
        })
    }
}

fn validate_fixed_slot_target<const ROOT_SLOTS: usize>(
    layout: &RootCNodeLayout<ROOT_SLOTS>,
    slot: RootCNodeSlot,
    expected_object_id: &KernelObjectId,
    expected_rights: CapabilityRights,
) -> Result<(), ConstructorError> {
    let entry = layout
        .lookup_fixed(slot)
        .map_err(ConstructorError::Lookup)?;
    if entry.target_object_id != *expected_object_id {
        return Err(ConstructorError::FixedSlotTargetMismatch {
            slot,
            expected: expected_object_id.clone(),
            observed: entry.target_object_id.clone(),
        });
    }
    if entry.rights != expected_rights {
        return Err(ConstructorError::FixedSlotRightsMismatch {
            slot,
            expected: expected_rights,
            observed: entry.rights,
        });
    }
    Ok(())
}

fn bind_fastpath_capabilities<const ROOT_SLOTS: usize>(
    tcb: &mut ThreadControlBlock,
    root_cspace: &RootCNodeLayout<ROOT_SLOTS>,
) -> Result<(), ConstructorError> {
    let cspace_root = root_cspace
        .lookup_fixed(RootCNodeSlot::CSpaceRoot)
        .map_err(ConstructorError::Lookup)?;
    tcb.bind_fastpath_capability(
        FastpathCapabilitySlot::CSpaceRoot,
        FastpathCapability {
            capability_id: cspace_root.capability_id.clone(),
            target_object_id: cspace_root.target_object_id.clone(),
            rights: cspace_root.rights,
            issued_epoch: 0,
            revoked_at_epoch: None,
        },
    );

    let vspace_root = root_cspace
        .lookup_fixed(RootCNodeSlot::VSpaceRoot)
        .map_err(ConstructorError::Lookup)?;
    tcb.bind_fastpath_capability(
        FastpathCapabilitySlot::VSpaceRoot,
        FastpathCapability {
            capability_id: vspace_root.capability_id.clone(),
            target_object_id: vspace_root.target_object_id.clone(),
            rights: vspace_root.rights,
            issued_epoch: 0,
            revoked_at_epoch: None,
        },
    );

    let ipc_endpoint = root_cspace
        .lookup_fixed(RootCNodeSlot::IpcEndpoint)
        .map_err(ConstructorError::Lookup)?;
    tcb.bind_fastpath_capability(
        FastpathCapabilitySlot::IpcEndpoint,
        FastpathCapability {
            capability_id: ipc_endpoint.capability_id.clone(),
            target_object_id: ipc_endpoint.target_object_id.clone(),
            rights: ipc_endpoint.rights,
            issued_epoch: 0,
            revoked_at_epoch: None,
        },
    );

    let reply_endpoint = root_cspace
        .lookup_fixed(RootCNodeSlot::Reply)
        .map_err(ConstructorError::Lookup)?;
    tcb.bind_fastpath_capability(
        FastpathCapabilitySlot::Reply,
        FastpathCapability {
            capability_id: reply_endpoint.capability_id.clone(),
            target_object_id: reply_endpoint.target_object_id.clone(),
            rights: reply_endpoint.rights,
            issued_epoch: 0,
            revoked_at_epoch: None,
        },
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{construct_kernel, ConstructorError, DefaultKernelConstructor};
    use crate::cap::bounded_cspace_layout::RootCNodeSlot;
    use crate::mem::tcb_context_core::FastpathCapabilitySlot;
    use crate::microkernel_contracts::{
        parse_capability_id, parse_kernel_object_id, parse_thread_name,
        scheduler_transfer::RunnableThreadState, CapabilityRights, ConstructorObjectRole,
        InitialThreadDescriptor, KernelObjectKind, RetypedKernelObjectDescriptor,
        StaticCapabilityDescriptor, StaticKernelObjectDescriptor, UntypedMemoryDescriptor,
    };

    #[test]
    fn constructor_materializes_boot_image_and_fastpath_bindings() {
        let image = match construct_kernel(
            &untyped_sources(),
            &retyped_objects(),
            &initial_threads(),
            &capabilities(),
        ) {
            Ok(image) => image,
            Err(error) => panic!("constructor should succeed: {error:?}"),
        };

        assert_eq!(image.manifest.root_cspace_id, object_id("root-cspace"));
        assert_eq!(image.manifest.root_vspace_id, object_id("root-vspace"));
        assert_eq!(image.manifest.initial_thread_id, object_id("init-thread"));
        assert_eq!(
            image.manifest.boot_schedule_claim.initial_thread_id,
            object_id("init-thread")
        );
        assert_eq!(image.manifest.boot_schedule_claim.runnable_thread_count, 1);
        assert_eq!(
            image.manifest.boot_schedule_claim.selected_thread.state,
            RunnableThreadState::Ready
        );
        assert_eq!(image.objects.len(), 6);
        assert_eq!(image.retyping_state.len(), 2);
        assert_eq!(image.retyping_state[0].consumed_bytes, 8192);
        assert_eq!(image.retyping_state[1].consumed_bytes, 10240);

        let root_cap = match image.root_cspace.lookup_fixed(RootCNodeSlot::CSpaceRoot) {
            Ok(capability) => capability,
            Err(error) => panic!("root slot should resolve: {error:?}"),
        };
        assert_eq!(root_cap.target_object_id, object_id("root-cspace"));

        let initial_thread = &image.threads[0];
        match initial_thread
            .tcb
            .fastpath_caps
            .get(FastpathCapabilitySlot::IpcEndpoint)
        {
            Some(capability) => assert_eq!(capability.target_object_id, object_id("ipc-endpoint")),
            None => panic!("ipc fastpath capability should be bound"),
        }
        match initial_thread
            .tcb
            .fastpath_caps
            .get(FastpathCapabilitySlot::Reply)
        {
            Some(capability) => {
                assert_eq!(capability.target_object_id, object_id("reply-endpoint"))
            }
            None => panic!("reply fastpath capability should be bound"),
        }
    }

    #[test]
    fn constructor_uses_declared_initial_thread_instead_of_input_order() {
        let second_thread = InitialThreadDescriptor {
            thread_object_id: object_id("worker-thread"),
            thread_name: thread_name("worker"),
            entry_point: 0xa000,
            stack_pointer: 0xb000,
            priority: 4,
            cspace_object_id: object_id("root-cspace"),
        };
        let threads = [second_thread, initial_threads()[0].clone()];

        let image = match construct_kernel(
            &untyped_sources(),
            &[
                retyped_objects()[0].clone(),
                retyped_objects()[1].clone(),
                retyped_objects()[2].clone(),
                retyped_objects()[3].clone(),
                retyped_objects()[4].clone(),
                retyped_objects()[5].clone(),
                retype(
                    "untyped-b",
                    "worker-thread",
                    KernelObjectKind::Thread,
                    4096,
                    0,
                    ConstructorObjectRole::General,
                ),
            ],
            &threads,
            &capabilities(),
        ) {
            Ok(image) => image,
            Err(error) => panic!("constructor should succeed: {error:?}"),
        };

        assert_eq!(image.manifest.initial_thread_id, object_id("init-thread"));
        assert_eq!(
            image
                .manifest
                .boot_schedule_claim
                .selected_thread
                .thread_object_id,
            object_id("init-thread")
        );
        assert_eq!(image.manifest.boot_schedule_claim.runnable_thread_count, 2);
    }

    #[test]
    fn constructor_rejects_retype_budget_overrun() {
        let mut oversized = retyped_objects();
        oversized[0].object.size_bytes = 20 * 1024;

        let error = match construct_kernel(
            &untyped_sources(),
            &oversized,
            &initial_threads(),
            &capabilities(),
        ) {
            Ok(_) => panic!("constructor should reject oversized retype"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            ConstructorError::RetypeBudgetExceeded {
                untyped_object_id: object_id("untyped-a"),
                requested_bytes: 20 * 1024,
                remaining_bytes: 16 * 1024,
            }
        );
    }

    #[test]
    fn constructor_rejects_fixed_slot_target_mismatch() {
        let mut capabilities = capabilities();
        capabilities[1].target_object_id = object_id("notify-1");

        let error = match construct_kernel(
            &untyped_sources(),
            &retyped_objects(),
            &initial_threads(),
            &capabilities,
        ) {
            Ok(_) => panic!("constructor should reject mismatched vspace slot"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            ConstructorError::FixedSlotTargetMismatch {
                slot: RootCNodeSlot::VSpaceRoot,
                expected: object_id("root-vspace"),
                observed: object_id("notify-1"),
            }
        );
    }

    #[test]
    fn constructor_rejects_thread_bound_outside_root_cspace() {
        let mut threads = initial_threads();
        threads[0].cspace_object_id = object_id("other-cspace");

        let error = match DefaultKernelConstructor::new().construct(
            &untyped_sources(),
            &retyped_objects(),
            &threads,
            &capabilities(),
        ) {
            Ok(_) => panic!("constructor should reject foreign cspace binding"),
            Err(error) => error,
        };

        match error {
            ConstructorError::ThreadBoundToUnexpectedCspace {
                expected, observed, ..
            } => {
                assert_eq!(expected, object_id("root-cspace"));
                assert_eq!(observed, object_id("other-cspace"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn constructor_fails_closed_when_object_capacity_is_undersized() {
        type UndersizedObjectConstructor = super::KernelConstructor<5, 8, 8, 16>;

        let error = match UndersizedObjectConstructor::new().construct(
            &untyped_sources(),
            &retyped_objects(),
            &initial_threads(),
            &capabilities(),
        ) {
            Ok(_) => panic!("constructor should reject undersized object capacity"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            ConstructorError::ObjectCapacityExceeded { capacity: 5 }
        );
    }

    #[test]
    fn constructor_fails_closed_when_retype_window_capacity_is_undersized() {
        type UndersizedRetypeConstructor = super::KernelConstructor<32, 8, 1, 16>;

        let error = match UndersizedRetypeConstructor::new().construct(
            &untyped_sources(),
            &retyped_objects(),
            &initial_threads(),
            &capabilities(),
        ) {
            Ok(_) => panic!("constructor should reject undersized retype capacity"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            ConstructorError::RetypeWindowCapacityExceeded { capacity: 1 }
        );
    }

    #[test]
    fn default_heapless_capacities_cover_reference_boot_fixture() {
        assert!(retyped_objects().len() <= super::MAX_CONSTRUCTED_OBJECTS);
        assert!(initial_threads().len() <= super::MAX_CONSTRUCTED_THREADS);
        assert!(untyped_sources().len() <= super::MAX_RETYPE_WINDOWS);
    }

    fn untyped_sources() -> [UntypedMemoryDescriptor; 2] {
        [
            UntypedMemoryDescriptor {
                untyped_object_id: object_id("untyped-a"),
                size_bytes: 16 * 1024,
            },
            UntypedMemoryDescriptor {
                untyped_object_id: object_id("untyped-b"),
                size_bytes: 16 * 1024,
            },
        ]
    }

    fn retyped_objects() -> [RetypedKernelObjectDescriptor; 6] {
        [
            retype(
                "untyped-a",
                "root-cspace",
                KernelObjectKind::CSpace,
                4096,
                8,
                ConstructorObjectRole::RootCspace,
            ),
            retype(
                "untyped-a",
                "root-vspace",
                KernelObjectKind::MemoryRegion,
                4096,
                0,
                ConstructorObjectRole::RootVSpace,
            ),
            retype(
                "untyped-b",
                "init-thread",
                KernelObjectKind::Thread,
                4096,
                0,
                ConstructorObjectRole::InitialThread,
            ),
            retype(
                "untyped-b",
                "ipc-endpoint",
                KernelObjectKind::Endpoint,
                2048,
                0,
                ConstructorObjectRole::InitialIpcEndpoint,
            ),
            retype(
                "untyped-b",
                "reply-endpoint",
                KernelObjectKind::Endpoint,
                2048,
                0,
                ConstructorObjectRole::InitialReplyEndpoint,
            ),
            retype(
                "untyped-b",
                "notify-1",
                KernelObjectKind::Notification,
                2048,
                0,
                ConstructorObjectRole::General,
            ),
        ]
    }

    fn initial_threads() -> [InitialThreadDescriptor; 1] {
        [InitialThreadDescriptor {
            thread_object_id: object_id("init-thread"),
            thread_name: thread_name("bootstrap"),
            entry_point: 0x8000,
            stack_pointer: 0x9000,
            priority: 8,
            cspace_object_id: object_id("root-cspace"),
        }]
    }

    fn capabilities() -> [StaticCapabilityDescriptor; 5] {
        [
            capability(
                "cap-root",
                "root-cspace",
                0,
                "root-cspace",
                CapabilityRights::full(),
            ),
            capability(
                "cap-vspace",
                "root-cspace",
                1,
                "root-vspace",
                CapabilityRights::read_only(),
            ),
            capability(
                "cap-ipc",
                "root-cspace",
                2,
                "ipc-endpoint",
                CapabilityRights::read_write(),
            ),
            capability(
                "cap-reply",
                "root-cspace",
                3,
                "reply-endpoint",
                CapabilityRights::read_write(),
            ),
            capability(
                "cap-notify",
                "root-cspace",
                4,
                "notify-1",
                CapabilityRights::read_only(),
            ),
        ]
    }

    fn retype(
        parent_untyped_id: &str,
        object_id_value: &str,
        kind: KernelObjectKind,
        size_bytes: u32,
        cap_slot_capacity: u16,
        role: ConstructorObjectRole,
    ) -> RetypedKernelObjectDescriptor {
        RetypedKernelObjectDescriptor {
            parent_untyped_id: object_id(parent_untyped_id),
            object: StaticKernelObjectDescriptor {
                object_id: object_id(object_id_value),
                kind,
                size_bytes,
                cap_slot_capacity,
            },
            role,
        }
    }

    fn capability(
        capability_id_value: &str,
        cspace_id: &str,
        slot_index: u16,
        target_object_id: &str,
        rights: CapabilityRights,
    ) -> StaticCapabilityDescriptor {
        StaticCapabilityDescriptor {
            capability_id: capability_id(capability_id_value),
            cspace_object_id: object_id(cspace_id),
            slot_index,
            target_object_id: object_id(target_object_id),
            rights,
        }
    }

    fn object_id(value: &str) -> crate::microkernel_contracts::KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(id) => id,
            Err(error) => panic!("valid object id expected: {error:?}"),
        }
    }

    fn capability_id(value: &str) -> crate::microkernel_contracts::CapabilityId {
        match parse_capability_id(value) {
            Ok(id) => id,
            Err(error) => panic!("valid capability id expected: {error:?}"),
        }
    }

    fn thread_name(value: &str) -> crate::microkernel_contracts::ThreadName {
        match parse_thread_name(value) {
            Ok(name) => name,
            Err(error) => panic!("valid thread name expected: {error:?}"),
        }
    }
}
