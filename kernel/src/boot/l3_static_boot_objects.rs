#![forbid(unsafe_code)]

use crate::microkernel_contracts::{
    CapabilityId, CapabilityRights, InitialThreadDescriptor, KernelObjectId, KernelObjectKind,
    StaticCapabilityDescriptor, StaticKernelObjectDescriptor, ThreadName,
};
use heapless::Vec;

pub const MAX_STATIC_OBJECTS: usize = 32;
pub const MAX_INITIAL_THREADS: usize = 8;
pub const MAX_CAPABILITY_SLOTS: usize = 64;
pub const MAX_THREAD_PRIORITY: u8 = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootPhase {
    Reset,
    ObjectsConstructed,
    ThreadsInitialized,
    CapabilitiesInstalled,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootObjectRecord {
    pub descriptor: StaticKernelObjectDescriptor,
    pub capabilities_installed: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialThreadState {
    Ready,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialThreadRecord {
    pub descriptor: InitialThreadDescriptor,
    pub state: InitialThreadState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySlotRecord {
    pub descriptor: StaticCapabilityDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootSummary {
    pub root_cspace_id: KernelObjectId,
    pub first_thread_name: ThreadName,
    pub objects_constructed: usize,
    pub threads_initialized: usize,
    pub capabilities_installed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticKernel<
    const OBJECT_CAPACITY: usize,
    const THREAD_CAPACITY: usize,
    const SLOT_CAPACITY: usize,
> {
    phase: BootPhase,
    root_cspace_id: Option<KernelObjectId>,
    first_thread_name: Option<ThreadName>,
    objects: Vec<BootObjectRecord, OBJECT_CAPACITY>,
    threads: Vec<InitialThreadRecord, THREAD_CAPACITY>,
    capability_slots: Vec<CapabilitySlotRecord, SLOT_CAPACITY>,
}

impl<const OBJECT_CAPACITY: usize, const THREAD_CAPACITY: usize, const SLOT_CAPACITY: usize> Default
    for StaticKernel<OBJECT_CAPACITY, THREAD_CAPACITY, SLOT_CAPACITY>
{
    fn default() -> Self {
        Self {
            phase: BootPhase::Reset,
            root_cspace_id: None,
            first_thread_name: None,
            objects: Vec::new(),
            threads: Vec::new(),
            capability_slots: Vec::new(),
        }
    }
}

impl<const OBJECT_CAPACITY: usize, const THREAD_CAPACITY: usize, const SLOT_CAPACITY: usize>
    StaticKernel<OBJECT_CAPACITY, THREAD_CAPACITY, SLOT_CAPACITY>
{
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn boot(
        &mut self,
        objects: &[StaticKernelObjectDescriptor],
        threads: &[InitialThreadDescriptor],
        capabilities: &[StaticCapabilityDescriptor],
    ) -> Result<BootSummary, BootError> {
        // Boot failures reset in-memory construction state so tests and higher layers never
        // observe a partially initialized kernel image. Production boot code should treat any
        // returned error as fatal and transfer directly into the platform halt path.
        self.reset();
        if let Err(error) = self.construct_objects(objects) {
            self.reset();
            return Err(error);
        }
        if let Err(error) = self.initialize_threads(threads) {
            self.reset();
            return Err(error);
        }
        if let Err(error) = self.install_capabilities(capabilities) {
            self.reset();
            return Err(error);
        }
        self.phase = BootPhase::Complete;

        let root_cspace_id = self
            .root_cspace_id
            .clone()
            .ok_or(BootError::MissingRootCSpace)?;
        let first_thread_name = self
            .first_thread_name
            .clone()
            .ok_or(BootError::MissingInitialThread)?;

        Ok(BootSummary {
            root_cspace_id,
            first_thread_name,
            objects_constructed: self.objects.len(),
            threads_initialized: self.threads.len(),
            capabilities_installed: self.capability_slots.len(),
        })
    }

    #[must_use]
    pub fn phase(&self) -> BootPhase {
        self.phase
    }

    #[must_use]
    pub fn objects(&self) -> &[BootObjectRecord] {
        self.objects.as_slice()
    }

    #[must_use]
    pub fn threads(&self) -> &[InitialThreadRecord] {
        self.threads.as_slice()
    }

    #[must_use]
    pub fn capability_slots(&self) -> &[CapabilitySlotRecord] {
        self.capability_slots.as_slice()
    }

    fn reset(&mut self) {
        self.phase = BootPhase::Reset;
        self.root_cspace_id = None;
        self.first_thread_name = None;
        self.objects.clear();
        self.threads.clear();
        self.capability_slots.clear();
    }

    fn construct_objects(
        &mut self,
        objects: &[StaticKernelObjectDescriptor],
    ) -> Result<(), BootError> {
        for descriptor in objects {
            if self.find_object(&descriptor.object_id).is_some() {
                return Err(BootError::DuplicateObjectId {
                    object_id: descriptor.object_id.clone(),
                });
            }

            if descriptor.kind == KernelObjectKind::CSpace && descriptor.cap_slot_capacity == 0 {
                return Err(BootError::ZeroCapacityCSpace {
                    object_id: descriptor.object_id.clone(),
                });
            }

            if descriptor.kind != KernelObjectKind::CSpace && descriptor.cap_slot_capacity != 0 {
                return Err(BootError::NonCSpaceHasSlotCapacity {
                    object_id: descriptor.object_id.clone(),
                    kind: descriptor.kind,
                });
            }

            if self.root_cspace_id.is_none() && descriptor.kind == KernelObjectKind::CSpace {
                self.root_cspace_id = Some(descriptor.object_id.clone());
            }

            self.objects
                .push(BootObjectRecord {
                    descriptor: descriptor.clone(),
                    capabilities_installed: 0,
                })
                .map_err(|_| BootError::ObjectCapacityExceeded {
                    capacity: OBJECT_CAPACITY,
                })?;
        }

        if self.root_cspace_id.is_none() {
            return Err(BootError::MissingRootCSpace);
        }

        self.phase = BootPhase::ObjectsConstructed;
        Ok(())
    }

    fn initialize_threads(&mut self, threads: &[InitialThreadDescriptor]) -> Result<(), BootError> {
        if threads.is_empty() {
            return Err(BootError::MissingInitialThread);
        }

        for descriptor in threads {
            let thread_object =
                self.find_object(&descriptor.thread_object_id)
                    .ok_or_else(|| BootError::UnknownObjectReference {
                        object_id: descriptor.thread_object_id.clone(),
                    })?;
            if thread_object.descriptor.kind != KernelObjectKind::Thread {
                return Err(BootError::WrongObjectKind {
                    object_id: descriptor.thread_object_id.clone(),
                    expected: KernelObjectKind::Thread,
                    actual: thread_object.descriptor.kind,
                });
            }

            let cspace_object =
                self.find_object(&descriptor.cspace_object_id)
                    .ok_or_else(|| BootError::UnknownObjectReference {
                        object_id: descriptor.cspace_object_id.clone(),
                    })?;
            if cspace_object.descriptor.kind != KernelObjectKind::CSpace {
                return Err(BootError::WrongObjectKind {
                    object_id: descriptor.cspace_object_id.clone(),
                    expected: KernelObjectKind::CSpace,
                    actual: cspace_object.descriptor.kind,
                });
            }

            if self
                .threads
                .iter()
                .any(|thread| thread.descriptor.thread_object_id == descriptor.thread_object_id)
            {
                return Err(BootError::DuplicateInitialThreadObject {
                    object_id: descriptor.thread_object_id.clone(),
                });
            }

            if descriptor.priority > MAX_THREAD_PRIORITY {
                return Err(BootError::InvalidThreadPriority {
                    thread_name: descriptor.thread_name.clone(),
                    priority: descriptor.priority,
                    max_priority: MAX_THREAD_PRIORITY,
                });
            }

            if self.first_thread_name.is_none() {
                self.first_thread_name = Some(descriptor.thread_name.clone());
            }

            self.threads
                .push(InitialThreadRecord {
                    descriptor: descriptor.clone(),
                    state: InitialThreadState::Ready,
                })
                .map_err(|_| BootError::ThreadCapacityExceeded {
                    capacity: THREAD_CAPACITY,
                })?;
        }

        self.phase = BootPhase::ThreadsInitialized;
        Ok(())
    }

    fn install_capabilities(
        &mut self,
        capabilities: &[StaticCapabilityDescriptor],
    ) -> Result<(), BootError> {
        for descriptor in capabilities {
            let target_object =
                self.find_object(&descriptor.target_object_id)
                    .ok_or_else(|| BootError::UnknownObjectReference {
                        object_id: descriptor.target_object_id.clone(),
                    })?;
            let _ = target_object;

            let cspace_index = self
                .find_object_index(&descriptor.cspace_object_id)
                .ok_or_else(|| BootError::UnknownObjectReference {
                    object_id: descriptor.cspace_object_id.clone(),
                })?;
            let cspace_kind = self.objects[cspace_index].descriptor.kind;
            if cspace_kind != KernelObjectKind::CSpace {
                return Err(BootError::WrongObjectKind {
                    object_id: descriptor.cspace_object_id.clone(),
                    expected: KernelObjectKind::CSpace,
                    actual: cspace_kind,
                });
            }

            if self
                .capability_slots
                .iter()
                .any(|slot| slot.descriptor.capability_id == descriptor.capability_id)
            {
                return Err(BootError::DuplicateCapabilityId {
                    capability_id: descriptor.capability_id.clone(),
                });
            }

            if self.capability_slot_occupied(&descriptor.cspace_object_id, descriptor.slot_index) {
                return Err(BootError::CapabilitySlotOccupied {
                    cspace_object_id: descriptor.cspace_object_id.clone(),
                    slot_index: descriptor.slot_index,
                });
            }

            let cspace_capacity = self.objects[cspace_index].descriptor.cap_slot_capacity;
            if descriptor.slot_index >= cspace_capacity {
                return Err(BootError::CapabilitySlotOutOfRange {
                    cspace_object_id: descriptor.cspace_object_id.clone(),
                    slot_index: descriptor.slot_index,
                    capacity: cspace_capacity,
                });
            }

            self.capability_slots
                .push(CapabilitySlotRecord {
                    descriptor: descriptor.clone(),
                })
                .map_err(|_| BootError::CapabilityTableCapacityExceeded {
                    capacity: SLOT_CAPACITY,
                })?;

            let object_record = self
                .objects
                .get_mut(cspace_index)
                .ok_or(BootError::MissingRootCSpace)?;
            object_record.capabilities_installed =
                object_record.capabilities_installed.saturating_add(1);
        }

        self.phase = BootPhase::CapabilitiesInstalled;
        Ok(())
    }

    fn find_object(&self, object_id: &KernelObjectId) -> Option<&BootObjectRecord> {
        self.objects
            .iter()
            .find(|record| record.descriptor.object_id == *object_id)
    }

    fn find_object_index(&self, object_id: &KernelObjectId) -> Option<usize> {
        self.objects
            .iter()
            .position(|record| record.descriptor.object_id == *object_id)
    }

    fn capability_slot_occupied(&self, cspace_object_id: &KernelObjectId, slot_index: u16) -> bool {
        self.capability_slots.iter().any(|slot| {
            slot.descriptor.cspace_object_id == *cspace_object_id
                && slot.descriptor.slot_index == slot_index
        })
    }
}

pub type DefaultStaticKernel =
    StaticKernel<MAX_STATIC_OBJECTS, MAX_INITIAL_THREADS, MAX_CAPABILITY_SLOTS>;

pub fn kernel_main(
    objects: &[StaticKernelObjectDescriptor],
    threads: &[InitialThreadDescriptor],
    capabilities: &[StaticCapabilityDescriptor],
) -> Result<(DefaultStaticKernel, BootSummary), BootError> {
    // `kernel_main` is the final validation boundary for static boot descriptors.
    // Downstream architecture must map `Err(BootError)` to a hard halt rather than a retry loop.
    let mut kernel = DefaultStaticKernel::new();
    let summary = kernel.boot(objects, threads, capabilities)?;
    Ok((kernel, summary))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootError {
    MissingRootCSpace,
    MissingInitialThread,
    DuplicateObjectId {
        object_id: KernelObjectId,
    },
    DuplicateInitialThreadObject {
        object_id: KernelObjectId,
    },
    DuplicateCapabilityId {
        capability_id: CapabilityId,
    },
    UnknownObjectReference {
        object_id: KernelObjectId,
    },
    WrongObjectKind {
        object_id: KernelObjectId,
        expected: KernelObjectKind,
        actual: KernelObjectKind,
    },
    InvalidThreadPriority {
        thread_name: ThreadName,
        priority: u8,
        max_priority: u8,
    },
    ZeroCapacityCSpace {
        object_id: KernelObjectId,
    },
    NonCSpaceHasSlotCapacity {
        object_id: KernelObjectId,
        kind: KernelObjectKind,
    },
    CapabilitySlotOccupied {
        cspace_object_id: KernelObjectId,
        slot_index: u16,
    },
    CapabilitySlotOutOfRange {
        cspace_object_id: KernelObjectId,
        slot_index: u16,
        capacity: u16,
    },
    ObjectCapacityExceeded {
        capacity: usize,
    },
    ThreadCapacityExceeded {
        capacity: usize,
    },
    CapabilityTableCapacityExceeded {
        capacity: usize,
    },
}

#[must_use]
pub const fn thread_launch_rights() -> CapabilityRights {
    CapabilityRights::thread_launch()
}

#[must_use]
pub const fn read_write_rights() -> CapabilityRights {
    CapabilityRights::read_write()
}
