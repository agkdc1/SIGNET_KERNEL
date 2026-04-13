#![forbid(unsafe_code)]
#![cfg_attr(any(target_arch = "riscv32", target_arch = "riscv64"), no_std)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![cfg_attr(
    test,
    allow(
        clippy::cast_possible_truncation,
        clippy::manual_let_else,
        clippy::too_many_lines
    )
)]

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate std;

use core::ops::Range;

use crate::arch::riscv64::l2_risc_v_hal_core::{
    PrivilegedKernelHal, SupervisorInterruptState, SupervisorTrapVectorMode,
    SupervisorTrapVectorSlot,
};
use crate::mem::rust_kernel_constructor::{KernelBootImage, TypedKernelObject};
use crate::microkernel_contracts::{
    paging::{
        PageTableObjectDescriptor, PagingBootstrapLayout, PagingMode, PagingPermissions,
        PagingRegionKind, PagingTrapVectorMode, ThreadPagingBinding, TrapVectorRegion,
        PAGE_SIZE_BYTES,
    },
    InitialThreadDescriptor, KernelConstructorManifest, KernelObjectId, KernelObjectKind,
    ThreadName,
};
use heapless::Vec;

pub const PAGE_SHIFT: usize = 12;
pub const PAGE_TABLE_ENTRIES: usize = 512;
pub const MAX_BRINGUP_TRACE_STEPS: usize = 8;

const PTE_VALID: usize = 1 << 0;
const PTE_READ: usize = 1 << 1;
const PTE_WRITE: usize = 1 << 2;
const PTE_EXECUTE: usize = 1 << 3;
const PTE_USER: usize = 1 << 4;
const PTE_GLOBAL: usize = 1 << 5;
const PTE_ACCESSED: usize = 1 << 6;
const PTE_DIRTY: usize = 1 << 7;
const PTE_PPN_SHIFT: usize = 10;
const PAGE_MASK: u64 = PAGE_SIZE_BYTES - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BringupPhase {
    Reset,
    ConstructorBound,
    TablesConstructed,
    SupervisorScratchInstalled,
    TrapVectorInstalled,
    AddressSpaceActivated,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BringupStep {
    ValidateConstructorBindings,
    BuildTables,
    WriteSupervisorScratch,
    InstallTrapVector,
    ActivateSupervisorAddressSpace,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationReport {
    pub previous_interrupt_state: SupervisorInterruptState,
    pub satp_value: usize,
    pub bootstrap_thread: ThreadName,
    pub bootstrap_supervisor_scratch: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagingConstructionProof<const PROOF_CAPACITY: usize> {
    pub manifest: KernelConstructorManifest,
    pub root_page_table_object_id: KernelObjectId,
    pub paging_mode: PagingMode,
    pub mapped_region_count: u16,
    pub used_page_table_count: u16,
    pub mapped_object_ids: Vec<KernelObjectId, PROOF_CAPACITY>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Translation {
    pub physical_address: u64,
    pub permissions: PagingPermissions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BringupError {
    UnsupportedWordSize {
        bits: u32,
    },
    MissingRootVspaceObject,
    RootVspaceManifestMismatch,
    MissingInitialThread,
    MissingThreadBinding,
    MissingPageTableObjects,
    RootPageTableObjectMissing,
    DuplicatePageTableObject,
    DuplicateMappedObject,
    MissingMappedObject,
    ObjectKindMismatch {
        object_kind: KernelObjectKind,
    },
    MappingExceedsObject {
        object_size_bytes: u32,
        requested_size_bytes: u64,
    },
    PageTableObjectTooSmall {
        size_bytes: u32,
    },
    UnalignedAddress {
        address: u64,
    },
    UnalignedSize {
        size_bytes: u64,
    },
    EmptyRegion {
        kind: PagingRegionKind,
    },
    NonCanonicalVirtualAddress {
        address: u64,
        mode: PagingMode,
    },
    RegionOverlaps {
        left_kind: PagingRegionKind,
        right_kind: PagingRegionKind,
    },
    InvalidPermissions {
        kind: PagingRegionKind,
    },
    WriteExecutePermissions {
        kind: PagingRegionKind,
    },
    ThreadEntryOutsideExecutableRegion {
        thread_name_len: usize,
        entry_point: u64,
    },
    ThreadStackPointerOutsideStackRegion {
        thread_name_len: usize,
        stack_pointer: u64,
    },
    PageTableCapacityExceeded {
        capacity: usize,
    },
    MappingCapacityExceeded {
        capacity: usize,
    },
    ProofCapacityExceeded {
        capacity: usize,
    },
    MappingConflict {
        virtual_address: u64,
    },
    AddressSpaceAlreadyActivated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MappingRecord {
    kind: PagingRegionKind,
    virtual_range: Range<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PageTable {
    entries: [usize; PAGE_TABLE_ENTRIES],
}

impl PageTable {
    const fn new() -> Self {
        Self {
            entries: [0; PAGE_TABLE_ENTRIES],
        }
    }

    fn clear(&mut self) {
        self.entries.fill(0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PageTableArena<const PAGE_TABLE_CAPACITY: usize> {
    objects: Vec<PageTableObjectDescriptor, PAGE_TABLE_CAPACITY>,
    tables: [PageTable; PAGE_TABLE_CAPACITY],
    used_tables: usize,
}

impl<const PAGE_TABLE_CAPACITY: usize> PageTableArena<PAGE_TABLE_CAPACITY> {
    fn new(objects: &Vec<PageTableObjectDescriptor, PAGE_TABLE_CAPACITY>) -> Self {
        Self {
            objects: objects.clone(),
            tables: [const { PageTable::new() }; PAGE_TABLE_CAPACITY],
            used_tables: 1,
        }
    }

    fn clear(&mut self) {
        for table in &mut self.tables {
            table.clear();
        }
        self.used_tables = 1;
    }

    fn table(&self, index: usize) -> &PageTable {
        &self.tables[index]
    }

    fn table_mut(&mut self, index: usize) -> &mut PageTable {
        &mut self.tables[index]
    }

    fn table_physical_address(&self, index: usize) -> u64 {
        self.objects[index].physical_address
    }

    fn allocate_table(&mut self) -> Result<usize, BringupError> {
        if self.used_tables >= PAGE_TABLE_CAPACITY {
            return Err(BringupError::PageTableCapacityExceeded {
                capacity: PAGE_TABLE_CAPACITY,
            });
        }
        let index = self.used_tables;
        self.table_mut(index).clear();
        self.used_tables += 1;
        Ok(index)
    }

    fn locate_table_by_physical_address(&self, physical_address: u64) -> Option<usize> {
        self.objects
            .iter()
            .take(self.used_tables)
            .position(|object| object.physical_address == physical_address)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealPagingBringUp<
    const OBJECT_CAPACITY: usize,
    const THREAD_CAPACITY: usize,
    const RETYPE_CAPACITY: usize,
    const ROOT_SLOTS: usize,
    const PLAN_THREAD_CAPACITY: usize,
    const FIXED_MAPPING_CAPACITY: usize,
    const PAGE_TABLE_CAPACITY: usize,
    const MAPPING_RECORD_CAPACITY: usize,
    const PROOF_CAPACITY: usize,
> {
    phase: BringupPhase,
    manifest: KernelConstructorManifest,
    bootstrap_thread_name: ThreadName,
    layout:
        PagingBootstrapLayout<PLAN_THREAD_CAPACITY, FIXED_MAPPING_CAPACITY, PAGE_TABLE_CAPACITY>,
    page_tables: PageTableArena<PAGE_TABLE_CAPACITY>,
    mapping_records: Vec<MappingRecord, MAPPING_RECORD_CAPACITY>,
    bringup_trace: Vec<BringupStep, MAX_BRINGUP_TRACE_STEPS>,
    mapped_pages: usize,
    satp_value: usize,
    activated: bool,
    proof: PagingConstructionProof<PROOF_CAPACITY>,
    _boot_image_marker: core::marker::PhantomData<
        KernelBootImage<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>,
    >,
}

impl<
        const OBJECT_CAPACITY: usize,
        const THREAD_CAPACITY: usize,
        const RETYPE_CAPACITY: usize,
        const ROOT_SLOTS: usize,
        const PLAN_THREAD_CAPACITY: usize,
        const FIXED_MAPPING_CAPACITY: usize,
        const PAGE_TABLE_CAPACITY: usize,
        const MAPPING_RECORD_CAPACITY: usize,
        const PROOF_CAPACITY: usize,
    >
    RealPagingBringUp<
        OBJECT_CAPACITY,
        THREAD_CAPACITY,
        RETYPE_CAPACITY,
        ROOT_SLOTS,
        PLAN_THREAD_CAPACITY,
        FIXED_MAPPING_CAPACITY,
        PAGE_TABLE_CAPACITY,
        MAPPING_RECORD_CAPACITY,
        PROOF_CAPACITY,
    >
{
    /// Constructs the root page-table topology and proof artifact from the boot
    /// image and paging layout.
    ///
    /// # Errors
    ///
    /// Returns an error when the constructor bindings, mapped objects, or page
    /// table capacities cannot realize the requested paging layout.
    pub fn construct(
        boot_image: &KernelBootImage<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>,
        layout: PagingBootstrapLayout<
            PLAN_THREAD_CAPACITY,
            FIXED_MAPPING_CAPACITY,
            PAGE_TABLE_CAPACITY,
        >,
    ) -> Result<Self, BringupError> {
        ensure_64_bit_platform()?;

        let root_page_table_object_id = layout.root_page_table_object_id.clone();
        let paging_mode = layout.mode;
        let manifest = boot_image.manifest.clone();
        let mut bringup = Self {
            phase: BringupPhase::Reset,
            satp_value: 0,
            activated: false,
            mapped_pages: 0,
            page_tables: PageTableArena::new(&layout.page_table_objects),
            layout,
            manifest: manifest.clone(),
            bootstrap_thread_name: manifest.initial_thread_name.clone(),
            mapping_records: Vec::new(),
            bringup_trace: Vec::new(),
            proof: PagingConstructionProof {
                manifest,
                root_page_table_object_id,
                paging_mode,
                mapped_region_count: 0,
                used_page_table_count: 0,
                mapped_object_ids: Vec::new(),
            },
            _boot_image_marker: core::marker::PhantomData,
        };

        bringup.trace(BringupStep::ValidateConstructorBindings);
        bringup.validate_constructor_bindings(boot_image)?;
        bringup.phase = BringupPhase::ConstructorBound;

        bringup.trace(BringupStep::BuildTables);
        bringup.page_tables.clear();
        bringup.build_mappings()?;
        bringup.satp_value = bringup.encode_satp()?;
        bringup.proof.used_page_table_count = u16::try_from(bringup.page_tables.used_tables)
            .map_err(|_| BringupError::PageTableCapacityExceeded {
                capacity: PAGE_TABLE_CAPACITY,
            })?;
        bringup.phase = BringupPhase::TablesConstructed;

        Ok(bringup)
    }

    #[must_use]
    pub fn phase(&self) -> BringupPhase {
        self.phase
    }

    #[must_use]
    pub fn mapped_pages(&self) -> usize {
        self.mapped_pages
    }

    #[must_use]
    pub fn used_page_tables(&self) -> usize {
        self.page_tables.used_tables
    }

    #[must_use]
    pub fn satp_value(&self) -> usize {
        self.satp_value
    }

    #[must_use]
    pub fn bringup_trace(&self) -> &[BringupStep] {
        self.bringup_trace.as_slice()
    }

    #[must_use]
    pub fn proof(&self) -> &PagingConstructionProof<PROOF_CAPACITY> {
        &self.proof
    }

    /// Activates the previously constructed address space on the supplied HAL.
    ///
    /// # Errors
    ///
    /// Returns an error when the address space was already activated, the
    /// bootstrap thread binding is missing, or a privileged register update
    /// cannot be encoded for the target word size.
    pub fn activate<H>(&mut self, hal: &H) -> Result<ActivationReport, BringupError>
    where
        H: PrivilegedKernelHal,
    {
        if self.activated {
            return Err(BringupError::AddressSpaceAlreadyActivated);
        }

        let bootstrap_thread = self
            .layout
            .initial_threads
            .first()
            .ok_or(BringupError::MissingInitialThread)?;
        let previous_interrupt_state = hal.read_supervisor_interrupt_state();
        let _disabled_interrupt_state = hal.disable_supervisor_interrupts();
        let bootstrap_supervisor_scratch =
            usize::try_from(bootstrap_thread.context_region.virtual_address)
                .map_err(|_| BringupError::UnsupportedWordSize { bits: usize::BITS })?;

        self.trace(BringupStep::WriteSupervisorScratch);
        hal.write_supervisor_scratch(bootstrap_supervisor_scratch);
        self.phase = BringupPhase::SupervisorScratchInstalled;

        self.trace(BringupStep::InstallTrapVector);
        hal.install_supervisor_trap_vector(SupervisorTrapVectorSlot {
            base: usize::try_from(self.layout.trap_vectors.region.virtual_address)
                .map_err(|_| BringupError::UnsupportedWordSize { bits: usize::BITS })?,
            mode: trap_vector_mode(self.layout.trap_vectors.mode),
        });
        self.phase = BringupPhase::TrapVectorInstalled;

        self.trace(BringupStep::ActivateSupervisorAddressSpace);
        hal.activate_supervisor_address_space(self.satp_value);
        self.phase = BringupPhase::AddressSpaceActivated;

        self.trace(BringupStep::Complete);
        self.phase = BringupPhase::Complete;
        self.activated = true;

        Ok(ActivationReport {
            previous_interrupt_state,
            satp_value: self.satp_value,
            bootstrap_thread: self.bootstrap_thread_name.clone(),
            bootstrap_supervisor_scratch,
        })
    }

    #[must_use]
    pub fn translate(&self, virtual_address: u64) -> Option<Translation> {
        let mut table_index = 0usize;
        let mut level = self.layout.mode.levels() - 1;

        loop {
            let entry =
                self.page_tables.table(table_index).entries[virtual_index(virtual_address, level)];
            if entry & PTE_VALID == 0 {
                return None;
            }

            if is_leaf_entry(entry) {
                let physical_base = pte_ppn(entry)? << PAGE_SHIFT;
                let page_offset = virtual_address & PAGE_MASK;
                return Some(Translation {
                    physical_address: physical_base | page_offset,
                    permissions: permissions_from_pte(entry),
                });
            }

            let next_table_address = pte_ppn(entry)? << PAGE_SHIFT;
            table_index = self
                .page_tables
                .locate_table_by_physical_address(next_table_address)?;
            if level == 0 {
                return None;
            }
            level -= 1;
        }
    }

    fn validate_constructor_bindings(
        &mut self,
        boot_image: &KernelBootImage<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>,
    ) -> Result<(), BringupError> {
        if boot_image.manifest.root_vspace_id != self.layout.root_vspace_id {
            return Err(BringupError::RootVspaceManifestMismatch);
        }

        Self::ensure_memory_object(&boot_image.objects, &self.layout.root_vspace_id)?;

        if self.layout.page_table_objects.is_empty() {
            return Err(BringupError::MissingPageTableObjects);
        }

        let mut root_page_table_seen = false;
        for page_table_object in &self.layout.page_table_objects {
            if page_table_object.object_id == self.layout.root_page_table_object_id {
                root_page_table_seen = true;
            }
            self.ensure_unique_page_table_object(page_table_object)?;
            let descriptor =
                Self::ensure_memory_object(&boot_image.objects, &page_table_object.object_id)?;
            if u64::from(descriptor.size_bytes) < PAGE_SIZE_BYTES {
                return Err(BringupError::PageTableObjectTooSmall {
                    size_bytes: descriptor.size_bytes,
                });
            }
            ensure_region_alignment(page_table_object.physical_address)?;
        }
        if !root_page_table_seen {
            return Err(BringupError::RootPageTableObjectMissing);
        }
        if self.layout.page_table_objects[0].object_id != self.layout.root_page_table_object_id {
            return Err(BringupError::RootPageTableObjectMissing);
        }

        let kernel_text = self.layout.kernel_text.clone();
        let kernel_data = self.layout.kernel_data.clone();
        let trap_vectors = self.layout.trap_vectors.clone();
        self.validate_region_against_object(
            boot_image,
            &kernel_text,
            PagingPermissions::kernel_text(),
        )?;
        self.validate_region_against_object(
            boot_image,
            &kernel_data,
            PagingPermissions::kernel_data(),
        )?;
        self.validate_trap_vectors(boot_image, &trap_vectors)?;

        if self.layout.initial_threads.is_empty() {
            return Err(BringupError::MissingInitialThread);
        }

        for index in 0..self.layout.initial_threads.len() {
            let thread_binding = self.layout.initial_threads[index].clone();
            let thread_descriptor =
                Self::find_thread_in_boot_image(boot_image, &thread_binding.thread_object_id)?;
            self.validate_thread_binding(boot_image, &thread_binding, thread_descriptor)?;
        }

        for index in 0..self.layout.fixed_mappings.len() {
            let mapping = self.layout.fixed_mappings[index].clone();
            self.validate_region_against_object(boot_image, &mapping, mapping.permissions)?;
        }

        self.proof.mapped_region_count =
            u16::try_from(self.mapping_records.len()).map_err(|_| {
                BringupError::MappingCapacityExceeded {
                    capacity: MAPPING_RECORD_CAPACITY,
                }
            })?;

        Ok(())
    }

    fn validate_trap_vectors(
        &mut self,
        boot_image: &KernelBootImage<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>,
        trap_vectors: &TrapVectorRegion,
    ) -> Result<(), BringupError> {
        self.validate_region_against_object(
            boot_image,
            &trap_vectors.region,
            PagingPermissions::trap_vectors(),
        )
    }

    fn validate_thread_binding(
        &mut self,
        boot_image: &KernelBootImage<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>,
        thread_binding: &ThreadPagingBinding,
        thread_descriptor: &InitialThreadDescriptor,
    ) -> Result<(), BringupError> {
        self.validate_region_against_object(
            boot_image,
            &thread_binding.stack_region,
            PagingPermissions::kernel_rw(),
        )?;
        self.validate_region_against_object(
            boot_image,
            &thread_binding.context_region,
            PagingPermissions::kernel_rw(),
        )?;

        if !self
            .layout
            .kernel_text
            .contains_virtual_address(thread_descriptor.entry_point)
        {
            return Err(BringupError::ThreadEntryOutsideExecutableRegion {
                thread_name_len: thread_descriptor.thread_name.len(),
                entry_point: thread_descriptor.entry_point,
            });
        }

        if !thread_binding
            .stack_region
            .contains_virtual_address(thread_descriptor.stack_pointer.saturating_sub(1))
            && !thread_binding
                .stack_region
                .contains_virtual_address(thread_descriptor.stack_pointer)
        {
            return Err(BringupError::ThreadStackPointerOutsideStackRegion {
                thread_name_len: thread_descriptor.thread_name.len(),
                stack_pointer: thread_descriptor.stack_pointer,
            });
        }

        Ok(())
    }

    fn validate_region_against_object(
        &mut self,
        boot_image: &KernelBootImage<OBJECT_CAPACITY, THREAD_CAPACITY, RETYPE_CAPACITY, ROOT_SLOTS>,
        region: &crate::microkernel_contracts::paging::ObjectBackedVirtualRegion,
        expected_permissions: PagingPermissions,
    ) -> Result<(), BringupError> {
        ensure_region_shape(region.virtual_address, region.size_bytes, region.kind)?;
        ensure_region_alignment(region.physical_address)?;
        if !self.layout.mode.is_canonical(region.virtual_address) {
            return Err(BringupError::NonCanonicalVirtualAddress {
                address: region.virtual_address,
                mode: self.layout.mode,
            });
        }
        if region.permissions != expected_permissions || expected_permissions.is_empty() {
            return Err(BringupError::InvalidPermissions { kind: region.kind });
        }
        if region.permissions.write && region.permissions.execute {
            return Err(BringupError::WriteExecutePermissions { kind: region.kind });
        }

        let descriptor = Self::ensure_memory_object(&boot_image.objects, &region.object_id)?;
        if u64::from(descriptor.size_bytes) < region.size_bytes {
            return Err(BringupError::MappingExceedsObject {
                object_size_bytes: descriptor.size_bytes,
                requested_size_bytes: region.size_bytes,
            });
        }

        self.push_mapping_record(region.kind, region.virtual_address..region.end_address())?;
        self.push_proof_object_id(&region.object_id)?;
        Ok(())
    }

    fn ensure_memory_object<'a>(
        objects: &'a Vec<TypedKernelObject, OBJECT_CAPACITY>,
        object_id: &KernelObjectId,
    ) -> Result<&'a crate::microkernel_contracts::StaticKernelObjectDescriptor, BringupError> {
        let object = objects
            .iter()
            .find(|candidate| candidate.descriptor().object_id == *object_id)
            .ok_or(BringupError::MissingMappedObject)?;
        let descriptor = object.descriptor();
        if descriptor.kind != KernelObjectKind::MemoryRegion {
            return Err(BringupError::ObjectKindMismatch {
                object_kind: descriptor.kind,
            });
        }
        Ok(descriptor)
    }

    fn ensure_unique_page_table_object(
        &self,
        candidate: &PageTableObjectDescriptor,
    ) -> Result<(), BringupError> {
        let duplicate_count = self
            .layout
            .page_table_objects
            .iter()
            .filter(|object| object.object_id == candidate.object_id)
            .count();
        if duplicate_count > 1 {
            return Err(BringupError::DuplicatePageTableObject);
        }
        Ok(())
    }

    fn push_mapping_record(
        &mut self,
        kind: PagingRegionKind,
        range: Range<u64>,
    ) -> Result<(), BringupError> {
        for record in &self.mapping_records {
            if ranges_overlap(&record.virtual_range, &range) {
                return Err(BringupError::RegionOverlaps {
                    left_kind: record.kind,
                    right_kind: kind,
                });
            }
        }
        self.mapping_records
            .push(MappingRecord {
                kind,
                virtual_range: range,
            })
            .map_err(|_| BringupError::MappingCapacityExceeded {
                capacity: MAPPING_RECORD_CAPACITY,
            })?;
        self.proof.mapped_region_count =
            u16::try_from(self.mapping_records.len()).map_err(|_| {
                BringupError::MappingCapacityExceeded {
                    capacity: MAPPING_RECORD_CAPACITY,
                }
            })?;
        Ok(())
    }

    fn push_proof_object_id(&mut self, object_id: &KernelObjectId) -> Result<(), BringupError> {
        if self
            .proof
            .mapped_object_ids
            .iter()
            .any(|existing| existing == object_id)
        {
            return Ok(());
        }
        self.proof
            .mapped_object_ids
            .push(object_id.clone())
            .map_err(|_| BringupError::ProofCapacityExceeded {
                capacity: PROOF_CAPACITY,
            })?;
        Ok(())
    }

    fn build_mappings(&mut self) -> Result<(), BringupError> {
        let kernel_text = self.layout.kernel_text.clone();
        let kernel_data = self.layout.kernel_data.clone();
        let trap_vectors = self.layout.trap_vectors.region.clone();
        self.map_region(&kernel_text)?;
        self.map_region(&kernel_data)?;
        self.map_region(&trap_vectors)?;

        for index in 0..self.layout.initial_threads.len() {
            let thread_binding = self.layout.initial_threads[index].clone();
            self.map_region(&thread_binding.stack_region)?;
            self.map_region(&thread_binding.context_region)?;
        }

        for index in 0..self.layout.fixed_mappings.len() {
            let mapping = self.layout.fixed_mappings[index].clone();
            self.map_region(&mapping)?;
        }

        Ok(())
    }

    fn map_region(
        &mut self,
        region: &crate::microkernel_contracts::paging::ObjectBackedVirtualRegion,
    ) -> Result<(), BringupError> {
        let page_count = usize::try_from(region.size_bytes / PAGE_SIZE_BYTES)
            .map_err(|_| BringupError::UnsupportedWordSize { bits: usize::BITS })?;
        for page_index in 0..page_count {
            let page_offset = (page_index as u64) * PAGE_SIZE_BYTES;
            self.map_page(
                region.virtual_address + page_offset,
                region.physical_address + page_offset,
                region.permissions,
            )?;
            self.mapped_pages += 1;
        }
        Ok(())
    }

    fn map_page(
        &mut self,
        virtual_address: u64,
        physical_address: u64,
        permissions: PagingPermissions,
    ) -> Result<(), BringupError> {
        let top_level = self.layout.mode.levels() - 1;
        let mut table_index = 0usize;

        for level in (1..=top_level).rev() {
            let entry_index = virtual_index(virtual_address, level);
            table_index = self.ensure_branch(table_index, entry_index)?;
        }

        let leaf_index = virtual_index(virtual_address, 0);
        let leaf_table = self.page_tables.table_mut(table_index);
        if leaf_table.entries[leaf_index] != 0 {
            return Err(BringupError::MappingConflict { virtual_address });
        }
        leaf_table.entries[leaf_index] = encode_leaf_entry(physical_address, permissions);
        Ok(())
    }

    fn ensure_branch(
        &mut self,
        table_index: usize,
        entry_index: usize,
    ) -> Result<usize, BringupError> {
        let current_entry = self.page_tables.table(table_index).entries[entry_index];
        if current_entry == 0 {
            let next_index = self.page_tables.allocate_table()?;
            let next_address = self.page_tables.table_physical_address(next_index);
            self.page_tables.table_mut(table_index).entries[entry_index] =
                encode_branch_entry(next_address);
            return Ok(next_index);
        }
        if is_leaf_entry(current_entry) {
            return Err(BringupError::MappingConflict {
                virtual_address: (entry_index as u64) << PAGE_SHIFT,
            });
        }
        let next_address = pte_ppn(current_entry).ok_or(BringupError::MappingConflict {
            virtual_address: (entry_index as u64) << PAGE_SHIFT,
        })? << PAGE_SHIFT;
        self.page_tables
            .locate_table_by_physical_address(next_address)
            .ok_or(BringupError::MappingConflict {
                virtual_address: (entry_index as u64) << PAGE_SHIFT,
            })
    }

    fn encode_satp(&self) -> Result<usize, BringupError> {
        let root_ppn = usize::try_from(self.page_tables.table_physical_address(0) >> PAGE_SHIFT)
            .map_err(|_| BringupError::UnsupportedWordSize { bits: usize::BITS })?;
        let asid = usize::from(self.layout.asid);
        let mode_shift = usize::BITS as usize - 4;
        Ok((self.layout.mode.satp_mode_bits() << mode_shift) | (asid << 44) | root_ppn)
    }

    fn find_thread_in_boot_image<'a>(
        boot_image: &'a KernelBootImage<
            OBJECT_CAPACITY,
            THREAD_CAPACITY,
            RETYPE_CAPACITY,
            ROOT_SLOTS,
        >,
        thread_object_id: &KernelObjectId,
    ) -> Result<&'a InitialThreadDescriptor, BringupError> {
        boot_image
            .threads
            .iter()
            .find(|thread| thread.descriptor.thread_object_id == *thread_object_id)
            .map(|thread| &thread.descriptor)
            .ok_or(BringupError::MissingThreadBinding)
    }

    fn trace(&mut self, step: BringupStep) {
        let _ = self.bringup_trace.push(step);
    }
}

fn trap_vector_mode(mode: PagingTrapVectorMode) -> SupervisorTrapVectorMode {
    match mode {
        PagingTrapVectorMode::Direct => SupervisorTrapVectorMode::Direct,
        PagingTrapVectorMode::Vectored => SupervisorTrapVectorMode::Vectored,
    }
}

fn ensure_64_bit_platform() -> Result<(), BringupError> {
    if usize::BITS != 64 {
        return Err(BringupError::UnsupportedWordSize { bits: usize::BITS });
    }
    Ok(())
}

fn ensure_region_shape(
    address: u64,
    size_bytes: u64,
    kind: PagingRegionKind,
) -> Result<(), BringupError> {
    ensure_region_alignment(address)?;
    if size_bytes == 0 {
        return Err(BringupError::EmptyRegion { kind });
    }
    if size_bytes & PAGE_MASK != 0 {
        return Err(BringupError::UnalignedSize { size_bytes });
    }
    Ok(())
}

fn ensure_region_alignment(address: u64) -> Result<(), BringupError> {
    if address & PAGE_MASK != 0 {
        return Err(BringupError::UnalignedAddress { address });
    }
    Ok(())
}

fn ranges_overlap(left: &Range<u64>, right: &Range<u64>) -> bool {
    left.start < right.end && right.start < left.end
}

#[allow(clippy::cast_possible_truncation)]
fn encode_leaf_entry(physical_address: u64, permissions: PagingPermissions) -> usize {
    let mut flags = PTE_VALID | PTE_ACCESSED;
    if permissions.read {
        flags |= PTE_READ;
    }
    if permissions.write {
        flags |= PTE_WRITE | PTE_DIRTY;
    }
    if permissions.execute {
        flags |= PTE_EXECUTE;
    }
    if permissions.user {
        flags |= PTE_USER;
    }
    if permissions.global {
        flags |= PTE_GLOBAL;
    }

    ((physical_address as usize >> PAGE_SHIFT) << PTE_PPN_SHIFT) | flags
}

#[allow(clippy::cast_possible_truncation)]
fn encode_branch_entry(physical_address: u64) -> usize {
    ((physical_address as usize >> PAGE_SHIFT) << PTE_PPN_SHIFT) | PTE_VALID
}

fn permissions_from_pte(entry: usize) -> PagingPermissions {
    PagingPermissions {
        read: entry & PTE_READ != 0,
        write: entry & PTE_WRITE != 0,
        execute: entry & PTE_EXECUTE != 0,
        user: entry & PTE_USER != 0,
        global: entry & PTE_GLOBAL != 0,
    }
}

fn is_leaf_entry(entry: usize) -> bool {
    entry & (PTE_READ | PTE_WRITE | PTE_EXECUTE) != 0
}

fn pte_ppn(entry: usize) -> Option<u64> {
    u64::try_from(entry >> PTE_PPN_SHIFT).ok()
}

fn virtual_index(virtual_address: u64, level: usize) -> usize {
    let shift = PAGE_SHIFT + (level * 9);
    ((virtual_address >> shift) & 0x1ff) as usize
}

#[cfg(test)]
mod tests {
    extern crate std as host;

    use core::cell::{Cell, RefCell};
    use host::collections::BTreeMap;
    use host::vec;
    use host::vec::Vec as HostVec;

    use crate::arch::riscv64::l2_risc_v_hal_core::SSTATUS_SIE;
    use crate::mem::rust_kernel_constructor::{
        ConstructedThread, KernelBootImage, TypedCSpaceObject, TypedEndpointObject,
        TypedKernelObject, TypedMemoryRegionObject, TypedThreadObject,
    };
    use crate::microkernel_contracts::{
        paging::{
            ObjectBackedVirtualRegion, PageTableObjectDescriptor, PagingBootstrapLayout,
            PagingMode, PagingPermissions, PagingRegionKind, PagingTrapVectorMode,
            ThreadPagingBinding, TrapVectorRegion, PAGE_SIZE_BYTES,
        },
        parse_kernel_object_id, parse_thread_name,
        riscv_csr::{
            Csr, CsrValue, ReadWriteCsr, ReadableCsr, Satp, Sscratch, Sstatus, Stvec, WritableCsr,
        },
        riscv_fence::{DataFenceToken, InstructionSyncToken, TranslationFenceToken},
        riscv_hal::RiscvHal,
        InitialThreadDescriptor, KernelObjectKind, StaticKernelObjectDescriptor,
    };
    use heapless::Vec;

    use super::{ActivationReport, BringupError, BringupPhase, BringupStep, RealPagingBringUp};

    type Bringup = RealPagingBringUp<16, 2, 2, 8, 2, 2, 8, 8, 8>;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum HalOp {
        ClearSupervisorInterrupts,
        Fence,
        WriteSatp,
        SfenceVmaAll,
        FenceI,
        WriteSscratch,
        WriteStvec,
    }

    #[derive(Default)]
    struct RecordingHal {
        csrs: RefCell<BTreeMap<u16, usize>>,
        ops: RefCell<HostVec<HalOp>>,
        fence_i_count: Cell<usize>,
        sfence_vma_count: Cell<usize>,
    }

    impl RecordingHal {
        fn read_logged_csr<R>(&self) -> usize
        where
            R: Csr,
        {
            *self.csrs.borrow().get(&R::ADDRESS).unwrap_or(&0)
        }

        fn ops(&self) -> HostVec<HalOp> {
            self.ops.borrow().clone().into_iter().collect()
        }
    }

    impl RiscvHal for RecordingHal {
        fn read_csr<R>(&self) -> CsrValue
        where
            R: ReadableCsr,
        {
            *self.csrs.borrow().get(&R::ADDRESS).unwrap_or(&0)
        }

        fn write_csr<R>(&self, value: CsrValue)
        where
            R: WritableCsr,
        {
            if R::ADDRESS == Sscratch::ADDRESS {
                self.ops.borrow_mut().push(HalOp::WriteSscratch);
            }
            if R::ADDRESS == Satp::ADDRESS {
                self.ops.borrow_mut().push(HalOp::WriteSatp);
            }
            if R::ADDRESS == Stvec::ADDRESS {
                self.ops.borrow_mut().push(HalOp::WriteStvec);
            }
            self.csrs.borrow_mut().insert(R::ADDRESS, value);
        }

        fn swap_csr<R>(&self, value: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let previous = self.read_csr::<R>();
            self.write_csr::<R>(value);
            previous
        }

        fn set_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let previous = self.read_csr::<R>();
            self.csrs.borrow_mut().insert(R::ADDRESS, previous | mask);
            previous
        }

        fn clear_csr_bits<R>(&self, mask: CsrValue) -> CsrValue
        where
            R: ReadWriteCsr,
        {
            let previous = self.read_csr::<R>();
            if R::ADDRESS == Sstatus::ADDRESS {
                self.ops.borrow_mut().push(HalOp::ClearSupervisorInterrupts);
            }
            self.csrs.borrow_mut().insert(R::ADDRESS, previous & !mask);
            previous
        }

        fn fence<F>(&self, _token: F)
        where
            F: DataFenceToken,
        {
            self.ops.borrow_mut().push(HalOp::Fence);
        }

        fn fence_i<F>(&self, _token: F)
        where
            F: InstructionSyncToken,
        {
            self.ops.borrow_mut().push(HalOp::FenceI);
            self.fence_i_count.set(self.fence_i_count.get() + 1);
        }

        fn sfence_vma_all<F>(&self, _token: F)
        where
            F: TranslationFenceToken,
        {
            self.ops.borrow_mut().push(HalOp::SfenceVmaAll);
            self.sfence_vma_count.set(self.sfence_vma_count.get() + 1);
        }

        fn sfence_vma_vaddr<F>(&self, _token: F, _vaddr: usize)
        where
            F: TranslationFenceToken,
        {
            self.sfence_vma_all(crate::microkernel_contracts::riscv_fence::FenceISync);
        }

        fn sfence_vma_asid<F>(&self, _token: F, _asid: usize)
        where
            F: TranslationFenceToken,
        {
            self.sfence_vma_all(crate::microkernel_contracts::riscv_fence::FenceISync);
        }

        fn sfence_vma<F>(&self, _token: F, _vaddr: usize, _asid: usize)
        where
            F: TranslationFenceToken,
        {
            self.sfence_vma_all(crate::microkernel_contracts::riscv_fence::FenceISync);
        }

        fn wfi(&self) {}
    }

    fn object_id(value: &str) -> crate::microkernel_contracts::KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(id) => id,
            Err(error) => panic!("failed to parse object id: {error:?}"),
        }
    }

    fn thread_name(value: &str) -> crate::microkernel_contracts::ThreadName {
        match parse_thread_name(value) {
            Ok(name) => name,
            Err(error) => panic!("failed to parse thread name: {error:?}"),
        }
    }

    fn boot_image() -> KernelBootImage<16, 2, 2, 8> {
        let manifest = crate::microkernel_contracts::KernelConstructorManifest {
            root_cspace_id: object_id("root-cspace"),
            root_vspace_id: object_id("root-vspace"),
            ipc_endpoint_id: object_id("ipc-endpoint"),
            reply_endpoint_id: object_id("reply-endpoint"),
            initial_thread_id: object_id("bootstrap-tcb"),
            initial_thread_name: thread_name("bootstrap"),
            boot_schedule_claim: crate::microkernel_contracts::scheduler_transfer::BootScheduleClaim {
                initial_thread_id: object_id("bootstrap-tcb"),
                runnable_thread_count: 1,
                selected_thread: crate::microkernel_contracts::scheduler_transfer::BootRunnableThread {
                    thread_object_id: object_id("bootstrap-tcb"),
                    state: crate::microkernel_contracts::scheduler_transfer::RunnableThreadState::Ready,
                    effective_priority: 1,
                    remaining_ticks: 32,
                },
            },
            object_count: 8,
            capability_count: 5,
            retype_source_count: 1,
        };

        let mut objects = Vec::new();
        for object in [
            TypedKernelObject::CSpace(TypedCSpaceObject {
                descriptor: descriptor("root-cspace", KernelObjectKind::CSpace, 4096),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor("root-vspace", KernelObjectKind::MemoryRegion, 4096),
            }),
            TypedKernelObject::Thread(TypedThreadObject {
                descriptor: descriptor("bootstrap-tcb", KernelObjectKind::Thread, 1024),
            }),
            TypedKernelObject::Endpoint(TypedEndpointObject {
                descriptor: descriptor("ipc-endpoint", KernelObjectKind::Endpoint, 256),
            }),
            TypedKernelObject::Endpoint(TypedEndpointObject {
                descriptor: descriptor("reply-endpoint", KernelObjectKind::Endpoint, 256),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor("kernel-text", KernelObjectKind::MemoryRegion, 0x4000),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor("kernel-data", KernelObjectKind::MemoryRegion, 0x4000),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor("trap-vectors", KernelObjectKind::MemoryRegion, 0x1000),
            }),
        ] {
            assert!(objects.push(object).is_ok());
        }
        for object in [
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor("bootstrap-stack", KernelObjectKind::MemoryRegion, 0x2000),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor("bootstrap-context", KernelObjectKind::MemoryRegion, 0x1000),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor("device-window", KernelObjectKind::MemoryRegion, 0x1000),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor(
                    "pt-root",
                    KernelObjectKind::MemoryRegion,
                    PAGE_SIZE_BYTES as u32,
                ),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor(
                    "pt-l1",
                    KernelObjectKind::MemoryRegion,
                    PAGE_SIZE_BYTES as u32,
                ),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor(
                    "pt-l0",
                    KernelObjectKind::MemoryRegion,
                    PAGE_SIZE_BYTES as u32,
                ),
            }),
            TypedKernelObject::MemoryRegion(TypedMemoryRegionObject {
                descriptor: descriptor(
                    "pt-lm",
                    KernelObjectKind::MemoryRegion,
                    PAGE_SIZE_BYTES as u32,
                ),
            }),
        ] {
            let _ = objects.push(object);
        }

        let root_cspace =
            match crate::cap::bounded_cspace_layout::RootCNodeLayout::new(object_id("root-cspace"))
            {
                Ok(layout) => layout,
                Err(error) => panic!("failed to create root cspace layout: {error:?}"),
            };

        let descriptor = InitialThreadDescriptor {
            thread_object_id: object_id("bootstrap-tcb"),
            thread_name: thread_name("bootstrap"),
            entry_point: 0xffff_ffc0_0000_0000,
            stack_pointer: 0xffff_ffc0_0000_e000,
            priority: 1,
            cspace_object_id: object_id("root-cspace"),
        };
        let tcb = match crate::mem::tcb_context_core::ThreadControlBlock::new(&descriptor, 32) {
            Ok(tcb) => tcb,
            Err(error) => panic!("failed to create tcb: {error:?}"),
        };
        let mut threads = Vec::new();
        assert!(threads
            .push(ConstructedThread {
                descriptor,
                tcb,
                cspace_binding: crate::cap::bounded_cspace_layout::ThreadCspaceBinding::new(
                    object_id("bootstrap-tcb"),
                    object_id("root-cspace"),
                ),
            })
            .is_ok());

        KernelBootImage {
            manifest,
            objects,
            retyping_state: Vec::new(),
            root_cspace,
            threads,
        }
    }

    fn descriptor(
        object: &str,
        kind: KernelObjectKind,
        size_bytes: u32,
    ) -> StaticKernelObjectDescriptor {
        StaticKernelObjectDescriptor {
            object_id: object_id(object),
            kind,
            size_bytes,
            cap_slot_capacity: 0,
        }
    }

    fn sample_layout(mode: PagingMode) -> PagingBootstrapLayout<2, 2, 8> {
        let mut initial_threads = Vec::new();
        assert!(initial_threads
            .push(ThreadPagingBinding {
                thread_object_id: object_id("bootstrap-tcb"),
                stack_region: ObjectBackedVirtualRegion {
                    object_id: object_id("bootstrap-stack"),
                    kind: PagingRegionKind::InitialThreadStack,
                    virtual_address: 0xffff_ffc0_0000_d000,
                    physical_address: 0x0000_0000_0001_8000,
                    size_bytes: 0x2000,
                    permissions: PagingPermissions::kernel_rw(),
                },
                context_region: ObjectBackedVirtualRegion {
                    object_id: object_id("bootstrap-context"),
                    kind: PagingRegionKind::InitialThreadContext,
                    virtual_address: 0xffff_ffc0_0000_f000,
                    physical_address: 0x0000_0000_0001_a000,
                    size_bytes: 0x1000,
                    permissions: PagingPermissions::kernel_rw(),
                },
            })
            .is_ok());

        let mut fixed_mappings = Vec::new();
        assert!(fixed_mappings
            .push(ObjectBackedVirtualRegion {
                object_id: object_id("device-window"),
                kind: PagingRegionKind::DeviceWindow,
                virtual_address: 0xffff_ffc0_0001_0000,
                physical_address: 0x0000_0000_1000_0000,
                size_bytes: 0x1000,
                permissions: PagingPermissions::kernel_rw(),
            })
            .is_ok());

        let mut page_table_objects = Vec::new();
        for descriptor in [
            PageTableObjectDescriptor {
                object_id: object_id("pt-root"),
                physical_address: 0x0000_0000_0002_0000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-l1"),
                physical_address: 0x0000_0000_0002_1000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-l0"),
                physical_address: 0x0000_0000_0002_2000,
            },
            PageTableObjectDescriptor {
                object_id: object_id("pt-lm"),
                physical_address: 0x0000_0000_0002_3000,
            },
        ] {
            assert!(page_table_objects.push(descriptor).is_ok());
        }

        PagingBootstrapLayout {
            root_vspace_id: object_id("root-vspace"),
            root_page_table_object_id: object_id("pt-root"),
            mode,
            asid: 7,
            kernel_text: ObjectBackedVirtualRegion {
                object_id: object_id("kernel-text"),
                kind: PagingRegionKind::KernelText,
                virtual_address: 0xffff_ffc0_0000_0000,
                physical_address: 0x0000_0000_0001_0000,
                size_bytes: 0x4000,
                permissions: PagingPermissions::kernel_text(),
            },
            kernel_data: ObjectBackedVirtualRegion {
                object_id: object_id("kernel-data"),
                kind: PagingRegionKind::KernelData,
                virtual_address: 0xffff_ffc0_0000_4000,
                physical_address: 0x0000_0000_0001_4000,
                size_bytes: 0x4000,
                permissions: PagingPermissions::kernel_data(),
            },
            trap_vectors: TrapVectorRegion {
                region: ObjectBackedVirtualRegion {
                    object_id: object_id("trap-vectors"),
                    kind: PagingRegionKind::TrapVectors,
                    virtual_address: 0xffff_ffc0_0000_c000,
                    physical_address: 0x0000_0000_0001_7000,
                    size_bytes: 0x1000,
                    permissions: PagingPermissions::trap_vectors(),
                },
                mode: PagingTrapVectorMode::Direct,
            },
            initial_threads,
            fixed_mappings,
            page_table_objects,
        }
    }

    #[test]
    fn constructs_sv39_from_constructor_owned_objects() {
        let boot_image = boot_image();
        let bringup = match Bringup::construct(&boot_image, sample_layout(PagingMode::Sv39)) {
            Ok(bringup) => bringup,
            Err(error) => panic!("bringup construction failed: {error:?}"),
        };

        assert_eq!(bringup.phase(), BringupPhase::TablesConstructed);
        assert_eq!(
            bringup.bringup_trace(),
            &[
                BringupStep::ValidateConstructorBindings,
                BringupStep::BuildTables
            ]
        );
        assert_eq!(
            bringup
                .translate(0xffff_ffc0_0000_0000)
                .map(|hit| hit.physical_address),
            Some(0x0000_0000_0001_0000)
        );
        assert_eq!(bringup.proof().mapped_object_ids.len(), 6);
        assert_eq!(bringup.used_page_tables(), 3);
    }

    #[test]
    fn constructs_sv48_with_extra_branch_level() {
        let boot_image = boot_image();
        let bringup = match Bringup::construct(&boot_image, sample_layout(PagingMode::Sv48)) {
            Ok(bringup) => bringup,
            Err(error) => panic!("bringup construction failed: {error:?}"),
        };

        assert_eq!(
            bringup
                .translate(0xffff_ffc0_0000_c000)
                .map(|hit| hit.physical_address),
            Some(0x0000_0000_0001_7000)
        );
        assert!(bringup.used_page_tables() >= 4);
        assert_ne!(bringup.satp_value(), 0);
    }

    #[test]
    fn activation_sequences_stvec_before_satp() {
        let boot_image = boot_image();
        let mut bringup = match Bringup::construct(&boot_image, sample_layout(PagingMode::Sv39)) {
            Ok(bringup) => bringup,
            Err(error) => panic!("bringup construction failed: {error:?}"),
        };
        let hal = RecordingHal::default();
        hal.write_csr::<Sstatus>(SSTATUS_SIE);

        let report: ActivationReport = match bringup.activate(&hal) {
            Ok(report) => report,
            Err(error) => panic!("activation failed: {error:?}"),
        };

        assert_eq!(report.bootstrap_thread, thread_name("bootstrap"));
        assert_eq!(
            hal.read_logged_csr::<Sscratch>(),
            0xffff_ffc0_0000_f000usize
        );
        assert_eq!(hal.read_logged_csr::<Satp>(), bringup.satp_value());
        assert_eq!(hal.read_logged_csr::<Stvec>(), 0xffff_ffc0_0000_c000usize);
        assert_eq!(
            hal.ops(),
            vec![
                HalOp::ClearSupervisorInterrupts,
                HalOp::WriteSscratch,
                HalOp::WriteStvec,
                HalOp::FenceI,
                HalOp::Fence,
                HalOp::WriteSatp,
                HalOp::SfenceVmaAll,
                HalOp::FenceI,
            ]
        );
    }

    #[test]
    fn satp_encodes_layout_asid() {
        let boot_image = boot_image();
        let bringup = match Bringup::construct(&boot_image, sample_layout(PagingMode::Sv39)) {
            Ok(bringup) => bringup,
            Err(error) => panic!("bringup construction failed: {error:?}"),
        };

        let encoded_asid = (bringup.satp_value() >> 44) & 0xffff;
        assert_eq!(encoded_asid, 7);
    }

    #[test]
    fn rejects_root_vspace_mismatch() {
        let boot_image = boot_image();
        let mut layout = sample_layout(PagingMode::Sv39);
        layout.root_vspace_id = object_id("other-root-vspace");

        let error = match Bringup::construct(&boot_image, layout) {
            Ok(_) => panic!("constructor should fail"),
            Err(error) => error,
        };

        assert_eq!(error, BringupError::RootVspaceManifestMismatch);
    }

    #[test]
    fn rejects_mappings_backed_by_non_memory_objects() {
        let boot_image = boot_image();
        let mut layout = sample_layout(PagingMode::Sv39);
        layout.kernel_text.object_id = object_id("bootstrap-tcb");

        let error = match Bringup::construct(&boot_image, layout) {
            Ok(_) => panic!("constructor should fail"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            BringupError::ObjectKindMismatch {
                object_kind: KernelObjectKind::Thread
            }
        );
    }

    #[test]
    fn rejects_write_execute_kernel_mapping() {
        let boot_image = boot_image();
        let mut layout = sample_layout(PagingMode::Sv39);
        layout.fixed_mappings[0].permissions = PagingPermissions {
            read: true,
            write: true,
            execute: true,
            user: false,
            global: false,
        };

        let error = match Bringup::construct(&boot_image, layout) {
            Ok(_) => panic!("constructor should fail"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            BringupError::WriteExecutePermissions {
                kind: PagingRegionKind::DeviceWindow
            }
        );
    }
}
