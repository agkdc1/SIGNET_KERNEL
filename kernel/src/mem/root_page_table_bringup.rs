#![cfg_attr(any(target_arch = "riscv32", target_arch = "riscv64"), no_std)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate std;

use core::ops::Range;

use crate::arch::riscv64::l2_risc_v_hal_core::{
    PrivilegedKernelHal, SupervisorInterruptState, SupervisorTrapVectorMode,
    SupervisorTrapVectorSlot,
};
use crate::microkernel_contracts::{InitialThreadDescriptor, ThreadName};
use heapless::Vec;

pub const PAGE_SIZE_BYTES: u64 = 4096;
pub const PAGE_TABLE_ENTRIES: usize = 512;
pub const SV39_LEVELS: usize = 3;
pub const SV39_ASID_BITS: usize = 16;
pub const SATP_MODE_SV39: usize = 8;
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
const PAGE_SHIFT: usize = 12;
const PAGE_MASK: u64 = PAGE_SIZE_BYTES - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BringupPhase {
    Reset,
    LayoutValidated,
    TablesConstructed,
    SupervisorScratchInstalled,
    AddressSpaceActivated,
    TrapVectorInstalled,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BringupStep {
    ValidateLayout,
    BuildTables,
    WriteSupervisorScratch,
    ActivateSupervisorAddressSpace,
    InstallTrapVector,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingKind {
    KernelText,
    KernelData,
    TrapVectors,
    InitialThreadStack,
    InitialThreadContext,
    FixedDeviceWindow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct MappingPermissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    pub user: bool,
    pub global: bool,
}

impl MappingPermissions {
    #[must_use]
    pub const fn kernel_text() -> Self {
        Self {
            read: true,
            write: false,
            execute: true,
            user: false,
            global: true,
        }
    }

    #[must_use]
    pub const fn kernel_data() -> Self {
        Self {
            read: true,
            write: true,
            execute: false,
            user: false,
            global: true,
        }
    }

    #[must_use]
    pub const fn trap_vectors() -> Self {
        Self {
            read: true,
            write: false,
            execute: true,
            user: false,
            global: true,
        }
    }

    #[must_use]
    pub const fn initial_thread_stack() -> Self {
        Self {
            read: true,
            write: true,
            execute: false,
            user: false,
            global: false,
        }
    }

    #[must_use]
    pub const fn initial_thread_context() -> Self {
        Self {
            read: true,
            write: true,
            execute: false,
            user: false,
            global: false,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.read && !self.write && !self.execute
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualMemoryRegion {
    pub virtual_address: u64,
    pub physical_address: u64,
    pub size_bytes: u64,
}

impl VirtualMemoryRegion {
    #[must_use]
    pub const fn end_address(self) -> u64 {
        self.virtual_address + self.size_bytes
    }

    #[must_use]
    pub const fn contains_virtual_address(self, address: u64) -> bool {
        address >= self.virtual_address && address < self.end_address()
    }

    #[must_use]
    pub const fn virtual_page_count(self) -> u64 {
        self.size_bytes / PAGE_SIZE_BYTES
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedMappingDescriptor {
    pub kind: MappingKind,
    pub region: VirtualMemoryRegion,
    pub permissions: MappingPermissions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapVectorDescriptor {
    pub region: VirtualMemoryRegion,
    pub mode: SupervisorTrapVectorMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialThreadContextDescriptor {
    pub thread: InitialThreadDescriptor,
    pub stack_region: VirtualMemoryRegion,
    pub context_region: VirtualMemoryRegion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyKernelVmLayout<const THREAD_CAPACITY: usize, const FIXED_MAPPING_CAPACITY: usize> {
    pub root_table_physical_address: u64,
    pub asid: u16,
    pub kernel_text: VirtualMemoryRegion,
    pub kernel_data: VirtualMemoryRegion,
    pub trap_vectors: TrapVectorDescriptor,
    pub initial_threads: Vec<InitialThreadContextDescriptor, THREAD_CAPACITY>,
    pub fixed_mappings: Vec<FixedMappingDescriptor, FIXED_MAPPING_CAPACITY>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationReport {
    pub previous_interrupt_state: SupervisorInterruptState,
    pub satp_value: usize,
    pub bootstrap_thread: ThreadName,
    pub bootstrap_supervisor_scratch: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Translation {
    pub physical_address: u64,
    pub permissions: MappingPermissions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BringupError {
    UnsupportedWordSize {
        bits: u32,
    },
    UnalignedAddress {
        address: u64,
    },
    UnalignedSize {
        size_bytes: u64,
    },
    EmptyRegion {
        kind: MappingKind,
    },
    NonCanonicalVirtualAddress {
        address: u64,
    },
    RegionOverlaps {
        left_kind: MappingKind,
        right_kind: MappingKind,
    },
    InvalidPermissions {
        kind: MappingKind,
    },
    MissingInitialThread,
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
    MappingConflict {
        virtual_address: u64,
    },
    AddressSpaceAlreadyActivated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MappingRecord {
    kind: MappingKind,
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
    physical_base_address: u64,
    tables: [PageTable; PAGE_TABLE_CAPACITY],
    used_tables: usize,
}

impl<const PAGE_TABLE_CAPACITY: usize> PageTableArena<PAGE_TABLE_CAPACITY> {
    fn new(physical_base_address: u64) -> Self {
        Self {
            physical_base_address,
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
        self.physical_base_address + (index as u64 * PAGE_SIZE_BYTES)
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
        if physical_address < self.physical_base_address {
            return None;
        }
        let offset = physical_address - self.physical_base_address;
        if !offset.is_multiple_of(PAGE_SIZE_BYTES) {
            return None;
        }
        let index = usize::try_from(offset / PAGE_SIZE_BYTES).ok()?;
        if index >= self.used_tables {
            return None;
        }
        Some(index)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootPageTableBringup<
    const PAGE_TABLE_CAPACITY: usize,
    const THREAD_CAPACITY: usize,
    const FIXED_MAPPING_CAPACITY: usize,
    const MAPPING_RECORD_CAPACITY: usize,
> {
    phase: BringupPhase,
    layout: EarlyKernelVmLayout<THREAD_CAPACITY, FIXED_MAPPING_CAPACITY>,
    page_tables: PageTableArena<PAGE_TABLE_CAPACITY>,
    mapping_records: Vec<MappingRecord, MAPPING_RECORD_CAPACITY>,
    bringup_trace: Vec<BringupStep, MAX_BRINGUP_TRACE_STEPS>,
    mapped_pages: usize,
    satp_value: usize,
    activated: bool,
}

impl<
        const PAGE_TABLE_CAPACITY: usize,
        const THREAD_CAPACITY: usize,
        const FIXED_MAPPING_CAPACITY: usize,
        const MAPPING_RECORD_CAPACITY: usize,
    >
    RootPageTableBringup<
        PAGE_TABLE_CAPACITY,
        THREAD_CAPACITY,
        FIXED_MAPPING_CAPACITY,
        MAPPING_RECORD_CAPACITY,
    >
{
    /// # Errors
    ///
    /// Returns an error when the supplied early kernel VM layout violates the
    /// fixed bring-up invariants or exceeds bounded page-table capacity.
    pub fn construct(
        layout: EarlyKernelVmLayout<THREAD_CAPACITY, FIXED_MAPPING_CAPACITY>,
    ) -> Result<Self, BringupError> {
        let mut bringup = Self {
            phase: BringupPhase::Reset,
            satp_value: 0,
            activated: false,
            mapped_pages: 0,
            page_tables: PageTableArena::new(layout.root_table_physical_address),
            layout,
            mapping_records: Vec::new(),
            bringup_trace: Vec::new(),
        };

        bringup.trace(BringupStep::ValidateLayout);
        bringup.validate_layout()?;
        bringup.phase = BringupPhase::LayoutValidated;

        bringup.trace(BringupStep::BuildTables);
        bringup.page_tables.clear();
        bringup.build_fixed_mappings()?;
        bringup.satp_value = bringup.encode_satp()?;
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
    pub fn root_table_physical_address(&self) -> u64 {
        self.page_tables.table_physical_address(0)
    }

    /// # Errors
    ///
    /// Returns an error when the address space was already activated or when
    /// the deterministic bring-up sequence cannot be completed for the
    /// bootstrap thread on the current architecture.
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
        let bootstrap_thread_name = bootstrap_thread.thread.thread_name.clone();
        let bootstrap_context_virtual_address = bootstrap_thread.context_region.virtual_address;
        let previous_interrupt_state = hal.read_supervisor_interrupt_state();
        let _disabled_interrupt_state = hal.disable_supervisor_interrupts();
        let bootstrap_supervisor_scratch = usize::try_from(bootstrap_context_virtual_address)
            .map_err(|_| BringupError::UnsupportedWordSize { bits: usize::BITS })?;

        self.trace(BringupStep::WriteSupervisorScratch);
        hal.write_supervisor_scratch(bootstrap_supervisor_scratch);
        self.phase = BringupPhase::SupervisorScratchInstalled;

        self.trace(BringupStep::InstallTrapVector);
        // Program stvec before satp so any fault immediately after the page-table
        // switch still vectors into a handler defined for the new address space.
        hal.install_supervisor_trap_vector(SupervisorTrapVectorSlot {
            base: usize::try_from(self.layout.trap_vectors.region.virtual_address)
                .map_err(|_| BringupError::UnsupportedWordSize { bits: usize::BITS })?,
            mode: self.layout.trap_vectors.mode,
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
            bootstrap_thread: bootstrap_thread_name,
            bootstrap_supervisor_scratch,
        })
    }

    #[must_use]
    pub fn translate(&self, virtual_address: u64) -> Option<Translation> {
        let mut table_index = 0usize;
        let mut level = SV39_LEVELS - 1;

        loop {
            let entry =
                self.page_tables.table(table_index).entries[sv39_index(virtual_address, level)];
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

    fn validate_layout(&mut self) -> Result<(), BringupError> {
        ensure_64_bit_platform()?;
        ensure_region_shape(
            self.layout.root_table_physical_address,
            PAGE_SIZE_BYTES,
            MappingKind::FixedDeviceWindow,
        )?;
        self.validate_region(
            MappingKind::KernelText,
            self.layout.kernel_text,
            MappingPermissions::kernel_text(),
        )?;
        self.validate_region(
            MappingKind::KernelData,
            self.layout.kernel_data,
            MappingPermissions::kernel_data(),
        )?;
        self.validate_region(
            MappingKind::TrapVectors,
            self.layout.trap_vectors.region,
            MappingPermissions::trap_vectors(),
        )?;

        if self.layout.initial_threads.is_empty() {
            return Err(BringupError::MissingInitialThread);
        }

        for index in 0..self.layout.initial_threads.len() {
            let thread = self.layout.initial_threads[index].clone();
            self.validate_region(
                MappingKind::InitialThreadStack,
                thread.stack_region,
                MappingPermissions::initial_thread_stack(),
            )?;
            self.validate_region(
                MappingKind::InitialThreadContext,
                thread.context_region,
                MappingPermissions::initial_thread_context(),
            )?;

            if !self
                .layout
                .kernel_text
                .contains_virtual_address(thread.thread.entry_point)
            {
                return Err(BringupError::ThreadEntryOutsideExecutableRegion {
                    thread_name_len: thread.thread.thread_name.len(),
                    entry_point: thread.thread.entry_point,
                });
            }

            if !thread
                .stack_region
                .contains_virtual_address(thread.thread.stack_pointer.saturating_sub(1))
                && !thread
                    .stack_region
                    .contains_virtual_address(thread.thread.stack_pointer)
            {
                return Err(BringupError::ThreadStackPointerOutsideStackRegion {
                    thread_name_len: thread.thread.thread_name.len(),
                    stack_pointer: thread.thread.stack_pointer,
                });
            }

            self.push_mapping_record(MappingKind::InitialThreadStack, thread.stack_region)?;
            self.push_mapping_record(MappingKind::InitialThreadContext, thread.context_region)?;
        }

        for index in 0..self.layout.fixed_mappings.len() {
            let mapping = self.layout.fixed_mappings[index].clone();
            self.validate_region(mapping.kind, mapping.region, mapping.permissions)?;
            self.push_mapping_record(mapping.kind, mapping.region)?;
        }

        self.push_mapping_record(MappingKind::KernelText, self.layout.kernel_text)?;
        self.push_mapping_record(MappingKind::KernelData, self.layout.kernel_data)?;
        self.push_mapping_record(MappingKind::TrapVectors, self.layout.trap_vectors.region)?;

        Ok(())
    }

    #[allow(clippy::unused_self)]
    fn validate_region(
        &self,
        kind: MappingKind,
        region: VirtualMemoryRegion,
        expected_permissions: MappingPermissions,
    ) -> Result<(), BringupError> {
        ensure_region_shape(region.virtual_address, region.size_bytes, kind)?;
        ensure_region_alignment(region.physical_address)?;
        if !is_sv39_canonical(region.virtual_address) {
            return Err(BringupError::NonCanonicalVirtualAddress {
                address: region.virtual_address,
            });
        }

        if expected_permissions.is_empty() {
            return Err(BringupError::InvalidPermissions { kind });
        }
        Ok(())
    }

    fn push_mapping_record(
        &mut self,
        kind: MappingKind,
        region: VirtualMemoryRegion,
    ) -> Result<(), BringupError> {
        let range = region.virtual_address..region.end_address();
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
        Ok(())
    }

    fn build_fixed_mappings(&mut self) -> Result<(), BringupError> {
        self.map_region(
            MappingKind::KernelText,
            self.layout.kernel_text,
            MappingPermissions::kernel_text(),
        )?;
        self.map_region(
            MappingKind::KernelData,
            self.layout.kernel_data,
            MappingPermissions::kernel_data(),
        )?;
        self.map_region(
            MappingKind::TrapVectors,
            self.layout.trap_vectors.region,
            MappingPermissions::trap_vectors(),
        )?;

        for index in 0..self.layout.initial_threads.len() {
            let thread = self.layout.initial_threads[index].clone();
            self.map_region(
                MappingKind::InitialThreadStack,
                thread.stack_region,
                MappingPermissions::initial_thread_stack(),
            )?;
            self.map_region(
                MappingKind::InitialThreadContext,
                thread.context_region,
                MappingPermissions::initial_thread_context(),
            )?;
        }

        for index in 0..self.layout.fixed_mappings.len() {
            let mapping = self.layout.fixed_mappings[index].clone();
            self.map_region(mapping.kind, mapping.region, mapping.permissions)?;
        }

        Ok(())
    }

    fn map_region(
        &mut self,
        _kind: MappingKind,
        region: VirtualMemoryRegion,
        permissions: MappingPermissions,
    ) -> Result<(), BringupError> {
        let page_count = usize::try_from(region.virtual_page_count())
            .map_err(|_| BringupError::UnsupportedWordSize { bits: usize::BITS })?;
        for page_index in 0..page_count {
            let page_offset = (page_index as u64) * PAGE_SIZE_BYTES;
            self.map_page(
                region.virtual_address + page_offset,
                region.physical_address + page_offset,
                permissions,
            )?;
            self.mapped_pages += 1;
        }
        Ok(())
    }

    fn map_page(
        &mut self,
        virtual_address: u64,
        physical_address: u64,
        permissions: MappingPermissions,
    ) -> Result<(), BringupError> {
        let root_index = sv39_index(virtual_address, 2);
        let level_one_index = self.ensure_branch(0, root_index)?;
        let middle_index = sv39_index(virtual_address, 1);
        let level_zero_index = self.ensure_branch(level_one_index, middle_index)?;
        let leaf_index = sv39_index(virtual_address, 0);
        let leaf_table = self.page_tables.table_mut(level_zero_index);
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
        let root_ppn = usize::try_from(self.root_table_physical_address() >> PAGE_SHIFT)
            .map_err(|_| BringupError::UnsupportedWordSize { bits: usize::BITS })?;
        let asid = usize::from(self.layout.asid);
        let mode_shift = usize::BITS as usize - 4;
        Ok((SATP_MODE_SV39 << mode_shift) | (asid << 44) | root_ppn)
    }

    fn trace(&mut self, step: BringupStep) {
        let _ = self.bringup_trace.push(step);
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
    kind: MappingKind,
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
fn encode_leaf_entry(physical_address: u64, permissions: MappingPermissions) -> usize {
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

fn permissions_from_pte(entry: usize) -> MappingPermissions {
    MappingPermissions {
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

fn sv39_index(virtual_address: u64, level: usize) -> usize {
    let shift = PAGE_SHIFT + (level * 9);
    ((virtual_address >> shift) & 0x1ff) as usize
}

fn is_sv39_canonical(address: u64) -> bool {
    let sign_bit = 1u64 << 38;
    let upper_bits = address >> 39;
    if address & sign_bit == 0 {
        upper_bits == 0
    } else {
        upper_bits == ((1u64 << 25) - 1)
    }
}

#[cfg(test)]
mod tests {
    extern crate std as host;

    use core::cell::{Cell, RefCell};
    use host::collections::BTreeMap;
    use host::vec;
    use host::vec::Vec as HostVec;

    use crate::arch::riscv64::l2_risc_v_hal_core::{SupervisorTrapVectorMode, SSTATUS_SIE};
    use crate::microkernel_contracts::{
        parse_kernel_object_id, parse_thread_name,
        riscv_csr::{
            Csr, CsrValue, ReadWriteCsr, ReadableCsr, Satp, Sscratch, Sstatus, Stvec, WritableCsr,
        },
        riscv_fence::{DataFenceToken, InstructionSyncToken, TranslationFenceToken},
        riscv_hal::RiscvHal,
    };
    use heapless::Vec;

    use super::{
        ActivationReport, BringupError, BringupPhase, BringupStep, EarlyKernelVmLayout,
        FixedMappingDescriptor, InitialThreadContextDescriptor, MappingKind, MappingPermissions,
        RootPageTableBringup, TrapVectorDescriptor, VirtualMemoryRegion,
    };

    type Bringup = RootPageTableBringup<16, 2, 2, 8>;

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
            self.ops.borrow_mut().push(HalOp::SfenceVmaAll);
            self.sfence_vma_count.set(self.sfence_vma_count.get() + 1);
        }

        fn sfence_vma_asid<F>(&self, _token: F, _asid: usize)
        where
            F: TranslationFenceToken,
        {
            self.ops.borrow_mut().push(HalOp::SfenceVmaAll);
            self.sfence_vma_count.set(self.sfence_vma_count.get() + 1);
        }

        fn sfence_vma<F>(&self, _token: F, _vaddr: usize, _asid: usize)
        where
            F: TranslationFenceToken,
        {
            self.ops.borrow_mut().push(HalOp::SfenceVmaAll);
            self.sfence_vma_count.set(self.sfence_vma_count.get() + 1);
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

    fn sample_layout() -> EarlyKernelVmLayout<2, 2> {
        let mut initial_threads = Vec::new();
        let push_result = initial_threads.push(InitialThreadContextDescriptor {
            thread: crate::microkernel_contracts::InitialThreadDescriptor {
                thread_object_id: object_id("bootstrap-tcb"),
                thread_name: thread_name("bootstrap"),
                entry_point: 0xffff_ffc0_0000_0000,
                stack_pointer: 0xffff_ffc0_0000_e000,
                priority: 1,
                cspace_object_id: object_id("root-cspace"),
            },
            stack_region: VirtualMemoryRegion {
                virtual_address: 0xffff_ffc0_0000_d000,
                physical_address: 0x0000_0000_0001_8000,
                size_bytes: 0x2000,
            },
            context_region: VirtualMemoryRegion {
                virtual_address: 0xffff_ffc0_0000_f000,
                physical_address: 0x0000_0000_0001_a000,
                size_bytes: 0x1000,
            },
        });
        assert!(push_result.is_ok());

        let mut fixed_mappings = Vec::new();
        let push_result = fixed_mappings.push(FixedMappingDescriptor {
            kind: MappingKind::FixedDeviceWindow,
            region: VirtualMemoryRegion {
                virtual_address: 0xffff_ffc0_0001_0000,
                physical_address: 0x0000_0000_1000_0000,
                size_bytes: 0x1000,
            },
            permissions: MappingPermissions {
                read: true,
                write: true,
                execute: false,
                user: false,
                global: true,
            },
        });
        assert!(push_result.is_ok());

        EarlyKernelVmLayout {
            root_table_physical_address: 0x0000_0000_0002_0000,
            asid: 7,
            kernel_text: VirtualMemoryRegion {
                virtual_address: 0xffff_ffc0_0000_0000,
                physical_address: 0x0000_0000_0001_0000,
                size_bytes: 0x4000,
            },
            kernel_data: VirtualMemoryRegion {
                virtual_address: 0xffff_ffc0_0000_4000,
                physical_address: 0x0000_0000_0001_4000,
                size_bytes: 0x4000,
            },
            trap_vectors: TrapVectorDescriptor {
                region: VirtualMemoryRegion {
                    virtual_address: 0xffff_ffc0_0000_c000,
                    physical_address: 0x0000_0000_0001_7000,
                    size_bytes: 0x1000,
                },
                mode: SupervisorTrapVectorMode::Direct,
            },
            initial_threads,
            fixed_mappings,
        }
    }

    #[test]
    fn constructs_sv39_page_tables_for_boot_layout() {
        let bringup = match Bringup::construct(sample_layout()) {
            Ok(bringup) => bringup,
            Err(error) => panic!("bringup construction failed: {error:?}"),
        };

        assert_eq!(bringup.phase(), BringupPhase::TablesConstructed);
        assert_eq!(
            bringup.bringup_trace(),
            &[BringupStep::ValidateLayout, BringupStep::BuildTables]
        );
        assert_eq!(
            bringup
                .translate(0xffff_ffc0_0000_0000)
                .map(|hit| hit.physical_address),
            Some(0x0000_0000_0001_0000)
        );
        assert_eq!(
            bringup
                .translate(0xffff_ffc0_0000_4000)
                .map(|hit| hit.physical_address),
            Some(0x0000_0000_0001_4000)
        );
        assert_eq!(
            bringup
                .translate(0xffff_ffc0_0000_c000)
                .map(|hit| hit.physical_address),
            Some(0x0000_0000_0001_7000)
        );
        assert_eq!(
            bringup
                .translate(0xffff_ffc0_0000_dfff)
                .map(|hit| hit.physical_address),
            Some(0x0000_0000_0001_8fff)
        );
        assert!(bringup.used_page_tables() >= 3);
        assert_ne!(bringup.satp_value(), 0);
    }

    #[test]
    fn activation_programs_scratch_satp_and_trap_vector_in_order() {
        let mut bringup = match Bringup::construct(sample_layout()) {
            Ok(bringup) => bringup,
            Err(error) => panic!("bringup construction failed: {error:?}"),
        };
        let hal = RecordingHal::default();
        hal.write_csr::<crate::microkernel_contracts::riscv_csr::Sstatus>(SSTATUS_SIE);

        let report: ActivationReport = match bringup.activate(&hal) {
            Ok(report) => report,
            Err(error) => panic!("activation failed: {error:?}"),
        };

        assert_eq!(report.bootstrap_thread, thread_name("bootstrap"));
        assert_eq!(
            report.bootstrap_supervisor_scratch,
            0xffff_ffc0_0000_f000usize
        );
        assert_eq!(
            report.previous_interrupt_state,
            crate::arch::riscv64::l2_risc_v_hal_core::SupervisorInterruptState::Enabled
        );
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
        assert_eq!(
            bringup.bringup_trace(),
            &[
                BringupStep::ValidateLayout,
                BringupStep::BuildTables,
                BringupStep::WriteSupervisorScratch,
                BringupStep::InstallTrapVector,
                BringupStep::ActivateSupervisorAddressSpace,
                BringupStep::Complete,
            ]
        );
        assert_eq!(bringup.phase(), BringupPhase::Complete);
        assert_eq!(hal.fence_i_count.get(), 2);
        assert_eq!(hal.sfence_vma_count.get(), 1);
    }

    #[test]
    fn rejects_overlapping_regions() {
        let mut layout = sample_layout();
        layout.kernel_data.virtual_address = layout.kernel_text.virtual_address + 0x3000;

        let Err(error) = Bringup::construct(layout) else {
            panic!("overlapping layout should fail");
        };

        assert_eq!(
            error,
            BringupError::RegionOverlaps {
                left_kind: MappingKind::KernelText,
                right_kind: MappingKind::KernelData,
            }
        );
    }

    #[test]
    fn rejects_thread_entry_outside_kernel_text() {
        let mut layout = sample_layout();
        layout.initial_threads[0].thread.entry_point = layout.kernel_data.virtual_address;

        let Err(error) = Bringup::construct(layout) else {
            panic!("invalid entry point should fail");
        };

        assert_eq!(
            error,
            BringupError::ThreadEntryOutsideExecutableRegion {
                thread_name_len: "bootstrap".len(),
                entry_point: 0xffff_ffc0_0000_4000,
            }
        );
    }

    #[test]
    fn rejects_duplicate_activation() {
        let mut bringup = match Bringup::construct(sample_layout()) {
            Ok(bringup) => bringup,
            Err(error) => panic!("bringup construction failed: {error:?}"),
        };
        let hal = RecordingHal::default();

        let first = bringup.activate(&hal);
        assert!(first.is_ok());
        let second = bringup.activate(&hal);
        assert_eq!(second, Err(BringupError::AddressSpaceAlreadyActivated));
    }
}
