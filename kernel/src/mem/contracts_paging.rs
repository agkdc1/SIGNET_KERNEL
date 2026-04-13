use heapless::Vec;

use crate::KernelObjectId;

pub const PAGE_SIZE_BYTES: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingMode {
    Sv39,
    Sv48,
}

impl PagingMode {
    #[must_use]
    pub const fn levels(self) -> usize {
        match self {
            Self::Sv39 => 3,
            Self::Sv48 => 4,
        }
    }

    #[must_use]
    pub const fn satp_mode_bits(self) -> usize {
        match self {
            Self::Sv39 => 8,
            Self::Sv48 => 9,
        }
    }

    #[must_use]
    pub const fn is_canonical(self, address: u64) -> bool {
        match self {
            Self::Sv39 => {
                let sign_bit = 1u64 << 38;
                let upper_bits = address >> 39;
                if address & sign_bit == 0 {
                    upper_bits == 0
                } else {
                    upper_bits == ((1u64 << 25) - 1)
                }
            }
            Self::Sv48 => {
                let sign_bit = 1u64 << 47;
                let upper_bits = address >> 48;
                if address & sign_bit == 0 {
                    upper_bits == 0
                } else {
                    upper_bits == ((1u64 << 16) - 1)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingRegionKind {
    KernelText,
    KernelData,
    TrapVectors,
    InitialThreadStack,
    InitialThreadContext,
    UserText,
    UserData,
    DeviceWindow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct PagingPermissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    pub user: bool,
    pub global: bool,
}

impl PagingPermissions {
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
    pub const fn kernel_rw() -> Self {
        Self {
            read: true,
            write: true,
            execute: false,
            user: false,
            global: false,
        }
    }

    #[must_use]
    pub const fn user_rx() -> Self {
        Self {
            read: true,
            write: false,
            execute: true,
            user: true,
            global: false,
        }
    }

    #[must_use]
    pub const fn user_rw() -> Self {
        Self {
            read: true,
            write: true,
            execute: false,
            user: true,
            global: false,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.read && !self.write && !self.execute
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingTrapVectorMode {
    Direct,
    Vectored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectBackedVirtualRegion {
    pub object_id: KernelObjectId,
    pub kind: PagingRegionKind,
    pub virtual_address: u64,
    pub physical_address: u64,
    pub size_bytes: u64,
    pub permissions: PagingPermissions,
}

impl ObjectBackedVirtualRegion {
    #[must_use]
    pub fn end_address(&self) -> u64 {
        self.virtual_address + self.size_bytes
    }

    #[must_use]
    pub fn contains_virtual_address(&self, address: u64) -> bool {
        address >= self.virtual_address && address < self.end_address()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapVectorRegion {
    pub region: ObjectBackedVirtualRegion,
    pub mode: PagingTrapVectorMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadPagingBinding {
    pub thread_object_id: KernelObjectId,
    pub stack_region: ObjectBackedVirtualRegion,
    pub context_region: ObjectBackedVirtualRegion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageTableObjectDescriptor {
    pub object_id: KernelObjectId,
    pub physical_address: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagingBootstrapLayout<
    const THREAD_CAPACITY: usize,
    const FIXED_MAPPING_CAPACITY: usize,
    const PAGE_TABLE_CAPACITY: usize,
> {
    pub root_vspace_id: KernelObjectId,
    pub root_page_table_object_id: KernelObjectId,
    pub mode: PagingMode,
    pub asid: u16,
    pub kernel_text: ObjectBackedVirtualRegion,
    pub kernel_data: ObjectBackedVirtualRegion,
    pub trap_vectors: TrapVectorRegion,
    pub initial_threads: Vec<ThreadPagingBinding, THREAD_CAPACITY>,
    pub fixed_mappings: Vec<ObjectBackedVirtualRegion, FIXED_MAPPING_CAPACITY>,
    pub page_table_objects: Vec<PageTableObjectDescriptor, PAGE_TABLE_CAPACITY>,
}
