#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

use crate::cap::page_grant::{rights_subset, GrantAddress, GrantPageRequest, PageId, WardId};
use crate::microkernel_contracts::CapabilityRights;
use heapless::Vec;

pub const SV39_PAGE_SIZE: u64 = 4096;
pub const SV39_PAGE_MASK: u64 = SV39_PAGE_SIZE - 1;
pub const SV39_LEVELS: usize = 3;
pub const SV39_ENTRIES_PER_TABLE: usize = 512;
pub const SV39_VPN_BITS_PER_LEVEL: u64 = 9;
pub const SV39_PAGE_OFFSET_BITS: u64 = 12;
pub const SV39_VPN_MASK: u64 = (1 << SV39_VPN_BITS_PER_LEVEL) - 1;
pub const SV39_PTE_VALID: u64 = 1 << 0;
pub const SV39_PTE_READ: u64 = 1 << 1;
pub const SV39_PTE_WRITE: u64 = 1 << 2;
pub const SV39_PTE_EXECUTE: u64 = 1 << 3;
pub const SV39_PTE_USER: u64 = 1 << 4;
pub const SV39_PTE_GLOBAL: u64 = 1 << 5;
pub const SV39_PTE_ACCESSED: u64 = 1 << 6;
pub const SV39_PTE_DIRTY: u64 = 1 << 7;
pub const SV39_PTE_PPN_SHIFT: u64 = 10;
pub const SV39_PTE_PPN_BITS: u64 = 44;
pub const SV39_PTE_PPN_MASK: u64 = ((1u64 << SV39_PTE_PPN_BITS) - 1) << SV39_PTE_PPN_SHIFT;
pub const SV39_PTE_FLAG_MASK: u64 = 0xff;
pub const SV39_PTE_RESERVED_MASK: u64 = !(SV39_PTE_PPN_MASK | SV39_PTE_FLAG_MASK);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcreteMappingEntry {
    pub ward: WardId,
    pub page: PageId,
    pub address: GrantAddress,
    pub rights: CapabilityRights,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConcreteMmuGrantError {
    DuplicateMapping { ward: WardId, address: GrantAddress },
    CapacityExceeded { capacity: usize },
    RightsEscalate,
    CrossWardWithoutAuthority { source: WardId, target: WardId },
    Sv39PteInvalid(Sv39GrantPteError),
    Sv39WalkInstallInvalid(Sv39WalkInstallError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sv39Vpn {
    pub l2: usize,
    pub l1: usize,
    pub l0: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sv39WalkInstallError {
    UnalignedVirtualAddress { address: GrantAddress },
    TableIndexOutOfRange { table: usize, capacity: usize },
    TableCapacityExceeded { capacity: usize },
    DuplicateLeaf { address: GrantAddress },
    InvalidIntermediateEntry { table: usize, index: usize },
    TableReferenceOutOfRange { table: usize, capacity: usize },
    LeafPteInvalid(Sv39GrantPteError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sv39PageTableEntry {
    Absent,
    Table { table: usize },
    Leaf(Sv39GrantPte),
    RawInvalid { raw: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sv39GrantPteFlags {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    pub user: bool,
    pub global: bool,
    pub accessed: bool,
    pub dirty: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sv39GrantPte {
    pub raw: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sv39GrantPteError {
    UnalignedVirtualAddress { address: GrantAddress },
    ReservedBitsSet { bits: u64 },
    WriteWithoutRead,
    NotLeaf,
    Invalid,
}

impl Sv39GrantPteFlags {
    #[must_use]
    pub const fn from_rights(rights: CapabilityRights) -> Self {
        Self {
            read: rights.read,
            write: rights.write,
            execute: rights.execute,
            user: true,
            global: false,
            accessed: true,
            dirty: rights.write,
        }
    }
}

impl Sv39GrantPte {
    pub fn from_grant_mapping(entry: ConcreteMappingEntry) -> Result<Self, Sv39GrantPteError> {
        if u64::from(entry.address.0) & SV39_PAGE_MASK != 0 {
            return Err(Sv39GrantPteError::UnalignedVirtualAddress {
                address: entry.address,
            });
        }
        Self::encode(
            page_frame_address(entry.page),
            Sv39GrantPteFlags::from_rights(entry.rights),
        )
    }

    pub fn encode(frame_address: u64, flags: Sv39GrantPteFlags) -> Result<Self, Sv39GrantPteError> {
        if flags.write && !flags.read {
            return Err(Sv39GrantPteError::WriteWithoutRead);
        }

        let ppn = frame_address / SV39_PAGE_SIZE;
        let raw = (ppn << SV39_PTE_PPN_SHIFT)
            | SV39_PTE_VALID
            | flag_bit(flags.read, SV39_PTE_READ)
            | flag_bit(flags.write, SV39_PTE_WRITE)
            | flag_bit(flags.execute, SV39_PTE_EXECUTE)
            | flag_bit(flags.user, SV39_PTE_USER)
            | flag_bit(flags.global, SV39_PTE_GLOBAL)
            | flag_bit(flags.accessed, SV39_PTE_ACCESSED)
            | flag_bit(flags.dirty, SV39_PTE_DIRTY);
        Self::decode(raw)
    }

    pub fn decode(raw: u64) -> Result<Self, Sv39GrantPteError> {
        let reserved = raw & SV39_PTE_RESERVED_MASK;
        if reserved != 0 {
            return Err(Sv39GrantPteError::ReservedBitsSet { bits: reserved });
        }
        if raw & SV39_PTE_VALID == 0 {
            return Err(Sv39GrantPteError::Invalid);
        }
        let read = raw & SV39_PTE_READ != 0;
        let write = raw & SV39_PTE_WRITE != 0;
        let execute = raw & SV39_PTE_EXECUTE != 0;
        if write && !read {
            return Err(Sv39GrantPteError::WriteWithoutRead);
        }
        if !read && !write && !execute {
            return Err(Sv39GrantPteError::NotLeaf);
        }
        Ok(Self { raw })
    }

    #[must_use]
    pub const fn ppn(self) -> u64 {
        (self.raw & SV39_PTE_PPN_MASK) >> SV39_PTE_PPN_SHIFT
    }

    #[must_use]
    pub const fn flags(self) -> Sv39GrantPteFlags {
        Sv39GrantPteFlags {
            read: self.raw & SV39_PTE_READ != 0,
            write: self.raw & SV39_PTE_WRITE != 0,
            execute: self.raw & SV39_PTE_EXECUTE != 0,
            user: self.raw & SV39_PTE_USER != 0,
            global: self.raw & SV39_PTE_GLOBAL != 0,
            accessed: self.raw & SV39_PTE_ACCESSED != 0,
            dirty: self.raw & SV39_PTE_DIRTY != 0,
        }
    }
}

impl Sv39Vpn {
    pub fn from_grant_address(address: GrantAddress) -> Result<Self, Sv39WalkInstallError> {
        let raw = u64::from(address.0);
        if raw & SV39_PAGE_MASK != 0 {
            return Err(Sv39WalkInstallError::UnalignedVirtualAddress { address });
        }
        Ok(Self {
            l2: vpn_index(raw, 2),
            l1: vpn_index(raw, 1),
            l0: vpn_index(raw, 0),
        })
    }

    #[must_use]
    pub const fn indexes(self) -> [usize; SV39_LEVELS] {
        [self.l2, self.l1, self.l0]
    }
}

impl Sv39PageTableEntry {
    pub fn from_raw_intermediate(raw: u64) -> Result<Self, Sv39WalkInstallError> {
        if raw == 0 {
            return Ok(Self::Absent);
        }
        let reserved = raw & SV39_PTE_RESERVED_MASK;
        let flags = raw & SV39_PTE_FLAG_MASK;
        let leaf_flags = flags & (SV39_PTE_READ | SV39_PTE_WRITE | SV39_PTE_EXECUTE);
        if raw & SV39_PTE_VALID == 0 || reserved != 0 || leaf_flags != 0 {
            return Err(Sv39WalkInstallError::InvalidIntermediateEntry { table: 0, index: 0 });
        }
        Ok(Self::Table {
            table: ((raw & SV39_PTE_PPN_MASK) >> SV39_PTE_PPN_SHIFT) as usize,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedSv39PageTables<const MAX_TABLES: usize> {
    tables: Vec<[Sv39PageTableEntry; SV39_ENTRIES_PER_TABLE], MAX_TABLES>,
}

impl<const MAX_TABLES: usize> BoundedSv39PageTables<MAX_TABLES> {
    #[must_use]
    pub fn new() -> Self {
        let mut tables = Vec::new();
        let _ = tables.push([Sv39PageTableEntry::Absent; SV39_ENTRIES_PER_TABLE]);
        Self { tables }
    }

    #[must_use]
    pub fn table_count(&self) -> usize {
        self.tables.len()
    }

    pub fn entry(
        &self,
        table: usize,
        index: usize,
    ) -> Result<Sv39PageTableEntry, Sv39WalkInstallError> {
        if table >= self.tables.len() {
            return Err(Sv39WalkInstallError::TableIndexOutOfRange {
                table,
                capacity: self.tables.len(),
            });
        }
        if index >= SV39_ENTRIES_PER_TABLE {
            return Err(Sv39WalkInstallError::TableIndexOutOfRange {
                table: index,
                capacity: SV39_ENTRIES_PER_TABLE,
            });
        }
        Ok(self.tables[table][index])
    }

    pub fn set_entry_for_test(
        &mut self,
        table: usize,
        index: usize,
        entry: Sv39PageTableEntry,
    ) -> Result<(), Sv39WalkInstallError> {
        if table >= self.tables.len() {
            return Err(Sv39WalkInstallError::TableIndexOutOfRange {
                table,
                capacity: self.tables.len(),
            });
        }
        if index >= SV39_ENTRIES_PER_TABLE {
            return Err(Sv39WalkInstallError::TableIndexOutOfRange {
                table: index,
                capacity: SV39_ENTRIES_PER_TABLE,
            });
        }
        self.tables[table][index] = entry;
        Ok(())
    }

    pub fn install_grant_leaf(
        &mut self,
        entry: ConcreteMappingEntry,
    ) -> Result<Sv39GrantPte, Sv39WalkInstallError> {
        let vpn = Sv39Vpn::from_grant_address(entry.address)?;
        let pte = Sv39GrantPte::from_grant_mapping(entry)
            .map_err(Sv39WalkInstallError::LeafPteInvalid)?;
        let leaf_table = self.ensure_intermediate_path(vpn)?;
        let leaf_index = vpn.l0;
        match self.entry(leaf_table, leaf_index)? {
            Sv39PageTableEntry::Absent => {
                self.tables[leaf_table][leaf_index] = Sv39PageTableEntry::Leaf(pte);
                Ok(pte)
            }
            Sv39PageTableEntry::Leaf(_) => Err(Sv39WalkInstallError::DuplicateLeaf {
                address: entry.address,
            }),
            Sv39PageTableEntry::Table { .. } | Sv39PageTableEntry::RawInvalid { .. } => {
                Err(Sv39WalkInstallError::InvalidIntermediateEntry {
                    table: leaf_table,
                    index: leaf_index,
                })
            }
        }
    }

    fn ensure_intermediate_path(&mut self, vpn: Sv39Vpn) -> Result<usize, Sv39WalkInstallError> {
        let mut table = 0;
        for index in [vpn.l2, vpn.l1] {
            match self.entry(table, index)? {
                Sv39PageTableEntry::Absent => {
                    let next = self.allocate_table()?;
                    self.tables[table][index] = Sv39PageTableEntry::Table { table: next };
                    table = next;
                }
                Sv39PageTableEntry::Table { table: next } => {
                    if next >= self.tables.len() {
                        return Err(Sv39WalkInstallError::TableReferenceOutOfRange {
                            table: next,
                            capacity: self.tables.len(),
                        });
                    }
                    table = next;
                }
                Sv39PageTableEntry::Leaf(_) | Sv39PageTableEntry::RawInvalid { .. } => {
                    return Err(Sv39WalkInstallError::InvalidIntermediateEntry { table, index });
                }
            }
        }
        Ok(table)
    }

    fn allocate_table(&mut self) -> Result<usize, Sv39WalkInstallError> {
        let index = self.tables.len();
        self.tables
            .push([Sv39PageTableEntry::Absent; SV39_ENTRIES_PER_TABLE])
            .map_err(|_| Sv39WalkInstallError::TableCapacityExceeded {
                capacity: MAX_TABLES,
            })?;
        Ok(index)
    }
}

impl<const MAX_TABLES: usize> Default for BoundedSv39PageTables<MAX_TABLES> {
    fn default() -> Self {
        Self::new()
    }
}

#[must_use]
pub const fn page_frame_address(page: PageId) -> u64 {
    (page.0 as u64) * SV39_PAGE_SIZE
}

const fn flag_bit(enabled: bool, bit: u64) -> u64 {
    if enabled {
        bit
    } else {
        0
    }
}

fn vpn_index(address: u64, level: u64) -> usize {
    ((address >> (SV39_PAGE_OFFSET_BITS + (level * SV39_VPN_BITS_PER_LEVEL))) & SV39_VPN_MASK)
        as usize
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedMmuGrantTable<const MAX_MAPPINGS: usize> {
    entries: Vec<ConcreteMappingEntry, MAX_MAPPINGS>,
}

impl<const MAX_MAPPINGS: usize> BoundedMmuGrantTable<MAX_MAPPINGS> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn entries(&self) -> &[ConcreteMappingEntry] {
        &self.entries
    }

    #[must_use]
    pub fn has_mapping(&self, ward: WardId, address: GrantAddress) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.ward == ward && entry.address == address)
    }

    pub fn install_grant_mapping(
        &mut self,
        request: GrantPageRequest,
        source_rights: CapabilityRights,
        source_has_authority: bool,
    ) -> Result<ConcreteMappingEntry, ConcreteMmuGrantError> {
        if request.source != request.target && !source_has_authority {
            return Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: request.source,
                target: request.target,
            });
        }
        if !rights_subset(request.requested_rights, source_rights) {
            return Err(ConcreteMmuGrantError::RightsEscalate);
        }
        if self.has_mapping(request.target, request.address) {
            return Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: request.target,
                address: request.address,
            });
        }

        let entry = ConcreteMappingEntry {
            ward: request.target,
            page: request.page,
            address: request.address,
            rights: request.requested_rights,
        };
        self.entries
            .push(entry)
            .map_err(|_| ConcreteMmuGrantError::CapacityExceeded {
                capacity: MAX_MAPPINGS,
            })?;
        Ok(entry)
    }

    pub fn install_grant_mapping_with_sv39_pte(
        &mut self,
        request: GrantPageRequest,
        source_rights: CapabilityRights,
        source_has_authority: bool,
    ) -> Result<(ConcreteMappingEntry, Sv39GrantPte), ConcreteMmuGrantError> {
        if u64::from(request.address.0) & SV39_PAGE_MASK != 0 {
            return Err(ConcreteMmuGrantError::Sv39PteInvalid(
                Sv39GrantPteError::UnalignedVirtualAddress {
                    address: request.address,
                },
            ));
        }
        if request.requested_rights.write && !request.requested_rights.read {
            return Err(ConcreteMmuGrantError::Sv39PteInvalid(
                Sv39GrantPteError::WriteWithoutRead,
            ));
        }

        let entry = self.install_grant_mapping(request, source_rights, source_has_authority)?;
        let pte = Sv39GrantPte::from_grant_mapping(entry)
            .map_err(ConcreteMmuGrantError::Sv39PteInvalid)?;
        Ok((entry, pte))
    }

    pub fn install_grant_mapping_with_sv39_walk<const MAX_TABLES: usize>(
        &mut self,
        page_tables: &mut BoundedSv39PageTables<MAX_TABLES>,
        request: GrantPageRequest,
        source_rights: CapabilityRights,
        source_has_authority: bool,
    ) -> Result<(ConcreteMappingEntry, Sv39GrantPte), ConcreteMmuGrantError> {
        if u64::from(request.address.0) & SV39_PAGE_MASK != 0 {
            return Err(ConcreteMmuGrantError::Sv39WalkInstallInvalid(
                Sv39WalkInstallError::UnalignedVirtualAddress {
                    address: request.address,
                },
            ));
        }
        if request.requested_rights.write && !request.requested_rights.read {
            return Err(ConcreteMmuGrantError::Sv39PteInvalid(
                Sv39GrantPteError::WriteWithoutRead,
            ));
        }

        let entry = self.install_grant_mapping(request, source_rights, source_has_authority)?;
        match page_tables.install_grant_leaf(entry) {
            Ok(pte) => Ok((entry, pte)),
            Err(error) => {
                let _ = self.entries.pop();
                Err(ConcreteMmuGrantError::Sv39WalkInstallInvalid(error))
            }
        }
    }
}

impl<const MAX_MAPPINGS: usize> Default for BoundedMmuGrantTable<MAX_MAPPINGS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        page_frame_address, BoundedMmuGrantTable, BoundedSv39PageTables, ConcreteMappingEntry,
        ConcreteMmuGrantError, Sv39GrantPte, Sv39GrantPteError, Sv39GrantPteFlags,
        Sv39PageTableEntry, Sv39Vpn, Sv39WalkInstallError, SV39_ENTRIES_PER_TABLE, SV39_PAGE_SIZE,
        SV39_PTE_READ, SV39_PTE_RESERVED_MASK, SV39_PTE_WRITE,
    };
    use crate::cap::page_grant::{GrantAddress, GrantPageRequest, PageId, WardId};
    use crate::microkernel_contracts::CapabilityRights;

    #[test]
    fn install_grant_mapping_adds_exact_requested_entry() {
        let mut table = BoundedMmuGrantTable::<2>::new();
        let request = request(WardId(1), WardId(2), CapabilityRights::read_only());

        let entry = match table.install_grant_mapping(request, CapabilityRights::full(), true) {
            Ok(entry) => entry,
            Err(error) => panic!("grant mapping should install: {error:?}"),
        };

        assert_eq!(table.len(), 1);
        assert_eq!(entry.ward, WardId(2));
        assert_eq!(entry.page, PageId(7));
        assert_eq!(entry.address, GrantAddress(0x1000));
        assert_eq!(entry.rights, CapabilityRights::read_only());
        assert_eq!(table.entries()[0], entry);
    }

    #[test]
    fn install_grant_mapping_rejects_duplicate_target_slot_without_mutation() {
        let mut table = BoundedMmuGrantTable::<2>::new();
        let request = request(WardId(1), WardId(2), CapabilityRights::read_only());
        assert!(table
            .install_grant_mapping(request, CapabilityRights::full(), true)
            .is_ok());
        let before = table.clone();

        assert_eq!(
            table.install_grant_mapping(request, CapabilityRights::full(), true),
            Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
        assert_eq!(table, before);
    }

    #[test]
    fn install_grant_mapping_enforces_source_rights_subset() {
        let mut table = BoundedMmuGrantTable::<2>::new();

        assert_eq!(
            table.install_grant_mapping(
                request(WardId(1), WardId(2), CapabilityRights::read_write()),
                CapabilityRights::read_only(),
                true
            ),
            Err(ConcreteMmuGrantError::RightsEscalate)
        );
        assert!(table.is_empty());
    }

    #[test]
    fn install_grant_mapping_reports_capacity() {
        let mut table = BoundedMmuGrantTable::<0>::new();

        assert_eq!(
            table.install_grant_mapping(
                request(WardId(1), WardId(2), CapabilityRights::read_only()),
                CapabilityRights::full(),
                true
            ),
            Err(ConcreteMmuGrantError::CapacityExceeded { capacity: 0 })
        );
        assert!(table.is_empty());
    }

    #[test]
    fn install_grant_mapping_rejects_cross_ward_without_authority() {
        let mut table = BoundedMmuGrantTable::<2>::new();

        assert_eq!(
            table.install_grant_mapping(
                request(WardId(1), WardId(2), CapabilityRights::read_only()),
                CapabilityRights::full(),
                false
            ),
            Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: WardId(1),
                target: WardId(2)
            })
        );
        assert!(table.is_empty());

        assert_eq!(
            table.install_grant_mapping(
                request(WardId(1), WardId(1), CapabilityRights::read_only()),
                CapabilityRights::full(),
                false
            ),
            Ok(ConcreteMappingEntry {
                ward: WardId(1),
                page: PageId(7),
                address: GrantAddress(0x1000),
                rights: CapabilityRights::read_only(),
            })
        );
    }

    #[test]
    fn sv39_grant_pte_round_trips_ppn_and_flags() {
        let flags = Sv39GrantPteFlags {
            read: true,
            write: true,
            execute: false,
            user: true,
            global: false,
            accessed: true,
            dirty: true,
        };

        let pte = Sv39GrantPte::encode(7 * SV39_PAGE_SIZE, flags)
            .unwrap_or_else(|error| panic!("PTE should encode: {error:?}"));
        let decoded = Sv39GrantPte::decode(pte.raw)
            .unwrap_or_else(|error| panic!("PTE should decode: {error:?}"));

        assert_eq!(decoded.ppn(), 7);
        assert_eq!(decoded.flags(), flags);
    }

    #[test]
    fn sv39_grant_pte_rejects_unaligned_virtual_address() {
        let entry = ConcreteMappingEntry {
            ward: WardId(2),
            page: PageId(7),
            address: GrantAddress(0x1001),
            rights: CapabilityRights::read_only(),
        };

        assert_eq!(
            Sv39GrantPte::from_grant_mapping(entry),
            Err(Sv39GrantPteError::UnalignedVirtualAddress {
                address: GrantAddress(0x1001)
            })
        );
    }

    #[test]
    fn sv39_grant_pte_rejects_reserved_bits() {
        let raw = SV39_PTE_RESERVED_MASK | SV39_PTE_READ;

        assert_eq!(
            Sv39GrantPte::decode(raw),
            Err(Sv39GrantPteError::ReservedBitsSet {
                bits: SV39_PTE_RESERVED_MASK
            })
        );
    }

    #[test]
    fn sv39_grant_pte_preserves_requested_right_subset() {
        let entry = ConcreteMappingEntry {
            ward: WardId(2),
            page: PageId(7),
            address: GrantAddress(0x1000),
            rights: CapabilityRights::read_write(),
        };

        let pte = Sv39GrantPte::from_grant_mapping(entry)
            .unwrap_or_else(|error| panic!("PTE should encode: {error:?}"));
        let flags = pte.flags();

        assert_eq!(pte.ppn() * SV39_PAGE_SIZE, page_frame_address(PageId(7)));
        assert!(flags.read);
        assert!(flags.write);
        assert!(!flags.execute);
    }

    #[test]
    fn sv39_grant_pte_rejects_write_without_read() {
        let flags = Sv39GrantPteFlags {
            read: false,
            write: true,
            execute: false,
            user: true,
            global: false,
            accessed: true,
            dirty: true,
        };

        assert_eq!(
            Sv39GrantPte::encode(7 * SV39_PAGE_SIZE, flags),
            Err(Sv39GrantPteError::WriteWithoutRead)
        );
        assert_eq!(
            Sv39GrantPte::decode(super::SV39_PTE_VALID | SV39_PTE_WRITE),
            Err(Sv39GrantPteError::WriteWithoutRead)
        );
    }

    #[test]
    fn install_grant_mapping_with_sv39_rejects_duplicate_without_mutation() {
        let mut table = BoundedMmuGrantTable::<2>::new();
        let request = request(WardId(1), WardId(2), CapabilityRights::read_only());
        assert!(table
            .install_grant_mapping_with_sv39_pte(request, CapabilityRights::full(), true)
            .is_ok());
        let before = table.clone();

        assert_eq!(
            table.install_grant_mapping_with_sv39_pte(request, CapabilityRights::full(), true),
            Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
        assert_eq!(table, before);
    }

    #[test]
    fn install_grant_mapping_with_sv39_rejects_cross_ward_without_authority() {
        let mut table = BoundedMmuGrantTable::<2>::new();

        assert_eq!(
            table.install_grant_mapping_with_sv39_pte(
                request(WardId(1), WardId(2), CapabilityRights::read_only()),
                CapabilityRights::full(),
                false
            ),
            Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: WardId(1),
                target: WardId(2)
            })
        );
        assert!(table.is_empty());
    }

    #[test]
    fn mva5_sv39_vpn_extraction_requires_alignment_and_bounds_indexes() {
        let vpn = Sv39Vpn::from_grant_address(GrantAddress(0x5000))
            .unwrap_or_else(|error| panic!("aligned address should extract VPN: {error:?}"));

        assert_eq!(vpn.l2, 0);
        assert_eq!(vpn.l1, 0);
        assert_eq!(vpn.l0, 5);
        assert!(vpn
            .indexes()
            .iter()
            .all(|index| *index < SV39_ENTRIES_PER_TABLE));
        assert_eq!(
            Sv39Vpn::from_grant_address(GrantAddress(0x1001)),
            Err(Sv39WalkInstallError::UnalignedVirtualAddress {
                address: GrantAddress(0x1001)
            })
        );
    }

    #[test]
    fn mva5_sv39_walk_install_success_preserves_permissions() {
        let mut mappings = BoundedMmuGrantTable::<2>::new();
        let mut page_tables = BoundedSv39PageTables::<3>::new();
        let request = request(WardId(1), WardId(2), CapabilityRights::read_write());

        let (_entry, pte) = mappings
            .install_grant_mapping_with_sv39_walk(
                &mut page_tables,
                request,
                CapabilityRights::full(),
                true,
            )
            .unwrap_or_else(|error| panic!("walk install should succeed: {error:?}"));

        let flags = pte.flags();
        assert_eq!(mappings.len(), 1);
        assert_eq!(page_tables.table_count(), 3);
        assert!(flags.read);
        assert!(flags.write);
        assert!(!flags.execute);
        assert_eq!(page_tables.entry(2, 1), Ok(Sv39PageTableEntry::Leaf(pte)));
    }

    #[test]
    fn mva5_sv39_walk_rejects_duplicate_without_mutation() {
        let mut mappings = BoundedMmuGrantTable::<2>::new();
        let mut page_tables = BoundedSv39PageTables::<3>::new();
        let request = request(WardId(1), WardId(2), CapabilityRights::read_only());
        assert!(mappings
            .install_grant_mapping_with_sv39_walk(
                &mut page_tables,
                request,
                CapabilityRights::full(),
                true
            )
            .is_ok());
        let before_mappings = mappings.clone();
        let before_page_tables = page_tables.clone();

        assert_eq!(
            mappings.install_grant_mapping_with_sv39_walk(
                &mut page_tables,
                request,
                CapabilityRights::full(),
                true
            ),
            Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
        assert_eq!(mappings, before_mappings);
        assert_eq!(page_tables, before_page_tables);
    }

    #[test]
    fn mva5_sv39_walk_rejects_invalid_intermediate_entry() {
        let mut mappings = BoundedMmuGrantTable::<2>::new();
        let mut page_tables = BoundedSv39PageTables::<3>::new();
        let bad_leaf = Sv39GrantPte::encode(
            7 * SV39_PAGE_SIZE,
            Sv39GrantPteFlags::from_rights(CapabilityRights::read_only()),
        )
        .unwrap_or_else(|error| panic!("test leaf should encode: {error:?}"));
        page_tables
            .set_entry_for_test(0, 0, Sv39PageTableEntry::Leaf(bad_leaf))
            .unwrap_or_else(|error| panic!("test setup should set entry: {error:?}"));

        assert_eq!(
            mappings.install_grant_mapping_with_sv39_walk(
                &mut page_tables,
                request(WardId(1), WardId(2), CapabilityRights::read_only()),
                CapabilityRights::full(),
                true
            ),
            Err(ConcreteMmuGrantError::Sv39WalkInstallInvalid(
                Sv39WalkInstallError::InvalidIntermediateEntry { table: 0, index: 0 }
            ))
        );
        assert!(mappings.is_empty());
    }

    #[test]
    fn mva5_sv39_walk_rejects_out_of_range_table_reference() {
        let mut mappings = BoundedMmuGrantTable::<2>::new();
        let mut page_tables = BoundedSv39PageTables::<3>::new();
        page_tables
            .set_entry_for_test(0, 0, Sv39PageTableEntry::Table { table: 9 })
            .unwrap_or_else(|error| panic!("test setup should set entry: {error:?}"));

        assert_eq!(
            mappings.install_grant_mapping_with_sv39_walk(
                &mut page_tables,
                request(WardId(1), WardId(2), CapabilityRights::read_only()),
                CapabilityRights::full(),
                true
            ),
            Err(ConcreteMmuGrantError::Sv39WalkInstallInvalid(
                Sv39WalkInstallError::TableReferenceOutOfRange {
                    table: 9,
                    capacity: 1
                }
            ))
        );
        assert!(mappings.is_empty());
    }

    #[test]
    fn mva5_sv39_walk_reports_capacity_exhaustion() {
        let mut mappings = BoundedMmuGrantTable::<2>::new();
        let mut page_tables = BoundedSv39PageTables::<2>::new();

        assert_eq!(
            mappings.install_grant_mapping_with_sv39_walk(
                &mut page_tables,
                request(WardId(1), WardId(2), CapabilityRights::read_only()),
                CapabilityRights::full(),
                true
            ),
            Err(ConcreteMmuGrantError::Sv39WalkInstallInvalid(
                Sv39WalkInstallError::TableCapacityExceeded { capacity: 2 }
            ))
        );
        assert!(mappings.is_empty());
    }

    #[test]
    fn mva5_sv39_walk_rejects_cross_ward_without_authority() {
        let mut mappings = BoundedMmuGrantTable::<2>::new();
        let mut page_tables = BoundedSv39PageTables::<3>::new();

        assert_eq!(
            mappings.install_grant_mapping_with_sv39_walk(
                &mut page_tables,
                request(WardId(1), WardId(2), CapabilityRights::read_only()),
                CapabilityRights::full(),
                false
            ),
            Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: WardId(1),
                target: WardId(2)
            })
        );
        assert!(mappings.is_empty());
        assert_eq!(page_tables.table_count(), 1);
    }

    fn request(
        source: WardId,
        target: WardId,
        requested_rights: CapabilityRights,
    ) -> GrantPageRequest {
        GrantPageRequest {
            source,
            target,
            page: PageId(7),
            address: GrantAddress(0x1000),
            requested_rights,
            current_epoch: 0,
        }
    }
}
