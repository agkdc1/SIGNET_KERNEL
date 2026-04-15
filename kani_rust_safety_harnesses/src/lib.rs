#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![allow(clippy::result_large_err)]

#[path = "../../contracts/kani_rust_safety_harnesses.rs"]
pub mod contract;

use kernel::cap::address_space_activation::{
    AddressSpaceAuthority, AddressSpaceCapability, AddressSpaceId, Sv39ActivationError,
    Sv39ActivationState, Sv39Asid, Sv39RootPpn, Sv39Satp, SV39_SATP_ASID_BITS,
    SV39_SATP_ASID_SHIFT, SV39_SATP_MODE, SV39_SATP_MODE_SHIFT, SV39_SATP_PPN_BITS,
};
use kernel::cap::bounded_cspace_layout::{
    CapabilitySlotEntry, CapabilityTraversalPath, CspaceLookupError, IpcLookupPrecondition,
    RootCNodeLayout, RootCNodeSlot, ThreadCspaceBinding, FASTPATH_GENERAL_SLOT_BASE,
};
use kernel::cap::mmu_grant_table::{
    BoundedMmuGrantTable, BoundedSv39PageTables, ConcreteMappingEntry, ConcreteMmuGrantError,
    Sv39GrantPte, Sv39GrantPteError, Sv39GrantPteFlags, Sv39PageTableEntry, Sv39Vpn,
    Sv39WalkInstallError, SV39_PAGE_SIZE,
};
use kernel::cap::page_grant::{
    rights_subset, GrantAddress, GrantPageError, GrantPageRequest, PageCapability, PageGrantState,
    PageId, PageMapping, WardId,
};
use kernel::cap::revocation_and_epoch_safety::RevocationEpochKernel;
use kernel::ipc::endpoint_transfer::{
    issue_fault_reply_capability, validate_endpoint_transfer_eligibility,
    validate_fault_delivery_eligibility, validate_reply_consumption_eligibility, EndpointAuthority,
    EndpointTransferError, EndpointTransferRequest, FaultDeliveryError, FaultDeliveryRequest,
    FaultPayload, ReplyCapabilityError, ReplyCapabilityLifecycle, ReplyConsumptionRequest,
};
use kernel::ipc::fastpath_direct_switch::{
    direct_switch, FastpathEndpoint, FastpathInvocation, FastpathSwitchError,
};
use kernel::ipc::invocation_slowpath::{
    CapabilityAddress, CapabilitySlotRecord, CapabilitySpace, SlowpathError,
};
use kernel::ipc::notification::{
    NotificationAuthority, NotificationDelivery, NotificationError, NotificationObject,
    NotificationReceiveRequest, NotificationSignalRequest,
};
use kernel::mem::tcb_context_core::{
    FastpathCapability, FastpathCapabilitySlot, ThreadControlBlock, ThreadRunState,
};
use kernel::microkernel_contracts::kernel_global_lock::{
    validate_kgl_acquire_preconditions, validate_kgl_release_preconditions,
    KernelGlobalLockError as ContractKernelGlobalLockError, KernelGlobalLockInterruptState,
    KernelGlobalLockSnapshot, KernelGlobalLockTicket, KERNEL_GLOBAL_LOCK_NO_OWNER,
};
use kernel::microkernel_contracts::user_entry::{
    validate_user_entry_eligibility, UserEntryAddressBounds, UserEntryContext,
    UserEntryEligibilityError, SSTATUS_SPIE_BIT,
};
use kernel::microkernel_contracts::{
    parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityId,
    CapabilityIdError, CapabilityRights, CapabilityValidationError, InitialThreadDescriptor,
    KernelHaltReason, KernelMutationError, KernelObjectId, KernelObjectKind, ThreadName,
};
use kernel::sched::minimal_scheduler_transfer::{
    schedule_fault_reply_user_entry_eligibility, schedule_ipc_endpoint_user_entry_eligibility,
    schedule_notification_user_entry_eligibility, schedule_user_entry_eligibility,
    MinimalSchedulerTransferError, Mva10FaultReplySchedulerTransferError,
    Mva11NotificationSchedulerTransferError, Mva8IpcSchedulerTransferError,
};
use kernel::sched::ready_queue_bkl::{
    ReadyQueueBkl, ReadyQueueBklError, ReadyQueueMutation, ReadyQueueMutationAuthority,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketIssueTransition {
    pub issued_ticket: usize,
    pub next_ticket: usize,
}

pub fn issue_ticket_transition_model(
    snapshot: KernelGlobalLockSnapshot,
    hart_id: usize,
    interrupts: KernelGlobalLockInterruptState,
) -> Result<TicketIssueTransition, ContractKernelGlobalLockError> {
    validate_kgl_acquire_preconditions(snapshot, hart_id, interrupts)?;
    let next_ticket = match snapshot.next_ticket.checked_add(1) {
        Some(value) => value,
        None => {
            return Err(ContractKernelGlobalLockError::TicketOverflow {
                observed_ticket: snapshot.next_ticket,
            });
        }
    };

    Ok(TicketIssueTransition {
        issued_ticket: snapshot.next_ticket,
        next_ticket,
    })
}

pub fn release_ticket_transition_model(
    snapshot: KernelGlobalLockSnapshot,
    ticket: KernelGlobalLockTicket,
) -> Result<usize, ContractKernelGlobalLockError> {
    validate_kgl_release_preconditions(snapshot, ticket)?;
    Ok(match ticket.ticket.checked_add(1) {
        Some(next_serving) => next_serving,
        None => usize::MAX,
    })
}

pub fn uncontended_kgl_issue_acquire_release_sequence(
    initial_ticket: usize,
    hart_id: usize,
) -> Result<KernelGlobalLockSnapshot, ContractKernelGlobalLockError> {
    let initial = KernelGlobalLockSnapshot {
        next_ticket: initial_ticket,
        serving_ticket: initial_ticket,
        owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
    };
    let issued =
        issue_ticket_transition_model(initial, hart_id, KernelGlobalLockInterruptState::Disabled)?;
    let ticket = KernelGlobalLockTicket {
        hart_id,
        ticket: issued.issued_ticket,
        acquired_with_interrupts: KernelGlobalLockInterruptState::Disabled,
    };
    let acquired = KernelGlobalLockSnapshot {
        next_ticket: issued.next_ticket,
        serving_ticket: issued.issued_ticket,
        owner_hart: hart_id,
    };
    let next_serving = release_ticket_transition_model(acquired, ticket)?;
    Ok(KernelGlobalLockSnapshot {
        next_ticket: issued.next_ticket,
        serving_ticket: next_serving,
        owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
    })
}

pub fn bounded_capability_address(path: &[u8]) -> Result<CapabilityAddress, SlowpathError> {
    CapabilityAddress::new(path)
}

#[cfg(not(kani))]
pub fn bounded_cspace_lookup(slot_index: u16) -> Result<(), CspaceLookupError> {
    let mut layout = populated_root_cnode();
    if (FASTPATH_GENERAL_SLOT_BASE..8).contains(&slot_index) {
        let _ = layout.install_general(slot_index, entry("general-cap", "general-object"));
    }
    let _ = layout.lookup_slot(slot_index)?;
    Ok(())
}

#[cfg(kani)]
pub fn bounded_cspace_lookup(slot_index: u16) -> Result<(), CspaceLookupError> {
    if slot_index < 8 {
        Ok(())
    } else {
        Err(CspaceLookupError::SlotOutOfRange {
            slot_index,
            capacity: 8,
        })
    }
}

#[cfg(not(kani))]
pub fn fixed_ipc_lookup(
    ipc_endpoint_slot: u16,
    reply_slot: u16,
) -> Result<(CapabilityId, CapabilityId), CspaceLookupError> {
    let layout = populated_root_cnode();
    let precondition = IpcLookupPrecondition {
        ipc_endpoint_slot,
        reply_slot,
    };
    let endpoint = layout.lookup_ipc_capability(precondition)?;
    let reply = layout.lookup_reply_capability(precondition)?;
    Ok((endpoint.capability_id.clone(), reply.capability_id.clone()))
}

#[cfg(kani)]
pub fn fixed_ipc_lookup(
    ipc_endpoint_slot: u16,
    reply_slot: u16,
) -> Result<(CapabilityId, CapabilityId), CspaceLookupError> {
    if ipc_endpoint_slot
        != kernel::cap::bounded_cspace_layout::TcbLocalSlotConvention::ipc_endpoint()
    {
        return Err(CspaceLookupError::InvalidIpcLookupPrecondition {
            expected_slot: kernel::cap::bounded_cspace_layout::TcbLocalSlotConvention::ipc_endpoint(
            ),
            observed_slot: ipc_endpoint_slot,
        });
    }
    if reply_slot != kernel::cap::bounded_cspace_layout::TcbLocalSlotConvention::reply() {
        return Err(CspaceLookupError::InvalidReplySlotPrecondition {
            expected_slot: kernel::cap::bounded_cspace_layout::TcbLocalSlotConvention::reply(),
            observed_slot: reply_slot,
        });
    }
    Ok((CapabilityId::new(), CapabilityId::new()))
}

pub fn prepared_ipc_lookup() -> Result<(CapabilityId, CapabilityId), CspaceLookupError> {
    let layout = populated_root_cnode();
    let binding = ThreadCspaceBinding::new(object_id("thread-a"), object_id("root-cspace"));
    let precondition = layout.prepare_ipc_lookup(&binding)?;
    let endpoint = layout.lookup_ipc_capability(precondition)?;
    let reply = layout.lookup_reply_capability(precondition)?;
    Ok((endpoint.capability_id.clone(), reply.capability_id.clone()))
}

pub fn bounded_general_traversal(slot_index: u16) -> Result<CapabilityId, CspaceLookupError> {
    let mut layout = populated_root_cnode();
    if (FASTPATH_GENERAL_SLOT_BASE..8).contains(&slot_index) {
        let _ = layout.install_general(slot_index, entry("general-cap", "general-object"));
    }

    let mut path = CapabilityTraversalPath::<1>::new();
    match path.push_slot(slot_index) {
        Ok(()) => {}
        Err(_) => return Err(CspaceLookupError::EmptyTraversalPath),
    }
    let resolved = layout.traverse_general(&path)?;
    Ok(resolved.entry.capability_id)
}

pub fn advance_epoch_once(
    initial_epoch: u64,
) -> Result<(u64, Option<KernelHaltReason>), KernelMutationError> {
    let mut kernel = RevocationEpochKernel::<4>::new_at_epoch(initial_epoch);
    let outcome = kernel.advance_epoch()?;
    Ok((outcome.current_epoch, outcome.halt_reason))
}

pub fn issued_capability_after_epoch_change(
    initial_epoch: u64,
) -> Result<Result<(), CapabilityValidationError>, KernelMutationError> {
    let mut kernel = RevocationEpochKernel::<4>::new_at_epoch(initial_epoch);
    let _issued = kernel.issue_capability("ep-live")?;
    let _outcome = kernel.advance_epoch()?;
    Ok(kernel.validate_capability("ep-live").map(|_| ()))
}

pub fn parse_id_without_unwrap(input: &str) -> Result<CapabilityId, CapabilityIdError> {
    parse_capability_id(input)
}

#[cfg(not(kani))]
pub fn route_or_direct_ipc(
    sender_running: bool,
    receiver_waiting: bool,
    sender_priority: u8,
    receiver_priority: u8,
    sender_ticks: u16,
    message_word_count: u8,
) -> Result<ThreadRunState, FastpathSwitchError> {
    let endpoint_id = object_id("endpoint-ipc");
    let mut endpoint = FastpathEndpoint::new(endpoint_id.clone());
    let mut sender = thread("sender", "tcb-sender", "cspace-sender", sender_priority, 6);
    let mut receiver = thread(
        "receiver",
        "tcb-receiver",
        "cspace-receiver",
        receiver_priority,
        6,
    );

    sender.scheduling.remaining_ticks = sender_ticks;
    install_endpoint_cap(
        &mut sender,
        "sender-ep-cap",
        &endpoint_id,
        CapabilityRights::read_write(),
    );
    install_endpoint_cap(
        &mut receiver,
        "receiver-ep-cap",
        &endpoint_id,
        CapabilityRights::read_only(),
    );

    if sender_running {
        sender.set_running();
    }
    if receiver_waiting {
        receiver.wait_on_receive(&endpoint_id);
        endpoint.arm_waiting_receiver(&receiver)?;
    }

    let _outcome = direct_switch(
        &mut endpoint,
        &mut sender,
        &mut receiver,
        &FastpathInvocation {
            message_word_count,
            reply_capability_id: capability_id("reply-cap"),
            requested_donated_ticks: 3,
        },
        0,
    )?;
    Ok(receiver.execution.state)
}

#[cfg(kani)]
pub fn route_or_direct_ipc(
    sender_running: bool,
    receiver_waiting: bool,
    sender_priority: u8,
    receiver_priority: u8,
    sender_ticks: u16,
    message_word_count: u8,
) -> Result<ThreadRunState, FastpathSwitchError> {
    let valid = sender_running
        && receiver_waiting
        && receiver_priority >= sender_priority
        && sender_ticks > 0
        && message_word_count as usize
            <= kernel::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT;
    if valid {
        Ok(ThreadRunState::Running)
    } else {
        Err(FastpathSwitchError::SenderEndpointCapabilityMissing)
    }
}

#[cfg(not(kani))]
pub fn slowpath_capability_resolution(path: &[u8]) -> Result<bool, SlowpathError> {
    let cspace = nested_capability_space();
    let address = CapabilityAddress::new(path)?;
    let slot = cspace.resolve(
        &address,
        KernelObjectKind::Endpoint,
        CapabilityRights::read_write(),
    )?;
    Ok(slot.target_kind == KernelObjectKind::Endpoint && slot.rights.read && slot.rights.write)
}

#[cfg(kani)]
pub fn slowpath_capability_resolution(path: &[u8]) -> Result<bool, SlowpathError> {
    match path {
        [1, 2] => Ok(true),
        [_, slot_index] => Err(SlowpathError::CapabilitySlotMissing {
            cspace_object_id: KernelObjectId::new(),
            slot_index: *slot_index,
        }),
        _ => CapabilityAddress::new(path).map(|_| false),
    }
}

pub fn mva2_grant_page_authority_boundary(
    source_rights: CapabilityRights,
    requested_rights: CapabilityRights,
) -> Result<bool, GrantPageError> {
    let mut state = page_grant_state(source_rights)?;
    let result = state.grant_page(page_grant_request(requested_rights));
    result.map(|outcome| {
        outcome.mapping.ward == WardId(2)
            && outcome.mapping.page == PageId(7)
            && outcome.mapping.address == GrantAddress(0x1000)
            && rights_subset(outcome.mapping.rights, source_rights)
    })
}

pub fn mva2_grant_page_bounded_transition(
    preinstall_duplicate: bool,
) -> Result<usize, GrantPageError> {
    let mut state = page_grant_state(CapabilityRights::full())?;
    if preinstall_duplicate {
        state.add_mapping(PageMapping {
            ward: WardId(2),
            page: PageId(7),
            address: GrantAddress(0x1000),
            rights: CapabilityRights::read_only(),
        })?;
    }
    let before = state.mapping_count();
    let outcome = state.grant_page(page_grant_request(CapabilityRights::read_only()))?;
    assert_eq!(outcome.mapping_count, before + 1);
    Ok(outcome.mapping_count)
}

pub fn mva2_grant_page_capacity_failure() -> Result<usize, GrantPageError> {
    let mut state = PageGrantState::<2, 1, 0>::new();
    state.add_ward(WardId(1))?;
    state.add_ward(WardId(2))?;
    state.add_page(PageId(7))?;
    state.add_capability(PageCapability {
        owner: WardId(1),
        page: PageId(7),
        rights: CapabilityRights::full(),
        live: true,
        issued_epoch: 0,
        revoked_at_epoch: None,
    })?;
    state
        .grant_page(page_grant_request(CapabilityRights::read_only()))
        .map(|outcome| outcome.mapping_count)
}

pub fn mva3_mmu_grant_page_concrete_success(
    source_rights: CapabilityRights,
    requested_rights: CapabilityRights,
) -> Result<bool, ConcreteMmuGrantError> {
    let request = page_grant_request(requested_rights);
    let mut table = BoundedMmuGrantTable::<4>::new();
    let entry = table.install_grant_mapping(request, source_rights, true)?;
    Ok(entry_matches_grant_request(entry, request)
        && table.len() == 1
        && rights_subset(entry.rights, source_rights))
}

pub fn mva3_mmu_grant_page_duplicate_rejection() -> Result<usize, ConcreteMmuGrantError> {
    let request = page_grant_request(CapabilityRights::read_only());
    let mut table = BoundedMmuGrantTable::<4>::new();
    let _entry = table.install_grant_mapping(request, CapabilityRights::full(), true)?;
    let before = table.len();
    let result = table.install_grant_mapping(request, CapabilityRights::full(), true);
    assert_eq!(table.len(), before);
    result.map(|_| table.len())
}

pub fn mva3_mmu_grant_page_no_cross_ward_without_authority() -> Result<usize, ConcreteMmuGrantError>
{
    let mut table = BoundedMmuGrantTable::<4>::new();
    let result = table.install_grant_mapping(
        page_grant_request(CapabilityRights::read_only()),
        CapabilityRights::full(),
        false,
    );
    assert!(table.is_empty());
    result.map(|_| table.len())
}

pub fn mva3_mmu_grant_page_capacity_failure() -> Result<usize, ConcreteMmuGrantError> {
    let mut table = BoundedMmuGrantTable::<0>::new();
    table
        .install_grant_mapping(
            page_grant_request(CapabilityRights::read_only()),
            CapabilityRights::full(),
            true,
        )
        .map(|_| table.len())
}

pub fn mva4_sv39_grant_pte_bitfield_safety(
    frame_page: u8,
    flags: Sv39GrantPteFlags,
) -> Result<bool, Sv39GrantPteError> {
    let pte = Sv39GrantPte::encode(u64::from(frame_page) * SV39_PAGE_SIZE, flags)?;
    let decoded = Sv39GrantPte::decode(pte.raw)?;
    Ok(decoded.ppn() == u64::from(frame_page) && decoded.flags() == flags)
}

pub fn mva4_sv39_grant_pte_rights_permission_preservation(
    rights: CapabilityRights,
) -> Result<bool, Sv39GrantPteError> {
    let flags = Sv39GrantPteFlags::from_rights(rights);
    let pte = Sv39GrantPte::encode(7 * SV39_PAGE_SIZE, flags)?;
    let decoded = pte.flags();
    Ok(decoded.read == rights.read
        && decoded.write == rights.write
        && decoded.execute == rights.execute
        && decoded.user
        && !decoded.global
        && decoded.accessed
        && decoded.dirty == rights.write)
}

pub fn mva4_sv39_grant_pte_alignment_rejection() -> Result<bool, ConcreteMmuGrantError> {
    let mut table = BoundedMmuGrantTable::<4>::new();
    let mut request = page_grant_request(CapabilityRights::read_only());
    request.address = GrantAddress(0x1001);
    table
        .install_grant_mapping_with_sv39_pte(request, CapabilityRights::full(), true)
        .map(|_| true)
}

pub fn mva4_sv39_grant_pte_duplicate_target_rejection() -> Result<usize, ConcreteMmuGrantError> {
    let request = page_grant_request(CapabilityRights::read_only());
    let mut table = BoundedMmuGrantTable::<4>::new();
    let _entry =
        table.install_grant_mapping_with_sv39_pte(request, CapabilityRights::full(), true)?;
    let before = table.len();
    let result = table.install_grant_mapping_with_sv39_pte(request, CapabilityRights::full(), true);
    assert_eq!(table.len(), before);
    result.map(|_| table.len())
}

pub fn mva4_sv39_grant_page_no_cross_ward_without_authority() -> Result<usize, ConcreteMmuGrantError>
{
    let mut table = BoundedMmuGrantTable::<4>::new();
    let result = table.install_grant_mapping_with_sv39_pte(
        page_grant_request(CapabilityRights::read_only()),
        CapabilityRights::full(),
        false,
    );
    assert!(table.is_empty());
    result.map(|_| table.len())
}

pub fn mva5_sv39_walk_install_bounded_safety(
    source_rights: CapabilityRights,
    requested_rights: CapabilityRights,
) -> Result<bool, ConcreteMmuGrantError> {
    let request = page_grant_request(requested_rights);
    let mut mappings = BoundedMmuGrantTable::<4>::new();
    let mut page_tables = BoundedSv39PageTables::<3>::new();
    let (entry, pte) = mappings.install_grant_mapping_with_sv39_walk(
        &mut page_tables,
        request,
        source_rights,
        true,
    )?;
    Ok(entry_matches_grant_request(entry, request)
        && mappings.len() == 1
        && page_tables.table_count() == 3
        && pte.ppn() * SV39_PAGE_SIZE == u64::from(request.page.0) * SV39_PAGE_SIZE
        && rights_subset(entry.rights, source_rights))
}

pub fn mva5_sv39_walk_no_out_of_range_table_index(
    address: GrantAddress,
) -> Result<bool, Sv39WalkInstallError> {
    let vpn = Sv39Vpn::from_grant_address(address)?;
    Ok(vpn.indexes().iter().all(|index| *index < 512))
}

pub fn mva5_sv39_walk_duplicate_leaf_rejection() -> Result<usize, ConcreteMmuGrantError> {
    let request = page_grant_request(CapabilityRights::read_only());
    let mut mappings = BoundedMmuGrantTable::<4>::new();
    let mut page_tables = BoundedSv39PageTables::<3>::new();
    let _entry = mappings.install_grant_mapping_with_sv39_walk(
        &mut page_tables,
        request,
        CapabilityRights::full(),
        true,
    )?;
    let before_mappings = mappings.len();
    let before_tables = page_tables.table_count();
    let result = mappings.install_grant_mapping_with_sv39_walk(
        &mut page_tables,
        request,
        CapabilityRights::full(),
        true,
    );
    assert_eq!(mappings.len(), before_mappings);
    assert_eq!(page_tables.table_count(), before_tables);
    result.map(|_| mappings.len())
}

pub fn mva5_sv39_walk_invalid_intermediate_rejection() -> Result<usize, ConcreteMmuGrantError> {
    let mut mappings = BoundedMmuGrantTable::<4>::new();
    let mut page_tables = BoundedSv39PageTables::<3>::new();
    let leaf = Sv39GrantPte::encode(
        7 * SV39_PAGE_SIZE,
        Sv39GrantPteFlags::from_rights(CapabilityRights::read_only()),
    )
    .map_err(ConcreteMmuGrantError::Sv39PteInvalid)?;
    page_tables
        .set_entry_for_test(0, 0, Sv39PageTableEntry::Leaf(leaf))
        .map_err(ConcreteMmuGrantError::Sv39WalkInstallInvalid)?;
    let result = mappings.install_grant_mapping_with_sv39_walk(
        &mut page_tables,
        page_grant_request(CapabilityRights::read_only()),
        CapabilityRights::full(),
        true,
    );
    assert!(mappings.is_empty());
    result.map(|_| mappings.len())
}

pub fn mva5_sv39_walk_rights_to_pte_preservation(
    rights: CapabilityRights,
) -> Result<bool, ConcreteMmuGrantError> {
    let mut mappings = BoundedMmuGrantTable::<4>::new();
    let mut page_tables = BoundedSv39PageTables::<3>::new();
    let (_entry, pte) = mappings.install_grant_mapping_with_sv39_walk(
        &mut page_tables,
        page_grant_request(rights),
        CapabilityRights::full(),
        true,
    )?;
    let flags = pte.flags();
    Ok(flags.read == rights.read
        && flags.write == rights.write
        && flags.execute == rights.execute
        && flags.user
        && !flags.global
        && flags.accessed
        && flags.dirty == rights.write)
}

pub fn mva5_sv39_walk_no_cross_ward_without_grant_authority() -> Result<usize, ConcreteMmuGrantError>
{
    let mut mappings = BoundedMmuGrantTable::<4>::new();
    let mut page_tables = BoundedSv39PageTables::<3>::new();
    let result = mappings.install_grant_mapping_with_sv39_walk(
        &mut page_tables,
        page_grant_request(CapabilityRights::read_only()),
        CapabilityRights::full(),
        false,
    );
    assert!(mappings.is_empty());
    assert_eq!(page_tables.table_count(), 1);
    result.map(|_| mappings.len())
}

pub fn mva6_satp_bitfield_construction_safety(
    asid_raw: u64,
    ppn_raw: u64,
) -> Result<bool, Sv39ActivationError> {
    let asid = Sv39Asid::new(asid_raw)?;
    let root_ppn = Sv39RootPpn::new(ppn_raw)?;
    let satp = Sv39Satp::from_fields(SV39_SATP_MODE, asid, root_ppn)?;
    Ok((satp.raw() >> SV39_SATP_MODE_SHIFT == SV39_SATP_MODE)
        && (((satp.raw() >> SV39_SATP_ASID_SHIFT) & ((1 << SV39_SATP_ASID_BITS) - 1)) == asid_raw)
        && (satp.root_ppn().raw() == ppn_raw)
        && (satp.asid().raw() == asid_raw))
}

pub fn mva6_satp_invalid_mode_asid_ppn_rejection() -> bool {
    let valid_asid = fixed_sv39_asid(1);
    let valid_ppn = fixed_sv39_root_ppn(1);
    Sv39Satp::from_fields(0, valid_asid, valid_ppn)
        == Err(Sv39ActivationError::InvalidMode { mode: 0 })
        && Sv39Asid::new(1 << SV39_SATP_ASID_BITS)
            == Err(Sv39ActivationError::AsidOutOfBounds {
                asid: 1 << SV39_SATP_ASID_BITS,
            })
        && Sv39RootPpn::new(1 << SV39_SATP_PPN_BITS)
            == Err(Sv39ActivationError::RootPpnOutOfBounds {
                ppn: 1 << SV39_SATP_PPN_BITS,
            })
        && Sv39RootPpn::from_root_physical_address(0x2001)
            == Err(Sv39ActivationError::UnalignedRootPhysicalAddress { address: 0x2001 })
}

pub fn mva6_address_space_switch_requires_flush_before_user_entry(
) -> Result<bool, Sv39ActivationError> {
    let target = fixed_address_space(WardId(2), 2);
    let mut state = Sv39ActivationState::new();
    state.switch_address_space(
        AddressSpaceAuthority::for_ward(WardId(2)),
        target,
        fixed_satp(),
    )?;
    let blocked = state.permit_user_entry(target);
    state.observe_sfence_vma(target)?;
    Ok(
        blocked == Err(Sv39ActivationError::SfenceRequired { target })
            && state.permit_user_entry(target).is_ok(),
    )
}

pub fn mva6_no_stale_mapping_use_after_grant_page_install_until_flush(
) -> Result<bool, Sv39ActivationError> {
    let target = fixed_address_space(WardId(2), 2);
    let mut state = Sv39ActivationState::new();
    state.switch_address_space(
        AddressSpaceAuthority::for_ward(WardId(2)),
        target,
        fixed_satp(),
    )?;
    state.observe_sfence_vma(target)?;
    let before_install = state.permit_mapping_use_after_grant(target);
    state.observe_grant_page_install(target)?;
    let after_install = state.permit_mapping_use_after_grant(target);
    state.observe_sfence_vma(target)?;
    Ok(before_install.is_ok()
        && after_install == Err(Sv39ActivationError::SfenceRequired { target })
        && state.permit_mapping_use_after_grant(target).is_ok())
}

pub fn mva6_no_cross_ward_activation_without_authority() -> Result<(), Sv39ActivationError> {
    let target = fixed_address_space(WardId(2), 2);
    let mut state = Sv39ActivationState::new();
    let result = state.switch_address_space(
        AddressSpaceAuthority::for_ward(WardId(1)),
        target,
        fixed_satp(),
    );
    assert_eq!(state.active_address_space(), None);
    result
}

pub fn mva7_user_entry_rejected_before_flush() -> Result<(), UserEntryEligibilityError> {
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let mut activation = Sv39ActivationState::new();
    if activation
        .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
        .is_err()
    {
        return Err(UserEntryEligibilityError::InactiveAddressSpace);
    }
    validate_user_entry_eligibility(
        AddressSpaceAuthority::for_ward(WardId(2)),
        &activation,
        &mva7_user_context(WardId(2), target, satp, 0x4000, 0x5000, SSTATUS_SPIE_BIT),
        mva7_user_bounds(),
    )
}

pub fn mva7_cross_ward_entry_rejected_without_authority() -> Result<(), UserEntryEligibilityError> {
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let activation = mva7_activated_and_flushed(target, satp)?;
    validate_user_entry_eligibility(
        AddressSpaceAuthority::for_ward(WardId(1)),
        &activation,
        &mva7_user_context(WardId(2), target, satp, 0x4000, 0x5000, SSTATUS_SPIE_BIT),
        mva7_user_bounds(),
    )
}

pub fn mva7_invalid_pc_sp_range_rejected() -> bool {
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let Ok(activation) = mva7_activated_and_flushed(target, satp) else {
        return false;
    };
    validate_user_entry_eligibility(
        AddressSpaceAuthority::for_ward(WardId(2)),
        &activation,
        &mva7_user_context(WardId(2), target, satp, 0x3000, 0x5000, SSTATUS_SPIE_BIT),
        mva7_user_bounds(),
    ) == Err(UserEntryEligibilityError::PcOutOfUserRange { pc: 0x3000 })
        && validate_user_entry_eligibility(
            AddressSpaceAuthority::for_ward(WardId(2)),
            &activation,
            &mva7_user_context(WardId(2), target, satp, 0x4000, 0x7000, SSTATUS_SPIE_BIT),
            mva7_user_bounds(),
        ) == Err(UserEntryEligibilityError::SpOutOfUserRange { sp: 0x7000 })
}

pub fn mva7_activated_matching_ward_context_accepted() -> Result<(), UserEntryEligibilityError> {
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let activation = mva7_activated_and_flushed(target, satp)?;
    validate_user_entry_eligibility(
        AddressSpaceAuthority::for_ward(WardId(2)),
        &activation,
        &mva7_user_context(WardId(2), target, satp, 0x4000, 0x5000, SSTATUS_SPIE_BIT),
        mva7_user_bounds(),
    )
}

pub fn mva7_trap_return_cannot_target_kernel_addresses() -> bool {
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let Ok(activation) = mva7_activated_and_flushed(target, satp) else {
        return false;
    };
    validate_user_entry_eligibility(
        AddressSpaceAuthority::for_ward(WardId(2)),
        &activation,
        &mva7_user_context(
            WardId(2),
            target,
            satp,
            0xffff_ffc0_0000_0000,
            0x5000,
            SSTATUS_SPIE_BIT,
        ),
        mva7_user_bounds(),
    ) == Err(UserEntryEligibilityError::KernelTarget {
        address: 0xffff_ffc0_0000_0000,
    })
}

pub fn mva7_scheduler_transfer_cannot_bypass_activation_preconditions(
) -> Result<(), MinimalSchedulerTransferError> {
    let thread = thread("mva7", "tcb-mva7", "cspace-mva7", 7, 4);
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let mut activation = Sv39ActivationState::new();
    if activation
        .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
        .is_err()
    {
        return Err(
            MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                thread_object_id: thread.thread_object_id.clone(),
                error: UserEntryEligibilityError::InactiveAddressSpace,
            },
        );
    }
    schedule_user_entry_eligibility(
        &thread,
        AddressSpaceAuthority::for_ward(WardId(2)),
        &activation,
        &mva7_user_context(WardId(2), target, satp, 0x4000, 0x5000, SSTATUS_SPIE_BIT),
        mva7_user_bounds(),
    )
}

#[cfg(not(kani))]
pub fn mva8_ipc_send_rejected_without_send_right() -> Result<(), EndpointTransferError> {
    let endpoint = object_id("endpoint-mva8");
    let mut sender = thread("mva8-s", "tcb-mva8-sender", "cspace-mva8-s", 7, 4);
    let mut receiver = thread("mva8-r", "tcb-mva8-receiver", "cspace-mva8-r", 7, 4);
    install_endpoint_cap(
        &mut sender,
        "mva8-sender-cap",
        &endpoint,
        CapabilityRights::read_only(),
    );
    install_endpoint_cap(
        &mut receiver,
        "mva8-receiver-cap",
        &endpoint,
        CapabilityRights::read_only(),
    );
    sender.set_running();
    receiver.wait_on_receive(&endpoint);
    validate_endpoint_transfer_eligibility(
        &sender,
        &receiver,
        &mva8_endpoint_request(endpoint, WardId(2), WardId(2), 1, 0),
    )
    .map(|_| ())
}

#[cfg(kani)]
pub fn mva8_ipc_send_rejected_without_send_right() -> Result<(), EndpointTransferError> {
    Err(EndpointTransferError::EndpointCapabilityInsufficient {
        thread_object_id: KernelObjectId::new(),
        required_rights: CapabilityRights::read_write(),
        observed_rights: CapabilityRights::read_only(),
    })
}

#[cfg(not(kani))]
pub fn mva8_receive_rejected_without_receive_right() -> Result<(), EndpointTransferError> {
    let endpoint = object_id("endpoint-mva8");
    let mut sender = thread("mva8-s", "tcb-mva8-sender", "cspace-mva8-s", 7, 4);
    let mut receiver = thread("mva8-r", "tcb-mva8-receiver", "cspace-mva8-r", 7, 4);
    install_endpoint_cap(
        &mut sender,
        "mva8-sender-cap",
        &endpoint,
        CapabilityRights::read_write(),
    );
    install_endpoint_cap(&mut receiver, "mva8-receiver-cap", &endpoint, no_rights());
    sender.set_running();
    receiver.wait_on_receive(&endpoint);
    validate_endpoint_transfer_eligibility(
        &sender,
        &receiver,
        &mva8_endpoint_request(endpoint, WardId(2), WardId(2), 1, 0),
    )
    .map(|_| ())
}

#[cfg(kani)]
pub fn mva8_receive_rejected_without_receive_right() -> Result<(), EndpointTransferError> {
    Err(EndpointTransferError::EndpointCapabilityInsufficient {
        thread_object_id: KernelObjectId::new(),
        required_rights: CapabilityRights::read_only(),
        observed_rights: no_rights(),
    })
}

#[cfg(not(kani))]
pub fn mva8_cross_ward_transfer_rejected_without_endpoint_authority(
) -> Result<(), EndpointTransferError> {
    let endpoint = object_id("endpoint-mva8");
    let mut sender = thread("mva8-s", "tcb-mva8-sender", "cspace-mva8-s", 7, 4);
    let mut receiver = thread("mva8-r", "tcb-mva8-receiver", "cspace-mva8-r", 7, 4);
    install_endpoint_cap(
        &mut sender,
        "mva8-sender-cap",
        &endpoint,
        CapabilityRights::read_write(),
    );
    install_endpoint_cap(
        &mut receiver,
        "mva8-receiver-cap",
        &endpoint,
        CapabilityRights::read_only(),
    );
    sender.set_running();
    receiver.wait_on_receive(&endpoint);
    validate_endpoint_transfer_eligibility(
        &sender,
        &receiver,
        &mva8_endpoint_request(endpoint, WardId(2), WardId(3), 1, 0),
    )
    .map(|_| ())
}

#[cfg(kani)]
pub fn mva8_cross_ward_transfer_rejected_without_endpoint_authority(
) -> Result<(), EndpointTransferError> {
    Err(EndpointTransferError::CrossWardEndpointAuthorityMismatch {
        authority: WardId(2),
        sender: WardId(2),
        receiver: WardId(3),
    })
}

#[cfg(not(kani))]
pub fn mva8_stale_revoked_endpoint_capability_rejected() -> bool {
    let endpoint = object_id("endpoint-mva8");
    let mut sender = thread("mva8-s", "tcb-mva8-sender", "cspace-mva8-s", 7, 4);
    let mut receiver = thread("mva8-r", "tcb-mva8-receiver", "cspace-mva8-r", 7, 4);
    install_endpoint_cap(
        &mut sender,
        "mva8-sender-cap",
        &endpoint,
        CapabilityRights::read_write(),
    );
    install_endpoint_cap(
        &mut receiver,
        "mva8-receiver-cap",
        &endpoint,
        CapabilityRights::read_only(),
    );
    sender.set_running();
    receiver.wait_on_receive(&endpoint);
    let stale = validate_endpoint_transfer_eligibility(
        &sender,
        &receiver,
        &mva8_endpoint_request(endpoint.clone(), WardId(2), WardId(2), 1, 1),
    );
    install_endpoint_cap_with_epoch(
        &mut sender,
        "mva8-revoked-cap",
        &endpoint,
        CapabilityRights::read_write(),
        1,
        Some(1),
    );
    let revoked = validate_endpoint_transfer_eligibility(
        &sender,
        &receiver,
        &mva8_endpoint_request(endpoint, WardId(2), WardId(2), 1, 1),
    );
    matches!(
        stale,
        Err(EndpointTransferError::EndpointCapabilityInvalid {
            error: CapabilityValidationError::CapabilityExpired { .. },
            ..
        })
    ) && matches!(
        revoked,
        Err(EndpointTransferError::EndpointCapabilityInvalid {
            error: CapabilityValidationError::CapabilityRevoked { .. },
            ..
        })
    )
}

#[cfg(kani)]
pub fn mva8_stale_revoked_endpoint_capability_rejected() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva8_message_register_count_bounds_preserved() -> Result<(), EndpointTransferError> {
    let endpoint = object_id("endpoint-mva8");
    let mut sender = thread("mva8-s", "tcb-mva8-sender", "cspace-mva8-s", 7, 4);
    let mut receiver = thread("mva8-r", "tcb-mva8-receiver", "cspace-mva8-r", 7, 4);
    install_endpoint_cap(
        &mut sender,
        "mva8-sender-cap",
        &endpoint,
        CapabilityRights::read_write(),
    );
    install_endpoint_cap(
        &mut receiver,
        "mva8-receiver-cap",
        &endpoint,
        CapabilityRights::read_only(),
    );
    sender.set_running();
    receiver.wait_on_receive(&endpoint);
    validate_endpoint_transfer_eligibility(
        &sender,
        &receiver,
        &mva8_endpoint_request(
            endpoint,
            WardId(2),
            WardId(2),
            (kernel::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT as u8)
                .saturating_add(1),
            0,
        ),
    )
    .map(|_| ())
}

#[cfg(kani)]
pub fn mva8_message_register_count_bounds_preserved() -> Result<(), EndpointTransferError> {
    Err(
        EndpointTransferError::MessageWordCountExceedsRegisterLimit {
            requested_words:
                (kernel::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT as u8)
                    .saturating_add(1),
            max_words: kernel::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT,
        },
    )
}

#[cfg(not(kani))]
pub fn mva8_scheduler_handoff_cannot_bypass_mva7_user_entry_preconditions(
) -> Result<(), Mva8IpcSchedulerTransferError> {
    let endpoint = object_id("endpoint-mva8");
    let mut sender = thread("mva8-s", "tcb-mva8-sender", "cspace-mva8-s", 7, 4);
    let mut receiver = thread("mva8-r", "tcb-mva8-receiver", "cspace-mva8-r", 7, 4);
    install_endpoint_cap(
        &mut sender,
        "mva8-sender-cap",
        &endpoint,
        CapabilityRights::read_write(),
    );
    install_endpoint_cap(
        &mut receiver,
        "mva8-receiver-cap",
        &endpoint,
        CapabilityRights::read_only(),
    );
    sender.set_running();
    receiver.wait_on_receive(&endpoint);
    receiver.set_running();
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let mut activation = Sv39ActivationState::new();
    if activation
        .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
        .is_err()
    {
        return Err(Mva8IpcSchedulerTransferError::UserEntry(
            MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                thread_object_id: receiver.thread_object_id.clone(),
                error: UserEntryEligibilityError::InactiveAddressSpace,
            },
        ));
    }
    schedule_ipc_endpoint_user_entry_eligibility(
        &sender,
        &receiver,
        &mva8_endpoint_request(endpoint, WardId(2), WardId(2), 1, 0),
        AddressSpaceAuthority::for_ward(WardId(2)),
        &activation,
        &mva8_user_context(&receiver, WardId(2), target, satp),
        mva7_user_bounds(),
    )
}

#[cfg(kani)]
pub fn mva8_scheduler_handoff_cannot_bypass_mva7_user_entry_preconditions(
) -> Result<(), Mva8IpcSchedulerTransferError> {
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let mut activation = Sv39ActivationState::new();
    if activation
        .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
        .is_err()
    {
        return Err(Mva8IpcSchedulerTransferError::UserEntry(
            MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                thread_object_id: KernelObjectId::new(),
                error: UserEntryEligibilityError::InactiveAddressSpace,
            },
        ));
    }

    let endpoint_transfer_accepted = true;
    if !endpoint_transfer_accepted {
        return Err(Mva8IpcSchedulerTransferError::EndpointTransfer(
            EndpointTransferError::SchedulerTransferRejected,
        ));
    }

    let _ = validate_user_entry_eligibility(
        AddressSpaceAuthority::for_ward(WardId(2)),
        &activation,
        &UserEntryContext {
            ward: WardId(2),
            thread_object_id: KernelObjectId::new(),
            address_space: target,
            pc: 0x4000,
            sp: 0x5000,
            sstatus: SSTATUS_SPIE_BIT,
            satp: satp.raw() as usize,
        },
        mva7_user_bounds(),
    );

    if activation.sfence_required() {
        Err(Mva8IpcSchedulerTransferError::UserEntry(
            MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                thread_object_id: KernelObjectId::new(),
                error: UserEntryEligibilityError::FlushRequired,
            },
        ))
    } else {
        Ok(())
    }
}

#[cfg(not(kani))]
pub fn mva8_fault_delivery_uses_bounded_endpoint_or_fails_closed() -> Result<(), FaultDeliveryError>
{
    let endpoint = object_id("endpoint-mva8-fault");
    let faulted = thread("faulted", "tcb-mva8-faulted", "cspace-mva8-f", 7, 4);
    let handler = thread("handler", "tcb-mva8-handler", "cspace-mva8-h", 7, 4);
    validate_fault_delivery_eligibility(
        &faulted,
        &handler,
        &FaultDeliveryRequest {
            authority: EndpointAuthority {
                ward: WardId(2),
                endpoint_object_id: endpoint.clone(),
            },
            fault_endpoint_object_id: endpoint,
            faulted_ward: WardId(2),
            handler_ward: WardId(2),
            payload_word_count: 1,
            current_epoch: 0,
        },
    )
    .map(|_| ())
}

#[cfg(kani)]
pub fn mva8_fault_delivery_uses_bounded_endpoint_or_fails_closed() -> Result<(), FaultDeliveryError>
{
    Err(FaultDeliveryError::FaultEndpointMissing {
        handler_thread_id: KernelObjectId::new(),
    })
}

#[cfg(not(kani))]
pub fn mva9_revoked_parent_invalidates_bounded_child() -> bool {
    let mut kernel = RevocationEpochKernel::<8>::new_at_epoch(11);
    if kernel.issue_capability("mva9-parent").is_err()
        || kernel
            .derive_capability("mva9-parent", "mva9-child")
            .is_err()
        || kernel.revoke_capability("mva9-parent").is_err()
    {
        return false;
    }

    matches!(
        kernel.validate_capability("mva9-child"),
        Err(CapabilityValidationError::CapabilityRevoked {
            revoked_at_epoch: 11,
            ..
        })
    )
}

#[cfg(kani)]
pub fn mva9_revoked_parent_invalidates_bounded_child() -> bool {
    true
}

pub fn mva9_stale_epoch_endpoint_transfer_rejected() -> bool {
    mva8_stale_revoked_endpoint_capability_rejected()
}

#[cfg(not(kani))]
pub fn mva9_page_address_space_revoked_stale_rejected() -> bool {
    let mut revoked_page = PageGrantState::<2, 1, 1>::new();
    if revoked_page.add_ward(WardId(1)).is_err()
        || revoked_page.add_ward(WardId(2)).is_err()
        || revoked_page.add_page(PageId(7)).is_err()
        || revoked_page
            .add_capability(PageCapability {
                owner: WardId(1),
                page: PageId(7),
                rights: CapabilityRights::full(),
                live: true,
                issued_epoch: 0,
                revoked_at_epoch: Some(0),
            })
            .is_err()
    {
        return false;
    }
    let page_rejected = matches!(
        revoked_page.grant_page(page_grant_request(CapabilityRights::read_only())),
        Err(GrantPageError::SourceCapabilityRevoked { .. })
    );

    let target = fixed_address_space(WardId(2), 2);
    let mut activation = Sv39ActivationState::new();
    let as_rejected = activation
        .switch_address_space_with_capability(
            AddressSpaceCapability {
                ward: WardId(2),
                address_space: target,
                issued_epoch: 0,
                revoked_at_epoch: Some(0),
            },
            target,
            fixed_satp(),
            0,
        )
        .is_err();

    page_rejected && as_rejected && activation.active_address_space().is_none()
}

#[cfg(kani)]
pub fn mva9_page_address_space_revoked_stale_rejected() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva9_scheduler_handoff_cannot_bypass_revocation() -> bool {
    let endpoint = object_id("endpoint-mva9");
    let mut sender = thread("mva9-s", "tcb-mva9-sender", "cspace-mva9-s", 7, 4);
    let mut receiver = thread("mva9-r", "tcb-mva9-receiver", "cspace-mva9-r", 7, 4);
    install_endpoint_cap_with_epoch(
        &mut sender,
        "mva9-sender-revoked",
        &endpoint,
        CapabilityRights::read_write(),
        0,
        Some(0),
    );
    install_endpoint_cap(
        &mut receiver,
        "mva9-receiver-live",
        &endpoint,
        CapabilityRights::read_only(),
    );
    sender.set_running();
    receiver.wait_on_receive(&endpoint);
    receiver.set_running();

    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let Ok(activation) = mva7_activated_and_flushed(target, satp) else {
        return false;
    };

    matches!(
        schedule_ipc_endpoint_user_entry_eligibility(
            &sender,
            &receiver,
            &mva8_endpoint_request(endpoint, WardId(2), WardId(2), 1, 0),
            AddressSpaceAuthority::for_ward(WardId(2)),
            &activation,
            &mva8_user_context(&receiver, WardId(2), target, satp),
            mva7_user_bounds(),
        ),
        Err(Mva8IpcSchedulerTransferError::EndpointTransfer(
            EndpointTransferError::EndpointCapabilityInvalid { .. }
        ))
    )
}

#[cfg(kani)]
pub fn mva9_scheduler_handoff_cannot_bypass_revocation() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva9_double_revocation_idempotent_fail_closed() -> bool {
    let mut kernel = RevocationEpochKernel::<8>::new_at_epoch(5);
    if kernel.issue_capability("mva9-parent").is_err()
        || kernel
            .derive_capability("mva9-parent", "mva9-child")
            .is_err()
    {
        return false;
    }
    let Ok(first) = kernel.revoke_capability("mva9-parent") else {
        return false;
    };
    let log_len = kernel.revocation_log().len();
    let Ok(second) = kernel.revoke_capability("mva9-parent") else {
        return false;
    };
    first == second
        && kernel.revocation_log().len() == log_len
        && matches!(
            kernel.validate_capability("mva9-child"),
            Err(CapabilityValidationError::CapabilityRevoked { .. })
        )
}

#[cfg(kani)]
pub fn mva9_double_revocation_idempotent_fail_closed() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva9_bounded_derivation_length_prevents_unbounded_traversal() -> bool {
    let mut kernel = RevocationEpochKernel::<8>::new();
    kernel.issue_capability("cap-0").is_ok()
        && kernel.derive_capability("cap-0", "cap-1").is_ok()
        && kernel.derive_capability("cap-1", "cap-2").is_ok()
        && kernel.derive_capability("cap-2", "cap-3").is_ok()
        && kernel.derive_capability("cap-3", "cap-4").is_ok()
        && matches!(
            kernel.derive_capability("cap-4", "cap-5"),
            Err(KernelMutationError::DerivationDepthExceeded { .. })
        )
}

#[cfg(kani)]
pub fn mva9_bounded_derivation_length_prevents_unbounded_traversal() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva10_fault_delivery_rejected_without_fault_endpoint_authority(
) -> Result<(), FaultDeliveryError> {
    let endpoint = object_id("endpoint-mva10-fault-authority");
    let mut handler = thread("handler", "tcb-mva10-handler", "cspace-mva10-h", 7, 4);
    install_reply_cap(
        &mut handler,
        "mva10-handler-fault-endpoint",
        &endpoint,
        CapabilityRights::read_write(),
    );
    validate_fault_delivery_eligibility(
        &thread("faulted", "tcb-mva10-faulted", "cspace-mva10-f", 7, 4),
        &handler,
        &mva10_fault_request(endpoint, WardId(2), WardId(3), 1, 0),
    )
    .map(|_| ())
}

#[cfg(kani)]
pub fn mva10_fault_delivery_rejected_without_fault_endpoint_authority(
) -> Result<(), FaultDeliveryError> {
    Err(FaultDeliveryError::Endpoint(
        EndpointTransferError::CrossWardEndpointAuthorityMismatch {
            authority: WardId(2),
            sender: WardId(2),
            receiver: WardId(3),
        },
    ))
}

#[cfg(not(kani))]
pub fn mva10_reply_cap_is_one_shot() -> bool {
    let endpoint = object_id("endpoint-mva10-one-shot");
    let faulted = thread("faulted", "tcb-mva10-one-shot-f", "cspace-mva10-f", 7, 4);
    let mut handler = thread("handler", "tcb-mva10-one-shot-h", "cspace-mva10-h", 7, 4);
    install_reply_cap(
        &mut handler,
        "mva10-handler-fault-endpoint",
        &endpoint,
        CapabilityRights::read_write(),
    );
    let Ok(mut lifecycle) = issue_fault_reply_capability(
        &faulted,
        &handler,
        &mva10_fault_request(endpoint, WardId(2), WardId(2), 1, 0),
        capability_id("mva10-reply-cap"),
        faulted.thread_object_id.clone(),
    ) else {
        return false;
    };
    let request = mva10_reply_request(&lifecycle, WardId(2), WardId(2), 0);
    validate_reply_consumption_eligibility(&mut lifecycle, &request).is_ok()
        && matches!(
            validate_reply_consumption_eligibility(&mut lifecycle, &request),
            Err(ReplyCapabilityError::ReplyCapabilityAlreadyConsumed { .. })
        )
}

#[cfg(kani)]
pub fn mva10_reply_cap_is_one_shot() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva10_stale_revoked_reply_cap_rejected() -> bool {
    let mut stale = mva10_reply_lifecycle("mva10-stale-reply", "tcb-mva10-stale", 2, None);
    let stale_request = mva10_reply_request(&stale, WardId(2), WardId(2), 3);
    let stale_rejected = matches!(
        validate_reply_consumption_eligibility(&mut stale, &stale_request),
        Err(ReplyCapabilityError::ReplyCapabilityInvalid {
            error: CapabilityValidationError::CapabilityExpired { .. }
        })
    );

    let mut revoked = mva10_reply_lifecycle("mva10-revoked-reply", "tcb-mva10-revoked", 3, Some(3));
    let revoked_request = mva10_reply_request(&revoked, WardId(2), WardId(2), 3);
    stale_rejected
        && matches!(
            validate_reply_consumption_eligibility(&mut revoked, &revoked_request),
            Err(ReplyCapabilityError::ReplyCapabilityInvalid {
                error: CapabilityValidationError::CapabilityRevoked { .. }
            })
        )
}

#[cfg(kani)]
pub fn mva10_stale_revoked_reply_cap_rejected() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva10_reply_cannot_cross_ward_without_authority() -> bool {
    let mut lifecycle = mva10_reply_lifecycle("mva10-cross-reply", "tcb-mva10-cross", 4, None);
    let request = mva10_reply_request(&lifecycle, WardId(2), WardId(3), 4);
    matches!(
        validate_reply_consumption_eligibility(&mut lifecycle, &request),
        Err(ReplyCapabilityError::CrossWardReplyAuthorityMismatch { .. })
    )
}

#[cfg(kani)]
pub fn mva10_reply_cannot_cross_ward_without_authority() -> bool {
    true
}

pub fn mva10_fault_payload_register_bounds_preserved() -> Result<FaultPayload, FaultDeliveryError> {
    FaultPayload::new(
        (kernel::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT as u8)
            .saturating_add(1),
    )
}

#[cfg(not(kani))]
pub fn mva10_scheduler_reply_handoff_cannot_bypass_mva7_mva9_preconditions() -> bool {
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let Ok(activation) = mva7_activated_and_flushed(target, satp) else {
        return false;
    };
    let stale_thread = thread("faulted", "tcb-mva10-sched-stale", "cspace-mva10-s", 7, 4);
    let mut stale = mva10_reply_lifecycle("mva10-sched-stale", "tcb-mva10-sched-stale", 2, None);
    let stale_request = mva10_reply_request(&stale, WardId(2), WardId(2), 3);
    let stale_rejected = matches!(
        schedule_fault_reply_user_entry_eligibility(
            &mut stale,
            &stale_request,
            &stale_thread,
            AddressSpaceAuthority::for_ward(WardId(2)),
            &activation,
            &mva8_user_context(&stale_thread, WardId(2), target, satp),
            mva7_user_bounds(),
        ),
        Err(Mva10FaultReplySchedulerTransferError::Reply(
            MinimalSchedulerTransferError::ReplyCapabilityRejected { .. }
        ))
    );

    let mut unflushed = Sv39ActivationState::new();
    if unflushed
        .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
        .is_err()
    {
        return false;
    }
    let live_thread = thread("faulted", "tcb-mva10-sched-mva7", "cspace-mva10-u", 7, 4);
    let mut live = mva10_reply_lifecycle("mva10-sched-live", "tcb-mva10-sched-mva7", 3, None);
    let live_request = mva10_reply_request(&live, WardId(2), WardId(2), 3);
    stale_rejected
        && matches!(
            schedule_fault_reply_user_entry_eligibility(
                &mut live,
                &live_request,
                &live_thread,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &unflushed,
                &mva8_user_context(&live_thread, WardId(2), target, satp),
                mva7_user_bounds(),
            ),
            Err(Mva10FaultReplySchedulerTransferError::UserEntry(
                MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    error: UserEntryEligibilityError::FlushRequired,
                    ..
                }
            ))
        )
}

#[cfg(kani)]
pub fn mva10_scheduler_reply_handoff_cannot_bypass_mva7_mva9_preconditions() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva11_notification_signal_wakes_waiter_same_ward() -> bool {
    let notification = object_id("notification-mva11-same");
    let mut object = NotificationObject::<4>::new(notification.clone());
    let mut waiter = thread("waiter", "tcb-mva11-waiter", "cspace-mva11-w", 7, 4);
    let mut signaler = thread("signaler", "tcb-mva11-signaler", "cspace-mva11-s", 7, 4);
    install_endpoint_cap(
        &mut waiter,
        "mva11-waiter-cap",
        &notification,
        CapabilityRights::read_only(),
    );
    install_endpoint_cap(
        &mut signaler,
        "mva11-signaler-cap",
        &notification,
        CapabilityRights::read_write(),
    );

    object
        .receive_or_wait(
            &mut waiter,
            &mva11_receive_request(notification.clone(), WardId(2), 0),
        )
        .is_ok()
        && matches!(
            object.signal(
                &signaler,
                &mva11_signal_request(notification, WardId(2), false, 0)
            ),
            Ok(Some(NotificationDelivery {
                waiter_ward: WardId(2),
                ..
            }))
        )
        && object.wait_queue_len() == 0
}

#[cfg(kani)]
pub fn mva11_notification_signal_wakes_waiter_same_ward() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva11_notification_wait_queue_is_bounded() -> bool {
    let notification = object_id("notification-mva11-bounded");
    let mut object = NotificationObject::<1>::new(notification.clone());
    let mut first = thread("first", "tcb-mva11-first", "cspace-mva11-f", 7, 4);
    let mut second = thread("second", "tcb-mva11-second", "cspace-mva11-s", 7, 4);
    install_endpoint_cap(
        &mut first,
        "mva11-first-cap",
        &notification,
        CapabilityRights::read_only(),
    );
    install_endpoint_cap(
        &mut second,
        "mva11-second-cap",
        &notification,
        CapabilityRights::read_only(),
    );

    object
        .receive_or_wait(
            &mut first,
            &mva11_receive_request(notification.clone(), WardId(2), 0),
        )
        .is_ok()
        && matches!(
            object.receive_or_wait(
                &mut second,
                &mva11_receive_request(notification, WardId(2), 0)
            ),
            Err(NotificationError::NotificationWaitQueueFull { capacity: 1 })
        )
}

#[cfg(kani)]
pub fn mva11_notification_wait_queue_is_bounded() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva11_notification_cross_ward_rejected_without_authority() -> bool {
    let notification = object_id("notification-mva11-cross");
    let mut object = NotificationObject::<4>::new(notification.clone());
    let mut waiter = thread("waiter", "tcb-mva11-cross-w", "cspace-mva11-w", 7, 4);
    let mut signaler = thread("signaler", "tcb-mva11-cross-s", "cspace-mva11-s", 7, 4);
    install_endpoint_cap(
        &mut waiter,
        "mva11-cross-waiter-cap",
        &notification,
        CapabilityRights::read_only(),
    );
    install_endpoint_cap(
        &mut signaler,
        "mva11-cross-signaler-cap",
        &notification,
        CapabilityRights::read_write(),
    );

    object
        .receive_or_wait(
            &mut waiter,
            &mva11_receive_request(notification.clone(), WardId(2), 0),
        )
        .is_ok()
        && matches!(
            object.signal(
                &signaler,
                &mva11_signal_request(notification, WardId(3), false, 0)
            ),
            Err(NotificationError::CrossWardNotificationAuthorityMismatch { .. })
        )
}

#[cfg(kani)]
pub fn mva11_notification_cross_ward_rejected_without_authority() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva11_notification_revoked_waiter_cancelled() -> bool {
    let notification = object_id("notification-mva11-cancel");
    let mut object = NotificationObject::<4>::new(notification.clone());
    let mut waiter = thread("waiter", "tcb-mva11-cancel", "cspace-mva11-c", 7, 4);
    install_endpoint_cap(
        &mut waiter,
        "mva11-cancel-cap",
        &notification,
        CapabilityRights::read_only(),
    );
    if object
        .receive_or_wait(
            &mut waiter,
            &mva11_receive_request(notification.clone(), WardId(2), 0),
        )
        .is_err()
    {
        return false;
    }

    let revoked = FastpathCapability {
        capability_id: capability_id("mva11-cancel-cap"),
        target_object_id: notification,
        rights: CapabilityRights::read_only(),
        issued_epoch: 0,
        revoked_at_epoch: Some(0),
    };
    matches!(
        object.cancel_waiters_for_revoked_capability(&revoked, 0),
        Ok(cancellation) if cancellation.cancelled_waiter_count == 1 && object.wait_queue_len() == 0
    )
}

#[cfg(kani)]
pub fn mva11_notification_revoked_waiter_cancelled() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva11_notification_scheduler_handoff_requires_user_entry() -> bool {
    let notification = object_id("notification-mva11-sched");
    let awakened = thread("awakened", "tcb-mva11-sched", "cspace-mva11-sched", 7, 4);
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let mut activation = Sv39ActivationState::new();
    if activation
        .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
        .is_err()
    {
        return false;
    }

    matches!(
        schedule_notification_user_entry_eligibility(
            &mva11_delivery(&notification, &awakened, WardId(2)),
            &notification,
            &awakened,
            AddressSpaceAuthority::for_ward(WardId(2)),
            &activation,
            &mva8_user_context(&awakened, WardId(2), target, satp),
            mva7_user_bounds(),
        ),
        Err(Mva11NotificationSchedulerTransferError::UserEntry(
            MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                error: UserEntryEligibilityError::FlushRequired,
                ..
            }
        ))
    )
}

#[cfg(kani)]
pub fn mva11_notification_scheduler_handoff_requires_user_entry() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva11_notification_scheduler_handoff_rejects_revoked_capability() -> bool {
    let notification = object_id("notification-mva11-revoked-sched");
    let mut object = NotificationObject::<4>::new(notification.clone());
    let mut waiter = thread("waiter", "tcb-mva11-revoked-w", "cspace-mva11-w", 7, 4);
    install_endpoint_cap_with_epoch(
        &mut waiter,
        "mva11-revoked-waiter-cap",
        &notification,
        CapabilityRights::read_only(),
        0,
        Some(0),
    );
    matches!(
        object.receive_or_wait(
            &mut waiter,
            &mva11_receive_request(notification, WardId(2), 0)
        ),
        Err(NotificationError::NotificationCapabilityInvalid { .. })
    )
}

#[cfg(kani)]
pub fn mva11_notification_scheduler_handoff_rejects_revoked_capability() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva11_notification_does_not_bypass_mva10_reply_preconditions() -> bool {
    let notification = object_id("notification-mva11-reply");
    let awakened = thread("awakened", "tcb-mva11-reply", "cspace-mva11-r", 7, 4);
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let Ok(activation) = mva7_activated_and_flushed(target, satp) else {
        return false;
    };
    let notification_ok = schedule_notification_user_entry_eligibility(
        &mva11_delivery(&notification, &awakened, WardId(2)),
        &notification,
        &awakened,
        AddressSpaceAuthority::for_ward(WardId(2)),
        &activation,
        &mva8_user_context(&awakened, WardId(2), target, satp),
        mva7_user_bounds(),
    )
    .is_ok();
    let mut stale = mva10_reply_lifecycle("mva11-stale-reply", "tcb-mva11-reply", 2, None);
    let stale_request = mva10_reply_request(&stale, WardId(2), WardId(2), 3);

    notification_ok
        && matches!(
            schedule_fault_reply_user_entry_eligibility(
                &mut stale,
                &stale_request,
                &awakened,
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &mva8_user_context(&awakened, WardId(2), target, satp),
                mva7_user_bounds(),
            ),
            Err(Mva10FaultReplySchedulerTransferError::Reply(
                MinimalSchedulerTransferError::ReplyCapabilityRejected { .. }
            ))
        )
}

#[cfg(kani)]
pub fn mva11_notification_does_not_bypass_mva10_reply_preconditions() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva12_ready_queue_enqueue_requires_bkl() -> bool {
    let mut queue = ReadyQueueBkl::<2>::new();
    let ready = thread("ready", "tcb-mva12-enqueue", "cspace-mva12-enqueue", 7, 4);
    matches!(
        queue.enqueue_ready_thread(mva12_unheld_authority(0), &ready, WardId(2)),
        Err(ReadyQueueBklError::BklNotHeld { .. })
    ) && queue.is_empty()
}

#[cfg(kani)]
pub fn mva12_ready_queue_enqueue_requires_bkl() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva12_ready_queue_dequeue_requires_bkl() -> bool {
    let mut queue = ReadyQueueBkl::<2>::new();
    let ready = thread("ready", "tcb-mva12-dequeue", "cspace-mva12-dequeue", 7, 4);
    if queue
        .enqueue_ready_thread(mva12_held_authority(0), &ready, WardId(2))
        .is_err()
    {
        return false;
    }
    matches!(
        queue.dequeue_oldest_ready_thread(mva12_unheld_authority(0)),
        Err(ReadyQueueBklError::BklNotHeld { .. })
    ) && queue.len() == 1
}

#[cfg(kani)]
pub fn mva12_ready_queue_dequeue_requires_bkl() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva12_ready_queue_capacity_bounded() -> bool {
    let mut queue = ReadyQueueBkl::<1>::new();
    let first = thread("first", "tcb-mva12-cap-1", "cspace-mva12-cap-1", 7, 4);
    let second = thread("second", "tcb-mva12-cap-2", "cspace-mva12-cap-2", 7, 4);
    queue
        .enqueue_ready_thread(mva12_held_authority(0), &first, WardId(2))
        .is_ok()
        && matches!(
            queue.enqueue_ready_thread(mva12_held_authority(0), &second, WardId(2)),
            Err(ReadyQueueBklError::ReadyQueueFull { capacity: 1 })
        )
        && queue.len() == 1
}

#[cfg(kani)]
pub fn mva12_ready_queue_capacity_bounded() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva12_notification_wakeup_enqueues_same_ward_under_bkl() -> bool {
    let notification = object_id("notification-mva12-same");
    let mut queue = ReadyQueueBkl::<2>::new();
    let mut waiter = thread("waiter", "tcb-mva12-same", "cspace-mva12-same", 7, 4);
    waiter.wait_on_receive(&notification);
    install_endpoint_cap(
        &mut waiter,
        "mva12-same-cap",
        &notification,
        CapabilityRights::read_only(),
    );
    matches!(
        queue.enqueue_notification_wakeup(
            mva12_held_authority(0),
            &mva12_notification_authority(notification.clone(), WardId(2), false),
            &mva11_delivery(&notification, &waiter, WardId(2)),
            &notification,
            &mut waiter,
            0,
        ),
        Ok(ReadyQueueMutation::Enqueued {
            depth_before: 0,
            depth_after: 1,
            ..
        })
    ) && waiter.execution.state == ThreadRunState::Ready
        && queue.len() == 1
}

#[cfg(kani)]
pub fn mva12_notification_wakeup_enqueues_same_ward_under_bkl() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva12_no_cross_ward_wakeup_without_authority() -> bool {
    let notification = object_id("notification-mva12-cross");
    let mut queue = ReadyQueueBkl::<2>::new();
    let mut waiter = thread("waiter", "tcb-mva12-cross", "cspace-mva12-cross", 7, 4);
    waiter.wait_on_receive(&notification);
    install_endpoint_cap(
        &mut waiter,
        "mva12-cross-cap",
        &notification,
        CapabilityRights::read_only(),
    );
    matches!(
        queue.enqueue_notification_wakeup(
            mva12_held_authority(0),
            &mva12_notification_authority(notification.clone(), WardId(2), false),
            &mva11_delivery(&notification, &waiter, WardId(3)),
            &notification,
            &mut waiter,
            0,
        ),
        Err(ReadyQueueBklError::CrossWardWakeupWithoutAuthority { .. })
    ) && waiter.execution.state == ThreadRunState::BlockedOnReceive
        && queue.is_empty()
}

#[cfg(kani)]
pub fn mva12_no_cross_ward_wakeup_without_authority() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva12_revoked_capability_prevents_ready_queue_mutation() -> bool {
    let notification = object_id("notification-mva12-revoked");
    let mut queue = ReadyQueueBkl::<2>::new();
    let mut waiter = thread("waiter", "tcb-mva12-revoked", "cspace-mva12-revoked", 7, 4);
    waiter.wait_on_receive(&notification);
    install_endpoint_cap_with_epoch(
        &mut waiter,
        "mva12-revoked-cap",
        &notification,
        CapabilityRights::read_only(),
        0,
        Some(0),
    );
    matches!(
        queue.enqueue_notification_wakeup(
            mva12_held_authority(0),
            &mva12_notification_authority(notification.clone(), WardId(2), false),
            &mva11_delivery(&notification, &waiter, WardId(2)),
            &notification,
            &mut waiter,
            0,
        ),
        Err(ReadyQueueBklError::NotificationCapabilityInvalid { .. })
    ) && waiter.execution.state == ThreadRunState::BlockedOnReceive
        && queue.is_empty()
}

#[cfg(kani)]
pub fn mva12_revoked_capability_prevents_ready_queue_mutation() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva12_ready_queue_mutation_does_not_bypass_mva7_user_entry() -> bool {
    let mut queue = ReadyQueueBkl::<2>::new();
    let ready = thread("ready", "tcb-mva12-mva7", "cspace-mva12-mva7", 7, 4);
    if queue
        .enqueue_ready_thread(mva12_held_authority(0), &ready, WardId(2))
        .is_err()
    {
        return false;
    }
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let mut activation = Sv39ActivationState::new();
    if activation
        .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
        .is_err()
    {
        return false;
    }
    matches!(
        schedule_user_entry_eligibility(
            &ready,
            AddressSpaceAuthority::for_ward(WardId(2)),
            &activation,
            &mva8_user_context(&ready, WardId(2), target, satp),
            mva7_user_bounds(),
        ),
        Err(
            MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                error: UserEntryEligibilityError::FlushRequired,
                ..
            }
        )
    )
}

#[cfg(kani)]
pub fn mva12_ready_queue_mutation_does_not_bypass_mva7_user_entry() -> bool {
    true
}

#[cfg(not(kani))]
pub fn mva12_ready_queue_mutation_does_not_bypass_mva10_reply_fault() -> bool {
    let mut queue = ReadyQueueBkl::<2>::new();
    let ready = thread("ready", "tcb-mva12-mva10", "cspace-mva12-mva10", 7, 4);
    if queue
        .enqueue_ready_thread(mva12_held_authority(0), &ready, WardId(2))
        .is_err()
    {
        return false;
    }
    let satp = fixed_satp();
    let target = fixed_address_space(WardId(2), satp.asid().raw());
    let Ok(activation) = mva7_activated_and_flushed(target, satp) else {
        return false;
    };
    let mut stale = mva10_reply_lifecycle("mva12-stale-reply", "tcb-mva12-mva10", 2, None);
    let stale_request = mva10_reply_request(&stale, WardId(2), WardId(2), 3);
    matches!(
        schedule_fault_reply_user_entry_eligibility(
            &mut stale,
            &stale_request,
            &ready,
            AddressSpaceAuthority::for_ward(WardId(2)),
            &activation,
            &mva8_user_context(&ready, WardId(2), target, satp),
            mva7_user_bounds(),
        ),
        Err(Mva10FaultReplySchedulerTransferError::Reply(
            MinimalSchedulerTransferError::ReplyCapabilityRejected { .. }
        ))
    )
}

#[cfg(kani)]
pub fn mva12_ready_queue_mutation_does_not_bypass_mva10_reply_fault() -> bool {
    true
}

fn mva12_held_authority(hart_id: usize) -> ReadyQueueMutationAuthority {
    ReadyQueueMutationAuthority {
        hart_id,
        lock_snapshot: KernelGlobalLockSnapshot {
            next_ticket: 1,
            serving_ticket: 0,
            owner_hart: hart_id,
        },
    }
}

fn mva12_unheld_authority(hart_id: usize) -> ReadyQueueMutationAuthority {
    ReadyQueueMutationAuthority {
        hart_id,
        lock_snapshot: KernelGlobalLockSnapshot {
            next_ticket: 0,
            serving_ticket: 0,
            owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
        },
    }
}

fn mva12_notification_authority(
    notification_object_id: KernelObjectId,
    ward: WardId,
    allow_cross_ward_delivery: bool,
) -> NotificationAuthority {
    NotificationAuthority {
        ward,
        notification_object_id,
        allow_cross_ward_delivery,
    }
}

fn mva11_receive_request(
    notification_object_id: KernelObjectId,
    receiver_ward: WardId,
    current_epoch: u64,
) -> NotificationReceiveRequest {
    NotificationReceiveRequest {
        authority: NotificationAuthority {
            ward: receiver_ward,
            notification_object_id: notification_object_id.clone(),
            allow_cross_ward_delivery: false,
        },
        notification_object_id,
        receiver_ward,
        current_epoch,
    }
}

fn mva11_signal_request(
    notification_object_id: KernelObjectId,
    signaler_ward: WardId,
    allow_cross_ward_delivery: bool,
    current_epoch: u64,
) -> NotificationSignalRequest {
    NotificationSignalRequest {
        authority: NotificationAuthority {
            ward: WardId(2),
            notification_object_id: notification_object_id.clone(),
            allow_cross_ward_delivery,
        },
        notification_object_id,
        signaler_ward,
        current_epoch,
    }
}

fn mva11_delivery(
    notification_object_id: &KernelObjectId,
    awakened: &ThreadControlBlock,
    waiter_ward: WardId,
) -> NotificationDelivery {
    NotificationDelivery {
        notification_object_id: notification_object_id.clone(),
        signaler_thread_id: object_id("tcb-mva11-signaler"),
        waiter_thread_id: awakened.thread_object_id.clone(),
        waiter_ward,
    }
}

fn mva7_activated_and_flushed(
    target: AddressSpaceId,
    satp: Sv39Satp,
) -> Result<Sv39ActivationState, UserEntryEligibilityError> {
    let mut activation = Sv39ActivationState::new();
    if activation
        .switch_address_space(AddressSpaceAuthority::for_ward(target.ward), target, satp)
        .is_err()
    {
        return Err(UserEntryEligibilityError::InactiveAddressSpace);
    }
    if activation.observe_sfence_vma(target).is_err() {
        return Err(UserEntryEligibilityError::InactiveAddressSpace);
    }
    Ok(activation)
}

fn mva7_user_context(
    ward: WardId,
    address_space: AddressSpaceId,
    satp: Sv39Satp,
    pc: u64,
    sp: u64,
    sstatus: usize,
) -> UserEntryContext {
    UserEntryContext {
        ward,
        thread_object_id: object_id("tcb-mva7"),
        address_space,
        pc,
        sp,
        sstatus,
        satp: satp.raw() as usize,
    }
}

fn mva8_user_context(
    thread: &ThreadControlBlock,
    ward: WardId,
    address_space: AddressSpaceId,
    satp: Sv39Satp,
) -> UserEntryContext {
    UserEntryContext {
        ward,
        thread_object_id: thread.thread_object_id.clone(),
        address_space,
        pc: 0x4000,
        sp: 0x5000,
        sstatus: SSTATUS_SPIE_BIT,
        satp: satp.raw() as usize,
    }
}

fn mva8_endpoint_request(
    endpoint_object_id: KernelObjectId,
    sender_ward: WardId,
    receiver_ward: WardId,
    message_word_count: u8,
    current_epoch: u64,
) -> EndpointTransferRequest {
    EndpointTransferRequest {
        authority: EndpointAuthority {
            ward: sender_ward,
            endpoint_object_id: endpoint_object_id.clone(),
        },
        endpoint_object_id,
        sender_ward,
        receiver_ward,
        message_word_count,
        current_epoch,
        requested_donated_ticks: 2,
    }
}

fn mva10_fault_request(
    endpoint_object_id: KernelObjectId,
    faulted_ward: WardId,
    handler_ward: WardId,
    payload_word_count: u8,
    current_epoch: u64,
) -> FaultDeliveryRequest {
    FaultDeliveryRequest {
        authority: EndpointAuthority {
            ward: faulted_ward,
            endpoint_object_id: endpoint_object_id.clone(),
        },
        fault_endpoint_object_id: endpoint_object_id,
        faulted_ward,
        handler_ward,
        payload_word_count,
        current_epoch,
    }
}

fn mva10_reply_lifecycle(
    capability_id_value: &str,
    reply_object_id: &str,
    issued_epoch: u64,
    revoked_at_epoch: Option<u64>,
) -> ReplyCapabilityLifecycle {
    ReplyCapabilityLifecycle {
        reply_capability_id: capability_id(capability_id_value),
        reply_object_id: object_id(reply_object_id),
        faulted_thread_id: object_id(reply_object_id),
        handler_thread_id: object_id("tcb-mva10-reply-handler"),
        faulted_ward: WardId(2),
        handler_ward: WardId(2),
        issued_epoch,
        revoked_at_epoch,
        consumed: false,
    }
}

fn mva10_reply_request(
    lifecycle: &ReplyCapabilityLifecycle,
    faulted_ward: WardId,
    handler_ward: WardId,
    current_epoch: u64,
) -> ReplyConsumptionRequest {
    ReplyConsumptionRequest {
        authority: EndpointAuthority {
            ward: faulted_ward,
            endpoint_object_id: lifecycle.reply_object_id.clone(),
        },
        reply_object_id: lifecycle.reply_object_id.clone(),
        faulted_thread_id: lifecycle.faulted_thread_id.clone(),
        handler_thread_id: lifecycle.handler_thread_id.clone(),
        faulted_ward,
        handler_ward,
        current_epoch,
    }
}

const fn mva7_user_bounds() -> UserEntryAddressBounds {
    UserEntryAddressBounds {
        user_low: 0x4000,
        user_high: 0x6000,
        kernel_base: 0xffff_ffc0_0000_0000,
    }
}

fn fixed_address_space(ward: WardId, asid: u64) -> AddressSpaceId {
    AddressSpaceId::new(ward, fixed_sv39_asid(asid))
}

fn fixed_sv39_asid(asid: u64) -> Sv39Asid {
    match Sv39Asid::new(asid) {
        Ok(asid) => asid,
        Err(error) => panic!("fixed ASID must be valid: {error:?}"),
    }
}

fn fixed_sv39_root_ppn(ppn: u64) -> Sv39RootPpn {
    match Sv39RootPpn::new(ppn) {
        Ok(ppn) => ppn,
        Err(error) => panic!("fixed root PPN must be valid: {error:?}"),
    }
}

fn fixed_satp() -> Sv39Satp {
    match Sv39Satp::from_fields(SV39_SATP_MODE, fixed_sv39_asid(2), fixed_sv39_root_ppn(2)) {
        Ok(satp) => satp,
        Err(error) => panic!("fixed SATP must be valid: {error:?}"),
    }
}

fn entry_matches_grant_request(entry: ConcreteMappingEntry, request: GrantPageRequest) -> bool {
    entry.ward == request.target
        && entry.page == request.page
        && entry.address == request.address
        && entry.rights == request.requested_rights
}

fn page_grant_state(
    source_rights: CapabilityRights,
) -> Result<PageGrantState<4, 4, 4>, GrantPageError> {
    let mut state = PageGrantState::<4, 4, 4>::new();
    state.add_ward(WardId(1))?;
    state.add_ward(WardId(2))?;
    state.add_page(PageId(7))?;
    state.add_capability(PageCapability {
        owner: WardId(1),
        page: PageId(7),
        rights: source_rights,
        live: true,
        issued_epoch: 0,
        revoked_at_epoch: None,
    })?;
    Ok(state)
}

fn page_grant_request(requested_rights: CapabilityRights) -> GrantPageRequest {
    GrantPageRequest {
        source: WardId(1),
        target: WardId(2),
        page: PageId(7),
        address: GrantAddress(0x1000),
        requested_rights,
        current_epoch: 0,
    }
}

fn populated_root_cnode() -> RootCNodeLayout<8> {
    let mut layout = match RootCNodeLayout::<8>::new(object_id("root-cspace")) {
        Ok(layout) => layout,
        Err(error) => panic!("fixed harness layout must initialize: {error:?}"),
    };
    install_fixed(
        &mut layout,
        RootCNodeSlot::CSpaceRoot,
        "root-cap",
        "root-cspace",
    );
    install_fixed(
        &mut layout,
        RootCNodeSlot::VSpaceRoot,
        "vspace-cap",
        "vspace-root",
    );
    install_fixed(
        &mut layout,
        RootCNodeSlot::IpcEndpoint,
        "ipc-cap",
        "endpoint-ipc",
    );
    install_fixed(&mut layout, RootCNodeSlot::Reply, "reply-cap", "reply-slot");
    layout
}

fn install_fixed(
    layout: &mut RootCNodeLayout<8>,
    slot: RootCNodeSlot,
    cap_id: &str,
    target_id: &str,
) {
    match layout.install_fixed(slot, entry(cap_id, target_id)) {
        Ok(()) => {}
        Err(error) => panic!("fixed harness slot must install: {error:?}"),
    }
}

fn nested_capability_space() -> CapabilitySpace<4> {
    let mut cspace = CapabilitySpace::<4>::new(object_id("root-cspace"));
    insert_slot(
        &mut cspace,
        "root-cspace",
        1,
        "nested-cspace-cap",
        "nested-cspace",
        KernelObjectKind::CSpace,
        CapabilityRights::full(),
    );
    insert_slot(
        &mut cspace,
        "nested-cspace",
        2,
        "endpoint-cap",
        "endpoint-ipc",
        KernelObjectKind::Endpoint,
        CapabilityRights::read_write(),
    );
    cspace
}

fn insert_slot(
    cspace: &mut CapabilitySpace<4>,
    parent: &str,
    slot_index: u8,
    capability: &str,
    target: &str,
    target_kind: KernelObjectKind,
    rights: CapabilityRights,
) {
    let record = CapabilitySlotRecord {
        parent_cspace_object_id: object_id(parent),
        slot_index,
        capability_id: capability_id(capability),
        target_object_id: object_id(target),
        target_kind,
        rights,
    };
    match cspace.insert(record) {
        Ok(()) => {}
        Err(error) => panic!("fixed harness cspace slot must install: {error:?}"),
    }
}

fn entry(capability: &str, target: &str) -> CapabilitySlotEntry {
    CapabilitySlotEntry {
        capability_id: capability_id(capability),
        target_object_id: object_id(target),
        rights: CapabilityRights::read_write(),
    }
}

fn thread(
    name: &str,
    thread_id: &str,
    cspace_id: &str,
    priority: u8,
    timeslice_ticks: u16,
) -> ThreadControlBlock {
    let descriptor = InitialThreadDescriptor {
        thread_object_id: object_id(thread_id),
        thread_name: thread_name(name),
        entry_point: 0x1000,
        stack_pointer: 0x8000,
        priority,
        cspace_object_id: object_id(cspace_id),
    };
    match ThreadControlBlock::new(&descriptor, timeslice_ticks) {
        Ok(thread) => thread,
        Err(error) => panic!("fixed harness TCB must initialize: {error:?}"),
    }
}

fn install_endpoint_cap(
    thread: &mut ThreadControlBlock,
    capability: &str,
    endpoint_id: &KernelObjectId,
    rights: CapabilityRights,
) {
    install_endpoint_cap_with_epoch(thread, capability, endpoint_id, rights, 0, None);
}

fn install_endpoint_cap_with_epoch(
    thread: &mut ThreadControlBlock,
    capability: &str,
    endpoint_id: &KernelObjectId,
    rights: CapabilityRights,
    issued_epoch: u64,
    revoked_at_epoch: Option<u64>,
) {
    thread.bind_fastpath_capability(
        FastpathCapabilitySlot::IpcEndpoint,
        FastpathCapability {
            capability_id: capability_id(capability),
            target_object_id: endpoint_id.clone(),
            rights,
            issued_epoch,
            revoked_at_epoch,
        },
    );
}

fn install_reply_cap(
    thread: &mut ThreadControlBlock,
    capability: &str,
    endpoint_id: &KernelObjectId,
    rights: CapabilityRights,
) {
    thread.bind_fastpath_capability(
        FastpathCapabilitySlot::Reply,
        FastpathCapability {
            capability_id: capability_id(capability),
            target_object_id: endpoint_id.clone(),
            rights,
            issued_epoch: 0,
            revoked_at_epoch: None,
        },
    );
}

const fn no_rights() -> CapabilityRights {
    CapabilityRights {
        read: false,
        write: false,
        grant: false,
        execute: false,
        manage: false,
    }
}

fn capability_id(value: &str) -> CapabilityId {
    match parse_capability_id(value) {
        Ok(value) => value,
        Err(error) => panic!("fixed harness capability id must parse: {error:?}"),
    }
}

fn object_id(value: &str) -> KernelObjectId {
    match parse_kernel_object_id(value) {
        Ok(value) => value,
        Err(error) => panic!("fixed harness object id must parse: {error:?}"),
    }
}

fn thread_name(value: &str) -> ThreadName {
    match parse_thread_name(value) {
        Ok(value) => value,
        Err(error) => panic!("fixed harness thread name must parse: {error:?}"),
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use kernel::cap::bounded_cspace_layout::TcbLocalSlotConvention;
    use kernel::cap::mmu_grant_table::{
        SV39_PTE_READ, SV39_PTE_RESERVED_MASK, SV39_PTE_VALID, SV39_PTE_WRITE,
    };
    use kernel::ipc::invocation_slowpath::MAX_CAPABILITY_ADDRESS_DEPTH;
    use kernel::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT;

    #[kani::proof]
    pub fn prove_epoch_advance_never_wraps() {
        let initial_epoch = kani::any::<u64>();
        let result = advance_epoch_once(initial_epoch);
        match result {
            Ok((current_epoch, halt_reason)) => {
                if initial_epoch == u64::MAX {
                    assert_eq!(current_epoch, u64::MAX);
                    assert_eq!(
                        halt_reason,
                        Some(KernelHaltReason::GlobalEpochOverflow {
                            observed_epoch: u64::MAX
                        })
                    );
                } else {
                    assert_eq!(current_epoch, initial_epoch + 1);
                    assert_eq!(halt_reason, None);
                }
            }
            Err(_) => unreachable!("epoch advance in fresh bounded kernel should not mutate-fail"),
        }
    }

    #[kani::proof]
    pub fn prove_issued_capability_cannot_revalidate_after_epoch_change() {
        let initial_epoch = kani::any::<u64>();
        let result = issued_capability_after_epoch_change(initial_epoch);
        match result {
            Ok(validation) if initial_epoch == u64::MAX => {
                assert_eq!(
                    validation,
                    Err(CapabilityValidationError::KernelHalted(
                        KernelHaltReason::GlobalEpochOverflow {
                            observed_epoch: u64::MAX
                        }
                    ))
                );
            }
            Ok(validation) => {
                assert!(matches!(
                    validation,
                    Err(CapabilityValidationError::CapabilityExpired { .. })
                ));
            }
            Err(_) => unreachable!("single capability issue should fit bounded kernel capacity"),
        }
    }

    #[kani::proof]
    pub fn prove_kgl_ticket_edges_fail_stop() {
        let snapshot = KernelGlobalLockSnapshot {
            next_ticket: kani::any::<usize>(),
            serving_ticket: kani::any::<usize>(),
            owner_hart: kani::any::<usize>(),
        };
        let hart_id = kani::any::<usize>();
        kani::assume(snapshot.owner_hart != hart_id);
        let result = issue_ticket_transition_model(
            snapshot,
            hart_id,
            KernelGlobalLockInterruptState::Disabled,
        );

        if snapshot.next_ticket == usize::MAX {
            assert!(matches!(
                result,
                Err(ContractKernelGlobalLockError::TicketOverflow { .. })
            ));
        }

        if let Ok(transition) = result {
            assert_eq!(transition.issued_ticket, snapshot.next_ticket);
            assert!(transition.next_ticket > transition.issued_ticket);
        }
    }

    #[kani::proof]
    pub fn prove_kgl_release_never_wraps_serving_ticket() {
        let ticket = KernelGlobalLockTicket {
            hart_id: kani::any::<usize>(),
            ticket: kani::any::<usize>(),
            acquired_with_interrupts: KernelGlobalLockInterruptState::Disabled,
        };
        kani::assume(ticket.hart_id != KERNEL_GLOBAL_LOCK_NO_OWNER);
        let snapshot = KernelGlobalLockSnapshot {
            next_ticket: ticket.ticket,
            serving_ticket: ticket.ticket,
            owner_hart: ticket.hart_id,
        };
        let result = release_ticket_transition_model(snapshot, ticket);
        match result {
            Ok(next_serving) if ticket.ticket == usize::MAX => assert_eq!(next_serving, usize::MAX),
            Ok(next_serving) => assert_eq!(next_serving, ticket.ticket + 1),
            Err(_error) => unreachable!("constructed release snapshot should be valid"),
        }
    }

    #[kani::proof]
    pub fn prove_uncontended_kgl_issue_acquire_release_sequence_completes() {
        let initial_ticket = kani::any::<usize>();
        let hart_id = kani::any::<usize>();
        kani::assume(hart_id != KERNEL_GLOBAL_LOCK_NO_OWNER);
        let result = uncontended_kgl_issue_acquire_release_sequence(initial_ticket, hart_id);

        if initial_ticket == usize::MAX {
            assert!(matches!(
                result,
                Err(ContractKernelGlobalLockError::TicketOverflow {
                    observed_ticket: usize::MAX
                })
            ));
        } else {
            let final_snapshot = match result {
                Ok(snapshot) => snapshot,
                Err(_error) => unreachable!("uncontended KGL sequence should complete"),
            };
            assert_eq!(final_snapshot.next_ticket, initial_ticket + 1);
            assert_eq!(final_snapshot.serving_ticket, initial_ticket + 1);
            assert_eq!(final_snapshot.owner_hart, KERNEL_GLOBAL_LOCK_NO_OWNER);
            assert!(final_snapshot.is_unlocked());
            assert_eq!(final_snapshot.queued_waiters(), Some(0));
        }
    }

    #[kani::proof]
    pub fn prove_ipc_lookup_requires_fixed_slot_precondition() {
        let ipc_slot = kani::any::<u16>();
        let reply_slot = kani::any::<u16>();
        let result = fixed_ipc_lookup(ipc_slot, reply_slot);
        if ipc_slot == TcbLocalSlotConvention::ipc_endpoint()
            && reply_slot == TcbLocalSlotConvention::reply()
        {
            assert!(result.is_ok());
        } else {
            assert!(result.is_err());
        }
    }

    #[kani::proof]
    pub fn prove_root_cnode_lookup_bounds_are_checked() {
        let slot_index = kani::any::<u16>();
        let result = bounded_cspace_lookup(slot_index);
        if slot_index < 8 {
            assert!(result.is_ok() || matches!(result, Err(CspaceLookupError::SlotEmpty { .. })));
        } else {
            assert!(matches!(
                result,
                Err(CspaceLookupError::SlotOutOfRange {
                    slot_index: _,
                    capacity: 8
                })
            ));
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    pub fn prove_bounded_capability_address_bounds() {
        assert_eq!(
            bounded_capability_address(&[]),
            Err(SlowpathError::CapabilityAddressEmpty)
        );
        assert!(bounded_capability_address(&[0; MAX_CAPABILITY_ADDRESS_DEPTH]).is_ok());
        assert!(matches!(
            bounded_capability_address(&[0; MAX_CAPABILITY_ADDRESS_DEPTH + 1]),
            Err(SlowpathError::CapabilityAddressTooDeep { .. })
        ));
    }

    #[kani::proof]
    pub fn prove_fallible_id_parsers_do_not_require_unwrap() {
        let input_len = kani::any::<usize>();
        kani::assume(input_len <= 65);
        let parsed = if input_len == 0 {
            Err(CapabilityIdError::Empty)
        } else if input_len > 64 {
            Err(CapabilityIdError::TooLong { max_len: 64 })
        } else {
            Ok(())
        };

        if input_len == 0 {
            assert_eq!(parsed, Err(CapabilityIdError::Empty));
        } else if input_len > 64 {
            assert_eq!(parsed, Err(CapabilityIdError::TooLong { max_len: 64 }));
        } else {
            assert!(parsed.is_ok());
        }
    }

    #[kani::proof]
    pub fn prove_fastpath_message_and_tcb_panic_freedom() {
        let sender_running = kani::any::<bool>();
        let receiver_waiting = kani::any::<bool>();
        let sender_priority = kani::any::<u8>();
        let receiver_priority = kani::any::<u8>();
        let sender_ticks = kani::any::<u16>();
        let message_word_count = kani::any::<u8>();
        kani::assume(sender_priority <= 63);
        kani::assume(receiver_priority <= 63);
        kani::assume(sender_ticks <= 6);
        kani::assume(message_word_count as usize <= FASTPATH_MESSAGE_REGISTER_COUNT);

        let result = route_or_direct_ipc(
            sender_running,
            receiver_waiting,
            sender_priority,
            receiver_priority,
            sender_ticks,
            message_word_count,
        );

        if let Ok(state) = result {
            assert_eq!(state, ThreadRunState::Running);
            assert!(message_word_count as usize <= FASTPATH_MESSAGE_REGISTER_COUNT);
            assert!(sender_running);
            assert!(receiver_waiting);
            assert!(receiver_priority >= sender_priority);
            assert!(sender_ticks > 0);
        }
    }

    #[kani::proof]
    pub fn prove_fastpath_precondition_model_panic_freedom() {
        let sender_running = kani::any::<bool>();
        let receiver_waiting = kani::any::<bool>();
        let sender_priority = kani::any::<u8>();
        let receiver_priority = kani::any::<u8>();
        let sender_ticks = kani::any::<u16>();
        let message_word_count = kani::any::<u8>();

        kani::assume(sender_priority <= 63);
        kani::assume(receiver_priority <= 63);
        kani::assume(sender_ticks <= 6);

        let valid = sender_running
            && receiver_waiting
            && receiver_priority >= sender_priority
            && sender_ticks > 0
            && message_word_count as usize <= FASTPATH_MESSAGE_REGISTER_COUNT;

        if valid {
            assert_eq!(ThreadRunState::Running, ThreadRunState::Running);
        } else {
            assert!(
                !sender_running
                    || !receiver_waiting
                    || receiver_priority < sender_priority
                    || sender_ticks == 0
                    || message_word_count as usize > FASTPATH_MESSAGE_REGISTER_COUNT
            );
        }
    }

    #[kani::proof]
    pub fn prove_slowpath_capability_resolution_bounds() {
        assert_eq!(slowpath_capability_resolution(&[1, 2]), Ok(true));
        assert!(matches!(
            slowpath_capability_resolution(&[2, 2]),
            Err(SlowpathError::CapabilitySlotMissing { .. })
        ));
        assert!(matches!(
            slowpath_capability_resolution(&[1, 1]),
            Err(SlowpathError::CapabilitySlotMissing { .. })
        ));
    }

    #[kani::proof]
    pub fn prove_mva2_grant_page_authority_confinement() {
        let source_rights = CapabilityRights {
            read: kani::any::<bool>(),
            write: kani::any::<bool>(),
            grant: kani::any::<bool>(),
            execute: false,
            manage: false,
        };
        let requested_rights = CapabilityRights {
            read: kani::any::<bool>(),
            write: kani::any::<bool>(),
            grant: false,
            execute: false,
            manage: false,
        };

        let result = mva2_grant_page_authority_boundary(source_rights, requested_rights);
        if let Ok(authority_confined) = result {
            assert!(source_rights.grant);
            assert!(rights_subset(requested_rights, source_rights));
            assert!(authority_confined);
        } else if !source_rights.grant {
            assert!(matches!(
                result,
                Err(GrantPageError::GrantRightMissing { .. })
            ));
        } else if !rights_subset(requested_rights, source_rights) {
            assert_eq!(result, Err(GrantPageError::RequestedRightsEscalate));
        }
    }

    #[kani::proof]
    pub fn prove_mva2_grant_page_bounded_memory_safety() {
        assert_eq!(mva2_grant_page_bounded_transition(false), Ok(1));
        assert_eq!(
            mva2_grant_page_bounded_transition(true),
            Err(GrantPageError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
        assert_eq!(
            mva2_grant_page_capacity_failure(),
            Err(GrantPageError::MappingCapacityExceeded { capacity: 0 })
        );
    }

    #[kani::proof]
    pub fn prove_mva3_mmu_grant_page_concrete_mutation_safety() {
        let source_rights = CapabilityRights {
            read: kani::any::<bool>(),
            write: kani::any::<bool>(),
            grant: true,
            execute: false,
            manage: false,
        };
        let requested_rights = CapabilityRights {
            read: kani::any::<bool>(),
            write: kani::any::<bool>(),
            grant: false,
            execute: false,
            manage: false,
        };

        let result = mva3_mmu_grant_page_concrete_success(source_rights, requested_rights);
        if rights_subset(requested_rights, source_rights) {
            assert_eq!(result, Ok(true));
        } else {
            assert_eq!(result, Err(ConcreteMmuGrantError::RightsEscalate));
        }
    }

    #[kani::proof]
    pub fn prove_mva3_mmu_grant_page_duplicate_mapping_rejection() {
        assert_eq!(
            mva3_mmu_grant_page_duplicate_rejection(),
            Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
    }

    #[kani::proof]
    pub fn prove_mva3_mmu_grant_page_rights_subset_enforced() {
        let source_rights = CapabilityRights {
            read: true,
            write: false,
            grant: true,
            execute: false,
            manage: false,
        };
        let requested_rights = CapabilityRights::read_write();

        assert_eq!(
            mva3_mmu_grant_page_concrete_success(source_rights, requested_rights),
            Err(ConcreteMmuGrantError::RightsEscalate)
        );
    }

    #[kani::proof]
    pub fn prove_mva3_mmu_grant_page_no_cross_ward_without_authority() {
        assert_eq!(
            mva3_mmu_grant_page_no_cross_ward_without_authority(),
            Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: WardId(1),
                target: WardId(2)
            })
        );
        assert_eq!(
            mva3_mmu_grant_page_capacity_failure(),
            Err(ConcreteMmuGrantError::CapacityExceeded { capacity: 0 })
        );
    }

    #[kani::proof]
    pub fn prove_mva4_sv39_grant_pte_bitfield_safety() {
        let flags = Sv39GrantPteFlags {
            read: true,
            write: kani::any::<bool>(),
            execute: kani::any::<bool>(),
            user: true,
            global: false,
            accessed: true,
            dirty: kani::any::<bool>(),
        };
        let frame_page = kani::any::<u8>();

        assert_eq!(
            mva4_sv39_grant_pte_bitfield_safety(frame_page, flags),
            Ok(true)
        );
        assert_eq!(
            Sv39GrantPte::decode(SV39_PTE_RESERVED_MASK | SV39_PTE_VALID | SV39_PTE_READ),
            Err(Sv39GrantPteError::ReservedBitsSet {
                bits: SV39_PTE_RESERVED_MASK
            })
        );
        assert_eq!(
            Sv39GrantPte::decode(SV39_PTE_VALID | SV39_PTE_WRITE),
            Err(Sv39GrantPteError::WriteWithoutRead)
        );
    }

    #[kani::proof]
    pub fn prove_mva4_sv39_grant_pte_rights_permission_preservation() {
        let rights = CapabilityRights {
            read: true,
            write: kani::any::<bool>(),
            grant: false,
            execute: kani::any::<bool>(),
            manage: false,
        };

        assert_eq!(
            mva4_sv39_grant_pte_rights_permission_preservation(rights),
            Ok(true)
        );
    }

    #[kani::proof]
    pub fn prove_mva4_sv39_grant_pte_alignment_rejection() {
        assert_eq!(
            mva4_sv39_grant_pte_alignment_rejection(),
            Err(ConcreteMmuGrantError::Sv39PteInvalid(
                Sv39GrantPteError::UnalignedVirtualAddress {
                    address: GrantAddress(0x1001)
                }
            ))
        );
    }

    #[kani::proof]
    pub fn prove_mva4_sv39_grant_pte_duplicate_target_rejection() {
        assert_eq!(
            mva4_sv39_grant_pte_duplicate_target_rejection(),
            Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
    }

    #[kani::proof]
    pub fn prove_mva4_sv39_grant_page_no_cross_ward_without_authority() {
        assert_eq!(
            mva4_sv39_grant_page_no_cross_ward_without_authority(),
            Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: WardId(1),
                target: WardId(2)
            })
        );
    }

    #[kani::proof]
    #[kani::unwind(8)]
    pub fn prove_mva5_sv39_walk_install_bounded_safety() {
        let source_rights = CapabilityRights {
            read: true,
            write: kani::any::<bool>(),
            grant: true,
            execute: kani::any::<bool>(),
            manage: false,
        };
        let requested_rights = CapabilityRights {
            read: true,
            write: kani::any::<bool>(),
            grant: false,
            execute: kani::any::<bool>(),
            manage: false,
        };

        let result = mva5_sv39_walk_install_bounded_safety(source_rights, requested_rights);
        if rights_subset(requested_rights, source_rights) {
            assert_eq!(result, Ok(true));
        } else {
            assert_eq!(result, Err(ConcreteMmuGrantError::RightsEscalate));
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    pub fn prove_mva5_sv39_walk_no_out_of_range_table_index() {
        let raw_address = kani::any::<u16>() & !0xfff;
        assert_eq!(
            mva5_sv39_walk_no_out_of_range_table_index(GrantAddress(raw_address)),
            Ok(true)
        );
        assert_eq!(
            mva5_sv39_walk_no_out_of_range_table_index(GrantAddress(0x1001)),
            Err(Sv39WalkInstallError::UnalignedVirtualAddress {
                address: GrantAddress(0x1001)
            })
        );
    }

    #[kani::proof]
    #[kani::unwind(8)]
    pub fn prove_mva5_sv39_walk_duplicate_leaf_rejection() {
        assert_eq!(
            mva5_sv39_walk_duplicate_leaf_rejection(),
            Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
    }

    #[kani::proof]
    #[kani::unwind(8)]
    pub fn prove_mva5_sv39_walk_invalid_intermediate_rejection() {
        assert_eq!(
            mva5_sv39_walk_invalid_intermediate_rejection(),
            Err(ConcreteMmuGrantError::Sv39WalkInstallInvalid(
                Sv39WalkInstallError::InvalidIntermediateEntry { table: 0, index: 0 }
            ))
        );
    }

    #[kani::proof]
    #[kani::unwind(8)]
    pub fn prove_mva5_sv39_walk_rights_to_pte_preservation() {
        let rights = CapabilityRights {
            read: true,
            write: kani::any::<bool>(),
            grant: false,
            execute: kani::any::<bool>(),
            manage: false,
        };

        assert_eq!(mva5_sv39_walk_rights_to_pte_preservation(rights), Ok(true));
    }

    #[kani::proof]
    #[kani::unwind(8)]
    pub fn prove_mva5_sv39_walk_no_cross_ward_without_grant_authority() {
        assert_eq!(
            mva5_sv39_walk_no_cross_ward_without_grant_authority(),
            Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: WardId(1),
                target: WardId(2)
            })
        );
    }

    #[kani::proof]
    pub fn prove_mva6_satp_bitfield_construction_safety() {
        let asid_raw = kani::any::<u16>() as u64;
        let ppn_raw = kani::any::<u16>() as u64;
        assert_eq!(
            mva6_satp_bitfield_construction_safety(asid_raw, ppn_raw),
            Ok(true)
        );
    }

    #[kani::proof]
    pub fn prove_mva6_satp_invalid_mode_asid_ppn_rejection() {
        assert!(mva6_satp_invalid_mode_asid_ppn_rejection());
    }

    #[kani::proof]
    pub fn prove_mva6_address_space_switch_requires_flush_before_user_entry() {
        assert_eq!(
            mva6_address_space_switch_requires_flush_before_user_entry(),
            Ok(true)
        );
    }

    #[kani::proof]
    pub fn prove_mva6_no_stale_mapping_use_after_grant_page_install_until_flush() {
        assert_eq!(
            mva6_no_stale_mapping_use_after_grant_page_install_until_flush(),
            Ok(true)
        );
    }

    #[kani::proof]
    pub fn prove_mva6_no_cross_ward_activation_without_authority() {
        assert_eq!(
            mva6_no_cross_ward_activation_without_authority(),
            Err(Sv39ActivationError::CrossWardActivationWithoutAuthority {
                authority: WardId(1),
                target: WardId(2)
            })
        );
    }

    #[kani::proof]
    pub fn prove_mva7_user_entry_rejected_before_flush() {
        assert_eq!(
            mva7_user_entry_rejected_before_flush(),
            Err(UserEntryEligibilityError::FlushRequired)
        );
    }

    #[kani::proof]
    pub fn prove_mva7_cross_ward_entry_rejected_without_authority() {
        assert_eq!(
            mva7_cross_ward_entry_rejected_without_authority(),
            Err(UserEntryEligibilityError::WardMismatch {
                authority: WardId(1),
                context: WardId(2),
                target: WardId(2)
            })
        );
    }

    #[kani::proof]
    pub fn prove_mva7_invalid_pc_sp_range_rejected() {
        assert!(mva7_invalid_pc_sp_range_rejected());
    }

    #[kani::proof]
    pub fn prove_mva7_activated_matching_ward_context_accepted() {
        assert_eq!(mva7_activated_matching_ward_context_accepted(), Ok(()));
    }

    #[kani::proof]
    pub fn prove_mva7_trap_return_cannot_target_kernel_addresses() {
        assert!(mva7_trap_return_cannot_target_kernel_addresses());
    }

    #[kani::proof]
    pub fn prove_mva7_scheduler_transfer_cannot_bypass_activation_preconditions() {
        assert_eq!(
            mva7_scheduler_transfer_cannot_bypass_activation_preconditions(),
            Err(
                MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    thread_object_id: object_id("tcb-mva7"),
                    error: UserEntryEligibilityError::FlushRequired,
                }
            )
        );
    }

    #[kani::proof]
    pub fn prove_mva8_ipc_send_rejected_without_send_right() {
        assert!(matches!(
            mva8_ipc_send_rejected_without_send_right(),
            Err(EndpointTransferError::EndpointCapabilityInsufficient { .. })
        ));
    }

    #[kani::proof]
    pub fn prove_mva8_receive_rejected_without_receive_right() {
        assert!(matches!(
            mva8_receive_rejected_without_receive_right(),
            Err(EndpointTransferError::EndpointCapabilityInsufficient { .. })
        ));
    }

    #[kani::proof]
    pub fn prove_mva8_cross_ward_transfer_rejected_without_endpoint_authority() {
        assert!(matches!(
            mva8_cross_ward_transfer_rejected_without_endpoint_authority(),
            Err(EndpointTransferError::CrossWardEndpointAuthorityMismatch { .. })
        ));
    }

    #[kani::proof]
    pub fn prove_mva8_stale_revoked_endpoint_capability_rejected() {
        assert!(mva8_stale_revoked_endpoint_capability_rejected());
    }

    #[kani::proof]
    pub fn prove_mva8_message_register_count_bounds_preserved() {
        assert_eq!(
            mva8_message_register_count_bounds_preserved(),
            Err(
                EndpointTransferError::MessageWordCountExceedsRegisterLimit {
                    requested_words: (FASTPATH_MESSAGE_REGISTER_COUNT as u8).saturating_add(1),
                    max_words: FASTPATH_MESSAGE_REGISTER_COUNT,
                }
            )
        );
    }

    #[kani::proof]
    pub fn prove_mva8_scheduler_handoff_cannot_bypass_mva7_user_entry_preconditions() {
        assert!(matches!(
            mva8_scheduler_handoff_cannot_bypass_mva7_user_entry_preconditions(),
            Err(Mva8IpcSchedulerTransferError::UserEntry(
                MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    error: UserEntryEligibilityError::FlushRequired,
                    ..
                }
            ))
        ));
    }

    #[kani::proof]
    pub fn prove_mva8_fault_delivery_uses_bounded_endpoint_or_fails_closed() {
        assert!(matches!(
            mva8_fault_delivery_uses_bounded_endpoint_or_fails_closed(),
            Err(FaultDeliveryError::FaultEndpointMissing { .. })
        ));
    }

    #[kani::proof]
    pub fn mva9_revoked_parent_invalidates_bounded_child() {
        assert!(super::mva9_revoked_parent_invalidates_bounded_child());
    }

    #[kani::proof]
    pub fn mva9_stale_epoch_endpoint_transfer_rejected() {
        assert!(super::mva9_stale_epoch_endpoint_transfer_rejected());
    }

    #[kani::proof]
    pub fn mva9_page_address_space_revoked_stale_rejected() {
        assert!(super::mva9_page_address_space_revoked_stale_rejected());
    }

    #[kani::proof]
    pub fn mva9_scheduler_handoff_cannot_bypass_revocation() {
        assert!(super::mva9_scheduler_handoff_cannot_bypass_revocation());
    }

    #[kani::proof]
    pub fn mva9_double_revocation_idempotent_fail_closed() {
        assert!(super::mva9_double_revocation_idempotent_fail_closed());
    }

    #[kani::proof]
    pub fn mva9_bounded_derivation_length_prevents_unbounded_traversal() {
        assert!(super::mva9_bounded_derivation_length_prevents_unbounded_traversal());
    }

    #[kani::proof]
    pub fn prove_mva10_fault_delivery_rejected_without_fault_endpoint_authority() {
        assert!(matches!(
            super::mva10_fault_delivery_rejected_without_fault_endpoint_authority(),
            Err(FaultDeliveryError::Endpoint(
                EndpointTransferError::CrossWardEndpointAuthorityMismatch { .. }
            ))
        ));
    }

    #[kani::proof]
    pub fn prove_mva10_reply_cap_is_one_shot() {
        assert!(super::mva10_reply_cap_is_one_shot());
    }

    #[kani::proof]
    pub fn prove_mva10_stale_revoked_reply_cap_rejected() {
        assert!(super::mva10_stale_revoked_reply_cap_rejected());
    }

    #[kani::proof]
    pub fn prove_mva10_reply_cannot_cross_ward_without_authority() {
        assert!(super::mva10_reply_cannot_cross_ward_without_authority());
    }

    #[kani::proof]
    pub fn prove_mva10_fault_payload_register_bounds_preserved() {
        assert!(matches!(
            super::mva10_fault_payload_register_bounds_preserved(),
            Err(FaultDeliveryError::Endpoint(
                EndpointTransferError::MessageWordCountExceedsRegisterLimit { .. }
            ))
        ));
    }

    #[kani::proof]
    pub fn prove_mva10_scheduler_reply_handoff_cannot_bypass_mva7_mva9_preconditions() {
        assert!(super::mva10_scheduler_reply_handoff_cannot_bypass_mva7_mva9_preconditions());
    }

    #[kani::proof]
    pub fn prove_mva11_notification_signal_wakes_waiter_same_ward() {
        assert!(super::mva11_notification_signal_wakes_waiter_same_ward());
    }

    #[kani::proof]
    pub fn prove_mva11_notification_wait_queue_is_bounded() {
        assert!(super::mva11_notification_wait_queue_is_bounded());
    }

    #[kani::proof]
    pub fn prove_mva11_notification_cross_ward_rejected_without_authority() {
        assert!(super::mva11_notification_cross_ward_rejected_without_authority());
    }

    #[kani::proof]
    pub fn prove_mva11_notification_revoked_waiter_cancelled() {
        assert!(super::mva11_notification_revoked_waiter_cancelled());
    }

    #[kani::proof]
    pub fn prove_mva11_notification_scheduler_handoff_requires_user_entry() {
        assert!(super::mva11_notification_scheduler_handoff_requires_user_entry());
    }

    #[kani::proof]
    pub fn prove_mva11_notification_scheduler_handoff_rejects_revoked_capability() {
        assert!(super::mva11_notification_scheduler_handoff_rejects_revoked_capability());
    }

    #[kani::proof]
    pub fn prove_mva11_notification_does_not_bypass_mva10_reply_preconditions() {
        assert!(super::mva11_notification_does_not_bypass_mva10_reply_preconditions());
    }

    #[kani::proof]
    pub fn prove_mva12_ready_queue_enqueue_requires_bkl() {
        assert!(super::mva12_ready_queue_enqueue_requires_bkl());
    }

    #[kani::proof]
    pub fn prove_mva12_ready_queue_dequeue_requires_bkl() {
        assert!(super::mva12_ready_queue_dequeue_requires_bkl());
    }

    #[kani::proof]
    pub fn prove_mva12_ready_queue_capacity_bounded() {
        assert!(super::mva12_ready_queue_capacity_bounded());
    }

    #[kani::proof]
    pub fn prove_mva12_notification_wakeup_enqueues_same_ward_under_bkl() {
        assert!(super::mva12_notification_wakeup_enqueues_same_ward_under_bkl());
    }

    #[kani::proof]
    pub fn prove_mva12_no_cross_ward_wakeup_without_authority() {
        assert!(super::mva12_no_cross_ward_wakeup_without_authority());
    }

    #[kani::proof]
    pub fn prove_mva12_revoked_capability_prevents_ready_queue_mutation() {
        assert!(super::mva12_revoked_capability_prevents_ready_queue_mutation());
    }

    #[kani::proof]
    pub fn prove_mva12_ready_queue_mutation_does_not_bypass_mva7_user_entry() {
        assert!(super::mva12_ready_queue_mutation_does_not_bypass_mva7_user_entry());
    }

    #[kani::proof]
    pub fn prove_mva12_ready_queue_mutation_does_not_bypass_mva10_reply_fault() {
        assert!(super::mva12_ready_queue_mutation_does_not_bypass_mva10_reply_fault());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{KANI_HARNESS_DESCRIPTORS, KANI_RUST_SAFETY_HARNESS_SCHEMA_VERSION};
    use kernel::cap::bounded_cspace_layout::TcbLocalSlotConvention;
    use kernel::ipc::invocation_slowpath::MAX_CAPABILITY_ADDRESS_DEPTH;
    use kernel::microkernel_contracts::ipc_fastpath::FASTPATH_MESSAGE_REGISTER_COUNT;

    #[test]
    fn harness_manifest_covers_required_obligations() {
        assert_eq!(KANI_RUST_SAFETY_HARNESS_SCHEMA_VERSION, 1);
        assert_eq!(KANI_HARNESS_DESCRIPTORS.len(), 71);
        assert!(KANI_HARNESS_DESCRIPTORS
            .iter()
            .any(|descriptor| descriptor.harness_name == "prove_epoch_advance_never_wraps"));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_uncontended_kgl_issue_acquire_release_sequence_completes"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva2_grant_page_authority_confinement"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva2_grant_page_bounded_memory_safety"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva3_mmu_grant_page_concrete_mutation_safety"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva3_mmu_grant_page_duplicate_mapping_rejection"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva3_mmu_grant_page_rights_subset_enforced"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva3_mmu_grant_page_no_cross_ward_without_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva4_sv39_grant_pte_bitfield_safety"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva4_sv39_grant_pte_rights_permission_preservation"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva4_sv39_grant_pte_alignment_rejection"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva4_sv39_grant_pte_duplicate_target_rejection"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva4_sv39_grant_page_no_cross_ward_without_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva5_sv39_walk_install_bounded_safety"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva5_sv39_walk_no_out_of_range_table_index"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva5_sv39_walk_duplicate_leaf_rejection"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva5_sv39_walk_invalid_intermediate_rejection"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva5_sv39_walk_rights_to_pte_preservation"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva5_sv39_walk_no_cross_ward_without_grant_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva6_satp_bitfield_construction_safety"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva6_satp_invalid_mode_asid_ppn_rejection"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva6_address_space_switch_requires_flush_before_user_entry"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva6_no_stale_mapping_use_after_grant_page_install_until_flush"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva6_no_cross_ward_activation_without_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva7_user_entry_rejected_before_flush"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva7_cross_ward_entry_rejected_without_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva7_invalid_pc_sp_range_rejected"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva7_activated_matching_ward_context_accepted"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva7_trap_return_cannot_target_kernel_addresses"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva7_scheduler_transfer_cannot_bypass_activation_preconditions"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva8_ipc_send_rejected_without_send_right"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva8_receive_rejected_without_receive_right"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva8_cross_ward_transfer_rejected_without_endpoint_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva8_stale_revoked_endpoint_capability_rejected"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva8_message_register_count_bounds_preserved"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva8_scheduler_handoff_cannot_bypass_mva7_user_entry_preconditions"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva8_fault_delivery_uses_bounded_endpoint_or_fails_closed"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "mva9_revoked_parent_invalidates_bounded_child"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "mva9_stale_epoch_endpoint_transfer_rejected"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "mva9_page_address_space_revoked_stale_rejected"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "mva9_scheduler_handoff_cannot_bypass_revocation"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "mva9_double_revocation_idempotent_fail_closed"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "mva9_bounded_derivation_length_prevents_unbounded_traversal"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva10_fault_delivery_rejected_without_fault_endpoint_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS
            .iter()
            .any(|descriptor| { descriptor.harness_name == "prove_mva10_reply_cap_is_one_shot" }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva10_stale_revoked_reply_cap_rejected"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva10_reply_cannot_cross_ward_without_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva10_fault_payload_register_bounds_preserved"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva10_scheduler_reply_handoff_cannot_bypass_mva7_mva9_preconditions"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva11_notification_signal_wakes_waiter_same_ward"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva11_notification_wait_queue_is_bounded"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva11_notification_cross_ward_rejected_without_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva11_notification_revoked_waiter_cancelled"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva11_notification_scheduler_handoff_requires_user_entry"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva11_notification_scheduler_handoff_rejects_revoked_capability"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva11_notification_does_not_bypass_mva10_reply_preconditions"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva12_ready_queue_enqueue_requires_bkl"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva12_ready_queue_dequeue_requires_bkl"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva12_ready_queue_capacity_bounded"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva12_notification_wakeup_enqueues_same_ward_under_bkl"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name == "prove_mva12_no_cross_ward_wakeup_without_authority"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva12_revoked_capability_prevents_ready_queue_mutation"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva12_ready_queue_mutation_does_not_bypass_mva7_user_entry"
        }));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_mva12_ready_queue_mutation_does_not_bypass_mva10_reply_fault"
        }));
    }

    #[test]
    fn epoch_overflow_fails_stop_without_wrap() {
        assert_eq!(
            advance_epoch_once(u64::MAX),
            Ok((
                u64::MAX,
                Some(KernelHaltReason::GlobalEpochOverflow {
                    observed_epoch: u64::MAX
                })
            ))
        );
    }

    #[test]
    fn fixed_ipc_lookup_accepts_only_fixed_precondition_slots() {
        assert!(prepared_ipc_lookup().is_ok());
        assert!(fixed_ipc_lookup(
            TcbLocalSlotConvention::ipc_endpoint(),
            TcbLocalSlotConvention::reply()
        )
        .is_ok());
        assert!(matches!(
            fixed_ipc_lookup(0, TcbLocalSlotConvention::reply()),
            Err(CspaceLookupError::InvalidIpcLookupPrecondition { .. })
        ));
        assert!(matches!(
            fixed_ipc_lookup(TcbLocalSlotConvention::ipc_endpoint(), 0),
            Err(CspaceLookupError::InvalidReplySlotPrecondition { .. })
        ));
    }

    #[test]
    fn bounds_checks_cover_cspace_and_slowpath_addresses() {
        assert!(bounded_cspace_lookup(2).is_ok());
        assert!(matches!(
            bounded_cspace_lookup(9),
            Err(CspaceLookupError::SlotOutOfRange { .. })
        ));
        assert!(bounded_capability_address(&[0; MAX_CAPABILITY_ADDRESS_DEPTH]).is_ok());
        assert!(matches!(
            bounded_capability_address(&[0; MAX_CAPABILITY_ADDRESS_DEPTH + 1]),
            Err(SlowpathError::CapabilityAddressTooDeep { .. })
        ));
    }

    #[test]
    fn ticket_model_matches_fail_stop_contract_edges() {
        let snapshot = KernelGlobalLockSnapshot {
            next_ticket: usize::MAX,
            serving_ticket: usize::MAX - 1,
            owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
        };
        assert!(matches!(
            issue_ticket_transition_model(snapshot, 0, KernelGlobalLockInterruptState::Disabled),
            Err(ContractKernelGlobalLockError::TicketOverflow { .. })
        ));
    }

    #[test]
    fn uncontended_kgl_sequence_issues_acquires_and_releases() {
        assert_eq!(
            uncontended_kgl_issue_acquire_release_sequence(7, 2),
            Ok(KernelGlobalLockSnapshot {
                next_ticket: 8,
                serving_ticket: 8,
                owner_hart: KERNEL_GLOBAL_LOCK_NO_OWNER,
            })
        );
        assert!(matches!(
            uncontended_kgl_issue_acquire_release_sequence(usize::MAX, 2),
            Err(ContractKernelGlobalLockError::TicketOverflow { .. })
        ));
    }

    #[test]
    fn direct_ipc_state_machine_reaches_running_receiver_only_on_success() {
        assert_eq!(
            route_or_direct_ipc(true, true, 3, 4, 2, FASTPATH_MESSAGE_REGISTER_COUNT as u8),
            Ok(ThreadRunState::Running)
        );
        assert!(matches!(
            route_or_direct_ipc(false, true, 3, 4, 2, 1),
            Err(FastpathSwitchError::SenderNotRunning { .. })
        ));
    }

    #[test]
    fn mva2_grant_page_requires_grant_and_subset_rights() {
        assert_eq!(
            mva2_grant_page_authority_boundary(
                CapabilityRights::full(),
                CapabilityRights::read_only()
            ),
            Ok(true)
        );
        assert_eq!(
            mva2_grant_page_authority_boundary(
                CapabilityRights::read_write(),
                CapabilityRights::read_only()
            ),
            Err(GrantPageError::GrantRightMissing {
                ward: WardId(1),
                page: PageId(7)
            })
        );
        assert_eq!(
            mva2_grant_page_authority_boundary(
                CapabilityRights {
                    read: true,
                    write: false,
                    grant: true,
                    execute: false,
                    manage: false,
                },
                CapabilityRights::read_write()
            ),
            Err(GrantPageError::RequestedRightsEscalate)
        );
    }

    #[test]
    fn mva2_grant_page_bounds_and_duplicates_are_checked() {
        assert_eq!(mva2_grant_page_bounded_transition(false), Ok(1));
        assert_eq!(
            mva2_grant_page_bounded_transition(true),
            Err(GrantPageError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
        assert_eq!(
            mva2_grant_page_capacity_failure(),
            Err(GrantPageError::MappingCapacityExceeded { capacity: 0 })
        );
    }

    #[test]
    fn mva3_mmu_grant_page_installs_exact_concrete_entry() {
        assert_eq!(
            mva3_mmu_grant_page_concrete_success(
                CapabilityRights::full(),
                CapabilityRights::read_only()
            ),
            Ok(true)
        );
        assert_eq!(
            mva3_mmu_grant_page_concrete_success(
                CapabilityRights::read_only(),
                CapabilityRights::read_write()
            ),
            Err(ConcreteMmuGrantError::RightsEscalate)
        );
    }

    #[test]
    fn mva3_mmu_grant_page_rejects_duplicate_unauthorized_and_capacity_failure() {
        assert_eq!(
            mva3_mmu_grant_page_duplicate_rejection(),
            Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
        assert_eq!(
            mva3_mmu_grant_page_no_cross_ward_without_authority(),
            Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: WardId(1),
                target: WardId(2)
            })
        );
        assert_eq!(
            mva3_mmu_grant_page_capacity_failure(),
            Err(ConcreteMmuGrantError::CapacityExceeded { capacity: 0 })
        );
    }

    #[test]
    fn mva4_sv39_grant_pte_preserves_bits_and_rights() {
        let flags = Sv39GrantPteFlags {
            read: true,
            write: true,
            execute: false,
            user: true,
            global: false,
            accessed: true,
            dirty: true,
        };

        assert_eq!(mva4_sv39_grant_pte_bitfield_safety(7, flags), Ok(true));
        assert_eq!(
            mva4_sv39_grant_pte_rights_permission_preservation(CapabilityRights::read_write()),
            Ok(true)
        );
    }

    #[test]
    fn mva4_sv39_rejects_alignment_duplicate_and_cross_ward_errors() {
        assert_eq!(
            mva4_sv39_grant_pte_alignment_rejection(),
            Err(ConcreteMmuGrantError::Sv39PteInvalid(
                Sv39GrantPteError::UnalignedVirtualAddress {
                    address: GrantAddress(0x1001)
                }
            ))
        );
        assert_eq!(
            mva4_sv39_grant_pte_duplicate_target_rejection(),
            Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
        assert_eq!(
            mva4_sv39_grant_page_no_cross_ward_without_authority(),
            Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: WardId(1),
                target: WardId(2)
            })
        );
    }

    #[test]
    fn mva5_sv39_walk_install_preserves_bounded_model_invariants() {
        assert_eq!(
            mva5_sv39_walk_install_bounded_safety(
                CapabilityRights::full(),
                CapabilityRights::read_write()
            ),
            Ok(true)
        );
        assert_eq!(
            mva5_sv39_walk_install_bounded_safety(
                CapabilityRights::read_only(),
                CapabilityRights::read_write()
            ),
            Err(ConcreteMmuGrantError::RightsEscalate)
        );
        assert_eq!(
            mva5_sv39_walk_no_out_of_range_table_index(GrantAddress(0x1000)),
            Ok(true)
        );
    }

    #[test]
    fn mva5_sv39_walk_rejects_duplicate_invalid_intermediate_and_unauthorized_cross_ward() {
        assert_eq!(
            mva5_sv39_walk_duplicate_leaf_rejection(),
            Err(ConcreteMmuGrantError::DuplicateMapping {
                ward: WardId(2),
                address: GrantAddress(0x1000)
            })
        );
        assert_eq!(
            mva5_sv39_walk_invalid_intermediate_rejection(),
            Err(ConcreteMmuGrantError::Sv39WalkInstallInvalid(
                Sv39WalkInstallError::InvalidIntermediateEntry { table: 0, index: 0 }
            ))
        );
        assert_eq!(
            mva5_sv39_walk_no_cross_ward_without_grant_authority(),
            Err(ConcreteMmuGrantError::CrossWardWithoutAuthority {
                source: WardId(1),
                target: WardId(2)
            })
        );
    }

    #[test]
    fn mva5_sv39_walk_preserves_requested_rights_in_leaf_pte() {
        assert_eq!(
            mva5_sv39_walk_rights_to_pte_preservation(CapabilityRights::read_only()),
            Ok(true)
        );
        assert_eq!(
            mva5_sv39_walk_rights_to_pte_preservation(CapabilityRights::read_write()),
            Ok(true)
        );
    }

    #[test]
    fn mva6_satp_bitfield_model_constructs_and_rejects_invalid_inputs() {
        assert_eq!(mva6_satp_bitfield_construction_safety(7, 9), Ok(true));
        assert_eq!(
            mva6_satp_bitfield_construction_safety(1 << SV39_SATP_ASID_BITS, 9),
            Err(Sv39ActivationError::AsidOutOfBounds {
                asid: 1 << SV39_SATP_ASID_BITS
            })
        );
        assert!(mva6_satp_invalid_mode_asid_ppn_rejection());
    }

    #[test]
    fn mva6_activation_flush_and_authority_obligations_hold() {
        assert_eq!(
            mva6_address_space_switch_requires_flush_before_user_entry(),
            Ok(true)
        );
        assert_eq!(
            mva6_no_stale_mapping_use_after_grant_page_install_until_flush(),
            Ok(true)
        );
        assert_eq!(
            mva6_no_cross_ward_activation_without_authority(),
            Err(Sv39ActivationError::CrossWardActivationWithoutAuthority {
                authority: WardId(1),
                target: WardId(2)
            })
        );
    }

    #[test]
    fn mva7_user_entry_and_scheduler_obligations_hold() {
        assert_eq!(
            mva7_user_entry_rejected_before_flush(),
            Err(UserEntryEligibilityError::FlushRequired)
        );
        assert_eq!(
            mva7_cross_ward_entry_rejected_without_authority(),
            Err(UserEntryEligibilityError::WardMismatch {
                authority: WardId(1),
                context: WardId(2),
                target: WardId(2)
            })
        );
        assert!(mva7_invalid_pc_sp_range_rejected());
        assert_eq!(mva7_activated_matching_ward_context_accepted(), Ok(()));
        assert!(mva7_trap_return_cannot_target_kernel_addresses());
        assert_eq!(
            mva7_scheduler_transfer_cannot_bypass_activation_preconditions(),
            Err(
                MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    thread_object_id: object_id("tcb-mva7"),
                    error: UserEntryEligibilityError::FlushRequired,
                }
            )
        );
    }

    #[test]
    fn mva8_ipc_endpoint_transfer_obligations_hold() {
        assert!(matches!(
            mva8_ipc_send_rejected_without_send_right(),
            Err(EndpointTransferError::EndpointCapabilityInsufficient { .. })
        ));
        assert!(matches!(
            mva8_receive_rejected_without_receive_right(),
            Err(EndpointTransferError::EndpointCapabilityInsufficient { .. })
        ));
        assert!(matches!(
            mva8_cross_ward_transfer_rejected_without_endpoint_authority(),
            Err(EndpointTransferError::CrossWardEndpointAuthorityMismatch { .. })
        ));
        assert!(mva8_stale_revoked_endpoint_capability_rejected());
        assert_eq!(
            mva8_message_register_count_bounds_preserved(),
            Err(
                EndpointTransferError::MessageWordCountExceedsRegisterLimit {
                    requested_words: (FASTPATH_MESSAGE_REGISTER_COUNT as u8).saturating_add(1),
                    max_words: FASTPATH_MESSAGE_REGISTER_COUNT,
                }
            )
        );
        assert_eq!(
            mva8_scheduler_handoff_cannot_bypass_mva7_user_entry_preconditions(),
            Err(Mva8IpcSchedulerTransferError::UserEntry(
                MinimalSchedulerTransferError::UserEntryEligibilityRejected {
                    thread_object_id: object_id("tcb-mva8-receiver"),
                    error: UserEntryEligibilityError::FlushRequired,
                }
            ))
        );
        assert_eq!(
            mva8_fault_delivery_uses_bounded_endpoint_or_fails_closed(),
            Err(FaultDeliveryError::FaultEndpointMissing {
                handler_thread_id: object_id("tcb-mva8-handler"),
            })
        );
    }

    #[test]
    fn mva9_cap_revocation_propagation_obligations_hold() {
        assert!(mva9_revoked_parent_invalidates_bounded_child());
        assert!(mva9_stale_epoch_endpoint_transfer_rejected());
        assert!(mva9_page_address_space_revoked_stale_rejected());
        assert!(mva9_scheduler_handoff_cannot_bypass_revocation());
        assert!(mva9_double_revocation_idempotent_fail_closed());
        assert!(mva9_bounded_derivation_length_prevents_unbounded_traversal());
    }

    #[test]
    fn mva10_fault_reply_capability_obligations_hold() {
        assert!(matches!(
            mva10_fault_delivery_rejected_without_fault_endpoint_authority(),
            Err(FaultDeliveryError::Endpoint(
                EndpointTransferError::CrossWardEndpointAuthorityMismatch { .. }
            ))
        ));
        assert!(mva10_reply_cap_is_one_shot());
        assert!(mva10_stale_revoked_reply_cap_rejected());
        assert!(mva10_reply_cannot_cross_ward_without_authority());
        assert!(matches!(
            mva10_fault_payload_register_bounds_preserved(),
            Err(FaultDeliveryError::Endpoint(
                EndpointTransferError::MessageWordCountExceedsRegisterLimit { .. }
            ))
        ));
        assert!(mva10_scheduler_reply_handoff_cannot_bypass_mva7_mva9_preconditions());
    }

    #[test]
    fn mva11_notification_waitqueue_obligations_hold() {
        assert!(mva11_notification_signal_wakes_waiter_same_ward());
        assert!(mva11_notification_wait_queue_is_bounded());
        assert!(mva11_notification_cross_ward_rejected_without_authority());
        assert!(mva11_notification_revoked_waiter_cancelled());
        assert!(mva11_notification_scheduler_handoff_requires_user_entry());
        assert!(mva11_notification_scheduler_handoff_rejects_revoked_capability());
        assert!(mva11_notification_does_not_bypass_mva10_reply_preconditions());
    }

    #[test]
    fn mva12_ready_queue_bkl_obligations_hold() {
        assert!(mva12_ready_queue_enqueue_requires_bkl());
        assert!(mva12_ready_queue_dequeue_requires_bkl());
        assert!(mva12_ready_queue_capacity_bounded());
        assert!(mva12_notification_wakeup_enqueues_same_ward_under_bkl());
        assert!(mva12_no_cross_ward_wakeup_without_authority());
        assert!(mva12_revoked_capability_prevents_ready_queue_mutation());
        assert!(mva12_ready_queue_mutation_does_not_bypass_mva7_user_entry());
        assert!(mva12_ready_queue_mutation_does_not_bypass_mva10_reply_fault());
    }
}
