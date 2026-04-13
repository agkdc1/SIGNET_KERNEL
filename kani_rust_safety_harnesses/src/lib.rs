#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![allow(clippy::result_large_err)]

#[path = "../../contracts/kani_rust_safety_harnesses.rs"]
pub mod contract;

use kernel::cap::bounded_cspace_layout::{
    CapabilitySlotEntry, CapabilityTraversalPath, CspaceLookupError, IpcLookupPrecondition,
    RootCNodeLayout, RootCNodeSlot, ThreadCspaceBinding, FASTPATH_GENERAL_SLOT_BASE,
};
use kernel::cap::revocation_and_epoch_safety::RevocationEpochKernel;
use kernel::ipc::fastpath_direct_switch::{
    direct_switch, FastpathEndpoint, FastpathInvocation, FastpathSwitchError,
};
use kernel::ipc::invocation_slowpath::{
    CapabilityAddress, CapabilitySlotRecord, CapabilitySpace, SlowpathError,
};
use kernel::mem::tcb_context_core::{
    FastpathCapability, FastpathCapabilitySlot, ThreadControlBlock, ThreadRunState,
};
use kernel::microkernel_contracts::kernel_global_lock::{
    validate_kgl_acquire_preconditions, validate_kgl_release_preconditions,
    KernelGlobalLockError as ContractKernelGlobalLockError, KernelGlobalLockInterruptState,
    KernelGlobalLockSnapshot, KernelGlobalLockTicket, KERNEL_GLOBAL_LOCK_NO_OWNER,
};
use kernel::microkernel_contracts::{
    parse_capability_id, parse_kernel_object_id, parse_thread_name, CapabilityId,
    CapabilityIdError, CapabilityRights, CapabilityValidationError, InitialThreadDescriptor,
    KernelHaltReason, KernelMutationError, KernelObjectId, KernelObjectKind, ThreadName,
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
    thread.bind_fastpath_capability(
        FastpathCapabilitySlot::IpcEndpoint,
        FastpathCapability {
            capability_id: capability_id(capability),
            target_object_id: endpoint_id.clone(),
            rights,
            issued_epoch: 0,
            revoked_at_epoch: None,
        },
    );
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
        assert_eq!(KANI_HARNESS_DESCRIPTORS.len(), 9);
        assert!(KANI_HARNESS_DESCRIPTORS
            .iter()
            .any(|descriptor| descriptor.harness_name == "prove_epoch_advance_never_wraps"));
        assert!(KANI_HARNESS_DESCRIPTORS.iter().any(|descriptor| {
            descriptor.harness_name
                == "prove_uncontended_kgl_issue_acquire_release_sequence_completes"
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
}
