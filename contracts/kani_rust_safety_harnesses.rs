pub const KANI_RUST_SAFETY_HARNESS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KaniHarnessObligation {
    PanicFreedom,
    ArithmeticOverflowAbsence,
    BoundsSafety,
    UnwrapElimination,
    BoundedStateMachine,
    TicketLockEdgeCases,
    EpochCounterEdgeCases,
    CapabilitySlotLookupPreconditions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KaniHarnessDescriptor {
    pub obligation: KaniHarnessObligation,
    pub harness_name: &'static str,
    pub bounded_unwind: u32,
    pub uses_concrete_kernel_api: bool,
}

pub const KANI_HARNESS_DESCRIPTORS: [KaniHarnessDescriptor; 9] = [
    KaniHarnessDescriptor {
        obligation: KaniHarnessObligation::PanicFreedom,
        harness_name: "prove_fastpath_precondition_model_panic_freedom",
        bounded_unwind: 8,
        uses_concrete_kernel_api: false,
    },
    KaniHarnessDescriptor {
        obligation: KaniHarnessObligation::ArithmeticOverflowAbsence,
        harness_name: "prove_epoch_advance_never_wraps",
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
    },
    KaniHarnessDescriptor {
        obligation: KaniHarnessObligation::BoundsSafety,
        harness_name: "prove_bounded_capability_address_bounds",
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
    },
    KaniHarnessDescriptor {
        obligation: KaniHarnessObligation::UnwrapElimination,
        harness_name: "prove_fallible_id_parsers_do_not_require_unwrap",
        bounded_unwind: 8,
        uses_concrete_kernel_api: false,
    },
    KaniHarnessDescriptor {
        obligation: KaniHarnessObligation::BoundedStateMachine,
        harness_name: "prove_fastpath_precondition_model_panic_freedom",
        bounded_unwind: 8,
        uses_concrete_kernel_api: false,
    },
    KaniHarnessDescriptor {
        obligation: KaniHarnessObligation::BoundedStateMachine,
        harness_name: "prove_uncontended_kgl_issue_acquire_release_sequence_completes",
        bounded_unwind: 8,
        uses_concrete_kernel_api: false,
    },
    KaniHarnessDescriptor {
        obligation: KaniHarnessObligation::TicketLockEdgeCases,
        harness_name: "prove_kgl_ticket_edges_fail_stop",
        bounded_unwind: 8,
        uses_concrete_kernel_api: false,
    },
    KaniHarnessDescriptor {
        obligation: KaniHarnessObligation::EpochCounterEdgeCases,
        harness_name: "prove_epoch_advance_never_wraps",
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
    },
    KaniHarnessDescriptor {
        obligation: KaniHarnessObligation::CapabilitySlotLookupPreconditions,
        harness_name: "prove_ipc_lookup_requires_fixed_slot_precondition",
        bounded_unwind: 8,
        uses_concrete_kernel_api: true,
    },
];
