#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::expect_used, clippy::panic, clippy::unwrap_used)
)]
#![allow(clippy::result_large_err)]

use core::num::NonZeroUsize;

use crate::microkernel_contracts::trap::{
    decode_machine_trap, DecodedMachineTrap, MachineException, MachineInterrupt, MachineTrapCause,
    MachineTrapDisposition, MachineTrapEntryMode, MachineTrapFrame, MachineTrapSnapshot,
};
use heapless::Deque;

pub const ENV_CALL_INSTRUCTION_BYTES: usize = 4;
pub const BREAKPOINT_INSTRUCTION_BYTES: usize = 4;
pub const DIAGNOSTIC_WORDS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrapFaultKind {
    InvariantViolation = 1,
    UnsupportedInterrupt = 2,
    UnsupportedException = 3,
    FatalException = 4,
    PolicyViolation = 5,
}

impl TrapFaultKind {
    #[must_use]
    pub const fn stable_code(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrapInvariant {
    DirectModeRequiresSlotZero = 1,
    VectoredInterruptSlotMismatch = 2,
    EntryMetadataSlotMismatch = 3,
    ResumePcAdvanceOverflow = 4,
}

impl TrapInvariant {
    #[must_use]
    pub const fn stable_code(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrapInterruptService {
    RescheduleIpi = 1,
    TimerTick = 2,
    ExternalDevice = 3,
    CounterOverflow = 4,
}

impl TrapInterruptService {
    #[must_use]
    pub const fn stable_code(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InvocationOpcode {
    Send = 1,
    Call = 2,
    Receive = 3,
    Reply = 4,
    Unknown = 255,
}

impl InvocationOpcode {
    #[must_use]
    pub const fn from_selector(selector: usize) -> Self {
        match selector {
            1 => Self::Send,
            2 => Self::Call,
            3 => Self::Receive,
            4 => Self::Reply,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    pub const fn stable_code(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrapExceptionService {
    Invocation = 1,
    Breakpoint = 2,
}

impl TrapExceptionService {
    #[must_use]
    pub const fn stable_code(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvocationContext {
    pub selector: usize,
    pub opcode: InvocationOpcode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakpointContext {
    pub instruction_bytes: NonZeroUsize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapService {
    Interrupt(TrapInterruptService),
    Invocation(InvocationContext),
    Breakpoint(BreakpointContext),
}

impl TrapService {
    #[must_use]
    pub const fn stable_code(self) -> usize {
        match self {
            Self::Interrupt(service) => 0x100 | service.stable_code(),
            Self::Invocation(context) => 0x200 | context.opcode.stable_code(),
            Self::Breakpoint(_) => 0x300 | TrapExceptionService::Breakpoint.stable_code(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapDiagnosticRecord {
    pub stable_tag: usize,
    pub program_counter: usize,
    pub trap_value: usize,
    pub status: usize,
    pub service_code: usize,
    pub disposition_bits: usize,
    pub fault_code: usize,
    pub detail: usize,
}

impl TrapDiagnosticRecord {
    #[must_use]
    pub const fn encode_words(self) -> [usize; DIAGNOSTIC_WORDS] {
        [
            self.stable_tag,
            self.program_counter,
            self.trap_value,
            self.status,
            self.service_code,
            self.disposition_bits,
            self.fault_code,
            self.detail,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapDispatchSuccess {
    pub decoded: DecodedMachineTrap,
    pub service: TrapService,
    pub next_program_counter: usize,
    pub disposition: MachineTrapDisposition,
    pub diagnostics: TrapDiagnosticRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapDispatchFailure {
    pub decoded: DecodedMachineTrap,
    pub fault: TrapFaultKind,
    pub detail: usize,
    pub disposition: MachineTrapDisposition,
    pub diagnostics: TrapDiagnosticRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapDispatchOutcome {
    Dispatched(TrapDispatchSuccess),
    FailStop(TrapDispatchFailure),
}

impl TrapDispatchOutcome {
    #[must_use]
    pub const fn diagnostics(self) -> TrapDiagnosticRecord {
        match self {
            Self::Dispatched(success) => success.diagnostics,
            Self::FailStop(failure) => failure.diagnostics,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapDispatchPolicy {
    pub enable_supervisor_software_interrupts: bool,
    pub enable_machine_software_interrupts: bool,
    pub enable_supervisor_timer_interrupts: bool,
    pub enable_machine_timer_interrupts: bool,
    pub enable_supervisor_external_interrupts: bool,
    pub enable_machine_external_interrupts: bool,
    pub enable_counter_overflow_interrupts: bool,
    pub enable_breakpoint_service: bool,
    pub enable_user_environment_calls: bool,
    pub enable_supervisor_environment_calls: bool,
    pub enable_machine_environment_calls: bool,
    pub breakpoint_instruction_bytes: NonZeroUsize,
}

impl TrapDispatchPolicy {
    #[must_use]
    pub fn bring_up() -> Self {
        Self {
            enable_supervisor_software_interrupts: true,
            enable_machine_software_interrupts: true,
            enable_supervisor_timer_interrupts: true,
            enable_machine_timer_interrupts: true,
            enable_supervisor_external_interrupts: true,
            enable_machine_external_interrupts: true,
            enable_counter_overflow_interrupts: false,
            enable_breakpoint_service: true,
            enable_user_environment_calls: true,
            enable_supervisor_environment_calls: true,
            enable_machine_environment_calls: false,
            breakpoint_instruction_bytes: breakpoint_instruction_bytes(),
        }
    }
}

impl Default for TrapDispatchPolicy {
    fn default() -> Self {
        Self::bring_up()
    }
}

#[derive(Debug, Clone)]
pub struct TrapDiagnostics<const CAPACITY: usize> {
    entries: Deque<TrapDiagnosticRecord, CAPACITY>,
}

impl<const CAPACITY: usize> Default for TrapDiagnostics<CAPACITY> {
    fn default() -> Self {
        Self {
            entries: Deque::new(),
        }
    }
}

impl<const CAPACITY: usize> TrapDiagnostics<CAPACITY> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, record: TrapDiagnosticRecord) {
        if self.entries.is_full() {
            let _ = self.entries.pop_front();
        }
        let _ = self.entries.push_back(record);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &TrapDiagnosticRecord> {
        self.entries.iter()
    }
}

pub fn dispatch_machine_trap(
    trap_frame: &mut MachineTrapFrame,
    policy: &TrapDispatchPolicy,
) -> TrapDispatchOutcome {
    let decoded = decode_machine_trap(MachineTrapSnapshot::from(&*trap_frame));
    if let Err(invariant) = validate_trap_metadata(&decoded) {
        return fail_stop(
            decoded,
            TrapFaultKind::InvariantViolation,
            invariant.stable_code(),
        );
    }

    match decoded.cause {
        MachineTrapCause::Interrupt(interrupt) => dispatch_interrupt(decoded, interrupt, policy),
        MachineTrapCause::Exception(exception) => {
            dispatch_exception(decoded, exception, policy, trap_frame)
        }
    }
}

fn validate_trap_metadata(decoded: &DecodedMachineTrap) -> Result<(), TrapInvariant> {
    if decoded.snapshot.vector_slot != decoded.snapshot.entry.vector_slot {
        return Err(TrapInvariant::EntryMetadataSlotMismatch);
    }

    match decoded.snapshot.entry.mode {
        MachineTrapEntryMode::Direct => {
            if decoded.snapshot.vector_slot != 0 {
                return Err(TrapInvariant::DirectModeRequiresSlotZero);
            }
        }
        MachineTrapEntryMode::Vectored => {
            if matches!(decoded.cause, MachineTrapCause::Interrupt(_))
                && decoded.snapshot.vector_slot != decoded.code
            {
                return Err(TrapInvariant::VectoredInterruptSlotMismatch);
            }
        }
    }

    Ok(())
}

fn dispatch_interrupt(
    decoded: DecodedMachineTrap,
    interrupt: MachineInterrupt,
    policy: &TrapDispatchPolicy,
) -> TrapDispatchOutcome {
    let service = match interrupt {
        MachineInterrupt::SupervisorSoftware if policy.enable_supervisor_software_interrupts => {
            TrapInterruptService::RescheduleIpi
        }
        MachineInterrupt::MachineSoftware if policy.enable_machine_software_interrupts => {
            TrapInterruptService::RescheduleIpi
        }
        MachineInterrupt::SupervisorTimer if policy.enable_supervisor_timer_interrupts => {
            TrapInterruptService::TimerTick
        }
        MachineInterrupt::MachineTimer if policy.enable_machine_timer_interrupts => {
            TrapInterruptService::TimerTick
        }
        MachineInterrupt::SupervisorExternal if policy.enable_supervisor_external_interrupts => {
            TrapInterruptService::ExternalDevice
        }
        MachineInterrupt::MachineExternal if policy.enable_machine_external_interrupts => {
            TrapInterruptService::ExternalDevice
        }
        MachineInterrupt::CounterOverflow if policy.enable_counter_overflow_interrupts => {
            TrapInterruptService::CounterOverflow
        }
        MachineInterrupt::Platform(code) => {
            return fail_stop(decoded, TrapFaultKind::UnsupportedInterrupt, code);
        }
        _ => {
            return fail_stop(decoded, TrapFaultKind::PolicyViolation, decoded.code);
        }
    };

    dispatched(
        decoded,
        TrapService::Interrupt(service),
        decoded.snapshot.program_counter,
    )
}

fn dispatch_exception(
    decoded: DecodedMachineTrap,
    exception: MachineException,
    policy: &TrapDispatchPolicy,
    trap_frame: &mut MachineTrapFrame,
) -> TrapDispatchOutcome {
    match exception {
        MachineException::UserEnvironmentCall if policy.enable_user_environment_calls => {
            dispatch_invocation(decoded, trap_frame)
        }
        MachineException::SupervisorEnvironmentCall
            if policy.enable_supervisor_environment_calls =>
        {
            dispatch_invocation(decoded, trap_frame)
        }
        MachineException::MachineEnvironmentCall if policy.enable_machine_environment_calls => {
            dispatch_invocation(decoded, trap_frame)
        }
        MachineException::Breakpoint if policy.enable_breakpoint_service => {
            dispatch_breakpoint(decoded, trap_frame, policy.breakpoint_instruction_bytes)
        }
        MachineException::Breakpoint => fail_stop(
            decoded,
            TrapFaultKind::PolicyViolation,
            exception_detail(exception),
        ),
        MachineException::UserEnvironmentCall
        | MachineException::SupervisorEnvironmentCall
        | MachineException::MachineEnvironmentCall => fail_stop(
            decoded,
            TrapFaultKind::PolicyViolation,
            exception_detail(exception),
        ),
        MachineException::Platform(code) => {
            fail_stop(decoded, TrapFaultKind::UnsupportedException, code)
        }
        _ => fail_stop(
            decoded,
            TrapFaultKind::FatalException,
            exception_detail(exception),
        ),
    }
}

fn dispatch_invocation(
    decoded: DecodedMachineTrap,
    trap_frame: &mut MachineTrapFrame,
) -> TrapDispatchOutcome {
    let Some(next_program_counter) = decoded
        .snapshot
        .program_counter
        .checked_add(ENV_CALL_INSTRUCTION_BYTES)
    else {
        return fail_stop(
            decoded,
            TrapFaultKind::InvariantViolation,
            TrapInvariant::ResumePcAdvanceOverflow.stable_code(),
        );
    };

    trap_frame.mepc = next_program_counter;
    dispatched(
        decoded,
        TrapService::Invocation(InvocationContext {
            selector: trap_frame.a7,
            opcode: InvocationOpcode::from_selector(trap_frame.a7),
        }),
        next_program_counter,
    )
}

fn dispatch_breakpoint(
    decoded: DecodedMachineTrap,
    trap_frame: &mut MachineTrapFrame,
    instruction_bytes: NonZeroUsize,
) -> TrapDispatchOutcome {
    let Some(next_program_counter) = decoded
        .snapshot
        .program_counter
        .checked_add(instruction_bytes.get())
    else {
        return fail_stop(
            decoded,
            TrapFaultKind::InvariantViolation,
            TrapInvariant::ResumePcAdvanceOverflow.stable_code(),
        );
    };

    trap_frame.mepc = next_program_counter;
    dispatched(
        decoded,
        TrapService::Breakpoint(BreakpointContext { instruction_bytes }),
        next_program_counter,
    )
}

fn dispatched(
    decoded: DecodedMachineTrap,
    service: TrapService,
    next_program_counter: usize,
) -> TrapDispatchOutcome {
    let disposition = MachineTrapDisposition::Resume;
    TrapDispatchOutcome::Dispatched(TrapDispatchSuccess {
        decoded,
        service,
        next_program_counter,
        disposition,
        diagnostics: TrapDiagnosticRecord {
            stable_tag: decoded.stable_tag(),
            program_counter: next_program_counter,
            trap_value: decoded.snapshot.trap_value,
            status: decoded.snapshot.status,
            service_code: service.stable_code(),
            disposition_bits: disposition.bits(),
            fault_code: 0,
            detail: decoded.snapshot.vector_slot,
        },
    })
}

fn fail_stop(
    decoded: DecodedMachineTrap,
    fault: TrapFaultKind,
    detail: usize,
) -> TrapDispatchOutcome {
    let disposition = MachineTrapDisposition::Park;
    TrapDispatchOutcome::FailStop(TrapDispatchFailure {
        decoded,
        fault,
        detail,
        disposition,
        diagnostics: TrapDiagnosticRecord {
            stable_tag: decoded.stable_tag(),
            program_counter: decoded.snapshot.program_counter,
            trap_value: decoded.snapshot.trap_value,
            status: decoded.snapshot.status,
            service_code: 0,
            disposition_bits: disposition.bits(),
            fault_code: fault.stable_code(),
            detail,
        },
    })
}

fn breakpoint_instruction_bytes() -> NonZeroUsize {
    match NonZeroUsize::new(BREAKPOINT_INSTRUCTION_BYTES) {
        Some(value) => value,
        None => unreachable!("breakpoint instruction bytes must be non-zero"),
    }
}

const fn exception_detail(exception: MachineException) -> usize {
    match exception {
        MachineException::InstructionAddressMisaligned => 0,
        MachineException::InstructionAccessFault => 1,
        MachineException::IllegalInstruction => 2,
        MachineException::Breakpoint => 3,
        MachineException::LoadAddressMisaligned => 4,
        MachineException::LoadAccessFault => 5,
        MachineException::StoreAddressMisaligned => 6,
        MachineException::StoreAccessFault => 7,
        MachineException::UserEnvironmentCall => 8,
        MachineException::SupervisorEnvironmentCall => 9,
        MachineException::MachineEnvironmentCall => 11,
        MachineException::InstructionPageFault => 12,
        MachineException::LoadPageFault => 13,
        MachineException::StorePageFault => 15,
        MachineException::SoftwareCheck => 18,
        MachineException::HardwareError => 19,
        MachineException::Platform(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        dispatch_machine_trap, BreakpointContext, InvocationContext, InvocationOpcode,
        TrapDiagnostics, TrapDispatchOutcome, TrapDispatchPolicy, TrapFaultKind,
        TrapInterruptService, TrapService, BREAKPOINT_INSTRUCTION_BYTES, DIAGNOSTIC_WORDS,
    };
    use crate::microkernel_contracts::trap::{
        encode_machine_trap_entry, MachineTrapDisposition, MachineTrapEntry, MachineTrapEntryMode,
        MachineTrapFrame,
    };
    use core::num::NonZeroUsize;

    fn direct_frame(mcause: usize) -> MachineTrapFrame {
        MachineTrapFrame {
            mepc: 0x1000,
            mcause,
            mstatus: 0x33,
            mtval: 0x55,
            trap_entry: encode_machine_trap_entry(MachineTrapEntry {
                mode: MachineTrapEntryMode::Direct,
                vector_slot: 0,
            }),
            trap_vector_slot: 0,
            ..MachineTrapFrame::default()
        }
    }

    #[test]
    fn dispatches_machine_timer_interrupt_without_advancing_pc() {
        let mut frame = direct_frame((1usize << (usize::BITS as usize - 1)) | 7);

        let outcome = dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up());

        match outcome {
            TrapDispatchOutcome::Dispatched(success) => {
                assert_eq!(
                    success.service,
                    TrapService::Interrupt(TrapInterruptService::TimerTick)
                );
                assert_eq!(success.next_program_counter, 0x1000);
                assert_eq!(success.disposition, MachineTrapDisposition::Resume);
                assert_eq!(frame.mepc, 0x1000);
            }
            TrapDispatchOutcome::FailStop(failure) => panic!("unexpected failure: {failure:?}"),
        }
    }

    #[test]
    fn dispatches_environment_call_and_advances_program_counter() {
        let mut frame = direct_frame(8);
        frame.a7 = 2;

        let outcome = dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up());

        match outcome {
            TrapDispatchOutcome::Dispatched(success) => {
                assert_eq!(
                    success.service,
                    TrapService::Invocation(InvocationContext {
                        selector: 2,
                        opcode: InvocationOpcode::Call,
                    })
                );
                assert_eq!(success.next_program_counter, 0x1004);
                assert_eq!(frame.mepc, 0x1004);
                assert_eq!(success.diagnostics.program_counter, 0x1004);
            }
            TrapDispatchOutcome::FailStop(failure) => panic!("unexpected failure: {failure:?}"),
        }
    }

    #[test]
    fn dispatches_breakpoint_when_policy_allows_it() {
        let mut frame = direct_frame(3);

        let outcome = dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up());

        match outcome {
            TrapDispatchOutcome::Dispatched(success) => {
                assert_eq!(
                    success.service,
                    TrapService::Breakpoint(BreakpointContext {
                        instruction_bytes: NonZeroUsize::new(BREAKPOINT_INSTRUCTION_BYTES)
                            .unwrap_or(NonZeroUsize::MIN),
                    })
                );
                assert_eq!(frame.mepc, 0x1004);
            }
            TrapDispatchOutcome::FailStop(failure) => panic!("unexpected failure: {failure:?}"),
        }
    }

    #[test]
    fn fails_closed_on_direct_mode_slot_mismatch() {
        let mut frame = direct_frame(2);
        frame.trap_vector_slot = 1;

        let outcome = dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up());

        match outcome {
            TrapDispatchOutcome::FailStop(failure) => {
                assert_eq!(failure.fault, TrapFaultKind::InvariantViolation);
                assert_eq!(failure.disposition, MachineTrapDisposition::Park);
            }
            TrapDispatchOutcome::Dispatched(success) => panic!("unexpected success: {success:?}"),
        }
    }

    #[test]
    fn fails_closed_on_disabled_machine_environment_call() {
        let mut frame = direct_frame(11);

        let outcome = dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up());

        match outcome {
            TrapDispatchOutcome::FailStop(failure) => {
                assert_eq!(failure.fault, TrapFaultKind::PolicyViolation);
                assert_eq!(frame.mepc, 0x1000);
            }
            TrapDispatchOutcome::Dispatched(success) => panic!("unexpected success: {success:?}"),
        }
    }

    #[test]
    fn vectored_interrupt_requires_matching_slot() {
        let mut frame = MachineTrapFrame {
            mepc: 0x2000,
            mcause: (1usize << (usize::BITS as usize - 1)) | 11,
            trap_entry: encode_machine_trap_entry(MachineTrapEntry {
                mode: MachineTrapEntryMode::Vectored,
                vector_slot: 9,
            }),
            trap_vector_slot: 9,
            ..MachineTrapFrame::default()
        };

        let outcome = dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up());

        match outcome {
            TrapDispatchOutcome::FailStop(failure) => {
                assert_eq!(failure.fault, TrapFaultKind::InvariantViolation);
            }
            TrapDispatchOutcome::Dispatched(success) => panic!("unexpected success: {success:?}"),
        }
    }

    #[test]
    fn diagnostics_ring_preserves_only_bounded_tail() {
        let mut diagnostics: TrapDiagnostics<2> = TrapDiagnostics::new();
        let mut frame = direct_frame(8);
        frame.a7 = 1;

        diagnostics
            .push(dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up()).diagnostics());
        frame.a7 = 2;
        diagnostics
            .push(dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up()).diagnostics());
        frame.a7 = 3;
        diagnostics
            .push(dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up()).diagnostics());

        assert_eq!(diagnostics.len(), 2);
        let records: heapless::Vec<_, 2> = diagnostics.iter().copied().collect();
        assert_eq!(
            records[0].service_code,
            TrapService::Invocation(InvocationContext {
                selector: 2,
                opcode: InvocationOpcode::Call
            })
            .stable_code()
        );
        assert_eq!(
            records[1].service_code,
            TrapService::Invocation(InvocationContext {
                selector: 3,
                opcode: InvocationOpcode::Receive
            })
            .stable_code()
        );
    }

    #[test]
    fn diagnostic_record_encodes_fixed_word_count() {
        let mut frame = direct_frame(8);
        frame.a7 = 4;
        let words = dispatch_machine_trap(&mut frame, &TrapDispatchPolicy::bring_up())
            .diagnostics()
            .encode_words();

        assert_eq!(words.len(), DIAGNOSTIC_WORDS);
        assert_eq!(words[5], MachineTrapDisposition::Resume.bits());
    }
}
