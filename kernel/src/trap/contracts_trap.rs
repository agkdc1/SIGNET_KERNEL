use core::mem::{offset_of, size_of};

pub const MACHINE_TRAP_FRAME_GPR_BYTES: usize = size_of::<usize>();
pub const MACHINE_TRAP_FRAME_BYTES: usize = size_of::<MachineTrapFrame>();

#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachineTrapFrame {
    pub ra: usize,
    pub sp: usize,
    pub gp: usize,
    pub tp: usize,
    pub t0: usize,
    pub t1: usize,
    pub t2: usize,
    pub s0: usize,
    pub s1: usize,
    pub a0: usize,
    pub a1: usize,
    pub a2: usize,
    pub a3: usize,
    pub a4: usize,
    pub a5: usize,
    pub a6: usize,
    pub a7: usize,
    pub s2: usize,
    pub s3: usize,
    pub s4: usize,
    pub s5: usize,
    pub s6: usize,
    pub s7: usize,
    pub s8: usize,
    pub s9: usize,
    pub s10: usize,
    pub s11: usize,
    pub t3: usize,
    pub t4: usize,
    pub t5: usize,
    pub t6: usize,
    pub mstatus: usize,
    pub mepc: usize,
    pub mcause: usize,
    pub mtval: usize,
    pub mscratch: usize,
    pub trap_entry: usize,
    pub trap_vector_slot: usize,
    pub trap_context: usize,
    pub trap_flags: usize,
}

pub const MACHINE_TRAP_FRAME_RA_OFFSET: usize = offset_of!(MachineTrapFrame, ra);
pub const MACHINE_TRAP_FRAME_SP_OFFSET: usize = offset_of!(MachineTrapFrame, sp);
pub const MACHINE_TRAP_FRAME_GP_OFFSET: usize = offset_of!(MachineTrapFrame, gp);
pub const MACHINE_TRAP_FRAME_TP_OFFSET: usize = offset_of!(MachineTrapFrame, tp);
pub const MACHINE_TRAP_FRAME_T0_OFFSET: usize = offset_of!(MachineTrapFrame, t0);
pub const MACHINE_TRAP_FRAME_T1_OFFSET: usize = offset_of!(MachineTrapFrame, t1);
pub const MACHINE_TRAP_FRAME_T2_OFFSET: usize = offset_of!(MachineTrapFrame, t2);
pub const MACHINE_TRAP_FRAME_S0_OFFSET: usize = offset_of!(MachineTrapFrame, s0);
pub const MACHINE_TRAP_FRAME_S1_OFFSET: usize = offset_of!(MachineTrapFrame, s1);
pub const MACHINE_TRAP_FRAME_A0_OFFSET: usize = offset_of!(MachineTrapFrame, a0);
pub const MACHINE_TRAP_FRAME_A1_OFFSET: usize = offset_of!(MachineTrapFrame, a1);
pub const MACHINE_TRAP_FRAME_A2_OFFSET: usize = offset_of!(MachineTrapFrame, a2);
pub const MACHINE_TRAP_FRAME_A3_OFFSET: usize = offset_of!(MachineTrapFrame, a3);
pub const MACHINE_TRAP_FRAME_A4_OFFSET: usize = offset_of!(MachineTrapFrame, a4);
pub const MACHINE_TRAP_FRAME_A5_OFFSET: usize = offset_of!(MachineTrapFrame, a5);
pub const MACHINE_TRAP_FRAME_A6_OFFSET: usize = offset_of!(MachineTrapFrame, a6);
pub const MACHINE_TRAP_FRAME_A7_OFFSET: usize = offset_of!(MachineTrapFrame, a7);
pub const MACHINE_TRAP_FRAME_S2_OFFSET: usize = offset_of!(MachineTrapFrame, s2);
pub const MACHINE_TRAP_FRAME_S3_OFFSET: usize = offset_of!(MachineTrapFrame, s3);
pub const MACHINE_TRAP_FRAME_S4_OFFSET: usize = offset_of!(MachineTrapFrame, s4);
pub const MACHINE_TRAP_FRAME_S5_OFFSET: usize = offset_of!(MachineTrapFrame, s5);
pub const MACHINE_TRAP_FRAME_S6_OFFSET: usize = offset_of!(MachineTrapFrame, s6);
pub const MACHINE_TRAP_FRAME_S7_OFFSET: usize = offset_of!(MachineTrapFrame, s7);
pub const MACHINE_TRAP_FRAME_S8_OFFSET: usize = offset_of!(MachineTrapFrame, s8);
pub const MACHINE_TRAP_FRAME_S9_OFFSET: usize = offset_of!(MachineTrapFrame, s9);
pub const MACHINE_TRAP_FRAME_S10_OFFSET: usize = offset_of!(MachineTrapFrame, s10);
pub const MACHINE_TRAP_FRAME_S11_OFFSET: usize = offset_of!(MachineTrapFrame, s11);
pub const MACHINE_TRAP_FRAME_T3_OFFSET: usize = offset_of!(MachineTrapFrame, t3);
pub const MACHINE_TRAP_FRAME_T4_OFFSET: usize = offset_of!(MachineTrapFrame, t4);
pub const MACHINE_TRAP_FRAME_T5_OFFSET: usize = offset_of!(MachineTrapFrame, t5);
pub const MACHINE_TRAP_FRAME_T6_OFFSET: usize = offset_of!(MachineTrapFrame, t6);
pub const MACHINE_TRAP_FRAME_MSTATUS_OFFSET: usize = offset_of!(MachineTrapFrame, mstatus);
pub const MACHINE_TRAP_FRAME_MEPC_OFFSET: usize = offset_of!(MachineTrapFrame, mepc);
pub const MACHINE_TRAP_FRAME_MCAUSE_OFFSET: usize = offset_of!(MachineTrapFrame, mcause);
pub const MACHINE_TRAP_FRAME_MTVAL_OFFSET: usize = offset_of!(MachineTrapFrame, mtval);
pub const MACHINE_TRAP_FRAME_MSCRATCH_OFFSET: usize = offset_of!(MachineTrapFrame, mscratch);
pub const MACHINE_TRAP_FRAME_TRAP_ENTRY_OFFSET: usize = offset_of!(MachineTrapFrame, trap_entry);
pub const MACHINE_TRAP_FRAME_TRAP_VECTOR_SLOT_OFFSET: usize =
    offset_of!(MachineTrapFrame, trap_vector_slot);
pub const MACHINE_TRAP_FRAME_TRAP_CONTEXT_OFFSET: usize =
    offset_of!(MachineTrapFrame, trap_context);
pub const MACHINE_TRAP_FRAME_TRAP_FLAGS_OFFSET: usize = offset_of!(MachineTrapFrame, trap_flags);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineTrapEntryMode {
    Direct,
    Vectored,
}

impl MachineTrapEntryMode {
    pub const DIRECT_BITS: usize = 0;
    pub const VECTORED_BITS: usize = 1;

    #[must_use]
    pub const fn bits(self) -> usize {
        match self {
            Self::Direct => Self::DIRECT_BITS,
            Self::Vectored => Self::VECTORED_BITS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachineTrapEntry {
    pub mode: MachineTrapEntryMode,
    pub vector_slot: usize,
}

#[must_use]
pub const fn encode_machine_trap_entry(entry: MachineTrapEntry) -> usize {
    (entry.vector_slot << 1) | entry.mode.bits()
}

#[must_use]
pub const fn decode_machine_trap_entry(raw: usize) -> MachineTrapEntry {
    let mode = if (raw & MachineTrapEntryMode::VECTORED_BITS) != 0 {
        MachineTrapEntryMode::Vectored
    } else {
        MachineTrapEntryMode::Direct
    };
    MachineTrapEntry {
        mode,
        vector_slot: raw >> 1,
    }
}

#[must_use]
pub const fn machine_trap_entry_from_frame(frame: &MachineTrapFrame) -> MachineTrapEntry {
    decode_machine_trap_entry(frame.trap_entry)
}

#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineTrapDisposition {
    Resume = 0,
    Park = 1,
}

impl MachineTrapDisposition {
    #[must_use]
    pub const fn bits(self) -> usize {
        self as usize
    }

    #[must_use]
    pub const fn from_bits(bits: usize) -> Self {
        match bits {
            0 => Self::Resume,
            _ => Self::Park,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachineTrapSnapshot {
    pub program_counter: usize,
    pub trap_value: usize,
    pub status: usize,
    pub raw_cause: usize,
    pub entry: MachineTrapEntry,
    pub vector_slot: usize,
}

impl From<&MachineTrapFrame> for MachineTrapSnapshot {
    fn from(frame: &MachineTrapFrame) -> Self {
        Self {
            program_counter: frame.mepc,
            trap_value: frame.mtval,
            status: frame.mstatus,
            raw_cause: frame.mcause,
            entry: machine_trap_entry_from_frame(frame),
            vector_slot: frame.trap_vector_slot,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineTrapPhase {
    Interrupt,
    Exception,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineInterrupt {
    SupervisorSoftware,
    MachineSoftware,
    SupervisorTimer,
    MachineTimer,
    SupervisorExternal,
    MachineExternal,
    CounterOverflow,
    Platform(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineException {
    InstructionAddressMisaligned,
    InstructionAccessFault,
    IllegalInstruction,
    Breakpoint,
    LoadAddressMisaligned,
    LoadAccessFault,
    StoreAddressMisaligned,
    StoreAccessFault,
    UserEnvironmentCall,
    SupervisorEnvironmentCall,
    MachineEnvironmentCall,
    InstructionPageFault,
    LoadPageFault,
    StorePageFault,
    SoftwareCheck,
    HardwareError,
    Platform(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineTrapCause {
    Interrupt(MachineInterrupt),
    Exception(MachineException),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedMachineTrap {
    pub snapshot: MachineTrapSnapshot,
    pub phase: MachineTrapPhase,
    pub code: usize,
    pub cause: MachineTrapCause,
}

impl DecodedMachineTrap {
    #[must_use]
    pub const fn stable_tag(self) -> usize {
        let phase_bit = match self.phase {
            MachineTrapPhase::Interrupt => 1usize << (usize::BITS as usize - 1),
            MachineTrapPhase::Exception => 0,
        };
        phase_bit | self.code
    }
}

#[must_use]
pub const fn decode_machine_trap(snapshot: MachineTrapSnapshot) -> DecodedMachineTrap {
    let interrupt_bit = 1usize << (usize::BITS as usize - 1);
    let is_interrupt = (snapshot.raw_cause & interrupt_bit) != 0;
    let code = snapshot.raw_cause & !interrupt_bit;
    let phase = if is_interrupt {
        MachineTrapPhase::Interrupt
    } else {
        MachineTrapPhase::Exception
    };
    let cause = if is_interrupt {
        MachineTrapCause::Interrupt(decode_machine_interrupt(code))
    } else {
        MachineTrapCause::Exception(decode_machine_exception(code))
    };

    DecodedMachineTrap {
        snapshot,
        phase,
        code,
        cause,
    }
}

const fn decode_machine_interrupt(code: usize) -> MachineInterrupt {
    match code {
        1 => MachineInterrupt::SupervisorSoftware,
        3 => MachineInterrupt::MachineSoftware,
        5 => MachineInterrupt::SupervisorTimer,
        7 => MachineInterrupt::MachineTimer,
        9 => MachineInterrupt::SupervisorExternal,
        11 => MachineInterrupt::MachineExternal,
        13 => MachineInterrupt::CounterOverflow,
        other => MachineInterrupt::Platform(other),
    }
}

const fn decode_machine_exception(code: usize) -> MachineException {
    match code {
        0 => MachineException::InstructionAddressMisaligned,
        1 => MachineException::InstructionAccessFault,
        2 => MachineException::IllegalInstruction,
        3 => MachineException::Breakpoint,
        4 => MachineException::LoadAddressMisaligned,
        5 => MachineException::LoadAccessFault,
        6 => MachineException::StoreAddressMisaligned,
        7 => MachineException::StoreAccessFault,
        8 => MachineException::UserEnvironmentCall,
        9 => MachineException::SupervisorEnvironmentCall,
        11 => MachineException::MachineEnvironmentCall,
        12 => MachineException::InstructionPageFault,
        13 => MachineException::LoadPageFault,
        15 => MachineException::StorePageFault,
        18 => MachineException::SoftwareCheck,
        19 => MachineException::HardwareError,
        other => MachineException::Platform(other),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decode_machine_trap, decode_machine_trap_entry, encode_machine_trap_entry,
        machine_trap_entry_from_frame, MachineException, MachineInterrupt, MachineTrapCause,
        MachineTrapDisposition, MachineTrapEntry, MachineTrapEntryMode, MachineTrapFrame,
        MachineTrapPhase, MachineTrapSnapshot, MACHINE_TRAP_FRAME_GPR_BYTES,
        MACHINE_TRAP_FRAME_MCAUSE_OFFSET, MACHINE_TRAP_FRAME_MEPC_OFFSET,
        MACHINE_TRAP_FRAME_MSCRATCH_OFFSET, MACHINE_TRAP_FRAME_MSTATUS_OFFSET,
        MACHINE_TRAP_FRAME_MTVAL_OFFSET, MACHINE_TRAP_FRAME_RA_OFFSET,
        MACHINE_TRAP_FRAME_TRAP_CONTEXT_OFFSET, MACHINE_TRAP_FRAME_TRAP_ENTRY_OFFSET,
        MACHINE_TRAP_FRAME_TRAP_FLAGS_OFFSET, MACHINE_TRAP_FRAME_TRAP_VECTOR_SLOT_OFFSET,
    };
    use core::mem::size_of;

    #[test]
    fn frame_layout_is_contiguous_and_stack_aligned() {
        assert_eq!(MACHINE_TRAP_FRAME_RA_OFFSET, 0);
        assert_eq!(
            MACHINE_TRAP_FRAME_MSTATUS_OFFSET,
            31 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_MEPC_OFFSET,
            32 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_MCAUSE_OFFSET,
            33 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_MTVAL_OFFSET,
            34 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_MSCRATCH_OFFSET,
            35 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_TRAP_ENTRY_OFFSET,
            36 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_TRAP_VECTOR_SLOT_OFFSET,
            37 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_TRAP_CONTEXT_OFFSET,
            38 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(
            MACHINE_TRAP_FRAME_TRAP_FLAGS_OFFSET,
            39 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(
            size_of::<MachineTrapFrame>(),
            40 * MACHINE_TRAP_FRAME_GPR_BYTES
        );
        assert_eq!(size_of::<MachineTrapFrame>() % 16, 0);
    }

    #[test]
    fn trap_entry_encoding_round_trips() {
        let entry = MachineTrapEntry {
            mode: MachineTrapEntryMode::Vectored,
            vector_slot: 7,
        };
        let raw = encode_machine_trap_entry(entry);

        assert_eq!(decode_machine_trap_entry(raw), entry);
        assert_eq!(
            machine_trap_entry_from_frame(&MachineTrapFrame {
                trap_entry: raw,
                ..MachineTrapFrame::default()
            }),
            entry
        );
    }

    #[test]
    fn disposition_bits_are_stable() {
        assert_eq!(MachineTrapDisposition::Resume.bits(), 0);
        assert_eq!(MachineTrapDisposition::Park.bits(), 1);
        assert_eq!(
            MachineTrapDisposition::from_bits(MachineTrapDisposition::Resume.bits()),
            MachineTrapDisposition::Resume
        );
        assert_eq!(
            MachineTrapDisposition::from_bits(9),
            MachineTrapDisposition::Park
        );
    }

    #[test]
    fn decodes_machine_interrupt_codes() {
        let snapshot = MachineTrapSnapshot {
            program_counter: 0x1000,
            trap_value: 0,
            status: 0,
            raw_cause: (1usize << (usize::BITS as usize - 1)) | 7,
            entry: MachineTrapEntry {
                mode: MachineTrapEntryMode::Vectored,
                vector_slot: 7,
            },
            vector_slot: 7,
        };
        let decoded = decode_machine_trap(snapshot);

        assert_eq!(decoded.phase, MachineTrapPhase::Interrupt);
        assert_eq!(
            decoded.cause,
            MachineTrapCause::Interrupt(MachineInterrupt::MachineTimer)
        );
    }

    #[test]
    fn decodes_machine_exception_codes() {
        let snapshot = MachineTrapSnapshot {
            program_counter: 0x2000,
            trap_value: 0xdead_beef,
            status: 3,
            raw_cause: 2,
            entry: MachineTrapEntry {
                mode: MachineTrapEntryMode::Direct,
                vector_slot: 0,
            },
            vector_slot: 0,
        };
        let decoded = decode_machine_trap(snapshot);

        assert_eq!(decoded.phase, MachineTrapPhase::Exception);
        assert_eq!(
            decoded.cause,
            MachineTrapCause::Exception(MachineException::IllegalInstruction)
        );
        assert_eq!(decoded.snapshot.trap_value, 0xdead_beef);
    }
}
