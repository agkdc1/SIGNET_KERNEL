pub const TRAP_KGL_INTEGRATION_SCHEMA_VERSION: u32 = 1;

pub const MACHINE_TRAP_FRAME_WORDS: usize = 40;
pub const MACHINE_TRAP_FRAME_BYTES: usize =
    MACHINE_TRAP_FRAME_WORDS * core::mem::size_of::<usize>();

pub const TRAP_KGL_FLAG_HART_LOCAL_CONTEXT_PRESENT: usize = 1 << 0;
pub const TRAP_KGL_FLAG_KGL_ACQUIRED: usize = 1 << 1;
pub const TRAP_KGL_FLAG_KGL_RELEASED: usize = 1 << 2;
pub const TRAP_KGL_FLAG_FAIL_STOP: usize = 1 << 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrapKglProofBoundary {
    TrustedAssemblyFrameSave = 1,
    RustKglAcquisition = 2,
    RustCauseDecodeAndDispatch = 3,
    RustKglRelease = 4,
}

impl TrapKglProofBoundary {
    #[must_use]
    pub const fn stable_code(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapKglHartLocalSnapshot {
    pub magic: usize,
    pub hart_id: usize,
    pub trap_stack_top: usize,
    pub supervisor_scratch_value: usize,
}

impl TrapKglHartLocalSnapshot {
    #[must_use]
    pub const fn initialized_with_scratch(self, expected_magic: usize) -> bool {
        self.magic == expected_magic && self.supervisor_scratch_value != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapKglFrameContext {
    pub frame_address: usize,
    pub saved_scratch_value: usize,
    pub saved_flags: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrapKglHandoff {
    pub schema_version: u32,
    pub hart_id: usize,
    pub frame_address: usize,
    pub saved_scratch_value: usize,
    pub trap_stack_top: usize,
    pub lock_ticket: usize,
    pub proof_boundary: TrapKglProofBoundary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKglHandoffError {
    NullFrame,
    NullScratch,
    ScratchMismatch {
        expected_scratch: usize,
        observed_scratch: usize,
    },
    HartLocalUninitialized,
}

pub fn validate_trap_kgl_handoff(
    frame: TrapKglFrameContext,
    hart_local: TrapKglHartLocalSnapshot,
    expected_magic: usize,
    lock_ticket: usize,
) -> Result<TrapKglHandoff, TrapKglHandoffError> {
    if frame.frame_address == 0 {
        return Err(TrapKglHandoffError::NullFrame);
    }
    if frame.saved_scratch_value == 0 {
        return Err(TrapKglHandoffError::NullScratch);
    }
    if !hart_local.initialized_with_scratch(expected_magic) {
        return Err(TrapKglHandoffError::HartLocalUninitialized);
    }
    if hart_local.supervisor_scratch_value != frame.saved_scratch_value {
        return Err(TrapKglHandoffError::ScratchMismatch {
            expected_scratch: hart_local.supervisor_scratch_value,
            observed_scratch: frame.saved_scratch_value,
        });
    }

    Ok(TrapKglHandoff {
        schema_version: TRAP_KGL_INTEGRATION_SCHEMA_VERSION,
        hart_id: hart_local.hart_id,
        frame_address: frame.frame_address,
        saved_scratch_value: frame.saved_scratch_value,
        trap_stack_top: hart_local.trap_stack_top,
        lock_ticket,
        proof_boundary: TrapKglProofBoundary::RustKglAcquisition,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        validate_trap_kgl_handoff, TrapKglFrameContext, TrapKglHandoffError,
        TrapKglHartLocalSnapshot, TrapKglProofBoundary, MACHINE_TRAP_FRAME_BYTES,
        MACHINE_TRAP_FRAME_WORDS, TRAP_KGL_INTEGRATION_SCHEMA_VERSION,
    };

    const MAGIC: usize = 0x4841_5254_4c4f_434c;

    #[test]
    fn frame_size_tracks_machine_trap_frame_contract() {
        assert_eq!(MACHINE_TRAP_FRAME_WORDS, 40);
        assert_eq!(MACHINE_TRAP_FRAME_BYTES, 40 * core::mem::size_of::<usize>());
    }

    #[test]
    fn validates_handoff_when_frame_and_scratch_match() {
        let handoff = validate_trap_kgl_handoff(
            TrapKglFrameContext {
                frame_address: 0x8000,
                saved_scratch_value: 0x9000,
                saved_flags: 0,
            },
            TrapKglHartLocalSnapshot {
                magic: MAGIC,
                hart_id: 2,
                trap_stack_top: 0xA000,
                supervisor_scratch_value: 0x9000,
            },
            MAGIC,
            7,
        )
        .expect("handoff should validate");

        assert_eq!(handoff.schema_version, TRAP_KGL_INTEGRATION_SCHEMA_VERSION);
        assert_eq!(handoff.hart_id, 2);
        assert_eq!(handoff.lock_ticket, 7);
        assert_eq!(
            handoff.proof_boundary,
            TrapKglProofBoundary::RustKglAcquisition
        );
    }

    #[test]
    fn rejects_mismatched_scratch() {
        let error = validate_trap_kgl_handoff(
            TrapKglFrameContext {
                frame_address: 0x8000,
                saved_scratch_value: 0x9000,
                saved_flags: 0,
            },
            TrapKglHartLocalSnapshot {
                magic: MAGIC,
                hart_id: 0,
                trap_stack_top: 0xA000,
                supervisor_scratch_value: 0x9008,
            },
            MAGIC,
            0,
        )
        .expect_err("scratch mismatch must fail");

        assert_eq!(
            error,
            TrapKglHandoffError::ScratchMismatch {
                expected_scratch: 0x9008,
                observed_scratch: 0x9000,
            }
        );
    }
}
