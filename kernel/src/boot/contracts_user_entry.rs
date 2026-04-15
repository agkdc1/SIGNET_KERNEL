use crate::cap::address_space_activation::{
    AddressSpaceAuthority, AddressSpaceId, Sv39ActivationError, Sv39ActivationState,
};
use crate::cap::page_grant::WardId;
use crate::paging::{ObjectBackedVirtualRegion, PagingMode};
use crate::KernelObjectId;

pub const FIRST_USER_STACK_ALIGNMENT_BYTES: u64 = 16;
pub const SSTATUS_SIE_BIT: usize = 1 << 1;
pub const SSTATUS_SPIE_BIT: usize = 1 << 5;
pub const SSTATUS_SPP_BIT: usize = 1 << 8;
pub const USER_ENTRY_PC_ALIGNMENT_BYTES: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstUserTrapExpectation {
    pub syscall_selector: usize,
    pub exit_code: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstUserImageLayout {
    pub thread_object_id: KernelObjectId,
    pub paging_mode: PagingMode,
    pub text_region: ObjectBackedVirtualRegion,
    pub data_region: ObjectBackedVirtualRegion,
    pub entry_point: u64,
    pub stack_pointer: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstUserContext {
    pub program_counter: u64,
    pub stack_pointer: u64,
    pub sstatus: usize,
    pub satp: usize,
    pub supervisor_scratch: usize,
    pub argument0: usize,
    pub argument1: usize,
}

impl FirstUserContext {
    #[must_use]
    pub const fn enters_user_mode(self) -> bool {
        (self.sstatus & SSTATUS_SPP_BIT) == 0
    }

    #[must_use]
    pub const fn supervisor_interrupts_masked_during_entry(self) -> bool {
        (self.sstatus & SSTATUS_SIE_BIT) == 0
    }

    #[must_use]
    pub const fn user_interrupts_enabled_after_sret(self) -> bool {
        (self.sstatus & SSTATUS_SPIE_BIT) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstUserExecutionReport {
    pub executed_instructions: u16,
    pub final_program_counter: u64,
    pub syscall_selector: usize,
    pub exit_code: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserEntryAddressBounds {
    pub user_low: u64,
    pub user_high: u64,
    pub kernel_base: u64,
}

impl UserEntryAddressBounds {
    #[must_use]
    pub const fn contains_user_pc(self, address: u64) -> bool {
        address >= self.user_low && address < self.user_high && address < self.kernel_base
    }

    #[must_use]
    pub const fn contains_user_stack_pointer(self, stack_pointer: u64) -> bool {
        stack_pointer > self.user_low
            && stack_pointer <= self.user_high
            && stack_pointer < self.kernel_base
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserEntryContext {
    pub ward: WardId,
    pub thread_object_id: KernelObjectId,
    pub address_space: AddressSpaceId,
    pub pc: u64,
    pub sp: u64,
    pub sstatus: usize,
    pub satp: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserEntryEligibilityError {
    InvalidThread,
    WardMismatch {
        authority: WardId,
        context: WardId,
        target: WardId,
    },
    InactiveAddressSpace,
    FlushRequired,
    PcMisaligned {
        pc: u64,
        required_alignment: u64,
    },
    SpMisaligned {
        sp: u64,
        required_alignment: u64,
    },
    PcOutOfUserRange {
        pc: u64,
    },
    SpOutOfUserRange {
        sp: u64,
    },
    KernelTarget {
        address: u64,
    },
    TrapReturnUserModeStatusInvalid {
        sstatus: usize,
    },
    SatpMismatch {
        expected: usize,
        observed: usize,
    },
}

pub fn validate_user_entry_eligibility(
    authority: AddressSpaceAuthority,
    activation: &Sv39ActivationState,
    context: &UserEntryContext,
    bounds: UserEntryAddressBounds,
) -> Result<(), UserEntryEligibilityError> {
    if context.thread_object_id.is_empty() {
        return Err(UserEntryEligibilityError::InvalidThread);
    }
    if authority.ward != context.ward || context.address_space.ward != context.ward {
        return Err(UserEntryEligibilityError::WardMismatch {
            authority: authority.ward,
            context: context.ward,
            target: context.address_space.ward,
        });
    }
    if context.pc >= bounds.kernel_base {
        return Err(UserEntryEligibilityError::KernelTarget {
            address: context.pc,
        });
    }
    if context.sp >= bounds.kernel_base {
        return Err(UserEntryEligibilityError::KernelTarget {
            address: context.sp,
        });
    }
    if !context.pc.is_multiple_of(USER_ENTRY_PC_ALIGNMENT_BYTES) {
        return Err(UserEntryEligibilityError::PcMisaligned {
            pc: context.pc,
            required_alignment: USER_ENTRY_PC_ALIGNMENT_BYTES,
        });
    }
    if !context.sp.is_multiple_of(FIRST_USER_STACK_ALIGNMENT_BYTES) {
        return Err(UserEntryEligibilityError::SpMisaligned {
            sp: context.sp,
            required_alignment: FIRST_USER_STACK_ALIGNMENT_BYTES,
        });
    }
    if !bounds.contains_user_pc(context.pc) {
        return Err(UserEntryEligibilityError::PcOutOfUserRange { pc: context.pc });
    }
    if !bounds.contains_user_stack_pointer(context.sp) {
        return Err(UserEntryEligibilityError::SpOutOfUserRange { sp: context.sp });
    }
    if (context.sstatus & SSTATUS_SPP_BIT) != 0
        || (context.sstatus & SSTATUS_SIE_BIT) != 0
        || (context.sstatus & SSTATUS_SPIE_BIT) == 0
    {
        return Err(UserEntryEligibilityError::TrapReturnUserModeStatusInvalid {
            sstatus: context.sstatus,
        });
    }
    activation
        .permit_user_entry(context.address_space)
        .map_err(user_entry_activation_error)?;
    if let Some(satp) = activation.satp() {
        if satp.raw() as usize != context.satp {
            return Err(UserEntryEligibilityError::SatpMismatch {
                expected: satp.raw() as usize,
                observed: context.satp,
            });
        }
    }
    Ok(())
}

const fn user_entry_activation_error(error: Sv39ActivationError) -> UserEntryEligibilityError {
    match error {
        Sv39ActivationError::InactiveAddressSpace { .. } => {
            UserEntryEligibilityError::InactiveAddressSpace
        }
        Sv39ActivationError::SfenceRequired { .. } => UserEntryEligibilityError::FlushRequired,
        Sv39ActivationError::CrossWardActivationWithoutAuthority { .. } => {
            UserEntryEligibilityError::InactiveAddressSpace
        }
        Sv39ActivationError::InvalidMode { .. }
        | Sv39ActivationError::AsidOutOfBounds { .. }
        | Sv39ActivationError::RootPpnOutOfBounds { .. }
        | Sv39ActivationError::UnalignedRootPhysicalAddress { .. }
        | Sv39ActivationError::AddressSpaceCapabilityRevoked { .. }
        | Sv39ActivationError::AddressSpaceCapabilityStale { .. }
        | Sv39ActivationError::AddressSpaceCapabilityTargetMismatch { .. } => {
            UserEntryEligibilityError::InactiveAddressSpace
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap::address_space_activation::{Sv39RootPpn, Sv39Satp, SV39_SATP_MODE};
    use crate::parse_kernel_object_id;

    #[test]
    fn mva7_rejects_before_flush_and_cross_ward_entry() {
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(WardId(2)), target, satp)
            .is_ok());
        let context = user_context(WardId(2), target, satp.raw() as usize, 0x4000, 0x5000);
        let bounds = user_bounds();

        assert_eq!(
            validate_user_entry_eligibility(
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &context,
                bounds
            ),
            Err(UserEntryEligibilityError::FlushRequired)
        );
        assert_eq!(
            validate_user_entry_eligibility(
                AddressSpaceAuthority::for_ward(WardId(1)),
                &activation,
                &context,
                bounds
            ),
            Err(UserEntryEligibilityError::WardMismatch {
                authority: WardId(1),
                context: WardId(2),
                target: WardId(2),
            })
        );
    }

    #[test]
    fn mva7_rejects_invalid_pc_sp_kernel_target_and_status() {
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let mut activation = activated_and_flushed(target, satp);
        let bounds = user_bounds();

        assert_eq!(
            validate_user_entry_eligibility(
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(WardId(2), target, satp.raw() as usize, 0x4002, 0x5000),
                bounds
            ),
            Err(UserEntryEligibilityError::PcMisaligned {
                pc: 0x4002,
                required_alignment: USER_ENTRY_PC_ALIGNMENT_BYTES,
            })
        );
        assert_eq!(
            validate_user_entry_eligibility(
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(
                    WardId(2),
                    target,
                    satp.raw() as usize,
                    0xffff_ffc0_0000_0000,
                    0x5000
                ),
                bounds
            ),
            Err(UserEntryEligibilityError::KernelTarget {
                address: 0xffff_ffc0_0000_0000,
            })
        );
        let mut bad_status = user_context(WardId(2), target, satp.raw() as usize, 0x4000, 0x5000);
        bad_status.sstatus = SSTATUS_SPP_BIT;
        assert_eq!(
            validate_user_entry_eligibility(
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &bad_status,
                bounds
            ),
            Err(UserEntryEligibilityError::TrapReturnUserModeStatusInvalid {
                sstatus: SSTATUS_SPP_BIT,
            })
        );

        assert!(activation.observe_grant_page_install(target).is_ok());
        assert_eq!(
            validate_user_entry_eligibility(
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(WardId(2), target, satp.raw() as usize, 0x4000, 0x5000),
                bounds
            ),
            Err(UserEntryEligibilityError::FlushRequired)
        );
    }

    #[test]
    fn mva7_accepts_matching_activated_observed_flush_context() {
        let satp = fixed_satp();
        let target = AddressSpaceId::new(WardId(2), satp.asid());
        let activation = activated_and_flushed(target, satp);
        assert_eq!(
            validate_user_entry_eligibility(
                AddressSpaceAuthority::for_ward(WardId(2)),
                &activation,
                &user_context(WardId(2), target, satp.raw() as usize, 0x4000, 0x5000),
                user_bounds()
            ),
            Ok(())
        );
    }

    fn activated_and_flushed(target: AddressSpaceId, satp: Sv39Satp) -> Sv39ActivationState {
        let mut activation = Sv39ActivationState::new();
        assert!(activation
            .switch_address_space(AddressSpaceAuthority::for_ward(target.ward), target, satp)
            .is_ok());
        assert!(activation.observe_sfence_vma(target).is_ok());
        activation
    }

    fn user_context(
        ward: WardId,
        address_space: AddressSpaceId,
        satp: usize,
        pc: u64,
        sp: u64,
    ) -> UserEntryContext {
        UserEntryContext {
            ward,
            thread_object_id: kernel_object_id("tcb-mva7"),
            address_space,
            pc,
            sp,
            sstatus: SSTATUS_SPIE_BIT,
            satp,
        }
    }

    fn user_bounds() -> UserEntryAddressBounds {
        UserEntryAddressBounds {
            user_low: 0x4000,
            user_high: 0x6000,
            kernel_base: 0xffff_ffc0_0000_0000,
        }
    }

    fn fixed_satp() -> Sv39Satp {
        let root = match Sv39RootPpn::new(2) {
            Ok(root) => root,
            Err(error) => panic!("fixed root PPN must be valid: {error:?}"),
        };
        match Sv39Satp::from_fields(SV39_SATP_MODE, fixed_asid(), root) {
            Ok(satp) => satp,
            Err(error) => panic!("fixed SATP must be valid: {error:?}"),
        }
    }

    fn fixed_asid() -> crate::cap::address_space_activation::Sv39Asid {
        match crate::cap::address_space_activation::Sv39Asid::new(2) {
            Ok(asid) => asid,
            Err(error) => panic!("fixed ASID must be valid: {error:?}"),
        }
    }

    fn kernel_object_id(value: &str) -> KernelObjectId {
        match parse_kernel_object_id(value) {
            Ok(value) => value,
            Err(error) => panic!("kernel object id should parse: {error:?}"),
        }
    }
}
