use crate::microkernel_contracts::riscv_csr::{
    CsrValue, Satp, Scause, Sepc, Sie, Sip, Sscratch, Sstatus, Stval, Stvec,
};
use crate::microkernel_contracts::riscv_fence::{FenceAcqRel, FenceFull, FenceISync};
use crate::microkernel_contracts::riscv_hal::RiscvHal;

pub const SSTATUS_SIE: usize = 1 << 1;
pub const SSTATUS_SPIE: usize = 1 << 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupervisorInterruptState {
    Enabled,
    Disabled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupervisorTrapVectorMode {
    Direct = 0,
    Vectored = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SupervisorTrapVectorRegister(pub usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SupervisorTrapVectorSlot {
    pub base: usize,
    pub mode: SupervisorTrapVectorMode,
}

impl SupervisorTrapVectorSlot {
    #[must_use]
    pub const fn encode(self) -> SupervisorTrapVectorRegister {
        SupervisorTrapVectorRegister(self.base | self.mode as usize)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SupervisorTrapSnapshot {
    pub sstatus: CsrValue,
    pub sie: CsrValue,
    pub sip: CsrValue,
    pub sepc: CsrValue,
    pub scause: CsrValue,
    pub stval: CsrValue,
    pub sscratch: CsrValue,
    pub satp: CsrValue,
}

pub trait PrivilegedKernelHal: RiscvHal {
    /// Reads only the supervisor global interrupt-enable bit in `sstatus`.
    /// This intentionally ignores `sie` pending/enable state and any M-mode CSR state.
    fn read_supervisor_interrupt_state(&self) -> SupervisorInterruptState {
        if self.read_csr::<Sstatus>() & SSTATUS_SIE == 0 {
            SupervisorInterruptState::Disabled
        } else {
            SupervisorInterruptState::Enabled
        }
    }

    fn enable_supervisor_interrupts(&self) -> SupervisorInterruptState {
        self.set_csr_bits::<Sstatus>(SSTATUS_SIE);
        self.read_supervisor_interrupt_state()
    }

    fn disable_supervisor_interrupts(&self) -> SupervisorInterruptState {
        self.clear_csr_bits::<Sstatus>(SSTATUS_SIE);
        self.read_supervisor_interrupt_state()
    }

    fn install_supervisor_trap_vector(&self, slot: SupervisorTrapVectorSlot) {
        self.write_csr::<Stvec>(slot.encode().0);
        self.fence_i(FenceISync);
    }

    fn write_supervisor_scratch(&self, value: CsrValue) {
        self.write_csr::<Sscratch>(value);
    }

    fn activate_supervisor_address_space(&self, satp_value: CsrValue) {
        self.fence(FenceFull);
        self.write_csr::<Satp>(satp_value);
        self.sfence_vma_all(FenceISync);
        self.fence_i(FenceISync);
    }

    fn snapshot_supervisor_trap(&self) -> SupervisorTrapSnapshot {
        SupervisorTrapSnapshot {
            sstatus: self.read_csr::<Sstatus>(),
            sie: self.read_csr::<Sie>(),
            sip: self.read_csr::<Sip>(),
            sepc: self.read_csr::<Sepc>(),
            scause: self.read_csr::<Scause>(),
            stval: self.read_csr::<Stval>(),
            sscratch: self.read_csr::<Sscratch>(),
            satp: self.read_csr::<Satp>(),
        }
    }

    fn wait_for_interrupt(&self) {
        self.fence(FenceAcqRel);
        self.wfi();
    }
}

impl<T> PrivilegedKernelHal for T where T: RiscvHal + ?Sized {}

#[cfg(all(test, not(any(target_arch = "riscv32", target_arch = "riscv64"))))]
mod tests {
    use crate::microkernel_contracts::riscv_csr::{Satp, Sscratch, Sstatus, Stvec};
    use crate::microkernel_contracts::riscv_hal::RiscvHal;

    use crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore;

    use super::{
        PrivilegedKernelHal, SupervisorInterruptState, SupervisorTrapSnapshot,
        SupervisorTrapVectorMode, SupervisorTrapVectorSlot, SSTATUS_SIE, SSTATUS_SPIE,
    };

    #[test]
    fn privileged_helpers_drive_expected_csrs() {
        let hal = RiscvHalCore::new();

        assert_eq!(
            hal.enable_supervisor_interrupts(),
            SupervisorInterruptState::Enabled
        );
        assert_eq!(hal.read_csr::<Sstatus>() & SSTATUS_SIE, SSTATUS_SIE);
        assert_eq!(
            hal.disable_supervisor_interrupts(),
            SupervisorInterruptState::Disabled
        );

        hal.install_supervisor_trap_vector(SupervisorTrapVectorSlot {
            base: 0x8000_1000,
            mode: SupervisorTrapVectorMode::Vectored,
        });
        hal.write_supervisor_scratch(0x55AA);
        hal.activate_supervisor_address_space(0x1234);

        assert_eq!(hal.read_csr::<Stvec>(), 0x8000_1001);
        assert_eq!(hal.read_csr::<Sscratch>(), 0x55AA);
        assert_eq!(hal.read_csr::<Satp>(), 0x1234);
        assert_eq!(hal.fence_i_count(), 2);
        assert_eq!(hal.sfence_vma_count(), 1);
    }

    #[test]
    fn privileged_snapshot_is_consistent() {
        let hal = RiscvHalCore::new();

        hal.write_csr::<Sstatus>(0x11);
        hal.write_csr::<crate::microkernel_contracts::riscv_csr::Sie>(0x22);
        hal.write_csr::<crate::microkernel_contracts::riscv_csr::Sip>(0x33);
        hal.write_csr::<crate::microkernel_contracts::riscv_csr::Sepc>(0x44);
        hal.write_csr::<crate::microkernel_contracts::riscv_csr::Scause>(0x55);
        hal.write_csr::<crate::microkernel_contracts::riscv_csr::Stval>(0x66);
        hal.write_csr::<Sscratch>(0x77);
        hal.write_csr::<Satp>(0x88);

        let snapshot: SupervisorTrapSnapshot = hal.snapshot_supervisor_trap();

        assert_eq!(snapshot.sstatus, 0x11);
        assert_eq!(snapshot.sie, 0x22);
        assert_eq!(snapshot.sip, 0x33);
        assert_eq!(snapshot.sepc, 0x44);
        assert_eq!(snapshot.scause, 0x55);
        assert_eq!(snapshot.stval, 0x66);
        assert_eq!(snapshot.sscratch, 0x77);
        assert_eq!(snapshot.satp, 0x88);
    }

    #[test]
    fn supervisor_interrupt_state_tracks_only_sstatus_sie() {
        let hal = RiscvHalCore::new();

        hal.write_csr::<crate::microkernel_contracts::riscv_csr::Sie>(usize::MAX);
        hal.write_csr::<Sstatus>(SSTATUS_SPIE);
        assert_eq!(
            hal.read_supervisor_interrupt_state(),
            SupervisorInterruptState::Disabled
        );

        hal.write_csr::<Sstatus>(SSTATUS_SPIE | SSTATUS_SIE);
        assert_eq!(
            hal.read_supervisor_interrupt_state(),
            SupervisorInterruptState::Enabled
        );
    }
}
