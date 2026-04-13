use core::fmt::{self, Write};

use crate::arch::riscv64::l2_risc_v_hal_core::contracts::qemu_evidence::{
    QemuBootMilestone, QemuEvidenceRecord, QemuTerminalStatus,
};
use crate::arch::riscv64::l2_risc_v_hal_core::contracts::riscv_fence::{
    FenceAcqRel, FenceLoadLoad,
};
use crate::arch::riscv64::l2_risc_v_hal_core::contracts::riscv_hal::RiscvHal;

use crate::mmio::{Ns16550RegisterBlock, SifiveTestRegisterBlock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceChannelError {
    EvidenceEncoding,
    UartWrite,
    TerminalLabelInvalid,
}

pub trait EvidenceWrite {
    /// Writes a single encoded evidence byte.
    ///
    /// # Errors
    ///
    /// Returns an error when the backing transport rejects the byte.
    fn write_byte(&self, byte: u8) -> Result<(), EvidenceChannelError>;

    /// Drains any buffered evidence bytes to the transport.
    ///
    /// # Errors
    ///
    /// Returns an error when the transport cannot be flushed.
    fn flush(&self) -> Result<(), EvidenceChannelError>;
}

pub struct Ns16550Uart<'a, H: RiscvHal> {
    hal: &'a H,
    registers: &'a Ns16550RegisterBlock,
}

impl<'a, H: RiscvHal> Ns16550Uart<'a, H> {
    #[must_use]
    pub const fn new(hal: &'a H, registers: &'a Ns16550RegisterBlock) -> Self {
        Self { hal, registers }
    }

    pub fn initialize(&self) {
        self.hal.fence(FenceAcqRel);
        self.registers.ier_dlm.set(0);
        self.registers
            .lcr
            .set(Ns16550RegisterBlock::LINE_CONTROL_WORD_LEN_8);
        self.registers.iir_fcr.set(
            Ns16550RegisterBlock::FIFO_CONTROL_ENABLE
                | Ns16550RegisterBlock::FIFO_CONTROL_CLEAR_RX
                | Ns16550RegisterBlock::FIFO_CONTROL_CLEAR_TX,
        );
        self.registers
            .mcr
            .set(Ns16550RegisterBlock::MODEM_CONTROL_AUX_OUTPUT2);
        self.hal.fence(FenceAcqRel);
    }

    fn wait_until_ready(&self) {
        while !self.registers.transmitter_ready() {
            self.hal.fence(FenceLoadLoad);
        }
    }
}

impl<H: RiscvHal> EvidenceWrite for Ns16550Uart<'_, H> {
    fn write_byte(&self, byte: u8) -> Result<(), EvidenceChannelError> {
        self.wait_until_ready();
        self.hal.fence(FenceAcqRel);
        self.registers.rbr_thr_dll.set(byte);
        self.hal.fence(FenceAcqRel);
        Ok(())
    }

    fn flush(&self) -> Result<(), EvidenceChannelError> {
        while !self.registers.transmitter_idle() {
            self.hal.fence(FenceLoadLoad);
        }
        Ok(())
    }
}

pub struct SifiveTestDevice<'a, H: RiscvHal> {
    hal: &'a H,
    registers: &'a SifiveTestRegisterBlock,
}

impl<'a, H: RiscvHal> SifiveTestDevice<'a, H> {
    #[must_use]
    pub const fn new(hal: &'a H, registers: &'a SifiveTestRegisterBlock) -> Self {
        Self { hal, registers }
    }

    pub fn write_status(&self, status: QemuTerminalStatus) {
        self.hal.fence(FenceAcqRel);
        self.registers.finisher.set(status.raw());
        self.hal.fence(FenceAcqRel);
    }
}

pub struct QemuEvidenceChannel<'a, W: EvidenceWrite> {
    writer: &'a W,
    sequence: u32,
}

impl<'a, W: EvidenceWrite> QemuEvidenceChannel<'a, W> {
    #[must_use]
    pub const fn new(writer: &'a W) -> Self {
        Self {
            writer,
            sequence: 0,
        }
    }

    /// Emits a milestone record onto the evidence channel.
    ///
    /// # Errors
    ///
    /// Returns an error when the record cannot be encoded or written.
    pub fn emit_milestone(
        &mut self,
        milestone: QemuBootMilestone,
    ) -> Result<(), EvidenceChannelError> {
        self.sequence = self.sequence.wrapping_add(1);
        let record = QemuEvidenceRecord::milestone(self.sequence, milestone)
            .map_err(|_| EvidenceChannelError::EvidenceEncoding)?;
        self.write_record(&record)
    }

    /// Emits a terminal success record.
    ///
    /// # Errors
    ///
    /// Returns an error when the record cannot be encoded or written.
    pub fn emit_success(&mut self) -> Result<QemuTerminalStatus, EvidenceChannelError> {
        self.sequence = self.sequence.wrapping_add(1);
        let record = QemuEvidenceRecord::success(self.sequence)
            .map_err(|_| EvidenceChannelError::EvidenceEncoding)?;
        self.write_record(&record)?;
        Ok(QemuTerminalStatus::success())
    }

    /// Emits a terminal failure record with the supplied exit code and label.
    ///
    /// # Errors
    ///
    /// Returns an error when the label is invalid or the record cannot be
    /// encoded or written.
    pub fn emit_failure(
        &mut self,
        exit_code: u16,
        label: &str,
    ) -> Result<QemuTerminalStatus, EvidenceChannelError> {
        self.sequence = self.sequence.wrapping_add(1);
        let record = QemuEvidenceRecord::failure(self.sequence, exit_code, label)
            .map_err(|_| EvidenceChannelError::TerminalLabelInvalid)?;
        self.write_record(&record)?;
        Ok(QemuTerminalStatus::failure(exit_code))
    }

    fn write_record(&self, record: &QemuEvidenceRecord) -> Result<(), EvidenceChannelError> {
        let line = record
            .encode()
            .map_err(|_| EvidenceChannelError::EvidenceEncoding)?;
        for byte in line.as_bytes() {
            self.writer.write_byte(*byte)?;
        }
        self.writer.flush()
    }
}

impl<W: EvidenceWrite> Write for QemuEvidenceChannel<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.as_bytes() {
            self.writer.write_byte(*byte).map_err(|_| fmt::Error)?;
        }
        self.writer.flush().map_err(|_| fmt::Error)
    }
}

#[cfg(test)]
#[allow(clippy::inherent_to_string)]
mod tests {
    use ::std::borrow::ToOwned;
    use core::cell::RefCell;

    use crate::arch::riscv64::l2_risc_v_hal_core::RiscvHalCore;
    use vcell::VolatileCell;

    use crate::mmio::{Ns16550RegisterBlock, SifiveTestRegisterBlock};

    use super::{EvidenceWrite, Ns16550Uart, QemuEvidenceChannel, SifiveTestDevice};
    use crate::arch::riscv64::l2_risc_v_hal_core::contracts::qemu_evidence::{
        QemuBootMilestone, QemuTerminalStatus,
    };

    struct RecordingWriter {
        bytes: RefCell<[u8; 256]>,
        len: RefCell<usize>,
    }

    impl RecordingWriter {
        fn new() -> Self {
            Self {
                bytes: RefCell::new([0; 256]),
                len: RefCell::new(0),
            }
        }

        fn to_string(&self) -> std::string::String {
            let len = *self.len.borrow();
            let bytes = self.bytes.borrow();
            match core::str::from_utf8(&bytes[..len]) {
                Ok(value) => value.to_owned(),
                Err(error) => panic!("recorded bytes should be valid utf-8: {error}"),
            }
        }
    }

    impl EvidenceWrite for RecordingWriter {
        fn write_byte(&self, byte: u8) -> Result<(), super::EvidenceChannelError> {
            let mut len = self.len.borrow_mut();
            let mut bytes = self.bytes.borrow_mut();
            bytes[*len] = byte;
            *len += 1;
            Ok(())
        }

        fn flush(&self) -> Result<(), super::EvidenceChannelError> {
            Ok(())
        }
    }

    fn sample_uart_registers() -> Ns16550RegisterBlock {
        Ns16550RegisterBlock {
            rbr_thr_dll: VolatileCell::new(0),
            ier_dlm: VolatileCell::new(0),
            iir_fcr: VolatileCell::new(0),
            lcr: VolatileCell::new(0),
            mcr: VolatileCell::new(0),
            lsr: VolatileCell::new(
                Ns16550RegisterBlock::LINE_STATUS_THR_EMPTY
                    | Ns16550RegisterBlock::LINE_STATUS_TRANSMITTER_EMPTY,
            ),
            msr: VolatileCell::new(0),
            scr: VolatileCell::new(0),
        }
    }

    #[test]
    fn channel_emits_machine_parseable_milestones() {
        let writer = RecordingWriter::new();
        let mut channel = QemuEvidenceChannel::new(&writer);

        match channel.emit_milestone(QemuBootMilestone::ResetVector) {
            Ok(()) => {}
            Err(error) => panic!("milestone should emit: {error:?}"),
        }
        let terminal = match channel.emit_success() {
            Ok(status) => status,
            Err(error) => panic!("success should emit: {error:?}"),
        };

        assert_eq!(
            writer.to_string(),
            "P18|00000001|M|0001|reset-vector\nP18|00000002|S|0000|success\n"
        );
        assert_eq!(terminal, QemuTerminalStatus::success());
    }

    #[test]
    fn uart_initialization_programs_virt_console() {
        let hal = RiscvHalCore::new();
        let registers = sample_uart_registers();
        let uart = Ns16550Uart::new(&hal, &registers);

        uart.initialize();

        assert_eq!(registers.ier_dlm.get(), 0);
        assert_eq!(
            registers.lcr.get(),
            Ns16550RegisterBlock::LINE_CONTROL_WORD_LEN_8
        );
        assert_eq!(
            registers.iir_fcr.get(),
            Ns16550RegisterBlock::FIFO_CONTROL_ENABLE
                | Ns16550RegisterBlock::FIFO_CONTROL_CLEAR_RX
                | Ns16550RegisterBlock::FIFO_CONTROL_CLEAR_TX
        );
    }

    #[test]
    fn sifive_terminal_device_writes_deterministic_raw_values() {
        let hal = RiscvHalCore::new();
        let registers = SifiveTestRegisterBlock {
            finisher: VolatileCell::new(0),
        };
        let device = SifiveTestDevice::new(&hal, &registers);

        device.write_status(QemuTerminalStatus::failure(9));

        assert_eq!(registers.finisher.get(), 0x0009_3333);
    }
}
