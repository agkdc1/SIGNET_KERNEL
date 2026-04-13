use vcell::VolatileCell;

#[repr(C)]
pub struct Ns16550RegisterBlock {
    pub rbr_thr_dll: VolatileCell<u8>,
    pub ier_dlm: VolatileCell<u8>,
    pub iir_fcr: VolatileCell<u8>,
    pub lcr: VolatileCell<u8>,
    pub mcr: VolatileCell<u8>,
    pub lsr: VolatileCell<u8>,
    pub msr: VolatileCell<u8>,
    pub scr: VolatileCell<u8>,
}

impl Ns16550RegisterBlock {
    pub const LINE_STATUS_THR_EMPTY: u8 = 1 << 5;
    pub const LINE_STATUS_TRANSMITTER_EMPTY: u8 = 1 << 6;
    pub const LINE_CONTROL_WORD_LEN_8: u8 = 0b11;
    pub const FIFO_CONTROL_ENABLE: u8 = 1 << 0;
    pub const FIFO_CONTROL_CLEAR_RX: u8 = 1 << 1;
    pub const FIFO_CONTROL_CLEAR_TX: u8 = 1 << 2;
    pub const MODEM_CONTROL_AUX_OUTPUT2: u8 = 1 << 3;

    #[must_use]
    pub fn transmitter_ready(&self) -> bool {
        (self.lsr.get() & Self::LINE_STATUS_THR_EMPTY) != 0
    }

    #[must_use]
    pub fn transmitter_idle(&self) -> bool {
        (self.lsr.get() & Self::LINE_STATUS_TRANSMITTER_EMPTY) != 0
    }
}

#[repr(C)]
pub struct SifiveTestRegisterBlock {
    pub finisher: VolatileCell<u32>,
}

impl SifiveTestRegisterBlock {}
