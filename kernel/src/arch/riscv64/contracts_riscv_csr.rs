pub type CsrValue = usize;

pub trait Csr: Copy + Clone + Default + Eq + PartialEq {
    const ADDRESS: u16;
    const NAME: &'static str;
}

pub trait ReadableCsr: Csr {}

pub trait WritableCsr: Csr {}

pub trait ReadWriteCsr: ReadableCsr + WritableCsr {}

macro_rules! define_csr {
    ($name:ident, $addr:expr, $mode:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct $name;

        impl Csr for $name {
            const ADDRESS: u16 = $addr;
            const NAME: &'static str = stringify!($name);
        }

        define_csr!(@mode $name, $mode);
    };
    (@mode $name:ident, ro) => {
        impl ReadableCsr for $name {}
    };
    (@mode $name:ident, wo) => {
        impl WritableCsr for $name {}
    };
    (@mode $name:ident, rw) => {
        impl ReadableCsr for $name {}
        impl WritableCsr for $name {}
        impl ReadWriteCsr for $name {}
    };
}

define_csr!(Mstatus, 0x300, rw, "Machine status register.");
define_csr!(Misa, 0x301, rw, "Machine ISA and extensions register.");
define_csr!(Mie, 0x304, rw, "Machine interrupt-enable register.");
define_csr!(
    Mtvec,
    0x305,
    rw,
    "Machine trap-vector base-address register."
);
define_csr!(Mscratch, 0x340, rw, "Machine scratch register.");
define_csr!(Mepc, 0x341, rw, "Machine exception program counter.");
define_csr!(Mcause, 0x342, rw, "Machine trap cause.");
define_csr!(Mtval, 0x343, rw, "Machine trap value.");
define_csr!(Mip, 0x344, rw, "Machine interrupt pending register.");
define_csr!(Sstatus, 0x100, rw, "Supervisor status register.");
define_csr!(Sie, 0x104, rw, "Supervisor interrupt-enable register.");
define_csr!(
    Stvec,
    0x105,
    rw,
    "Supervisor trap-vector base-address register."
);
define_csr!(Sscratch, 0x140, rw, "Supervisor scratch register.");
define_csr!(Sepc, 0x141, rw, "Supervisor exception program counter.");
define_csr!(Scause, 0x142, rw, "Supervisor trap cause.");
define_csr!(Stval, 0x143, rw, "Supervisor trap value.");
define_csr!(Sip, 0x144, rw, "Supervisor interrupt pending register.");
define_csr!(
    Satp,
    0x180,
    rw,
    "Supervisor address-translation and protection register."
);
define_csr!(Cycle, 0xC00, ro, "Cycle counter.");
define_csr!(Time, 0xC01, ro, "Timer register.");
define_csr!(Instret, 0xC02, ro, "Retired instruction counter.");

#[cfg(test)]
mod tests {
    use super::{Csr, Mcause, Mstatus, Satp, Time};

    #[test]
    fn privileged_addresses_match_spec_layout() {
        assert_eq!(Mstatus::ADDRESS, 0x300);
        assert_eq!(Mcause::ADDRESS, 0x342);
        assert_eq!(Satp::ADDRESS, 0x180);
        assert_eq!(Time::ADDRESS, 0xC01);
    }
}
