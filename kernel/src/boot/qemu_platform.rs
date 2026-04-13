pub const VIRT_TEST_BASE: usize = 0x0010_0000;
pub const VIRT_TEST_SIZE_BYTES: usize = 0x1000;
pub const UART0_BASE: usize = 0x1000_0000;
pub const UART0_SIZE_BYTES: usize = 0x100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QemuVirtPlatform;

impl QemuVirtPlatform {
    #[must_use]
    pub const fn uart_base() -> usize {
        UART0_BASE
    }

    #[must_use]
    pub const fn test_base() -> usize {
        VIRT_TEST_BASE
    }
}
