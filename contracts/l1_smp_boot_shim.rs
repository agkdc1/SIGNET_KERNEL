pub const L1_SMP_BOOT_SHIM_SCHEMA_VERSION: u64 = 1;
pub const L1_PRIMARY_HART_ID: u64 = 0;
pub const L1_MAX_BOOT_HARTS: u64 = 8;
pub const L1_BOOT_STACK_BYTES_PER_HART: u64 = 4096;
pub const L1_HART_SCRATCH_BYTES: u64 = 256;
pub const L1_MACHINE_TRAP_FRAME_BYTES: u64 = 288;

pub const L1_HART_ROLE_PRIMARY: u64 = 1;
pub const L1_HART_ROLE_SECONDARY: u64 = 2;

pub const L1_BOOT_ENTRY_SYMBOL: &str = "l1_smp_boot_entry";
pub const L1_PRIMARY_ENTRY_SYMBOL: &str = "l1_smp_primary_hart_entry";
pub const L1_SECONDARY_ENTRY_SYMBOL: &str = "l1_smp_secondary_hart_entry";
pub const L1_SECONDARY_PARK_SYMBOL: &str = "l1_smp_secondary_hart_park";
pub const L1_MACHINE_TRAP_ENTRY_SYMBOL: &str = "l1_smp_machine_trap_entry";

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L1SmpBootHandoff {
    pub schema_version: u64,
    pub hart_role: u64,
    pub hart_id: u64,
    pub primary_hart_id: u64,
    pub max_boot_harts: u64,
    pub hart_stack_top: u64,
    /// S-mode/Rust-owned hart-local scratch base seeded into `sscratch`.
    pub hart_scratch_base: u64,
    pub machine_trap_vector: u64,
    pub rust_entry: u64,
    pub mstatus_snapshot: u64,
    pub mie_snapshot: u64,
    pub mtvec_snapshot: u64,
    /// M-mode shim-owned stack/scratch snapshot seeded into `mscratch`.
    pub mscratch_snapshot: u64,
    pub satp_snapshot: u64,
}

impl L1SmpBootHandoff {
    pub const BYTE_LEN: u64 = 14 * 8;
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L1MachineTrapFrame {
    pub ra: u64,
    pub sp: u64,
    pub gp: u64,
    pub tp: u64,
    pub t0: u64,
    pub t1: u64,
    pub t2: u64,
    pub s0: u64,
    pub s1: u64,
    pub a0: u64,
    pub a1: u64,
    pub a2: u64,
    pub a3: u64,
    pub a4: u64,
    pub a5: u64,
    pub a6: u64,
    pub a7: u64,
    pub s2: u64,
    pub s3: u64,
    pub s4: u64,
    pub s5: u64,
    pub s6: u64,
    pub s7: u64,
    pub s8: u64,
    pub s9: u64,
    pub s10: u64,
    pub s11: u64,
    pub t3: u64,
    pub t4: u64,
    pub t5: u64,
    pub t6: u64,
    pub mstatus: u64,
    pub mepc: u64,
    pub mcause: u64,
    pub mtval: u64,
    /// M-mode `mscratch` content after entry swap; duplicates original `t0`.
    pub mscratch: u64,
}

impl L1MachineTrapFrame {
    pub const BYTE_LEN: u64 = L1_MACHINE_TRAP_FRAME_BYTES;
}
