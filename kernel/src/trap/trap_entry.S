    .section .text.machine_trap_entry, "ax", @progbits
    .equ MACHINE_TRAP_FRAME_BYTES, 320
    .equ HART_LOCAL_TRAP_STACK_TOP_OFFSET, 32
    .globl machine_trap_entry
    .align 2

# machine_trap_entry is the single canonical Layer 1 trap root for audit and proof work.
machine_trap_entry:
    csrrw t0, mscratch, t0
    csrr t0, sscratch
    ld t0, HART_LOCAL_TRAP_STACK_TOP_OFFSET(t0)
    addi t0, t0, -MACHINE_TRAP_FRAME_BYTES
    sd ra, 0(t0)
    sd sp, 8(t0)
    sd gp, 16(t0)
    sd tp, 24(t0)
    sd t1, 40(t0)
    sd t2, 48(t0)
    sd s0, 56(t0)
    sd s1, 64(t0)
    sd a0, 72(t0)
    sd a1, 80(t0)
    sd a2, 88(t0)
    sd a3, 96(t0)
    sd a4, 104(t0)
    sd a5, 112(t0)
    sd a6, 120(t0)
    sd a7, 128(t0)
    sd s2, 136(t0)
    sd s3, 144(t0)
    sd s4, 152(t0)
    sd s5, 160(t0)
    sd s6, 168(t0)
    sd s7, 176(t0)
    sd s8, 184(t0)
    sd s9, 192(t0)
    sd s10, 200(t0)
    sd s11, 208(t0)
    sd t3, 216(t0)
    sd t4, 224(t0)
    sd t5, 232(t0)
    sd t6, 240(t0)
    csrr t1, mscratch
    sd t1, 32(t0)
    csrr t1, mstatus
    sd t1, 248(t0)
    csrr t1, mepc
    sd t1, 256(t0)
    csrr t1, mcause
    sd t1, 264(t0)
    csrr t1, mtval
    sd t1, 272(t0)
    csrr t1, mscratch
    sd t1, 280(t0)
    sd zero, 288(t0)
    sd zero, 296(t0)
    csrr t1, sscratch
    sd t1, 304(t0)
    li t1, 1
    sd t1, 312(t0)
    mv sp, t0
    mv a0, t0
    # call machine_trap_rust_entry transfers into the narrow Rust KGL acquisition boundary after the full frame is saved.
    call machine_trap_rust_entry
    # j machine_trap_park enters a terminal parked state until higher layers define the post-decode policy.
    j machine_trap_park

# machine_trap_park is the explicit terminal block for the current Layer 1-only scope.
machine_trap_park:
    # wfi reduces power and bus contention while preserving a stable terminal halt point.
    wfi
    # j machine_trap_park preserves a stable halt point rather than returning through an undefined exit path.
    j machine_trap_park
