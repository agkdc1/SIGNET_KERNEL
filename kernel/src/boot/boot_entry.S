    .extern boot_rust_entry
    .extern boot_first_rust_instruction

    .section .text.boot.entry, "ax", @progbits
    .globl _start
    .globl boot_tcb_entry
    .align 2

# _start aliases the canonical audited boot entry.
_start:
boot_tcb_entry:
    # Stack setup is the first permitted responsibility of the boot shim.
    la sp, __boot_stack_end
    # Hart gating happens before any Rust transfer so only the primary hart crosses the TCB boundary.
    csrr t0, mhartid
    li t1, 0
    bne t0, t1, boot_secondary_hart_park

    # Trap-vector handoff publishes a deterministic machine-mode terminal vector.
    csrw mscratch, sp
    la t2, boot_trap_vector
    csrw mtvec, t2

    # Deterministic machine init clears interrupt mask and translation state before Rust observes them.
    csrw mie, zero
    csrw satp, zero
    fence.i
    sfence.vma zero, zero

    # Reserve a fixed handoff record on the boot stack and serialize the entire assembly-to-Rust contract.
    addi sp, sp, -160
    la t3, __boot_text_start
    sd t3, 0(sp)
    la t3, __boot_text_end
    sd t3, 8(sp)
    la t3, __boot_rodata_start
    sd t3, 16(sp)
    la t3, __boot_rodata_end
    sd t3, 24(sp)
    la t3, __boot_data_start
    sd t3, 32(sp)
    la t3, __boot_data_end
    sd t3, 40(sp)
    la t3, __boot_bss_start
    sd t3, 48(sp)
    la t3, __boot_bss_end
    sd t3, 56(sp)
    la t3, __boot_stack_start
    sd t3, 64(sp)
    la t3, __boot_stack_end
    sd t3, 72(sp)
    sd t2, 80(sp)
    la t3, boot_first_rust_instruction
    sd t3, 88(sp)
    sd sp, 96(sp)
    li t3, 0
    sd t3, 104(sp)
    sd t0, 112(sp)
    csrr t3, mstatus
    sd t3, 120(sp)
    csrr t3, mie
    sd t3, 128(sp)
    csrr t3, mtvec
    sd t3, 136(sp)
    csrr t3, mscratch
    sd t3, 144(sp)
    csrr t3, satp
    sd t3, 152(sp)

    # Rust receives one typed handoff pointer and owns the success/failure policy from this point onward.
    mv a0, sp
    call boot_rust_entry
    j boot_failure_park

    .section .text.boot.trap_vector, "ax", @progbits
    .globl boot_trap_vector
    .align 2

# The boot trap vector is intentionally terminal until later layers install their own trap regime.
boot_trap_vector:
    j boot_failure_park

    .section .text.boot.failure, "ax", @progbits
    .globl boot_secondary_hart_park
    .globl boot_failure_park
    .align 2

boot_secondary_hart_park:
    wfi
    j boot_secondary_hart_park

boot_failure_park:
    wfi
    j boot_failure_park
