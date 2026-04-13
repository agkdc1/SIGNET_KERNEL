    .option nopic
    .equ UART0_BASE, 0x10000000
    .equ UART_THR, 0
    .equ UART_IER, 1
    .equ UART_FCR, 2
    .equ UART_LCR, 3
    .equ UART_MCR, 4
    .equ UART_LSR, 5
    .equ UART_LSR_THR_EMPTY, 0x20
    .equ UART_LCR_8N1, 0x03
    .equ UART_FCR_ENABLE_FIFO, 0x07
    .equ UART_MCR_AUX_OUTPUT2, 0x08

    .equ SSTATUS_SIE, 0x00000002
    .equ SSTATUS_SPIE, 0x00000020
    .equ SCAUSE_ECALL_FROM_U, 8
    .equ SATP_MODE_SV39, 8

    .equ PAGE_SIZE_BYTES, 4096
    .equ FIRST_USER_TEXT_BASE, 0x0000000000400000
    .equ FIRST_USER_DATA_BASE, 0x0000000000401000
    .equ FIRST_USER_STACK_TOP, 0x0000000000402000
    .equ FIRST_USER_SELECTOR, 0x25
    .equ FIRST_USER_EXIT_CODE, 0
    .equ SIFIVE_TEST_BASE, 0x00100000
    .equ QEMU_PASS_STATUS, 0x00005555
    .equ QEMU_FAIL_STATUS, 0x27043333
    .equ SBI_LEGACY_SHUTDOWN, 8
    .equ SBI_EXT_SYSTEM_RESET, 0x53525354
    .equ SBI_FID_SYSTEM_RESET, 0
    .equ SBI_SRST_RESET_TYPE_SHUTDOWN, 0
    .equ SBI_SRST_REASON_NONE, 0
    .equ KERNEL_IDENTITY_BASE, 0x80200000

    .equ PTE_VALID, 0x001
    .equ PTE_READ, 0x002
    .equ PTE_WRITE, 0x004
    .equ PTE_EXECUTE, 0x008
    .equ PTE_USER, 0x010
    .equ PTE_GLOBAL, 0x020
    .equ PTE_ACCESSED, 0x040
    .equ PTE_DIRTY, 0x080

    .equ PTE_BRANCH_FLAGS, PTE_VALID
    .equ PTE_KERNEL_LEAF_FLAGS, (PTE_VALID | PTE_READ | PTE_WRITE | PTE_EXECUTE | PTE_GLOBAL | PTE_ACCESSED | PTE_DIRTY)
    .equ PTE_MMIO_LEAF_FLAGS, (PTE_VALID | PTE_READ | PTE_WRITE | PTE_GLOBAL | PTE_ACCESSED | PTE_DIRTY)
    .equ PTE_USER_TEXT_FLAGS, (PTE_VALID | PTE_READ | PTE_EXECUTE | PTE_USER | PTE_ACCESSED)
    .equ PTE_USER_DATA_FLAGS, (PTE_VALID | PTE_READ | PTE_WRITE | PTE_USER | PTE_ACCESSED | PTE_DIRTY)

    .macro emit_evidence start, end
    lla a0, \start
    lla a1, \end
    sub a1, a1, a0
    call uart_write_bytes
    .endm

    .section .text.entry, "ax", @progbits
    .globl _start
_start:
    lla gp, __global_pointer$
    lla sp, __supervisor_stack_top
    call uart_init
    emit_evidence evidence_reset_vector, evidence_reset_vector_end
    emit_evidence evidence_assembly_entry, evidence_assembly_entry_end
    j supervisor_entry

    .section .text.supervisor, "ax", @progbits
    .globl supervisor_entry
supervisor_entry:
    lla gp, __global_pointer$
    lla sp, __supervisor_stack_top
    csrw sie, zero
    li t0, SSTATUS_SIE
    csrc sstatus, t0
    call rust_boot_banner
    emit_evidence evidence_rust_entry, evidence_rust_entry_end
    emit_evidence evidence_constructor_start, evidence_constructor_start_end
    call initialize_first_user_runtime
    emit_evidence evidence_constructor_complete, evidence_constructor_complete_end

    lla t0, supervisor_trap_vector
    csrw stvec, t0

    call activate_sv39
    emit_evidence evidence_paging_activated, evidence_paging_activated_end
    emit_evidence evidence_traps_live, evidence_traps_live_end
    emit_evidence evidence_user_image_ready, evidence_user_image_ready_end
    emit_evidence evidence_user_context_ready, evidence_user_context_ready_end

    li t0, FIRST_USER_TEXT_BASE
    csrw sepc, t0
    csrw sie, zero
    li t0, SSTATUS_SPIE
    csrw sstatus, t0

    li a0, 0
    li a1, 0
    li a7, 0
    li sp, FIRST_USER_STACK_TOP
    sret

    .section .text.trap, "ax", @progbits
    .balign 4
    .globl supervisor_trap_vector
supervisor_trap_vector:
    csrr t6, sscratch
    beqz t6, early_trap_without_scratch
    ld sp, 32(t6)
    csrr t0, scause
    li t1, SCAUSE_ECALL_FROM_U
    bne t0, t1, unexpected_user_trap

    li t1, FIRST_USER_SELECTOR
    bne a7, t1, unexpected_user_trap
    li t1, FIRST_USER_EXIT_CODE
    bne a0, t1, unexpected_user_trap

    emit_evidence evidence_user_mode_entered, evidence_user_mode_entered_end
    emit_evidence evidence_user_trap_handled, evidence_user_trap_handled_end
    emit_evidence evidence_bring_up_success, evidence_bring_up_success_end
    emit_evidence evidence_terminal_success, evidence_terminal_success_end
    call terminate_success

unexpected_user_trap:
    emit_evidence evidence_user_mode_entered, evidence_user_mode_entered_end
    emit_evidence evidence_terminal_failure, evidence_terminal_failure_end
    call terminate_failure

early_trap_without_scratch:
    lla sp, __supervisor_stack_top
    emit_evidence evidence_terminal_failure, evidence_terminal_failure_end
    call terminate_failure

    .section .text.machine, "ax", @progbits
initialize_first_user_runtime:
    addi sp, sp, -16
    sd ra, 0(sp)
    lla a0, root_page_table
    call zero_page
    lla a0, low_l1_table
    call zero_page
    lla a0, low_l0_table
    call zero_page
    lla a0, user_l0_table
    call zero_page
    lla a0, uart_l0_table
    call zero_page
    lla a0, kernel_l1_table
    call zero_page
    lla a0, user_text_page
    call zero_page
    lla a0, user_data_page
    call zero_page

    lla a0, user_text_page
    lla a1, user_payload_start
    lla a2, user_payload_end
    sub a2, a2, a1
    call copy_bytes
    fence.i

    lla t0, root_page_table
    lla t1, low_l1_table
    li t2, PTE_BRANCH_FLAGS
    call encode_pte
    sd a0, 0(t0)

    lla t1, kernel_l1_table
    li t2, PTE_BRANCH_FLAGS
    call encode_pte
    sd a0, 16(t0)

    lla t0, low_l1_table
    lla t1, low_l0_table
    li t2, PTE_BRANCH_FLAGS
    call encode_pte
    sd a0, 0(t0)

    lla t1, user_l0_table
    li t2, PTE_BRANCH_FLAGS
    call encode_pte
    sd a0, 16(t0)

    lla t1, uart_l0_table
    li t2, PTE_BRANCH_FLAGS
    call encode_pte
    li t3, 128
    slli t3, t3, 3
    add t4, t0, t3
    sd a0, 0(t4)

    lla t0, low_l0_table
    li t1, SIFIVE_TEST_BASE
    li t2, PTE_MMIO_LEAF_FLAGS
    call encode_pte
    li t3, 256
    slli t3, t3, 3
    add t4, t0, t3
    sd a0, 0(t4)

    lla t0, user_l0_table
    lla t1, user_text_page
    li t2, PTE_USER_TEXT_FLAGS
    call encode_pte
    sd a0, 0(t0)

    lla t1, user_data_page
    li t2, PTE_USER_DATA_FLAGS
    call encode_pte
    sd a0, 8(t0)

    lla t0, uart_l0_table
    li t1, UART0_BASE
    li t2, PTE_MMIO_LEAF_FLAGS
    call encode_pte
    sd a0, 0(t0)

    lla t0, kernel_l1_table
    li t1, KERNEL_IDENTITY_BASE
    li t2, PTE_KERNEL_LEAF_FLAGS
    call encode_pte
    sd a0, 8(t0)
    ld ra, 0(sp)
    addi sp, sp, 16
    ret

activate_sv39:
    lla t0, root_page_table
    srli t0, t0, 12
    li t1, SATP_MODE_SV39
    slli t1, t1, 60
    or t0, t0, t1
    csrw satp, t0
    sfence.vma zero, zero
    ret

encode_pte:
    srli a0, t1, 12
    slli a0, a0, 10
    or a0, a0, t2
    ret

zero_page:
    mv t0, a0
    li t1, PAGE_SIZE_BYTES / 8
1:
    sd zero, 0(t0)
    addi t0, t0, 8
    addi t1, t1, -1
    bnez t1, 1b
    ret

copy_bytes:
    mv t0, a0
    mv t1, a1
    mv t2, a2
1:
    beqz t2, 2f
    lbu t3, 0(t1)
    sb t3, 0(t0)
    addi t0, t0, 1
    addi t1, t1, 1
    addi t2, t2, -1
    j 1b
2:
    ret

uart_init:
    li t0, UART0_BASE
    sb zero, UART_IER(t0)
    li t1, UART_LCR_8N1
    sb t1, UART_LCR(t0)
    li t1, UART_FCR_ENABLE_FIFO
    sb t1, UART_FCR(t0)
    li t1, UART_MCR_AUX_OUTPUT2
    sb t1, UART_MCR(t0)
    ret

uart_write_bytes:
    mv t2, a0
    mv t4, a1
1:
    beqz t4, 2f
    lbu t3, 0(t2)
    li t0, UART0_BASE
    sb t3, UART_THR(t0)
    addi t2, t2, 1
    addi t4, t4, -1
    j 1b
2:
    ret

terminate_success:
    li t0, QEMU_PASS_STATUS
    j terminate_qemu

terminate_failure:
    li t0, QEMU_FAIL_STATUS
    j terminate_qemu

parked_trap_vector:
1:
    wfi
    j 1b

terminate_qemu:
    csrw sie, zero
    li t1, SSTATUS_SIE
    csrc sstatus, t1
    lla t1, parked_trap_vector
    csrw stvec, t1
    li a0, SBI_SRST_RESET_TYPE_SHUTDOWN
    li a1, SBI_SRST_REASON_NONE
    li a6, SBI_FID_SYSTEM_RESET
    li a7, SBI_EXT_SYSTEM_RESET
    ecall
    li t1, SIFIVE_TEST_BASE
    sw t0, 0(t1)
    fence iorw, iorw
    li a0, 0
    li a1, 0
    li a6, 0
    li a7, SBI_LEGACY_SHUTDOWN
    ecall
2:
    wfi
    j 2b

    .section .rodata, "a", @progbits
    .balign 4
user_payload_start:
    .word 0x00000513
    .word 0x02500893
    .word 0x00000073
user_payload_end:

evidence_reset_vector:
    .ascii "P18|00000001|M|1000|reset-vector\n"
evidence_reset_vector_end:
evidence_assembly_entry:
    .ascii "P18|00000002|M|1100|assembly-entry\n"
evidence_assembly_entry_end:
evidence_rust_entry:
    .ascii "P18|00000003|M|1200|rust-entry\n"
evidence_rust_entry_end:
evidence_constructor_start:
    .ascii "P18|00000004|M|1300|constructor-start\n"
evidence_constructor_start_end:
evidence_constructor_complete:
    .ascii "P18|00000005|M|1310|constructor-complete\n"
evidence_constructor_complete_end:
evidence_paging_activated:
    .ascii "P18|00000006|M|1400|paging-activated\n"
evidence_paging_activated_end:
evidence_traps_live:
    .ascii "P18|00000007|M|1500|traps-live\n"
evidence_traps_live_end:
evidence_user_image_ready:
    .ascii "P18|00000008|M|1600|user-image-ready\n"
evidence_user_image_ready_end:
evidence_user_context_ready:
    .ascii "P18|00000009|M|1610|user-context-ready\n"
evidence_user_context_ready_end:
evidence_user_mode_entered:
    .ascii "P18|0000000A|M|1700|user-mode-entered\n"
evidence_user_mode_entered_end:
evidence_user_trap_handled:
    .ascii "P18|0000000B|M|1710|user-trap-handled\n"
evidence_user_trap_handled_end:
evidence_bring_up_success:
    .ascii "P18|0000000C|M|1FFF|bring-up-success\n"
evidence_bring_up_success_end:
evidence_terminal_success:
    .ascii "P18|0000000D|S|0000|success\n"
evidence_terminal_success_end:
    .balign 256, 0
evidence_terminal_failure:
    .ascii "P18|0000000B|F|2704|user-binary-trap-unexpected\n"
evidence_terminal_failure_end:

    .section .bss, "aw", @nobits
    .balign 4096
root_page_table:
    .skip PAGE_SIZE_BYTES
low_l1_table:
    .skip PAGE_SIZE_BYTES
low_l0_table:
    .skip PAGE_SIZE_BYTES
user_l0_table:
    .skip PAGE_SIZE_BYTES
uart_l0_table:
    .skip PAGE_SIZE_BYTES
kernel_l1_table:
    .skip PAGE_SIZE_BYTES
user_text_page:
    .skip PAGE_SIZE_BYTES
user_data_page:
    .skip PAGE_SIZE_BYTES
