OUTPUT_ARCH(riscv)
ENTRY(_start)

SECTIONS
{
    . = 0x80200000;

    .text : ALIGN(4)
    {
        KEEP(*(.text.entry))
        KEEP(*(.text.machine))
        KEEP(*(.text.supervisor))
        KEEP(*(.text.trap))
        KEEP(*(.text.user))
        *(.text .text.*)
    }

    . = ALIGN(8);
    .rodata : ALIGN(8)
    {
        PROVIDE(__global_pointer$ = . + 0x800);
        *(.rodata .rodata.*)
    }

    . = ALIGN(8);
    .data : ALIGN(8)
    {
        *(.data .data.*)
    }

    . = ALIGN(16);
    .bss (NOLOAD) : ALIGN(16)
    {
        *(.bss .bss.*)
        *(COMMON)
    }

    . = ALIGN(16);
    __machine_stack_start = .;
    . = . + 4096;
    __machine_stack_top = .;

    . = ALIGN(16);
    __supervisor_stack_start = .;
    . = . + 4096;
    __supervisor_stack_top = .;

    . = ALIGN(16);
    __user_stack_start = .;
    . = . + 4096;
    __user_stack_top = .;

    /DISCARD/ :
    {
        *(.comment)
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.interp)
        *(.note .note.*)
    }
}
