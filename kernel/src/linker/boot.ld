ENTRY(_start)

SECTIONS
{
    . = ALIGN(4);
    __boot_text_start = .;
    .text.boot : ALIGN(4)
    {
        KEEP(*(.text.boot.entry))
        KEEP(*(.text.boot.trap_vector))
        KEEP(*(.text.boot.failure))
        *(.text.boot*)
    }
    __boot_text_end = .;

    . = ALIGN(8);
    __boot_rodata_start = .;
    .rodata.boot : ALIGN(8)
    {
        *(.rodata.boot*)
    }
    __boot_rodata_end = .;

    . = ALIGN(8);
    __boot_data_start = .;
    .data.boot : ALIGN(8)
    {
        *(.data.boot*)
    }
    __boot_data_end = .;

    . = ALIGN(8);
    __boot_bss_start = .;
    .bss.boot (NOLOAD) : ALIGN(8)
    {
        *(.bss.boot*)
        *(COMMON)
    }
    __boot_bss_end = .;

    . = ALIGN(16);
    __boot_stack_start = .;
    . = . + 4096;
    __boot_stack_end = .;
}
