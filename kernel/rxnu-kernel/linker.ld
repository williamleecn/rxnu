OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

/* Exact XNU VM_MIN_KERNEL_LOADED_ADDRESS + 2 MiB (0xFFFFFF8000200000) */
KERNEL_VMA = 0xFFFFFF8000200000;

PHDRS
{
    text    PT_LOAD FLAGS(5); /* R-X */
    rodata  PT_LOAD FLAGS(4); /* R-- */
    data    PT_LOAD FLAGS(6); /* RW- */
}

SECTIONS
{
    . = KERNEL_VMA;

    .text ALIGN(4K) : {
        *(.text._start .ltext._start)
        *(.text .text.* .ltext .ltext.*)
    } :text

    .rodata ALIGN(4K) : {
        *(.rodata .rodata.* .lrodata .lrodata.*)
    } :rodata

    .data ALIGN(4K) : {
        *(.data .data.* .ldata .ldata.*)
        *(.got .got.*)
    } :data

    .bss ALIGN(4K) : {
        *(COMMON)
        *(.bss .bss.* .lbss .lbss.*)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
    }
}
