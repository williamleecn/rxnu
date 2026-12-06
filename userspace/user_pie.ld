ENTRY(main)

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x0000000100000400;
    .text : ALIGN(16) {
        *(.text .text.*)
        KEEP(*(.rodata.keep))
        *(.rodata .rodata.*)
    } :text

    . = ALIGN(0x1000);
    .data : ALIGN(8) {
        KEEP(*(.data.imp))
        KEEP(*(.data.rebase))
        QUAD(0x52584E5550494539);
        *(.data .data.*)
        *(.got .got.*)
    } :data

    .bss : ALIGN(8) {
        *(.bss .bss.* COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
    }
}
