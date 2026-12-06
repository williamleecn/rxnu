ENTRY(_write)

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x00000400;
    .text : ALIGN(16) {
        *(.text .text.*)
        *(.rodata .rodata.*)
    } :text

    . = ALIGN(0x1000);
    .data : ALIGN(8) {
        QUAD(0x4C49425359533039);
        *(.data .data.*)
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
