SECTIONS
{
    .text ALIGN(16) : {
        *(.text .text.* .ltext .ltext.*)
    }

    .rodata ALIGN(16) : {
        *(.rodata .rodata.* .lrodata .lrodata.*)
    }

    .rkext.meta ALIGN(8) : {
        KEEP(*(.rkext.meta))
    }

    .data ALIGN(16) : {
        *(.data .data.* .ldata .ldata.* .data.rel.ro .data.rel.ro.*)
    }

    .bss ALIGN(16) : {
        *(COMMON)
        *(.bss .bss.* .lbss .lbss.*)
    }

    /DISCARD/ : {
        *(.eh_frame*)
        *(.debug*)
        *(.comment*)
        *(.note*)
        *(.llvmbc*)
        *(.llvmcmd*)
    }
}
