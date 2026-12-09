use rxnu_hal::arch::*;

#[test]
fn test_xnu_syscall_decoder() {
    assert_eq!(
        decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_MACH, 47)),
        XnuSyscall::MachTrap(47)
    );
    assert_eq!(
        decode_xnu_syscall(0x0100_0064),
        XnuSyscall::IokitUserClientTrap
    );
    assert_eq!(
        decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_UNIX, 536)),
        XnuSyscall::UnixBsd(536)
    );
    assert_eq!(
        decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_MDEP, 3)),
        XnuSyscall::MachineDep(3)
    );
    assert!(matches!(
        decode_xnu_syscall(0x0000_0010),
        XnuSyscall::Invalid { .. }
    ));
}

#[test]
fn test_fxsave_area_alignment_and_mxcsr_sanitization() {
    assert_eq!(core::mem::align_of::<FxsaveArea>(), 16);
    assert_eq!(core::mem::size_of::<FxsaveArea>(), 512);
    let mut fx = FxsaveArea::new_default();
    assert_eq!(fx.fcw(), DEFAULT_X87_FCW);
    assert_eq!(fx.mxcsr(), DEFAULT_SSE_MXCSR);
    fx.set_xmm_u128(15, 0xCAFE_BABE_1234_5678_90AB_CDEF_0123_4567);
    assert_eq!(
        fx.xmm_u128(15),
        0xCAFE_BABE_1234_5678_90AB_CDEF_0123_4567
    );

    let mut dirty = fx.0;
    // Inject illegal reserved MXCSR upper bits (`0xFFFF_1F80`) that would `#GP(0)` on raw `fxrstor64`
    dirty[24..28].copy_from_slice(&0xFFFF_1F80u32.to_le_bytes());
    let sanitized = FxsaveArea::from_untrusted_bytes(&dirty);
    assert_eq!(sanitized.mxcsr(), 0x0000_1F80);
    assert_eq!(
        sanitized.xmm_u128(15),
        0xCAFE_BABE_1234_5678_90AB_CDEF_0123_4567
    );
}
