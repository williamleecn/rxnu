#![forbid(unsafe_code)]

use rxnu_mach::ipc_entry_port_policy_darwin25::*;
use rxnu_mach::types::{KERN_INVALID_RIGHT, KERN_UREFS_OVERFLOW};

#[test]
fn mach_port_make_index_gen_roundtrip() {
    let name = mach_port_make(0x0012_34, 0xAB00_0000);
    assert_eq!(name, 0x0012_34AB);
    assert_eq!(mach_port_index(name), 0x0012_34);
    assert_eq!(mach_port_gen(name), 0xAB00_0000);
    assert_eq!(mach_port_index(0), 0);
    assert_eq!(mach_port_gen(0), 0);
}

#[test]
fn ie_bits_masks_and_generation_rollover() {
    assert_eq!(IE_BITS_UREFS_MASK, 0x0000_FFFF);
    assert_eq!(IE_BITS_TYPE_MASK, 0x001F_0000);
    assert_eq!(IE_BITS_EXTYPE_MASK, 0x00E0_0000);
    assert_eq!(IE_BITS_EX_RECEIVE, 0x0020_0000);
    assert_eq!(IE_BITS_PINNED_SEND, 0x0040_0000);
    assert_eq!(IE_BITS_IMMOVABLE_SEND, 0x0080_0000);
    assert_eq!(IE_BITS_RIGHT_MASK, 0x00FF_FFFF);
    assert_eq!(IE_BITS_ROLL_MASK, 0x0300_0000);
    assert_eq!(IE_BITS_GEN_MASK, 0xFC00_0000);
    assert_eq!(IE_BITS_GEN_ONE, 0x0400_0000);
    assert_eq!(IE_BITS_GEN_INIT, IE_BITS_GEN_MASK);

    let b0 = IE_BITS_GEN_MASK | 0x0001_0005;
    let b1 = ie_bits_next_gen(b0);
    assert_eq!(b1, IE_BITS_ROLL_MASK);
    assert_eq!(ie_bits_gen(b1), IE_BITS_ROLL_MASK);

    let b2 = ie_bits_next_gen(b1);
    assert_eq!(b2, IE_BITS_GEN_ONE | IE_BITS_ROLL_MASK);
}

#[test]
fn ie_bits_urefs_inc_dec_and_overflow_checks() {
    let base = 0x0401_0000;
    let one = ie_bits_urefs_inc(base, 1).unwrap();
    assert_eq!(ie_bits_urefs(one), 1);
    assert_eq!(ie_bits_type(one), 0x0001_0000);

    let max = ie_bits_urefs_inc(base, IE_BITS_UREFS_MASK).unwrap();
    assert_eq!(ie_bits_urefs(max), IE_BITS_UREFS_MASK);
    assert_eq!(ie_bits_urefs_inc(max, 1), Err(KERN_UREFS_OVERFLOW));
    assert_eq!(ie_bits_urefs(ie_bits_urefs_inc_saturating(max, 10)), IE_BITS_UREFS_MASK);

    assert_eq!(ie_bits_urefs_dec(base, 1), Err(KERN_INVALID_RIGHT));
    let dec = ie_bits_urefs_dec(max, 5).unwrap();
    assert_eq!(ie_bits_urefs(dec), IE_BITS_UREFS_MASK - 5);
}

#[test]
fn guard_exception_flavors_and_fatality_match_xnu() {
    assert_eq!(MachPortGuardExceptionFlavor::Destroy.code(), 1);
    assert_eq!(MachPortGuardExceptionFlavor::ModRefs.code(), 2);
    assert_eq!(MachPortGuardExceptionFlavor::SetContext.code(), 4);
    assert_eq!(MachPortGuardExceptionFlavor::Unguarded.code(), 8);
    assert_eq!(MachPortGuardExceptionFlavor::IncorrectGuard.code(), 16);
    assert_eq!(MachPortGuardExceptionFlavor::Immovable.code(), 32);
    assert_eq!(MachPortGuardExceptionFlavor::StrictReply.code(), 64);
    assert_eq!(MachPortGuardExceptionFlavor::MsgFiltered.code(), 128);
    assert_eq!(MachPortGuardExceptionFlavor::InvalidRight.code(), 256);
    assert_eq!(MachPortGuardExceptionFlavor::InvalidName.code(), 512);
    assert_eq!(MachPortGuardExceptionFlavor::InvalidValue.code(), 1024);
    assert_eq!(MachPortGuardExceptionFlavor::SendInvalidReply.code(), 1 << 16);
    assert_eq!(MachPortGuardExceptionFlavor::SendInvalidVoucher.code(), 1 << 17);

    assert!(MachPortGuardExceptionFlavor::Destroy.is_fatal());
    assert!(MachPortGuardExceptionFlavor::MsgFiltered.is_fatal());
    assert!(!MachPortGuardExceptionFlavor::InvalidRight.is_fatal());
    assert!(!MachPortGuardExceptionFlavor::None.is_fatal());
}

#[test]
fn ipc_port_guard_state_enforces_strict_and_immovable_rules() {
    let mut g = IpcPortGuardState::unguarded(0x1111);
    assert_eq!(
        g.unguard(0x1234),
        Err((MachPortGuardExceptionFlavor::Unguarded, 0))
    );
    assert_eq!(
        g.guard(0xDEAD_BEEF, 0x80),
        Err((MachPortGuardExceptionFlavor::InvalidValue, 0x80))
    );
    g.guard(0xDEAD_BEEF, MPG_STRICT | MPG_IMMOVABLE_RECEIVE)
        .unwrap();
    assert_eq!(g.context, 0xDEAD_BEEF);

    assert_eq!(
        g.guard(0xCAFE, MPG_NONE),
        Err((MachPortGuardExceptionFlavor::IncorrectGuard, 0xDEAD_BEEF))
    );
    assert_eq!(
        g.set_context(0x2222),
        Err((MachPortGuardExceptionFlavor::SetContext, 0xDEAD_BEEF))
    );
    assert_eq!(
        g.validate_move_receive(),
        Err((MachPortGuardExceptionFlavor::Immovable, 0xDEAD_BEEF))
    );
    assert_eq!(
        g.validate_destroy(None),
        Err((MachPortGuardExceptionFlavor::Destroy, 0xDEAD_BEEF))
    );
    assert_eq!(
        g.validate_destroy(Some(0xBAD)),
        Err((MachPortGuardExceptionFlavor::IncorrectGuard, 0xBAD))
    );
    assert!(g.validate_destroy(Some(0xDEAD_BEEF)).is_ok());

    g.unguard(0xDEAD_BEEF).unwrap();
    assert!(!g.guarded);
    assert!(g.validate_move_receive().is_ok());
    assert!(g.set_context(0x3333).is_ok());
}

#[test]
fn reply_port_and_kobject_send_policy_validators() {
    assert_eq!(IPC_KOBJECT_DESC_MAX, 3);
    assert_eq!(IPC_KOBJECT_RDESC_MAX, 32);
    assert_eq!(IPC_KMSG_MAX_AUX_DATA_SPACE, 1024);
    assert_eq!(IPC_KMSG_MAX_OOL_PORT_COUNT, 16383);

    let default_pol = IpcSpacePolicyFlags::DEFAULT;
    let platform_pol = IpcSpacePolicyFlags(
        IpcSpacePolicyFlags::PLATFORM.0 | IpcSpacePolicyFlags::ENHANCED_V3.0,
    );
    let sim_pol = IpcSpacePolicyFlags(
        IpcSpacePolicyFlags::ENHANCED.0 | IpcSpacePolicyFlags::SIMULATED.0,
    );

    assert!(validate_reply_port_semantics(platform_pol, 21, false).is_ok());
    assert!(validate_reply_port_semantics(platform_pol, 21, true).is_ok());
    assert_eq!(
        validate_reply_port_semantics(default_pol, 18, true),
        Err(MachPortGuardExceptionFlavor::KobjectReplyPortSemantics)
    );
    assert!(validate_reply_port_semantics(default_pol, 18, false).is_ok());
    assert_eq!(
        validate_reply_port_semantics(platform_pol, 18, false),
        Err(MachPortGuardExceptionFlavor::RequireReplyPortSemantics)
    );
    assert!(validate_reply_port_semantics(sim_pol, 18, false).is_ok());

    assert_eq!(
        validate_kobject_send_disposition(true, 17),
        Err(MachPortGuardExceptionFlavor::Immovable)
    );
    assert!(validate_kobject_send_disposition(true, 19).is_ok());
    assert!(validate_kobject_send_disposition(false, 17).is_ok());
}
