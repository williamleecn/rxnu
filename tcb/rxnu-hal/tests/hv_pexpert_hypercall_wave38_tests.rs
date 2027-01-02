#![forbid(unsafe_code)]

use rxnu_hal::hv_pexpert_hypercall_darwin25::*;
use rxnu_hal::HalError;

#[test]
fn hv_trap_router_and_callback_slots() {
    assert_eq!(HV_TASK_TRAP, 0);
    assert_eq!(HV_THREAD_TRAP, 1);
    assert_eq!(HV_CALLBACKS_RESUME_DEFINED, 1);
    assert_eq!(HV_CALLBACK_SLOT_COUNT, 8);

    let mut router = HvTrapRouter::new();
    router.set_traps(HvTrapType::Task, 4);
    router.set_traps(HvTrapType::Thread, 2);
    assert_eq!(router.validate_trap(HvTrapType::Task, 3), Ok(()));
    assert_eq!(router.validate_trap(HvTrapType::Task, 4), Err(HalError::OutOfBounds));
    assert_eq!(router.validate_trap(HvTrapType::Thread, 1), Ok(()));
    assert_eq!(router.validate_trap(HvTrapType::Thread, 2), Err(HalError::OutOfBounds));

    router.register_callback(HvCallbackSlot::Dispatch);
    router.register_callback(HvCallbackSlot::Resume);
    assert!(router.has_callback(HvCallbackSlot::Dispatch));
    assert!(router.has_callback(HvCallbackSlot::Resume));
    assert!(!router.has_callback(HvCallbackSlot::Preempt));
}

#[test]
fn hv_ion_message_wire_roundtrip() {
    let msg = HvIonMessage::new(0x103, 0x55AA, 0xFED0_0040, 4, 0xCAFE_BABE);
    let bytes = msg.to_le_bytes();
    assert_eq!(bytes.len(), HV_ION_MESSAGE_BYTES);
    assert_eq!(HvIonMessage::from_le_bytes(&bytes), Ok(msg));
    assert_eq!(HvIonMessage::from_le_bytes(&bytes[..10]), Err(HalError::OutOfBounds));
}

#[test]
fn hv_ion_grp_mmio_pio_matching_and_coalescing() {
    let mut grp = HvIonGroup::new();
    let e_exact = HvIonEntry {
        addr: 0x3F8,
        size: 1,
        value: 0x41,
        port_name: 10,
        flags: K_HV_ION_NONE,
    };
    let e_range = HvIonEntry {
        addr: 0xFEC0_0000,
        size: 0x1000,
        value: 0,
        port_name: 20,
        flags: K_HV_ION_ANY_SIZE | K_HV_ION_ANY_VALUE,
    };
    let e_dup_port = HvIonEntry {
        addr: 0xFEC0_0010,
        size: 4,
        value: 0,
        port_name: 20,
        flags: K_HV_ION_ANY_VALUE,
    };
    assert_eq!(grp.add(e_exact), Ok(()));
    assert_eq!(grp.add(e_exact), Ok(())); // deduplicated
    assert_eq!(grp.len(), 1);
    assert_eq!(grp.add(e_range), Ok(()));
    assert_eq!(grp.add(e_dup_port), Ok(()));

    // Exact PIO match vs mismatch
    assert_eq!(grp.fire(0x3F8, 1, 0x41).len(), 1);
    assert!(grp.fire(0x3F8, 1, 0x42).is_empty());

    // Both e_range and e_dup_port match port 20 -> coalesced into 1 message
    let fired = grp.fire(0xFEC0_0010, 4, 0x99);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].msgh_remote_port, 20);
    assert_eq!(fired[0].value, 0x99);

    assert!(grp.remove(&e_exact));
    assert!(!grp.remove(&e_exact));
}

#[test]
fn hv_ion_grp_validation_errors() {
    let mut grp = HvIonGroup::new();
    let bad_flag = HvIonEntry { addr: 0x80, size: 1, value: 0, port_name: 1, flags: 1 << 31 };
    let zero_sz = HvIonEntry { addr: 0x80, size: 0, value: 0, port_name: 1, flags: K_HV_ION_NONE };
    let overflow = HvIonEntry { addr: u64::MAX, size: 4, value: 0, port_name: 1, flags: K_HV_ION_NONE };
    assert_eq!(grp.add(bad_flag), Err(HalError::InvalidArgument));
    assert_eq!(grp.add(zero_sz), Err(HalError::InvalidArgument));
    assert_eq!(grp.add(overflow), Err(HalError::OutOfBounds));
}

#[test]
fn hvg_hypercall_register_abi_dispatch() {
    let args = HvgHcallArgs { args: [HVG_HCALL_DUMP_OPTION_REG as u64, 0, 0, 0, 0, 0] };
    let uuid = [11, 22, 33, 44, 55];

    let (ret, out) = hvg_dispatch(HvgHcallCode::TriggerDump as u32, &args, 0, uuid);
    assert_eq!(ret, HvgHcallReturn::Success);
    assert_eq!(out.regs[0], 0);

    let bad_args = HvgHcallArgs { args: [99, 0, 0, 0, 0, 0] };
    assert_eq!(
        hvg_dispatch(HvgHcallCode::TriggerDump as u32, &bad_args, 0, uuid).0,
        HvgHcallReturn::InvalidParameter
    );

    let (ret, out) = hvg_dispatch(HvgHcallCode::GetMabsOffset as u32, &args, 0x1234_5678, uuid);
    assert_eq!(ret, HvgHcallReturn::Success);
    assert_eq!(out.regs[1], 0x1234_5678);

    let (ret, out) = hvg_dispatch(HvgHcallCode::GetBootSessionUuid as u32, &args, 0, uuid);
    assert_eq!(ret, HvgHcallReturn::Success);
    assert_eq!(&out.regs[1..6], &uuid);

    assert_eq!(hvg_dispatch(99, &args, 0, uuid).0, HvgHcallReturn::InvalidCode);
}

#[test]
fn pe_video_layout_and_apple_boot_constants() {
    assert_eq!(core::mem::size_of::<BootProgressElementWire>(), 32);
    assert_eq!(K_APPLE_BOOT_WIDTH, 128);
    assert_eq!(K_APPLE_BOOT_HEIGHT, 128);
    assert_eq!(K_APPLE_BOOT_FRAMES, 1);
    assert_eq!(DEFAULT_NOROOT_WIDTH, 128);
    assert_eq!(DEFAULT_NOROOT_HEIGHT, 128);
    assert_eq!(DEFAULT_NOROOT_YOFFSET, -1);

    let mut vid = PeVideo::default();
    vid.v_row_bytes = 4096;
    vid.v_height = 768;
    vid.v_scale = K_PE_SCALE_FACTOR_2X;
    assert_eq!(vid.effective_length(), 4096 * 768);
    vid.v_length = 0x0040_0000;
    assert_eq!(vid.effective_length(), 0x0040_0000);
}

#[test]
fn pe_console_mode_and_screen_transitions() {
    let mut base = PeVideo::default();
    base.v_base_addr = 0xE000_0000;
    let mut con = PeConsoleState::new(base);

    assert_eq!(con.apply_op(K_PE_GRAPHICS_MODE, None), Ok(()));
    assert_eq!(con.video.v_display, K_PE_GRAPHICS_MODE as u64);

    let mut relocated = base;
    relocated.v_base_addr = 0xF000_0000;
    relocated.v_offset = 0x1000;
    assert_eq!(con.apply_op(K_PE_BASE_ADDRESS_CHANGE, Some(&relocated)), Ok(()));
    assert_eq!(con.video.v_base_addr, 0xF000_0000);
    assert_eq!(con.apply_op(K_PE_BASE_ADDRESS_CHANGE, None), Err(HalError::InvalidArgument));

    assert_eq!(con.apply_op(K_PE_REFRESH_BOOT_GRAPHICS, None), Ok(()));
    assert_eq!(con.refresh_count, 1);

    assert_eq!(con.apply_op(K_PE_RELEASE_SCREEN, None), Ok(()));
    assert_eq!(con.apply_op(K_PE_REFRESH_BOOT_GRAPHICS, None), Err(HalError::Revoked));
    assert_eq!(con.apply_op(K_PE_DISABLE_SCREEN, None), Ok(()));
    assert!(!con.enabled);
    assert_eq!(con.apply_op(K_PE_ENABLE_SCREEN, None), Ok(()));
    assert!(con.enabled);
    assert_eq!(con.apply_op(K_PE_TEXT_MODE, None), Ok(()));
    assert_eq!(con.video.v_display, K_PE_TEXT_MODE as u64);
}
