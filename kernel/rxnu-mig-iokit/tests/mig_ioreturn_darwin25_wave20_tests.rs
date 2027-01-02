//! Wave 20 Track 4 (Phase 115): Darwin 25 `IOReturn.h` complete `kIOReturn*`,
//! `sub_iokit_*` subsystem encoding, and core Mach/Voucher/VM/IOKit MIG ID parity tests.

use rxnu_mach::KernReturn;
use rxnu_mig_iokit::consts::*;

#[test]
fn ioreturn_bit_encoding_matches_darwin_layout() {
    assert_eq!(SYS_IOKIT, 0xe000_0000);
    assert_eq!(err_system(0x38), 0xe000_0000);
    assert_eq!(err_get_system(K_IORETURN_ERROR), 0x38);
    assert_eq!(err_get_sub(K_IORETURN_ERROR), 0);
    assert_eq!(err_get_code(K_IORETURN_ERROR), 0x2bc);
    assert_eq!(K_IORETURN_ERROR, -536_870_212);
    assert_eq!(K_IORETURN_ERROR as u32, 0xe000_02bc);
    assert_eq!(K_IORETURN_INVALID as u32, 0xe000_0001);
    assert_eq!(K_IORETURN_SUCCESS, 0);

    let vendor = iokit_vendor_specific_err(0x123);
    assert_eq!(err_get_system(vendor), 0x38);
    assert_eq!(err_get_sub(vendor), 0xffe);
    assert_eq!(err_get_code(vendor), 0x123);
    assert_eq!(vendor, iokit_family_err(SUB_IOKIT_VENDOR_SPECIFIC, 0x123));
}

#[test]
fn sub_iokit_subsystem_constants_match_xnu25() {
    assert_eq!(SUB_IOKIT_COMMON, err_sub(0));
    assert_eq!(SUB_IOKIT_USB, err_sub(1));
    assert_eq!(SUB_IOKIT_FIREWIRE, err_sub(2));
    assert_eq!(SUB_IOKIT_BLOCK_STORAGE, err_sub(4));
    assert_eq!(SUB_IOKIT_GRAPHICS, err_sub(5));
    assert_eq!(SUB_IOKIT_NETWORK, err_sub(6));
    assert_eq!(SUB_IOKIT_BLUETOOTH, err_sub(8));
    assert_eq!(SUB_IOKIT_PMU, err_sub(9));
    assert_eq!(SUB_IOKIT_ACPI, err_sub(10));
    assert_eq!(SUB_IOKIT_SMBUS, err_sub(11));
    assert_eq!(SUB_IOKIT_AHCI, err_sub(12));
    assert_eq!(SUB_IOKIT_POWERMANAGEMENT, err_sub(13));
    assert_eq!(SUB_IOKIT_HIDSYS, err_sub(14));
    assert_eq!(SUB_IOKIT_SCSI, err_sub(16));
    assert_eq!(SUB_IOKIT_USBAUDIO, err_sub(17));
    assert_eq!(SUB_IOKIT_WIRELESSCHARGING, err_sub(18));
    assert_eq!(SUB_IOKIT_NVME, err_sub(28));
    assert_eq!(SUB_IOKIT_THUNDERBOLT, err_sub(29));
    assert_eq!(SUB_IOKIT_GRAPHICS_ACCELERATION, err_sub(30));
    assert_eq!(SUB_IOKIT_KEYSTORE, err_sub(31));
    assert_eq!(SUB_IOKIT_SMC, err_sub(32));
    assert_eq!(SUB_IOKIT_APFS, err_sub(33));
    assert_eq!(SUB_IOKIT_ACPIEC, err_sub(34));
    assert_eq!(SUB_IOKIT_TIMESYNC_AVB, err_sub(35));
    assert_eq!(SUB_IOKIT_PLATFORM, err_sub(0x2a));
    assert_eq!(SUB_IOKIT_AUDIO_VIDEO, err_sub(0x45));
    assert_eq!(SUB_IOKIT_CEC, err_sub(0x46));
    assert_eq!(SUB_IOKIT_ARC, err_sub(0x47));
    assert_eq!(SUB_IOKIT_BASEBAND, err_sub(0x80));
    assert_eq!(SUB_IOKIT_HDA, err_sub(0xfe));
    assert_eq!(SUB_IOKIT_HSIC, err_sub(0x147));
    assert_eq!(SUB_IOKIT_SDIO, err_sub(0x174));
    assert_eq!(SUB_IOKIT_WLAN, err_sub(0x208));
    assert_eq!(SUB_IOKIT_APPLEEMBEDDEDSLEEPWAKEHANDLER, err_sub(0x209));
    assert_eq!(SUB_IOKIT_APPLEPPM, err_sub(0x20a));
    assert_eq!(SUB_IOKIT_VENDOR_SPECIFIC, err_sub(-2));
    assert_eq!(SUB_IOKIT_RESERVED, err_sub(-1));
}

#[test]
fn ioreturn_codes_match_kern_return_io_variants() {
    assert_eq!(K_IORETURN_UNSUPPORTED, KernReturn::IoUnsupported.code());
    assert_eq!(
        K_IORETURN_EXCLUSIVE_ACCESS,
        KernReturn::IoExclusiveAccess.code()
    );
    assert_eq!(K_IORETURN_NOT_OPEN, KernReturn::IoNotOpen.code());
    assert_eq!(K_IORETURN_NOT_READY, KernReturn::IoNotReady.code());
    assert_eq!(K_IORETURN_BAD_ARGUMENT, KernReturn::IoBadArgument.code());
    assert_eq!(K_IORETURN_NOT_PRIVILEGED, KernReturn::IoNotPrivileged.code());
    assert_eq!(K_IORETURN_NOT_FOUND, KernReturn::IoNotFound.code());
    assert_eq!(K_IORETURN_NO_DEVICE, KernReturn::IoNoDevice.code());
}

#[test]
fn ioreturn_complete_range_and_names() {
    let all: &[(i32, u32, &str)] = &[
        (K_IORETURN_SUCCESS, 0, "kIOReturnSuccess"),
        (K_IORETURN_ERROR, 0x2bc, "kIOReturnError"),
        (K_IORETURN_NO_MEMORY, 0x2bd, "kIOReturnNoMemory"),
        (K_IORETURN_NO_RESOURCES, 0x2be, "kIOReturnNoResources"),
        (K_IORETURN_IPC_ERROR, 0x2bf, "kIOReturnIPCError"),
        (K_IORETURN_NO_DEVICE, 0x2c0, "kIOReturnNoDevice"),
        (K_IORETURN_NOT_PRIVILEGED, 0x2c1, "kIOReturnNotPrivileged"),
        (K_IORETURN_BAD_ARGUMENT, 0x2c2, "kIOReturnBadArgument"),
        (K_IORETURN_LOCKED_READ, 0x2c3, "kIOReturnLockedRead"),
        (K_IORETURN_LOCKED_WRITE, 0x2c4, "kIOReturnLockedWrite"),
        (K_IORETURN_EXCLUSIVE_ACCESS, 0x2c5, "kIOReturnExclusiveAccess"),
        (K_IORETURN_BAD_MESSAGE_ID, 0x2c6, "kIOReturnBadMessageID"),
        (K_IORETURN_UNSUPPORTED, 0x2c7, "kIOReturnUnsupported"),
        (K_IORETURN_VM_ERROR, 0x2c8, "kIOReturnVMError"),
        (K_IORETURN_INTERNAL_ERROR, 0x2c9, "kIOReturnInternalError"),
        (K_IORETURN_IO_ERROR, 0x2ca, "kIOReturnIOError"),
        (K_IORETURN_CANNOT_LOCK, 0x2cc, "kIOReturnCannotLock"),
        (K_IORETURN_NOT_OPEN, 0x2cd, "kIOReturnNotOpen"),
        (K_IORETURN_NOT_READABLE, 0x2ce, "kIOReturnNotReadable"),
        (K_IORETURN_NOT_WRITABLE, 0x2cf, "kIOReturnNotWritable"),
        (K_IORETURN_NOT_ALIGNED, 0x2d0, "kIOReturnNotAligned"),
        (K_IORETURN_BAD_MEDIA, 0x2d1, "kIOReturnBadMedia"),
        (K_IORETURN_STILL_OPEN, 0x2d2, "kIOReturnStillOpen"),
        (K_IORETURN_RLD_ERROR, 0x2d3, "kIOReturnRLDError"),
        (K_IORETURN_DMA_ERROR, 0x2d4, "kIOReturnDMAError"),
        (K_IORETURN_BUSY, 0x2d5, "kIOReturnBusy"),
        (K_IORETURN_TIMEOUT, 0x2d6, "kIOReturnTimeout"),
        (K_IORETURN_OFFLINE, 0x2d7, "kIOReturnOffline"),
        (K_IORETURN_NOT_READY, 0x2d8, "kIOReturnNotReady"),
        (K_IORETURN_NOT_ATTACHED, 0x2d9, "kIOReturnNotAttached"),
        (K_IORETURN_NO_CHANNELS, 0x2da, "kIOReturnNoChannels"),
        (K_IORETURN_NO_SPACE, 0x2db, "kIOReturnNoSpace"),
        (K_IORETURN_PORT_EXISTS, 0x2dd, "kIOReturnPortExists"),
        (K_IORETURN_CANNOT_WIRE, 0x2de, "kIOReturnCannotWire"),
        (K_IORETURN_NO_INTERRUPT, 0x2df, "kIOReturnNoInterrupt"),
        (K_IORETURN_NO_FRAMES, 0x2e0, "kIOReturnNoFrames"),
        (K_IORETURN_MESSAGE_TOO_LARGE, 0x2e1, "kIOReturnMessageTooLarge"),
        (K_IORETURN_NOT_PERMITTED, 0x2e2, "kIOReturnNotPermitted"),
        (K_IORETURN_NO_POWER, 0x2e3, "kIOReturnNoPower"),
        (K_IORETURN_NO_MEDIA, 0x2e4, "kIOReturnNoMedia"),
        (K_IORETURN_UNFORMATTED_MEDIA, 0x2e5, "kIOReturnUnformattedMedia"),
        (K_IORETURN_UNSUPPORTED_MODE, 0x2e6, "kIOReturnUnsupportedMode"),
        (K_IORETURN_UNDERRUN, 0x2e7, "kIOReturnUnderrun"),
        (K_IORETURN_OVERRUN, 0x2e8, "kIOReturnOverrun"),
        (K_IORETURN_DEVICE_ERROR, 0x2e9, "kIOReturnDeviceError"),
        (K_IORETURN_NO_COMPLETION, 0x2ea, "kIOReturnNoCompletion"),
        (K_IORETURN_ABORTED, 0x2eb, "kIOReturnAborted"),
        (K_IORETURN_NO_BANDWIDTH, 0x2ec, "kIOReturnNoBandwidth"),
        (K_IORETURN_NOT_RESPONDING, 0x2ed, "kIOReturnNotResponding"),
        (K_IORETURN_ISO_TOO_OLD, 0x2ee, "kIOReturnIsoTooOld"),
        (K_IORETURN_ISO_TOO_NEW, 0x2ef, "kIOReturnIsoTooNew"),
        (K_IORETURN_NOT_FOUND, 0x2f0, "kIOReturnNotFound"),
        (K_IORETURN_INVALID, 0x1, "kIOReturnInvalid"),
    ];
    for &(val, raw_code, name) in all {
        assert_eq!(ioreturn_name(val), name);
        if val != 0 {
            assert_eq!(err_get_system(val), 0x38, "system mismatch for {name}");
            assert_eq!(err_get_sub(val), 0, "sub mismatch for {name}");
            assert_eq!(err_get_code(val), raw_code, "code mismatch for {name}");
        }
    }
    assert_eq!(ioreturn_name(iokit_common_err(0x2cb)), "kIOReturnUnknown");
    assert_eq!(ioreturn_name(iokit_common_err(0x2dc)), "kIOReturnUnknown");
}

#[test]
fn mach_and_voucher_mig_ids_match_xnu25_defs() {
    assert_eq!(MIG_HOST_GET_BOOT_INFO, 400);
    assert_eq!(MIG_HOST_REBOOT, 401);
    assert_eq!(MIG_HOST_CREATE_MACH_VOUCHER, 222);
    assert_eq!(MIG_HOST_EXTRACT_ATTR_RECIPE_TRAP, 72);
    assert_eq!(MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT, 5400);
    assert_eq!(MIG_MACH_VOUCHER_EXTRACT_ATTR_RECIPE, 5401);
    assert_eq!(MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES, 5402);
    assert_eq!(MIG_MACH_VOUCHER_ATTR_COMMAND, 5403);
    assert_eq!(MIG_MACH_VOUCHER_DEBUG_INFO, 5404);

    assert_eq!(MIG_MACH_PORT_NAMES, 3200);
    assert_eq!(MIG_MACH_PORT_RENAME, 3202);
    assert_eq!(MIG_MACH_PORT_ALLOCATE_NAME, 3203);
    assert_eq!(MIG_MACH_PORT_INSERT_RIGHT, 3214);
    assert_eq!(MIG_MACH_PORT_EXTRACT_RIGHT, 3215);
    assert_eq!(MIG_MACH_PORT_INSERT_MEMBER, 3222);
    assert_eq!(MIG_MACH_PORT_EXTRACT_MEMBER, 3223);
    assert_eq!(MIG_MACH_PORT_CONSTRUCT, 3229);
    assert_eq!(MIG_MACH_PORT_DESTRUCT, 3230);
    assert_eq!(MIG_MACH_PORT_GUARD, 3231);
    assert_eq!(MIG_MACH_PORT_UNGUARD, 3232);

    assert_eq!(MIG_TASK_TERMINATE, 3401);
    assert_eq!(MIG_TASK_SUSPEND, 3407);
    assert_eq!(MIG_TASK_RESUME, 3408);
    assert_eq!(MIG_TASK_SET_EXCEPTION_PORTS, 3413);
    assert_eq!(MIG_TASK_GET_EXCEPTION_PORTS, 3414);
    assert_eq!(MIG_TASK_SWAP_EXCEPTION_PORTS, 3415);
    assert_eq!(MIG_TASK_INSPECT, 3452);

    assert_eq!(MIG_MACH_VM_INHERIT, 4803);
    assert_eq!(MIG_MACH_VM_READ, 4804);
    assert_eq!(MIG_MACH_VM_READ_LIST, 4805);
    assert_eq!(MIG_MACH_VM_WRITE, 4806);
    assert_eq!(MIG_MACH_VM_COPY, 4807);
    assert_eq!(MIG_MACH_VM_READ_OVERWRITE, 4808);
    assert_eq!(MIG_MACH_VM_MSYNC, 4809);
    assert_eq!(MIG_MACH_VM_BEHAVIOR_SET, 4810);
    assert_eq!(MIG_MACH_VM_MAP, 4811);
    assert_eq!(MIG_MACH_VM_MACHINE_ATTRIBUTE, 4812);
    assert_eq!(MIG_MACH_VM_REMAP, 4813);
    assert_eq!(MIG_MACH_VM_PAGE_QUERY, 4814);
    assert_eq!(MIG_MACH_VM_REGION_RECURSE, 4815);
    assert_eq!(MIG_MACH_VM_REGION, 4816);
    assert_eq!(MIG_MACH_MAKE_MEMORY_ENTRY, 4817);
    assert_eq!(MIG_MACH_VM_PURGABLE_CONTROL, 4818);
    assert_eq!(MIG_MACH_VM_PAGE_INFO, 4819);
    assert_eq!(MIG_MACH_VM_PAGE_RANGE_QUERY, 4820);
    assert_eq!(MIG_MACH_VM_REMAP_NEW, 4821);
    assert_eq!(MIG_MACH_VM_REALLOCATE, 4829);
    assert_eq!(MIG_MACH_VM_WIRE_EXTERNAL, 416);
}

#[test]
fn mig_subsystem_name_maps_all_core_ranges() {
    assert_eq!(mig_subsystem_name(MIG_HOST_INFO), "mach_host");
    assert_eq!(mig_subsystem_name(MIG_HOST_CREATE_MACH_VOUCHER), "mach_host");
    assert_eq!(mig_subsystem_name(MIG_HOST_GET_BOOT_INFO), "host_priv");
    assert_eq!(mig_subsystem_name(MIG_MACH_VM_WIRE_EXTERNAL), "host_priv");
    assert_eq!(mig_subsystem_name(MIG_CLOCK_GET_TIME), "clock");
    assert_eq!(mig_subsystem_name(MIG_IOKIT_CONNECT_METHOD), "iokit");
    assert_eq!(mig_subsystem_name(MIG_MACH_PORT_NAMES), "mach_port");
    assert_eq!(mig_subsystem_name(MIG_TASK_TERMINATE), "task");
    assert_eq!(mig_subsystem_name(MIG_THREAD_TERMINATE), "thread_act");
    assert_eq!(mig_subsystem_name(MIG_VM_REGION), "vm_map");
    assert_eq!(mig_subsystem_name(MIG_PROCESSOR_SET_STATISTICS), "processor_set");
    assert_eq!(mig_subsystem_name(MIG_MACH_VM_ALLOCATE), "mach_vm");
    assert_eq!(mig_subsystem_name(MIG_MACH_VOUCHER_EXTRACT_ATTR_RECIPE), "mach_voucher");
    assert_eq!(mig_subsystem_name(MIG_DIRHELPER_CREATE_USER_LOCAL), "dirhelper");
    assert_eq!(mig_subsystem_name(99999), "unknown");
}
