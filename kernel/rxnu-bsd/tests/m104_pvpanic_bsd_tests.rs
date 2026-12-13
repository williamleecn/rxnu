//! Stage M104 (`v19.4.0`) — Host Integration Tests for BSD `/dev/pvpanic0` (`PvPanicSubsystem`),
//! PCI `1b36:0011` Presence Attach (`vtd_domain = 21`, `host_caps = 0x03`), Non-Halting
//! `arm_crash_loaded` (`0x02`), 16-Slot `stage_crumb` Circular Ring Wraparound & `latest_crumb`
//! Inspection, Character `ioctl` / `#185 sys_panic_with_data`, and `sysctl [1, 185]` Summary.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::pvpanic::{
    decode_telemetry_words, mask_nonfatal_pvpanic_bits, pack_pvpanic_status_word, PanicCrumbWire,
    PvPanicSubsystem, DEV_PVPANIC0_PATH, KERN_PVPANIC_SUMMARY_OID, PANIC_CRUMB_RING_CAPACITY,
    PVPANIC_CRUMB_MSG_MAX_LEN, PVPANIC_CRUMB_WIRE_LEN, PVPANIC_DIAG_NONFATAL_FLAG,
    PVPANIC_DMA_IOVA_BASE, PVPANIC_EVENT_CRASH_LOADED, PVPANIC_EVENT_PANICKED,
    PVPANIC_IOC_ARM_CRASH_LOADED, PVPANIC_IOC_GET_CAPS, PVPANIC_IOC_GET_TELEMETRY,
    PVPANIC_IOC_STAGE_PANIC_CRUMB, PVPANIC_KNOWN_EVENTS_MASK, PVPANIC_PCI_DEVICE_ID,
    PVPANIC_PCI_VENDOR_ID, PVPANIC_TELEMETRY_WIRE_LEN, PVPANIC_VTD_DOMAIN_ID, SYS_PANIC_WITH_DATA,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

#[test]
fn test_m104_pvpanic_pci_presence_attach_and_arm_crash_loaded() {
    assert_eq!(DEV_PVPANIC0_PATH, "/dev/pvpanic0");
    assert_eq!((PVPANIC_PCI_VENDOR_ID, PVPANIC_PCI_DEVICE_ID), (0x1b36, 0x0011));
    assert_eq!((PVPANIC_VTD_DOMAIN_ID, PVPANIC_DMA_IOVA_BASE), (21, 0x3E00_0000));
    assert_eq!((SYS_PANIC_WITH_DATA, KERN_PVPANIC_SUMMARY_OID), (185, 185));
    assert_eq!(
        (PVPANIC_EVENT_PANICKED, PVPANIC_EVENT_CRASH_LOADED, PVPANIC_KNOWN_EVENTS_MASK),
        (0x01, 0x02, 0x03)
    );

    let sub = PvPanicSubsystem::new();
    assert_eq!((sub.telemetry_sequence(), sub.telemetry_snapshot().vtd_domain), (0, 21));
    assert_eq!(sub.poll_readiness(), (PVPANIC_TELEMETRY_WIRE_LEN, true));

    // Attach PCIe `1b36:0011` (`host_caps = 0x03`, `vtd_domain = 0 -> 21` fallback, then `21`).
    sub.attach_pci_presence(true, 0x03, 0);
    let snap0 = sub.telemetry_snapshot();
    assert!(snap0.hw_pci);
    assert_eq!((snap0.vtd_domain, snap0.host_caps, snap0.crash_loaded), (21, 0x03, 0));

    sub.attach_pci_presence(true, 0x03, PVPANIC_VTD_DOMAIN_ID);
    let written = sub.arm_crash_loaded();
    assert_eq!(written, PVPANIC_EVENT_CRASH_LOADED);
    assert_eq!(written & PVPANIC_EVENT_PANICKED, 0);
    assert_eq!(sub.telemetry_snapshot().crash_loaded, 1);

    let panic_only = PvPanicSubsystem::new();
    panic_only.attach_pci_presence(true, PVPANIC_EVENT_PANICKED, 21);
    assert_eq!((panic_only.arm_crash_loaded(), panic_only.telemetry_snapshot().crash_loaded), (0, 0));

    for raw in 0u8..=u8::MAX {
        assert_eq!(mask_nonfatal_pvpanic_bits(raw) & PVPANIC_EVENT_PANICKED, 0);
    }
}

#[test]
fn test_m104_stage_crumb_16_slot_ring_wraparound_and_latest_crumb() {
    assert_eq!((PANIC_CRUMB_RING_CAPACITY, PVPANIC_CRUMB_MSG_MAX_LEN), (16, 40));

    let sub = PvPanicSubsystem::new();
    assert_eq!(sub.ring_len(), 0);
    assert!(sub.latest_crumb().is_none());
    assert!(sub.crumbs_snapshot().is_empty());

    // Stage 20 crumbs (`seq = 1..=20`) to wrap the 16-entry circular buffer by 4 slots.
    for idx in 1..=20u32 {
        let mut uuid = [0u8; 16];
        uuid[0..4].copy_from_slice(&idx.to_le_bytes());
        let msg = format!("m104-crumb-{:02}-nonfatal", idx);
        let retained = sub.stage_crumb(1000 + idx, uuid, PVPANIC_DIAG_NONFATAL_FLAG, msg.as_bytes());
        assert_eq!(retained, (idx as usize).min(PANIC_CRUMB_RING_CAPACITY));
    }

    assert_eq!((sub.ring_len(), sub.telemetry_snapshot().staged_crumbs), (16, 20));
    let latest = sub.latest_crumb().expect("latest crumb must exist");
    assert_eq!((latest.seq, latest.pid, latest.flags), (20, 1020, PVPANIC_DIAG_NONFATAL_FLAG));
    assert_eq!(latest.message_lossy(), "m104-crumb-20-nonfatal");

    let ring = sub.crumbs_snapshot();
    assert_eq!(ring.len(), 16);
    for (offset, rec) in ring.iter().enumerate() {
        let expected_seq = (5 + offset) as u64;
        assert_eq!((rec.seq, rec.pid), (expected_seq, 1000 + (expected_seq as u32)));
    }

    let long_msg = b"0123456789abcdef0123456789abcdef01234567_EXTRA_TAIL";
    sub.stage_crumb(2099, [0xAA; 16], 0, long_msg);
    let clamped = sub.latest_crumb().unwrap();
    assert_eq!((clamped.msg_len, clamped.message_bytes()), (40, &long_msg[..40]));
}

#[test]
fn test_m104_panic_crumb_wire_char_rw_and_dev_pvpanic0_ioctls() {
    assert_eq!(
        (PVPANIC_IOC_GET_CAPS, PVPANIC_IOC_ARM_CRASH_LOADED, PVPANIC_IOC_STAGE_PANIC_CRUMB, PVPANIC_IOC_GET_TELEMETRY),
        (0x4004_5001, 0x2000_5002, 0x8040_5003, 0x4020_5004)
    );
    assert_eq!(PanicCrumbWire::SIZE, PVPANIC_CRUMB_WIRE_LEN);

    let sub = PvPanicSubsystem::new();
    sub.attach_pci_presence(true, 0x03, 21);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(10410, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4800_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.handle_ioctl(&proc, PVPANIC_IOC_GET_CAPS, 0), Err(Errno::Efault));
    assert_eq!(sub.handle_ioctl(&proc, 0xDEAD_BEEF, va), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_pvpanic0(PVPANIC_IOC_GET_CAPS, va, &proc), Ok(0));
    let caps = u32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(va, 4).unwrap().try_into().unwrap(),
    );
    assert_eq!(caps, 0x03);
    assert_eq!(sub.handle_ioctl(&proc, PVPANIC_IOC_ARM_CRASH_LOADED, 0), Ok(0));

    let wire = PanicCrumbWire::from_parts([0x42; 16], PVPANIC_DIAG_NONFATAL_FLAG, b"ioctl-crumb");
    proc.task.vm.lock().write_user_bytes(va + 0x40, &wire.encode()).unwrap();
    assert_eq!(sub.handle_ioctl(&proc, PVPANIC_IOC_STAGE_PANIC_CRUMB, va + 0x40), Ok(0));
    assert_eq!(sub.latest_crumb().unwrap().message_bytes(), b"ioctl-crumb");

    assert_eq!(sub.write_bytes(&[0u8; 12]), Err(Errno::Einval));
    assert_eq!(sub.write_bytes(&wire.encode()), Ok(64));

    assert_eq!(sub.handle_ioctl(&proc, PVPANIC_IOC_GET_TELEMETRY, va + 0x100), Ok(0));
    let tel_raw = proc.task.vm.lock().read_user_bytes(va + 0x100, PVPANIC_TELEMETRY_WIRE_LEN).unwrap();
    assert_eq!(decode_telemetry_words(&tel_raw), Some([pack_pvpanic_status_word(true, 0x03, 21), 1, 2, 0]));

    let mut read_buf = [0u8; PVPANIC_TELEMETRY_WIRE_LEN];
    assert_eq!(sub.read_bytes(&mut read_buf), Ok(PVPANIC_TELEMETRY_WIRE_LEN));
    assert_eq!(read_buf.as_slice(), tel_raw.as_slice());
}

#[test]
fn test_m104_sys_panic_with_data_root_gate_and_nonfatal_crumb_capture() {
    let sub = PvPanicSubsystem::new();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(10420, 501, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(10421, 0, Arc::clone(&vfs), false);

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4900_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(va, &[0x7E; 16]).unwrap();
        vm.write_user_bytes(va + 0x40, b"BLOB").unwrap();
        vm.write_user_bytes(va + 0x80, b"kernel-watchdog-check\0").unwrap();
    }

    assert_eq!(
        sub.handle_sys_panic_with_data(&user_proc, &bsd_frame(SYS_PANIC_WITH_DATA, va, 0, 0, 0, 0)),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.handle_sys_panic_with_data(&root_proc, &bsd_frame(SYS_PANIC_WITH_DATA, 0, 0, 0, 0, 0)),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.handle_sys_panic_with_data(
            &root_proc,
            &bsd_frame(SYS_PANIC_WITH_DATA, va, va + 0x40, 4, PVPANIC_DIAG_NONFATAL_FLAG as u64, va + 0x80),
        ),
        Ok(0)
    );
    let crumb = sub.latest_crumb().unwrap();
    assert_eq!((crumb.pid, crumb.uuid), (10421, [0x7E; 16]));
    assert_eq!(crumb.message_lossy(), "kernel-watchdog-check");
    assert_eq!(sub.telemetry_snapshot().panic_data_calls, 1);
}

#[test]
fn test_m104_pvpanic_format_summary_sysctl_output() {
    let sub = PvPanicSubsystem::new();
    sub.attach_pci_presence(true, 0x03, 21);
    assert_eq!(sub.arm_crash_loaded(), PVPANIC_EVENT_CRASH_LOADED);
    assert_eq!(sub.stage_crumb(10430, [0x11; 16], PVPANIC_DIAG_NONFATAL_FLAG, b"summary-crumb"), 1);

    let summary = sub.format_summary();
    assert_eq!(summary, sub.telemetry_summary());
    for needle in [
        "hw_pci=1",
        "vtd_domain=21",
        "host_caps=0x3",
        "crash_loaded=1",
        "staged_crumbs=1",
        "panic_data_calls=0",
        "seqlock_seq=6",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }
}
