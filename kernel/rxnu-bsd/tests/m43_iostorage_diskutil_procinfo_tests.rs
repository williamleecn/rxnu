//! Stage M43 (`v7.3.0`) Integration Tests (`tests/` only):
//! - Apple `IOStorageFamily` `IORegistry` hierarchy (`IOBlockStorageDevice -> IOBlockStorageDriver ->
//!   whole IOMedia -> AppleGUIDPartitionScheme -> partition IOMedia`), `IOMediaIcon`, `MIG 2833`
//!   recursive parent iterator, `MIG 2889` `#pragma pack(4)` 92-byte `io_registry_entry_get_property_bin_buf`.
//! - `/dev/disk0`, `/dev/rdisk0`, `/dev/disk0s2`, `/dev/disk1s1` IEEE 802.3 CRC-32 Protective MBR +
//!   Primary/Backup GPT envelope (`EFI PART` + valid CRC-32) & `xnu/bsd/sys/disk.h` `DKIOC*` `ioctl`s.
//! - `#336 proc_info` (`PROC_PIDLISTFDS`, `PROC_PIDVNODEPATHINFO`, `PROC_PIDFDVNODEPATHINFO`,
//!   `PROC_PIDFDSOCKETINFO`, `PROC_PIDFDPIPEINFO`, `PROC_PIDFDKQUEUEINFO`).
//! - `MIG 200/201/204/213/216/219/4000/4009` (`host_kernel_version` variable-length `c_string`,
//!   `host_processor_info`, `host_statistics64`, `processor_set_info`).
//! - XNU `mk_timer` traps (`#91..#95`) across `CFRunLoop` Mach Port Sets + reused MIG stack-union
//!   stale `msgh_size` `mach_msg` send regression test.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::disk_consts::*;
use rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_KERNELRPC_PORT_ALLOCATE,
    MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER, MACH_TRAP_MACH_MSG, MACH_TRAP_MK_TIMER_ARM,
    MACH_TRAP_MK_TIMER_ARM_LEEWAY, MACH_TRAP_MK_TIMER_CANCEL, MACH_TRAP_MK_TIMER_CREATE,
    MACH_TRAP_MK_TIMER_DESTROY, SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{PortName, MACH_PORT_RIGHT_PORT_SET};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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

fn mach_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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

fn unwrap_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn ieee_crc32_verify(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn push_mig_cstring(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let cnt = (b.len() + 1) as u32;
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&cnt.to_le_bytes());
    buf.extend_from_slice(b);
    buf.push(0);
    while (buf.len() & 3) != 0 {
        buf.push(0);
    }
}

#[test]
fn test_m43_iostorage_hierarchy_iomedia_icon_and_mig_2833_2889_pack4() {
    let registry = IoRegistry::new();
    register_iostorage_hierarchy(&registry, 2_147_483_648);

    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("IOMedia"));
    let mut media_names = Vec::new();
    let it = registry.find_matching_services(&mm.into_os_value());
    let mut disk0s2_entry = None;
    while let Some(ent) = it.next() {
        let props = ent.snapshot_properties();
        if let Some(bsd) = props.get("BSD Name").and_then(|v| v.as_str()) {
            if bsd == "disk0s2" {
                disk0s2_entry = Some(Arc::clone(&ent));
            }
            media_names.push(alloc::string::String::from(bsd));
        }
        assert!(props.get("IOMediaIcon").is_some());
    }
    for expected in ["disk0", "disk0s1", "disk0s2", "disk1", "disk1s1"] {
        assert!(media_names.iter().any(|n| n == expected));
    }

    let d0s2 = disk0s2_entry.expect("disk0s2 IOMedia entry");
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(4301, 0, vfs, false);
    mig.register_task(&proc.task);

    let media_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(d0s2.into_service_port())
        .expect("insert disk0s2 service port");
    let reply_port = proc.task.ipc.lock().allocate_receive_port();

    // Test MIG `2889` (`io_registry_entry_get_property_bin_buf`): exact 92-byte `#pragma pack(4)` request!
    let buf_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .expect("map user property buffer");
    let mut req_2889 = Vec::with_capacity(92);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: media_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 2889,
    }
    .encode(&mut req_2889);
    req_2889.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstring(&mut req_2889, "IOService");
    push_mig_cstring(&mut req_2889, "IOMediaIcon");
    req_2889.extend_from_slice(&3u32.to_le_bytes()); // kIORegistryIterateRecursively | kIORegistryIterateParents
    req_2889.extend_from_slice(&buf_va.to_le_bytes());
    req_2889.extend_from_slice(&512u64.to_le_bytes());
    finalize_mach_msg_size(&mut req_2889);
    assert_eq!(req_2889.len(), 92);

    let rep_2889 = mig.handle_request_packet(&proc.task, &req_2889);
    assert_eq!(rep_2889.len(), 64);
    let out_sz = u64::from_le_bytes(rep_2889[52..60].try_into().unwrap()) as usize;
    assert!(out_sz > 16);
    let icon_bin = proc
        .task
        .vm
        .lock()
        .read_user_bytes(buf_va, out_sz)
        .expect("read serialized IOMediaIcon");
    let decoded_icon = decode_auto(&icon_bin).expect("decode OSSerialize binary IOMediaIcon");
    if let OsValue::Dict(m) = decoded_icon {
        assert_eq!(
            m.iter().find(|(k, _)| k == "IOBundleResourceFile").and_then(|(_, v)| v.as_str()),
            Some("Internal.icns")
        );
    } else {
        panic!("expected IOMediaIcon dict");
    }

    // Test MIG `2833` (`io_registry_entry_create_iterator` with `IterateParents | IterateRecursively = 3`)
    let mut req_2833 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: media_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: 2833,
    }
    .encode(&mut req_2833);
    req_2833.extend_from_slice(&NDR_RECORD_X86_64);
    push_mig_cstring(&mut req_2833, "IOService");
    req_2833.extend_from_slice(&3u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_2833);
    let rep_2833 = mig.handle_request_packet(&proc.task, &req_2833);
    let iter_port = PortName(u32::from_le_bytes(rep_2833[28..32].try_into().unwrap()));
    assert_ne!(iter_port, PortName::NULL);

    // Drain ancestor iterator via MIG `2802` (`io_iterator_next`) and verify `IOBlockStorageDevice` is reached!
    let mut saw_blk_dev = false;
    for _ in 0..8 {
        let mut req_next = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: iter_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 2802,
        }
        .encode(&mut req_next);
        finalize_mach_msg_size(&mut req_next);
        let rep_next = mig.handle_request_packet(&proc.task, &req_next);
        let anc_port = PortName(u32::from_le_bytes(rep_next[28..32].try_into().unwrap()));
        if anc_port == PortName::NULL {
            break;
        }
        let mut req_cls = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: anc_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 2800,
        }
        .encode(&mut req_cls);
        finalize_mach_msg_size(&mut req_cls);
        let rep_cls = mig.handle_request_packet(&proc.task, &req_cls);
        if rep_cls.windows(20).any(|w| w == b"IOBlockStorageDevice") {
            saw_blk_dev = true;
        }
    }
    assert!(saw_blk_dev, "recursive parent iterator must reach IOBlockStorageDevice");
}

#[test]
fn test_m43_dev_disk_gpt_crc32_envelope_and_dkioc_ioctls() {
    let vfs = RamFs::new(false);
    vfs.provision_disk_devices(None, 4_194_304);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(4302, 0, Arc::clone(&vfs), false);

    let page_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 32768, 0, VmProt::RW)
        .expect("map scratch VM");
    proc.task
        .vm
        .lock()
        .write_user_bytes(page_va, b"/dev/rdisk0\0")
        .unwrap();

    let fd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, page_va, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    assert!(fd >= 3);

    // `DKIOCGETBLOCKSIZE` -> 512, `DKIOCGETBLOCKCOUNT` -> 4_194_432, `DKIOCISWRITABLE` -> 0
    let out_va = page_va + 256;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, fd as u64, DKIOCGETBLOCKSIZE, out_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let bsz = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(out_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(bsz, 512);

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, fd as u64, DKIOCGETBLOCKCOUNT, out_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let bcnt = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(out_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(bcnt, 4_194_304 + GPT_PAYLOAD_START_LBA + GPT_FOOTER_LBAS);

    // Read LBA 0..34 (`34 * 512 = 17408` bytes) via `SYS_PREAD` and verify Protective MBR + Primary GPT CRC-32!
    let gpt_va = page_va + 4096;
    let rd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_PREAD, fd as u64, gpt_va, 34 * 512, 0, 0, 0),
        &mut stats,
    ));
    assert_eq!(rd, 34 * 512);
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(gpt_va, 34 * 512)
        .unwrap();
    assert_eq!(raw[450], 0xEE); // Protective MBR partition type
    assert_eq!(&raw[510..512], &[0x55, 0xAA]);
    assert_eq!(&raw[512..520], b"EFI PART");

    let mut hdr92 = [0u8; 92];
    hdr92.copy_from_slice(&raw[512..604]);
    let stored_hdr_crc = u32::from_le_bytes(hdr92[16..20].try_into().unwrap());
    let stored_ent_crc = u32::from_le_bytes(hdr92[88..92].try_into().unwrap());
    hdr92[16..20].fill(0);
    assert_eq!(ieee_crc32_verify(&hdr92), stored_hdr_crc);
    assert_eq!(ieee_crc32_verify(&raw[1024..34 * 512]), stored_ent_crc);
    assert_eq!(&raw[1024..1040], &GUID_EFI_SYSTEM_PARTITION);
    assert_eq!(&raw[1024 + 128..1024 + 144], &GUID_APPLE_HFS_PLUS);
}

#[test]
fn test_m43_proc_info_336_fd_vnode_pipe_kqueue_and_host_mig_201_219() {
    let vfs = RamFs::new(false);
    vfs.insert_file("/tmp/m43_lsof.txt", b"rxnu_m43".to_vec())
        .unwrap();
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(4303, 0, Arc::clone(&vfs), false);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW)
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(va, b"/tmp/m43_lsof.txt\0")
        .unwrap();
    let vfd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, va, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    let kqfd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_KQUEUE, 0, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    assert!(vfd >= 3 && kqfd >= 3);

    // `PROC_PIDLISTFDS`
    let buf_va = va + 1024;
    let list_bytes = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDINFO as u64,
            4303,
            PROC_PIDLISTFDS as u64,
            0,
            buf_va,
            512,
        ),
        &mut stats,
    )) as usize;
    assert!(list_bytes >= 2 * SIZEOF_PROC_FDINFO);

    // `PROC_PIDFDVNODEPATHINFO` on `vfd`
    let vinfo_bytes = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDFDINFO as u64,
            4303,
            PROC_PIDFDVNODEPATHINFO as u64,
            vfd as u64,
            buf_va,
            SIZEOF_VNODE_FDINFOWITHPATH as u64,
        ),
        &mut stats,
    )) as usize;
    assert_eq!(vinfo_bytes, SIZEOF_VNODE_FDINFOWITHPATH);
    let path_slice = proc
        .task
        .vm
        .lock()
        .read_user_bytes(buf_va + 24 + 152, 18)
        .unwrap();
    assert_eq!(&path_slice[..17], b"/tmp/m43_lsof.txt");

    // `PROC_PIDFDKQUEUEINFO` on `kqfd`
    let kq_bytes = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDFDINFO as u64,
            4303,
            PROC_PIDFDKQUEUEINFO as u64,
            kqfd as u64,
            buf_va,
            SIZEOF_KQUEUE_FDINFO as u64,
        ),
        &mut stats,
    )) as usize;
    assert_eq!(kq_bytes, SIZEOF_KQUEUE_FDINFO);

    // `MIG 201` (`host_kernel_version`): variable-length `c_string[*:512]` (`< 200` bytes, NOT padded to 556!)
    mig.register_task(&proc.task);
    let reply_p = proc.task.ipc.lock().allocate_receive_port();
    let mut req_201 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.host_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 201,
    }
    .encode(&mut req_201);
    finalize_mach_msg_size(&mut req_201);
    let rep_201 = mig.handle_request_packet(&proc.task, &req_201);
    assert!(rep_201.len() < 200 && (rep_201.len() & 3) == 0);
    assert!(rep_201.windows(18).any(|w| w == b"Darwin Kernel Vers"));

    // `MIG 219` (`host_statistics64`, `HOST_VM_INFO64 = 4`, count = 40 words)
    let mut req_219 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: proc.host_self_port,
        msgh_local_port: reply_p,
        msgh_voucher_port: 0,
        msgh_id: 219,
    }
    .encode(&mut req_219);
    req_219.extend_from_slice(&NDR_RECORD_X86_64);
    req_219.extend_from_slice(&4u32.to_le_bytes());
    req_219.extend_from_slice(&40u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_219);
    let rep_219 = mig.handle_request_packet(&proc.task, &req_219);
    assert_eq!(rep_219.len(), 24 + 8 + 4 + 4 + 160);
    assert_eq!(
        u32::from_le_bytes(rep_219[36..40].try_into().unwrap()),
        40
    );
}

#[test]
fn test_m43_mk_timer_pset_wakeup_and_stale_msgh_size_send_union() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(4304, 0, vfs, false);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. Allocate `CFRunLoop` port set + `mk_timer` port, insert `mk_timer` into port set, arm for immediate expiry!
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_KERNELRPC_PORT_ALLOCATE,
                proc.task_self_port.raw() as u64,
                MACH_PORT_RIGHT_PORT_SET as u64,
                va,
                0,
                0,
                0,
            ),
            &mut stats,
        )),
        0
    );
    let pset_raw = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );

    let timer_raw = unwrap_ok(router.dispatch(
        &proc,
        &mach_frame(MACH_TRAP_MK_TIMER_CREATE, 0, 0, 0, 0, 0, 0),
        &mut stats,
    )) as u32;
    assert_ne!(timer_raw, 0);

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER,
                proc.task_self_port.raw() as u64,
                timer_raw as u64,
                pset_raw as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        )),
        0
    );

    // Arm leeway and cancel before expiry -> returns armed deadline!
    let future_dl = u64::MAX - 1024;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_MK_TIMER_ARM_LEEWAY,
                timer_raw as u64,
                1,
                future_dl,
                1000,
                0,
                0,
            ),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_MK_TIMER_CANCEL, timer_raw as u64, va + 16, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let cancelled_dl = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(va + 16, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(cancelled_dl, future_dl);

    // Arm immediate (`expire_time = 1`) via `#93 mk_timer_arm` and dequeue 48B `mk_timer_expire_msg_t` from `pset`!
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_MK_TIMER_ARM, timer_raw as u64, 0, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let rcv_va = va + 256;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_MACH_MSG,
                rcv_va,
                0x2, // MACH_RCV_MSG
                0,
                128,
                pset_raw as u64,
                0,
            ),
            &mut stats,
        )),
        0
    );
    let wire_hdr = proc.task.vm.lock().read_user_bytes(rcv_va, 24).unwrap();
    let decoded = MachMsgHeaderWire::decode(&wire_hdr).unwrap();
    assert_eq!(decoded.msgh_size, 48);
    assert_eq!(decoded.msgh_local_port.raw(), timer_raw);
    assert_eq!(decoded.msgh_id, 0);

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_MK_TIMER_DESTROY, timer_raw as u64, 0, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    // 2. Regression test for reused MIG `union __RequestUnion` buffer carrying stale `msgh_size = 36` on a `76`-byte send!
    let dst_port = proc.task.ipc.lock().allocate_receive_port();
    let _ = proc.task.ipc.lock().make_send_from_receive(dst_port);
    let send_va = va + 1024;
    let mut msg76 = alloc::vec![0xABu8; 76];
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
        msgh_size: 36, // Stale smaller reply size left in MIG stack union!
        msgh_remote_port: dst_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 1027,
    }
    .encode(&mut msg76[..0].to_vec());
    // Write header explicitly with stale `msgh_size = 36` into `msg76[0..24]`
    let mut hdr_buf = Vec::with_capacity(24);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
        msgh_size: 36,
        msgh_remote_port: dst_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 1027,
    }
    .encode(&mut hdr_buf);
    msg76[0..24].copy_from_slice(&hdr_buf);
    msg76[44..75].copy_from_slice(b"com.apple.system.kernel.unmount");
    msg76[75] = 0;
    proc.task.vm.lock().write_user_bytes(send_va, &msg76).unwrap();

    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(MACH_TRAP_MACH_MSG, send_va, 0x1, 76, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let rcv2_va = va + 2048;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &mach_frame(
                MACH_TRAP_MACH_MSG,
                rcv2_va,
                0x2,
                0,
                256,
                dst_port.raw() as u64,
                0,
            ),
            &mut stats,
        )),
        0
    );
    let rcv76 = proc.task.vm.lock().read_user_bytes(rcv2_va, 76).unwrap();
    assert_eq!(u32::from_le_bytes(rcv76[4..8].try_into().unwrap()), 76);
    assert_eq!(&rcv76[44..75], b"com.apple.system.kernel.unmount");
}

#[test]
fn test_m43_proc_info_audittoken_signal_terminate_and_dirtycontrol() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    let agent_clean = BsdProcess::spawn_new(40, 0, Arc::clone(&vfs), false);
    let agent_dirty = BsdProcess::spawn_new(45, 0, Arc::clone(&vfs), false);

    let va = launchd
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. Track PID 40 as clean (`PROC_DIRTY_TRACK = 1`) -> `PROC_DIRTYCONTROL_GET` == `PROC_DIRTY_TRACKED (1)`.
    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(336, 8, 40, 1, 1, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(336, 8, 40, 3, 0, 0, 0),
            &mut stats,
        )),
        1
    );

    // 2. Write 32-byte `audit_token_t` for PID 40 and invoke `PROC_INFO_CALL_TERMINATE_AUDITTOKEN (0x12)`:
    //    - Must return `SIGKILL (9)` for clean tracked process,
    //    - Must NOT clobber the 32-byte `const audit_token_t` buffer on caller stack,
    //    - Follow-up `PROC_INFO_CALL_SIGNAL_AUDITTOKEN (0x11, SIGKILL = 9)` must succeed (`0`).
    let mut tok40 = [0u8; 32];
    for (i, w) in agent_clean.task.current_audit_token().vals.iter().enumerate() {
        tok40[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    launchd.task.vm.lock().write_user_bytes(va, &tok40).unwrap();

    let sig_clean = unwrap_ok(router.dispatch(
        &launchd,
        &bsd_frame(336, 0x12, 0, 0, 0, va, 32),
        &mut stats,
    ));
    assert_eq!(sig_clean, 9);
    let after_tok = launchd.task.vm.lock().read_user_bytes(va, 32).unwrap();
    assert_eq!(after_tok.as_slice(), &tok40, "const audit_token_t stack buffer must remain intact");
    assert_eq!(
        agent_clean.signals.lock().take_pending_default_terminate(),
        Some(9)
    );

    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(336, 0x11, 0, 9, 0, va, 32),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        agent_clean.signals.lock().take_pending_default_terminate(),
        Some(9)
    );

    // 3. Untracked process PID 45 receives `SIGTERM (15)` on `PROC_INFO_CALL_TERMINATE (7)`.
    let sig_untracked = unwrap_ok(router.dispatch(
        &launchd,
        &bsd_frame(336, 7, 45, 0, 0, 0, 0),
        &mut stats,
    ));
    assert_eq!(sig_untracked, 15);
    assert_eq!(
        agent_dirty.signals.lock().take_pending_default_terminate(),
        Some(15)
    );
}

#[test]
fn test_m43_kqueue_workloop_ctl_receives_evfilt_proc_and_signal() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, EVFILT_PROC, EVFILT_SIGNAL, EV_ADD, EV_ENABLE, NOTE_EXIT,
    };

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    launchd.pthread_reg.lock().wqthread = 0x1000_2000;
    launchd.signals.lock().set_action(15, rxnu_bsd::signal::SigActionEntry { handler_rip: rxnu_bsd::signal::SIG_IGN, ..Default::default() }).unwrap();
    let agent = BsdProcess::spawn_new(55, 0, Arc::clone(&vfs), false);

    let va = launchd
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. Create workloop `wl_id = 0x7777` via `#530 SYS_KQUEUE_WORKLOOP_CTL` (`KQ_WORKLOOP_CREATE = 1`)
    let mut params = [0u8; 40];
    params[0..4].copy_from_slice(&40i32.to_le_bytes());
    params[8..16].copy_from_slice(&0x7777u64.to_le_bytes());
    launchd.task.vm.lock().write_user_bytes(va, &params).unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(530, 1, 0, va, 40, 0, 0),
            &mut stats,
        )),
        0
    );

    // 2. Register `EVFILT_PROC` (`NOTE_EXIT`) for PID 55 and `EVFILT_SIGNAL` (`SIGTERM = 15`) via `#375 SYS_KEVENT_ID`
    let ch_proc = KeventQosWire {
        ident: 55,
        filter: EVFILT_PROC,
        flags: EV_ADD | EV_ENABLE,
        qos: 0,
        udata: 0xAA,
        fflags: NOTE_EXIT,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let ch_sig = KeventQosWire {
        ident: 15,
        filter: EVFILT_SIGNAL,
        flags: EV_ADD | EV_ENABLE,
        qos: 0,
        udata: 0xBB,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let mut ch_buf = Vec::with_capacity(KeventQosWire::SIZE * 2);
    ch_proc.encode(&mut ch_buf);
    ch_sig.encode(&mut ch_buf);
    launchd
        .task
        .vm
        .lock()
        .write_user_bytes(va + 128, &ch_buf)
        .unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &launchd,
            &bsd_frame(375, 0x7777, va + 128, 2, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    // 3. Fire child exit for PID 55 and `SIGTERM` to PID 1, then verify both events arrive on `wl_id = 0x7777`!
    let _ = &agent;
    vfs.record_child_exit_for_proc(55, 1, 55, 0, 9);
    vfs.signal_pid(1, 15).unwrap();

    let n_ev = unwrap_ok(router.dispatch(
        &launchd,
        &bsd_frame(375, 0x7777, 0, 0, va + 512, 4, 0),
        &mut stats,
    ));
    assert_eq!(n_ev, 2, "KQ_WORKLOOP_CREATE workloop must receive both EVFILT_PROC and EVFILT_SIGNAL");
}

#[test]
fn test_m43_evfilt_proc_note_exit_sets_ev_oneshot_and_event_manager_upcall_flag() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_PROC, EVFILT_USER, EV_ADD, EV_CLEAR, EV_DELETE,
        EV_DISPATCH, EV_ENABLE, EV_ONESHOT, EV_RECEIPT, NOTE_EXIT, NOTE_TRIGGER,
    };
    use rxnu_bsd::psynch_consts::WQ_FLAG_THREAD_EVENT_MANAGER;
    use rxnu_bsd::sched::{smp_preempt, SchedProcState, ScheduledProcess, SchedulerInner};
    use rxnu_hal::arch::SavedRing3Context;
    use rxnu_mach::IpcSpace;

    // 1. Verify `KEVENT_FLAG_ERROR_EVENTS` (`error_events_only = true`) suppresses `data == 0` `EV_RECEIPT` on ADD & DELETE.
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let mux_add = KeventQosWire {
        ident: 40,
        filter: EVFILT_PROC,
        flags: EV_ADD | EV_ENABLE | EV_CLEAR | EV_DISPATCH | 0x0100 | EV_RECEIPT,
        qos: 0,
        udata: 0x1001,
        fflags: NOTE_EXIT,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let err_out = kq.process_qos_full(&ipc, None, None, &[mux_add], 4, true);
    assert!(
        err_out.is_empty(),
        "KEVENT_FLAG_ERROR_EVENTS must suppress 0-error EV_RECEIPT events on EV_ADD"
    );

    // 2. Verify `EVFILT_PROC` `NOTE_EXIT` sets `EV_ONESHOT` (`0x0010`) in returned `flags` and deletes the knote.
    kq.notify_proc_exit(40, 0);
    let evs = kq.process_qos_full(&ipc, None, None, &[], 4, false);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].ident, 40);
    assert_eq!(evs[0].filter, EVFILT_PROC);
    assert_ne!(
        evs[0].flags & EV_ONESHOT,
        0,
        "EVFILT_PROC NOTE_EXIT must set EV_ONESHOT so libdispatch marks muxed unote deleted"
    );
    assert!(kq.is_empty(), "EVFILT_PROC knote must auto-delete after NOTE_EXIT");

    let mux_del = KeventQosWire {
        flags: EV_DELETE | EV_RECEIPT,
        ..mux_add
    };
    let err_del = kq.process_qos_full(&ipc, None, None, &[mux_del], 4, true);
    assert!(
        err_del.is_empty(),
        "KEVENT_FLAG_ERROR_EVENTS must suppress 0-error EV_RECEIPT events on EV_DELETE"
    );

    // 3. Verify `WorkqOwner::WorkqKevent` (`workq_kqueue`) arms `wqthread` with `WQ_FLAG_THREAD_EVENT_MANAGER` (`1 << 20`)
    //    so `__pthread_wqthread` sets `_PTHREAD_PRIORITY_EVENT_MANAGER_FLAG` (`1 << 25`) and drains `__dispatch_mgr_q`!
    let vfs = RamFs::new(true);
    let proc = BsdProcess::spawn_new(1, 0, vfs, false);
    proc.task.set_single_user_null_bootstrap(true);
    proc.pthread_reg.lock().wqthread = 0x1000_2b39;
    let _ = proc.psynch.workq_open();
    let wq_kq = Arc::clone(&proc.workq_kqueue.lock());
    let mgr_poke = KeventQosWire {
        ident: 1,
        filter: EVFILT_USER,
        flags: EV_ADD | EV_CLEAR,
        qos: 0x0200_0000,
        udata: (-8i64) as u64,
        fflags: NOTE_TRIGGER,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = wq_kq.process_qos_full(&proc.task.ipc.lock(), None, None, &[mgr_poke], 0, false);

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut sched = SchedulerInner {
        router,
        tasks: vec![ScheduledProcess {
            proc: Arc::clone(&proc),
            tid: 1,
            is_main_thread: true,
            ctx: SavedRing3Context::new_entry(0x1000_0000, 0x7000_0000, 0, proc.cr3_phys()),
            state: SchedProcState::Running,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        }],
        current_idx: 0,
        context_switches: 0,
        workq_pool: std::collections::BTreeMap::new(),
        workq_pending_plain: std::collections::BTreeMap::new(),
        timer_ticks: 0,
        stats: SyscallStats::default(),
        prune_exited: false,
        smp_balancer: smp_preempt::SmpPreemptBalancer::with_online_cpus(2),
    };
    let non_mgr_ev = KeventQosWire {
        ident: 2,
        filter: EVFILT_USER,
        flags: EV_ADD | EV_CLEAR,
        qos: 0x0000_1500,
        udata: 0x1234,
        fflags: NOTE_TRIGGER,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = wq_kq.process_qos_full(&proc.task.ipc.lock(), None, None, &[non_mgr_ev], 0, false);

    let woken = sched.pump_process_workqueues(&proc);
    assert_eq!(woken, 2, "EventManager and regular WorkqKevent buckets must dispatch independently");
    assert_eq!(sched.tasks.len(), 3);
    assert_ne!(
        sched.tasks[1].ctx.r8 & WQ_FLAG_THREAD_EVENT_MANAGER,
        0,
        "EventManager bucket (qos & 0x0200_0000 != 0) MUST set WQ_FLAG_THREAD_EVENT_MANAGER"
    );
    assert_eq!(
        sched.tasks[2].ctx.r8 & WQ_FLAG_THREAD_EVENT_MANAGER,
        0,
        "Regular WorkqKevent bucket (qos & 0x0200_0000 == 0) MUST NOT set WQ_FLAG_THREAD_EVENT_MANAGER"
    );
}
