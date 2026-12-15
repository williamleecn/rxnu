//! Wave 11 (`Phase XLVII`) Integration Tests (`tests/` only):
//! - `IpcPort::receiver_pid()` & `no_senders_receiver_pid()` lifecycle across `allocate_receive_port`,
//!   `MOVE_RECEIVE` (`copyin_mach_message_from_task` / `copyout_mach_message_with_trailer` &
//!   `insert_right_with_name`), `MACH_NOTIFY_PORT_DESTROYED` rescue, and `deallocate_port` / `destruct_port`.
//! - Dual-partition GPT disk (`Partition 1` HFS+ `LBA 128..512`) sliced via `rxnu_storage::PartitionSlice`
//!   into `RamFs::provision_disk_devices_with_data`, verifying `/dev/rdisk0s2` offset `1024` `"H+"`
//!   (`0x48, 0x2B`), `/dev/rdisk0` LBA `1` `"EFI PART"`, `IOMedia`, and `DKIOC*` `ioctl`s.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_PREAD};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::disk_consts::{
    DKIOCGETBLOCKCOUNT, DKIOCGETBLOCKSIZE, DKIOCGETBSDUNIT, DKIOCGETPHYSICALBLOCKSIZE,
    DKIOCISFORMATTED, DKIOCISWRITABLE, UUID_STR_HFS_PLUS,
};
use rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy_with_data;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::kmsg::{
    copyin_mach_message_from_task, copyin_port_right, copyout_mach_message_with_trailer,
    InFlightRightKind,
};
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MOVE_RECEIVE,
};
use rxnu_mach::{IpcSpace, PortName, MACH_NOTIFY_NO_SENDERS, MACH_NOTIFY_PORT_DESTROYED};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{
    build_multi_partition_gpt_disk, parse_gpt_from_device, BlockDevice, GptPartitionBuildSpec,
    PartitionSlice, RamBlockDevice, APPLE_HFS_PLUS_PART_TYPE_GUID, EFI_SYSTEM_PART_TYPE_GUID,
};

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi, arg1_rsi: rsi, arg2_rdx: rdx, arg3_r10: r10, arg4_r8: r8, arg5_r9: r9,
        user_rip: 0x1000_0000, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn unwrap_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

#[test]
fn test_wave11_ipc_port_receiver_pid_lifecycle_and_move_receive() {
    let task101 = MachTaskContext::new(101, 0, false);
    let task202 = MachTaskContext::new(202, 0, false);
    assert_eq!((task101.ipc.lock().task_pid(), task202.ipc.lock().task_pid()), (101, 202));

    // 1. `allocate_receive_port` stamps `receiver_pid() == 101` (`no_senders_receiver_pid() == 0`).
    let (svc_pn, svc_port, notify101_pn) = {
        let mut ipc101 = task101.ipc.lock();
        let svc = ipc101.allocate_receive_port();
        let port_arc = ipc101.lookup_receive_only(svc).expect("lookup svc_pn");
        assert_eq!((port_arc.receiver_pid(), port_arc.no_senders_receiver_pid()), (101, 0));
        let _ = ipc101.make_send_from_receive(svc).expect("make send right");
        let pd_notify = ipc101.allocate_receive_port();
        ipc101.request_port_notification(svc, MACH_NOTIFY_PORT_DESTROYED, 0, pd_notify).unwrap();
        (svc, port_arc, pd_notify)
    };

    // 2. `MOVE_RECEIVE` clears `receiver_pid()` to `0` while in-flight and stamps `202` on adoption.
    let inbox202_pn = task202.ipc.lock().allocate_receive_port();
    let inbox202_port = task202.ipc.lock().lookup_receive_only(inbox202_pn).unwrap();
    assert_eq!(inbox202_port.receiver_pid(), 202);
    let send_to_202 = task101.ipc.lock().insert_send_right(Arc::clone(&inbox202_port)).unwrap();

    let mut pkt = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
        msgh_size: 0, msgh_remote_port: send_to_202, msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0, msgh_id: 0x1102,
    }
    .encode(&mut pkt);
    pkt.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire { name: svc_pn, disposition: MACH_MSG_TYPE_MOVE_RECEIVE }.encode(&mut pkt);
    finalize_mach_msg_size(&mut pkt);

    let (dest_port, qmsg) = copyin_mach_message_from_task(&task101, &pkt).expect("copyin MOVE_RECEIVE");
    assert_eq!(svc_port.receiver_pid(), 0);
    dest_port.enqueue_kmsg(qmsg).unwrap();
    assert_eq!(svc_port.receiver_pid(), 0);

    let (dq, member, ctx) = task202.ipc.lock().try_recv_kmsg_from_port_or_pset(inbox202_pn).unwrap().unwrap();
    let wire_out = copyout_mach_message_with_trailer(&task202, dq, member, ctx, 256, 0, 0).ok().unwrap();
    assert_eq!(svc_port.receiver_pid(), 202);
    let svc_in_202 = PortName(u32::from_le_bytes([wire_out[28], wire_out[29], wire_out[30], wire_out[31]]));

    // 3. `no_senders_receiver_pid()` returns the notification port's owner PID (`202`).
    let ns_notify202_pn = task202.ipc.lock().allocate_receive_port();
    task202.ipc.lock().request_port_notification(svc_in_202, MACH_NOTIFY_NO_SENDERS, 1, ns_notify202_pn).unwrap();
    assert_eq!(svc_port.no_senders_receiver_pid(), 202);

    // 4. `destruct_port` resets `receiver_pid()` to `0` while rescued via `MACH_NOTIFY_PORT_DESTROYED`,
    //    then restores `101` once `task101` copies out the rescue notification.
    task202.ipc.lock().destruct_port(svc_in_202, 0).expect("destruct receive right");
    assert!(svc_port.is_active());
    assert_eq!(svc_port.receiver_pid(), 0);

    let (pd_qmsg, _, _) = task101.ipc.lock().try_recv_kmsg_from_port_or_pset(notify101_pn).unwrap().unwrap();
    assert_eq!(pd_qmsg.msg.msgh_id, MACH_NOTIFY_PORT_DESTROYED);
    let pd_wire = copyout_mach_message_with_trailer(&task101, pd_qmsg, notify101_pn, 0, 256, 0, 0).ok().unwrap();
    assert_eq!(u32::from_le_bytes([pd_wire[28], pd_wire[29], pd_wire[30], pd_wire[31]]), svc_pn.raw());
    assert_eq!(svc_port.receiver_pid(), 101);

    // 5. Direct `IpcSpace` `insert_right_with_name` adoption & unrescued `deallocate_port` -> `0`.
    let mut space101 = IpcSpace::new(101);
    let mut space202 = IpcSpace::new(202);
    let ephem_pn = space101.allocate_receive_port();
    let ephem_port = space101.lookup_receive_only(ephem_pn).unwrap();
    assert_eq!(ephem_port.receiver_pid(), 101);
    let inflight = copyin_port_right(&mut space101, ephem_pn, MACH_MSG_TYPE_MOVE_RECEIVE).unwrap().unwrap();
    assert_eq!(ephem_port.receiver_pid(), 0);
    let (moved_arc, moved_kind) = inflight.consume();
    assert_eq!(moved_kind, InFlightRightKind::Receive);
    let target202 = PortName::from_slot_and_gen(3, 1);
    space202.insert_right_with_name(target202, moved_arc, InFlightRightKind::Receive).unwrap();
    assert_eq!(ephem_port.receiver_pid(), 202);
    space202.deallocate_port(target202).expect("deallocate receive right");
    assert!(!ephem_port.is_active());
    assert_eq!(ephem_port.receiver_pid(), 0);
}

#[test]
fn test_wave11_disk0s2_partition_slice_hfs_header_and_dkioc_ioctls() {
    // Partition 0 (ESP): LBA 64..=127 (64 sectors); Partition 1 (HFS+): LBA 128..=511 (half-open 128..512)
    // with HFS+ VolumeHeader `"H+"` (`0x48, 0x2B`, version `4`) at offset `1024` inside Partition 1.
    let mut hfs_part_head = [0u8; 4096];
    hfs_part_head[1024..1026].copy_from_slice(b"H+");
    hfs_part_head[1026..1028].copy_from_slice(&4u16.to_be_bytes());
    hfs_part_head[1064..1068].copy_from_slice(&4096u32.to_be_bytes());

    let gpt_bytes = build_multi_partition_gpt_disk(&[
        GptPartitionBuildSpec {
            name: "EFI System Partition", type_guid: EFI_SYSTEM_PART_TYPE_GUID,
            payload: &[0u8; 4096], extra_blocks_4k: 7,
        },
        GptPartitionBuildSpec {
            name: "macOS Base System", type_guid: APPLE_HFS_PLUS_PART_TYPE_GUID,
            payload: &hfs_part_head, extra_blocks_4k: 47,
        },
    ]);
    let raw_disk: Arc<dyn BlockDevice> = RamBlockDevice::from_bytes(gpt_bytes);
    let gpt = parse_gpt_from_device(raw_disk.as_ref()).expect("parse dual-partition GPT");
    assert_eq!(gpt.partitions.len(), 2);
    assert_eq!((gpt.partitions[0].first_lba, gpt.partitions[0].last_lba), (64, 127));
    assert_eq!((gpt.partitions[1].first_lba, gpt.partitions[1].last_lba), (128, 511));
    assert!(gpt.partitions[1].is_apple_hfsplus());

    let hfs_slice = PartitionSlice::new(
        Arc::clone(&raw_disk), gpt.partitions[1].first_lba, gpt.partitions[1].last_lba,
    )
    .expect("PartitionSlice for HFS+ Partition 1");
    assert_eq!((hfs_slice.first_lba(), hfs_slice.total_sectors()), (128, 384));

    let registry = IoRegistry::new();
    register_iostorage_hierarchy_with_data(&registry, hfs_slice.total_sectors() * 512, 524_288);
    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("IOMedia"));
    let it = registry.find_matching_services(&mm.into_os_value());
    let mut saw_disk0s2_hfs = false;
    while let Some(ent) = it.next() {
        let p = ent.snapshot_properties();
        if p.get("BSD Name").and_then(|v| v.as_str()) == Some("disk0s2")
            && p.get("Content").and_then(|v| v.as_str()) == Some(UUID_STR_HFS_PLUS)
        {
            saw_disk0s2_hfs = true;
        }
    }
    assert!(saw_disk0s2_hfs);

    let vfs = RamFs::new(false);
    vfs.provision_disk_devices_with_data(
        Some(hfs_slice.clone() as Arc<dyn BlockDevice>), hfs_slice.total_sectors(), None, 4_194_304,
    );

    let router = XnuSyscallRouter::new(IokitMigServer::new(registry, Arc::new(KernelExecutor::new())));
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(1102, 0, Arc::clone(&vfs), false);
    let va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW).unwrap();
    proc.task.vm.lock().write_user_bytes(va, b"/dev/rdisk0s2\0").unwrap();
    proc.task.vm.lock().write_user_bytes(va + 64, b"/dev/rdisk0\0").unwrap();

    let fd_s2 = unwrap_ok(router.dispatch(&proc, &bsd_frame(SYS_OPEN, va, 0, 0, 0, 0, 0), &mut stats));
    let fd_d0 = unwrap_ok(router.dispatch(&proc, &bsd_frame(SYS_OPEN, va + 64, 0, 0, 0, 0, 0), &mut stats));

    let io_va = va + 256;
    for (cmd, expected) in [
        (DKIOCGETBLOCKSIZE, 512u32), (DKIOCGETPHYSICALBLOCKSIZE, 512),
        (DKIOCISFORMATTED, 1), (DKIOCISWRITABLE, 0), (DKIOCGETBSDUNIT, 0),
    ] {
        assert_eq!(unwrap_ok(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, fd_s2 as u64, cmd, io_va, 0, 0, 0), &mut stats)), 0);
        let got = u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(io_va, 4).unwrap().try_into().unwrap());
        assert_eq!(got, expected);
    }
    assert_eq!(unwrap_ok(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, fd_s2 as u64, DKIOCGETBLOCKCOUNT, io_va, 0, 0, 0), &mut stats)), 0);
    let s2_blocks = u64::from_le_bytes(proc.task.vm.lock().read_user_bytes(io_va, 8).unwrap().try_into().unwrap());
    assert!(s2_blocks >= hfs_slice.total_sectors());
    assert_eq!(unwrap_ok(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, fd_d0 as u64, DKIOCGETBLOCKCOUNT, io_va, 0, 0, 0), &mut stats)), 0);
    let d0_blocks = u64::from_le_bytes(proc.task.vm.lock().read_user_bytes(io_va, 8).unwrap().try_into().unwrap());
    assert!(d0_blocks > s2_blocks);

    let buf_va = va + 1024;
    assert_eq!(unwrap_ok(router.dispatch(&proc, &bsd_frame(SYS_PREAD, fd_s2 as u64, buf_va, 512, 1024, 0, 0), &mut stats)), 512);
    let vh = proc.task.vm.lock().read_user_bytes(buf_va, 8).unwrap();
    assert_eq!(&vh[0..2], &[0x48, 0x2B]);
    assert_eq!(u16::from_be_bytes([vh[2], vh[3]]), 4);

    assert_eq!(unwrap_ok(router.dispatch(&proc, &bsd_frame(SYS_PREAD, fd_d0 as u64, buf_va + 512, 512, 512, 0, 0), &mut stats)), 512);
    assert_eq!(&proc.task.vm.lock().read_user_bytes(buf_va + 512, 8).unwrap()[0..8], b"EFI PART");

    assert_eq!(unwrap_ok(router.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd_s2 as u64, 0, 0, 0, 0, 0), &mut stats)), 0);
    assert_eq!(unwrap_ok(router.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd_d0 as u64, 0, 0, 0, 0, 0), &mut stats)), 0);
}
