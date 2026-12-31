#![forbid(unsafe_code)]

//! Batch F Full 10-Domain `xnu-12377.121.6` (Darwin 25 / macOS 26 Tahoe) Audit Regression Suite.

use rio_kit::IoRegistry;
use rxnu_bsd::codesign_consts::{CS_OPS_CDHASH, CS_OPS_MARKINVALID};
use rxnu_bsd::commpage::{
    COMM_PAGE_NCPUS_OFFSET, COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET, COMM_PAGE_PREEMPT_TICKS_OFFSET,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macho::parse_macho64;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_CSOPS, SYS_DUP2, SYS_FCNTL, SYS_GETDIRENTRIES, SYS_GETSOCKOPT, SYS_GUARDED_OPEN_NP,
    SYS_KILL, SYS_MAP_WITH_LINKING_NP, SYS_MMAP, SYS_MSYNC, SYS_MUNMAP, SYS_OPEN,
    SYS_SHARED_REGION_CHECK_NP, SYS_SOCKET, SYS_STAT, SYS_STATFS, SYS_SYSCALL, SYS_SYSCTL,
    SYS_WAITID,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::thread_cred_ugid_consts::{KAUTH_GID_NONE, KAUTH_UID_NONE};
use rxnu_bsd::vfs::consts::{
    GUARD_CLOSE, GUARD_DUP, MAX_SYMLINK_HOPS, O_CREAT, O_NOFOLLOW_ANY, O_RDONLY, O_RDWR,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT, MACH_TRAP_KERNELRPC_PORT_MOD_REFS,
    MACH_TRAP_MACH_MSG, SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_auto, decode_binary, OsValue};
use rxnu_storage::{
    crc32_ieee, parse_gpt_from_device, BlockDevice, RamBlockDevice, StorageError,
    APPLE_APFS_PART_TYPE_GUID,
};
use std::sync::Arc;

const USER_RSP: u64 = 0x7FFF_5FBF_E000;

#[allow(clippy::too_many_arguments)]
fn unix_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0200, user_rsp: USER_RSP, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn mach_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    let mut f = unix_frame(0, a0, a1, a2, a3, a4, 0);
    f.raw_rax = encode_xnu_syscall(SYSCALL_CLASS_MACH, num);
    f
}

fn new_env(pid: u32, uid: u32) -> (Arc<RamFs>, Arc<IokitMigServer>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
    let base = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x3A00_0000, false, true, 0x20000, 0, VmProt::RW).unwrap();
    let _ = proc.task.vm.lock().map_mach_vm_anonymous_lazy(USER_RSP - 0x1000, false, true, 0x2000, 0, VmProt::RW).unwrap();
    (vfs, mig, router, proc, base)
}

fn ok_val(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, f: &SyscallFrame) -> i64 {
    let mut st = SyscallStats::default();
    match router.dispatch(proc, f, &mut st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn err_val(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, f: &SyscallFrame) -> u32 {
    let mut st = SyscallStats::default();
    match router.dispatch(proc, f, &mut st) {
        SyscallAction::ReturnBsdError(e) => e,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

#[test]
fn test_batch_f1_commpage_storage_gpt_backup_and_osserialize_hardening() {
    assert_eq!((COMM_PAGE_NCPUS_OFFSET, COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET, COMM_PAGE_PREEMPT_TICKS_OFFSET), (0x022, 0x0D0, 0x280));
    assert_eq!(MAX_SYMLINK_HOPS, 32);
    assert_eq!(RamBlockDevice::try_new_zeroed(u64::MAX).err(), Some(StorageError::OutOfBounds));

    // Build 128-sector disk with corrupted primary GPT at LBA 1 and valid backup GPT at LBA 127 (non-slot-0 MBR 0xEE)
    let dev = RamBlockDevice::new_zeroed(128);
    let mut mbr = [0u8; 512];
    mbr[446 + 16 + 4] = 0xEE;
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    dev.write_sectors(0, &mbr).unwrap();
    let mut ent = [0u8; 512];
    ent[0..16].copy_from_slice(&APPLE_APFS_PART_TYPE_GUID);
    ent[16..32].copy_from_slice(&[1; 16]);
    ent[32..40].copy_from_slice(&34u64.to_le_bytes());
    ent[40..48].copy_from_slice(&90u64.to_le_bytes());
    let ent_crc = crc32_ieee(&ent[..128]);
    dev.write_sectors(126, &ent).unwrap();

    let mut bkp_hdr = [0u8; 512];
    bkp_hdr[0..8].copy_from_slice(b"EFI PART");
    bkp_hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    bkp_hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    bkp_hdr[24..32].copy_from_slice(&127u64.to_le_bytes());
    bkp_hdr[32..40].copy_from_slice(&1u64.to_le_bytes());
    bkp_hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
    bkp_hdr[48..56].copy_from_slice(&94u64.to_le_bytes());
    bkp_hdr[72..80].copy_from_slice(&126u64.to_le_bytes());
    bkp_hdr[80..84].copy_from_slice(&1u32.to_le_bytes());
    bkp_hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    bkp_hdr[88..92].copy_from_slice(&ent_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(&bkp_hdr[..92]);
    bkp_hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    dev.write_sectors(127, &bkp_hdr).unwrap();

    let layout = parse_gpt_from_device(&*dev).unwrap();
    assert_eq!((layout.first_usable_lba, layout.partitions.len()), (34, 1));

    // OSSerialize XML requires </plist> and unescapes entities
    assert!(decode_auto(b"<plist><dict><key>a</key><string>b</string></dict>").is_err());
    let parsed = decode_auto(b"<plist><dict><key>k&amp;1</key><string>&lt;v&#x2F;2&gt;</string></dict></plist>").unwrap();
    match parsed {
        OsValue::Dict(m) => assert_eq!(m, vec![("k&1".to_string(), OsValue::string("<v/2>"))]),
        other => panic!("unexpected {:?}", other),
    }

    // OSSerialize binary rejects unclosed self-reference
    let bad_self_ref = [0xD3, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x02, 0x8C, 0x00, 0x00, 0x00];
    assert!(decode_binary(&bad_self_ref).is_err());
}

#[test]
fn test_batch_f2_mach_ipc_seqno_name_exists_mig_task_vm_info_and_mwl_v7() {
    let (_vfs, mig, router, proc, base) = new_env(7601, 0);
    let reply_port = proc.task.ipc.lock().allocate_receive_port();
    let recv_a = proc.task.ipc.lock().allocate_receive_port();
    let recv_b = proc.task.ipc.lock().allocate_receive_port();
    let fixed_name = PortName::from_slot_and_gen(68, 1).raw() as u64;

    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT, proc.task_self_port.raw() as u64, fixed_name, recv_a.raw() as u64, MACH_MSG_TYPE_MAKE_SEND as u64, 0)), 0);
    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT, proc.task_self_port.raw() as u64, fixed_name, recv_b.raw() as u64, MACH_MSG_TYPE_MAKE_SEND as u64, 0)), KernReturn::NameExists.code() as i64);
    assert_eq!(ok_val(&router, &proc, &mach_frame(MACH_TRAP_KERNELRPC_PORT_MOD_REFS, proc.task_self_port.raw() as u64, fixed_name, 0, 1, 0)), 0);

    // MIG 3207 mach_port_get_refs returns real send_urefs (2 after coalesced insert)
    let mut req_3207 = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0, msgh_remote_port: proc.task_self_port, msgh_local_port: reply_port,
        msgh_voucher_port: 0, msgh_id: 3207,
    }.encode(&mut req_3207);
    req_3207.extend_from_slice(&NDR_RECORD_X86_64);
    req_3207.extend_from_slice(&(fixed_name as u32).to_le_bytes());
    req_3207.extend_from_slice(&0u32.to_le_bytes()); // MACH_PORT_RIGHT_SEND = 0
    finalize_mach_msg_size(&mut req_3207);
    let rep_3207 = mig.handle_request_packet(&proc.task, &req_3207);
    assert_eq!(i32::from_le_bytes(rep_3207[32..36].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(rep_3207[36..40].try_into().unwrap()), 2);

    // MIG 3405 TASK_VM_INFO (flavor 22) returns 93 words (372B) with phys_footprint@w[36] and compressed@w[30]==0
    let mut req_vm = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0, msgh_remote_port: proc.task_self_port, msgh_local_port: reply_port,
        msgh_voucher_port: 0, msgh_id: 3405,
    }.encode(&mut req_vm);
    req_vm.extend_from_slice(&NDR_RECORD_X86_64);
    req_vm.extend_from_slice(&22u32.to_le_bytes());
    req_vm.extend_from_slice(&93u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_vm);
    let rep_vm = mig.handle_request_packet(&proc.task, &req_vm);
    assert_eq!(u32::from_le_bytes(rep_vm[36..40].try_into().unwrap()), 93);
    assert_eq!(u64::from_le_bytes(rep_vm[40 + 30 * 4..48 + 30 * 4].try_into().unwrap()), 0);
    assert!(u64::from_le_bytes(rep_vm[40 + 36 * 4..48 + 36 * 4].try_into().unwrap()) > 0);

    // Skipped MIG IDs return MIG_BAD_ID (-303)
    for skip_id in [3202i32, 3422, 3454, 4008, 4824] {
        let mut req = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 24, msgh_remote_port: proc.task_self_port, msgh_local_port: reply_port,
            msgh_voucher_port: 0, msgh_id: skip_id,
        }.encode(&mut req);
        let rep = mig.handle_request_packet(&proc.task, &req);
        assert_eq!(i32::from_le_bytes(rep[32..36].try_into().unwrap()), KernReturn::MigBadId.code());
    }

    // Per-port Mach message trailer seqno increments 0 -> 1 across receives (MACH_SEND_MSG=1 | MACH_RCV_MSG=2 | TRAILER_SEQNO=1<<24)
    let q_port = proc.task.ipc.lock().allocate_receive_port();
    let _ = proc.task.ipc.lock().make_send_from_receive(q_port).unwrap();
    for expected_seq in [0u32, 1u32] {
        let mut msg = Vec::new();
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_size: 24, msgh_remote_port: q_port, msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0, msgh_id: 0x777,
        }.encode(&mut msg);
        proc.task.vm.lock().write_user_bytes(base, &msg).unwrap();
        let sf = mach_frame(MACH_TRAP_MACH_MSG, base, 0x0100_0003, 24, 64, q_port.raw() as u64);
        assert_eq!(ok_val(&router, &proc, &sf), 0);
        let out = proc.task.vm.lock().read_user_bytes(base, 44).unwrap();
        assert_eq!(u32::from_le_bytes(out[32..36].try_into().unwrap()), expected_seq);
    }

    // #550 map_with_linking_np Darwin mwl_info_hdr v7 (`DYLD_CHAINED_PTR_64_OFFSET == 6` rebase + bind + DYLD_VM_END_MWL)
    let mut raw_page = vec![0u8; 4096];
    raw_page[0x10..0x18].copy_from_slice(&0x0010_0000_0006_e46bu64.to_le_bytes()); // rebase (+0x6e46b), next=2 (+8B)
    raw_page[0x18..0x20].copy_from_slice(&((1u64 << 63) | (0x18u64 << 24)).to_le_bytes()); // bind ord=0, addend=0x18, next=0
    proc.vfs.insert_file_with_mode("/tmp/mwl.bin", 0o100755, raw_page).unwrap();
    let mfd = proc.fds.lock().open("/tmp/mwl.bin", O_RDONLY).unwrap();
    let img_va = 0x1_0000_0000u64;
    let dst_va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x1_0006_0000, false, true, 4096, 0, VmProt::RW).unwrap();
    let mut reg32 = [0u8; 32];
    reg32[0..4].copy_from_slice(&mfd.to_le_bytes());
    reg32[4..8].copy_from_slice(&1i32.to_le_bytes()); // VM_PROT_READ (__DATA_CONST)
    reg32[16..24].copy_from_slice(&dst_va.to_le_bytes());
    reg32[24..32].copy_from_slice(&4096u64.to_le_bytes());
    let mut mwl = vec![0u8; 88];
    mwl[0..4].copy_from_slice(&7u32.to_le_bytes());
    mwl[4..6].copy_from_slice(&0x1000u16.to_le_bytes());
    mwl[6..8].copy_from_slice(&6u16.to_le_bytes()); // DYLD_CHAINED_PTR_64_OFFSET
    mwl[8..12].copy_from_slice(&40u32.to_le_bytes()); // binds_off
    mwl[12..16].copy_from_slice(&1u32.to_le_bytes()); // binds_cnt
    mwl[16..20].copy_from_slice(&48u32.to_le_bytes()); // chains_off
    mwl[20..24].copy_from_slice(&40u32.to_le_bytes()); // chains_sz
    mwl[32..40].copy_from_slice(&img_va.to_le_bytes()); // mwli_image_address
    mwl[40..48].copy_from_slice(&0x7FF8_1234_5000u64.to_le_bytes()); // binds[0]
    mwl[48..52].copy_from_slice(&2u32.to_le_bytes()); // seg_count = 2 (seg0=0, seg1=12)
    mwl[56..60].copy_from_slice(&12u32.to_le_bytes()); // seg_info_offset[1] = 12
    mwl[60..64].copy_from_slice(&24u32.to_le_bytes()); // seg.size
    mwl[64..66].copy_from_slice(&0x1000u16.to_le_bytes()); // seg.page_size
    mwl[66..68].copy_from_slice(&6u16.to_le_bytes()); // seg.pointer_format
    mwl[68..76].copy_from_slice(&(dst_va - img_va).to_le_bytes()); // seg.segment_offset
    mwl[80..82].copy_from_slice(&1u16.to_le_bytes()); // seg.page_count = 1
    mwl[82..84].copy_from_slice(&0x0010u16.to_le_bytes()); // seg.page_start[0] = 0x10
    proc.task.vm.lock().write_user_bytes(base + 0x1E0, &reg32).unwrap();
    proc.task.vm.lock().write_user_bytes(base + 0x200, &mwl).unwrap();
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_MAP_WITH_LINKING_NP, base + 0x1E0, 1, base + 0x200, 88, 0, 0)), 0);
    assert_eq!(proc.task.vm.lock().read_user_u64(dst_va + 0x10).unwrap(), img_va + 0x0006_e46b);
    assert_eq!(proc.task.vm.lock().read_user_u64(dst_va + 0x18).unwrap(), 0x7FF8_1234_5018);
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_SHARED_REGION_CHECK_NP, u64::MAX, 0, 0, 0, 0, 0)), 0);
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_MAP_WITH_LINKING_NP, base + 0x1E0, 1, base + 0x200, 88, 0, 0)), Errno::Einval.code());
}

#[test]
fn test_batch_f3_vm_mmap_munmap_msync_macho_overlap_waitid_kill_and_sysctl() {
    let (_vfs, _mig, router, proc, base) = new_env(7602, 501);
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_MMAP, 0, 4096, 3, 0x1003, (!0u32) as u64, 0)), Errno::Einval.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_MMAP, 0x3C00_0123, 4096, 3, 0x1012, (!0u32) as u64, 0)), Errno::Einval.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_MUNMAP, 0x3C00_0123, 4096, 0, 0, 0, 0)), Errno::Einval.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_MSYNC, base, 4096, 0x11, 0, 0, 0)), Errno::Einval.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_MSYNC, 0x4500_0000, 4096, 0x10, 0, 0, 0)), Errno::Enomem.code());

    // Mach-O overlapping LC_SEGMENT_64 ranges rejected with ENOEXEC
    let mut mo = vec![0u8; 4096];
    mo[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    mo[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    mo[12..16].copy_from_slice(&2u32.to_le_bytes());
    mo[16..20].copy_from_slice(&2u32.to_le_bytes());
    mo[20..24].copy_from_slice(&144u32.to_le_bytes());
    for i in 0..2 {
        let off = 32 + i * 72;
        mo[off..off + 4].copy_from_slice(&0x19u32.to_le_bytes());
        mo[off + 4..off + 8].copy_from_slice(&72u32.to_le_bytes());
        mo[off + 8..off + 14].copy_from_slice(b"__TEXT");
        mo[off + 24..off + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        mo[off + 32..off + 40].copy_from_slice(&0x2000u64.to_le_bytes());
    }
    assert_eq!(parse_macho64(&mo).err(), Some(Errno::Enoexec));

    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_WAITID, 0, 0, base, 0, 0, 0)), Errno::Einval.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_KILL, (i32::MIN as u32) as u64, 0, 0, 0, 0, 0)), Errno::Esrch.code());

    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_SYSCALL, 0, 0, 0, 0, 0, 0)), Errno::Enosys.code());
    let mut bad_sp = unix_frame(SYS_SYSCALL, 20, 0, 0, 0, 0, 0);
    bad_sp.user_rsp = 0x5555_0000;
    assert_eq!(err_val(&router, &proc, &bad_sp), Errno::Efault.code());

    proc.task.vm.lock().write_user_bytes(base, &[6i32, 114].map(i32::to_le_bytes).concat()).unwrap();
    proc.task.vm.lock().write_user_bytes(base + 64, b"/tmp/x\0").unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_SYSCTL, base, 2, 0, 0, base + 64, 7)), Errno::Eperm.code());

    proc.task.vm.lock().write_user_bytes(base + 128, &[6i32, 24].map(i32::to_le_bytes).concat()).unwrap();
    proc.task.vm.lock().write_user_bytes(base + 160, &4u64.to_le_bytes()).unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_SYSCTL, base + 128, 2, base + 192, base + 160, 0, 0)), Errno::Enomem.code());
    assert_eq!(proc.task.vm.lock().read_user_u64(base + 160).unwrap(), 8);
}

#[test]
fn test_batch_f4_legacy_stat_statfs_dirent_symlinks_guarded_fd_csops_and_peercred() {
    let (vfs, _mig, router, proc, base) = new_env(7603, 501);
    vfs.mkdir("/tmp").ok();
    vfs.mkdir("/tmp/realdir").unwrap();
    vfs.insert_file_with_mode("/tmp/realdir/f.txt", 0o100644, b"abc".to_vec()).unwrap();
    vfs.insert_symlink("/tmp/symdir", "/tmp/realdir").unwrap();

    let p_file = base + 0x100;
    proc.task.vm.lock().write_user_bytes(p_file, b"/tmp/realdir/f.txt\0").unwrap();
    proc.task.vm.lock().write_user_bytes(base + 0x200, &[0xA5; 160]).unwrap();
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_STAT, p_file, base + 0x200, 0, 0, 0, 0)), 0);
    let st_out = proc.task.vm.lock().read_user_bytes(base + 0x200, 144).unwrap();
    assert_eq!(u64::from_le_bytes(st_out[72..80].try_into().unwrap()), 3);
    assert_eq!(&st_out[120..144], &[0xA5; 24]);

    proc.task.vm.lock().write_user_bytes(base + 0x400, &[0x5A; 400]).unwrap();
    assert_eq!(ok_val(&router, &proc, &unix_frame(SYS_STATFS, p_file, base + 0x400, 0, 0, 0, 0)), 0);
    let sfs_out = proc.task.vm.lock().read_user_bytes(base + 0x400, 360).unwrap();
    assert_eq!(sfs_out[119], b'/');
    assert_eq!(&sfs_out[336..360], &[0x5A; 24]);

    let p_dir = base + 0x140;
    proc.task.vm.lock().write_user_bytes(p_dir, b"/tmp/realdir\0").unwrap();
    let dfd = ok_val(&router, &proc, &unix_frame(SYS_OPEN, p_dir, 0, 0, 0, 0, 0)) as u64;
    let nread = ok_val(&router, &proc, &unix_frame(SYS_GETDIRENTRIES, dfd, base + 0x600, 512, base + 0x5F0, 0, 0));
    assert!(nread >= 12);
    let dbuf = proc.task.vm.lock().read_user_bytes(base + 0x600, 16).unwrap();
    assert!(u16::from_le_bytes([dbuf[4], dbuf[5]]) >= 12);

    proc.task.vm.lock().write_user_bytes(base + 0x180, b"/tmp/realdir/f.txt/\0").unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_STAT, base + 0x180, base + 0x200, 0, 0, 0, 0)), Errno::Enotdir.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_OPEN, base + 0x180, 0, 0, 0, 0, 0)), Errno::Enotdir.code());

    proc.task.vm.lock().write_user_bytes(base + 0x1C0, b"/tmp/symdir/f.txt\0").unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_OPEN, base + 0x1C0, O_NOFOLLOW_ANY as u64, 0, 0, 0, 0)), Errno::Eloop.code());

    proc.task.vm.lock().write_user_bytes(base + 0x80, &0xCAFE_BEEF_1234_5678u64.to_le_bytes()).unwrap();
    let gfd = ok_val(&router, &proc, &unix_frame(SYS_GUARDED_OPEN_NP, p_file, base + 0x80, (GUARD_CLOSE | GUARD_DUP) as u64, (O_CREAT | O_RDWR) as u64, 0o644, 0)) as u64;
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_DUP2, gfd, gfd, 0, 0, 0, 0)), Errno::Eperm.code());

    let mut flk_to = [0u8; 40];
    flk_to[20..22].copy_from_slice(&3i16.to_le_bytes());
    flk_to[32..40].copy_from_slice(&1_000_000_000i64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(base + 0x700, &flk_to).unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_FCNTL, gfd, 10, base + 0x700, 0, 0, 0)), Errno::Einval.code());

    let other = BsdProcess::spawn_new(7604, 0, Arc::clone(&vfs), false);
    let _ = &other;
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_CSOPS, 7604, CS_OPS_MARKINVALID as u64, 0, 0, 0, 0)), Errno::Eperm.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_CSOPS, 0, CS_OPS_CDHASH as u64, 0, 20, 0, 0)), Errno::Efault.code());
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_CSOPS, 0, 0xDEAD, 0, 0, 0, 0)), Errno::Einval.code());
    assert_eq!((KAUTH_UID_NONE, KAUTH_GID_NONE), (0xFFFF_FF9B, 0xFFFF_FF9B));

    let ufd = ok_val(&router, &proc, &unix_frame(SYS_SOCKET, 1, 1, 0, 0, 0, 0)) as u64;
    proc.task.vm.lock().write_user_bytes(base + 0x900, &76u32.to_le_bytes()).unwrap();
    assert_eq!(err_val(&router, &proc, &unix_frame(SYS_GETSOCKOPT, ufd, 0, 1, base + 0x910, base + 0x900, 0)), Errno::Enotconn.code());
}
