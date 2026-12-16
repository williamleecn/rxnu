//! Wave 12 (`Phase XLVIII`) Host Integration Tests (`tests/` only): `MAP_JIT` `RWX` + sub-range
//! `PROT_NONE`/`RWX` `mprotect` + `W^X` (`EACCES`), `XPCServices` `getattrlistbulk`, zero-alloc
//! `SYS_PREAD`/`SYS_PREADV` + `GLOBAL_FILE_PAGE_CACHE`, `PSPA_AU_SESSION`, cross-process
//! `work_interval_ctl`, `127.0.0.1` `192 KiB` HTTP + `SO_NOSIGPIPE`, `AF_UNIX` `SCM_RIGHTS`, & `NECP`.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{sync::Arc, vec::Vec};
use rio_kit::IoRegistry;
use rxnu_bsd::bsm_audit::AuditInfoAddr;
use rxnu_bsd::bsm_audit_consts::{AUDITINFO_ADDR_BYTES, AU_ASSIGN_ASID, AU_IPV4, AU_SESSION_FLAG_HAS_CONSOLE_ACCESS, SYS_AUDIT_SESSION_SELF_CMD, SYS_SETAUDIT_ADDR};
use rxnu_bsd::dylib_cache::{cached_streaming_read_at, dylib_cache_stats};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macos_cli_clang_git::{apply_darwin24_posix_spawn_to_child, ParsedPosixSpawnArgsDesc, ParsedSpawnPortAction};
use rxnu_bsd::macos_cli_clang_git_consts::{DARWIN_MAP_JIT, PSPA_AU_SESSION};
use rxnu_bsd::necp::NecpAggregateResult;
use rxnu_bsd::necp_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::{ulock_consts::BASEPRI_USER_INTERACTIVE, ulock_turnstile::thread_effective_priority};
use rxnu_bsd::sandbox_consts::{
    SANDBOX_CONTAINER_EXT_CLASS, SANDBOX_DARWIN24_CONTAINER_PATH,
    SANDBOX_DARWIN24_EXTENSION_CONSUME, SANDBOX_DARWIN24_EXTENSION_ISSUE,
    SANDBOX_DARWIN24_EXTENSION_RELEASE, SANDBOX_DARWIN24_EXTENSION_RELEASE_LAST,
    SANDBOX_DARWIN24_GET_CONTAINER_EXPECTED, SANDBOX_DARWIN24_PROC_GET_INFO,
    SANDBOX_DARWIN24_SET_CONTAINER_FOR_AUDIT_TOKEN, SANDBOX_DARWIN24_SET_CONTAINER_FOR_SIGNING_ID,
    SANDBOX_PROC_INFO_CONTAINER, SANDBOX_PROC_INFO_PROFILENAME, SANDBOX_SYSCALL_APPLY,
    SANDBOX_SYSCALL_NOTE,
};
use rxnu_bsd::syscall::consts::{SYS_MAC_SYSCALL, SYS_ACCEPT, SYS_BIND, SYS_CLOSE, SYS_CONNECT, SYS_GETATTRLISTBULK, SYS_GETSOCKOPT, SYS_LISTEN, SYS_MMAP, SYS_MPROTECT, SYS_OPEN, SYS_PREAD, SYS_PREADV, SYS_READ, SYS_RECVMSG, SYS_SENDMSG, SYS_SETSOCKOPT, SYS_SOCKET, SYS_WORK_INTERVAL_CTL, SYS_WRITE};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::{vfs::RamFs, work_interval_consts::*};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_KERNELRPC_VM_PROTECT, SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::kmsg::{copyin_mach_message_from_task, copyout_mach_message_with_trailer};
use rxnu_mach::vm::{warm_file_page_cache_range, VmProt};
use rxnu_mach::wire::{finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, KernelObject, KernReturn, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::SockAddrIn;

fn frame_cls(cls: u8, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(cls, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    frame_cls(SYSCALL_CLASS_UNIX, num, a0, a1, a2, a3, a4, a5)
}

fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn call_err(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> u32 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnBsdError(c) => c,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

fn new_router_and_vfs() -> (Arc<RamFs>, Arc<XnuSyscallRouter>) {
    let vfs = RamFs::new(true);
    (vfs, XnuSyscallRouter::new(IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()))))
}

fn pack_iov(base: u64, len: usize) -> [u8; 16] {
    let mut iov = [0u8; 16];
    iov[0..8].copy_from_slice(&base.to_le_bytes());
    iov[8..16].copy_from_slice(&(len as u64).to_le_bytes());
    iov
}

fn pack_msghdr(iov_va: u64, ctrl_va: u64, ctrllen: u32) -> [u8; 48] {
    let mut mh = [0u8; 48];
    mh[16..24].copy_from_slice(&iov_va.to_le_bytes());
    mh[24..28].copy_from_slice(&1i32.to_le_bytes());
    mh[32..40].copy_from_slice(&ctrl_va.to_le_bytes());
    mh[40..44].copy_from_slice(&ctrllen.to_le_bytes());
    mh
}

#[test]
fn test_wave12_map_jit_rwx_subrange_guard_mprotect_wx_pread_and_xpcservices_attrlist() {
    let (vfs, router) = new_router_and_vfs();
    let proc = BsdProcess::spawn_new(1201, 0, Arc::clone(&vfs), false);
    let mut st = SyscallStats::default();
    let neg1 = (-1i64) as u64;
    assert_eq!(call_err(&router, &proc, bsd(SYS_MMAP, 0, 8192, 0x7, 0x1002, neg1, 0), &mut st), Errno::Eacces.code());
    let rw_va = call_ok(&router, &proc, bsd(SYS_MMAP, 0, 8192, 0x3, 0x1002, neg1, 0), &mut st) as u64;
    assert_eq!(call_err(&router, &proc, bsd(SYS_MPROTECT, rw_va, 4096, 0x7, 0, 0, 0), &mut st), Errno::Eacces.code());
    assert_eq!(call_ok(&router, &proc, frame_cls(SYSCALL_CLASS_MACH, MACH_TRAP_KERNELRPC_VM_PROTECT, 0, rw_va, 4096, 0, 0x7, 0), &mut st), KernReturn::ProtectionFailure.code() as i64);
    let jit_va = call_ok(&router, &proc, bsd(SYS_MMAP, 0, 12288, 0x7, (0x1002 | DARWIN_MAP_JIT) as u64, neg1, 0), &mut st) as u64;
    proc.task.vm.lock().write_user_bytes(jit_va, &[0x90, 0xC3]).unwrap();
    proc.task.vm.lock().write_user_bytes(jit_va + 8192, &[0xCC, 0xC3]).unwrap();
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MPROTECT, jit_va + 4096, 4096, 0x0, 0, 0, 0), &mut st), 0);
    assert_eq!(proc.task.vm.lock().read_user_bytes(jit_va + 4096, 2), Err(KernReturn::ProtectionFailure));
    assert_eq!(proc.task.vm.lock().read_user_bytes(jit_va, 2).unwrap(), vec![0x90, 0xC3]);
    assert_eq!(proc.task.vm.lock().read_user_bytes(jit_va + 8192, 2).unwrap(), vec![0xCC, 0xC3]);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MPROTECT, jit_va + 4096, 4096, 0x7, 0, 0, 0), &mut st), 0);
    proc.task.vm.lock().write_user_bytes(jit_va + 4096, &[0x48, 0x89, 0xF8, 0xC3]).unwrap();
    assert_eq!(call_ok(&router, &proc, frame_cls(SYSCALL_CLASS_MACH, MACH_TRAP_KERNELRPC_VM_PROTECT, 0, jit_va, 12288, 0, 0x7, 0), &mut st), 0);
    let blob: Vec<u8> = (0..10_240usize).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    vfs.insert_file("/usr/lib/libw12_test.dylib", blob.clone()).unwrap();
    let src = vfs.open_file_page_source("/usr/lib/libw12_test.dylib").unwrap();
    let _ = warm_file_page_cache_range(&src, 0, 3, false);
    let hits_before = dylib_cache_stats().pread_page_hits;
    let mut probe = [0u8; 6000];
    assert_eq!(cached_streaming_read_at(&src, 512, &mut probe).unwrap(), 6000);
    assert_eq!(&probe[..], &blob[512..6512]);
    assert!(dylib_cache_stats().pread_page_hits > hits_before);
    let scratch = call_ok(&router, &proc, bsd(SYS_MMAP, 0, 32768, 0x3, 0x1002, neg1, 0), &mut st) as u64;
    proc.task.vm.lock().write_user_bytes(scratch, b"/usr/lib/libw12_test.dylib\0").unwrap();
    let fd = call_ok(&router, &proc, bsd(SYS_OPEN, scratch, 0, 0, 0, 0, 0), &mut st) as u64;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_PREAD, fd, scratch + 0x1000, 9000, 500, 0, 0), &mut st), 9000);
    assert_eq!(proc.task.vm.lock().read_user_bytes(scratch + 0x1000, 9000).unwrap(), blob[500..9500]);
    let mut iov = [0u8; 32];
    iov[0..16].copy_from_slice(&pack_iov(scratch + 0x4000, 4500));
    iov[16..32].copy_from_slice(&pack_iov(scratch + 0x5200, 4500));
    proc.task.vm.lock().write_user_bytes(scratch + 0x200, &iov).unwrap();
    assert_eq!(call_ok(&router, &proc, bsd(SYS_PREADV, fd, scratch + 0x200, 2, 100, 0, 0), &mut st), 9000);
    assert_eq!(proc.task.vm.lock().read_user_bytes(scratch + 0x4000, 4500).unwrap(), blob[100..4600]);
    assert_eq!(proc.task.vm.lock().read_user_bytes(scratch + 0x5200, 4500).unwrap(), blob[4600..9100]);
    vfs.insert_file("/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/Info.plist", b"<plist/>".to_vec()).unwrap();
    proc.task.vm.lock().write_user_bytes(scratch + 0x80, b"/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices\0").unwrap();
    let dir_fd = call_ok(&router, &proc, bsd(SYS_OPEN, scratch + 0x80, 0, 0, 0, 0, 0), &mut st) as u64;
    let mut alist = [0u8; 24];
    alist[0..2].copy_from_slice(&5u16.to_le_bytes());
    alist[4..8].copy_from_slice(&0x8000_0001u32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch + 0x300, &alist).unwrap();
    assert!(call_ok(&router, &proc, bsd(SYS_GETATTRLISTBULK, dir_fd, scratch + 0x300, scratch + 0x6400, 1024, 0, 0), &mut st) >= 1);
}

#[test]
fn test_wave12_posix_spawn_pspa_au_session_benign_join_existing_session() {
    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let parent = BsdProcess::spawn_new(1210, 0, Arc::clone(&vfs), false);
    let va = parent.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW).unwrap();
    let aia = AuditInfoAddr {
        ai_auid: 501, am_success: 0xFFFF, am_failure: 0xFFFF, at_port: 0,
        at_type: AU_IPV4, at_addr: [0; 4], ai_asid: AU_ASSIGN_ASID, ai_flags: AU_SESSION_FLAG_HAS_CONSOLE_ACCESS,
    };
    parent.task.vm.lock().write_user_bytes(va, &aia.encode_48b()).unwrap();
    assert_eq!(call_ok(&router, &parent, bsd(SYS_SETAUDIT_ADDR, va, AUDITINFO_ADDR_BYTES as u64, 0, 0, 0, 0), &mut st), 0);
    let parent_asid = parent.task.current_audit_token().vals[6];
    let host_pn = parent.task.ipc.lock().insert_send_right(IpcPort::new_kobject(KernelObject::Host)).unwrap();
    for raw_pn in [0u32, host_pn.raw(), 0xDEAD] {
        let child = BsdProcess::spawn_new_with_ppid(1211 + raw_pn.min(2), 1210, 0, Arc::clone(&vfs), false);
        let mut desc = ParsedPosixSpawnArgsDesc::default();
        desc.port_actions.push(ParsedSpawnPortAction { port_type: PSPA_AU_SESSION, exception_mask: 0, new_port: raw_pn, behavior: 0, flavor: 0, which: 0 });
        apply_darwin24_posix_spawn_to_child(&parent, &child, &desc, 0o022).expect("benign PSPA_AU_SESSION");
        assert_eq!(child.task.current_audit_token().vals[6], parent_asid);
    }
    let au_pn = call_ok(&router, &parent, bsd(SYS_AUDIT_SESSION_SELF_CMD, 0, 0, 0, 0, 0, 0), &mut st) as u32;
    let au_obj = parent.task.ipc.lock().lookup_receive_or_send(PortName(au_pn)).unwrap();
    let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    let ld_pn = launchd.task.ipc.lock().insert_send_right(au_obj).unwrap();
    let xpc_child = BsdProcess::spawn_new_with_ppid(1219, 1, 0, Arc::clone(&vfs), false);
    let mut desc = ParsedPosixSpawnArgsDesc::default();
    desc.port_actions.push(ParsedSpawnPortAction { port_type: PSPA_AU_SESSION, exception_mask: 0, new_port: ld_pn.raw(), behavior: 0, flavor: 0, which: 0 });
    apply_darwin24_posix_spawn_to_child(&launchd, &xpc_child, &desc, 0o022).unwrap();
    assert_eq!(xpc_child.task.current_audit_token().vals[6], parent_asid);
}

#[test]
fn test_wave12_cross_process_work_interval_ctl_mach_port_transfer() {
    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let safari = BsdProcess::spawn_new(1221, 0, Arc::clone(&vfs), false);
    let webcontent = BsdProcess::spawn_new(1222, 0, Arc::clone(&vfs), false);
    let sva = safari.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW).unwrap();
    let wva = webcontent.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 4096, 0, VmProt::RW).unwrap();
    let cflags = WORK_INTERVAL_FLAG_JOINABLE | WORK_INTERVAL_FLAG_GROUP | WORK_INTERVAL_TYPE_FRAME_COMPOSITOR;
    let mut cp = [0u8; 16];
    cp[12..16].copy_from_slice(&cflags.to_le_bytes());
    safari.task.vm.lock().write_user_bytes(sva, &cp).unwrap();
    assert_eq!(call_ok(&router, &safari, bsd(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_CREATE2 as u64, 0, sva, 16, 0, 0), &mut st), 0);
    let parent_wi_pn = PortName(u32::from_le_bytes(safari.task.vm.lock().read_user_bytes(sva + 8, 4).unwrap().try_into().unwrap()));
    let _ = webcontent.task.ipc.lock().allocate_receive_port();
    let _ = webcontent.task.ipc.lock().allocate_receive_port();
    let inbox_pn = webcontent.task.ipc.lock().allocate_receive_port();
    let remote_pn = safari.task.ipc.lock().insert_send_right(webcontent.task.ipc.lock().lookup_receive_only(inbox_pn).unwrap()).unwrap();
    let mut pkt = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
        msgh_size: 0, msgh_remote_port: remote_pn, msgh_local_port: PortName::NULL, msgh_voucher_port: 0, msgh_id: 0x1200,
    }.encode(&mut pkt);
    pkt.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire { name: parent_wi_pn, disposition: MACH_MSG_TYPE_COPY_SEND }.encode(&mut pkt);
    finalize_mach_msg_size(&mut pkt);
    let (dst_port, qmsg) = copyin_mach_message_from_task(&safari.task, &pkt).unwrap();
    dst_port.enqueue_kmsg(qmsg).unwrap();
    let (dq, member, ctx) = webcontent.task.ipc.lock().try_recv_kmsg_from_port_or_pset(inbox_pn).unwrap().unwrap();
    let wire = copyout_mach_message_with_trailer(&webcontent.task, dq, member, ctx, 256, 0, 0).ok().unwrap();
    let child_wi_raw = u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
    assert_ne!(child_wi_raw, parent_wi_pn.raw());
    assert_eq!(call_ok(&router, &webcontent, bsd(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_GET_FLAGS as u64, child_wi_raw as u64, wva, 4, 0, 0), &mut st), 0);
    assert_eq!(u32::from_le_bytes(webcontent.task.vm.lock().read_user_bytes(wva, 4).unwrap().try_into().unwrap()), cflags);
    webcontent.task.vm.lock().write_user_bytes(wva + 16, &child_wi_raw.to_le_bytes()).unwrap();
    assert_eq!(call_ok(&router, &webcontent, bsd(SYS_WORK_INTERVAL_CTL, WORK_INTERVAL_OPERATION_JOIN as u64, 0, wva + 16, 4, 0, 0), &mut st), 0);
    assert!(thread_effective_priority(webcontent.main_tid()) >= BASEPRI_USER_INTERACTIVE);
}

#[test]
fn test_wave12_loopback_127_0_0_1_large_multi_chunk_http_and_so_nosigpipe() {
    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let proc = BsdProcess::spawn_new(1230, 0, Arc::clone(&vfs), false);
    let va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 131_072, 0, VmProt::RW).unwrap();
    let srv = call_ok(&router, &proc, bsd(SYS_SOCKET, 2, 1, 0, 0, 0, 0), &mut st) as u64;
    let cli = call_ok(&router, &proc, bsd(SYS_SOCKET, 2, 1, 0, 0, 0, 0), &mut st) as u64;
    proc.task.vm.lock().write_user_bytes(va, &SockAddrIn { ip: [127, 0, 0, 1], port: 18088 }.encode_darwin()).unwrap();
    assert_eq!(call_ok(&router, &proc, bsd(SYS_BIND, srv, va, 16, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_LISTEN, srv, 8, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CONNECT, cli, va, 16, 0, 0, 0), &mut st), 0);
    let acc = call_ok(&router, &proc, bsd(SYS_ACCEPT, srv, 0, 0, 0, 0, 0), &mut st) as u64;
    proc.task.vm.lock().write_user_bytes(va + 32, &1i32.to_le_bytes()).unwrap();
    proc.task.vm.lock().write_user_bytes(va + 40, &4u32.to_le_bytes()).unwrap();
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SETSOCKOPT, cli, 0xFFFF, 0x1022, va + 32, 4, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_GETSOCKOPT, cli, 0xFFFF, 0x1022, va + 36, va + 40, 0), &mut st), 0);
    assert_eq!(i32::from_le_bytes(proc.task.vm.lock().read_user_bytes(va + 36, 4).unwrap().try_into().unwrap()), 1);
    let body: Vec<u8> = (0..196_608usize).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
    let (tx_va, rx_va) = (va + 0x1000, va + 0x10000);
    let (mut sent_total, mut recv_out) = (0usize, Vec::with_capacity(body.len()));
    while recv_out.len() < body.len() {
        for _ in 0..3 {
            if sent_total >= body.len() { break; }
            let chunk = (body.len() - sent_total).min(16_384);
            proc.task.vm.lock().write_user_bytes(tx_va, &body[sent_total..sent_total + chunk]).unwrap();
            let n = call_ok(&router, &proc, bsd(SYS_WRITE, acc, tx_va, chunk as u64, 0, 0, 0), &mut st) as usize;
            assert!(n > 0);
            sent_total += n;
        }
        while recv_out.len() < sent_total {
            let ask = (sent_total - recv_out.len()).min(32_768);
            let n = call_ok(&router, &proc, bsd(SYS_READ, cli, rx_va, ask as u64, 0, 0, 0), &mut st) as usize;
            assert!(n > 0);
            recv_out.extend_from_slice(&proc.task.vm.lock().read_user_bytes(rx_va, n).unwrap());
        }
    }
    assert_eq!(recv_out, body);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, acc, 0, 0, 0, 0, 0), &mut st), 0);
    proc.task.vm.lock().write_user_bytes(tx_va, b"FIN").unwrap();
    assert_eq!(call_err(&router, &proc, bsd(SYS_WRITE, cli, tx_va, 3, 0, 0, 0), &mut st), Errno::Epipe.code());
    assert!(!proc.signals.lock().has_any_pending_raw());
}

#[test]
fn test_wave12_af_unix_connect_back_to_back_scm_rights_framing_and_zero_byte_cmsg() {
    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let proc = BsdProcess::spawn_new(1240, 0, Arc::clone(&vfs), false);
    let va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW).unwrap();
    vfs.insert_file("/tmp/w12_alpha.txt", b"ALPHA_FD".to_vec()).unwrap();
    vfs.insert_file("/tmp/w12_beta.txt", b"BETA_FD".to_vec()).unwrap();
    proc.task.vm.lock().write_user_bytes(va, b"/tmp/w12_alpha.txt\0").unwrap();
    proc.task.vm.lock().write_user_bytes(va + 64, b"/tmp/w12_beta.txt\0").unwrap();
    let fd_a = call_ok(&router, &proc, bsd(SYS_OPEN, va, 0, 0, 0, 0, 0), &mut st) as i32;
    let fd_b = call_ok(&router, &proc, bsd(SYS_OPEN, va + 64, 0, 0, 0, 0, 0), &mut st) as i32;
    let srv = call_ok(&router, &proc, bsd(SYS_SOCKET, 1, 1, 0, 0, 0, 0), &mut st) as u64;
    let cli = call_ok(&router, &proc, bsd(SYS_SOCKET, 1, 1, 0, 0, 0, 0), &mut st) as u64;
    let mut sun = [0u8; 106];
    let sp = b"/tmp/w12_webkit_ipc.sock";
    sun[0] = 106;
    sun[1] = 1;
    sun[2..2 + sp.len()].copy_from_slice(sp);
    proc.task.vm.lock().write_user_bytes(va + 0x100, &sun).unwrap();
    assert_eq!(call_ok(&router, &proc, bsd(SYS_BIND, srv, va + 0x100, 106, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_LISTEN, srv, 4, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CONNECT, cli, va + 0x100, 106, 0, 0, 0), &mut st), 0);
    let acc = call_ok(&router, &proc, bsd(SYS_ACCEPT, srv, 0, 0, 0, 0, 0), &mut st) as u64;
    let write_send_msg = |slot_va: u64, data: &[u8], pass_fd: i32| -> u64 {
        let (data_va, iov_va, cmsg_va, mh_va) = (slot_va, slot_va + 64, slot_va + 96, slot_va + 128);
        let mut cmsg = [0u8; 16];
        cmsg[0..4].copy_from_slice(&16u32.to_le_bytes());
        cmsg[4..8].copy_from_slice(&0xFFFFi32.to_le_bytes());
        cmsg[8..12].copy_from_slice(&1i32.to_le_bytes());
        cmsg[12..16].copy_from_slice(&pass_fd.to_le_bytes());
        let mut vm = proc.task.vm.lock();
        if !data.is_empty() { vm.write_user_bytes(data_va, data).unwrap(); }
        vm.write_user_bytes(iov_va, &pack_iov(data_va, data.len())).unwrap();
        vm.write_user_bytes(cmsg_va, &cmsg).unwrap();
        vm.write_user_bytes(mh_va, &pack_msghdr(iov_va, cmsg_va, 16)).unwrap();
        mh_va
    };
    let mh1 = write_send_msg(va + 0x400, b"MSG1", fd_a);
    let mh2 = write_send_msg(va + 0x600, b"MSG2", fd_b);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SENDMSG, cli, mh1, 0, 0, 0, 0), &mut st), 4);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SENDMSG, cli, mh2, 0, 0, 0, 0), &mut st), 4);
    let recv_one = |st_ref: &mut SyscallStats| -> (Vec<u8>, i32) {
        let (rbuf_va, riov_va, rctrl_va, rmh_va) = (va + 0x1000, va + 0x1100, va + 0x1140, va + 0x1180);
        {
            let mut vm = proc.task.vm.lock();
            vm.write_user_bytes(riov_va, &pack_iov(rbuf_va, 64)).unwrap();
            vm.write_user_bytes(rctrl_va, &[0u8; 32]).unwrap();
            vm.write_user_bytes(rmh_va, &pack_msghdr(riov_va, rctrl_va, 32)).unwrap();
        }
        let n = call_ok(&router, &proc, bsd(SYS_RECVMSG, acc, rmh_va, 0, 0, 0, 0), st_ref) as usize;
        let out_mh = proc.task.vm.lock().read_user_bytes(rmh_va, 48).unwrap();
        assert_eq!(u32::from_le_bytes(out_mh[40..44].try_into().unwrap()), 16);
        let ctrl = proc.task.vm.lock().read_user_bytes(rctrl_va, 16).unwrap();
        let rfd = i32::from_le_bytes(ctrl[12..16].try_into().unwrap());
        let data = if n > 0 { proc.task.vm.lock().read_user_bytes(rbuf_va, n).unwrap() } else { Vec::new() };
        (data, rfd)
    };
    let (d1, rfd1) = recv_one(&mut st);
    let (d2, rfd2) = recv_one(&mut st);
    assert_eq!((d1.as_slice(), d2.as_slice()), (&b"MSG1"[..], &b"MSG2"[..]));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_PREAD, rfd1 as u64, va + 0x2000, 8, 0, 0, 0), &mut st), 8);
    assert_eq!(proc.task.vm.lock().read_user_bytes(va + 0x2000, 8).unwrap(), b"ALPHA_FD");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_PREAD, rfd2 as u64, va + 0x2020, 7, 0, 0, 0), &mut st), 7);
    assert_eq!(proc.task.vm.lock().read_user_bytes(va + 0x2020, 7).unwrap(), b"BETA_FD");
    let mh0 = write_send_msg(va + 0x800, &[], fd_a);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SENDMSG, cli, mh0, 0, 0, 0, 0), &mut st), 0);
    let (d0, rfd3) = recv_one(&mut st);
    assert!(d0.is_empty());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_PREAD, rfd3 as u64, va + 0x2040, 8, 0, 0, 0), &mut st), 8);
    assert_eq!(proc.task.vm.lock().read_user_bytes(va + 0x2040, 8).unwrap(), b"ALPHA_FD");
}

#[test]
fn test_wave12_necp_macos15_sockaddr_in_tlv_and_copy_client_update_enoent() {
    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let proc = BsdProcess::spawn_new(1250, 0, Arc::clone(&vfs), false);
    let va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 8192, 0, VmProt::RW).unwrap();
    let obs_flags = (NECP_OPEN_FLAG_OBSERVER | NECP_OPEN_FLAG_PUSH_OBSERVER) as u64;
    let obs_fd = call_ok(&router, &proc, bsd(SYS_NECP_OPEN, obs_flags, 0, 0, 0, 0, 0), &mut st) as u64;
    let cli_fd = call_ok(&router, &proc, bsd(SYS_NECP_OPEN, 0, 0, 0, 0, 0, 0), &mut st) as u64;
    let mut tlvs = Vec::new();
    append_necp_tlv(&mut tlvs, NECP_POLICY_CONDITION_IP_PROTOCOL, &NECP_IPPROTO_TCP.to_le_bytes());
    append_necp_tlv(&mut tlvs, NECP_POLICY_CONDITION_LOCAL_ADDR, &SockAddrIn { ip: [127, 0, 0, 1], port: 54321 }.encode_darwin());
    append_necp_tlv(&mut tlvs, NECP_POLICY_CONDITION_REMOTE_ADDR, &SockAddrIn { ip: [127, 0, 0, 1], port: 443 }.encode_darwin());
    proc.task.vm.lock().write_user_bytes(va, &tlvs).unwrap();
    assert_eq!(call_ok(&router, &proc, bsd(SYS_NECP_MATCH_POLICY, va, tlvs.len() as u64, va + 0x200, 0, 0, 0), &mut st), 0);
    let agg = NecpAggregateResult::from_bytes(&proc.task.vm.lock().read_user_bytes(va + 0x200, NECP_AGGREGATE_RESULT_BYTES).unwrap()).unwrap();
    assert_eq!(agg.policy_result, NECP_KERNEL_POLICY_RESULT_PASS);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_NECP_CLIENT_ACTION, cli_fd, NECP_CLIENT_ACTION_ADD as u64, va + 0x300, 16, va, tlvs.len() as u64), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_NECP_CLIENT_ACTION, cli_fd, NECP_CLIENT_ACTION_COPY_RESULT as u64, va + 0x300, 16, va + 0x340, 24), &mut st), NECP_AGGREGATE_RESULT_BYTES as i64);
    assert_eq!(NECP_CLIENT_ACTION_COPY_CLIENT_UPDATE, 15);
    assert_eq!(NECP_CLIENT_ACTION_REQUEST_NEXUS_INSTANCE, 6);
    assert_eq!(call_err(&router, &proc, bsd(SYS_NECP_CLIENT_ACTION, obs_fd, NECP_CLIENT_ACTION_COPY_CLIENT_UPDATE as u64, va + 0x400, 16, va + 0x440, 64), &mut st), Errno::Enoent.code());
    assert_eq!(call_err(&router, &proc, bsd(SYS_NECP_CLIENT_ACTION, cli_fd, NECP_CLIENT_ACTION_COPY_CLIENT_UPDATE as u64, va + 0x400, 16, va + 0x440, 64), &mut st), Errno::Enoent.code());
    assert_eq!(call_err(&router, &proc, bsd(SYS_NECP_CLIENT_ACTION, obs_fd, NECP_CLIENT_ACTION_REQUEST_NEXUS_INSTANCE as u64, va + 0x300, 16, va + 0x440, 64), &mut st), Errno::Enoent.code());
    assert_eq!(call_err(&router, &proc, bsd(SYS_NECP_CLIENT_ACTION, cli_fd, NECP_CLIENT_ACTION_REQUEST_NEXUS_INSTANCE as u64, va + 0x300, 16, va + 0x440, 64), &mut st), Errno::Enoent.code());
}

#[test]
fn test_wave12_darwin24_sandbox_bytecode_container_extensions_and_proc_info() {
    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let cmgrd = BsdProcess::spawn_new(1261, 0, Arc::clone(&vfs), false);
    let secinit = BsdProcess::spawn_new(1262, 0, Arc::clone(&vfs), false);
    let safari = BsdProcess::spawn_new(1263, 0, Arc::clone(&vfs), false);
    *safari.exec_path.lock() = alloc::string::String::from(
        "/System/Cryptexes/App/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent",
    );
    safari.code_sig.lock().identity = alloc::string::String::from("com.apple.Safari");

    let cva = cmgrd.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW).unwrap();
    let sva = secinit.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW).unwrap();
    let ava = safari.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW).unwrap();
    cmgrd.task.vm.lock().write_user_bytes(cva, b"Sandbox\0").unwrap();
    secinit.task.vm.lock().write_user_bytes(sva, b"Sandbox\0").unwrap();
    safari.task.vm.lock().write_user_bytes(ava, b"Sandbox\0").unwrap();

    // 1. Before container creation: `call = 4` & `call = 51` (`which = 0` & `which = 1`) MUST return `ENOENT`!
    let mut q40 = [0u8; 40];
    q40[0..8].copy_from_slice(&(safari.pid as i64).to_le_bytes());
    q40[16..24].copy_from_slice(&(cva + 0x400).to_le_bytes());
    q40[24..32].copy_from_slice(&1024u64.to_le_bytes());
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x100, &q40).unwrap();
    assert_eq!(
        call_err(&router, &cmgrd, bsd(SYS_MAC_SYSCALL, cva, SANDBOX_DARWIN24_CONTAINER_PATH as u64, cva + 0x100, 0, 0, 0), &mut st),
        Errno::Enoent.code()
    );

    let mut p51 = [0u8; 40];
    p51[0..8].copy_from_slice(&SANDBOX_PROC_INFO_PROFILENAME.to_le_bytes());
    p51[8..16].copy_from_slice(&(safari.pid as i64).to_le_bytes());
    p51[24..32].copy_from_slice(&(sva + 0x400).to_le_bytes());
    p51[32..40].copy_from_slice(&(sva + 0x3F0).to_le_bytes());
    secinit.task.vm.lock().write_user_bytes(sva + 0x3F0, &64u64.to_le_bytes()).unwrap();
    secinit.task.vm.lock().write_user_bytes(sva + 0x100, &p51).unwrap();
    assert_eq!(
        call_err(&router, &secinit, bsd(SYS_MAC_SYSCALL, sva, SANDBOX_DARWIN24_PROC_GET_INFO as u64, sva + 0x100, 0, 0, 0), &mut st),
        Errno::Enoent.code()
    );

    // 2. `call = 67` (`_sandbox_get_container_expected`) writes 0u64 to both pointers
    safari.task.vm.lock().write_user_bytes(ava + 0x300, &0xFFu64.to_le_bytes()).unwrap();
    safari.task.vm.lock().write_user_bytes(ava + 0x308, &0xFFu64.to_le_bytes()).unwrap();
    let mut g67 = [0u8; 16];
    g67[0..8].copy_from_slice(&(ava + 0x300).to_le_bytes());
    g67[8..16].copy_from_slice(&(ava + 0x308).to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x200, &g67).unwrap();
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_GET_CONTAINER_EXPECTED as u64, ava + 0x200, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(u64::from_le_bytes(safari.task.vm.lock().read_user_bytes(ava + 0x300, 8).unwrap().try_into().unwrap()), 0);

    // 3. `containermanagerd` registers signing-ID (`call = 13`) & audit-token (`call = 66`) container path
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x800, b"com.apple.Safari\0").unwrap();
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x900, b"/var/root/Library/Containers/com.apple.Safari/Data\0").unwrap();
    let mut s13 = [0u8; 32];
    s13[0..8].copy_from_slice(&(cva + 0x800).to_le_bytes());
    s13[8..16].copy_from_slice(&(cva + 0x900).to_le_bytes());
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x200, &s13).unwrap();
    assert_eq!(
        call_ok(&router, &cmgrd, bsd(SYS_MAC_SYSCALL, cva, SANDBOX_DARWIN24_SET_CONTAINER_FOR_SIGNING_ID as u64, cva + 0x200, 0, 0, 0), &mut st),
        0
    );
    let mut s66 = [0u8; 24];
    s66[0..8].copy_from_slice(&(safari.pid as i64).to_le_bytes());
    s66[16..24].copy_from_slice(&(cva + 0x900).to_le_bytes());
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x240, &s66).unwrap();
    assert_eq!(
        call_ok(&router, &cmgrd, bsd(SYS_MAC_SYSCALL, cva, SANDBOX_DARWIN24_SET_CONTAINER_FOR_AUDIT_TOKEN as u64, cva + 0x240, 0, 0, 0), &mut st),
        0
    );

    // 4. `secinitd` issues generic `"com.apple.sandbox.container"` extension (`call = 5`, `data_ptr = 0`)
    secinit.task.vm.lock().write_user_bytes(sva + 0x800, format!("{}\0", SANDBOX_CONTAINER_EXT_CLASS).as_bytes()).unwrap();
    let mut i5 = [0u8; 56];
    i5[0..8].copy_from_slice(&(sva + 0x800).to_le_bytes());
    i5[32..40].copy_from_slice(&(sva + 0x1000).to_le_bytes());
    i5[40..48].copy_from_slice(&(safari.pid as i64).to_le_bytes());
    secinit.task.vm.lock().write_user_bytes(sva + 0x200, &i5).unwrap();
    assert_eq!(
        call_ok(&router, &secinit, bsd(SYS_MAC_SYSCALL, sva, SANDBOX_DARWIN24_EXTENSION_ISSUE as u64, sva + 0x200, 0, 0, 0), &mut st),
        0
    );
    let issued_tok = secinit.task.vm.lock().read_user_cstring(sva + 0x1000, 2048).unwrap();
    assert!(issued_tok.starts_with("rxnu-sbx-v1:com.apple.sandbox.container:*:"));

    // 5. `safari` applies compiled bytecode + container root (`call = 0`, 32-byte Darwin 24 ABI) & consumes extension (`call = 6`)
    let croot = b"/private/var/root/Library/Containers/com.apple.Safari/Data\0";
    safari.task.vm.lock().write_user_bytes(ava + 0x1000, &[0x00, 0x02, 0xAA, 0x55, 0x10, 0x20, 0x30, 0x40]).unwrap();
    safari.task.vm.lock().write_user_bytes(ava + 0x1100, croot).unwrap();
    let mut a0 = [0u8; 32];
    a0[0..8].copy_from_slice(&(ava + 0x1000).to_le_bytes());
    a0[8..16].copy_from_slice(&8u64.to_le_bytes());
    a0[16..24].copy_from_slice(&(ava + 0x1100).to_le_bytes());
    a0[24..32].copy_from_slice(&(croot.len() as u64).to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x400, &a0).unwrap();
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_SYSCALL_APPLY as u64, ava + 0x400, 0, 0, 0), &mut st),
        0
    );

    let tok_b = alloc::format!("{}\0", issued_tok).into_bytes();
    safari.task.vm.lock().write_user_bytes(ava + 0x1400, &tok_b).unwrap();
    let mut c6 = [0u8; 24];
    c6[0..8].copy_from_slice(&(ava + 0x1400).to_le_bytes());
    c6[8..16].copy_from_slice(&(tok_b.len() as u64).to_le_bytes());
    c6[16..24].copy_from_slice(&(ava + 0x1600).to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x440, &c6).unwrap();
    // CRITICAL: `_sandbox_extension_consume` (`call = 6`) MUST return `0` in RAX and write `handle >= 1`!
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_EXTENSION_CONSUME as u64, ava + 0x440, 0, 0, 0), &mut st),
        0
    );
    let handle = i64::from_le_bytes(safari.task.vm.lock().read_user_bytes(ava + 0x1600, 8).unwrap().try_into().unwrap());
    assert!(handle >= 1);

    // 6. Both `safari` (`pid=0`) and `secinitd` (`pid=safari.pid`) read back canonical container path (`call = 4`) & profilename (`call = 51`)
    let mut self_q40 = [0u8; 40];
    self_q40[16..24].copy_from_slice(&(ava + 0x2000).to_le_bytes());
    self_q40[24..32].copy_from_slice(&1024u64.to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x500, &self_q40).unwrap();
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_CONTAINER_PATH as u64, ava + 0x500, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        safari.task.vm.lock().read_user_cstring(ava + 0x2000, 1024).unwrap(),
        "/private/var/root/Library/Containers/com.apple.Safari/Data"
    );

    secinit.task.vm.lock().write_user_bytes(sva + 0x3F0, &64u64.to_le_bytes()).unwrap();
    assert_eq!(
        call_ok(&router, &secinit, bsd(SYS_MAC_SYSCALL, sva, SANDBOX_DARWIN24_PROC_GET_INFO as u64, sva + 0x100, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(secinit.task.vm.lock().read_user_cstring(sva + 0x400, 64).unwrap(), "com.apple.app-sandbox");

    p51[0..8].copy_from_slice(&SANDBOX_PROC_INFO_CONTAINER.to_le_bytes());
    secinit.task.vm.lock().write_user_bytes(sva + 0x3F0, &128u64.to_le_bytes()).unwrap();
    secinit.task.vm.lock().write_user_bytes(sva + 0x100, &p51).unwrap();
    assert_eq!(
        call_ok(&router, &secinit, bsd(SYS_MAC_SYSCALL, sva, SANDBOX_DARWIN24_PROC_GET_INFO as u64, sva + 0x100, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        secinit.task.vm.lock().read_user_cstring(sva + 0x400, 128).unwrap(),
        "/private/var/root/Library/Containers/com.apple.Safari/Data"
    );

    // 7. `_sandbox_note` (`call = 3`) & `_sandbox_extension_release` (`call = 7` / `80`) succeed cleanly
    assert_eq!(call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_SYSCALL_NOTE as u64, 0, 0, 0, 0), &mut st), 0);
    let mut r80 = [0u8; 32];
    r80[0..8].copy_from_slice(&handle.to_le_bytes());
    r80[24..32].copy_from_slice(&(ava + 0x1700).to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x600, &r80).unwrap();
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_EXTENSION_RELEASE_LAST as u64, ava + 0x600, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(safari.task.vm.lock().read_user_bytes(ava + 0x1700, 1).unwrap()[0], 1);
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_EXTENSION_RELEASE as u64, ava + 0x600, 0, 0, 0), &mut st),
        0
    );
}

#[test]
fn test_wave12_staged_container_directory_subtree_rename_platforminfo_and_protected_container() {
    use rxnu_bsd::macos_cli_clang_git::decode_darwin24_posix_spawn_args_desc;
    use rxnu_bsd::macos_cli_clang_git_consts::PSA_MAX_BYTES;
    use rxnu_bsd::sandbox_consts::{
        SANDBOX_DARWIN24_CHECK_PROTECTED_APP_CONTAINER,
        SANDBOX_DARWIN24_REGISTER_APP_CONTAINER,
        SANDBOX_DARWIN24_UNREGISTER_APP_CONTAINER,
    };
    use rxnu_bsd::syscall::consts::{SYS_PROC_INFO, SYS_RENAME, SYS_RENAMEATX_NP};
    use rxnu_bsd::syscall::proc_info_consts::{
        DARWIN_PLATFORM_MACOS, PROC_INFO_CALL_PIDINFO, PROC_PIDPLATFORMINFO,
    };
    use rxnu_bsd::vfs::RENAME_SWAP_DARWIN;

    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let proc = BsdProcess::spawn_new(1280, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 65536, 0, VmProt::RW)
        .unwrap();

    // 1. Staged container tree with nested `.com.apple.containermanagerd.metadata.plist`, `Data/Library/Preferences`, & symlink
    let staged = "/private/var/root/Library/ContainerManager/Staging/tmp_safari";
    let final_dir = "/private/var/root/Library/Containers/com.apple.Safari";
    let meta_bytes = b"bplist00_MCMMetadataIdentifier_com.apple.Safari".to_vec();
    vfs.insert_file(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", staged), meta_bytes.clone()).unwrap();
    vfs.insert_file(&alloc::format!("{}/Data/Library/Preferences/com.apple.Safari.plist", staged), b"<dict/>".to_vec()).unwrap();
    vfs.insert_symlink(&alloc::format!("{}/Data/Desktop", staged), "../../../Desktop").unwrap();
    vfs.set_path_bsd_flags(&alloc::format!("{}/Data", staged), 0x0000_8000, false).unwrap();

    proc.task.vm.lock().write_user_bytes(va, alloc::format!("{}\0", staged).as_bytes()).unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x200, alloc::format!("{}\0", final_dir).as_bytes()).unwrap();
    assert_eq!(call_ok(&router, &proc, bsd(SYS_RENAME, va, va + 0x200, 0, 0, 0, 0), &mut st), 0);

    assert!(vfs.stat_path_ex(staged, false).is_err());
    assert!(vfs.stat_path_ex(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", staged), false).is_err());
    assert_eq!(
        vfs.read_file_bytes(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", final_dir)).unwrap().as_slice(),
        meta_bytes.as_slice()
    );
    assert_eq!(
        vfs.read_file_bytes(&alloc::format!("{}/Data/Library/Preferences/com.apple.Safari.plist", final_dir)).unwrap().as_slice(),
        &b"<dict/>"[..]
    );
    assert_eq!(
        vfs.readlink(&alloc::format!("{}/Data/Desktop", final_dir)).unwrap(),
        "../../../Desktop"
    );
    assert_eq!(vfs.get_path_bsd_flags(&alloc::format!("{}/Data", final_dir), false), 0x0000_8000);

    // Non-empty destination directory returns `ENOTEMPTY`, and self-descendant returns `EINVAL`
    let staged2 = "/private/var/root/Library/ContainerManager/Staging/tmp_safari_v2";
    vfs.insert_file(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", staged2), b"V2_META".to_vec()).unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x400, alloc::format!("{}\0", staged2).as_bytes()).unwrap();
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_RENAME, va + 0x400, va + 0x200, 0, 0, 0, 0), &mut st),
        Errno::Enotempty.code()
    );
    proc.task.vm.lock().write_user_bytes(va + 0x600, alloc::format!("{}/Data/Sub\0", final_dir).as_bytes()).unwrap();
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_RENAME, va + 0x200, va + 0x600, 0, 0, 0, 0), &mut st),
        Errno::Einval.code()
    );

    // `RENAME_SWAP_DARWIN` (`renamex_np` / `renameatx_np`) atomically swaps two populated container directory subtrees!
    let at_fdcwd = (-2i32) as u64;
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_RENAMEATX_NP, at_fdcwd, va + 0x400, at_fdcwd, va + 0x200, RENAME_SWAP_DARWIN as u64, 0), &mut st),
        0
    );
    assert_eq!(
        vfs.read_file_bytes(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", final_dir)).unwrap().as_slice(),
        &b"V2_META"[..]
    );
    assert_eq!(
        vfs.read_file_bytes(&alloc::format!("{}/.com.apple.containermanagerd.metadata.plist", staged2)).unwrap().as_slice(),
        meta_bytes.as_slice()
    );

    // 2. `PROC_PIDPLATFORMINFO` (`flavor = 30`) returns `4` bytes with `DARWIN_PLATFORM_MACOS = 1u32`!
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, proc.pid as u64, PROC_PIDPLATFORMINFO as u64, 0, va + 0x1000, 4), &mut st),
        4
    );
    let plat = u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(va + 0x1000, 4).unwrap().try_into().unwrap());
    assert_eq!(plat, DARWIN_PLATFORM_MACOS);

    // 3. `O_SEARCH` (`0x40100000`) directory FD + Darwin 24 Sandbox selectors `75, 77, 76`
    let o_search: u64 = 0x4010_0000;
    let dir_fd = call_ok(&router, &proc, bsd(SYS_OPEN, va + 0x200, o_search, 0, 0, 0, 0), &mut st) as i64;
    proc.task.vm.lock().write_user_bytes(va + 0x1200, b"Sandbox\0").unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x1220, &dir_fd.to_le_bytes()).unwrap();
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, va + 0x1200, SANDBOX_DARWIN24_REGISTER_APP_CONTAINER as u64, va + 0x1220, 0, 0, 0), &mut st),
        0
    );
    let mut chk = [0u8; 16];
    chk[0..8].copy_from_slice(&dir_fd.to_le_bytes());
    chk[8..16].copy_from_slice(&(va + 0x1260).to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va + 0x1240, &chk).unwrap();
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, va + 0x1200, SANDBOX_DARWIN24_CHECK_PROTECTED_APP_CONTAINER as u64, va + 0x1240, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(u64::from_le_bytes(proc.task.vm.lock().read_user_bytes(va + 0x1260, 8).unwrap().try_into().unwrap()), 1);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, va + 0x1200, SANDBOX_DARWIN24_UNREGISTER_APP_CONTAINER as u64, va + 0x1220, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, va + 0x1200, SANDBOX_DARWIN24_CHECK_PROTECTED_APP_CONTAINER as u64, va + 0x1240, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(u64::from_le_bytes(proc.task.vm.lock().read_user_bytes(va + 0x1260, 8).unwrap().try_into().unwrap()), 0);

    // 4. `PSA_MAX_BYTES == 1_048_576` accepts `attr_size > 4096` (`8192` bytes) cleanly
    assert_eq!(PSA_MAX_BYTES, 1_048_576);
    let mut psad = [0u8; 48];
    psad[0..8].copy_from_slice(&8192u64.to_le_bytes());
    psad[8..16].copy_from_slice(&(va + 0x2000).to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va + 0x1800, &psad).unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x2000, &[0u8; 4096]).unwrap();
    let parsed = decode_darwin24_posix_spawn_args_desc(&mut proc.task.vm.lock(), va + 0x1800).unwrap();
    assert_eq!(parsed.attr.flags, 0);
}

#[test]
fn test_wave12_hitoolbox_thread_suspend_resume_mig_3605_3606_and_scheduler_filter() {
    use rxnu_bsd::sched::smp_preempt::SmpPreemptBalancer;
    use rxnu_bsd::sched::{SchedProcState, ScheduledProcess};
    use rxnu_hal::arch::SavedRing3Context;
    use rxnu_mach::wire::MACH_MSG_TYPE_MAKE_SEND_ONCE;
    use rxnu_mig_iokit::consts::{
        MIG_THREAD_ABORT, MIG_THREAD_ABORT_SAFELY, MIG_THREAD_INFO, MIG_THREAD_RESUME,
        MIG_THREAD_SUSPEND, MIG_THREAD_TERMINATE,
    };

    let (vfs, router) = new_router_and_vfs();
    let proc = BsdProcess::spawn_new(1299, 0, Arc::clone(&vfs), false);
    let mig = router.mig_server_ref();
    mig.register_task(&proc.task);

    let main_tid = proc.main_tid();
    let bg_tid = ((proc.pid as u64) << 16) | 0x000e;
    let bg_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
            pid: proc.pid,
            tid: bg_tid,
        }))
        .unwrap();
    let reply_port = proc.task.ipc.lock().allocate_receive_port();

    let send_thread_mig = |msgh_id: i32, extra_words: &[u32]| -> Vec<u8> {
        let mut pkt = Vec::with_capacity(64);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: bg_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id,
        }
        .encode(&mut pkt);
        if !extra_words.is_empty() {
            pkt.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
            for &w in extra_words {
                pkt.extend_from_slice(&w.to_le_bytes());
            }
        }
        finalize_mach_msg_size(&mut pkt);
        mig.handle_request_packet(&proc.task, &pkt)
    };

    let read_kr = |rep: &[u8]| -> i32 {
        assert!(rep.len() >= 36, "unexpected MIG reply len={}", rep.len());
        i32::from_le_bytes([rep[32], rep[33], rep[34], rep[35]])
    };

    assert!(!proc.task.is_task_or_thread_suspended(main_tid));
    assert!(!proc.task.is_task_or_thread_suspended(bg_tid));

    // `MIG 3605` (`thread_suspend`), `MIG 3607` (`thread_abort`), `MIG 3608` (`thread_abort_safely`)
    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_SUSPEND, &[])), 0);
    assert_eq!(proc.task.thread_suspend_count(bg_tid), 1);
    assert!(proc.task.is_task_or_thread_suspended(bg_tid));
    assert!(!proc.task.is_task_or_thread_suspended(main_tid));
    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_ABORT, &[])), 0);
    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_ABORT_SAFELY, &[])), 0);

    // `THREAD_BASIC_INFO` (`flavor = 3`) reports `TH_STATE_HALTED = 5` and `suspend_count = 1`
    let info_rep = send_thread_mig(MIG_THREAD_INFO, &[3, 10]);
    assert_eq!(read_kr(&info_rep), 0);
    assert_eq!(u32::from_le_bytes(info_rep[64..68].try_into().unwrap()), 5);
    assert_eq!(u32::from_le_bytes(info_rep[72..76].try_into().unwrap()), 1);

    // Scheduler run-queue skips suspended `bg_tid` while still dispatching `main_tid`!
    let dummy_ctx = SavedRing3Context::new_entry(0x1000, 0x2000, 0, proc.cr3_phys());
    let tasks = alloc::vec![
        ScheduledProcess {
            proc: Arc::clone(&proc),
            tid: main_tid,
            is_main_thread: true,
            ctx: dummy_ctx,
            state: SchedProcState::Ready,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        },
        ScheduledProcess {
            proc: Arc::clone(&proc),
            tid: bg_tid,
            is_main_thread: false,
            ctx: dummy_ctx,
            state: SchedProcState::Ready,
            preemptions_taken: 0,
            syscalls_made: 0,
            io_wait_deadline_ns: None,
            sleep_is_post_syscall: false,
        },
    ];
    let mut bal = SmpPreemptBalancer::with_online_cpus(2);
    assert_eq!(bal.select_next_ready_task_for_cpu(0, &tasks, 0).map(|x| x.0), Some(0));
    assert_eq!(bal.select_next_ready_task_for_cpu(1, &tasks[1..], usize::MAX), None);

    // `MIG 3606` (`thread_resume`) restores `bg_tid` to runnable; `MIG 3600` (`thread_terminate`) parks it again!
    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_RESUME, &[])), 0);
    assert_eq!(proc.task.thread_suspend_count(bg_tid), 0);
    assert!(!proc.task.is_task_or_thread_suspended(bg_tid));
    assert_eq!(bal.select_next_ready_task_for_cpu(1, &tasks[1..], usize::MAX).map(|x| x.0), Some(0));

    assert_eq!(read_kr(&send_thread_mig(MIG_THREAD_TERMINATE, &[])), 0);
    assert!(proc.task.is_task_or_thread_suspended(bg_tid));
    proc.task.clear_suspended_threads();
    assert!(!proc.task.is_task_or_thread_suspended(bg_tid));
}
