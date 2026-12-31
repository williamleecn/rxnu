//! Wave 12 (`Phase XLVIII`) Host Integration Tests (`tests/` only): `MAP_JIT` `RWX` + sub-range
//! `PROT_NONE`/`RWX` `mprotect` + `W^X` (`EACCES`), `XPCServices` `getattrlistbulk`, zero-alloc
//! `SYS_PREAD`/`SYS_PREADV` + `GLOBAL_FILE_PAGE_CACHE`, `PSPA_AU_SESSION`, cross-process
//! `work_interval_ctl`, `127.0.0.1` `192 KiB` HTTP + `SO_NOSIGPIPE`, `AF_UNIX` `SCM_RIGHTS`, & `NECP`.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{sync::Arc, vec::Vec};
use rio_kit::IoRegistry;
use rxnu_bsd::bsm_audit::AuditInfoAddr;
use rxnu_bsd::bsm_audit_consts::{
    AUDITINFO_ADDR_BYTES, AU_ASSIGN_ASID, AU_IPV4, AU_SESSION_FLAG_HAS_CONSOLE_ACCESS,
    SYS_AUDIT_SESSION_SELF_CMD, SYS_SETAUDIT_ADDR,
};
use rxnu_bsd::dylib_cache::{cached_streaming_read_at, dylib_cache_stats};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macos_cli_clang_git::{
    apply_darwin24_posix_spawn_to_child, ParsedPosixSpawnArgsDesc, ParsedSpawnPortAction,
};
use rxnu_bsd::macos_cli_clang_git_consts::{DARWIN_MAP_JIT, PSPA_AU_SESSION};
use rxnu_bsd::necp::NecpAggregateResult;
use rxnu_bsd::necp_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::{
    ulock_consts::BASEPRI_USER_INTERACTIVE, ulock_turnstile::thread_effective_priority,
};
use rxnu_bsd::syscall::consts::{
    SYS_ACCEPT, SYS_BIND, SYS_CLOSE, SYS_CONNECT, SYS_GETATTRLISTBULK, SYS_GETSOCKOPT, SYS_LISTEN,
    SYS_MMAP, SYS_MPROTECT, SYS_OPEN, SYS_PREAD, SYS_PREADV, SYS_READ, SYS_RECVMSG, SYS_SENDMSG,
    SYS_SETSOCKOPT, SYS_SOCKET, SYS_WORK_INTERVAL_CTL, SYS_WRITE,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::{vfs::RamFs, work_interval_consts::*};
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_KERNELRPC_VM_PROTECT,
    SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::kmsg::{copyin_mach_message_from_task, copyout_mach_message_with_trailer};
use rxnu_mach::vm::{warm_file_page_cache_range, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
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
fn test_wave12_evfilt_sock_connected_level_dedup_and_close_cleanup() {
    use rxnu_bsd::kqueue::{
        EVFILT_SOCK, EV_ADD, EV_CLEAR, EV_DISPATCH, EV_ENABLE, EV_UDATA_SPECIFIC, KeventQosWire,
        KqueueInstance, NOTE_CONNECTED, NOTE_CONNRESET, NOTE_DISCONNECTED, NOTE_READCLOSED,
        SOCKEV_CONNECTED,
    };

    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let proc = BsdProcess::spawn_new(1260, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 8192, 0, VmProt::RW)
        .unwrap();
    let srv = call_ok(&router, &proc, bsd(SYS_SOCKET, 2, 1, 0, 0, 0, 0), &mut st) as u64;
    let cli = call_ok(&router, &proc, bsd(SYS_SOCKET, 2, 1, 0, 0, 0, 0), &mut st) as u64;
    proc.task
        .vm
        .lock()
        .write_user_bytes(va, &SockAddrIn { ip: [127, 0, 0, 1], port: 18099 }.encode_darwin())
        .unwrap();
    assert_eq!(call_ok(&router, &proc, bsd(SYS_BIND, srv, va, 16, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_LISTEN, srv, 4, 0, 0, 0, 0), &mut st), 0);

    // Register EVFILT_SOCK before connect() — unconnected TCP socket must NOT fire NOTE_CONNECTED.
    let kq = KqueueInstance::new();
    let watch_mask = NOTE_CONNECTED | NOTE_CONNRESET | NOTE_READCLOSED | NOTE_DISCONNECTED;
    let reg = KeventQosWire {
        ident: cli,
        filter: EVFILT_SOCK,
        flags: EV_ADD | EV_ENABLE | EV_CLEAR | EV_DISPATCH | EV_UDATA_SPECIFIC,
        qos: 0,
        udata: 0xDEAD_BEEF,
        fflags: watch_mask,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let ev0 = {
        let fds = proc.fds.lock();
        let poll_cb = |fd: i32| fds.poll_fd_readiness(fd);
        let sock_cb = |fd: i32| fds.poll_fd_sock_state(fd);
        kq.process_qos_with_vnode_sock(
            &proc.task.ipc.lock(),
            Some(&poll_cb),
            Some(&sock_cb),
            None,
            None,
            &[reg],
            4,
            false,
        )
    };
    assert!(ev0.is_empty(), "unconnected socket must not fire NOTE_CONNECTED: {:?}", ev0);
    assert!(kq.may_have_ready_events(&proc.task.ipc.lock(), 0));

    // Connect TCP socket -> EVFILT_SOCK must fire NOTE_CONNECTED once with SOCKEV_CONNECTED.
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CONNECT, cli, va, 16, 0, 0, 0), &mut st), 0);
    let acc = call_ok(&router, &proc, bsd(SYS_ACCEPT, srv, 0, 0, 0, 0, 0), &mut st) as u64;
    let ev1 = {
        let fds = proc.fds.lock();
        let poll_cb = |fd: i32| fds.poll_fd_readiness(fd);
        let sock_cb = |fd: i32| fds.poll_fd_sock_state(fd);
        kq.process_workloop_qos_for_workq_with_sock(
            &proc.task.ipc.lock(),
            Some(&poll_cb),
            Some(&sock_cb),
            None,
            4,
        )
    };
    assert_eq!(ev1.len(), 1);
    assert_eq!(ev1[0].filter, EVFILT_SOCK);
    assert_eq!(ev1[0].ident, cli);
    assert_eq!(ev1[0].fflags, NOTE_CONNECTED);
    assert_eq!(ev1[0].data, SOCKEV_CONNECTED as i64);

    // Re-arming EV_DISPATCH with the same watch_mask must NOT re-fire NOTE_CONNECTED!
    let ev2 = {
        let fds = proc.fds.lock();
        let poll_cb = |fd: i32| fds.poll_fd_readiness(fd);
        let sock_cb = |fd: i32| fds.poll_fd_sock_state(fd);
        kq.process_qos_with_vnode_sock(
            &proc.task.ipc.lock(),
            Some(&poll_cb),
            Some(&sock_cb),
            None,
            None,
            &[reg],
            4,
            false,
        )
    };
    assert!(ev2.is_empty(), "NOTE_CONNECTED must be level-deduped on re-arm: {:?}", ev2);

    // Peer closes accepted socket -> cli receives FIN -> NOTE_READCLOSED fires once!
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, acc, 0, 0, 0, 0, 0), &mut st), 0);
    let ev3 = {
        let fds = proc.fds.lock();
        let poll_cb = |fd: i32| fds.poll_fd_readiness(fd);
        let sock_cb = |fd: i32| fds.poll_fd_sock_state(fd);
        kq.process_workloop_qos_for_workq_with_sock(
            &proc.task.ipc.lock(),
            Some(&poll_cb),
            Some(&sock_cb),
            None,
            4,
        )
    };
    assert_eq!(ev3.len(), 1);
    assert_eq!(ev3[0].filter, EVFILT_SOCK);
    assert_ne!(ev3[0].fflags & NOTE_READCLOSED, 0);

    // Closing fd purges EVFILT_SOCK knotes from workloop kqueues (`knote_fdclose`).
    proc.workloop_kqueues.lock().insert(0x6000_1234, Arc::clone(&kq));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, cli, 0, 0, 0, 0, 0), &mut st), 0);
    assert!(kq.is_empty(), "close(fd) must purge EVFILT_SOCK knotes");
}
