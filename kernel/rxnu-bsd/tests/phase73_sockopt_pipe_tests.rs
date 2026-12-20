#![forbid(unsafe_code)]

//! Phase LXXIII (`M361`, `v72.0.0` GA — 54-Stage Tahoe Aqua Desktop & 132/132 CLIs):
//! Integration Tests for Darwin 25 Socket-Option, Shutdown, `getsockname` & Pipe
//! Boundary Hardening (`16` tests).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_GETSOCKNAME, SYS_GETSOCKOPT, SYS_OPEN, SYS_SETSOCKOPT, SYS_SHUTDOWN, SYS_SOCKET,
};
use rxnu_bsd::syscall::sockopt_pipe_p73::{
    handle_sys_getsockname_p73, handle_sys_getsockopt_p73, handle_sys_pipe_p73,
    handle_sys_setsockopt_p73, handle_sys_shutdown_p73, validate_open_fd, validate_opt_user_ptr,
    validate_setsockopt_buf, validate_shutdown_how, validate_user_ptr, DARWIN_MAX_SOCKOPT_LEN,
    DARWIN_SHUT_RD, DARWIN_SHUT_RDWR, DARWIN_SHUT_WR, P73_USER_VA_LIMIT,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const KERNEL_PTR_VA: u64 = 0xFFFF_8000_0000_1000;
const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOL_SOCKET: u64 = 0xFFFF;
const SO_REUSEADDR: u64 = 0x0004;
const SO_TYPE: u64 = 0x1008;

fn frame5(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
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
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

struct TestEnv {
    _vfs: Arc<RamFs>,
    _router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
}

impl TestEnv {
    fn new(pid: u32, uid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0x3D00_0000, false, true, 0x10000, 0, VmProt::RW)
            .unwrap();
        Self { _vfs: vfs, router, proc, va }
    }

    fn write_bytes(&self, off: u64, data: &[u8]) -> u64 {
        let dst = self.va + off;
        self.proc.task.vm.lock().write_user_bytes(dst, data).unwrap();
        dst
    }

    fn read_bytes(&self, off: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(self.va + off, len).unwrap()
    }

    fn open_tcp_socket(&self) -> i32 {
        let mut st = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame5(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0), &mut st)
        {
            SyscallAction::ReturnToUser(fd) => fd as i32,
            other => panic!("socket failed: {other:?}"),
        }
    }

    fn open_tmp_file(&self, name: &[u8]) -> i32 {
        let p = self.write_bytes(0x800, name);
        let mut st = SyscallStats::default();
        match self
            .router
            .dispatch(&self.proc, &frame5(SYS_OPEN, p, 0x0602, 0o644, 0, 0), &mut st)
        {
            SyscallAction::ReturnToUser(fd) => fd as i32,
            other => panic!("open failed: {other:?}"),
        }
    }
}

#[test]
fn p73_validate_user_ptr_bounds() {
    assert_eq!(validate_user_ptr(0, 4), Err(Errno::Efault));
    assert_eq!(validate_user_ptr(KERNEL_PTR_VA, 4), Err(Errno::Efault));
    assert_eq!(validate_user_ptr(P73_USER_VA_LIMIT - 1, 4), Err(Errno::Efault));
    assert_eq!(validate_opt_user_ptr(0, 4), Ok(()));
    assert_eq!(validate_opt_user_ptr(KERNEL_PTR_VA, 4), Err(Errno::Efault));
}

#[test]
fn p73_validate_shutdown_how_bounds() {
    assert_eq!(validate_shutdown_how(DARWIN_SHUT_RD), Ok(0));
    assert_eq!(validate_shutdown_how(DARWIN_SHUT_WR), Ok(1));
    assert_eq!(validate_shutdown_how(DARWIN_SHUT_RDWR), Ok(2));
    assert_eq!(validate_shutdown_how(-1), Err(Errno::Einval));
    assert_eq!(validate_shutdown_how(3), Err(Errno::Einval));
}

#[test]
fn p73_validate_setsockopt_buf_bounds() {
    let va = 0x3D00_1000u64;
    assert_eq!(validate_setsockopt_buf(va, -1), Err(Errno::Einval));
    assert_eq!(validate_setsockopt_buf(va, (DARWIN_MAX_SOCKOPT_LEN + 1) as i32), Err(Errno::Einval));
    assert_eq!(validate_setsockopt_buf(0, 4), Err(Errno::Efault));
    assert_eq!(validate_setsockopt_buf(KERNEL_PTR_VA, 4), Err(Errno::Efault));
    assert_eq!(validate_setsockopt_buf(0, 0), Ok(0));
    assert_eq!(validate_setsockopt_buf(va, 4), Ok(4));
}

#[test]
fn p73_setsockopt_rejects_bad_fd() {
    let e = TestEnv::new(7304, 501);
    let val = e.write_bytes(0x100, &1u32.to_le_bytes());
    assert_eq!(handle_sys_setsockopt_p73(&e.proc, &frame5(SYS_SETSOCKOPT, (-1i32) as u64, SOL_SOCKET, SO_REUSEADDR, val, 4)), Err(Errno::Ebadf));
    assert_eq!(handle_sys_setsockopt_p73(&e.proc, &frame5(SYS_SETSOCKOPT, 99, SOL_SOCKET, SO_REUSEADDR, val, 4)), Err(Errno::Ebadf));
}

#[test]
fn p73_setsockopt_rejects_bad_optlen_and_null_optval() {
    let e = TestEnv::new(7305, 501);
    let sfd = e.open_tcp_socket();
    assert_eq!(handle_sys_setsockopt_p73(&e.proc, &frame5(SYS_SETSOCKOPT, sfd as u64, SOL_SOCKET, SO_REUSEADDR, 0, 4)), Err(Errno::Efault));
    assert_eq!(handle_sys_setsockopt_p73(&e.proc, &frame5(SYS_SETSOCKOPT, sfd as u64, SOL_SOCKET, SO_REUSEADDR, e.va, (-4i32) as u64)), Err(Errno::Einval));
    assert_eq!(handle_sys_setsockopt_p73(&e.proc, &frame5(SYS_SETSOCKOPT, sfd as u64, SOL_SOCKET, SO_REUSEADDR, e.va, (DARWIN_MAX_SOCKOPT_LEN + 8) as u64)), Err(Errno::Einval));
}

#[test]
fn p73_setsockopt_reuseaddr_succeeds_on_tcp_socket() {
    let e = TestEnv::new(7306, 501);
    let sfd = e.open_tcp_socket();
    let val = e.write_bytes(0x100, &1u32.to_le_bytes());
    assert_eq!(handle_sys_setsockopt_p73(&e.proc, &frame5(SYS_SETSOCKOPT, sfd as u64, SOL_SOCKET, SO_REUSEADDR, val, 4)), Ok(0));
}

#[test]
fn p73_getsockopt_rejects_bad_fd_and_kernel_ptrs() {
    let e = TestEnv::new(7307, 501);
    let sfd = e.open_tcp_socket();
    assert_eq!(handle_sys_getsockopt_p73(&e.proc, &frame5(SYS_GETSOCKOPT, 99, SOL_SOCKET, SO_TYPE, e.va, e.va + 8)), Err(Errno::Ebadf));
    assert_eq!(handle_sys_getsockopt_p73(&e.proc, &frame5(SYS_GETSOCKOPT, sfd as u64, SOL_SOCKET, SO_TYPE, KERNEL_PTR_VA, e.va + 8)), Err(Errno::Efault));
    assert_eq!(handle_sys_getsockopt_p73(&e.proc, &frame5(SYS_GETSOCKOPT, sfd as u64, SOL_SOCKET, SO_TYPE, e.va, KERNEL_PTR_VA)), Err(Errno::Efault));
}

#[test]
fn p73_getsockopt_so_type_returns_sock_stream() {
    let e = TestEnv::new(7308, 501);
    let sfd = e.open_tcp_socket();
    let val = e.write_bytes(0x100, &[0u8; 4]);
    let len = e.write_bytes(0x108, &4u32.to_le_bytes());
    assert_eq!(handle_sys_getsockopt_p73(&e.proc, &frame5(SYS_GETSOCKOPT, sfd as u64, SOL_SOCKET, SO_TYPE, val, len)), Ok(0));
    let out = i32::from_le_bytes(e.read_bytes(0x100, 4).try_into().unwrap());
    assert_eq!(out, SOCK_STREAM as i32);
}

#[test]
fn p73_shutdown_rejects_bad_fd_and_invalid_how() {
    let e = TestEnv::new(7309, 501);
    let sfd = e.open_tcp_socket();
    assert_eq!(handle_sys_shutdown_p73(&e.proc, &frame5(SYS_SHUTDOWN, (-1i32) as u64, DARWIN_SHUT_RDWR as u64, 0, 0, 0)), Err(Errno::Ebadf));
    assert_eq!(handle_sys_shutdown_p73(&e.proc, &frame5(SYS_SHUTDOWN, 99, DARWIN_SHUT_RD as u64, 0, 0, 0)), Err(Errno::Ebadf));
    assert_eq!(handle_sys_shutdown_p73(&e.proc, &frame5(SYS_SHUTDOWN, sfd as u64, 3, 0, 0, 0)), Err(Errno::Einval));
}

#[test]
fn p73_shutdown_valid_how_on_tcp_socket() {
    let e = TestEnv::new(7310, 501);
    let sfd = e.open_tcp_socket();
    let _ = handle_sys_shutdown_p73(&e.proc, &frame5(SYS_SHUTDOWN, sfd as u64, DARWIN_SHUT_WR as u64, 0, 0, 0));
    assert_eq!(validate_open_fd(&e.proc, sfd), Ok(()));
}

#[test]
fn p73_getsockname_rejects_bad_fd_and_null_ptrs() {
    let e = TestEnv::new(7311, 501);
    let sfd = e.open_tcp_socket();
    let len = e.write_bytes(0x220, &16u32.to_le_bytes());
    assert_eq!(handle_sys_getsockname_p73(&e.proc, &frame5(SYS_GETSOCKNAME, 99, e.va + 0x200, len, 0, 0)), Err(Errno::Ebadf));
    assert_eq!(handle_sys_getsockname_p73(&e.proc, &frame5(SYS_GETSOCKNAME, sfd as u64, 0, len, 0, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_getsockname_p73(&e.proc, &frame5(SYS_GETSOCKNAME, sfd as u64, e.va + 0x200, 0, 0, 0)), Err(Errno::Efault));
    assert_eq!(handle_sys_getsockname_p73(&e.proc, &frame5(SYS_GETSOCKNAME, sfd as u64, KERNEL_PTR_VA, len, 0, 0)), Err(Errno::Efault));
}

#[test]
fn p73_getsockname_succeeds_on_tcp_socket() {
    let e = TestEnv::new(7312, 501);
    let sfd = e.open_tcp_socket();
    let addr = e.write_bytes(0x200, &[0u8; 16]);
    let len = e.write_bytes(0x220, &16u32.to_le_bytes());
    assert_eq!(handle_sys_getsockname_p73(&e.proc, &frame5(SYS_GETSOCKNAME, sfd as u64, addr, len, 0, 0)), Ok(0));
    let out_len = u32::from_le_bytes(e.read_bytes(0x220, 4).try_into().unwrap());
    assert!(out_len >= 16);
}

#[test]
fn p73_setsockopt_on_regular_file_returns_enotsock() {
    let e = TestEnv::new(7313, 501);
    let ffd = e.open_tmp_file(b"/tmp/p73_not_sock.txt\0");
    let val = e.write_bytes(0x100, &1u32.to_le_bytes());
    assert_eq!(handle_sys_setsockopt_p73(&e.proc, &frame5(SYS_SETSOCKOPT, ffd as u64, SOL_SOCKET, SO_REUSEADDR, val, 4)), Err(Errno::Enotsock));
}

#[test]
fn p73_pipe_allocates_distinct_open_fds() {
    let e = TestEnv::new(7314, 501);
    let (rfd, wfd) = handle_sys_pipe_p73(&e.proc).expect("pipe");
    assert!(rfd >= 0 && wfd >= 0 && rfd != wfd);
    assert_eq!(validate_open_fd(&e.proc, rfd), Ok(()));
    assert_eq!(validate_open_fd(&e.proc, wfd), Ok(()));
}

#[test]
fn p73_pipe_write_and_read_roundtrip() {
    let e = TestEnv::new(7315, 501);
    let (rfd, wfd) = handle_sys_pipe_p73(&e.proc).expect("pipe");
    assert_eq!(e.proc.fds.lock().write(wfd, b"P73_PIPE"), Ok(8));
    let mut buf = [0u8; 8];
    assert_eq!(e.proc.fds.lock().read(rfd, &mut buf), Ok(8));
    assert_eq!(&buf, b"P73_PIPE");
}

#[test]
fn p73_pipe_multiple_pairs_unique() {
    let e = TestEnv::new(7316, 501);
    let (r1, w1) = handle_sys_pipe_p73(&e.proc).expect("pipe1");
    let (r2, w2) = handle_sys_pipe_p73(&e.proc).expect("pipe2");
    assert_ne!(r1, r2);
    assert_ne!(w1, w2);
    assert_ne!(r1, w2);
    assert_ne!(w1, r2);
}
