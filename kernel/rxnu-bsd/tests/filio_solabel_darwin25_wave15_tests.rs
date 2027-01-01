#![forbid(unsafe_code)]

//! Wave 15 Track 2 Integration Tests:
//! - `<sys/filio.h>` (`xnu-12377.121.6/bsd/sys/filio.h`) `FIOASYNC`, `FIOSETOWN`, `FIOGETOWN`, `FIODTYPE`
//! - `<sys/socket.h>` (`xnu-12377.121.6/bsd/sys/socket.h`) `SOL_SOCKET` `SO_LABEL` (`0x1010`) & `SO_PEERLABEL` (`0x1011`)

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::mac_label::MAC_DEFAULT_PROC_LABEL;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_FCNTL, SYS_GETSOCKOPT, SYS_IOCTL, SYS_OPEN, SYS_SETSOCKOPT, SYS_SOCKET, SYS_SOCKETPAIR,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::tty_consts::{D_TTY, FIODTYPE};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const FIOASYNC: u64 = 0x8004_667D;
const FIOSETOWN: u64 = 0x8004_667C;
const FIOGETOWN: u64 = 0x4004_667B;
const O_ASYNC_DARWIN: i32 = 0x0040;
const F_GETFL: u64 = 3;

const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOL_SOCKET: u64 = 0xFFFF;
const SO_LABEL: u64 = 0x1010;
const SO_PEERLABEL: u64 = 0x1011;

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

fn dispatch_res(action: SyscallAction) -> Result<i64, i32> {
    match action {
        SyscallAction::ReturnToUser(v) => Ok(v),
        SyscallAction::ReturnBsdError(e) => Err(e as i32),
        other => panic!("unexpected syscall action: {other:?}"),
    }
}

struct TestEnv {
    _vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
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
            .map_mach_vm_anonymous_lazy(0x3E00_0000, false, true, 0x10000, 0, VmProt::RW)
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

    fn call(&self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> Result<i64, i32> {
        let mut st = SyscallStats::default();
        dispatch_res(self.router.dispatch(&self.proc, &frame5(num, a0, a1, a2, a3, a4), &mut st))
    }

    fn open_socket(&self, domain: u64) -> i32 {
        self.call(SYS_SOCKET, domain, SOCK_STREAM, 0, 0, 0).unwrap() as i32
    }

    fn open_socketpair(&self) -> (i32, i32) {
        let sv_va = self.va + 0x100;
        self.call(SYS_SOCKETPAIR, AF_UNIX, SOCK_STREAM, 0, sv_va, 0).unwrap();
        let raw = self.read_bytes(0x100, 8);
        (
            i32::from_le_bytes(raw[0..4].try_into().unwrap()),
            i32::from_le_bytes(raw[4..8].try_into().unwrap()),
        )
    }

    fn getsockopt_str(&self, fd: i32, optname: u64, cap: u32) -> Result<(String, u32), i32> {
        let buf_va = self.write_bytes(0x200, &vec![0xAAu8; cap.max(1) as usize]);
        let len_va = self.write_bytes(0x400, &cap.to_le_bytes());
        self.call(SYS_GETSOCKOPT, fd as u64, SOL_SOCKET, optname, buf_va, len_va)?;
        let out_len = u32::from_le_bytes(self.read_bytes(0x400, 4).try_into().unwrap());
        let raw = self.read_bytes(0x200, out_len as usize);
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Ok((String::from_utf8(raw[..end].to_vec()).unwrap(), out_len))
    }

    fn open_path(&self, path: &[u8], flags: u64) -> i32 {
        let p = self.write_bytes(0x800, path);
        self.call(SYS_OPEN, p, flags, 0o644, 0, 0).unwrap() as i32
    }
}

#[test]
fn filio_fioasync_toggles_o_async_and_syncs_with_fcntl_getfl() {
    let env = TestEnv::new(1501, 501);
    let fd = env.open_socket(AF_INET);

    // NULL arg -> EFAULT
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOASYNC, 0, 0, 0), Err(Errno::Efault as i32));

    // Initially O_ASYNC is clear
    let fl0 = env.call(SYS_FCNTL, fd as u64, F_GETFL, 0, 0, 0).unwrap() as i32;
    assert_eq!(fl0 & O_ASYNC_DARWIN, 0);

    // Enable FIOASYNC
    let on_ptr = env.write_bytes(0x00, &1i32.to_le_bytes());
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOASYNC, on_ptr, 0, 0), Ok(0));
    let fl1 = env.call(SYS_FCNTL, fd as u64, F_GETFL, 0, 0, 0).unwrap() as i32;
    assert_ne!(fl1 & O_ASYNC_DARWIN, 0);

    // Disable FIOASYNC
    let off_ptr = env.write_bytes(0x00, &0i32.to_le_bytes());
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOASYNC, off_ptr, 0, 0), Ok(0));
    let fl2 = env.call(SYS_FCNTL, fd as u64, F_GETFL, 0, 0, 0).unwrap() as i32;
    assert_eq!(fl2 & O_ASYNC_DARWIN, 0);
}

#[test]
fn filio_fiosetown_fiogetown_pid_and_negative_pgid_roundtrip() {
    let env = TestEnv::new(1502, 501);
    let fd = env.open_socket(AF_INET);

    // NULL arg -> EFAULT
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOSETOWN, 0, 0, 0), Err(Errno::Efault as i32));
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOGETOWN, 0, 0, 0), Err(Errno::Efault as i32));

    // Invalid fd -> EBADF
    let owner_ptr = env.write_bytes(0x10, &42i32.to_le_bytes());
    assert_eq!(env.call(SYS_IOCTL, 999, FIOSETOWN, owner_ptr, 0, 0), Err(Errno::Ebadf as i32));
    assert_eq!(env.call(SYS_IOCTL, 999, FIOGETOWN, owner_ptr, 0, 0), Err(Errno::Ebadf as i32));

    // Default owner is 0
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOGETOWN, owner_ptr, 0, 0), Ok(0));
    assert_eq!(i32::from_le_bytes(env.read_bytes(0x10, 4).try_into().unwrap()), 0);

    // Set positive PID owner
    env.write_bytes(0x10, &1502i32.to_le_bytes());
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOSETOWN, owner_ptr, 0, 0), Ok(0));
    env.write_bytes(0x10, &0i32.to_le_bytes());
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOGETOWN, owner_ptr, 0, 0), Ok(0));
    assert_eq!(i32::from_le_bytes(env.read_bytes(0x10, 4).try_into().unwrap()), 1502);
    // Cross-syscall parity: FIOSETOWN is immediately visible via fcntl(F_GETOWN = 5)
    assert_eq!(env.call(SYS_FCNTL, fd as u64, 5, 0, 0, 0), Ok(1502));
    // And fcntl(F_SETOWN = 6) is immediately visible via ioctl(FIOGETOWN)
    assert_eq!(env.call(SYS_FCNTL, fd as u64, 6, 2600, 0, 0), Ok(0));
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOGETOWN, owner_ptr, 0, 0), Ok(0));
    assert_eq!(i32::from_le_bytes(env.read_bytes(0x10, 4).try_into().unwrap()), 2600);

    // Set negative PGID owner
    env.write_bytes(0x10, &(-77i32).to_le_bytes());
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOSETOWN, owner_ptr, 0, 0), Ok(0));
    env.write_bytes(0x10, &0i32.to_le_bytes());
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOGETOWN, owner_ptr, 0, 0), Ok(0));
    assert_eq!(i32::from_le_bytes(env.read_bytes(0x10, 4).try_into().unwrap()), -77);

    // Clear owner back to 0
    env.write_bytes(0x10, &0i32.to_le_bytes());
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOSETOWN, owner_ptr, 0, 0), Ok(0));
    assert_eq!(env.call(SYS_IOCTL, fd as u64, FIOGETOWN, owner_ptr, 0, 0), Ok(0));
    assert_eq!(i32::from_le_bytes(env.read_bytes(0x10, 4).try_into().unwrap()), 0);
}

#[test]
fn filio_fiodtype_returns_tty_and_enotty_on_socket_and_file() {
    let env = TestEnv::new(1503, 0);
    let sock_fd = env.open_socket(AF_INET);
    let file_fd = env.open_path(b"/tmp/w15_fiodtype\0", 0x0602);
    let tty_fd = env.open_path(b"/dev/console\0", 0x0002);
    let out_ptr = env.write_bytes(0x20, &0i32.to_le_bytes());

    assert_eq!(env.call(SYS_IOCTL, tty_fd as u64, FIODTYPE, 0, 0, 0), Err(Errno::Efault as i32));
    assert_eq!(env.call(SYS_IOCTL, tty_fd as u64, FIODTYPE, out_ptr, 0, 0), Ok(0));
    assert_eq!(i32::from_le_bytes(env.read_bytes(0x20, 4).try_into().unwrap()), D_TTY);

    assert_eq!(env.call(SYS_IOCTL, sock_fd as u64, FIODTYPE, out_ptr, 0, 0), Err(Errno::Enotty as i32));
    assert_eq!(env.call(SYS_IOCTL, file_fd as u64, FIODTYPE, out_ptr, 0, 0), Err(Errno::Enotty as i32));
}

#[test]
fn so_label_default_setsockopt_getsockopt_and_truncation() {
    let env = TestEnv::new(1504, 501);
    let fd = env.open_socket(AF_INET);

    let (def_lbl, def_len) = env.getsockopt_str(fd, SO_LABEL, 64).unwrap();
    assert_eq!(def_lbl, MAC_DEFAULT_PROC_LABEL);
    assert_eq!(def_len as usize, MAC_DEFAULT_PROC_LABEL.len() + 1);

    let custom = b"seatbelt/sandboxed_sock\0";
    let custom_va = env.write_bytes(0x500, custom);
    assert_eq!(
        env.call(SYS_SETSOCKOPT, fd as u64, SOL_SOCKET, SO_LABEL, custom_va, custom.len() as u64),
        Ok(0)
    );

    let (got, got_len) = env.getsockopt_str(fd, SO_LABEL, 64).unwrap();
    assert_eq!(got, "seatbelt/sandboxed_sock");
    assert_eq!(got_len as usize, custom.len());

    // Truncated buffer clamps output cleanly
    let (_trunc, trunc_len) = env.getsockopt_str(fd, SO_LABEL, 8).unwrap();
    assert_eq!(trunc_len, 8);
}

#[test]
fn so_label_and_so_peerlabel_validation_errors() {
    let env = TestEnv::new(1505, 501);
    let fd = env.open_socket(AF_INET);

    // SO_LABEL NULL optval -> EFAULT
    assert_eq!(
        env.call(SYS_SETSOCKOPT, fd as u64, SOL_SOCKET, SO_LABEL, 0, 0),
        Err(Errno::Efault as i32)
    );

    // SO_LABEL empty / malformed prefix -> EINVAL
    let empty_va = env.write_bytes(0x500, b"\0");
    assert_eq!(
        env.call(SYS_SETSOCKOPT, fd as u64, SOL_SOCKET, SO_LABEL, empty_va, 1),
        Err(Errno::Einval as i32)
    );
    let bad = b"bogus/policy\0";
    let bad_va = env.write_bytes(0x500, bad);
    assert_eq!(
        env.call(SYS_SETSOCKOPT, fd as u64, SOL_SOCKET, SO_LABEL, bad_va, bad.len() as u64),
        Err(Errno::Einval as i32)
    );

    // SO_PEERLABEL is read-only -> ENOPROTOOPT on setsockopt
    let good = b"amfi/trusted\0";
    let good_va = env.write_bytes(0x500, good);
    assert_eq!(
        env.call(SYS_SETSOCKOPT, fd as u64, SOL_SOCKET, SO_PEERLABEL, good_va, good.len() as u64),
        Err(Errno::Enoprotoopt as i32)
    );
}

#[test]
fn so_peerlabel_connected_socketpair_and_unconnected_enotconn() {
    let env = TestEnv::new(1506, 501);

    // Unconnected socket -> ENOTCONN
    let unconn = env.open_socket(AF_UNIX);
    assert_eq!(env.getsockopt_str(unconn, SO_PEERLABEL, 64), Err(Errno::Enotconn as i32));

    // Connected AF_UNIX socketpair exchanges peer labels cleanly
    let (fd_a, fd_b) = env.open_socketpair();
    let lbl_a = b"seatbelt/peer_alpha\0";
    let lbl_b = b"es/peer_beta\0";
    let va_a = env.write_bytes(0x500, lbl_a);
    let va_b = env.write_bytes(0x540, lbl_b);
    assert_eq!(
        env.call(SYS_SETSOCKOPT, fd_a as u64, SOL_SOCKET, SO_LABEL, va_a, lbl_a.len() as u64),
        Ok(0)
    );
    assert_eq!(
        env.call(SYS_SETSOCKOPT, fd_b as u64, SOL_SOCKET, SO_LABEL, va_b, lbl_b.len() as u64),
        Ok(0)
    );

    let (peer_of_a, _) = env.getsockopt_str(fd_a, SO_PEERLABEL, 64).unwrap();
    let (peer_of_b, _) = env.getsockopt_str(fd_b, SO_PEERLABEL, 64).unwrap();
    assert_eq!(peer_of_a, "es/peer_beta");
    assert_eq!(peer_of_b, "seatbelt/peer_alpha");
}
