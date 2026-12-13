//! Stage M116 (`v22.1.0`) — External Host Integration Tests for Darwin Mach `fileport` Handle
//! Bridge (`#430 fileport_makeport`, `#431 fileport_makefd`), Classic `RamFs` Special Node
//! Syscalls (`#14 mknod`, `#132 mkfifo`), and `sysctl kern.fileport_mknod_summary` (`[1, 197]`)
//! Telemetry (`0` APFS touches).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::fileport_mknod::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::{RamFs, FD_CLOEXEC, GUARD_FILEPORT, O_CLOEXEC, O_RDONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
        arg4_r8: 0,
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
fn test_m116_01_constants_and_mode_bitmasks() {
    assert_eq!(SYS_MKNOD, 14);
    assert_eq!(SYS_MKFIFO, 132);
    assert_eq!(SYS_FILEPORT_MAKEPORT, 430);
    assert_eq!(SYS_FILEPORT_MAKEFD, 431);
    assert_eq!(KERN_FILEPORT_MKNOD_SUMMARY_OID, 197);
    assert_eq!(S_IFMT_MODE, 0o170000);
    assert_eq!(S_IFIFO_MODE, 0o010000);
    assert_eq!(S_IFCHR_MODE, 0o020000);
    assert_eq!(S_IFBLK_MODE, 0o060000);
    assert_eq!((S_IFREG_MODE, S_IFSOCK_MODE, S_PERMS_MODE_MASK), (0o100000, 0o140000, 0o7777));
    assert_eq!((FILEPORT_PORT_NAME_WIRE_LEN, FILEPORT_KOBJECT_CLASS_NAME), (4, "AppleMachFileport"));
}

#[test]
fn test_m116_02_makeport_and_makefd_mach_send_right_roundtrip_and_cloexec_clearing() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m116_rt").unwrap();
    let payload = b"rxnu-m116-fileport-mach-roundtrip";
    vfs.insert_file_with_mode("/tmp/m116_rt/data.txt", 0o100644, payload.to_vec()).unwrap();

    let subsys = FileportMknodSubsystem::new();
    let proc = BsdProcess::spawn_new(11602, NON_ROOT_EUID, Arc::clone(&vfs), false);

    // Open regular file with `O_CLOEXEC`, mint Mach `fileport` send right, and close original FD.
    let orig_fd = proc.fds.lock().open("/tmp/m116_rt/data.txt", O_RDONLY | O_CLOEXEC).unwrap();
    assert_eq!(proc.fds.lock().get_cloexec_flags(orig_fd).unwrap(), FD_CLOEXEC);

    let port_raw = subsys.makeport_for_proc(&proc, orig_fd).unwrap();
    assert_ne!(port_raw, 0);
    assert_eq!(subsys.active_fileports_count(), 1);
    proc.fds.lock().close(orig_fd).unwrap();
    assert_eq!(proc.fds.lock().get_cloexec_flags(orig_fd), Err(Errno::Ebadf));

    // Reconstitute a fresh FD via `makefd_for_proc` and verify cleared `FD_CLOEXEC` & payload bytes.
    let new_fd = subsys.makefd_for_proc(&proc, port_raw).unwrap();
    assert_eq!(proc.fds.lock().get_cloexec_flags(new_fd).unwrap(), 0);
    let mut read_buf = [0u8; 64];
    let n = proc.fds.lock().read(new_fd, &mut read_buf).unwrap();
    assert_eq!(&read_buf[..n], payload);
    assert_eq!((subsys.makeport_calls_count(), subsys.makefd_calls_count()), (1, 1));
}

#[test]
fn test_m116_03_fileport_rejects_invalid_ports_kqueue_bad_fd_and_guarded_fd() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m116_guard").unwrap();
    vfs.insert_file_with_mode("/tmp/m116_guard/sec.txt", 0o100600, b"guarded".to_vec()).unwrap();

    let subsys = FileportMknodSubsystem::new();
    let proc = BsdProcess::spawn_new(11603, NON_ROOT_EUID, Arc::clone(&vfs), false);

    assert_eq!(subsys.makeport_for_proc(&proc, 999), Err(Errno::Ebadf));

    // Reject `kqueue` descriptor export (`Einval`) and `GUARD_FILEPORT` descriptor export (`Eperm`).
    let kq_fd = proc.fds.lock().alloc_kqueue().unwrap();
    assert_eq!(subsys.makeport_for_proc(&proc, kq_fd), Err(Errno::Einval));

    let guarded_fd = proc
        .fds
        .lock()
        .open_guarded("/tmp/m116_guard/sec.txt", O_RDONLY, 0xCAFE_1160, GUARD_FILEPORT)
        .unwrap();
    assert_eq!(subsys.makeport_for_proc(&proc, guarded_fd), Err(Errno::Eperm));
    assert_eq!(subsys.active_fileports_count(), 0);

    // Reject null (`0`), unknown, and non-fileport Mach ports (`host_self_port`, `task_self_port`).
    assert_eq!(subsys.makefd_for_proc(&proc, 0), Err(Errno::Einval));
    assert_eq!(subsys.makefd_for_proc(&proc, 0xDEAD_BEEF), Err(Errno::Einval));
    assert_eq!(subsys.makefd_for_proc(&proc, proc.host_self_port.raw()), Err(Errno::Einval));
    assert_eq!(subsys.makefd_for_proc(&proc, proc.task_self_port.raw()), Err(Errno::Einval));
}

#[test]
fn test_m116_04_mknod_raw_privilege_device_nodes_duplicate_and_reg_fifo_modes() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m116_nodes").unwrap();
    let subsys = FileportMknodSubsystem::new();

    // Non-root `S_IFCHR_MODE` and `S_IFBLK_MODE` device creation is rejected (`Eperm`).
    assert_eq!(
        subsys.mknod_raw(&vfs, NON_ROOT_EUID, "/tmp/m116_nodes/chr0", S_IFCHR_MODE | 0o600, 0x0301),
        Err(Errno::Eperm)
    );
    assert_eq!(
        subsys.mknod_raw(&vfs, NON_ROOT_EUID, "/tmp/m116_nodes/blk0", S_IFBLK_MODE | 0o600, 0x0802),
        Err(Errno::Eperm)
    );

    // Root creates character and block special device nodes; duplicate path returns `Eexist`.
    assert_eq!(
        subsys.mknod_raw(&vfs, 0, "/tmp/m116_nodes/chr0", S_IFCHR_MODE | 0o660, 0x0301),
        Ok(())
    );
    assert_eq!(
        subsys.mknod_raw(&vfs, 0, "/tmp/m116_nodes/blk0", S_IFBLK_MODE | 0o640, 0x0802),
        Ok(())
    );
    assert_eq!(subsys.lookup_special_node("/tmp/m116_nodes/chr0"), Some((S_IFCHR_MODE | 0o660, 0x0301)));
    assert_eq!(subsys.lookup_special_node("/tmp/m116_nodes/blk0"), Some((S_IFBLK_MODE | 0o640, 0x0802)));
    assert_eq!(
        subsys.mknod_raw(&vfs, 0, "/tmp/m116_nodes/chr0", S_IFCHR_MODE | 0o660, 0x0301),
        Err(Errno::Eexist)
    );

    // Non-root `S_IFREG_MODE` (explicit and `0` default), `S_IFIFO_MODE`, and `S_IFSOCK_MODE` succeed.
    assert_eq!(
        subsys.mknod_raw(&vfs, NON_ROOT_EUID, "/tmp/m116_nodes/reg.txt", S_IFREG_MODE | 0o644, 0),
        Ok(())
    );
    assert_eq!(subsys.mknod_raw(&vfs, NON_ROOT_EUID, "/tmp/m116_nodes/reg_def.txt", 0o600, 0), Ok(()));
    assert_eq!(
        subsys.mknod_raw(&vfs, NON_ROOT_EUID, "/tmp/m116_nodes/pipe.fifo", S_IFIFO_MODE | 0o640, 0),
        Ok(())
    );
    assert_eq!(
        subsys.mknod_raw(&vfs, NON_ROOT_EUID, "/tmp/m116_nodes/ipc.sock", S_IFSOCK_MODE | 0o755, 0),
        Ok(())
    );
    assert_eq!(vfs.stat_path_ex("/tmp/m116_nodes/reg.txt", false).unwrap().mode, S_IFREG_MODE | 0o644);
    assert_eq!(subsys.lookup_special_node("/tmp/m116_nodes/pipe.fifo"), Some((S_IFIFO_MODE | 0o640, 0)));

    // Invalid paths and unsupported `S_IFDIR` (`0o040000`) bitmask return `Einval` / `Eexist`.
    assert_eq!(subsys.mknod_raw(&vfs, 0, "", S_IFREG_MODE | 0o644, 0), Err(Errno::Einval));
    assert_eq!(subsys.mknod_raw(&vfs, 0, "rel/node", S_IFREG_MODE | 0o644, 0), Err(Errno::Einval));
    assert_eq!(subsys.mknod_raw(&vfs, 0, "/", S_IFREG_MODE | 0o644, 0), Err(Errno::Eexist));
    assert_eq!(
        subsys.mknod_raw(&vfs, 0, "/tmp/m116_nodes/bad_dir", 0o040755, 0),
        Err(Errno::Einval)
    );
}

#[test]
fn test_m116_05_mkfifo_raw_creation_and_duplicate_eexist() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m116_fifo").unwrap();
    let subsys = FileportMknodSubsystem::new();

    assert_eq!(subsys.mkfifo_raw(&vfs, "", 0o644), Err(Errno::Einval));
    assert_eq!(subsys.mkfifo_raw(&vfs, "relative.fifo", 0o644), Err(Errno::Einval));
    assert_eq!(subsys.mkfifo_raw(&vfs, "/", 0o644), Err(Errno::Eexist));

    assert_eq!(subsys.mkfifo_raw(&vfs, "/tmp/m116_fifo/events.pipe", 0o640), Ok(()));
    assert_eq!(
        vfs.stat_path_ex("/tmp/m116_fifo/events.pipe", false).unwrap().mode & S_PERMS_MODE_MASK,
        0o640
    );
    assert_eq!(
        subsys.lookup_special_node("/tmp/m116_fifo/events.pipe"),
        Some((S_IFIFO_MODE | 0o640, 0))
    );
    assert_eq!(subsys.mkfifo_raw(&vfs, "/tmp/m116_fifo/events.pipe", 0o640), Err(Errno::Eexist));
    assert_eq!(subsys.mkfifo_calls_count(), 1);
}

#[test]
fn test_m116_06_user_vm_trapframe_handlers_fileport_makeport_and_makefd() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m116_vm_fp").unwrap();
    vfs.insert_file_with_mode("/tmp/m116_vm_fp/msg.bin", 0o100644, b"VM_FILEPORT_OK".to_vec())
        .unwrap();

    let subsys = FileportMknodSubsystem::new();
    let proc = BsdProcess::spawn_new(11606, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let port_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5000_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let fd = proc.fds.lock().open("/tmp/m116_vm_fp/msg.bin", O_RDONLY | O_CLOEXEC).unwrap();
    assert_eq!(
        subsys.handle_sys_fileport_makeport(&proc, &bsd_frame(SYS_FILEPORT_MAKEPORT, fd as u64, 0, 0)),
        Err(Errno::Efault)
    );
    assert_eq!(
        subsys.handle_sys_fileport_makeport(&proc, &bsd_frame(SYS_FILEPORT_MAKEPORT, fd as u64, port_va, 0)),
        Ok(0)
    );

    let port_raw = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(port_va, FILEPORT_PORT_NAME_WIRE_LEN)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_ne!(port_raw, 0);
    proc.fds.lock().close(fd).unwrap();

    assert_eq!(
        subsys.handle_sys_fileport_makefd(&proc, &bsd_frame(SYS_FILEPORT_MAKEFD, 0, 0, 0)),
        Err(Errno::Einval)
    );
    let new_fd = subsys
        .handle_sys_fileport_makefd(&proc, &bsd_frame(SYS_FILEPORT_MAKEFD, port_raw as u64, 0, 0))
        .unwrap() as i32;
    assert_eq!(proc.fds.lock().get_cloexec_flags(new_fd).unwrap(), 0);
    let mut out = [0u8; 32];
    let n = proc.fds.lock().read(new_fd, &mut out).unwrap();
    assert_eq!(&out[..n], b"VM_FILEPORT_OK");
}

#[test]
fn test_m116_07_user_vm_trapframe_handlers_mknod_and_mkfifo() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m116_vm_nodes").unwrap();

    let subsys = FileportMknodSubsystem::new();
    let root_proc = BsdProcess::spawn_new(11607, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(11608, NON_ROOT_EUID, Arc::clone(&vfs), false);
    *user_proc.cwd.lock() = String::from("/tmp/m116_vm_nodes");

    let rva = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5010_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let uva = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5010_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let (chr_va, empty_va) = (rva, rva + 0x40);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(chr_va, b"/tmp/m116_vm_nodes/tty_sim0\0").unwrap();
        vm.write_user_bytes(empty_va, b"\0").unwrap();
    }
    {
        let mut vm = user_proc.task.vm.lock();
        vm.write_user_bytes(uva, b"rel_fifo.pipe\0").unwrap();
        vm.write_user_bytes(uva + 0x40, b"deny_chr0\0").unwrap();
    }

    assert_eq!(subsys.handle_sys_mknod(&root_proc, &bsd_frame(SYS_MKNOD, 0, 0o644, 0)), Err(Errno::Efault));
    assert_eq!(
        subsys.handle_sys_mknod(&root_proc, &bsd_frame(SYS_MKNOD, empty_va, 0o644, 0)),
        Err(Errno::Enoent)
    );
    assert_eq!(
        subsys.handle_sys_mknod(
            &user_proc,
            &bsd_frame(SYS_MKNOD, uva + 0x40, (S_IFCHR_MODE | 0o600) as u64, 0x0401)
        ),
        Err(Errno::Eperm)
    );
    assert_eq!(
        subsys.handle_sys_mknod(
            &root_proc,
            &bsd_frame(SYS_MKNOD, chr_va, (S_IFCHR_MODE | 0o660) as u64, 0x0401)
        ),
        Ok(0)
    );
    assert_eq!(
        subsys.lookup_special_node("/tmp/m116_vm_nodes/tty_sim0"),
        Some((S_IFCHR_MODE | 0o660, 0x0401))
    );

    assert_eq!(subsys.handle_sys_mkfifo(&user_proc, &bsd_frame(SYS_MKFIFO, uva, 0o644, 0)), Ok(0));
    assert_eq!(
        subsys.handle_sys_mkfifo(&user_proc, &bsd_frame(SYS_MKFIFO, uva, 0o644, 0)),
        Err(Errno::Eexist)
    );
    assert_eq!(
        subsys.lookup_special_node("/tmp/m116_vm_nodes/rel_fifo.pipe"),
        Some((S_IFIFO_MODE | 0o644, 0))
    );
}

#[test]
fn test_m116_08_on_process_exit_cleanup_and_format_summary_telemetry() {
    let subsys = FileportMknodSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "active_fileports=0 makeport_calls=0 makefd_calls=0 mknod_calls=0 mkfifo_calls=0"
    );

    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m116_sum").unwrap();
    vfs.insert_file_with_mode("/tmp/m116_sum/seed.txt", 0o100644, b"seed".to_vec()).unwrap();

    let proc_a = BsdProcess::spawn_new(11610, 0, Arc::clone(&vfs), false);
    let proc_b = BsdProcess::spawn_new(11611, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let fd_a = proc_a.fds.lock().open("/tmp/m116_sum/seed.txt", O_RDONLY).unwrap();
    let fd_b = proc_b.fds.lock().open("/tmp/m116_sum/seed.txt", O_RDONLY).unwrap();
    let port_a = subsys.makeport_for_proc(&proc_a, fd_a).unwrap();
    let _port_b = subsys.makeport_for_proc(&proc_b, fd_b).unwrap();
    assert_eq!(subsys.active_fileports_count(), 2);

    let _ = subsys.makefd_for_proc(&proc_a, port_a).unwrap();
    subsys.mknod_raw(&vfs, 0, "/tmp/m116_sum/dev0", S_IFCHR_MODE | 0o600, 0x0101).unwrap();
    subsys.mkfifo_raw(&vfs, "/tmp/m116_sum/fifo0", 0o644).unwrap();

    subsys.on_process_exit(proc_a.pid);
    assert_eq!(subsys.active_fileports_count(), 1);

    let expected =
        "active_fileports=1 makeport_calls=2 makefd_calls=1 mknod_calls=1 mkfifo_calls=1";
    assert_eq!(subsys.format_summary(), expected);
    assert_eq!(subsys.telemetry_summary(), expected);
}
