//! Wave 6 Track 9 — Integration Tests for `IrqRwLock` Concurrent Sysctl Identity Caches
//! (`kern.hostname`, `kern.osproductversion`, `kern.osversion`, `hw.memsize`),
//! 16-Shard 64B-Aligned `PTY_HANDLE_REGISTRY`, and 16-Shard 64B-Aligned `VSOCK_SOCKOPTS`.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::ipc_tty::{poll_pty_evfilt_read, PtyPair};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_GETSOCKOPT, SYS_SETSOCKOPT, SYS_SOCKET,
    SYS_SYSCTL,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vsock_consts::{AF_VSOCK_DARWIN, SOCK_STREAM_VSOCK};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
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

fn read_sysctl(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    scratch: u64,
    mib: &[i32],
) -> Vec<u8> {
    let mut stats = SyscallStats::default();
    let mib_va = scratch;
    let oldp_va = scratch + 0x100;
    let oldlen_va = scratch + 0x400;

    let mut mib_bytes = Vec::with_capacity(mib.len() * 4);
    for &c in mib {
        mib_bytes.extend_from_slice(&c.to_le_bytes());
    }
    let cap: u64 = 256;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(mib_va, &mib_bytes).unwrap();
        vm.write_user_bytes(oldlen_va, &cap.to_le_bytes()).unwrap();
    }
    let act = router.dispatch(
        proc,
        &bsd_frame(SYS_SYSCTL, mib_va, mib.len() as u64, oldp_va, oldlen_va, 0, 0),
        &mut stats,
    );
    assert!(
        matches!(act, SyscallAction::ReturnToUser(0)),
        "sysctl {:?} failed: {:?}",
        mib,
        act
    );
    let len_bytes = proc.task.vm.lock().read_user_bytes(oldlen_va, 8).unwrap();
    let len = u64::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
    proc.task.vm.lock().read_user_bytes(oldp_va, len).unwrap()
}

#[test]
fn test_wave6_concurrent_8thread_sysctl_identity_and_hostname() {
    let vfs = RamFs::new(true);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for tid in 0..8usize {
        let vfs = Arc::clone(&vfs);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
            let router = XnuSyscallRouter::new(mig);
            let proc = BsdProcess::spawn_new(6900 + tid as u32, 0, vfs, false);
            let scratch = proc
                .task
                .vm
                .lock()
                .map_mach_vm_anonymous_lazy(
                    0x3600_0000 + (tid as u64) * 0x10000,
                    false,
                    true,
                    4096,
                    0,
                    VmProt::RW,
                )
                .unwrap();

            barrier.wait();
            for iter in 0..24 {
                if tid == 0 && iter % 6 == 0 {
                    let new_name = format!("rxnu-node-{}.local\0", iter);
                    let mib_va = scratch;
                    let newp_va = scratch + 0x500;
                    let mut mib_bytes = Vec::new();
                    for &c in &[1i32, 10i32] {
                        mib_bytes.extend_from_slice(&c.to_le_bytes());
                    }
                    {
                        let mut vm = proc.task.vm.lock();
                        vm.write_user_bytes(mib_va, &mib_bytes).unwrap();
                        vm.write_user_bytes(newp_va, new_name.as_bytes()).unwrap();
                    }
                    let mut stats = SyscallStats::default();
                    let act = router.dispatch(
                        &proc,
                        &bsd_frame(
                            SYS_SYSCTL,
                            mib_va,
                            2,
                            0,
                            0,
                            newp_va,
                            new_name.len() as u64,
                        ),
                        &mut stats,
                    );
                    assert!(matches!(act, SyscallAction::ReturnToUser(0)));
                }

                let host = read_sysctl(&router, &proc, scratch, &[1, 10]);
                assert!(host.ends_with(&[0]) && host.len() > 1);

                let osver = read_sysctl(&router, &proc, scratch, &[1, 65]);
                assert!(osver.ends_with(&[0]) && osver.len() > 1);

                let prodver = read_sysctl(&router, &proc, scratch, &[1, 101]);
                assert!(prodver.ends_with(&[0]) && prodver.len() > 1);

                let mem = read_sysctl(&router, &proc, scratch, &[6, 24]);
                assert_eq!(mem.len(), 8);
                let mem_bytes = u64::from_le_bytes(mem.try_into().unwrap());
                assert!(mem_bytes > 0);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn test_wave6_pty_handle_registry_16shard_concurrent_lookup_and_expiry() {
    let mut pairs: Vec<Arc<PtyPair>> = Vec::with_capacity(64);
    let mut ids: Vec<u64> = Vec::with_capacity(64);
    for idx in 0..64u32 {
        let p = PtyPair::new_with_index(idx);
        p.add_master();
        p.add_slave();
        ids.push(p.pty_handle_id());
        pairs.push(p);
    }

    let ids_arc = Arc::new(ids);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let ids_arc = Arc::clone(&ids_arc);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for &hid in ids_arc.iter() {
                let m_tag = format!("__pty_m:{}", hid);
                let s_tag = format!("__pty_s:{}", hid);
                let (m_rd, m_eof) = poll_pty_evfilt_read(&m_tag).expect("master handle missing");
                let (s_rd, s_eof) = poll_pty_evfilt_read(&s_tag).expect("slave handle missing");
                assert_eq!(m_rd, 0);
                assert_eq!(s_rd, 0);
                assert!(!m_eof);
                assert!(!s_eof);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    pairs[0].write_master(b"hi\n").unwrap();
    let s_tag0 = format!("__pty_s:{}", ids_arc[0]);
    let (rd, _) = poll_pty_evfilt_read(&s_tag0).unwrap();
    assert!(rd >= 3);

    let expired_ids: Vec<u64> = ids_arc[32..].to_vec();
    pairs.truncate(32);
    for &hid in &expired_ids {
        let tag = format!("__pty_m:{}", hid);
        assert_eq!(poll_pty_evfilt_read(&tag), None);
    }
    for &hid in &ids_arc[..32] {
        let tag = format!("__pty_m:{}", hid);
        assert!(poll_pty_evfilt_read(&tag).is_some());
    }
}

#[test]
fn test_wave6_vsock_sockopts_16shard_concurrent_roundtrip() {
    let vfs = RamFs::new(true);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for tid in 0..8u32 {
        let vfs = Arc::clone(&vfs);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
            let router = XnuSyscallRouter::new(mig);
            let proc = BsdProcess::spawn_new(7900 + tid, 0, vfs, false);
            let mut stats = SyscallStats::default();
            let scratch = proc
                .task
                .vm
                .lock()
                .map_mach_vm_anonymous_lazy(
                    0x3700_0000 + (tid as u64) * 0x10000,
                    false,
                    true,
                    4096,
                    0,
                    VmProt::RW,
                )
                .unwrap();

            barrier.wait();
            for iter in 0..16u32 {
                let fd = match router.dispatch(
                    &proc,
                    &bsd_frame(
                        SYS_SOCKET,
                        AF_VSOCK_DARWIN as u64,
                        SOCK_STREAM_VSOCK as u64,
                        0,
                        0,
                        0,
                        0,
                    ),
                    &mut stats,
                ) {
                    SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
                    other => panic!("socket(AF_VSOCK) failed: {:?}", other),
                };

                let tc: u32 = 100 + tid * 10 + iter;
                let tc_va = scratch;
                let tc_out_va = scratch + 0x40;
                let tc_len_va = scratch + 0x80;
                {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(tc_va, &tc.to_le_bytes()).unwrap();
                    vm.write_user_bytes(tc_len_va, &4u32.to_le_bytes()).unwrap();
                }
                assert!(matches!(
                    router.dispatch(
                        &proc,
                        &bsd_frame(
                            SYS_SETSOCKOPT,
                            fd,
                            rxnu_net::SOL_SOCKET_DARWIN as u64,
                            rxnu_net::SO_TRAFFIC_CLASS as u64,
                            tc_va,
                            4,
                            0,
                        ),
                        &mut stats,
                    ),
                    SyscallAction::ReturnToUser(0)
                ));
                assert!(matches!(
                    router.dispatch(
                        &proc,
                        &bsd_frame(
                            SYS_GETSOCKOPT,
                            fd,
                            rxnu_net::SOL_SOCKET_DARWIN as u64,
                            rxnu_net::SO_TRAFFIC_CLASS as u64,
                            tc_out_va,
                            tc_len_va,
                            0,
                        ),
                        &mut stats,
                    ),
                    SyscallAction::ReturnToUser(0)
                ));
                let got_tc = u32::from_le_bytes(
                    proc.task
                        .vm
                        .lock()
                        .read_user_bytes(tc_out_va, 4)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                );
                assert_eq!(got_tc, tc);

                let mut uuid = [0u8; 16];
                for (i, b) in uuid.iter_mut().enumerate() {
                    *b = (tid as u8).wrapping_mul(17).wrapping_add(iter as u8).wrapping_add(i as u8);
                }
                let u_va = scratch + 0x100;
                let u_out_va = scratch + 0x140;
                let u_len_va = scratch + 0x180;
                {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(u_va, &uuid).unwrap();
                    vm.write_user_bytes(u_len_va, &16u32.to_le_bytes()).unwrap();
                }
                assert!(matches!(
                    router.dispatch(
                        &proc,
                        &bsd_frame(
                            SYS_SETSOCKOPT,
                            fd,
                            rxnu_net::SOL_SOCKET_DARWIN as u64,
                            rxnu_net::SO_DELEGATED_UUID as u64,
                            u_va,
                            16,
                            0,
                        ),
                        &mut stats,
                    ),
                    SyscallAction::ReturnToUser(0)
                ));
                assert!(matches!(
                    router.dispatch(
                        &proc,
                        &bsd_frame(
                            SYS_GETSOCKOPT,
                            fd,
                            rxnu_net::SOL_SOCKET_DARWIN as u64,
                            rxnu_net::SO_DELEGATED_UUID as u64,
                            u_out_va,
                            u_len_va,
                            0,
                        ),
                        &mut stats,
                    ),
                    SyscallAction::ReturnToUser(0)
                ));
                let got_uuid = proc.task.vm.lock().read_user_bytes(u_out_va, 16).unwrap();
                assert_eq!(got_uuid.as_slice(), &uuid);

                let ext: u64 = 0xDEAD_0000_0000_0000 | ((tid as u64) << 16) | (iter as u64);
                let e_va = scratch + 0x200;
                let e_out_va = scratch + 0x240;
                let e_len_va = scratch + 0x280;
                {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(e_va, &ext.to_le_bytes()).unwrap();
                    vm.write_user_bytes(e_len_va, &8u32.to_le_bytes()).unwrap();
                }
                assert!(matches!(
                    router.dispatch(
                        &proc,
                        &bsd_frame(
                            SYS_SETSOCKOPT,
                            fd,
                            rxnu_net::SOL_SOCKET_DARWIN as u64,
                            rxnu_net::SO_NP_EXTENSIONS as u64,
                            e_va,
                            8,
                            0,
                        ),
                        &mut stats,
                    ),
                    SyscallAction::ReturnToUser(0)
                ));
                assert!(matches!(
                    router.dispatch(
                        &proc,
                        &bsd_frame(
                            SYS_GETSOCKOPT,
                            fd,
                            rxnu_net::SOL_SOCKET_DARWIN as u64,
                            rxnu_net::SO_NP_EXTENSIONS as u64,
                            e_out_va,
                            e_len_va,
                            0,
                        ),
                        &mut stats,
                    ),
                    SyscallAction::ReturnToUser(0)
                ));
                let got_ext = u64::from_le_bytes(
                    proc.task
                        .vm
                        .lock()
                        .read_user_bytes(e_out_va, 8)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                );
                assert_eq!(got_ext, ext);

                assert!(matches!(
                    router.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd, 0, 0, 0, 0, 0), &mut stats),
                    SyscallAction::ReturnToUser(0)
                ));
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
}
