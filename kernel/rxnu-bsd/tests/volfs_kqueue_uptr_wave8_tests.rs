#![forbid(unsafe_code)]

//! Wave 8 Track 6 Integration Tests:
//! - 64B cache-line alignment of `KQUEUE_UPTR_SHADOW_MAP` (32 shards) and
//!   `VolfsSparseEngine` (16 prealloc + 16 hole shards)
//! - 8-thread concurrent `/.vol/<fsid>/<ino>` resolution + `F_PUNCHHOLE` /
//!   `SEEK_HOLE` / `SEEK_DATA` across 128 paths
//! - 8-thread concurrent `record_kqueue_uptr_tuples` + `PROC_PIDLISTUPTRS` queries
//!   across 32 `KqueueInstance`s

use std::sync::{Arc, Barrier};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::kqueue::{
    EV_ADD, EV_DELETE, EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC, EVFILT_USER, KeventQosWire,
    KqueueInstance,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::SYS_PROC_INFO;
use rxnu_bsd::syscall::proc_info_consts::{PROC_PIDLISTUPTRS, SIZEOF_PROC_UPTR};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{O_RDWR, RamFs, SEEK_DATA, SEEK_HOLE};
use rxnu_bsd::vfs_volfs_punchhole::{
    DarwinFPunchHole, FPUNCHHOLE_WIRE_SIZE, F_PUNCHHOLE_DARWIN, VOLFS_SPARSE_SHARDS,
    handle_fcntl_sparse_block_op,
};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

fn spawn_proc_with_vm(pid: u32, vfs: &Arc<RamFs>) -> (Arc<BsdProcess>, u64) {
    let proc = BsdProcess::spawn_new(pid, 501, Arc::clone(vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0, VmProt::RW)
        .expect("alloc user buffer");
    (proc, va)
}

fn dispatch_proc_pidinfo(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    pid: u32,
    flavor: i32,
    buf_va: u64,
    buf_size: usize,
) -> i64 {
    let mut stats = SyscallStats::default();
    let frame = SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, SYS_PROC_INFO),
        arg0_rdi: 2, // PROC_INFO_CALL_PIDINFO
        arg1_rsi: pid as u64,
        arg2_rdx: flavor as u64,
        arg3_r10: 0,
        arg4_r8: buf_va,
        arg5_r9: buf_size as u64,
        user_rip: 0x1000_0100,
        user_rsp: USER_RSP_VA,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    match router.dispatch(proc, &frame, &mut stats) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("proc_info failed: {other:?}"),
    }
}

#[test]
fn w8_t6_kqueue_uptr_and_volfs_sparse_shards_are_64b_aligned() {
    let kq_addrs = RamFs::kqueue_uptr_shard_addrs();
    assert_eq!(kq_addrs.len(), 32);
    for (i, &addr) in kq_addrs.iter().enumerate() {
        assert_eq!(addr % 64, 0, "kqueue uptr shard {i} at {addr:#x} not 64B-aligned");
        if i > 0 {
            let gap = addr.abs_diff(kq_addrs[i - 1]);
            assert!(gap >= 64, "kqueue uptr shard {i} too close to shard {}: gap={gap}", i - 1);
        }
    }

    let vfs = RamFs::new(false);
    assert_eq!(vfs.volfs_hole_entry_count(), 0);
    assert!(vfs.punched_hole_ranges_for_path("/tmp/unpunched").is_empty());
    assert_eq!(vfs.preallocated_bytes_for_path("/tmp/unpunched"), 0);

    let (p_addrs, h_addrs) = vfs.volfs_sparse_shard_addrs();
    assert_eq!(p_addrs.len(), VOLFS_SPARSE_SHARDS);
    assert_eq!(h_addrs.len(), VOLFS_SPARSE_SHARDS);
    for i in 0..VOLFS_SPARSE_SHARDS {
        assert_eq!(p_addrs[i] % 64, 0, "volfs prealloc shard {i} at {:#x} not 64B-aligned", p_addrs[i]);
        assert_eq!(h_addrs[i] % 64, 0, "volfs hole shard {i} at {:#x} not 64B-aligned", h_addrs[i]);
        if i > 0 {
            assert!(p_addrs[i].abs_diff(p_addrs[i - 1]) >= 64);
            assert!(h_addrs[i].abs_diff(h_addrs[i - 1]) >= 64);
        }
    }
}

#[test]
fn w8_t6_concurrent_volfs_resolution_punchhole_and_seek_128_paths() {
    let vfs = RamFs::new(false);
    let _ = vfs.mkdir("/tmp/w8_volfs");
    let fsid: u64 = 0x0100_0001;
    let payload = vec![0xA5u8; 8192];

    let mut paths_and_inos = Vec::with_capacity(128);
    for i in 0..128usize {
        let p = format!("/tmp/w8_volfs/file_{i:03}.bin");
        vfs.insert_file_with_mode(&p, 0o100644, payload.clone()).expect("insert file");
        let st = vfs.stat_path_ex(&p, false).expect("stat file");
        paths_and_inos.push((p, st.ino));
    }

    let barrier = Arc::new(Barrier::new(8));
    let paths_arc = Arc::new(paths_and_inos);
    let mut handles = Vec::with_capacity(8);

    for tid in 0..8usize {
        let vfs_c = Arc::clone(&vfs);
        let b = Arc::clone(&barrier);
        let list = Arc::clone(&paths_arc);
        handles.push(thread::spawn(move || {
            let (proc, user_va) = spawn_proc_with_vm(8100 + tid as u32, &vfs_c);
            let start = tid * 16;
            let end = start + 16;
            b.wait();

            for (idx, (path, ino)) in list[start..end].iter().enumerate() {
                let volfs_path = format!("/.vol/{fsid}/{ino}");
                let resolved = vfs_c
                    .try_resolve_volfs_path(&volfs_path)
                    .expect("resolve volfs path");
                assert_eq!(&resolved, path);

                let fd = proc.fds.lock().open(path, O_RDWR).expect("open");
                assert_eq!(proc.fds.lock().lseek(fd, 0, SEEK_DATA).expect("seek_data"), 0);
                assert_eq!(proc.fds.lock().lseek(fd, 0, SEEK_HOLE).expect("seek_hole"), 8192);

                let fp = DarwinFPunchHole {
                    fp_flags: 0,
                    reserved: 0,
                    fp_offset: 0,
                    fp_length: 4096,
                };
                let wire: [u8; FPUNCHHOLE_WIRE_SIZE] = fp.encode_le();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(user_va, &wire)
                    .expect("write fpunchhole");
                let rc = handle_fcntl_sparse_block_op(&proc, fd, F_PUNCHHOLE_DARWIN, user_va)
                    .expect("F_PUNCHHOLE");
                assert_eq!(rc, 0);

                let holes = vfs_c.punched_hole_ranges_for_path(path);
                assert_eq!(holes, vec![(0, 4096)]);

                let peer = &list[(start + idx + 17) % 128];
                let peer_volfs = format!("/.vol/{fsid:#x}/{}", peer.1);
                assert_eq!(vfs_c.try_resolve_volfs_path(&peer_volfs).as_deref(), Some(peer.0.as_str()));

                let _ = proc.fds.lock().close(fd);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let stats = vfs.volfs_punchhole_stats();
    assert_eq!(stats.punchhole_calls, 128);
    assert_eq!(stats.punchhole_bytes_zeroed, 128 * 4096);
    assert_eq!(vfs.volfs_hole_entry_count(), 128);
    assert!(stats.volfs_resolutions >= 256);
}

#[test]
fn w8_t6_concurrent_kqueue_uptr_updates_and_proc_pidlistuptrs_32_kqueues() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let (proc, main_va) = spawn_proc_with_vm(8200, &vfs);

    // Create 32 live KqueueInstances registered as FDs in `proc`.
    let mut kqueues: Vec<Arc<KqueueInstance>> = Vec::with_capacity(32);
    for i in 0..32usize {
        let fd = proc.fds.lock().alloc_kqueue().expect("alloc_kqueue");
        let kq = proc.fds.lock().get_kqueue(fd).expect("get_kqueue");
        let ident = 100 + i as u64;
        let udata = 0x1000_0000 + (i as u64) * 0x100;
        let ch = KeventQosWire {
            ident,
            filter: EVFILT_USER,
            flags: EV_ADD,
            fflags: 0,
            data: 0,
            udata,
            qos: 0,
            xflags: 0,
            ext: [0; 4],
        };
        {
            let ipc = proc.task.ipc.lock();
            let _ = kq.process_qos_changes_and_poll(&ipc, &[ch], 0);
        }
        assert!(!kq.is_empty());
        RamFs::record_kqueue_uptr_tuples(&kq, &[(EVFILT_USER, ident, EV_ADD, udata)], &[], false);
        kqueues.push(kq);
    }

    let barrier = Arc::new(Barrier::new(8));
    let kqs_arc = Arc::new(kqueues);
    let mut handles = Vec::with_capacity(8);

    for tid in 0..8usize {
        let b = Arc::clone(&barrier);
        let kqs = Arc::clone(&kqs_arc);
        let router_c = Arc::clone(&router);
        let proc_c = Arc::clone(&proc);
        let va_off = (tid as u64) * 0x400;
        handles.push(thread::spawn(move || {
            b.wait();
            if tid < 4 {
                let start = tid * 8;
                for i in start..(start + 8) {
                    let kq = &kqs[i];
                    let extra_udata = 0x2000_0000 + (i as u64) * 0x100;
                    let temp_udata = 0x3000_0000 + (i as u64) * 0x100;

                    for iter in 0..16u64 {
                        // No-op fast-path (skips write lock).
                        RamFs::record_kqueue_uptr_tuples(kq, &[], &[], false);
                        // Failed EV_ERROR change (must never leak into shadow map).
                        RamFs::record_kqueue_uptr_tuples(
                            kq,
                            &[(EVFILT_USER, 999, EV_ADD | EV_UDATA_SPECIFIC, 0xDEAD_BEEF)],
                            &[(EVFILT_USER, 999, EV_ERROR, 0xDEAD_BEEF, 22)],
                            false,
                        );
                        // Add + keep `extra_udata`.
                        RamFs::record_kqueue_uptr_tuples(
                            kq,
                            &[(EVFILT_USER, 500 + iter, EV_ADD | EV_UDATA_SPECIFIC, extra_udata)],
                            &[],
                            false,
                        );
                        // Add then deliver with EV_ONESHOT (removes `temp_udata`).
                        RamFs::record_kqueue_uptr_tuples(
                            kq,
                            &[(EVFILT_USER, 800 + iter, EV_ADD | EV_UDATA_SPECIFIC, temp_udata)],
                            &[],
                            false,
                        );
                        RamFs::record_kqueue_uptr_tuples(
                            kq,
                            &[],
                            &[(EVFILT_USER, 800 + iter, EV_ONESHOT | EV_UDATA_SPECIFIC, temp_udata, 1)],
                            false,
                        );
                    }
                    RamFs::record_kqueue_uptr_tuples(
                        kq,
                        &[(EVFILT_USER, 500, EV_DELETE | EV_UDATA_SPECIFIC, extra_udata)],
                        &[],
                        false,
                    );
                }
            } else {
                let buf_va = main_va + va_off;
                let buf_size = 64 * SIZEOF_PROC_UPTR;
                let mut seen_non_empty = 0usize;
                for _ in 0..64 {
                    let ret = dispatch_proc_pidinfo(
                        &router_c,
                        &proc_c,
                        8200,
                        PROC_PIDLISTUPTRS,
                        buf_va,
                        buf_size,
                    );
                    assert!(ret >= 0);
                    let nbytes = ret as usize;
                    assert_eq!(nbytes % SIZEOF_PROC_UPTR, 0);
                    if nbytes > 0 {
                        seen_non_empty += 1;
                        let bytes = proc_c
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(buf_va, nbytes)
                            .expect("read uptrs");
                        for chunk in bytes.chunks_exact(SIZEOF_PROC_UPTR) {
                            let v = u64::from_le_bytes(chunk.try_into().unwrap());
                            assert_ne!(v, 0xDEAD_BEEF);
                            assert_ne!(v, 0);
                        }
                    }
                }
                assert!(seen_non_empty >= 32);
            }
        }));
    }

    for h in handles {
        h.join().expect("kqueue uptr thread panicked");
    }

    // Final deterministic check: all 32 base and 32 extra udatas exist; temp/error udatas do not.
    let buf_size = 128 * SIZEOF_PROC_UPTR;
    let ret = dispatch_proc_pidinfo(&router, &proc, 8200, PROC_PIDLISTUPTRS, main_va, buf_size);
    assert!(ret > 0);
    let bytes = proc
        .task
        .vm
        .lock()
        .read_user_bytes(main_va, ret as usize)
        .expect("read final uptrs");
    let uptrs: Vec<u64> = bytes
        .chunks_exact(SIZEOF_PROC_UPTR)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect();
    for i in 0..32u64 {
        assert!(uptrs.contains(&(0x1000_0000 + i * 0x100)), "missing base uptr for kq {i}");
        assert!(uptrs.contains(&(0x2000_0000 + i * 0x100)), "missing extra uptr for kq {i}");
        assert!(!uptrs.contains(&(0x3000_0000 + i * 0x100)), "stale oneshot uptr for kq {i}");
    }
    assert!(!uptrs.contains(&0xDEAD_BEEF));
}
