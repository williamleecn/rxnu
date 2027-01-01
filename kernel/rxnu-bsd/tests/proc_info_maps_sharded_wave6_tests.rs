#![forbid(unsafe_code)]

//! Wave 6 Track 4: 16-Shard 64B-Aligned `proc_info` & Thread Telemetry Maps Integration Tests.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::coalition_persona_consts::{
    COALITION_CREATE_FLAGS_PRIVILEGED, COALITION_CREATE_FLAGS_TYPE_SHIFT, COALITION_ID_KERNEL,
    COALITION_OP_CREATE, COALITION_TYPE_JETSAM, COALITION_TYPE_RESOURCE,
};
use rxnu_bsd::os_reason_consts::OS_REASON_JETSAM;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_COALITION, SYS_PROC_INFO};
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SHARDS: usize = 16;

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

const fn shard_for_key(key: usize) -> usize {
    (splitmix64(key as u64) as usize) & (SHARDS - 1)
}

const fn shard_for_vfs_pid(vfs_addr: usize, pid: u32) -> usize {
    let key = (vfs_addr as u64) ^ ((pid as u64).rotate_left(32));
    (splitmix64(key) as usize) & (SHARDS - 1)
}

struct ProcCtx {
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
}

impl ProcCtx {
    fn new(vfs: Arc<RamFs>, pid: u32, ppid: u32) -> Self {
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new_with_ppid(pid, ppid, 0, vfs, false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW)
            .unwrap();
        Self { router, proc, va }
    }

    fn call_ok(&self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let frame = SyscallFrame {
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
        };
        let mut stats = SyscallStats::default();
        match self.router.dispatch(&self.proc, &frame, &mut stats) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} unexpected action: {other:?}"),
        }
    }

    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap()
    }
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[test]
fn splitmix64_hits_all_16_shards_with_balanced_distribution() {
    let mut key_counts = [0usize; SHARDS];
    for key in 1usize..=2048 {
        key_counts[shard_for_key(key)] += 1;
    }
    assert!(key_counts.iter().all(|&c| c > 0));
    assert!(key_counts.iter().all(|&c| (64..=192).contains(&c)));

    let mut pair_counts = [0usize; SHARDS];
    let vfs_addr = 0xFFFF_8000_0040_1000usize;
    for pid in 1u32..=2048 {
        pair_counts[shard_for_vfs_pid(vfs_addr, pid)] += 1;
    }
    assert!(pair_counts.iter().all(|&c| c > 0));
    assert!(pair_counts.iter().all(|&c| (64..=192).contains(&c)));
}

#[test]
fn concurrent_proc_info_threads_coalition_egid_and_exit_reason() {
    let vfs = RamFs::new(false);
    let root = ProcCtx::new(Arc::clone(&vfs), 1, 0);
    let _ = root.call_ok(
        SYS_COALITION,
        COALITION_OP_CREATE as u64,
        root.va,
        (COALITION_TYPE_RESOURCE << COALITION_CREATE_FLAGS_TYPE_SHIFT
            | COALITION_CREATE_FLAGS_PRIVILEGED) as u64,
        0,
        0,
        0,
    );
    let _ = root.call_ok(
        SYS_COALITION,
        COALITION_OP_CREATE as u64,
        root.va + 0x100,
        (COALITION_TYPE_JETSAM << COALITION_CREATE_FLAGS_TYPE_SHIFT
            | COALITION_CREATE_FLAGS_PRIVILEGED) as u64,
        0,
        0,
        0,
    );

    let workers = 8u32;
    let procs_per_worker = 4u32;
    let mut handles = Vec::new();
    let mut all_shards = BTreeSet::new();

    for w in 0..workers {
        for p_idx in 0..procs_per_worker {
            let pid = 100 + w * 16 + p_idx;
            all_shards.insert(shard_for_vfs_pid(core::ptr::from_ref(vfs.as_ref()) as usize, pid));
        }
        let vfs_c = Arc::clone(&vfs);
        handles.push(thread::spawn(move || {
            for p_idx in 0..procs_per_worker {
                let pid = 100 + w * 16 + p_idx;
                let ctx = ProcCtx::new(Arc::clone(&vfs_c), pid, 1);
                let tid1 = ((pid as u64) << 16) | 2;
                let tid2 = ((pid as u64) << 16) | 3;

                vfs_c.set_proc_active_tid_hint(&ctx.proc, Some(tid1));
                vfs_c.register_proc_thread(pid, tid2).unwrap();
                let name = format!("w{w}_p{p_idx}");
                vfs_c.set_proc_thread_name(pid, tid1, &name).unwrap();
                vfs_c.record_proc_thread_cpu_ns(pid, tid1, 50_000, 12_500).unwrap();

                let n_threads = ctx.call_ok(
                    SYS_PROC_INFO,
                    PROC_INFO_CALL_PIDINFO as u64,
                    pid as u64,
                    PROC_PIDLISTTHREADS as u64,
                    0,
                    ctx.va + 0x200,
                    256,
                );
                assert!(n_threads >= (3 * 8) as i64);

                const BSDINFO_LEN: usize = 136;
                let bsd_ret = ctx.call_ok(
                    SYS_PROC_INFO,
                    PROC_INFO_CALL_PIDINFO as u64,
                    pid as u64,
                    PROC_PIDTBSDINFO as u64,
                    0,
                    ctx.va + 0x400,
                    BSDINFO_LEN as u64,
                );
                assert_eq!(bsd_ret, BSDINFO_LEN as i64);
                let bsd = ctx.read_vm(ctx.va + 0x400, BSDINFO_LEN);
                assert_eq!(rd_u32(&bsd, 12), pid);

                let coal_ret = ctx.call_ok(
                    SYS_PROC_INFO,
                    PROC_INFO_CALL_PIDINFO as u64,
                    pid as u64,
                    PROC_PIDCOALITIONINFO as u64,
                    0,
                    ctx.va + 0x600,
                    SIZEOF_PROC_PIDCOALITIONINFO as u64,
                );
                assert_eq!(coal_ret, SIZEOF_PROC_PIDCOALITIONINFO as i64);
                let coal = ctx.read_vm(ctx.va + 0x600, SIZEOF_PROC_PIDCOALITIONINFO);
                assert!(rd_u64(&coal, 0) >= COALITION_ID_KERNEL);

                let reason_text = format!("jetsam-{pid}");
                vfs_c.set_proc_exit_reason(pid, OS_REASON_JETSAM, 0x42, 0x7, &reason_text);
                let er_ret = ctx.call_ok(
                    SYS_PROC_INFO,
                    PROC_INFO_CALL_PIDINFO as u64,
                    pid as u64,
                    PROC_PIDEXITREASONBASICINFO as u64,
                    0,
                    ctx.va + 0x800,
                    SIZEOF_PROC_EXITREASONBASICINFO as u64,
                );
                assert_eq!(er_ret, SIZEOF_PROC_EXITREASONBASICINFO as i64);
                let er = ctx.read_vm(ctx.va + 0x800, SIZEOF_PROC_EXITREASONBASICINFO);
                assert_eq!(rd_u32(&er, 0), OS_REASON_JETSAM);
                assert_eq!(rd_u64(&er, 4), 0x42);

                vfs_c.set_proc_active_tid_hint(&ctx.proc, None);
                vfs_c.unregister_proc_thread(pid, tid2).unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    assert!(all_shards.len() >= 10);
}

#[test]
fn process_purge_cleans_sharded_thread_and_udata_maps() {
    let vfs = RamFs::new(false);
    let ctx1 = ProcCtx::new(Arc::clone(&vfs), 777, 1);
    let tid1 = (777u64 << 16) | 1;
    let tid2 = (777u64 << 16) | 2;
    vfs.register_proc_thread(777, tid2).unwrap();

    let token = 0xDEAD_BEEF_CAFE_0001u64;
    ctx1.proc.task.vm.lock().write_user_bytes(ctx1.va, &token.to_le_bytes()).unwrap();
    let _ = ctx1.call_ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_UDATA_INFO as u64,
        777,
        PROC_UDATA_INFO_SET as u64,
        0,
        ctx1.va,
        SIZEOF_PROC_UDATA_INFO as u64,
    );
    let _ = ctx1.call_ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_UDATA_INFO as u64,
        777,
        PROC_UDATA_INFO_GET as u64,
        0,
        ctx1.va + 0x40,
        SIZEOF_PROC_UDATA_INFO as u64,
    );
    assert_eq!(rd_u64(&ctx1.read_vm(ctx1.va + 0x40, 8), 0), token);

    let n_before = ctx1.call_ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64,
        777,
        PROC_PIDLISTTHREADS as u64,
        0,
        ctx1.va + 0x100,
        64,
    );
    assert_eq!(n_before, 16);
    let tbuf_before = ctx1.read_vm(ctx1.va + 0x100, 16);
    assert!(rd_u64(&tbuf_before, 0) == tid1 || rd_u64(&tbuf_before, 8) == tid1);
    assert!(rd_u64(&tbuf_before, 0) == tid2 || rd_u64(&tbuf_before, 8) == tid2);

    let kq = rxnu_bsd::kqueue::KqueueInstance::new();
    let egid = Arc::new(core::sync::atomic::AtomicU32::new(42));
    vfs.bind_proc_egid_and_workq(777, &egid, &kq);

    // Respawning the same PID calls register_process_meta -> purge_proc_instance_maps(prev.instance_id).
    let ctx2 = ProcCtx::new(Arc::clone(&vfs), 777, 1);
    ctx2.proc.task.vm.lock().write_user_bytes(ctx2.va + 0x40, &0xFFFFu64.to_le_bytes()).unwrap();
    let _ = ctx2.call_ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_UDATA_INFO as u64,
        777,
        PROC_UDATA_INFO_GET as u64,
        0,
        ctx2.va + 0x40,
        SIZEOF_PROC_UDATA_INFO as u64,
    );
    assert_eq!(rd_u64(&ctx2.read_vm(ctx2.va + 0x40, 8), 0), 0);

    let n_after = ctx2.call_ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64,
        777,
        PROC_PIDLISTTHREADS as u64,
        0,
        ctx2.va + 0x100,
        64,
    );
    assert_eq!(n_after, 8);
    assert_eq!(rd_u64(&ctx2.read_vm(ctx2.va + 0x100, 8), 0), tid1);
}
