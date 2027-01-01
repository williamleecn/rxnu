#![forbid(unsafe_code)]

//! Wave 6 Track 5 Integration Tests:
//! 16-shard 64B-aligned `VNODE_BIRTHTIME_MAP` (`IrqRwLock` + `BIRTHTIME_OVERRIDE_COUNT`)
//! and 16-shard 64B-aligned `RESPONSIBLE_PID_OVERRIDES` (`IrqRwLock` + lock-free-empty counter).

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::attrlist::{
    birthtime_override_count, birthtime_override_get, birthtime_shard_index,
};
use rxnu_bsd::vfs::attrlist_consts::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;
use std::thread;

const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;
const QTN_RESPONSIBILITY_GET: u64 = 0xb4;
const QTN_RESPONSIBILITY_SET: u64 = 0xb5;
const QTN_RESPONSIBILITY_GET3: u64 = 0xb6;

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
        user_rsp: USER_RSP_VA,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn encode_attrlist(cmn: u32, vol: u32, dir: u32, file: u32, fork: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..2].copy_from_slice(&ATTR_BIT_MAP_COUNT.to_le_bytes());
    b[4..8].copy_from_slice(&cmn.to_le_bytes());
    b[8..12].copy_from_slice(&vol.to_le_bytes());
    b[12..16].copy_from_slice(&dir.to_le_bytes());
    b[16..20].copy_from_slice(&file.to_le_bytes());
    b[20..24].copy_from_slice(&fork.to_le_bytes());
    b
}

fn rd_i64(b: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

struct Env {
    vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl Env {
    fn new(pid: u32, uid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0, true, false, 0x2_0000, 0, VmProt::RW)
            .unwrap();
        Self {
            vfs,
            router,
            proc,
            va,
            stats: SyscallStats::default(),
        }
    }

    fn write_vm(&self, addr: u64, data: &[u8]) {
        self.proc.task.vm.lock().write_user_bytes(addr, data).unwrap();
    }

    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap()
    }

    fn call(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        match self
            .router
            .dispatch(&self.proc, &bsd_frame(num, a0, a1, a2, a3, a4, a5), &mut self.stats)
        {
            SyscallAction::ReturnToUser(v) => v as i64,
            other => panic!("unexpected syscall action: {other:?}"),
        }
    }

    fn set_resp(&mut self, pol_va: u64, arg_va: u64, target_pid: i64, resp_pid: i64) {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&target_pid.to_le_bytes());
        buf[8..16].copy_from_slice(&resp_pid.to_le_bytes());
        self.write_vm(arg_va, &buf);
        assert_eq!(
            self.call(SYS_MAC_SYSCALL, pol_va, QTN_RESPONSIBILITY_SET, arg_va, 0, 0, 0),
            0
        );
    }

    fn get_resp_pid(&mut self, pol_va: u64, arg_va: u64, out_pid_va: u64, target_pid: i64) -> u64 {
        self.write_vm(out_pid_va, &0u64.to_le_bytes());
        let mut buf = [0u8; 40];
        buf[0..8].copy_from_slice(&target_pid.to_le_bytes());
        buf[8..16].copy_from_slice(&out_pid_va.to_le_bytes());
        self.write_vm(arg_va, &buf);
        assert_eq!(
            self.call(SYS_MAC_SYSCALL, pol_va, QTN_RESPONSIBILITY_GET, arg_va, 0, 0, 0),
            0
        );
        rd_u64(&self.read_vm(out_pid_va, 8), 0)
    }
}

#[test]
fn test_w6t5_birthtime_16_shard_distribution_and_fast_path() {
    let mut seen = [0usize; 16];
    for vfs_id in [0x1000usize, 0x2040, 0x3080, 0x40c0] {
        for i in 0..64 {
            let path = format!("/Applications/App{i}.app/Contents/MacOS/bin_{vfs_id}");
            let idx = birthtime_shard_index(vfs_id, &path);
            assert!(idx < 16);
            seen[idx] += 1;
        }
    }
    assert!(
        seen.iter().all(|&c| c > 0),
        "all 16 shards must receive entries, got {seen:?}"
    );
    assert_eq!(birthtime_override_get(0xDEAD_BEEF, "/nonexistent/w6t5"), None);
}

#[test]
fn test_w6t5_birthtime_getattr_setattr_persistence_and_count() {
    let mut e = Env::new(6501, 0);
    let path = "/w6t5_persist.dat";
    e.vfs.insert_file_with_mode(path, 0o100644, b"wave6".to_vec()).unwrap();
    let vfs_id = Arc::as_ptr(&e.vfs) as usize;
    let before = birthtime_override_count();

    let mut pbytes = path.as_bytes().to_vec();
    pbytes.push(0);
    e.write_vm(e.va, &pbytes);
    e.write_vm(
        e.va + 32,
        &encode_attrlist(ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_ADDEDTIME, 0, 0, 0, 0),
    );
    assert_eq!(e.call(SYS_GETATTRLIST, e.va, e.va + 32, e.va + 256, 64, 0, 0), 0);
    let b0 = e.read_vm(e.va + 256, 52);
    let orig_cr = rd_i64(&b0, 4);
    assert_eq!(birthtime_override_count(), before + 1);
    assert_eq!(birthtime_override_get(vfs_id, path).unwrap().0, orig_cr);

    let mut ts = [0u8; 16];
    e.write_vm(e.va + 64, &encode_attrlist(ATTR_CMN_MODTIME, 0, 0, 0, 0));
    ts[0..8].copy_from_slice(&1_888_000_000i64.to_le_bytes());
    ts[8..16].copy_from_slice(&111_222_333i64.to_le_bytes());
    e.write_vm(e.va + 128, &ts);
    assert_eq!(e.call(SYS_SETATTRLIST, e.va, e.va + 64, e.va + 128, 16, 0, 0), 0);
    assert_eq!(e.call(SYS_GETATTRLIST, e.va, e.va + 32, e.va + 256, 64, 0, 0), 0);
    let b1 = e.read_vm(e.va + 256, 52);
    assert_eq!((rd_i64(&b1, 20), rd_i64(&b1, 36)), (1_888_000_000, orig_cr));

    e.write_vm(e.va + 64, &encode_attrlist(ATTR_CMN_CRTIME, 0, 0, 0, 0));
    ts[0..8].copy_from_slice(&1_712_345_678i64.to_le_bytes());
    ts[8..16].copy_from_slice(&444_555_666i64.to_le_bytes());
    e.write_vm(e.va + 128, &ts);
    assert_eq!(e.call(SYS_SETATTRLIST, e.va, e.va + 64, e.va + 128, 16, 0, 0), 0);
    assert_eq!(birthtime_override_count(), before + 1);
    assert_eq!(birthtime_override_get(vfs_id, path), Some((1_712_345_678, 444_555_666)));
}

#[test]
fn test_w6t5_birthtime_8_thread_concurrent_stress() {
    let vfs = RamFs::new(false);
    let mut handles = Vec::new();
    for tid in 0..8u32 {
        let vfs_c = Arc::clone(&vfs);
        handles.push(thread::spawn(move || {
            let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
            let router = XnuSyscallRouter::new(mig);
            let proc = BsdProcess::spawn_new(6600 + tid, 0, Arc::clone(&vfs_c), false);
            let va = proc
                .task
                .vm
                .lock()
                .map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW)
                .unwrap();
            let mut stats = SyscallStats::default();
            let path = format!("/w6t5_t{tid}.bin");
            vfs_c.insert_file_with_mode(&path, 0o100644, vec![tid as u8]).unwrap();
            let mut pbuf = path.as_bytes().to_vec();
            pbuf.push(0);
            let set_al = encode_attrlist(ATTR_CMN_CRTIME, 0, 0, 0, 0);
            let get_al = encode_attrlist(ATTR_CMN_CRTIME, 0, 0, 0, 0);
            {
                let mut vm = proc.task.vm.lock();
                vm.write_user_bytes(va, &pbuf).unwrap();
                vm.write_user_bytes(va + 64, &set_al).unwrap();
                vm.write_user_bytes(va + 96, &get_al).unwrap();
            }
            for iter in 0..32i64 {
                let sec = 1_750_000_000 + (tid as i64) * 1000 + iter;
                let mut ts = [0u8; 16];
                ts[0..8].copy_from_slice(&sec.to_le_bytes());
                ts[8..16].copy_from_slice(&((iter as i64) * 10).to_le_bytes());
                proc.task.vm.lock().write_user_bytes(va + 128, &ts).unwrap();
                let set_act = router.dispatch(
                    &proc,
                    &bsd_frame(SYS_SETATTRLIST, va, va + 64, va + 128, 16, 0, 0),
                    &mut stats,
                );
                assert!(matches!(set_act, SyscallAction::ReturnToUser(0)));
                let get_act = router.dispatch(
                    &proc,
                    &bsd_frame(SYS_GETATTRLIST, va, va + 96, va + 256, 32, 0, 0),
                    &mut stats,
                );
                assert!(matches!(get_act, SyscallAction::ReturnToUser(0)));
                let out = proc.task.vm.lock().read_user_bytes(va + 256, 20).unwrap();
                assert_eq!((rd_i64(&out, 4), rd_i64(&out, 12)), (sec, iter * 10));
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
}

#[test]
fn test_w6t5_responsibility_roundtrip_chain_clear_and_dead_fallback() {
    let mut e = Env::new(6701, 501);
    let helper = BsdProcess::spawn_new(6702, 501, Arc::clone(&e.vfs), false);
    let root = BsdProcess::spawn_new(6703, 501, Arc::clone(&e.vfs), false);
    *root.exec_path.lock() = String::from("/Applications/Terminal.app/Contents/MacOS/Terminal");
    let pol_va = e.va;
    let arg_va = e.va + 0x100;
    let out_pid_va = e.va + 0x300;
    let tok_va = e.va + 0x340;
    e.write_vm(pol_va, b"Quarantine\0");

    assert_eq!(e.get_resp_pid(pol_va, arg_va, out_pid_va, 6701), 6701);

    e.set_resp(pol_va, arg_va, 6701, 6702);
    e.set_resp(pol_va, arg_va, 6702, 6703);
    assert_eq!(e.get_resp_pid(pol_va, arg_va, out_pid_va, 6701), 6703);

    let live_pv = e.proc.task.current_audit_token().vals[7] as u64;
    let mut q = [0u64; 25];
    q[0] = 6701;
    q[1] = live_pv;
    q[2] = tok_va;
    let mut q_bytes = [0u8; 25 * 8];
    for (i, &w) in q.iter().enumerate() {
        q_bytes[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    e.write_vm(arg_va, &q_bytes);
    assert_eq!(
        e.call(SYS_MAC_SYSCALL, pol_va, QTN_RESPONSIBILITY_GET3, arg_va, 0, 0, 0),
        0
    );
    let tok_raw = e.read_vm(tok_va, 32);
    let tok_pid = u32::from_le_bytes(tok_raw[20..24].try_into().unwrap());
    assert_eq!(tok_pid, 6703);

    drop(root);
    drop(helper);
    assert_eq!(e.get_resp_pid(pol_va, arg_va, out_pid_va, 6701), 6701);

    e.set_resp(pol_va, arg_va, 6701, 0);
    e.set_resp(pol_va, arg_va, 6702, 0);
    assert_eq!(e.get_resp_pid(pol_va, arg_va, out_pid_va, 6701), 6701);
}
