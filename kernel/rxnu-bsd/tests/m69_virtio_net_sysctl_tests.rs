//! Stage M69 (`v12.4.0`) — `sysctl kern.virtio_net_summary` (`[1, 150]`) Hook & Name2OID Integration Test.

#![forbid(unsafe_code)]

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_SYSCTL};
use rxnu_bsd::vfs::{register_hw_vnet_hooks, RamFs};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static PROBE_CALLS: AtomicU64 = AtomicU64::new(0);

fn fake_vnet_probe() -> bool {
    PROBE_CALLS.fetch_add(1, Ordering::SeqCst);
    true
}

fn fake_vnet_summary() -> String {
    let n = PROBE_CALLS.load(Ordering::SeqCst);
    format!(
        "online=1 bsd_name=en1 vtd_domain=1 iova_active=1 link_up=1 mtu=1500 max_vq_pairs=1 rx_slots=4 tx_slots=4 mac=52:54:00:1a:f4:01 tx_pkts={} rx_pkts={} tx_bytes={} rx_bytes={} tx_rotations={} rx_reposted={} last_tx_slot=3 seqlock_seq={}",
        n * 4,
        n,
        n * 168,
        n * 42,
        n * 4,
        n,
        n * 8
    )
}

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

#[test]
fn virtio_net_sysctl_name2oid_and_probe_trigger_work() {
    PROBE_CALLS.store(0, Ordering::SeqCst);
    register_hw_vnet_hooks(Some(fake_vnet_summary), Some(fake_vnet_probe));

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(6901, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let scratch_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3300_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. Resolve `kern.virtio_net_summary` -> `[1, 150]` via `[0, 3]` (`CTL_SYSCTL.name2oid`)
    let name = b"kern.virtio_net_summary\0";
    let mib_n2o = [0i32, 3i32];
    let out_oid_va = scratch_va + 0x100;
    let out_len_va = scratch_va + 0x180;
    let name_va = scratch_va + 0x200;
    {
        let mut vm = proc.task.vm.lock();
        let mut mib_b = Vec::new();
        for x in mib_n2o {
            mib_b.extend_from_slice(&x.to_le_bytes());
        }
        vm.write_user_bytes(scratch_va, &mib_b).unwrap();
        vm.write_user_bytes(out_len_va, &16u64.to_le_bytes()).unwrap();
        vm.write_user_bytes(name_va, name).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_SYSCTL,
                scratch_va,
                2,
                out_oid_va,
                out_len_va,
                name_va,
                (name.len() - 1) as u64,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let oid_raw = proc.task.vm.lock().read_user_bytes(out_oid_va, 8).unwrap();
    assert_eq!(i32::from_le_bytes([oid_raw[0], oid_raw[1], oid_raw[2], oid_raw[3]]), 1);
    assert_eq!(i32::from_le_bytes([oid_raw[4], oid_raw[5], oid_raw[6], oid_raw[7]]), 150);

    // 2. Write `1` to `[1, 150]` and read summary
    let sum_va = scratch_va + 0x300;
    let sum_len_va = scratch_va + 0x500;
    let trig_va = scratch_va + 0x520;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(sum_len_va, &320u64.to_le_bytes()).unwrap();
        vm.write_user_bytes(trig_va, &1i32.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, out_oid_va, 2, sum_va, sum_len_va, trig_va, 4),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let got_len = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(sum_len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let raw_str = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, got_len.saturating_sub(1))
        .unwrap();
    let s = core::str::from_utf8(&raw_str).unwrap();
    assert!(s.contains("online=1 bsd_name=en1 vtd_domain=1"));
    assert!(s.contains("tx_pkts=4"));
    assert!(s.contains("seqlock_seq=8"));

    register_hw_vnet_hooks(None, None);
}
