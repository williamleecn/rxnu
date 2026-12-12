//! Stage M88 (`v16.3.0`) — Host Integration Tests for Darwin `#491 stack_snapshot_with_config`
//! (`kcdata` binary stackshot container `0x59A2_5807`..`0xF191_58ED`), `#492 microstackshot`
//! (`0x5553_5348`), and `sysctl` `[1, 169]` telemetry summary.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_STACK_SNAPSHOT_WITH_CONFIG: u32 = 491;
const SYS_MICROSTACKSHOT: u32 = 492;
const STACKSHOT_CONFIG_VERSION: u64 = 1;
const STACKSHOT_CFG_WIRE_LEN: usize = 32;
const KCDATA_ITEM_HEADER_LEN: u64 = 16;
const KCDATA_BUFFER_BEGIN_STACKSHOT: u32 = 0x59A2_5807;
const KCDATA_TYPE_BUFFER_END: u32 = 0xF191_58ED;
const MICROSTACKSHOT_MAGIC: u32 = 0x5553_5348;
const KERN_STACKSHOT_SUMMARY_OID: i32 = 169;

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

fn encode_stackshot_cfg(
    target_pid: i32,
    flags: u32,
    out_buf_va: u64,
    out_buf_sz: u32,
    out_sz_ptr_va: u64,
) -> [u8; STACKSHOT_CFG_WIRE_LEN] {
    let mut cfg = [0u8; STACKSHOT_CFG_WIRE_LEN];
    cfg[0..4].copy_from_slice(&target_pid.to_le_bytes());
    cfg[4..8].copy_from_slice(&flags.to_le_bytes());
    cfg[8..16].copy_from_slice(&out_buf_va.to_le_bytes());
    cfg[16..20].copy_from_slice(&out_buf_sz.to_le_bytes());
    cfg[20..24].copy_from_slice(&0u32.to_le_bytes());
    cfg[24..32].copy_from_slice(&out_sz_ptr_va.to_le_bytes());
    cfg
}

fn read_u32_le(proc: &Arc<BsdProcess>, va: u64) -> u32 {
    let b = proc.task.vm.lock().read_user_bytes(va, 4).unwrap();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[test]
fn test_m88_kcdata_stackshot_microstackshot_and_sysctl_summary() {
    assert_eq!(SYS_STACK_SNAPSHOT_WITH_CONFIG, 491);
    assert_eq!(SYS_MICROSTACKSHOT, 492);
    assert_eq!(Errno::Eperm.code(), 1);
    assert_eq!(Errno::Esrch.code(), 3);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);

    let root_proc = BsdProcess::spawn_new(8801, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(8802, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3E00_0000, false, true, 16_384, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3E10_0000, false, true, 8_192, 0, VmProt::RW)
        .unwrap();

    // 1. Non-root (`euid = 501`) calling `#491` and `#492` both return `EPERM (1)`.
    let user_cfg = encode_stackshot_cfg(-1, 1, user_va + 0x1000, 4096, user_va + 0x40);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va, &user_cfg)
        .unwrap();

    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(
                SYS_STACK_SNAPSHOT_WITH_CONFIG,
                STACKSHOT_CONFIG_VERSION,
                user_va,
                STACKSHOT_CFG_WIRE_LEN as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));
    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(SYS_MICROSTACKSHOT, user_va + 0x100, 128, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));

    // 2. Root (`euid = 0`) calling `#491` (`version = 1`, `target_pid = -1`, `flags = 1`,
    //    `out_buf_sz = 4096`) returns `ReturnToUser(0)`, writes `out_sz >= 96`, begins with
    //    `KCDATA_BUFFER_BEGIN_STACKSHOT` (`0x59A2_5807`), and ends with 16-byte item header
    //    `KCDATA_TYPE_BUFFER_END` (`0xF191_58ED`).
    let cfg_va = va;
    let out_sz_ptr_va = va + 0x40;
    let tracebuf_va = va + 0x100;
    let out_buf_va = va + 0x1000;

    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(out_sz_ptr_va, &0u64.to_le_bytes())
            .unwrap();
        let cfg = encode_stackshot_cfg(-1, 1, out_buf_va, 4096, out_sz_ptr_va);
        vm.write_user_bytes(cfg_va, &cfg).unwrap();
    }

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_STACK_SNAPSHOT_WITH_CONFIG,
                STACKSHOT_CONFIG_VERSION,
                cfg_va,
                STACKSHOT_CFG_WIRE_LEN as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let out_sz = read_u32_le(&root_proc, out_sz_ptr_va);
    assert!(
        (96..=4096).contains(&out_sz),
        "unexpected stackshot out_sz={}",
        out_sz
    );
    assert_eq!(
        read_u32_le(&root_proc, out_buf_va),
        KCDATA_BUFFER_BEGIN_STACKSHOT
    );
    let end_item_va = out_buf_va + u64::from(out_sz) - KCDATA_ITEM_HEADER_LEN;
    assert_eq!(read_u32_le(&root_proc, end_item_va), KCDATA_TYPE_BUFFER_END);

    // 3. Root calling `#491` with nonexistent `target_pid = 888888` returns `ESRCH (3)`.
    let missing_cfg = encode_stackshot_cfg(888_888, 1, out_buf_va, 4096, out_sz_ptr_va);
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(cfg_va, &missing_cfg)
        .unwrap();

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_STACK_SNAPSHOT_WITH_CONFIG,
                STACKSHOT_CONFIG_VERSION,
                cfg_va,
                STACKSHOT_CFG_WIRE_LEN as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Esrch.code()
    ));

    // 4. Root calling `#492` (`tracebuf_va, 128, 0`) returns `ReturnToUser(n)` with `n >= 32`
    //    and first `u32` == `0x5553_5348` (`MICROSTACKSHOT_MAGIC`).
    let micro_n = match router.dispatch(
        &root_proc,
        &bsd_frame(SYS_MICROSTACKSHOT, tracebuf_va, 128, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(n) => n,
        other => panic!("microstackshot failed: {:?}", other),
    };
    assert!(
        (32..=128).contains(&micro_n),
        "unexpected microstackshot return n={}",
        micro_n
    );
    assert_eq!(read_u32_le(&root_proc, tracebuf_va), MICROSTACKSHOT_MAGIC);

    // 5. Query `sysctl [1, 169]` asserting `stackshots=1`, `micro_calls=1`.
    let (mib_va, len_va, sum_va) = (va + 0x400, va + 0x410, va + 0x440);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_STACKSHOT_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sraw = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in ["stackshots=1", "micro_calls=1"] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }
}
