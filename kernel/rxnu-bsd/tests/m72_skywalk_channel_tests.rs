//! Stage M72 (`v13.2.0`) — Host Integration Tests for Darwin Skywalk `nexus` & `os_channel`
//! (`#503 __nexus_open`, `#504 __nexus_register`, `#506 __nexus_create`, `#510 __channel_open`,
//! `#511 __channel_get_info`, `#512 __channel_sync` 16 KiB Zero-Copy Rings & `sysctl [1, 153]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::skywalk_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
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

fn call_ok(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, f: SyscallFrame, stats: &mut SyscallStats) -> i64 {
    match router.dispatch(proc, &f, stats) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("unexpected syscall result: {:?}", other),
    }
}

fn make_prov_reg(name: &[u8], nx_type: u32) -> NxprovRegWire {
    let mut fixed = [0u8; NXPROV_NAME_MAX];
    fixed[..name.len()].copy_from_slice(name);
    NxprovRegWire {
        nxpreg_version: NXPROV_REG_VERSION_1,
        nxpreg_name: fixed,
        nxpreg_type: nx_type,
        nxpreg_flags: 0,
        nxpreg_tx_rings: 1,
        nxpreg_rx_rings: 1,
        nxpreg_tx_slots: SKYWALK_RING_SLOTS,
        nxpreg_rx_slots: SKYWALK_RING_SLOTS,
        nxpreg_slot_size: SKYWALK_SLOT_BYTES,
    }
}

#[test]
fn test_m72_skywalk_nexus_providers_16kib_shared_rings_zerocopy_sync_and_sysctl_summary() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(7201, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3600_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. `#503 __nexus_open` with 24-byte `nxctl_init` mints controller guard UUID & returns `ctl_fd`.
    let ctl_init = NxctlInitWire {
        ni_version: NXCTL_INIT_VERSION_1,
        ni_flags: 0,
        ni_guard_or_uuid: [0u8; SKYWALK_UUID_BYTES],
    };
    proc.task.vm.lock().write_user_bytes(va, &ctl_init.encode()).unwrap();
    let ctl_fd = call_ok(
        &router,
        &proc,
        bsd_frame(SYS_NEXUS_OPEN, va, NXCTL_INIT_BYTES as u64, 0, 0, 0, 0),
        &mut stats,
    ) as u64;
    assert!(ctl_fd >= 3);
    let ctl_out = NxctlInitWire::decode(&proc.task.vm.lock().read_user_bytes(va, NXCTL_INIT_BYTES).unwrap()).unwrap();
    assert_ne!(ctl_out.ni_guard_or_uuid, [0u8; SKYWALK_UUID_BYTES]);

    // 2. `#504 __nexus_register` (96B `nxprov_reg`) for `NEXUS_TYPE_USER_PIPE=0` & `NEXUS_TYPE_NET_IF=2` + `#506 __nexus_create`.
    let (reg_va, upipe_prov_va, netif_prov_va, upipe_nx_va, netif_nx_va) =
        (va + 0x40, va + 0x100, va + 0x120, va + 0x140, va + 0x160);
    proc.task
        .vm
        .lock()
        .write_user_bytes(reg_va, &make_prov_reg(b"com.rxnu.m72.upipe", NEXUS_TYPE_USER_PIPE).encode())
        .unwrap();
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NEXUS_REGISTER, ctl_fd, reg_va, NXPROV_REG_BYTES as u64, upipe_prov_va, 16, 0),
            &mut stats,
        ),
        0
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(reg_va, &make_prov_reg(b"com.rxnu.m72.en1", NEXUS_TYPE_NET_IF).encode())
        .unwrap();
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NEXUS_REGISTER, ctl_fd, reg_va, NXPROV_REG_BYTES as u64, netif_prov_va, 16, 0),
            &mut stats,
        ),
        0
    );

    assert_eq!(
        call_ok(&router, &proc, bsd_frame(SYS_NEXUS_CREATE, ctl_fd, upipe_prov_va, 16, upipe_nx_va, 16, 0), &mut stats),
        0
    );
    assert_eq!(
        call_ok(&router, &proc, bsd_frame(SYS_NEXUS_CREATE, ctl_fd, netif_prov_va, 16, netif_nx_va, 16, 0), &mut stats),
        0
    );
    let upipe_nx_uuid: [u8; 16] = proc.task.vm.lock().read_user_bytes(upipe_nx_va, 16).unwrap().try_into().unwrap();
    let netif_nx_uuid: [u8; 16] = proc.task.vm.lock().read_user_bytes(netif_nx_va, 16).unwrap().try_into().unwrap();
    assert_ne!(upipe_nx_uuid, [0u8; 16]);
    assert_ne!(netif_nx_uuid, [0u8; 16]);

    // 3. `#510 __channel_open` (64B `ch_init`) on `USER_PIPE` port 0 & port 1 + `#511 __channel_get_info` (80B `ch_info`).
    let (ch_init_va, cinfo_va) = (va + 0x200, va + 0x280);
    let open_port = |nx_uuid: [u8; 16], port: u32, st: &mut SyscallStats| -> (u64, ChInfoWire) {
        let ci = ChInitWire {
            ci_version: CH_INIT_VERSION_1,
            ci_ch_mode: 0,
            ci_nx_uuid: nx_uuid,
            ci_nx_port: port,
            ci_ring_id: 0,
            ci_key: [0u8; 16],
            ci_tx_ring_uaddr_out: 0,
            ci_arena_size_out: 0,
        };
        proc.task.vm.lock().write_user_bytes(ch_init_va, &ci.encode()).unwrap();
        let fd = call_ok(&router, &proc, bsd_frame(SYS_CHANNEL_OPEN, ch_init_va, CH_INIT_BYTES as u64, 0, 0, 0, 0), st) as u64;
        assert_eq!(
            call_ok(&router, &proc, bsd_frame(SYS_CHANNEL_GET_INFO, fd, cinfo_va, CH_INFO_BYTES as u64, 0, 0, 0), st),
            0
        );
        let info = ChInfoWire::decode(&proc.task.vm.lock().read_user_bytes(cinfo_va, CH_INFO_BYTES).unwrap()).unwrap();
        assert_eq!(info.cinfo_nx_uuid, nx_uuid);
        assert_eq!(info.cinfo_nx_port, port);
        assert_eq!(info.cinfo_arena_bytes, SKYWALK_ARENA_BYTES as u64);
        assert_ne!(info.cinfo_arena_vaddr, 0);
        (fd, info)
    };

    let (ch0_fd, info0) = open_port(upipe_nx_uuid, 0, &mut stats);
    let (ch1_fd, info1) = open_port(upipe_nx_uuid, 1, &mut stats);
    assert_ne!(info0.cinfo_arena_vaddr, info1.cinfo_arena_vaddr);

    // 4. Zero-copy TX slot write (`0x1000`) -> `#512 __channel_sync(TX=0)` -> peer `#512 __channel_sync(RX=1)` at `0x2000`.
    let payload = b"RXNU-M72-SKYWALK-ZEROCOPY-RING";
    {
        let mut vm = proc.task.vm.lock();
        let a0 = info0.cinfo_arena_vaddr;
        vm.write_user_bytes(a0 + (SKYWALK_TX_SLOTS_OFF as u64), payload).unwrap();
        vm.write_user_bytes(a0 + (SKYWALK_TX_SLOT_META_OFF as u64), &(payload.len() as u16).to_le_bytes())
            .unwrap();
        let mut tx_hdr = TxRingHeaderWire::decode(
            &vm.read_user_bytes(a0 + (SKYWALK_TX_RING_HDR_OFF as u64), SKYWALK_RING_HDR_WIRE_BYTES)
                .unwrap(),
        )
        .unwrap();
        tx_hdr.tail = 1;
        vm.write_user_bytes(a0 + (SKYWALK_TX_RING_HDR_OFF as u64), &tx_hdr.encode()).unwrap();
    }
    assert_eq!(
        call_ok(&router, &proc, bsd_frame(SYS_CHANNEL_SYNC, ch0_fd, CHANNEL_SYNC_TX as u64, 0, 0, 0, 0), &mut stats),
        0
    );
    assert_eq!(
        call_ok(&router, &proc, bsd_frame(SYS_CHANNEL_SYNC, ch1_fd, CHANNEL_SYNC_RX as u64, 0, 0, 0, 0), &mut stats),
        1
    );
    {
        let mut vm = proc.task.vm.lock();
        let a1 = info1.cinfo_arena_vaddr;
        let rx_hdr = RxRingHeaderWire::decode(
            &vm.read_user_bytes(a1 + (SKYWALK_RX_RING_HDR_OFF as u64), SKYWALK_RING_HDR_WIRE_BYTES)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rx_hdr.tail, 1);
        assert_eq!(rx_hdr.available, 1);
        let rx_len = u16::from_le_bytes(
            vm.read_user_bytes(a1 + (SKYWALK_RX_SLOT_META_OFF as u64), 2).unwrap().try_into().unwrap(),
        ) as usize;
        assert_eq!(rx_len, payload.len());
        let rx_got = vm.read_user_bytes(a1 + (SKYWALK_RX_SLOTS_OFF as u64), rx_len).unwrap();
        assert_eq!(rx_got, payload);
    }

    // 5. `sysctl kern.skywalk_summary` (`[1, 153]`) & descriptor close.
    let (mib_va, len_va, sum_va) = (va + 0x500, va + 0x520, va + 0x600);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), SYSCTL_KERN_SKYWALK_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert_eq!(call_ok(&router, &proc, bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats), 0);
    let summary = proc.task.vm.lock().read_user_cstring(sum_va, 512).unwrap();
    assert!(
        summary.contains("providers=2 nexuses=2 active_channels=2")
            && summary.contains("tx_syncs=1 rx_syncs=1 ring_tx_pkts=1 ring_rx_pkts=1"),
        "summary={}",
        summary
    );

    for fd in [ch0_fd, ch1_fd, ctl_fd] {
        assert_eq!(call_ok(&router, &proc, bsd_frame(SYS_CLOSE, fd, 0, 0, 0, 0, 0), &mut stats), 0);
    }
}
