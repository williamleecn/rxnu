//! Stage M83 (`v15.3.0`) — Host Integration Tests for Darwin `#546 tracker_action` Network
//! Privacy Domain Tracker Filter TLV Table, `#525 net_qos_guideline` DSCP / Traffic-Class
//! Guideline Engine, 24-Byte LP64 `SCM_TIMESTAMP_MONOTONIC` Control-Message Encoding, and
//! `sysctl kern.net_tracker_qos_summary` (`[1, 164]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::net_tracker_qos_consts::{
    append_tracker_tlv, decode_scm_timestamp_monotonic_cmsg, decode_tracker_dump_entries,
    NetQosParamWire, DSCP_EF, KERN_NET_TRACKER_QOS_SUMMARY_OID, NET_QOS_FLAG_LOW_LATENCY,
    NET_QOS_PARAM_WIRE_BYTES, SCM_TIMESTAMP_MONOTONIC_CMSG_SPACE, SO_TC_VO, SO_TRACKER_ACTION_ADD,
    SO_TRACKER_ACTION_DUMP_ALL, SO_TRACKER_ATTRIBUTE_ADDRESS, SO_TRACKER_ATTRIBUTE_DOMAIN,
    SO_TRACKER_ATTRIBUTE_FLAGS, SYS_TRACKER_ACTION_NUM, TRACKER_FLAG_BLOCKED,
    TRACKER_FLAG_KNOWN_TRACKER,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_NET_QOS_GUIDELINE, SYS_SYSCTL,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_TRACKER_ACTION: u32 = SYS_TRACKER_ACTION_NUM;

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
fn test_m83_tracker_action_tlv_net_qos_guideline_scm_timestamp_and_sysctl_summary() {
    assert_eq!(SYS_TRACKER_ACTION, 546);
    assert_eq!(SYS_NET_QOS_GUIDELINE, 525);
    assert_eq!(SO_TRACKER_ACTION_ADD, 1);
    assert_eq!(SO_TRACKER_ACTION_DUMP_ALL, 3);
    assert_eq!(SO_TRACKER_ATTRIBUTE_ADDRESS, 2);
    assert_eq!(SO_TRACKER_ATTRIBUTE_DOMAIN, 4);
    assert_eq!(SO_TRACKER_ATTRIBUTE_FLAGS, 6);
    assert_eq!(SO_TC_VO, 800);
    assert_eq!(DSCP_EF, 46);
    assert_eq!(NET_QOS_PARAM_WIRE_BYTES, 24);
    assert_eq!(SCM_TIMESTAMP_MONOTONIC_CMSG_SPACE, 24);
    assert_eq!(KERN_NET_TRACKER_QOS_SUMMARY_OID, 164);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let root_proc = BsdProcess::spawn_new(8301, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(8302, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3900_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3910_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // Build 1B-type + 2B-LE-len tracker TLVs:
    // DOMAIN = 4 ("ads.tracker.example"), ADDRESS = 2 ([198, 51, 100, 9]), FLAGS = 6 (0x3u32).
    let tracker_flags: u32 = TRACKER_FLAG_KNOWN_TRACKER | TRACKER_FLAG_BLOCKED;
    assert_eq!(tracker_flags, 0x3u32);
    let mut tlv_payload = Vec::new();
    append_tracker_tlv(
        &mut tlv_payload,
        SO_TRACKER_ATTRIBUTE_DOMAIN,
        b"ads.tracker.example",
    );
    append_tracker_tlv(
        &mut tlv_payload,
        SO_TRACKER_ATTRIBUTE_ADDRESS,
        &[198, 51, 100, 9],
    );
    append_tracker_tlv(
        &mut tlv_payload,
        SO_TRACKER_ATTRIBUTE_FLAGS,
        &tracker_flags.to_le_bytes(),
    );

    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va, &tlv_payload)
        .unwrap();
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(va, &tlv_payload)
        .unwrap();

    // 1. Non-root (`euid = 501`) `#546` (`SO_TRACKER_ACTION_ADD = 1`) returns `EPERM (1)`.
    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(
                SYS_TRACKER_ACTION,
                SO_TRACKER_ACTION_ADD as u64,
                user_va,
                tlv_payload.len() as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));
    assert_eq!(Errno::Eperm.code(), 1);

    // 2. Root (`euid = 0`) `#546` `ADD (1)` succeeds (`0`), domain evaluation returns `(true, true)`,
    //    and `DUMP_ALL (3)` returns serialized bytes `> 0`.
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_TRACKER_ACTION,
                SO_TRACKER_ACTION_ADD as u64,
                va,
                tlv_payload.len() as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(
        vfs.net_tracker_qos
            .evaluate_tracker_domain("ads.tracker.example", None),
        (true, true)
    );

    let dump_va = va + 0x100;
    let dump_len = match router.dispatch(
        &root_proc,
        &bsd_frame(
            SYS_TRACKER_ACTION,
            SO_TRACKER_ACTION_DUMP_ALL as u64,
            dump_va,
            512,
            0,
            0,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(n) if n > 0 => n as usize,
        other => panic!("expected DUMP_ALL bytes > 0, got {:?}", other),
    };
    let dumped_bytes = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(dump_va, dump_len)
        .unwrap();
    let dumped_records = decode_tracker_dump_entries(&dumped_bytes).unwrap();
    assert_eq!(dumped_records.len(), 1);
    assert_eq!(dumped_records[0].domain, "ads.tracker.example");
    assert_eq!(dumped_records[0].ipv4, Some([198, 51, 100, 9]));
    assert_eq!(dumped_records[0].flags, 0x3u32);

    // 3. `#525` (`SYS_NET_QOS_GUIDELINE = 525`) with 24-byte `NetQosParamWire`
    //    (`traffic_class = 800` `SO_TC_VO`) writes back `out_dscp == 46` (`EF`)
    //    and `out_monotonic_ts_ns > 0`.
    let qos_va = va + 0x300;
    let qos_in = NetQosParamWire {
        traffic_class: SO_TC_VO,
        flags: NET_QOS_FLAG_LOW_LATENCY,
        out_dscp: 0,
        out_pacing_kbps: 0,
        out_monotonic_ts_ns: 0,
    };
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(qos_va, &qos_in.to_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_NET_QOS_GUIDELINE,
                qos_va,
                NET_QOS_PARAM_WIRE_BYTES as u64,
                0,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let qos_raw = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(qos_va, NET_QOS_PARAM_WIRE_BYTES)
        .unwrap();
    let qos_out = NetQosParamWire::from_bytes(&qos_raw).expect("24-byte NetQosParamWire");
    assert_eq!(qos_out.out_dscp, u32::from(DSCP_EF));
    assert_eq!(qos_out.out_dscp, 46);
    assert!(qos_out.out_pacing_kbps > 0);
    assert!(qos_out.out_monotonic_ts_ns > 0);

    // Encode 24-byte LP64 `SCM_TIMESTAMP_MONOTONIC` `cmsghdr` (`ts_ns = 123_456`).
    let cmsg = vfs
        .net_tracker_qos
        .encode_scm_timestamp_monotonic_cmsg(123_456);
    assert_eq!(cmsg.len(), 24);
    assert_eq!(decode_scm_timestamp_monotonic_cmsg(&cmsg), Some(123_456));

    // 4. `sysctl` `[1, 164]` (`kern.net_tracker_qos_summary`) contains
    //    `adds=1`, `dumps=1`, `qos_evals=1`, `ts_cmsgs=1`.
    let (mib_va, len_va, sum_va) = (va + 0x400, va + 0x410, va + 0x440);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[
                1i32.to_le_bytes(),
                KERN_NET_TRACKER_QOS_SUMMARY_OID.to_le_bytes(),
            ]
            .concat(),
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
    for needle in ["adds=1", "dumps=1", "qos_evals=1", "ts_cmsgs=1"] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }
}
