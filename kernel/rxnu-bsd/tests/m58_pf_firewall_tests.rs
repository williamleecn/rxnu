#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{
    PfRule, SockAddrIn, SockAddrIn6, AF_INET, AF_INET6, DIOCADDRULE_LITE, DIOCBEGINRULES_LITE,
    DIOCCLRSTATES_LITE, DIOCCOMMITRULES_LITE, DIOCGETRULES_LITE, DIOCGETRULE_LITE,
    DIOCGETSTATES_LITE, DIOCGETSTATUS, DIOCSTART, DIOCSTOP, IPPROTO_ICMPV6, IPPROTO_TCP,
    IPPROTO_UDP, PFRULE_QUICK, PF_DROP, PF_IN, PF_OUT, PF_PASS, PF_STATE_NONE, PF_STATE_NORMAL,
    PF_STATUS_OFF_RUNNING, PF_STATUS_OFF_STATES, PF_STATUS_SIZE, SOCK_DGRAM, SOCK_STREAM,
};

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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

fn unwrap_ret(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn unwrap_err(act: SyscallAction) -> u32 {
    match act {
        SyscallAction::ReturnBsdError(e) => e,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

#[test]
fn stage_m58_dev_pf_ioctls_and_live_dualstack_stateful_packet_filtering() {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new_with_ppid(300, 1, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3200_0000, false, false, 16384, 0xFFF, VmProt::RW)
        .unwrap();

    proc.task.vm.lock().write_user_bytes(va, b"/dev/pf\0").unwrap();
    let mut st = SyscallStats::default();
    let pf_fd = unwrap_ret(router.dispatch(&proc, &bsd_frame(5, va, 2, 0, 0, 0, 0), &mut st));
    assert!(pf_fd >= 3);

    // DIOCSTART succeeds once, duplicate DIOCSTART returns EEXIST (17)
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCSTART, 0, 0, 0, 0),
            &mut st
        )),
        0
    );
    assert_eq!(
        unwrap_err(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCSTART, 0, 0, 0, 0),
            &mut st
        )),
        Errno::Eexist.code()
    );

    // Begin rules transaction
    let ticket_va = va + 64;
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCBEGINRULES_LITE, ticket_va, 0, 0, 0),
            &mut st
        )),
        0
    );
    let ticket = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(ticket_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as u32;

    let mut lo4 = [0u8; 16];
    lo4[0..4].copy_from_slice(&[127, 0, 0, 1]);
    let mut lo6 = [0u8; 16];
    lo6[15] = 1;

    let r0 = PfRule {
        action: PF_DROP,
        direction: PF_OUT,
        af: AF_INET,
        proto: IPPROTO_TCP,
        keep_state: PF_STATE_NONE,
        src_prefix_len: 0,
        dst_prefix_len: 32,
        flags: PFRULE_QUICK,
        src_port_lo: 0,
        src_port_hi: 0,
        dst_port_lo: 18888,
        dst_port_hi: 18888,
        src_addr: [0; 16],
        dst_addr: lo4,
        ifname: [0; 16],
        evaluations: 0,
        packets: 0,
        bytes: 0,
    };
    let mut r1 = r0.clone();
    r1.af = AF_INET6;
    r1.proto = IPPROTO_ICMPV6;
    r1.dst_prefix_len = 128;
    r1.dst_port_lo = 0;
    r1.dst_port_hi = 0;
    r1.dst_addr = lo6;

    let mut r2 = r0.clone();
    r2.direction = PF_IN;
    r2.af = 0;
    r2.proto = 0;
    r2.dst_prefix_len = 0;
    r2.flags = 0;
    r2.dst_port_lo = 0;
    r2.dst_port_hi = 0;
    r2.dst_addr = [0; 16];

    let mut r3 = r0.clone();
    r3.action = PF_PASS;
    r3.proto = IPPROTO_UDP;
    r3.keep_state = PF_STATE_NORMAL;
    r3.dst_port_lo = 18889;
    r3.dst_port_hi = 18889;

    let rule_va = va + 128;
    for r in [&r0, &r1, &r2, &r3] {
        let w = r.encode_ioctl_wire(ticket, 0);
        proc.task.vm.lock().write_user_bytes(rule_va, &w).unwrap();
        assert_eq!(
            unwrap_ret(router.dispatch(
                &proc,
                &bsd_frame(54, pf_fd as u64, DIOCADDRULE_LITE, rule_va, 0, 0, 0),
                &mut st
            )),
            0
        );
    }
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCCOMMITRULES_LITE, ticket_va, 0, 0, 0),
            &mut st
        )),
        0
    );

    // Verify DIOCGETRULES_LITE & DIOCGETRULE_LITE
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCGETRULES_LITE, rule_va, 0, 0, 0),
            &mut st
        )),
        0
    );
    let hdr = proc.task.vm.lock().read_user_bytes(rule_va, 8).unwrap();
    assert_eq!(u32::from_le_bytes(hdr[4..8].try_into().unwrap()), 4);
    proc.task
        .vm
        .lock()
        .write_user_bytes(rule_va + 4, &3u32.to_le_bytes())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCGETRULE_LITE, rule_va, 0, 0, 0),
            &mut st
        )),
        0
    );

    // 1. Outbound TCP connect to 127.0.0.1:18888 is blocked with EPERM (1)
    let tcp_fd = unwrap_ret(router.dispatch(
        &proc,
        &bsd_frame(97, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0),
        &mut st,
    ));
    let mut sa_tcp = [0u8; 16];
    sa_tcp[0] = 16;
    sa_tcp[1] = AF_INET;
    sa_tcp[2..4].copy_from_slice(&18888u16.to_be_bytes());
    sa_tcp[4..8].copy_from_slice(&[127, 0, 0, 1]);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 256, &sa_tcp)
        .unwrap();
    assert_eq!(
        unwrap_err(router.dispatch(
            &proc,
            &bsd_frame(98, tcp_fd as u64, va + 256, 16, 0, 0, 0),
            &mut st
        )),
        Errno::Eperm.code()
    );

    // 2. Outbound IPv6 ICMPv6 to ::1 is blocked with EPERM (1)
    let v6_sid = vfs
        .net_stack
        .socket_with_proto(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6 as i32)
        .unwrap();
    assert_eq!(
        vfs.net_stack.sendto_v6(
            v6_sid,
            &[128, 0, 0, 0, 1, 2, 0, 1],
            Some(SockAddrIn6::loopback(0))
        ),
        Err(rxnu_net::NetError::PacketFiltered)
    );

    // 3. Stateful UDP echo on 127.0.0.1:18889 succeeds across `block drop in all`!
    let srv_sid = vfs.net_stack.socket(AF_INET, SOCK_DGRAM).unwrap();
    vfs.net_stack
        .bind(
            srv_sid,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port: 18889,
            },
        )
        .unwrap();
    let cli_sid = vfs.net_stack.socket(AF_INET, SOCK_DGRAM).unwrap();
    vfs.net_stack
        .sendto(
            cli_sid,
            b"HELLO_STATE",
            Some(SockAddrIn {
                ip: [127, 0, 0, 1],
                port: 18889,
            }),
        )
        .unwrap();
    let mut buf = [0u8; 32];
    let (n, peer) = vfs.net_stack.recvfrom(srv_sid, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"HELLO_STATE");
    vfs.net_stack
        .sendto(srv_sid, b"STATE_REPLY_OK", peer)
        .unwrap();
    let (rn, _) = vfs.net_stack.recvfrom(cli_sid, &mut buf).unwrap();
    assert_eq!(&buf[..rn], b"STATE_REPLY_OK");

    // 4. DIOCGETSTATUS, DIOCGETSTATES_LITE, DIOCCLRSTATES_LITE, sysctl [1, 139], and DIOCSTOP
    let status_va = va + 512;
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCGETSTATUS, status_va, 0, 0, 0),
            &mut st
        )),
        0
    );
    let status_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(status_va, PF_STATUS_SIZE)
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(
            status_raw[PF_STATUS_OFF_RUNNING..PF_STATUS_OFF_RUNNING + 4]
                .try_into()
                .unwrap()
        ),
        1
    );
    assert_eq!(
        u32::from_le_bytes(
            status_raw[PF_STATUS_OFF_STATES..PF_STATUS_OFF_STATES + 4]
                .try_into()
                .unwrap()
        ),
        1
    );

    let states_hdr_va = va + 1024;
    let states_buf_va = va + 1088;
    let mut shdr = [0u8; 16];
    shdr[0..4].copy_from_slice(&128u32.to_le_bytes());
    shdr[8..16].copy_from_slice(&states_buf_va.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(states_hdr_va, &shdr)
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCGETSTATES_LITE, states_hdr_va, 0, 0, 0),
            &mut st
        )),
        0
    );
    let shdr_out = proc
        .task
        .vm
        .lock()
        .read_user_bytes(states_hdr_va, 8)
        .unwrap();
    assert_eq!(u32::from_le_bytes(shdr_out[4..8].try_into().unwrap()), 1);

    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCCLRSTATES_LITE, ticket_va, 0, 0, 0),
            &mut st
        )),
        0
    );
    let killed = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(ticket_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(killed, 1);

    let summary = vfs.net_stack.pf.format_summary();
    assert!(summary.contains("running=1 rules=4 states=0"));

    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(54, pf_fd as u64, DIOCSTOP, 0, 0, 0, 0),
            &mut st
        )),
        0
    );
    assert!(!vfs.net_stack.pf.is_running());
}
