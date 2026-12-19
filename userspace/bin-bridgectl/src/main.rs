#![no_std]
#![no_main]

//! `/usr/bin/bridgectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M132 (`v25.2.0`) Darwin `DLIL` (`/dev/dlil`), `if_bridge`
//! (`bridge0` MAC-Learning L2 Virtual Switch), IEEE `802.1Q` `if_vlan` (`vlan0` `0x8100`
//! `tag = 100`), and `sysctl [1, 213]` (`kern.dlil_bridge_vlan_summary`):
//! 1. Opens `/dev/dlil` (`O_RDWR = 2`).
//! 2. Creates `bridge0` & adds member ports `1` and `2` via `DLIL_IOC_BRIDGE_CFG` (`0xC010_4401`).
//! 3. Attaches `vlan0` (`tag = 100`) via `DLIL_IOC_VLAN_CFG` (`0xC010_4402`).
//! 4. Exercises MAC learning + unicast L2 switch forwarding (`port 1 -> flood 0x4`,
//!    reply `port 2 -> unicast 0x2`) via `DLIL_IOC_BRIDGE_FWD_TEST` (`0xC018_4403`).
//! 5. Detaches `vlan0` & destroys `bridge0`, closes `fd`, queries `sysctl [1, 213]`, prints:
//!    `bridgectl: bridge0_l2_learn=OK unicast_fwd=0x2 vlan8021q=100 <summary> status=OK\n`
//!    and exits `0`.


use core::arch::global_asm;

mod wire_sys_p64;
use wire_sys_p64::*;

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call bridgectl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn bridgectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/dlil` (`O_RDWR = 2`)
    let Ok((fd, _)) = bsd_syscall6(SYS_OPEN, DEV_DLIL_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0)
    else {
        write_all(2, b"bridgectl: open(/dev/dlil, O_RDWR) failed\n");
        return 1;
    };

    // 2. Create `bridge0` (`op = 1`)
    let mut br_create = DlilBridgeCfgWire {
        bridge_unit: 0,
        op: DLIL_BRIDGE_OP_CREATE,
        port_id: 0,
        out_members: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DLIL_IOC_BRIDGE_CFG,
        (&mut br_create as *mut DlilBridgeCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bridgectl: ioctl(DLIL_IOC_BRIDGE_CFG, create bridge0) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 2;
    }

    // 3. Add member ports `1` and `2` (`op = 2`) to `bridge0`
    let mut br_add_p1 = DlilBridgeCfgWire {
        bridge_unit: 0,
        op: DLIL_BRIDGE_OP_ADD_MEMBER_PORT,
        port_id: 1,
        out_members: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DLIL_IOC_BRIDGE_CFG,
        (&mut br_add_p1 as *mut DlilBridgeCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || br_add_p1.out_members != 1
    {
        write_all(2, b"bridgectl: ioctl(DLIL_IOC_BRIDGE_CFG, add port 1) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 3;
    }

    let mut br_add_p2 = DlilBridgeCfgWire {
        bridge_unit: 0,
        op: DLIL_BRIDGE_OP_ADD_MEMBER_PORT,
        port_id: 2,
        out_members: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DLIL_IOC_BRIDGE_CFG,
        (&mut br_add_p2 as *mut DlilBridgeCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || br_add_p2.out_members != 2
    {
        write_all(2, b"bridgectl: ioctl(DLIL_IOC_BRIDGE_CFG, add port 2) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 4;
    }

    // 4. Attach `vlan0` (`tag = 100`) on parent port `1` via `DLIL_IOC_VLAN_CFG`
    let mut vlan_attach = DlilVlanCfgWire {
        vlan_unit: 0,
        op: DLIL_VLAN_OP_ATTACH,
        vlan_tag: VLAN0_TAG_100,
        pcp: 0,
        pad: 0,
        parent_port_id: 1,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DLIL_IOC_VLAN_CFG,
        (&mut vlan_attach as *mut DlilVlanCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bridgectl: ioctl(DLIL_IOC_VLAN_CFG, attach vlan0 tag 100) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 5;
    }

    // 5. Exercise MAC learning + flood (`ingress_port = 1 -> out_egress_mask = 0x4`)
    let host_a_mac: [u8; 6] = [0x02, 0x25, 0x02, 0x00, 0x00, 0x01];
    let host_b_mac: [u8; 6] = [0x02, 0x25, 0x02, 0x00, 0x00, 0x02];
    let mut fwd_probe = DlilBridgeFwdWire {
        bridge_unit: 0,
        ingress_port: 1,
        dst_mac: host_b_mac,
        src_mac: host_a_mac,
        out_egress_mask: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DLIL_IOC_BRIDGE_FWD_TEST,
        (&mut fwd_probe as *mut DlilBridgeFwdWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || fwd_probe.out_egress_mask != EXPECTED_FLOOD_PORT2_MASK
    {
        write_all(2, b"bridgectl: expected flood egress mask 0x4 from port 1\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 6;
    }

    // 6. Exercise reply MAC learning + unicast L2 switch forward (`ingress_port = 2 -> 0x2`)
    let mut reply_probe = DlilBridgeFwdWire {
        bridge_unit: 0,
        ingress_port: 2,
        dst_mac: host_a_mac,
        src_mac: host_b_mac,
        out_egress_mask: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DLIL_IOC_BRIDGE_FWD_TEST,
        (&mut reply_probe as *mut DlilBridgeFwdWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || reply_probe.out_egress_mask != EXPECTED_UNICAST_PORT1_MASK
    {
        write_all(2, b"bridgectl: expected learned unicast egress mask 0x2 from port 2\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 7;
    }

    // 7. Detach `vlan0` & destroy `bridge0`, then close `fd`
    let mut vlan_detach = DlilVlanCfgWire {
        vlan_unit: 0,
        op: DLIL_VLAN_OP_DETACH,
        vlan_tag: VLAN0_TAG_100,
        pcp: 0,
        pad: 0,
        parent_port_id: 1,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DLIL_IOC_VLAN_CFG,
        (&mut vlan_detach as *mut DlilVlanCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bridgectl: ioctl(DLIL_IOC_VLAN_CFG, detach vlan0) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 8;
    }

    let mut br_destroy = DlilBridgeCfgWire {
        bridge_unit: 0,
        op: DLIL_BRIDGE_OP_DESTROY,
        port_id: 0,
        out_members: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DLIL_IOC_BRIDGE_CFG,
        (&mut br_destroy as *mut DlilBridgeCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bridgectl: ioctl(DLIL_IOC_BRIDGE_CFG, destroy bridge0) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 9;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"bridgectl: close(fd) failed\n");
        return 10;
    }

    // 8. Query `sysctl [1, 213]` (`kern.dlil_bridge_vlan_summary`)
    let mib: [i32; 2] = [CTL_KERN, KERN_DLIL_BRIDGE_VLAN_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bridgectl: sysctl [1, 213] failed\n");
        return 11;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"active_bridges=").is_none()
        || parse_kv_u64(summary, b"unicast_fwds=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"floods=").unwrap_or(0) < 1
    {
        write_all(2, b"bridgectl: unexpected dlil_bridge_vlan_summary telemetry\n");
        return 12;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"bridgectl: bridge0_l2_learn=OK unicast_fwd=0x",
    );
    append_hex_u32(&mut out, &mut pos, reply_probe.out_egress_mask);
    append_bytes(&mut out, &mut pos, b" vlan8021q=");
    append_u64(&mut out, &mut pos, VLAN0_TAG_100 as u64);
    append_bytes(&mut out, &mut pos, b" ");
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}
