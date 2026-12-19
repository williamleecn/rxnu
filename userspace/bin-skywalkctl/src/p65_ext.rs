//! Extracted `en1` Skywalk bridge probe helper for Phase LXV (<400L modularity).

use super::helpers::*;
use core::sync::atomic::{fence, Ordering};

pub(super) unsafe fn run_en1_bridge_probe(ctl_fd: u64) -> Result<(u64, [u8; 16], [u8; 16]), i32> {
    // 2. Register `NEXUS_TYPE_NET_IF` (`en1` bridge), transmit 42B Ethernet ARP (`10.0.4.15 -> 10.0.4.2`)
    let en1_reg = build_nxprov_reg(b"com.rxnu.skywalk.en1", NEXUS_TYPE_NET_IF);
    let mut en1_prov_uuid = [0u8; 16];
    let mut en1_nx_uuid = [0u8; 16];
    if bsd_syscall6(
        SYS_NEXUS_REGISTER,
        ctl_fd,
        en1_reg.as_ptr() as u64,
        en1_reg.len() as u64,
        en1_prov_uuid.as_mut_ptr() as u64,
        16,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_NEXUS_CREATE,
            ctl_fd,
            en1_prov_uuid.as_ptr() as u64,
            16,
            en1_nx_uuid.as_mut_ptr() as u64,
            16,
            0,
        )
        .is_err()
    {
        write_all(2, b"skywalkctl: en1 nexus setup failed\n");
        return Err(12);
    }

    let bridge_on: u32 = 1;
    let mut bridge_got: u32 = 0;
    let mut bridge_len: u32 = 4;
    if bsd_syscall6(
        SYS_NEXUS_SET_OPT,
        ctl_fd,
        NXOPT_ENABLE_EN1_BRIDGE,
        (&bridge_on as *const u32) as u64,
        4,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_NEXUS_GET_OPT,
            ctl_fd,
            NXOPT_ENABLE_EN1_BRIDGE,
            (&mut bridge_got as *mut u32) as u64,
            (&mut bridge_len as *mut u32) as u64,
            0,
            0,
        )
        .is_err()
        || bridge_got != 1
    {
        write_all(2, b"skywalkctl: en1 nexus opt failed\n");
        return Err(13);
    }

    let mut en1_ch_init = build_ch_init(&en1_nx_uuid, 0);
    let Ok((en1_ch_fd, _)) = bsd_syscall6(
        SYS_CHANNEL_OPEN,
        en1_ch_init.as_mut_ptr() as u64,
        en1_ch_init.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"skywalkctl: en1 __channel_open failed\n");
        return Err(14);
    };

    let mut en1_cinfo = [0u8; 80];
    if bsd_syscall6(
        SYS_CHANNEL_GET_INFO,
        en1_ch_fd,
        en1_cinfo.as_mut_ptr() as u64,
        80,
        0,
        0,
        0,
    )
    .is_err()
    {
        return Err(15);
    }
    let en1_arena = read_cinfo_u64(&en1_cinfo, 40);
    if en1_arena == 0 {
        return Err(15);
    }

    let arp_req = build_arp_request_en1();
    ring_write_bytes(en1_arena, TX_SLOT0_OFF, &arp_req);
    ring_write_u16(en1_arena, TX_SLOT_META_OFF, arp_req.len() as u16);
    fence(Ordering::Release);
    ring_write_u32(en1_arena, TX_RING_TAIL_OFF, 1);
    fence(Ordering::SeqCst);

    if bsd_syscall6(SYS_CHANNEL_SYNC, en1_ch_fd, CHANNEL_SYNC_TX, 0, 0, 0, 0).is_err()
        || bsd_syscall6(SYS_CHANNEL_SYNC, en1_ch_fd, CHANNEL_SYNC_RX, 0, 0, 0, 0).is_err()
    {
        write_all(2, b"skywalkctl: en1 __channel_sync failed\n");
        return Err(16);
    }

    if bsd_syscall6(
        SYS_CHANNEL_GET_INFO,
        en1_ch_fd,
        en1_cinfo.as_mut_ptr() as u64,
        80,
        0,
        0,
        0,
    )
    .is_err()
    {
        return Err(17);
    }
    let en1_bridged = read_cinfo_u64(&en1_cinfo, 72);
    if en1_bridged < 1 {
        write_all(2, b"skywalkctl: en1_bridged_pkts < 1\n");
        return Err(18);
    }

    Ok((en1_ch_fd, en1_prov_uuid, en1_nx_uuid))
}
