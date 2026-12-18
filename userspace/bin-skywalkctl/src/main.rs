#![no_std]
#![no_main]

//! `/usr/bin/skywalkctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M72 (`v13.2.0`) Darwin Skywalk `nexus` & `os_channel` (`#503..#514`).

mod helpers;

use core::arch::global_asm;
use core::panic::PanicInfo;
use core::sync::atomic::{fence, Ordering};
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call skywalkctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn skywalkctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open Skywalk nexus controller (`#503 __nexus_open`)
    let mut ctl_init = [0u8; 24];
    ctl_init[0..4].copy_from_slice(&1u32.to_le_bytes());
    let Ok((ctl_fd, _)) = bsd_syscall6(
        SYS_NEXUS_OPEN,
        ctl_init.as_mut_ptr() as u64,
        ctl_init.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"skywalkctl: __nexus_open failed\n");
        return 1;
    };

    // Register `NEXUS_TYPE_USER_PIPE` provider (`#504`) and create `upipe` nexus (`#506`)
    let upipe_reg = build_nxprov_reg(b"com.rxnu.skywalk.upipe", NEXUS_TYPE_USER_PIPE);
    let mut upipe_prov_uuid = [0u8; 16];
    if bsd_syscall6(
        SYS_NEXUS_REGISTER,
        ctl_fd,
        upipe_reg.as_ptr() as u64,
        upipe_reg.len() as u64,
        upipe_prov_uuid.as_mut_ptr() as u64,
        16,
        0,
    )
    .is_err()
    {
        write_all(2, b"skywalkctl: upipe __nexus_register failed\n");
        return 2;
    }

    let mut upipe_nx_uuid = [0u8; 16];
    if bsd_syscall6(
        SYS_NEXUS_CREATE,
        ctl_fd,
        upipe_prov_uuid.as_ptr() as u64,
        16,
        upipe_nx_uuid.as_mut_ptr() as u64,
        16,
        0,
    )
    .is_err()
    {
        write_all(2, b"skywalkctl: upipe __nexus_create failed\n");
        return 3;
    }

    // Open `port 0` and `port 1` channels (`#510 __channel_open`)
    let mut ch0_init = build_ch_init(&upipe_nx_uuid, 0);
    let Ok((ch0_fd, _)) = bsd_syscall6(
        SYS_CHANNEL_OPEN,
        ch0_init.as_mut_ptr() as u64,
        ch0_init.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"skywalkctl: ch0 __channel_open failed\n");
        return 4;
    };

    let mut ch1_init = build_ch_init(&upipe_nx_uuid, 1);
    let Ok((ch1_fd, _)) = bsd_syscall6(
        SYS_CHANNEL_OPEN,
        ch1_init.as_mut_ptr() as u64,
        ch1_init.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"skywalkctl: ch1 __channel_open failed\n");
        return 5;
    };

    // Exercise `#514 __channel_set_opt` and `#513 __channel_get_opt`
    let lowat_in: u32 = 2;
    let mut lowat_out: u32 = 0;
    let mut lowat_len: u32 = 4;
    if bsd_syscall6(
        SYS_CHANNEL_SET_OPT,
        ch0_fd,
        CHOPT_TX_LOWAT_THRESH,
        (&lowat_in as *const u32) as u64,
        4,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_CHANNEL_GET_OPT,
            ch0_fd,
            CHOPT_TX_LOWAT_THRESH,
            (&mut lowat_out as *mut u32) as u64,
            (&mut lowat_len as *mut u32) as u64,
            0,
            0,
        )
        .is_err()
        || lowat_out != 2
    {
        write_all(2, b"skywalkctl: channel opt mismatch\n");
        return 6;
    }

    // Query `#511 __channel_get_info` for `ch0` and `ch1` shared-ring arena VAs
    let mut cinfo0 = [0u8; 80];
    let mut cinfo1 = [0u8; 80];
    if bsd_syscall6(
        SYS_CHANNEL_GET_INFO,
        ch0_fd,
        cinfo0.as_mut_ptr() as u64,
        80,
        0,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_CHANNEL_GET_INFO,
            ch1_fd,
            cinfo1.as_mut_ptr() as u64,
            80,
            0,
            0,
            0,
        )
        .is_err()
    {
        write_all(2, b"skywalkctl: __channel_get_info failed\n");
        return 7;
    }

    let ch0_arena = read_cinfo_u64(&cinfo0, 40);
    let ch0_bytes = read_cinfo_u64(&cinfo0, 48);
    let ch1_arena = read_cinfo_u64(&cinfo1, 40);
    let ch1_bytes = read_cinfo_u64(&cinfo1, 48);
    if ch0_arena == 0
        || ch1_arena == 0
        || ch0_bytes != SKYWALK_ARENA_BYTES
        || ch1_bytes != SKYWALK_ARENA_BYTES
    {
        write_all(2, b"skywalkctl: invalid ring arena geometry\n");
        return 8;
    }

    // Write 2 packets directly into `ch0` zero-copy TX ring (`0x1000` & `0x1200`) without `write(2)`!
    let pkt0 = b"RXNU-M72-SKYWALK-UPIPE-ZEROCOPY-SLOT0";
    let pkt1 = b"RXNU-M72-SKYWALK-UPIPE-ZEROCOPY-SLOT1";
    ring_write_bytes(ch0_arena, TX_SLOT0_OFF, pkt0);
    ring_write_bytes(ch0_arena, TX_SLOT1_OFF, pkt1);
    ring_write_u16(ch0_arena, TX_SLOT_META_OFF, pkt0.len() as u16);
    ring_write_u16(ch0_arena, TX_SLOT_META_OFF + 2, pkt1.len() as u16);
    fence(Ordering::Release);
    ring_write_u32(ch0_arena, TX_RING_TAIL_OFF, 2);
    fence(Ordering::SeqCst);

    if bsd_syscall6(SYS_CHANNEL_SYNC, ch0_fd, CHANNEL_SYNC_TX, 0, 0, 0, 0).is_err() {
        write_all(2, b"skywalkctl: ch0 CHANNEL_SYNC_TX failed\n");
        return 9;
    }
    let Ok((rx_avail, _)) = bsd_syscall6(SYS_CHANNEL_SYNC, ch1_fd, CHANNEL_SYNC_RX, 0, 0, 0, 0)
    else {
        write_all(2, b"skywalkctl: ch1 CHANNEL_SYNC_RX failed\n");
        return 10;
    };

    fence(Ordering::Acquire);
    let rx_tail = ring_read_u32(ch1_arena, RX_RING_TAIL_OFF);
    let rx_len0 = ring_read_u16(ch1_arena, RX_SLOT_META_OFF) as usize;
    let rx_len1 = ring_read_u16(ch1_arena, RX_SLOT_META_OFF + 2) as usize;
    if rx_avail != 2
        || rx_tail != 2
        || rx_len0 != pkt0.len()
        || rx_len1 != pkt1.len()
        || !ring_matches_bytes(ch1_arena, RX_SLOT0_OFF, pkt0)
        || !ring_matches_bytes(ch1_arena, RX_SLOT1_OFF, pkt1)
    {
        write_all(2, b"skywalkctl: ch1 zero-copy RX payload mismatch\n");
        return 11;
    }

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
        return 12;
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
        return 13;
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
        return 14;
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
        return 15;
    }
    let en1_arena = read_cinfo_u64(&en1_cinfo, 40);
    if en1_arena == 0 {
        return 15;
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
        return 16;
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
        return 17;
    }
    let en1_bridged = read_cinfo_u64(&en1_cinfo, 72);
    if en1_bridged < 1 {
        write_all(2, b"skywalkctl: en1_bridged_pkts < 1\n");
        return 18;
    }

    // 3. Clean up FDs, nexuses, and providers
    let _ = bsd_syscall6(SYS_CLOSE, ch0_fd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, ch1_fd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, en1_ch_fd, 0, 0, 0, 0, 0);

    if bsd_syscall6(
        SYS_NEXUS_DESTROY,
        ctl_fd,
        upipe_nx_uuid.as_ptr() as u64,
        16,
        0,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_NEXUS_DESTROY,
            ctl_fd,
            en1_nx_uuid.as_ptr() as u64,
            16,
            0,
            0,
            0,
        )
        .is_err()
        || bsd_syscall6(
            SYS_NEXUS_DEREGISTER,
            ctl_fd,
            upipe_prov_uuid.as_ptr() as u64,
            16,
            0,
            0,
            0,
        )
        .is_err()
        || bsd_syscall6(
            SYS_NEXUS_DEREGISTER,
            ctl_fd,
            en1_prov_uuid.as_ptr() as u64,
            16,
            0,
            0,
            0,
        )
        .is_err()
    {
        write_all(2, b"skywalkctl: nexus cleanup failed\n");
        return 19;
    }
    let _ = bsd_syscall6(SYS_CLOSE, ctl_fd, 0, 0, 0, 0, 0);

    // Read `sysctl [1, 153]` (`kern.skywalk_summary`)
    let mib: [i32; 2] = [1, 153];
    let mut sbuf = [0u8; 384];
    let mut slen = sbuf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sbuf.as_mut_ptr() as u64,
        (&mut slen as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"skywalkctl: sysctl [1, 153] failed\n");
        return 20;
    }

    let mut clean_len = slen.min(sbuf.len());
    while clean_len > 0 && (sbuf[clean_len - 1] == 0 || sbuf[clean_len - 1] == b'\n') {
        clean_len -= 1;
    }

    let mut out = [0u8; 512];
    let mut p = 0usize;
    append_bytes(&mut out, &mut p, b"skywalkctl: upipe_zerocopy=OK(2) ");
    append_bytes(&mut out, &mut p, &sbuf[..clean_len]);
    append_bytes(&mut out, &mut p, b" status=OK\n");
    write_all(1, &out[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
