//! Stage M99 (`v18.4.0`) — `drv-i6300esb-wdog` PCI/VT-d/MMIO Constants (`8086:25ab`,
//! Intel VT-d Domain `20`, `IOVA = 0x3D00_0000`, BAR0 `0x0080 -> 0x0086` Two-Step Unlock
//! Sequence), 20-Bit Stage Preload Conversion Boundary Suite, 48-Byte Supervisor Heartbeat
//! DMA Record Roundtrips, and Lock-Free `SeqLock<I6300EsbWdogTelemetry>` Consistency Suite.

#![forbid(unsafe_code)]

use drv_i6300esb_wdog::{
    esb_keepalive_mmio_sequence, esb_preload_to_seconds, esb_unlock_mmio_sequence,
    seconds_to_esb_preload, EsbSupervisorHeartbeatRecord, I6300EsbWdogTelemetry,
    DEFAULT_WDOG_TIMEOUT_SECS, ESB_BAR0_MIN_BYTES, ESB_CONFIG_REG, ESB_GINTSR_REG, ESB_LOCK_REG,
    ESB_RELOAD_REG, ESB_STAGE_TICKS_PER_SEC, ESB_TIMER1_REG, ESB_TIMER2_REG,
    ESB_TIMER_PRELOAD_MASK, ESB_UNLOCK1, ESB_UNLOCK2, ESB_WDT_ENABLE, ESB_WDT_FREQ_1KHZ,
    ESB_WDT_INT_TYPE_MASK, ESB_WDT_LOCK, ESB_WDT_OUTPUT_EN, ESB_WDT_RELOAD, ESB_WDT_TIMEOUT,
    ESB_WDT_TOUT, I6300ESB_HEARTBEAT_MAGIC, I6300ESB_HEARTBEAT_PAGE_BYTES, I6300ESB_IOVA_BASE,
    I6300ESB_VTD_DOMAIN_ID, I6300ESB_WDOG_DEV_ID, I6300ESB_WDOG_PCI_MATCH_RULES, INTEL_VENDOR_ID,
    MAX_WDOG_TIMEOUT_SECS, MIN_WDOG_TIMEOUT_SECS,
};
use rxnu_hal::sync::SeqLock;

#[test]
fn i6300esb_pci_vtd_mmio_and_unlock_sequence_constants() {
    assert_eq!(INTEL_VENDOR_ID, 0x8086);
    assert_eq!(I6300ESB_WDOG_DEV_ID, 0x25AB);
    assert_eq!(I6300ESB_WDOG_PCI_MATCH_RULES.len(), 1);
    assert_eq!(I6300ESB_WDOG_PCI_MATCH_RULES[0].vendor_id, Some(0x8086));
    assert_eq!(I6300ESB_WDOG_PCI_MATCH_RULES[0].device_id, Some(0x25AB));

    assert_eq!(I6300ESB_VTD_DOMAIN_ID, 20);
    assert_eq!(I6300ESB_IOVA_BASE, 0x0000_0000_3D00_0000);
    assert_eq!(I6300ESB_HEARTBEAT_PAGE_BYTES, 4096);

    assert_eq!(ESB_CONFIG_REG, 0x60);
    assert_eq!(ESB_WDT_INT_TYPE_MASK, 0x0003);
    assert_eq!(ESB_WDT_OUTPUT_EN, 1 << 2);
    assert_eq!(ESB_WDT_FREQ_1KHZ, 1 << 5);

    assert_eq!(ESB_LOCK_REG, 0x68);
    assert_eq!(ESB_WDT_LOCK, 0x01);
    assert_eq!(ESB_WDT_ENABLE, 0x02);
    assert_eq!(ESB_WDT_TOUT, 0x04);

    assert_eq!(ESB_BAR0_MIN_BYTES, 16);
    assert_eq!(ESB_TIMER1_REG, 0x00);
    assert_eq!(ESB_TIMER2_REG, 0x04);
    assert_eq!(ESB_GINTSR_REG, 0x08);
    assert_eq!(ESB_RELOAD_REG, 0x0C);
    assert_eq!(ESB_TIMER_PRELOAD_MASK, 0x000F_FFFF);

    assert_eq!(ESB_UNLOCK1, 0x0080);
    assert_eq!(ESB_UNLOCK2, 0x0086);
    assert_eq!(ESB_WDT_RELOAD, 0x0100);
    assert_eq!(ESB_WDT_TIMEOUT, 0x0200);

    let unlock_seq = esb_unlock_mmio_sequence();
    assert_eq!(unlock_seq, [(0x0C, 0x0080), (0x0C, 0x0086)]);

    let keepalive_seq = esb_keepalive_mmio_sequence();
    assert_eq!(
        keepalive_seq,
        [(0x0C, 0x0080), (0x0C, 0x0086), (0x0C, 0x0100)]
    );
}

#[test]
fn i6300esb_timeout_preload_conversion_boundaries_and_roundtrips() {
    assert_eq!(DEFAULT_WDOG_TIMEOUT_SECS, 30);
    assert_eq!(MIN_WDOG_TIMEOUT_SECS, 1);
    assert_eq!(MAX_WDOG_TIMEOUT_SECS, 1024);
    assert_eq!(ESB_STAGE_TICKS_PER_SEC, 1000);

    assert_eq!(seconds_to_esb_preload(0), None);
    assert_eq!(seconds_to_esb_preload(1), Some(1_000));
    assert_eq!(seconds_to_esb_preload(30), Some(30_000));
    assert_eq!(seconds_to_esb_preload(60), Some(60_000));
    assert_eq!(seconds_to_esb_preload(1024), Some(1_024_000));
    assert!(1_024_000 <= ESB_TIMER_PRELOAD_MASK);
    assert_eq!(seconds_to_esb_preload(1025), None);
    assert_eq!(seconds_to_esb_preload(2000), None);
    assert_eq!(seconds_to_esb_preload(u32::MAX), None);

    assert_eq!(esb_preload_to_seconds(0), 0);
    assert_eq!(esb_preload_to_seconds(500), 1);
    assert_eq!(esb_preload_to_seconds(1_000), 1);
    assert_eq!(esb_preload_to_seconds(30_000), 30);
    assert_eq!(esb_preload_to_seconds(1_024_000), 1024);
    assert_eq!(esb_preload_to_seconds(ESB_TIMER_PRELOAD_MASK), 1048);

    for secs in [1u32, 5, 15, 30, 120, 512, 1024] {
        let preload = seconds_to_esb_preload(secs).expect("valid timeout range");
        assert_eq!(esb_preload_to_seconds(preload), secs);
    }
}

#[test]
fn i6300esb_seqlock_telemetry_and_supervisor_heartbeat_record_roundtrips() {
    let sl = SeqLock::new(I6300EsbWdogTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);

    let mut snap = sl.read();
    assert_eq!(snap, I6300EsbWdogTelemetry::default());
    assert_eq!(snap.vtd_domain_id, I6300ESB_VTD_DOMAIN_ID);
    assert_eq!(snap.vtd_domain_id, 20);
    assert_eq!(snap.lock_reg, 0);
    assert_eq!(snap.armed, 0);
    assert_eq!(snap.timeout_secs, 0);
    assert_eq!(snap.preload_ticks, 0);
    assert_eq!(snap.keepalive_pings, 0);
    assert_eq!(snap.timeout_updates, 0);
    assert_eq!(snap.vtd_fault_checks, 0);
    assert_eq!(snap.last_vtd_fsts, 0);

    snap.lock_reg = ESB_WDT_LOCK;
    snap.armed = 1;
    snap.timeout_secs = DEFAULT_WDOG_TIMEOUT_SECS;
    snap.preload_ticks = seconds_to_esb_preload(DEFAULT_WDOG_TIMEOUT_SECS).unwrap();
    snap.keepalive_pings = 4;
    snap.timeout_updates = 1;
    snap.vtd_fault_checks = 4;
    snap.last_vtd_fsts = 0;
    sl.write(snap);

    assert_eq!(sl.sequence(), 2);
    let read_back = sl.read();
    assert_eq!(read_back, snap);
    assert_eq!(read_back.preload_ticks, 30_000);

    assert_eq!(EsbSupervisorHeartbeatRecord::SIZE, 48);
    let hb = EsbSupervisorHeartbeatRecord::from_telemetry(read_back);
    assert_eq!(hb.magic, I6300ESB_HEARTBEAT_MAGIC);
    let wire = hb.encode();
    assert_eq!(wire.len(), 48);
    assert_eq!(EsbSupervisorHeartbeatRecord::decode(&wire), Some(hb));
    assert_eq!(EsbSupervisorHeartbeatRecord::decode(&wire[..47]), None);

    let mut bad_magic = wire;
    bad_magic[0] ^= 0xFF;
    assert_eq!(EsbSupervisorHeartbeatRecord::decode(&bad_magic), None);
}
