#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use rxnu_hal::x86_lowmem_serial_smrhash_darwin25::{
    atomic_btc, atomic_btr, atomic_bts, atomic_decl_and_test, atomic_incl, bit_first, bit_next,
    bit_try_lock, bit_unlock, ffs, fls, smrh_key_hash_u32, smrh_key_hash_u64, uart_divisor,
    LowmemAuditor, LowmemRegionKind, PanicNotifyRegistry, PioBusModel, PioError, PioWidth,
    SmrHashTable, Uart16550, COM1_BASE_PORT, I386_KERNEL_IMAGE_BASE_PAGE, I386_LOWMEM_RESERVED,
    LCR_8N1, LCR_DLAB, LSR_DR, LSR_TEMT, LSR_THRE, MCR_LOOPBACK, PVPANIC_NOTIFICATION_BIT,
    UART_DLL, UART_DLM, UART_LCR, UART_MCR,
};

#[test]
fn bit_routines_atomic_and_scan_primitives() {
    let w = AtomicU64::new(0);
    assert_eq!(atomic_bts(&w, 5), Some(false));
    assert_eq!(atomic_bts(&w, 5), Some(true));
    assert_eq!(atomic_btc(&w, 5), Some(true));
    assert_eq!(atomic_btc(&w, 5), Some(false));
    assert_eq!(atomic_btr(&w, 5), Some(true));
    assert_eq!(atomic_btr(&w, 5), Some(false));
    assert_eq!(atomic_bts(&w, 64), None);

    assert!(bit_try_lock(&w, 0));
    assert!(!bit_try_lock(&w, 0));
    assert!(bit_unlock(&w, 0));
    assert_eq!(w.load(Ordering::Acquire), 0);

    let counter = AtomicI64::new(0);
    assert_eq!(atomic_incl(&counter, 3), 3);
    assert!(!atomic_decl_and_test(&counter, 1));
    assert!(atomic_decl_and_test(&counter, 2));

    assert_eq!(ffs(0), None);
    assert_eq!(ffs(0x10), Some(5));
    assert_eq!(fls(0), None);
    assert_eq!(fls(0x80), Some(8));

    let bitmap = [0u64, 1u64 << 3, 1u64 << 63];
    assert_eq!(bit_first(&bitmap), Some(67));
    assert_eq!(bit_next(&bitmap, 68), Some(191));
    assert_eq!(bit_next(&bitmap, 192), None);
}

#[test]
fn lowmem_auditor_reserves_xnu_pages_and_ebda_trampoline() {
    let mut auditor = LowmemAuditor::new_xnu_default();
    assert_eq!(auditor.reserved_page_count(), I386_LOWMEM_RESERVED as usize);
    assert!(auditor.is_page_reserved(0));
    assert!(auditor.is_page_reserved(2));
    assert!(!auditor.is_page_reserved(3));
    assert!(!auditor.is_range_safe_for_alloc(0x2000, 4096));
    assert!(auditor.is_range_safe_for_alloc(0x3000, 4096));
    assert!(auditor.is_range_safe_for_alloc(0x20_0000, 8192));

    auditor
        .reserve_range(LowmemRegionKind::ApTrampoline, 0x8000, 4096, "ap_trampoline")
        .unwrap();
    auditor
        .reserve_range(LowmemRegionKind::ExtendedBiosDataArea, 0x9FC00, 1024, "ebda")
        .unwrap();
    assert!(auditor.is_page_reserved(0x08));
    assert!(auditor.is_page_reserved(0x9F));
    assert_eq!(auditor.first_free_lowmem_page(0), Some(3));
    assert!(LowmemAuditor::audit_kernel_image_base(I386_KERNEL_IMAGE_BASE_PAGE));
    assert!(!LowmemAuditor::audit_kernel_image_base(I386_KERNEL_IMAGE_BASE_PAGE - 1));
}

#[test]
fn panic_notify_registry_ordering_and_pvpanic() {
    let mut reg = PanicNotifyRegistry::new();
    assert!(!reg.is_initialized());
    reg.panic_notify_init();
    assert!(reg.is_initialized());
    assert_eq!(reg.observer_count(), 1);

    reg.register(2, "watchdog", 200, 1 << 1).unwrap();
    reg.register(3, "nvram_flush", 50, 1 << 2).unwrap();
    assert_eq!(reg.observers()[0].name, "watchdog");
    assert_eq!(reg.observers()[1].name, "pvpanic");
    assert_eq!(reg.observers()[2].name, "nvram_flush");

    let mask = reg.panic_notify();
    assert_eq!(mask, PVPANIC_NOTIFICATION_BIT | (1 << 1) | (1 << 2));
    assert_eq!(reg.notify_calls(), 1);
    assert!(reg.unregister(3));
    assert!(!reg.unregister(99));
}

#[test]
fn pio_bitmap_permission_and_rw_checks() {
    let mut bus = PioBusModel::new();
    assert_eq!(bus.inb(COM1_BASE_PORT), Err(PioError::PermissionDenied));
    bus.permissions.allow_range(COM1_BASE_PORT, 8).unwrap();
    bus.outb(COM1_BASE_PORT, 0x5A).unwrap();
    assert_eq!(bus.inb(COM1_BASE_PORT), Ok(0x5A));

    assert_eq!(
        bus.permissions.check_access(0xCF9, PioWidth::Long),
        Err(PioError::Misaligned)
    );
    bus.permissions.allow_range(0xCF8, 4).unwrap();
    bus.outl(0xCF8, 0x8000_0001).unwrap();
    assert_eq!(bus.inl(0xCF8), Ok(0x8000_0001));
}

#[test]
fn uart_16550a_divisors_and_register_model() {
    assert_eq!(uart_divisor(115_200), Some((1, 0)));
    assert_eq!(uart_divisor(9_600), Some((12, 0)));
    assert_eq!(uart_divisor(0), None);
    assert_eq!(uart_divisor(230_400), None);

    let mut uart = Uart16550::new(COM1_BASE_PORT);
    uart.serial_init(115_200).unwrap();
    assert_eq!(uart.divisor_latch(), (1, 0));
    assert_eq!(uart.read_reg(UART_LCR), LCR_8N1);
    assert_eq!(uart.lsr(), LSR_THRE | LSR_TEMT);

    uart.write_reg(UART_LCR, LCR_DLAB);
    uart.write_reg(UART_DLL, 12);
    uart.write_reg(UART_DLM, 0);
    uart.write_reg(UART_LCR, LCR_8N1);
    assert_eq!(uart.divisor_latch(), (12, 0));

    uart.serial_putc(b'R');
    uart.serial_putc(b'X');
    assert_eq!(uart.drain_tx(), b"RX");
}

#[test]
fn uart_16550a_loopback_and_rx_status() {
    let mut uart = Uart16550::new(COM1_BASE_PORT);
    uart.serial_init(9_600).unwrap();
    uart.write_reg(UART_MCR, MCR_LOOPBACK);
    uart.serial_putc(b'!');
    assert_ne!(uart.lsr() & LSR_DR, 0);
    assert_eq!(uart.serial_getc(), Some(b'!'));
    assert_eq!(uart.serial_getc(), None);
}

#[test]
fn smr_hash_table_crud_resize_and_deferred_reclaim() {
    assert_ne!(smrh_key_hash_u32(1, 0), smrh_key_hash_u32(2, 0));
    assert_ne!(smrh_key_hash_u64(1, 0), smrh_key_hash_u64(2, 0));

    let table: SmrHashTable<u64, u32> = SmrHashTable::new(8);
    assert!(table.is_empty());
    assert_eq!(table.bucket_count(), 8);

    for k in 0..32u64 {
        assert_eq!(table.insert(k, (k * 10) as u32), None);
    }
    assert_eq!(table.len(), 32);
    assert_eq!(table.get(&7), Some(70));
    assert!(table.contains(&31));
    assert!(!table.contains(&99));

    let e1 = table.current_epoch();
    assert_eq!(table.insert(7, 777), Some(70));
    assert_eq!(table.get(&7), Some(777));
    assert_eq!(table.retired_count(), 1);

    let e2 = table.advance_epoch();
    assert_eq!(table.remove(&8), Some(80));
    assert_eq!(table.len(), 31);
    assert_eq!(table.retired_count(), 2);

    table.resize(32);
    assert_eq!(table.bucket_count(), 32);
    assert_eq!(table.get(&7), Some(777));
    assert_eq!(table.get(&8), None);

    assert_eq!(table.reclaim_retired(e1), 1);
    assert_eq!(table.retired_count(), 1);
    assert_eq!(table.reclaim_retired(e2), 1);
    assert_eq!(table.retired_count(), 0);
}
