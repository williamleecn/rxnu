#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity in `rxnu-hal`:
//! - `osfmk/i386/bit_routines.h` — atomic bit test-and-modify & 64-bit bitmap scan primitives
//! - `osfmk/i386/i386_lowmem.h` — real-mode AP trampoline/BIOS/EBDA `< 1 MiB` reservation auditor
//! - `osfmk/i386/panic_notify.h` — panic notification observer registry (`PVPANIC_NOTIFICATION_BIT`)
//! - `osfmk/i386/pio.h` — port I/O width, permission bitmap & virtualized `inb`/`outb`/`inl`/`outl`
//! - `osfmk/i386/serial_io.h` — 16550A UART register model & `115200`/`9600` divisor latch calculator
//! - `osfmk/kern/smr_hash.h` — epoch-protected chained concurrent `SmrHashTable<K, V>` via `IrqRwLock`

extern crate alloc;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::{vec, vec::Vec};
use core::hash::{Hash, Hasher};
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use crate::sync::IrqRwLock;
use crate::HalError;

// 1. osfmk/i386/bit_routines.h

#[inline]
pub fn atomic_bts(word: &AtomicU64, bit: u32) -> Option<bool> {
    if bit >= 64 { return None; }
    let mask = 1u64 << bit;
    Some((word.fetch_or(mask, Ordering::AcqRel) & mask) != 0)
}

#[inline]
pub fn atomic_btr(word: &AtomicU64, bit: u32) -> Option<bool> {
    if bit >= 64 { return None; }
    let mask = 1u64 << bit;
    Some((word.fetch_and(!mask, Ordering::AcqRel) & mask) != 0)
}

#[inline]
pub fn atomic_btc(word: &AtomicU64, bit: u32) -> Option<bool> {
    if bit >= 64 { return None; }
    let mask = 1u64 << bit;
    Some((word.fetch_xor(mask, Ordering::AcqRel) & mask) != 0)
}

#[inline] pub fn i_bit_set(word: &AtomicU64, bit: u32) -> bool { atomic_bts(word, bit).is_some() }
#[inline] pub fn i_bit_clear(word: &AtomicU64, bit: u32) -> bool { atomic_btr(word, bit).is_some() }
#[inline] pub fn bit_try_lock(word: &AtomicU64, bit: u32) -> bool { matches!(atomic_bts(word, bit), Some(false)) }
#[inline] pub fn bit_unlock(word: &AtomicU64, bit: u32) -> bool { i_bit_clear(word, bit) }

#[inline] pub fn atomic_incl(val: &AtomicI64, delta: i64) -> i64 { val.fetch_add(delta, Ordering::AcqRel).wrapping_add(delta) }
#[inline] pub fn atomic_decl(val: &AtomicI64, delta: i64) -> i64 { val.fetch_sub(delta, Ordering::AcqRel).wrapping_sub(delta) }
#[inline] pub fn atomic_decl_and_test(val: &AtomicI64, delta: i64) -> bool { atomic_decl(val, delta) == 0 }

/// Find first (least-significant) set bit, 1-indexed (`1..=64`), matching POSIX/XNU `ffs`.
#[inline]
pub const fn ffs(word: u64) -> Option<u32> {
    if word == 0 { None } else { Some(word.trailing_zeros() + 1) }
}

/// Find last (most-significant) set bit, 1-indexed (`1..=64`), matching XNU `fls`.
#[inline]
pub const fn fls(word: u64) -> Option<u32> {
    if word == 0 { None } else { Some(64 - word.leading_zeros()) }
}

/// Returns the 0-indexed position of the first set bit in a multi-word 64-bit bitmap.
pub fn bit_first(bitmap: &[u64]) -> Option<usize> {
    bitmap.iter().enumerate().find_map(|(idx, &w)| (w != 0).then(|| idx * 64 + w.trailing_zeros() as usize))
}

/// Returns the 0-indexed position of the next set bit `>= from_bit` in a multi-word 64-bit bitmap.
pub fn bit_next(bitmap: &[u64], from_bit: usize) -> Option<usize> {
    let start_word = from_bit / 64;
    if start_word >= bitmap.len() { return None; }
    let first_masked = bitmap[start_word] & (!0u64 << (from_bit % 64));
    if first_masked != 0 { return Some(start_word * 64 + first_masked.trailing_zeros() as usize); }
    bitmap[start_word + 1..]
        .iter()
        .enumerate()
        .find_map(|(off, &w)| (w != 0).then(|| (start_word + 1 + off) * 64 + w.trailing_zeros() as usize))
}

// 2. osfmk/i386/i386_lowmem.h

pub const I386_KERNEL_IMAGE_BASE_PAGE: u32 = 0x100;
pub const I386_LOWMEM_RESERVED: u32 = 3;
pub const LOWMEM_PAGE_SIZE: u64 = 4096;
pub const LOWMEM_LIMIT_BYTES: u64 = 0x10_0000;
pub const LOWMEM_TOTAL_PAGES: usize = (LOWMEM_LIMIT_BYTES / LOWMEM_PAGE_SIZE) as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LowmemRegionKind {
    NullPageZero, GapPage, RealModeBootstrapLowGlo, ApTrampoline,
    BiosDataArea, ExtendedBiosDataArea, VgaMmio, OptionRom, AcpiReclaim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LowmemReservation { pub kind: LowmemRegionKind, pub start_page: u32, pub page_count: u32, pub label: &'static str }

/// Tracks reserved real-mode / BIOS / EBDA / AP-trampoline pages strictly below `1 MiB`.
#[derive(Clone, Debug)]
pub struct LowmemAuditor { reserved_bitmap: [u64; 4], regions: Vec<LowmemReservation> }

impl LowmemAuditor {
    /// Creates an auditor pre-populated with XNU K64's `I386_LOWMEM_RESERVED = 3` pages.
    pub fn new_xnu_default() -> Self {
        let mut a = Self { reserved_bitmap: [0u64; 4], regions: Vec::new() };
        let _ = a.reserve_pages(LowmemRegionKind::NullPageZero, 0, 1, "page0_null_guard");
        let _ = a.reserve_pages(LowmemRegionKind::GapPage, 1, 1, "page1_gap");
        let _ = a.reserve_pages(LowmemRegionKind::RealModeBootstrapLowGlo, 2, 1, "page2_lowglo_bootstrap");
        a
    }

    pub fn reserve_pages(&mut self, kind: LowmemRegionKind, start_page: u32, page_count: u32, label: &'static str) -> Result<(), HalError> {
        if page_count == 0 { return Err(HalError::InvalidArgument); }
        let end_page = start_page.checked_add(page_count).ok_or(HalError::OutOfBounds)?;
        if end_page as usize > LOWMEM_TOTAL_PAGES { return Err(HalError::OutOfBounds); }
        for p in start_page..end_page { self.reserved_bitmap[(p as usize) / 64] |= 1u64 << ((p as usize) % 64); }
        self.regions.push(LowmemReservation { kind, start_page, page_count, label });
        Ok(())
    }

    pub fn reserve_range(&mut self, kind: LowmemRegionKind, start_phys: u64, size_bytes: u64, label: &'static str) -> Result<(), HalError> {
        if size_bytes == 0 { return Err(HalError::InvalidArgument); }
        let end_phys = start_phys.checked_add(size_bytes).ok_or(HalError::OutOfBounds)?;
        if end_phys > LOWMEM_LIMIT_BYTES { return Err(HalError::OutOfBounds); }
        let start_page = (start_phys / LOWMEM_PAGE_SIZE) as u32;
        let end_page = end_phys.div_ceil(LOWMEM_PAGE_SIZE) as u32;
        self.reserve_pages(kind, start_page, end_page - start_page, label)
    }

    #[inline]
    pub fn is_page_reserved(&self, page: u32) -> bool {
        (page as usize) < LOWMEM_TOTAL_PAGES
            && (self.reserved_bitmap[(page as usize) / 64] & (1u64 << ((page as usize) % 64))) != 0
    }

    /// Returns `true` iff `[start_phys, start_phys + size_bytes)` avoids all reserved `< 1 MiB` pages.
    pub fn is_range_safe_for_alloc(&self, start_phys: u64, size_bytes: u64) -> bool {
        if size_bytes == 0 { return false; }
        let Some(end_phys) = start_phys.checked_add(size_bytes) else { return false; };
        if start_phys >= LOWMEM_LIMIT_BYTES { return true; }
        let start_page = (start_phys / LOWMEM_PAGE_SIZE) as u32;
        let end_page = end_phys.min(LOWMEM_LIMIT_BYTES).div_ceil(LOWMEM_PAGE_SIZE) as u32;
        (start_page..end_page).all(|p| !self.is_page_reserved(p))
    }

    pub fn reserved_page_count(&self) -> usize {
        self.reserved_bitmap.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn first_free_lowmem_page(&self, from_page: u32) -> Option<u32> {
        let free_map = [!self.reserved_bitmap[0], !self.reserved_bitmap[1], !self.reserved_bitmap[2], !self.reserved_bitmap[3]];
        bit_next(&free_map, from_page as usize).map(|p| p as u32)
    }

    #[inline] pub const fn audit_kernel_image_base(base_page: u32) -> bool { base_page >= I386_KERNEL_IMAGE_BASE_PAGE }
    #[inline] pub fn regions(&self) -> &[LowmemReservation] { &self.regions }
}

// 3. osfmk/i386/panic_notify.h

pub const PVPANIC_NOTIFICATION_BIT: u32 = 1 << 0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PanicNotifyEntry { pub id: u32, pub name: &'static str, pub priority: i32, pub notification_bits: u32, pub invocations: u64 }

#[derive(Clone, Debug, Default)]
pub struct PanicNotifyRegistry { initialized: bool, observers: Vec<PanicNotifyEntry>, last_notification_mask: u32, notify_calls: u64 }

impl PanicNotifyRegistry {
    pub const fn new() -> Self {
        Self { initialized: false, observers: Vec::new(), last_notification_mask: 0, notify_calls: 0 }
    }

    /// Mirrors `panic_notify_init()`: initializes registry and registers default PV panic observer.
    pub fn panic_notify_init(&mut self) {
        self.initialized = true;
        if !self.observers.iter().any(|o| o.name == "pvpanic") {
            let _ = self.register(1, "pvpanic", 100, PVPANIC_NOTIFICATION_BIT);
        }
    }

    pub fn register(&mut self, id: u32, name: &'static str, priority: i32, notification_bits: u32) -> Result<(), HalError> {
        if self.observers.iter().any(|o| o.id == id) { return Err(HalError::InvalidArgument); }
        self.observers.push(PanicNotifyEntry { id, name, priority, notification_bits, invocations: 0 });
        self.observers.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
        Ok(())
    }

    pub fn unregister(&mut self, id: u32) -> bool {
        if let Some(pos) = self.observers.iter().position(|o| o.id == id) {
            self.observers.remove(pos);
            true
        } else {
            false
        }
    }

    /// Mirrors `panic_notify()`: notifies all registered observers in priority order.
    pub fn panic_notify(&mut self) -> u32 {
        let mut mask = 0u32;
        self.notify_calls = self.notify_calls.saturating_add(1);
        for obs in &mut self.observers {
            obs.invocations = obs.invocations.saturating_add(1);
            mask |= obs.notification_bits;
        }
        self.last_notification_mask = mask;
        mask
    }

    #[inline] pub fn is_initialized(&self) -> bool { self.initialized }
    #[inline] pub fn observer_count(&self) -> usize { self.observers.len() }
    #[inline] pub fn observers(&self) -> &[PanicNotifyEntry] { &self.observers }
    #[inline] pub fn last_notification_mask(&self) -> u32 { self.last_notification_mask }
    #[inline] pub fn notify_calls(&self) -> u64 { self.notify_calls }
}

// 4. osfmk/i386/pio.h

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PioWidth { Byte = 1, Word = 2, Long = 4 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PioError { PermissionDenied, OutOfRange, Misaligned }

/// 65,536-port I/O permission bitmap enforcing safe PIO access checks.
#[derive(Clone, Debug)]
pub struct PioPortBitmap {
    words: Vec<u64>,
}

impl Default for PioPortBitmap {
    fn default() -> Self { Self::new_deny_all() }
}

impl PioPortBitmap {
    pub fn new_deny_all() -> Self { Self { words: vec![0u64; 1024] } }
    pub fn allow_port(&mut self, port: u16) { self.words[(port as usize) / 64] |= 1u64 << ((port as usize) % 64); }
    pub fn deny_port(&mut self, port: u16) { self.words[(port as usize) / 64] &= !(1u64 << ((port as usize) % 64)); }

    pub fn allow_range(&mut self, base: u16, count: u16) -> Result<(), PioError> {
        let end = (base as u32) + (count as u32);
        if end > 65_536 { return Err(PioError::OutOfRange); }
        for p in (base as u32)..end { self.allow_port(p as u16); }
        Ok(())
    }

    #[inline]
    pub fn is_allowed(&self, port: u16) -> bool {
        (self.words[(port as usize) / 64] & (1u64 << ((port as usize) % 64))) != 0
    }

    pub fn check_access(&self, port: u16, width: PioWidth) -> Result<(), PioError> {
        let span = width as u32;
        if (port as u32) + span > 65_536 { return Err(PioError::OutOfRange); }
        if span > 1 && (port as u32) % span != 0 { return Err(PioError::Misaligned); }
        for off in 0..span {
            if !self.is_allowed((port as u32 + off) as u16) { return Err(PioError::PermissionDenied); }
        }
        Ok(())
    }
}

/// Safe modeled PIO bus with bitmap-gated `inb`/`outb`/`inl`/`outl`.
#[derive(Clone, Debug, Default)]
pub struct PioBusModel {
    pub permissions: PioPortBitmap,
    ports: BTreeMap<u16, u8>,
}

impl PioBusModel {
    pub fn new() -> Self { Self::default() }

    pub fn outb(&mut self, port: u16, val: u8) -> Result<(), PioError> {
        self.permissions.check_access(port, PioWidth::Byte)?;
        self.ports.insert(port, val);
        Ok(())
    }

    pub fn inb(&self, port: u16) -> Result<u8, PioError> {
        self.permissions.check_access(port, PioWidth::Byte)?;
        Ok(*self.ports.get(&port).unwrap_or(&0))
    }

    pub fn outl(&mut self, port: u16, val: u32) -> Result<(), PioError> {
        self.permissions.check_access(port, PioWidth::Long)?;
        for (i, b) in val.to_le_bytes().iter().enumerate() { self.ports.insert(port + i as u16, *b); }
        Ok(())
    }

    pub fn inl(&self, port: u16) -> Result<u32, PioError> {
        self.permissions.check_access(port, PioWidth::Long)?;
        let mut bytes = [0u8; 4];
        for (i, slot) in bytes.iter_mut().enumerate() { *slot = *self.ports.get(&(port + i as u16)).unwrap_or(&0); }
        Ok(u32::from_le_bytes(bytes))
    }
}

// 5. osfmk/i386/serial_io.h (16550A UART model)

pub const COM1_BASE_PORT: u16 = 0x3F8;
pub const UART_BASE_CLOCK_HZ: u32 = 1_843_200;
pub const UART_MAX_BAUD: u32 = UART_BASE_CLOCK_HZ / 16;

pub const UART_RBR: u16 = 0;
pub const UART_THR: u16 = 0;
pub const UART_DLL: u16 = 0;
pub const UART_IER: u16 = 1;
pub const UART_DLM: u16 = 1;
pub const UART_IIR: u16 = 2;
pub const UART_FCR: u16 = 2;
pub const UART_LCR: u16 = 3;
pub const UART_MCR: u16 = 4;
pub const UART_LSR: u16 = 5;
pub const UART_MSR: u16 = 6;
pub const UART_SCR: u16 = 7;

pub const LCR_8N1: u8 = 0x03;
pub const LCR_DLAB: u8 = 0x80;
pub const MCR_LOOPBACK: u8 = 0x10;
pub const MCR_DTR_RTS_OUT2: u8 = 0x0B;
pub const LSR_DR: u8 = 0x01;
pub const LSR_THRE: u8 = 0x20;
pub const LSR_TEMT: u8 = 0x40;

/// Computes 16550A `(DLL, DLM)` divisor latch bytes (`115200 -> (1, 0)`, `9600 -> (12, 0)`).
pub const fn uart_divisor(baud: u32) -> Option<(u8, u8)> {
    if baud == 0 || baud > UART_MAX_BAUD { return None; }
    let div = UART_MAX_BAUD / baud;
    if div == 0 || div > u16::MAX as u32 { return None; }
    Some(((div & 0xFF) as u8, ((div >> 8) & 0xFF) as u8))
}

#[derive(Clone, Debug)]
pub struct Uart16550 {
    base_port: u16,
    dll: u8,
    dlm: u8,
    ier: u8,
    fcr: u8,
    lcr: u8,
    mcr: u8,
    msr: u8,
    scr: u8,
    tx_fifo: VecDeque<u8>,
    rx_fifo: VecDeque<u8>,
}

impl Uart16550 {
    pub fn new(base_port: u16) -> Self {
        Self {
            base_port, dll: 1, dlm: 0, ier: 0, fcr: 0, lcr: LCR_8N1,
            mcr: MCR_DTR_RTS_OUT2, msr: 0xB0, scr: 0,
            tx_fifo: VecDeque::new(), rx_fifo: VecDeque::new(),
        }
    }

    pub fn base_port(&self) -> u16 { self.base_port }

    /// Mirrors `serial_init()`: programs baud divisor via DLAB, 8N1 framing, FIFO enable, and modem lines.
    pub fn serial_init(&mut self, baud: u32) -> Result<(), HalError> {
        let (dll, dlm) = uart_divisor(baud).ok_or(HalError::InvalidArgument)?;
        self.write_reg(UART_IER, 0x00);
        self.write_reg(UART_LCR, LCR_DLAB);
        self.write_reg(UART_DLL, dll);
        self.write_reg(UART_DLM, dlm);
        self.write_reg(UART_LCR, LCR_8N1);
        self.write_reg(UART_FCR, 0xC7);
        self.write_reg(UART_MCR, MCR_DTR_RTS_OUT2);
        Ok(())
    }

    #[inline] pub fn dlab_enabled(&self) -> bool { (self.lcr & LCR_DLAB) != 0 }

    pub fn write_reg(&mut self, offset: u16, val: u8) {
        match offset {
            0 if self.dlab_enabled() => self.dll = val,
            0 if (self.mcr & MCR_LOOPBACK) != 0 => self.rx_fifo.push_back(val),
            0 => self.tx_fifo.push_back(val),
            1 if self.dlab_enabled() => self.dlm = val,
            1 => self.ier = val,
            UART_FCR => {
                self.fcr = val;
                if (val & 0x02) != 0 { self.rx_fifo.clear(); }
                if (val & 0x04) != 0 { self.tx_fifo.clear(); }
            }
            UART_LCR => self.lcr = val,
            UART_MCR => self.mcr = val,
            UART_SCR => self.scr = val,
            _ => {}
        }
    }

    pub fn read_reg(&mut self, offset: u16) -> u8 {
        match offset {
            0 if self.dlab_enabled() => self.dll,
            0 => self.rx_fifo.pop_front().unwrap_or(0),
            1 if self.dlab_enabled() => self.dlm,
            1 => self.ier,
            UART_IIR => if !self.rx_fifo.is_empty() { 0x04 } else { 0x01 },
            UART_LCR => self.lcr,
            UART_MCR => self.mcr,
            UART_LSR => self.lsr(),
            UART_MSR => self.msr,
            UART_SCR => self.scr,
            _ => 0,
        }
    }

    #[inline]
    pub fn lsr(&self) -> u8 {
        (LSR_THRE | LSR_TEMT) | if !self.rx_fifo.is_empty() { LSR_DR } else { 0 }
    }

    #[inline] pub fn serial_putc(&mut self, ch: u8) { self.write_reg(UART_THR, ch); }
    #[inline] pub fn serial_getc(&mut self) -> Option<u8> { ((self.lsr() & LSR_DR) != 0).then(|| self.read_reg(UART_RBR)) }
    pub fn push_rx(&mut self, byte: u8) { self.rx_fifo.push_back(byte); }
    pub fn drain_tx(&mut self) -> Vec<u8> { self.tx_fifo.drain(..).collect() }
    #[inline] pub fn divisor_latch(&self) -> (u8, u8) { (self.dll, self.dlm) }
    #[inline] pub fn regs_snapshot(&self) -> (u8, u8, u8, u8, u8, u8) { (self.ier, self.fcr, self.lcr, self.mcr, self.lsr(), self.msr) }
}

// 6. osfmk/kern/smr_hash.h

pub const SMRH_ARRAY_ORDER_SHIFT: u32 = 48;
pub const SMRH_ARRAY_ORDER_MASK: u64 = 0x00ff_u64 << SMRH_ARRAY_ORDER_SHIFT;

/// Exact `smrh_key_hash_u32` mix from `osfmk/kern/smr_hash.h`.
#[inline]
pub const fn smrh_key_hash_u32(key: u32, seed: u32) -> u32 {
    let mut x = key.wrapping_add(seed);
    x ^= x >> 16;
    x = x.wrapping_mul(0x7feb_352d);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846c_a68b);
    x ^= x >> 16;
    x
}

/// Exact `smrh_key_hash_u64` mix from `osfmk/kern/smr_hash.h`.
#[inline]
pub const fn smrh_key_hash_u64(key: u64, seed: u32) -> u32 {
    let mut x = key.wrapping_add(seed as u64);
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x as u32
}

struct SmrHasher(u64);

impl Hasher for SmrHasher {
    fn finish(&self) -> u64 { smrh_key_hash_u64(self.0, 0x9e37_79b9) as u64 }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes { self.0 = self.0.wrapping_mul(0x0100_0000_01b3) ^ (b as u64); }
    }
}

struct RetiredEntry<K, V> { retire_epoch: u64, _key: K, _value: V }

struct SmrHashInner<K, V> {
    buckets: Vec<Vec<(K, V)>>,
    seed: u32,
    count: usize,
    epoch: u64,
    retired: VecDeque<RetiredEntry<K, V>>,
    resizing: AtomicBool,
}

/// Epoch-protected chained concurrent hash table mirroring XNU `osfmk/kern/smr_hash.h`.
pub struct SmrHashTable<K, V> {
    inner: IrqRwLock<SmrHashInner<K, V>>,
}

impl<K: Eq + Hash, V: Clone> SmrHashTable<K, V> {
    pub fn new(requested_buckets: usize) -> Self {
        let n = requested_buckets.max(4).next_power_of_two();
        let buckets = (0..n).map(|_| Vec::new()).collect();
        Self {
            inner: IrqRwLock::new(SmrHashInner {
                buckets, seed: 0x517c_c1b7, count: 0, epoch: 1,
                retired: VecDeque::new(), resizing: AtomicBool::new(false),
            }),
        }
    }

    fn hash_key(key: &K, seed: u32) -> usize {
        let mut h = SmrHasher(seed as u64);
        key.hash(&mut h);
        h.finish() as usize
    }

    /// Inserts `(key, value)`. If `key` existed, returns old value and defers its reclamation.
    pub fn insert(&self, key: K, value: V) -> Option<V> {
        let mut g = self.inner.write();
        let idx = Self::hash_key(&key, g.seed) & (g.buckets.len() - 1);
        let epoch = g.epoch;
        if let Some((_, existing)) = g.buckets[idx].iter_mut().find(|(k, _)| k == &key) {
            let old = core::mem::replace(existing, value);
            g.retired.push_back(RetiredEntry { retire_epoch: epoch, _key: key, _value: old.clone() });
            return Some(old);
        }
        g.buckets[idx].push((key, value));
        g.count += 1;
        None
    }

    pub fn get(&self, key: &K) -> Option<V> {
        let g = self.inner.read();
        let idx = Self::hash_key(key, g.seed) & (g.buckets.len() - 1);
        g.buckets[idx].iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    }

    pub fn contains(&self, key: &K) -> bool {
        let g = self.inner.read();
        let idx = Self::hash_key(key, g.seed) & (g.buckets.len() - 1);
        g.buckets[idx].iter().any(|(k, _)| k == key)
    }

    /// Removes `key`, queuing the removed entry for epoch-gated deferred reclamation.
    pub fn remove(&self, key: &K) -> Option<V> {
        let mut g = self.inner.write();
        let idx = Self::hash_key(key, g.seed) & (g.buckets.len() - 1);
        let pos = g.buckets[idx].iter().position(|(k, _)| k == key)?;
        let (old_k, old_v) = g.buckets[idx].swap_remove(pos);
        g.count -= 1;
        let epoch = g.epoch;
        g.retired.push_back(RetiredEntry { retire_epoch: epoch, _key: old_k, _value: old_v.clone() });
        Some(old_v)
    }

    pub fn advance_epoch(&self) -> u64 {
        let mut g = self.inner.write();
        g.epoch = g.epoch.wrapping_add(1);
        g.epoch
    }

    /// Reclaims all retired entries with `retire_epoch <= safe_epoch`.
    pub fn reclaim_retired(&self, safe_epoch: u64) -> usize {
        let mut g = self.inner.write();
        let mut reclaimed = 0usize;
        while g.retired.front().is_some_and(|e| e.retire_epoch <= safe_epoch) {
            let _ = g.retired.pop_front();
            reclaimed += 1;
        }
        reclaimed
    }

    pub fn resize(&self, new_buckets: usize) {
        let mut g = self.inner.write();
        g.resizing.store(true, Ordering::Release);
        let n = new_buckets.max(4).next_power_of_two();
        let (seed, mask) = (g.seed, n - 1);
        let old = core::mem::replace(&mut g.buckets, (0..n).map(|_| Vec::new()).collect());
        for bucket in old {
            for (k, v) in bucket {
                let idx = Self::hash_key(&k, seed) & mask;
                g.buckets[idx].push((k, v));
            }
        }
        g.resizing.store(false, Ordering::Release);
    }

    pub fn len(&self) -> usize { self.inner.read().count }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn bucket_count(&self) -> usize { self.inner.read().buckets.len() }
    pub fn retired_count(&self) -> usize { self.inner.read().retired.len() }
    pub fn current_epoch(&self) -> u64 { self.inner.read().epoch }
}
