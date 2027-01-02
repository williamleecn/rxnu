//! Safe early serial console (`COM1 0x3F8` with 4 KiB RX ring buffer), GOP visual status bar,
//! ACPI S5 poweroff, and QEMU `isa-debug-exit`.

#[cfg(not(feature = "rkext-guest"))]
use crate::sync::IrqRwLock;
use core::fmt::{self, Write};
use rxnu_boot_proto::FramebufferInfo;

#[cfg(feature = "rkext-guest")]
extern "sysv64" {
    fn __rxnu_sym_log(ptr: *const u8, len: usize);
}

#[cfg(not(feature = "rkext-guest"))]
const SERIAL_RX_RING_CAP: usize = 4096;

#[cfg(not(feature = "rkext-guest"))]
struct Serial16550 {
    rx_ring: [u8; SERIAL_RX_RING_CAP],
    rx_head: usize,
    rx_tail: usize,
    rx_len: usize,
    initialized: bool,
}

#[cfg(not(feature = "rkext-guest"))]
impl Serial16550 {
    const fn new() -> Self {
        Self {
            rx_ring: [0u8; SERIAL_RX_RING_CAP],
            rx_head: 0,
            rx_tail: 0,
            rx_len: 0,
            initialized: false,
        }
    }

    fn init(&mut self) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            outb(0x3F8 + 1, 0x00);
            outb(0x3F8 + 3, 0x80);
            outb(0x3F8 + 0, 0x01);
            outb(0x3F8 + 1, 0x00);
            outb(0x3F8 + 3, 0x03);
            outb(0x3F8 + 2, 0xC7);
            outb(0x3F8 + 4, 0x0B);
        }
        self.initialized = true;
    }

    #[inline]
    fn is_initialized(&self) -> bool {
        self.initialized
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    #[inline]
    fn rx_ring_non_empty(&self) -> bool {
        self.rx_len > 0
    }

    fn push_rx_byte(&mut self, mut b: u8) {
        if self.rx_len < SERIAL_RX_RING_CAP {
            if b == b'\r' {
                b = b'\n';
            }
            self.rx_ring[self.rx_tail] = b;
            self.rx_tail = (self.rx_tail + 1) % SERIAL_RX_RING_CAP;
            self.rx_len += 1;
        }
    }

    fn drain_hw_fifo(&mut self) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            while self.rx_len < SERIAL_RX_RING_CAP && (inb(0x3F8 + 5) & 0x01) != 0 {
                self.push_rx_byte(inb(0x3F8));
            }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        if false {
            self.push_rx_byte(0);
        }
    }

    fn write_byte(&mut self, b: u8) {
        self.drain_hw_fifo();
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            while (inb(0x3F8 + 5) & 0x20) == 0 {
                core::hint::spin_loop();
            }
            outb(0x3F8, b);
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        let _ = b;
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    fn has_rx_byte(&mut self) -> bool {
        self.drain_hw_fifo();
        self.rx_len > 0
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        self.drain_hw_fifo();
        if self.rx_len == 0 {
            return None;
        }
        let b = self.rx_ring[self.rx_head];
        self.rx_head = (self.rx_head + 1) % SERIAL_RX_RING_CAP;
        self.rx_len -= 1;
        Some(b)
    }
}

#[cfg(not(feature = "rkext-guest"))]
impl Write for Serial16550 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(b);
        }
        Ok(())
    }
}

#[cfg(not(feature = "rkext-guest"))]
static CONSOLE_LOCK: IrqRwLock<Serial16550> = IrqRwLock::new(Serial16550::new());

pub(crate) fn init_serial() {
    #[cfg(not(feature = "rkext-guest"))]
    CONSOLE_LOCK.write().init();
}

/// Returns whether the early COM1 (`0x3F8`) console has been initialized, using a shared read lock.
pub fn console_is_initialized() -> bool {
    #[cfg(not(feature = "rkext-guest"))]
    {
        CONSOLE_LOCK.read().is_initialized()
    }
    #[cfg(feature = "rkext-guest")]
    {
        false
    }
}

/// Drains QEMU / hardware 16-byte 16550 UART FIFO into the 4 KiB software ring buffer without blocking.
pub fn poll_serial_rx_fifo() {
    #[cfg(not(feature = "rkext-guest"))]
    if let Some(mut g) = CONSOLE_LOCK.try_write() {
        g.drain_hw_fifo();
    }
}

/// Non-destructively checks whether COM1 (`0x3F8`) has a received input byte ready.
pub fn has_serial_rx_byte() -> bool {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        CONSOLE_LOCK.write().has_rx_byte()
    }
    #[cfg(all(not(all(target_arch = "x86_64", target_os = "none")), not(feature = "rkext-guest")))]
    {
        CONSOLE_LOCK.read().rx_ring_non_empty()
    }
    #[cfg(feature = "rkext-guest")]
    {
        false
    }
}

/// Pops a single byte from COM1 (`0x3F8`) if available without blocking.
pub fn try_read_serial_byte() -> Option<u8> {
    #[cfg(not(feature = "rkext-guest"))]
    {
        CONSOLE_LOCK.write().try_read_byte()
    }
    #[cfg(feature = "rkext-guest")]
    {
        None
    }
}

/// Writes raw bytes to COM1 (`0x3F8`), translating `\n` to `\r\n` for terminal compatibility.
pub fn write_serial_bytes(bytes: &[u8]) {
    #[cfg(not(feature = "rkext-guest"))]
    {
        let mut guard = CONSOLE_LOCK.write();
        for &b in bytes {
            if b == b'\n' {
                guard.write_byte(b'\r');
            }
            guard.write_byte(b);
        }
    }
    #[cfg(feature = "rkext-guest")]
    {
        let _ = bytes;
    }
}

pub(crate) fn paint_early_boot_splash(
    fb: &FramebufferInfo,
    direct_map_limit: u64,
    clear_screen: bool,
    progress_pct: u8,
) {
    if !fb.is_present() || fb.phys_addr.saturating_add(fb.size_bytes) > direct_map_limit {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        use rxnu_boot_proto::PHYS_DIRECT_MAP_BASE;
        let base_u8 = (PHYS_DIRECT_MAP_BASE + fb.phys_addr) as *mut u8;
        let total_bytes = fb.size_bytes as usize;
        if clear_screen {
            let qwords = total_bytes / 8;
            let ptr64 = base_u8 as *mut u64;
            for i in 0..qwords {
                unsafe {
                    core::ptr::write_volatile(ptr64.add(i), 0);
                }
            }
            for b in (qwords * 8)..total_bytes {
                unsafe {
                    core::ptr::write_volatile(base_u8.add(b), 0);
                }
            }
        }
        let stride_px = fb.pixels_per_scanline.max(fb.width) as usize;
        let base_u32 = base_u8 as *mut u32;
        let max_px = total_bytes / 4;
        let mut put = |x: usize, y: usize, px: u32| {
            let idx = y * stride_px + x;
            if idx < max_px {
                unsafe {
                    core::ptr::write_volatile(base_u32.add(idx), px);
                }
            }
        };
        if clear_screen {
            rxnu_boot_proto::draw_boot_logo(fb, &mut put);
        }
        rxnu_boot_proto::draw_boot_progress_bar(fb, progress_pct, &mut put);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest"))))]
    {
        let _ = (clear_screen, progress_pct);
    }
}

#[cfg(feature = "rkext-guest")]
struct StackLogBuf {
    buf: [u8; 512],
    len: usize,
}

#[cfg(feature = "rkext-guest")]
impl Write for StackLogBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let copy_len = bytes.len().min(avail);
        self.buf[self.len..self.len + copy_len].copy_from_slice(&bytes[..copy_len]);
        self.len += copy_len;
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments<'_>) {
    #[cfg(not(feature = "rkext-guest"))]
    {
        let mut guard = CONSOLE_LOCK.write();
        let _ = guard.write_fmt(args);
    }
    #[cfg(feature = "rkext-guest")]
    {
        let mut sb = StackLogBuf {
            buf: [0u8; 512],
            len: 0,
        };
        let _ = sb.write_fmt(args);
        let trimmed = if sb.len > 0 && sb.buf[sb.len - 1] == b'\n' {
            sb.len - 1
        } else {
            sb.len
        };
        if trimmed > 0 {
            unsafe {
                __rxnu_sym_log(sb.buf.as_ptr(), trimmed);
            }
        }
    }
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {
        $crate::console::_print(core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! kprintln {
    () => ($crate::kprint!("\n"));
    ($($arg:tt)*) => {
        $crate::console::_print(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}

#[repr(u32)]
#[derive(Debug, Clone, Copy)]
pub enum QemuExitCode {
    Success = 0x10,
    Failed = 0x11,
}

/// Attempts to exit QEMU via the optional `isa-debug-exit` (`0xF4`) port without halting.
/// Returns normally when `isa-debug-exit` is not attached (e.g. interactive QEMU GUI / bare metal).
pub fn try_qemu_debug_exit(code: QemuExitCode) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") 0xF4u16,
            in("eax") code as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = code;
}

pub fn halt_or_qemu_exit(code: QemuExitCode) -> ! {
    try_qemu_debug_exit(code);
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        loop {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    loop {
        core::hint::spin_loop();
    }
}

/// Triggers ACPI S5 soft-off on `pm1a_cnt_blk` (`SLP_TYP=5` on QEMU ICH9/PIIX4 | `SLP_EN=1<<13`).
pub fn acpi_s5_poweroff(pm1a_cnt_blk: u16) -> ! {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        if pm1a_cnt_blk != 0 {
            outw(pm1a_cnt_blk, (5u16 << 10) | (1u16 << 13));
            outw(pm1a_cnt_blk, 0x2000);
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = pm1a_cnt_blk;
    halt_or_qemu_exit(QemuExitCode::Success)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub(crate) unsafe fn outb(port: u16, val: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub(crate) unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    core::arch::asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags));
    val
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub(crate) unsafe fn outw(port: u16, val: u16) {
    core::arch::asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
}

#[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
#[inline]
pub(crate) unsafe fn inl(port: u16) -> u32 {
    let val: u32;
    core::arch::asm!("in eax, dx", out("eax") val, in("dx") port, options(nomem, nostack, preserves_flags));
    val
}
