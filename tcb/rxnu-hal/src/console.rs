//! Safe early serial console (`COM1 0x3F8`), GOP visual status bar, ACPI S5 poweroff, and QEMU `isa-debug-exit`.

#[cfg(not(feature = "rkext-guest"))]
use crate::sync::IrqSpinLock;
use core::fmt::{self, Write};
use rxnu_boot_proto::FramebufferInfo;

#[cfg(feature = "rkext-guest")]
extern "sysv64" {
    fn __rxnu_sym_log(ptr: *const u8, len: usize);
}

#[cfg(not(feature = "rkext-guest"))]
struct Serial16550;

#[cfg(not(feature = "rkext-guest"))]
impl Serial16550 {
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
    }

    fn write_byte(&mut self, b: u8) {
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

    fn has_rx_byte(&self) -> bool {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            (inb(0x3F8 + 5) & 0x01) != 0
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            false
        }
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            if (inb(0x3F8 + 5) & 0x01) != 0 {
                Some(inb(0x3F8))
            } else {
                None
            }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            None
        }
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
static CONSOLE_LOCK: IrqSpinLock<Serial16550> = IrqSpinLock::new(Serial16550);

pub(crate) fn init_serial() {
    #[cfg(not(feature = "rkext-guest"))]
    CONSOLE_LOCK.lock().init();
}

/// Non-destructively checks whether COM1 (`0x3F8`) has a received input byte ready.
pub fn has_serial_rx_byte() -> bool {
    #[cfg(not(feature = "rkext-guest"))]
    {
        CONSOLE_LOCK.lock().has_rx_byte()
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
        CONSOLE_LOCK.lock().try_read_byte()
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
        let mut guard = CONSOLE_LOCK.lock();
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

pub(crate) fn paint_gop_banner(fb: &FramebufferInfo, direct_map_limit: u64) {
    if !fb.is_present() || fb.phys_addr.saturating_add(fb.size_bytes) > direct_map_limit {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(feature = "rkext-guest")))]
    {
        use rxnu_boot_proto::{PixelFormat, PHYS_DIRECT_MAP_BASE};
        let base_vaddr = (PHYS_DIRECT_MAP_BASE + fb.phys_addr) as *mut u32;
        let bar_height = fb.height.min(12);
        let pixel = match fb.format {
            PixelFormat::Rgbx8888 => 0x00FF_8631,
            PixelFormat::Bgrx8888 | PixelFormat::None => 0x0031_86FF,
        };
        for y in 0..bar_height {
            for x in 0..fb.width {
                let idx = (y * fb.pixels_per_scanline + x) as usize;
                unsafe {
                    core::ptr::write_volatile(base_vaddr.add(idx), pixel);
                }
            }
        }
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
        let mut guard = CONSOLE_LOCK.lock();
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

pub fn halt_or_qemu_exit(code: QemuExitCode) -> ! {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") 0xF4u16,
            in("eax") code as u32,
            options(nomem, nostack, preserves_flags)
        );
        loop {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = code;
        loop {
            core::hint::spin_loop();
        }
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
