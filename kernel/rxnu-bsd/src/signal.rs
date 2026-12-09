//! `rxnu-bsd::signal` — 100% `#![forbid(unsafe_code)]` POSIX Signals (`sigaction` `#46`,
//! `kill` `#37`, `sigprocmask` `#48`, `sigreturn` `#184`) and 16-byte-aligned 688-byte `UContextWire`
//! (15 GPRs + hardware IRET frame + signal mask + 512-byte `FXSAVE64` x87/SSE/XMM state)!

use crate::errno::{BsdResult, Errno};
use rxnu_hal::arch::{FxsaveArea, SavedRing3Context};

pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGKILL: u32 = 9;
pub const SIGPIPE: u32 = 13;
pub const SIGTERM: u32 = 15;
pub const SIGTSTP: u32 = 18;
pub const SIGCONT: u32 = 19;
pub const SIGCHLD: u32 = 20;
pub const SIGUSR1: u32 = 30;
pub const SIGUSR2: u32 = 31;

/// 688-byte (16-byte-aligned: `176B GPR/mask header + 512B FXSAVE64`) saved user context pushed onto
/// the Ring 3 stack before entering a signal handler, and restored verbatim by `SYS_sigreturn (#184)`!
#[derive(Debug, Clone, Copy)]
pub struct UContextWire {
    pub ctx: SavedRing3Context,
    pub prev_blocked_mask: u32,
}

impl UContextWire {
    pub const GPR_HEADER_SIZE: usize = 176;
    pub const SIZE: usize = Self::GPR_HEADER_SIZE + FxsaveArea::SIZE; // 688 bytes (16B aligned)

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        let words: [u64; 22] = [
            self.ctx.rax,
            self.ctx.rbx,
            self.ctx.rcx,
            self.ctx.rdx,
            self.ctx.rsi,
            self.ctx.rdi,
            self.ctx.rbp,
            self.ctx.r8,
            self.ctx.r9,
            self.ctx.r10,
            self.ctx.r11,
            self.ctx.r12,
            self.ctx.r13,
            self.ctx.r14,
            self.ctx.r15,
            self.ctx.rip,
            self.ctx.cs,
            self.ctx.rflags,
            self.ctx.rsp,
            self.ctx.ss,
            (self.prev_blocked_mask as u64) | (0x5349_4755u64 << 32),
            0x4658_5356_3634_4F4Bu64, // "FXSV64OK" alignment padding word at +168..+176
        ];
        for (i, &w) in words.iter().enumerate() {
            b[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        b[Self::GPR_HEADER_SIZE..Self::SIZE].copy_from_slice(&self.ctx.fxsave.0);
        b
    }

    pub fn decode(b: &[u8], cr3_phys: u64, user_gs_base: u64) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        let u64_at = |idx: usize| -> u64 {
            let o = idx * 8;
            u64::from_le_bytes([
                b[o],
                b[o + 1],
                b[o + 2],
                b[o + 3],
                b[o + 4],
                b[o + 5],
                b[o + 6],
                b[o + 7],
            ])
        };
        let tail = u64_at(20);
        if (tail >> 32) != 0x5349_4755 {
            return Err(Errno::Einval);
        }
        let fxsave = FxsaveArea::from_untrusted_bytes(&b[Self::GPR_HEADER_SIZE..Self::SIZE]);
        Ok(Self {
            ctx: SavedRing3Context {
                rax: u64_at(0),
                rbx: u64_at(1),
                rcx: u64_at(2),
                rdx: u64_at(3),
                rsi: u64_at(4),
                rdi: u64_at(5),
                rbp: u64_at(6),
                r8: u64_at(7),
                r9: u64_at(8),
                r10: u64_at(9),
                r11: u64_at(10),
                r12: u64_at(11),
                r13: u64_at(12),
                r14: u64_at(13),
                r15: u64_at(14),
                rip: u64_at(15),
                cs: u64_at(16),
                rflags: u64_at(17),
                rsp: u64_at(18),
                ss: u64_at(19),
                cr3_phys,
                user_gs_base,
                fxsave,
            },
            prev_blocked_mask: tail as u32,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SigActionEntry {
    pub handler_rip: u64,
    pub tramp_rip: u64,
    pub sa_mask: u32,
    pub sa_flags: i32,
}

#[derive(Clone)]
pub struct SignalTable {
    actions: [SigActionEntry; 32],
    pub pending_mask: u32,
    pub blocked_mask: u32,
}

impl Default for SignalTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalTable {
    pub const fn new() -> Self {
        Self {
            actions: [SigActionEntry {
                handler_rip: 0,
                tramp_rip: 0,
                sa_mask: 0,
                sa_flags: 0,
            }; 32],
            pending_mask: 0,
            blocked_mask: 0,
        }
    }

    pub fn set_action(&mut self, sig: u32, entry: SigActionEntry) -> BsdResult<SigActionEntry> {
        if sig == 0 || sig > 31 || sig == SIGKILL {
            return Err(Errno::Einval);
        }
        let prev = self.actions[sig as usize];
        self.actions[sig as usize] = entry;
        Ok(prev)
    }

    pub fn post_signal(&mut self, sig: u32) -> BsdResult<()> {
        if sig == 0 || sig > 31 {
            return Err(Errno::Einval);
        }
        self.pending_mask |= 1 << sig;
        Ok(())
    }

    /// Dequeues the lowest deliverable unmasked signal with a registered user handler!
    pub fn take_next_deliverable(&mut self) -> Option<(u32, SigActionEntry)> {
        let deliverable = self.pending_mask & !self.blocked_mask;
        if deliverable == 0 {
            return None;
        }
        for sig in 1..=31u32 {
            if (deliverable & (1 << sig)) != 0 {
                self.pending_mask &= !(1 << sig);
                let act = self.actions[sig as usize];
                if act.handler_rip != 0 {
                    return Some((sig, act));
                }
            }
        }
        None
    }
}
