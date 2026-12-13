#![forbid(unsafe_code)]

//! Stage M131 (`v25.1.0`, Phase XXVII) — Darwin Mach 64-bit Exception State Delivery
//! (`xnu/osfmk/mach/task.defs` `MIG 3413..3435`, `xnu/osfmk/mach/mach_exc.defs` `MIG 2405..2409`,
//! `xnu/osfmk/mach/exception_types.h`, `x86_THREAD_STATE64` `168B`), `EXC_CORPSE_NOTIFY`
//! Apple KCData (`0x59A2_5803`, `xnu/osfmk/kern/kcdata.h`) Forensic Snapshot Wire Codecs,
//! `/dev/corpse` `ioctl` Bridge (`0x8010_4301`..`0x8004_4304`), and
//! `sysctl kern.mach_corpse_kcdata_summary` (`[1, 212]`) OID Definitions.

/// VFS character device path for the Mach Corpse & Exception State BSD `ioctl` bridge `/dev/corpse`.
pub const DEV_CORPSE_PATH: &str = "/dev/corpse";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_corpse_kcdata_summary` (`[1, 212]`).
pub const KERN_MACH_CORPSE_KCDATA_SUMMARY_OID: i32 = 212;

/// Alias for `KERN_MACH_CORPSE_KCDATA_SUMMARY_OID` (`212`) matching BSD `CTL_KERN_*` conventions.
pub const CTL_KERN_MACH_CORPSE_KCDATA_SUMMARY: i32 = KERN_MACH_CORPSE_KCDATA_SUMMARY_OID;

// --- Authentic XNU `osfmk/mach/task.defs` (`3413..=3435`) & `mach_exc.defs` (`2405..=2409`) MIG IDs ---

/// `MIG 3413`: `task_set_exception_ports`.
pub const MIG_TASK_SET_EXCEPTION_PORTS: u32 = 3413;
/// `MIG 3414`: `task_get_exception_ports`.
pub const MIG_TASK_GET_EXCEPTION_PORTS: u32 = 3414;
/// `MIG 3415`: `task_swap_exception_ports`.
pub const MIG_TASK_SWAP_EXCEPTION_PORTS: u32 = 3415;
/// `MIG 3416`: `lock_set_create` / upper boundary of `3413..=3416` task exception-port block.
pub const MIG_TASK_EXCEPTION_BLOCK_END: u32 = 3416;
/// `MIG 3432`: `task_generate_corpse`.
pub const MIG_TASK_GENERATE_CORPSE: u32 = 3432;
/// `MIG 3433`: `task_map_corpse_info` (32-bit legacy).
pub const MIG_TASK_MAP_CORPSE_INFO: u32 = 3433;
/// `MIG 3434`: `task_register_dyld_image_infos`.
pub const MIG_TASK_REGISTER_DYLD_IMAGE_INFOS: u32 = 3434;
/// `MIG 3435`: `task_map_corpse_info_64` (64-bit KCData forensic aperture).
pub const MIG_TASK_MAP_CORPSE_INFO_64: u32 = 3435;

/// `MIG 2405`: `mach_exception_raise` (64-bit `mach_exception_data_t` codes, default behavior).
pub const MIG_MACH_EXCEPTION_RAISE: u32 = 2405;
/// `MIG 2406`: `mach_exception_raise_state` (64-bit codes + `thread_state_t`).
pub const MIG_MACH_EXCEPTION_RAISE_STATE: u32 = 2406;
/// `MIG 2407`: `mach_exception_raise_state_identity` (task/thread ports + 64-bit codes + `x86_THREAD_STATE64`).
pub const MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY: u32 = 2407;
/// `MIG 2408`: `mach_exception_raise_identity_protected`.
pub const MIG_MACH_EXCEPTION_RAISE_IDENTITY_PROTECTED: u32 = 2408;
/// `MIG 2409`: `mach_exception_raise_state_identity_protected`.
pub const MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY_PROTECTED: u32 = 2409;

// --- Authentic XNU `osfmk/mach/exception_types.h` Exception Types, Masks & Behaviors ---

/// `EXC_BAD_ACCESS` (`1`): could not access memory.
pub const EXC_BAD_ACCESS: u32 = 1;
/// `EXC_BAD_INSTRUCTION` (`2`): instruction failed / illegal opcode.
pub const EXC_BAD_INSTRUCTION: u32 = 2;
/// `EXC_ARITHMETIC` (`3`): arithmetic exception.
pub const EXC_ARITHMETIC: u32 = 3;
/// `EXC_EMULATION` (`4`): emulation instruction.
pub const EXC_EMULATION: u32 = 4;
/// `EXC_SOFTWARE` (`5`): software generated exception / Unix signal redirect.
pub const EXC_SOFTWARE: u32 = 5;
/// `EXC_BREAKPOINT` (`6`): trace, breakpoint, etc.
pub const EXC_BREAKPOINT: u32 = 6;
/// `EXC_SYSCALL` (`7`): system calls.
pub const EXC_SYSCALL: u32 = 7;
/// `EXC_MACH_SYSCALL` (`8`): Mach system calls.
pub const EXC_MACH_SYSCALL: u32 = 8;
/// `EXC_RPC_ALERT` (`9`): RPC alert.
pub const EXC_RPC_ALERT: u32 = 9;
/// `EXC_CRASH` (`10`): abnormal process exit.
pub const EXC_CRASH: u32 = 10;
/// `EXC_RESOURCE` (`11`): hit resource consumption limit.
pub const EXC_RESOURCE: u32 = 11;
/// `EXC_GUARD` (`12`): violated guarded resource protections.
pub const EXC_GUARD: u32 = 12;
/// `EXC_CORPSE_NOTIFY` (`13`): abnormal process exited to corpse state.
pub const EXC_CORPSE_NOTIFY: u32 = 13;

/// Number of Mach exception slots (`0..=13`, valid types `1..=13`).
pub const EXC_TYPES_COUNT: usize = 14;

/// `EXC_MASK_BAD_ACCESS` (`1 << 1`).
pub const EXC_MASK_BAD_ACCESS: u32 = 1 << 1;
/// `EXC_MASK_BAD_INSTRUCTION` (`1 << 2`).
pub const EXC_MASK_BAD_INSTRUCTION: u32 = 1 << 2;
/// `EXC_MASK_ARITHMETIC` (`1 << 3`).
pub const EXC_MASK_ARITHMETIC: u32 = 1 << 3;
/// `EXC_MASK_EMULATION` (`1 << 4`).
pub const EXC_MASK_EMULATION: u32 = 1 << 4;
/// `EXC_MASK_SOFTWARE` (`1 << 5`).
pub const EXC_MASK_SOFTWARE: u32 = 1 << 5;
/// `EXC_MASK_BREAKPOINT` (`1 << 6`).
pub const EXC_MASK_BREAKPOINT: u32 = 1 << 6;
/// `EXC_MASK_SYSCALL` (`1 << 7`).
pub const EXC_MASK_SYSCALL: u32 = 1 << 7;
/// `EXC_MASK_MACH_SYSCALL` (`1 << 8`).
pub const EXC_MASK_MACH_SYSCALL: u32 = 1 << 8;
/// `EXC_MASK_RPC_ALERT` (`1 << 9`).
pub const EXC_MASK_RPC_ALERT: u32 = 1 << 9;
/// `EXC_MASK_CRASH` (`1 << 10`).
pub const EXC_MASK_CRASH: u32 = 1 << 10;
/// `EXC_MASK_RESOURCE` (`1 << 11`).
pub const EXC_MASK_RESOURCE: u32 = 1 << 11;
/// `EXC_MASK_GUARD` (`1 << 12`).
pub const EXC_MASK_GUARD: u32 = 1 << 12;
/// `EXC_MASK_CORPSE_NOTIFY` (`1 << 13`).
pub const EXC_MASK_CORPSE_NOTIFY: u32 = 1 << 13;
/// Bitmask of all valid Darwin Mach exception mask bits (`1..=13`, `0x3FFE`).
pub const EXC_MASK_VALID_ALL: u32 = 0x3FFE;

/// `EXCEPTION_DEFAULT` (`1`): send `exception_raise` with exception codes only.
pub const EXCEPTION_DEFAULT: u32 = 1;
/// `EXCEPTION_STATE` (`2`): send `exception_raise_state` including thread register flavor.
pub const EXCEPTION_STATE: u32 = 2;
/// `EXCEPTION_STATE_IDENTITY` (`3`): send `exception_raise_state_identity` with task/thread + register state.
pub const EXCEPTION_STATE_IDENTITY: u32 = 3;
/// `MACH_EXCEPTION_CODES` (`0x8000_0000`): deliver 64-bit `mach_exception_data_t` codes (`mach_exc 2405..2409`).
pub const MACH_EXCEPTION_CODES: u32 = 0x8000_0000;

// --- Authentic XNU `osfmk/mach/i386/thread_status.h` `x86_THREAD_STATE64` Geometry ---

/// `x86_THREAD_STATE64` flavor selector (`4`).
pub const X86_THREAD_STATE64_FLAVOR: i32 = 4;
/// `x86_THREAD_STATE64_COUNT` in 32-bit `natural_t` words (`168 / 4 = 42`).
pub const X86_THREAD_STATE64_COUNT: u32 = 42;
/// Serialized byte width of `X86ThreadState64Wire` (`21 * 8 = 168` bytes: `rax..r15, rip, rflags, cs, fs, gs`).
pub const X86_THREAD_STATE64_WIRE_LEN: usize = 168;
/// Number of 64-bit general-purpose registers (`rax..r15`) in `X86ThreadState64Wire.gprs`.
pub const X86_THREAD_STATE64_GPR_COUNT: usize = 16;
/// Index of `rsp` inside Darwin `_STRUCT_X86_THREAD_STATE64` GPR array (`rax,rbx,rcx,rdx,rdi,rsi,rbp,rsp`).
pub const X86_THREAD_STATE64_RSP_INDEX: usize = 7;
/// Canonical Darwin 64-bit user-mode code segment selector (`USER64_CS = 0x2B`).
pub const X86_THREAD_STATE64_USER_CS: u64 = 0x2B;
/// Canonical x86_64 user `RFLAGS` (`IF | reserved bit 1 = 0x202`).
pub const X86_THREAD_STATE64_USER_RFLAGS: u64 = 0x202;

// --- Authentic XNU `osfmk/kern/kcdata.h` Corpse Forensic KCData Tags & Bounds ---

/// KCData root magic marker beginning a Darwin corpse crashinfo buffer (`0x59A2_5803`).
pub const KCDATA_BUFFER_BEGIN_CORPSE: u32 = 0x59A2_5803;
/// `TASK_CRASHINFO_PID` (`0x0000_07D1`): 4-byte `u32` crashed process PID.
pub const KCDATA_TYPE_PID: u32 = 0x0000_07D1;
/// `TASK_CRASHINFO_PROC_NAME` (`0x0000_07D4`): 16-byte NUL-padded process name.
pub const KCDATA_TYPE_PROCNAME: u32 = 0x0000_07D4;
/// `TASK_CRASHINFO_SIGNAL` (`0x0000_07E4`): 4-byte `u32` fatal crash signal / exception code.
pub const KCDATA_TYPE_CRASH_SIG: u32 = 0x0000_07E4;
/// Forensic `x86_THREAD_STATE64` item tag (`0x0000_07E5`): 168-byte `X86ThreadState64Wire` register frame.
pub const KCDATA_TYPE_THREAD_STATE64: u32 = 0x0000_07E5;
/// KCData 0-byte payload trailer terminating a valid KCData stream (`0xF191_58ED`).
pub const KCDATA_TYPE_BUFFER_END: u32 = 0xF191_58ED;
/// Apple KCData 16-byte item header length (`type_tag: u32, size: u32, flags: u64`).
pub const KCDATA_ITEM_HEADER_LEN: usize = 16;
/// Fixed byte length of `KCDATA_TYPE_PROCNAME` NUL-padded process name payload (`16` bytes).
pub const KCDATA_PROCNAME_LEN: usize = 16;

/// System-wide cap on concurrently active un-reaped Mach corpses (`TOTAL_CORPSES_ALLOWED = 8`).
pub const MAX_ACTIVE_CORPSES: usize = 8;

/// Protected Darwin `PID 1` (`/sbin/launchd`) — never eligible for corpse generation (`Errno::Eperm`).
pub const LAUNCHD_PID: u32 = 1;

// --- `/dev/corpse` BSD `ioctl` Bridge Commands & Fixed Wire Lengths ---

/// Serialized byte width of `CorpseExcPortWire` (`16` bytes).
pub const CORPSE_EXC_PORT_WIRE_LEN: usize = 16;
/// Serialized byte width of `CorpseGenWire` (`16` bytes).
pub const CORPSE_GEN_WIRE_LEN: usize = 16;
/// Serialized byte width of `CorpseReadWire` (`16` bytes).
pub const CORPSE_READ_WIRE_LEN: usize = 16;
/// Serialized byte width of `CORPSE_IOC_REAP` `corpse_id: u32` argument (`4` bytes).
pub const CORPSE_REAP_WIRE_LEN: usize = 4;

/// Darwin `_IOW('C', 1, CorpseExcPortWire)` (`16B`): registers task Mach exception port handler.
pub const CORPSE_IOC_SET_EXC_PORT: u64 = 0x8010_4301;
/// Darwin `_IOWR('C', 2, CorpseGenWire)` (`16B`): snapshots a task into an active KCData corpse.
pub const CORPSE_IOC_GEN_CORPSE: u64 = 0xC010_4302;
/// Darwin `_IOWR('C', 3, CorpseReadWire)` (`16B`): copies corpse KCData bytes into `user_buf_va`.
pub const CORPSE_IOC_READ_KCDATA: u64 = 0xC010_4303;
/// Darwin `_IOW('C', 4, u32)` (`4B`): reaps `corpse_id` and releases its kernel KCData slot.
pub const CORPSE_IOC_REAP: u64 = 0x8004_4304;

/// Encodes a 16-byte Apple KCData item header (`type_tag: u32, size: u32, flags: u64`) in little-endian layout.
#[inline]
pub fn encode_kcdata_item_header(
    type_tag: u32,
    size: u32,
    flags: u64,
) -> [u8; KCDATA_ITEM_HEADER_LEN] {
    let mut out = [0u8; KCDATA_ITEM_HEADER_LEN];
    out[0..4].copy_from_slice(&type_tag.to_le_bytes());
    out[4..8].copy_from_slice(&size.to_le_bytes());
    out[8..16].copy_from_slice(&flags.to_le_bytes());
    out
}

/// Decodes a 16-byte Apple KCData item header into `(type_tag, size, flags)`.
#[inline]
pub fn decode_kcdata_item_header(raw: &[u8]) -> Option<(u32, u32, u64)> {
    if raw.len() < KCDATA_ITEM_HEADER_LEN {
        return None;
    }
    let type_tag = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let size = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let flags = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    Some((type_tag, size, flags))
}

/// 16-byte wire payload transferred by `ioctl(fd, CORPSE_IOC_SET_EXC_PORT, &wire)` (`0x8010_4301`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CorpseExcPortWire {
    pub exc_mask: u32,
    pub port_name: u32,
    pub behavior: u32,
    pub flavor: i32,
}

const _: () = assert!(core::mem::size_of::<CorpseExcPortWire>() == CORPSE_EXC_PORT_WIRE_LEN);

impl CorpseExcPortWire {
    pub const SIZE: usize = CORPSE_EXC_PORT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            exc_mask: 0,
            port_name: 0,
            behavior: 0,
            flavor: 0,
        }
    }

    #[inline]
    pub const fn new(exc_mask: u32, port_name: u32, behavior: u32, flavor: i32) -> Self {
        Self {
            exc_mask,
            port_name,
            behavior,
            flavor,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CORPSE_EXC_PORT_WIRE_LEN] {
        let mut out = [0u8; CORPSE_EXC_PORT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.exc_mask.to_le_bytes());
        out[4..8].copy_from_slice(&self.port_name.to_le_bytes());
        out[8..12].copy_from_slice(&self.behavior.to_le_bytes());
        out[12..16].copy_from_slice(&self.flavor.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CORPSE_EXC_PORT_WIRE_LEN {
            return None;
        }
        Some(Self {
            exc_mask: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            port_name: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            behavior: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            flavor: i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 16-byte wire payload transferred by `ioctl(fd, CORPSE_IOC_GEN_CORPSE, &mut wire)` (`0xC010_4302`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CorpseGenWire {
    pub target_pid: u32,
    pub crash_sig: u32,
    pub out_corpse_id: u32,
    pub out_kcdata_bytes: u32,
}

const _: () = assert!(core::mem::size_of::<CorpseGenWire>() == CORPSE_GEN_WIRE_LEN);

impl CorpseGenWire {
    pub const SIZE: usize = CORPSE_GEN_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            target_pid: 0,
            crash_sig: 0,
            out_corpse_id: 0,
            out_kcdata_bytes: 0,
        }
    }

    #[inline]
    pub const fn new_req(target_pid: u32, crash_sig: u32) -> Self {
        Self {
            target_pid,
            crash_sig,
            out_corpse_id: 0,
            out_kcdata_bytes: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CORPSE_GEN_WIRE_LEN] {
        let mut out = [0u8; CORPSE_GEN_WIRE_LEN];
        out[0..4].copy_from_slice(&self.target_pid.to_le_bytes());
        out[4..8].copy_from_slice(&self.crash_sig.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_corpse_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_kcdata_bytes.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CORPSE_GEN_WIRE_LEN {
            return None;
        }
        Some(Self {
            target_pid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            crash_sig: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_corpse_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_kcdata_bytes: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 16-byte wire payload transferred by `ioctl(fd, CORPSE_IOC_READ_KCDATA, &wire)` (`0xC010_4303`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CorpseReadWire {
    pub corpse_id: u32,
    pub max_bytes: u32,
    pub user_buf_va: u64,
}

const _: () = assert!(core::mem::size_of::<CorpseReadWire>() == CORPSE_READ_WIRE_LEN);

impl CorpseReadWire {
    pub const SIZE: usize = CORPSE_READ_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            corpse_id: 0,
            max_bytes: 0,
            user_buf_va: 0,
        }
    }

    #[inline]
    pub const fn new(corpse_id: u32, max_bytes: u32, user_buf_va: u64) -> Self {
        Self {
            corpse_id,
            max_bytes,
            user_buf_va,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CORPSE_READ_WIRE_LEN] {
        let mut out = [0u8; CORPSE_READ_WIRE_LEN];
        out[0..4].copy_from_slice(&self.corpse_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.max_bytes.to_le_bytes());
        out[8..16].copy_from_slice(&self.user_buf_va.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CORPSE_READ_WIRE_LEN {
            return None;
        }
        Some(Self {
            corpse_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            max_bytes: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            user_buf_va: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}

/// 168-byte Darwin `_STRUCT_X86_THREAD_STATE64` (`flavor = 4, count = 42`) wire codec
/// (`rax..r15` in `gprs[0..16]`, `rsp` in `gprs[7]`, followed by `rip, rflags, cs, fs, gs`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct X86ThreadState64Wire {
    pub gprs: [u64; X86_THREAD_STATE64_GPR_COUNT],
    pub rip: u64,
    pub rflags: u64,
    pub cs: u64,
    pub fs: u64,
    pub gs: u64,
}

const _: () = assert!(core::mem::size_of::<X86ThreadState64Wire>() == X86_THREAD_STATE64_WIRE_LEN);

impl X86ThreadState64Wire {
    pub const SIZE: usize = X86_THREAD_STATE64_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            gprs: [0u64; X86_THREAD_STATE64_GPR_COUNT],
            rip: 0,
            rflags: 0,
            cs: 0,
            fs: 0,
            gs: 0,
        }
    }

    /// Constructs a canonical 64-bit user crash register frame (`gprs[7] = rsp`, `cs = 0x2B`, `rflags = 0x202`).
    #[inline]
    pub const fn from_crash_rip_rsp(rip: u64, rsp: u64) -> Self {
        let mut gprs = [0u64; X86_THREAD_STATE64_GPR_COUNT];
        gprs[X86_THREAD_STATE64_RSP_INDEX] = rsp;
        Self {
            gprs,
            rip,
            rflags: X86_THREAD_STATE64_USER_RFLAGS,
            cs: X86_THREAD_STATE64_USER_CS,
            fs: 0,
            gs: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; X86_THREAD_STATE64_WIRE_LEN] {
        let mut out = [0u8; X86_THREAD_STATE64_WIRE_LEN];
        let mut idx = 0usize;
        while idx < X86_THREAD_STATE64_GPR_COUNT {
            let off = idx * 8;
            out[off..off + 8].copy_from_slice(&self.gprs[idx].to_le_bytes());
            idx += 1;
        }
        out[128..136].copy_from_slice(&self.rip.to_le_bytes());
        out[136..144].copy_from_slice(&self.rflags.to_le_bytes());
        out[144..152].copy_from_slice(&self.cs.to_le_bytes());
        out[152..160].copy_from_slice(&self.fs.to_le_bytes());
        out[160..168].copy_from_slice(&self.gs.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < X86_THREAD_STATE64_WIRE_LEN {
            return None;
        }
        let mut gprs = [0u64; X86_THREAD_STATE64_GPR_COUNT];
        let mut idx = 0usize;
        while idx < X86_THREAD_STATE64_GPR_COUNT {
            let o = idx * 8;
            gprs[idx] = u64::from_le_bytes([
                raw[o],
                raw[o + 1],
                raw[o + 2],
                raw[o + 3],
                raw[o + 4],
                raw[o + 5],
                raw[o + 6],
                raw[o + 7],
            ]);
            idx += 1;
        }
        let read_u64 = |o: usize| -> u64 {
            u64::from_le_bytes([
                raw[o],
                raw[o + 1],
                raw[o + 2],
                raw[o + 3],
                raw[o + 4],
                raw[o + 5],
                raw[o + 6],
                raw[o + 7],
            ])
        };
        Some(Self {
            gprs,
            rip: read_u64(128),
            rflags: read_u64(136),
            cs: read_u64(144),
            fs: read_u64(152),
            gs: read_u64(160),
        })
    }
}
