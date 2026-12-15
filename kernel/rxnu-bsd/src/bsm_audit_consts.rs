//! Stage M70 (`v13.0.0` GA) & Wave 4 Track 9 — Darwin OpenBSM Security Audit (`xnu/bsd/bsm/audit.h`)
//! & Kauth Credential Cache ABI Constants, Command Numbers, Policy Flags & Wire Struct Encoders.

use crate::errno::{BsdResult, Errno};

/// Darwin BSD syscall numbers for OpenBSM Audit (`xnu/bsd/kern/syscalls.master`, verified against
/// macOS 15.2 `24C101` `libsystem_kernel.dylib`: `#350 _audit`, `#351 _auditon`, `#353 _getauid`,
/// `#354 _setauid`, `#357 _getaudit_addr`, `#358 _setaudit_addr`, `#359 _auditctl`,
/// `#428 _audit_session_self`, `#429 _audit_session_join`, `#432 _audit_session_port`).
pub const SYS_AUDIT: u32 = 350;
pub const SYS_AUDITON_CMD: u32 = 351;
pub const SYS_AUDITON: u32 = 351;
pub const SYS_GETAUID_CMD: u32 = 353;
pub const SYS_GETAUID: u32 = 353;
pub const SYS_SETAUID: u32 = 354;
pub const SYS_GETAUDIT: u32 = 355;
pub const SYS_SETAUDIT: u32 = 356;
pub const SYS_GETAUDIT_ADDR_CMD: u32 = 357;
pub const SYS_GETAUDIT_ADDR: u32 = 357;
pub const SYS_SETAUDIT_ADDR: u32 = 358;
pub const SYS_AUDITCTL: u32 = 359;
pub const SYS_AUDIT_SESSION_SELF_CMD: u32 = 428;
pub const SYS_AUDIT_SESSION_SELF: u32 = 428;
pub const SYS_AUDITSESSION_SELF: u32 = 428;
pub const SYS_AUDIT_SESSION_JOIN: u32 = 429;
pub const SYS_AUDITSESSION_JOIN: u32 = 429;
pub const SYS_AUDIT_SESSION_PORT: u32 = 432;
pub const SYS_AUDITSESSION_PORT: u32 = 432;

/// OpenBSM magic & limits (`xnu/bsd/bsm/audit.h`).
pub const AUDIT_RECORD_MAGIC: u32 = 0x828A_0F1B;
pub const MAXAUDITDATA: usize = 0x8000 - 1;
pub const BSM_RECORD_RING_CAP: usize = 64;
pub const BSM_RECORD_PREVIEW_CAP: usize = 128;

pub const AU_DEFAUDITID: u32 = 0xFFFF_FFFF;
pub const AU_DEFAUDITSID: i32 = 0;
pub const AU_ASSIGN_ASID: i32 = -1;

pub const AU_IPV4: u32 = 4;
pub const AU_IPV6: u32 = 16;

/// Audit conditions (`AUC_*`).
pub const AUC_UNSET: i32 = 0;
pub const AUC_AUDITING: i32 = 1;
pub const AUC_NOAUDIT: i32 = 2;
pub const AUC_DISABLED: i32 = -1;

/// `auditon(2)` command numbers (`xnu/bsd/bsm/audit.h`).
pub const A_OLDGETPOLICY: i32 = 2;
pub const A_OLDSETPOLICY: i32 = 3;
pub const A_GETKMASK: i32 = 4;
pub const A_SETKMASK: i32 = 5;
pub const A_OLDGETQCTRL: i32 = 6;
pub const A_OLDSETQCTRL: i32 = 7;
pub const A_GETCWD: i32 = 8;
pub const A_GETCAR: i32 = 9;
pub const A_GETSTAT: i32 = 12;
pub const A_SETSTAT: i32 = 13;
pub const A_SETUMASK: i32 = 14;
pub const A_SETSMASK: i32 = 15;
pub const A_OLDGETCOND: i32 = 20;
pub const A_OLDSETCOND: i32 = 21;
pub const A_GETCLASS: i32 = 22;
pub const A_SETCLASS: i32 = 23;
pub const A_GETPINFO: i32 = 24;
pub const A_SETPMASK: i32 = 25;
pub const A_SETFSIZE: i32 = 26;
pub const A_GETFSIZE: i32 = 27;
pub const A_GETPINFO_ADDR: i32 = 28;
pub const A_GETKAUDIT: i32 = 29;
pub const A_SETKAUDIT: i32 = 30;
pub const A_SENDTRIGGER: i32 = 31;
pub const A_GETSINFO_ADDR: i32 = 32;
pub const A_GETPOLICY: i32 = 33;
pub const A_SETPOLICY: i32 = 34;
pub const A_GETQCTRL: i32 = 35;
pub const A_SETQCTRL: i32 = 36;
pub const A_GETCOND: i32 = 37;
pub const A_SETCOND: i32 = 38;
pub const A_GETSFLAGS: i32 = 39;
pub const A_SETSFLAGS: i32 = 40;
pub const A_GETCTLMODE: i32 = 41;
pub const A_SETCTLMODE: i32 = 42;
pub const A_GETEXPAFTER: i32 = 43;
pub const A_SETEXPAFTER: i32 = 44;

/// Audit policy flags (`AUDIT_*`).
pub const AUDIT_CNT: i32 = 0x0001;
pub const AUDIT_AHLT: i32 = 0x0002;
pub const AUDIT_ARGV: i32 = 0x0004;
pub const AUDIT_ARGE: i32 = 0x0008;
pub const AUDIT_SEQ: i32 = 0x0010;
pub const AUDIT_WINDATA: i32 = 0x0020;
pub const AUDIT_USER: i32 = 0x0040;
pub const AUDIT_GROUP: i32 = 0x0080;
pub const AUDIT_TRAIL: i32 = 0x0100;
pub const AUDIT_PATH: i32 = 0x0200;

/// Default queue watermarks (`au_qctrl`).
pub const AQ_HIWATER: i32 = 100;
pub const AQ_MAXHIGH: i32 = 10_000;
pub const AQ_LOWATER: i32 = 10;
pub const AQ_BUFSZ: i32 = MAXAUDITDATA as i32;
pub const AQ_MAXBUFSZ: i32 = 1_048_576;
pub const AQ_DEFAULT_DELAY: i32 = 20;
pub const AU_FS_MINFREE: i32 = 20;

pub const AUDIT_TRIGGER_MIN: i32 = 1;
pub const AUDIT_TRIGGER_MAX: i32 = 8;
pub const AUDIT_CTLMODE_NORMAL: u8 = 1;
pub const AUDIT_CTLMODE_EXTERNAL: u8 = 2;

/// Audit session flags (`enum audit_session_flags`).
pub const AU_SESSION_FLAG_IS_INITIAL: u64 = 0x0001;
pub const AU_SESSION_FLAG_HAS_GRAPHIC_ACCESS: u64 = 0x0010;
pub const AU_SESSION_FLAG_HAS_TTY: u64 = 0x0020;
pub const AU_SESSION_FLAG_IS_REMOTE: u64 = 0x1000;
pub const AU_SESSION_FLAG_HAS_CONSOLE_ACCESS: u64 = 0x2000;
pub const AU_SESSION_FLAG_HAS_AUTHENTICATED: u64 = 0x4000;

/// Exact 64-bit Darwin (`x86_64` LP64) wire structure byte sizes & padded buffer bounds.
pub const AU_MASK_BYTES: usize = 8;
pub const AUDITINFO_BYTES: usize = 24;
pub const AUDITINFO_ADDR_BYTES: usize = 48;
pub const AUDITINFO_ADDR_MAX_WIRE_BYTES: usize = 128;
pub const AUDITINFO_ADDR_MAX_USER_LEN: usize = 4096;
pub const AUDITPINFO_BYTES: usize = 28;
pub const AUDITPINFO_ADDR_BYTES: usize = 56;
pub const AU_QCTRL_BYTES: usize = 20;
pub const AUDIT_STAT_BYTES: usize = 56;
pub const AUDIT_FSTAT_BYTES: usize = 16;
pub const AU_EVCLASS_MAP_BYTES: usize = 8;

/// Darwin Kauth supplementary groups & login limits (`sys/param.h`).
pub const KAUTH_NGROUPS_MAX: usize = 16;
pub const KAUTH_MAXLOGNAME: usize = 64;
pub const INITIAL_PID1_ASID: i32 = 100_000;

/// 48-byte Darwin LP64 `struct auditinfo_addr` (`xnu/bsd/bsm/audit.h`, `0x30` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditInfoAddr {
    pub ai_auid: u32,
    pub am_success: u32,
    pub am_failure: u32,
    pub at_port: i32,
    pub at_type: u32,
    pub at_addr: [u32; 4],
    pub ai_asid: i32,
    pub ai_flags: u64,
}

impl AuditInfoAddr {
    pub const fn initial_session() -> Self {
        Self {
            ai_auid: AU_DEFAUDITID,
            am_success: 0,
            am_failure: 0,
            at_port: 0,
            at_type: AU_IPV4,
            at_addr: [0; 4],
            ai_asid: INITIAL_PID1_ASID,
            ai_flags: AU_SESSION_FLAG_IS_INITIAL | AU_SESSION_FLAG_HAS_CONSOLE_ACCESS,
        }
    }

    pub const fn initial_for_asid(asid: i32) -> Self {
        let safe_asid = if asid > 0 { asid } else { INITIAL_PID1_ASID };
        let flags = if safe_asid == INITIAL_PID1_ASID {
            AU_SESSION_FLAG_IS_INITIAL | AU_SESSION_FLAG_HAS_CONSOLE_ACCESS
        } else {
            AU_SESSION_FLAG_HAS_CONSOLE_ACCESS
        };
        Self {
            ai_asid: safe_asid,
            ai_flags: flags,
            ..Self::initial_session()
        }
    }

    pub fn encode_48b(&self) -> [u8; AUDITINFO_ADDR_BYTES] {
        let mut out = [0u8; AUDITINFO_ADDR_BYTES];
        let norm_type = if self.at_type == AU_IPV6 { AU_IPV6 } else { AU_IPV4 };
        out[0..4].copy_from_slice(&self.ai_auid.to_le_bytes());
        out[4..8].copy_from_slice(&self.am_success.to_le_bytes());
        out[8..12].copy_from_slice(&self.am_failure.to_le_bytes());
        out[12..16].copy_from_slice(&self.at_port.to_le_bytes());
        out[16..20].copy_from_slice(&norm_type.to_le_bytes());
        for (i, &w) in self.at_addr.iter().enumerate() {
            let off = 20 + i * 4;
            out[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        out[36..40].copy_from_slice(&self.ai_asid.to_le_bytes());
        out[40..48].copy_from_slice(&self.ai_flags.to_le_bytes());
        out
    }

    pub fn decode_48b(raw: &[u8]) -> BsdResult<Self> {
        if raw.len() < AUDITINFO_ADDR_BYTES {
            return Err(Errno::Einval);
        }
        let at_type = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let norm_type = if at_type == AU_IPV6 { AU_IPV6 } else { AU_IPV4 };
        Ok(Self {
            ai_auid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            am_success: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            am_failure: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            at_port: i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            at_type: norm_type,
            at_addr: [
                u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
                u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
                u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
                u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            ],
            ai_asid: i32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            ai_flags: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }

    pub fn encode_legacy_24b(&self) -> [u8; AUDITINFO_BYTES] {
        let mut out = [0u8; AUDITINFO_BYTES];
        out[0..4].copy_from_slice(&self.ai_auid.to_le_bytes());
        out[4..8].copy_from_slice(&self.am_success.to_le_bytes());
        out[8..12].copy_from_slice(&self.am_failure.to_le_bytes());
        out[12..16].copy_from_slice(&self.at_port.to_le_bytes());
        out[16..20].copy_from_slice(&self.at_addr[0].to_le_bytes());
        out[20..24].copy_from_slice(&self.ai_asid.to_le_bytes());
        out
    }

    pub fn encode_pinfo_28b(&self, target_pid: i32) -> [u8; AUDITPINFO_BYTES] {
        let mut out = [0u8; AUDITPINFO_BYTES];
        out[0..4].copy_from_slice(&target_pid.to_le_bytes());
        out[4..28].copy_from_slice(&self.encode_legacy_24b());
        out
    }

    pub fn encode_pinfo_addr_56b(&self, target_pid: i32) -> [u8; AUDITPINFO_ADDR_BYTES] {
        let mut out = [0u8; AUDITPINFO_ADDR_BYTES];
        let norm_type = if self.at_type == AU_IPV6 { AU_IPV6 } else { AU_IPV4 };
        out[0..4].copy_from_slice(&target_pid.to_le_bytes());
        out[4..8].copy_from_slice(&self.ai_auid.to_le_bytes());
        out[8..12].copy_from_slice(&self.am_success.to_le_bytes());
        out[12..16].copy_from_slice(&self.am_failure.to_le_bytes());
        out[16..20].copy_from_slice(&self.at_port.to_le_bytes());
        out[20..24].copy_from_slice(&norm_type.to_le_bytes());
        for (i, &w) in self.at_addr.iter().enumerate() {
            let off = 24 + i * 4;
            out[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        out[40..44].copy_from_slice(&self.ai_asid.to_le_bytes());
        out[48..56].copy_from_slice(&self.ai_flags.to_le_bytes());
        out
    }
}
