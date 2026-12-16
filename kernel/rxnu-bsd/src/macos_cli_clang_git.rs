#![forbid(unsafe_code)]

//! Wave 1 Track A5 — Native macOS `x86_64-apple-darwin` `clang` / `ld64.lld` & `git`
//! Multiprocess `posix_spawn` (`#244`) `_posix_spawn_args_desc` / `_psfa_action_t` (`1040B` Stride)
//! Bounds-Checked Parser, `1024`-Element `ARG_MAX` `argv`/`envp` Reader, `wait4` `rusage` Writer,
//! and Self-Contained `/usr/local/sdk` Darwin C SDK & `libSystem.tbd` / `MH_DYLIB` Stub Generator.

pub use crate::macos_cli_clang_git_consts::*;

use crate::errno::{BsdResult, Errno};
use crate::macho::{
    encode_exports_trie, CPU_TYPE_X86_64, LC_DYLD_EXPORTS_TRIE, LC_ID_DYLIB, LC_SEGMENT_64,
    LC_UUID, MH_DYLIB, MH_MAGIC_64,
};
use crate::proc::BsdProcess;
use crate::signal::{sig_bit, SigActionEntry, NSIG_MAX, SIGKILL, SIGSTOP};
use crate::vfs::{resolve_cwd_path, RamFs, VfsEntry};
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_mach::vm::TaskVmSpace;
use rxnu_mach::{IpcPort, PortName};

#[inline]
fn read_le_u16(buf: &[u8], off: usize) -> BsdResult<u16> {
    let s = buf.get(off..off.saturating_add(2)).ok_or(Errno::Einval)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> BsdResult<u32> {
    let s = buf.get(off..off.saturating_add(4)).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_le_i32(buf: &[u8], off: usize) -> BsdResult<i32> {
    Ok(read_le_u32(buf, off)? as i32)
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> BsdResult<u64> {
    let s = buf.get(off..off.saturating_add(8)).ok_or(Errno::Einval)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn read_fixed_path_cstring(buf: &[u8], off: usize, max_len: usize) -> BsdResult<String> {
    let field = buf.get(off..off.saturating_add(max_len)).ok_or(Errno::Einval)?;
    let nul_pos = field.iter().position(|&b| b == 0).ok_or(Errno::Enametoolong)?;
    if nul_pos == 0 {
        return Err(Errno::Enoent);
    }
    let s = core::str::from_utf8(&field[..nul_pos]).map_err(|_| Errno::Einval)?;
    Ok(String::from(s))
}

#[inline]
const fn is_valid_user_va(uptr: u64) -> bool {
    uptr >= DARWIN_USER_MIN_VA && uptr <= DARWIN_USER_MAX_VA
}

/// Parsed Darwin 24 `x86_64` `_psfa_action_t` (`1040` bytes per entry in `xnu/bsd/sys/spawn_internal.h`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSpawnFileAction {
    Open { fd: i32, oflag: i32, mode: u16, path: String },
    Close { fd: i32 },
    Dup2 { fd: i32, new_fd: i32 },
    Inherit { fd: i32 },
    FileportDup2 { fileport: u32, new_fd: i32 },
    Chdir { path: String },
    Fchdir { fd: i32 },
}

/// Parsed Darwin 24 `x86_64` `_ps_port_action_t` (`24` bytes per entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedSpawnPortAction {
    pub port_type: u32,
    pub exception_mask: u32,
    pub new_port: u32,
    pub behavior: i32,
    pub flavor: i32,
    pub which: i32,
}

/// Parsed Darwin 24 `x86_64` `struct _posix_spawnattr`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParsedSpawnAttr {
    pub flags: u16,
    pub sigdefault: u32,
    pub sigmask: u32,
    pub pgroup: i32,
    pub binprefs: [i32; 4],
    pub pcontrol: i32,
    pub apptype: i32,
}

impl ParsedSpawnAttr {
    #[inline]
    pub const fn is_setexec(&self) -> bool { (self.flags & POSIX_SPAWN_SETEXEC) != 0 }
    #[inline]
    pub const fn is_start_suspended(&self) -> bool { (self.flags & POSIX_SPAWN_START_SUSPENDED) != 0 }
    #[inline]
    pub const fn is_cloexec_default(&self) -> bool { (self.flags & POSIX_SPAWN_CLOEXEC_DEFAULT) != 0 }
    #[inline]
    pub const fn has_setsigdef(&self) -> bool { (self.flags & POSIX_SPAWN_SETSIGDEF) != 0 }
    #[inline]
    pub const fn has_setsigmask(&self) -> bool { (self.flags & POSIX_SPAWN_SETSIGMASK) != 0 }
    #[inline]
    pub const fn has_setpgroup(&self) -> bool { (self.flags & POSIX_SPAWN_SETPGROUP) != 0 }
    #[inline]
    pub const fn has_setsid(&self) -> bool { (self.flags & POSIX_SPAWN_SETSID) != 0 }
    #[inline]
    pub const fn has_resetids(&self) -> bool { (self.flags & POSIX_SPAWN_RESETIDS) != 0 }
}

/// Complete decoded Darwin 24 `x86_64` `struct _posix_spawn_args_desc`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedPosixSpawnArgsDesc {
    pub attr: ParsedSpawnAttr,
    pub file_actions: Vec<ParsedSpawnFileAction>,
    pub port_actions: Vec<ParsedSpawnPortAction>,
}

/// Parses a serialized `struct _posix_spawnattr` byte slice (`x86_64-apple-darwin` Darwin 24 & Darwin 25),
/// tolerating short prefixes, higher `psa_flags` bits, and extended Darwin 25 Conclave
/// (`_posix_spawnattr_set_conclave_id_np`) / MAC policy extension fields without returning `EINVAL`.
pub fn parse_posix_spawnattr_bytes(raw: &[u8]) -> BsdResult<ParsedSpawnAttr> {
    let flags = if raw.len() >= PSA_OFF_FLAGS + 2 {
        read_le_u16(raw, PSA_OFF_FLAGS)?
    } else {
        0
    };
    let sigdefault = if raw.len() >= PSA_OFF_SIGDEFAULT + 4 {
        read_le_u32(raw, PSA_OFF_SIGDEFAULT)?
    } else {
        0
    };
    let sigmask = if raw.len() >= PSA_OFF_SIGMASK + 4 {
        read_le_u32(raw, PSA_OFF_SIGMASK)?
    } else {
        0
    };
    let pgroup = if raw.len() >= PSA_OFF_PGROUP + 4 {
        read_le_i32(raw, PSA_OFF_PGROUP)?
    } else {
        0
    };
    let mut binprefs = [0i32; 4];
    if raw.len() >= PSA_OFF_BINPREFS + 16 {
        for (i, slot) in binprefs.iter_mut().enumerate() {
            *slot = read_le_i32(raw, PSA_OFF_BINPREFS + i * 4)?;
        }
    }
    let pcontrol = if raw.len() >= PSA_OFF_PCONTROL + 4 {
        read_le_i32(raw, PSA_OFF_PCONTROL)?
    } else {
        0
    };
    let apptype = if raw.len() >= PSA_OFF_APPTYPE + 4 {
        read_le_i32(raw, PSA_OFF_APPTYPE)?
    } else {
        0
    };
    Ok(ParsedSpawnAttr {
        flags,
        sigdefault,
        sigmask,
        pgroup,
        binprefs,
        pcontrol,
        apptype,
    })
}

/// Parses a serialized `struct _posix_spawn_file_actions` byte slice using the exact fixed
/// `1040`-byte Darwin 24 `x86_64` `_psfa_action_t` stride (`PSFA_ACTION_STRIDE_X86_64`).
pub fn parse_posix_spawn_file_actions_bytes(raw: &[u8]) -> BsdResult<Vec<ParsedSpawnFileAction>> {
    if raw.len() < PSFA_HEADER_BYTES {
        return Err(Errno::Einval);
    }
    let act_alloc = read_le_i32(raw, PSFA_OFF_ACT_ALLOC)?;
    let act_count = read_le_i32(raw, PSFA_OFF_ACT_COUNT)?;
    if act_count < 0 || (act_count > 0 && act_alloc < act_count) || (act_count as usize) > PSFA_MAX_ACTIONS {
        return Err(Errno::Einval);
    }
    let count = act_count as usize;
    let required_bytes = PSFA_HEADER_BYTES
        .checked_add(count.checked_mul(PSFA_ACTION_STRIDE_X86_64).ok_or(Errno::Einval)?)
        .ok_or(Errno::Einval)?;
    if raw.len() < required_bytes {
        return Err(Errno::Einval);
    }
    let rec_stride = if count > 0 && (1040..=1056).contains(&((raw.len() - PSFA_HEADER_BYTES) / count)) {
        (raw.len() - PSFA_HEADER_BYTES) / count
    } else {
        PSFA_ACTION_STRIDE_X86_64
    };

    let mut actions = Vec::with_capacity(count);
    for idx in 0..count {
        let base = PSFA_HEADER_BYTES + idx * rec_stride;
        let rec = &raw[base..base + PSFA_ACTION_STRIDE_X86_64];
        let act_type = read_le_u32(rec, PSFA_ACT_OFF_TYPE)?;
        let raw_fd = read_le_i32(rec, PSFA_ACT_OFF_FILEDES)?;

        let parsed = match act_type {
            PSFA_OPEN => {
                if raw_fd < 0 {
                    return Err(Errno::Ebadf);
                }
                let oflag = read_le_i32(rec, PSFA_OPEN_OFF_OFLAG)?;
                let mode = read_le_u16(rec, PSFA_OPEN_OFF_MODE)?;
                let path = read_fixed_path_cstring(rec, PSFA_OPEN_OFF_PATH, DARWIN_PATH_MAX)?;
                ParsedSpawnFileAction::Open { fd: raw_fd, oflag, mode, path }
            }
            PSFA_CLOSE => {
                if raw_fd < 0 {
                    return Err(Errno::Ebadf);
                }
                ParsedSpawnFileAction::Close { fd: raw_fd }
            }
            PSFA_DUP2 => {
                let new_fd = read_le_i32(rec, PSFA_DUP2_OFF_NEWFILEDES)?;
                if raw_fd < 0 || new_fd < 0 {
                    return Err(Errno::Ebadf);
                }
                ParsedSpawnFileAction::Dup2 { fd: raw_fd, new_fd }
            }
            PSFA_INHERIT => {
                if raw_fd < 0 {
                    return Err(Errno::Ebadf);
                }
                ParsedSpawnFileAction::Inherit { fd: raw_fd }
            }
            PSFA_FILEPORT_DUP2 => {
                let fileport = raw_fd as u32;
                let new_fd = read_le_i32(rec, PSFA_DUP2_OFF_NEWFILEDES)?;
                if fileport == 0 || new_fd < 0 {
                    return Err(Errno::Ebadf);
                }
                ParsedSpawnFileAction::FileportDup2 { fileport, new_fd }
            }
            PSFA_CHDIR => {
                let path = read_fixed_path_cstring(rec, PSFA_CHDIR_OFF_PATH, DARWIN_PATH_MAX)?;
                ParsedSpawnFileAction::Chdir { path }
            }
            PSFA_FCHDIR => {
                if raw_fd < 0 {
                    return Err(Errno::Ebadf);
                }
                ParsedSpawnFileAction::Fchdir { fd: raw_fd }
            }
            _ => continue,
        };
        actions.push(parsed);
    }
    Ok(actions)
}

/// Parses a serialized `struct _posix_spawn_port_actions` byte slice (`24`-byte `_ps_port_action_t` stride).
pub fn parse_posix_spawn_port_actions_bytes(raw: &[u8]) -> BsdResult<Vec<ParsedSpawnPortAction>> {
    if raw.len() < PSPA_HEADER_BYTES {
        return Err(Errno::Einval);
    }
    let act_alloc = read_le_i32(raw, 0)?;
    let act_count = read_le_i32(raw, 4)?;
    if act_count < 0 || (act_count > 0 && act_alloc < act_count) || (act_count as usize) > PSPA_MAX_ACTIONS {
        return Err(Errno::Einval);
    }
    let count = act_count as usize;
    let required_bytes = PSPA_HEADER_BYTES
        .checked_add(count.checked_mul(PSPA_ACTION_STRIDE_X86_64).ok_or(Errno::Einval)?)
        .ok_or(Errno::Einval)?;
    if raw.len() < required_bytes {
        return Err(Errno::Einval);
    }
    let rec_stride = if count > 0 && (24..=32).contains(&((raw.len() - PSPA_HEADER_BYTES) / count)) {
        (raw.len() - PSPA_HEADER_BYTES) / count
    } else {
        PSPA_ACTION_STRIDE_X86_64
    };

    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let base = PSPA_HEADER_BYTES + idx * rec_stride;
        let rec = &raw[base..base + PSPA_ACTION_STRIDE_X86_64];
        out.push(ParsedSpawnPortAction {
            port_type: read_le_u32(rec, 0)?,
            exception_mask: read_le_u32(rec, 4)?,
            new_port: read_le_u32(rec, 8)?,
            behavior: read_le_i32(rec, 12)?,
            flavor: read_le_i32(rec, 16)?,
            which: read_le_i32(rec, 20)?,
        });
    }
    Ok(out)
}

/// Reads and strictly validates Darwin 24 `x86_64` `const struct _posix_spawn_args_desc *ad`
/// from `vm` at `desc_uptr`, propagating `Errno::Efault` / `Errno::Einval` on bad pointers or sizes.
pub fn decode_darwin24_posix_spawn_args_desc(
    vm: &mut TaskVmSpace,
    desc_uptr: u64,
) -> BsdResult<ParsedPosixSpawnArgsDesc> {
    if desc_uptr == 0 {
        return Ok(ParsedPosixSpawnArgsDesc::default());
    }
    if !is_valid_user_va(desc_uptr) {
        return Err(Errno::Efault);
    }
    let (hdr, has_port_fields) = match vm.read_user_bytes(desc_uptr, POSIX_SPAWN_ARGS_DESC_BYTES) {
        Ok(b) => (b, true),
        Err(_) => (
            vm.read_user_bytes(desc_uptr, 32).map_err(Errno::from_kern_return)?,
            false,
        ),
    };

    let attr_size = read_le_u64(&hdr, PSAD_OFF_ATTR_SIZE)? as usize;
    let attr_uptr = read_le_u64(&hdr, PSAD_OFF_ATTRP)?;
    let fa_size = read_le_u64(&hdr, PSAD_OFF_FILE_ACTIONS_SIZE)? as usize;
    let fa_uptr = read_le_u64(&hdr, PSAD_OFF_FILE_ACTIONS)?;
    let (pa_size, pa_uptr) = if has_port_fields {
        (
            read_le_u64(&hdr, PSAD_OFF_PORT_ACTIONS_SIZE)? as usize,
            read_le_u64(&hdr, PSAD_OFF_PORT_ACTIONS)?,
        )
    } else {
        (0, 0)
    };

    let attr = if attr_size == 0 {
        ParsedSpawnAttr::default()
    } else {
        if !is_valid_user_va(attr_uptr) {
            return Err(Errno::Efault);
        }
        let prefix_len = attr_size.min(PSA_READ_PREFIX_BYTES);
        let ab = match vm.read_user_bytes(attr_uptr, prefix_len) {
            Ok(b) => b,
            Err(_) if prefix_len > (PSA_OFF_APPTYPE + 4) => {
                match vm.read_user_bytes(attr_uptr, PSA_OFF_APPTYPE + 4) {
                    Ok(b) => b,
                    Err(_) => vm
                        .read_user_bytes(attr_uptr, attr_size.min(PSA_MIN_BYTES))
                        .map_err(Errno::from_kern_return)?,
                }
            }
            Err(_) if prefix_len > 2 => vm
                .read_user_bytes(attr_uptr, 2)
                .map_err(Errno::from_kern_return)?,
            Err(kr) => return Err(Errno::from_kern_return(kr)),
        };
        parse_posix_spawnattr_bytes(&ab)?
    };

    let file_actions = if fa_size == 0 {
        Vec::new()
    } else {
        if !is_valid_user_va(fa_uptr) {
            return Err(Errno::Efault);
        }
        if !(PSFA_HEADER_BYTES..=PSFA_MAX_TOTAL_BYTES).contains(&fa_size) {
            return Err(Errno::Einval);
        }
        let fb = vm.read_user_bytes(fa_uptr, fa_size).map_err(Errno::from_kern_return)?;
        parse_posix_spawn_file_actions_bytes(&fb)?
    };

    let port_actions = if pa_size == 0 {
        Vec::new()
    } else {
        if !is_valid_user_va(pa_uptr) {
            return Err(Errno::Efault);
        }
        if !(PSPA_HEADER_BYTES..=PSPA_MAX_TOTAL_BYTES).contains(&pa_size) {
            return Err(Errno::Einval);
        }
        let pb = vm.read_user_bytes(pa_uptr, pa_size).map_err(Errno::from_kern_return)?;
        parse_posix_spawn_port_actions_bytes(&pb)?
    };

    Ok(ParsedPosixSpawnArgsDesc { attr, file_actions, port_actions })
}

/// Reads a NUL-terminated LP64 `char *const []` array (`argv` or `envp`) up to `max_items`
/// (`1024` for `clang -cc1` / `ld64.lld`) and decrements `remaining_budget` (`DARWIN_ARG_MAX_BYTES`).
pub fn read_darwin_exec_string_array(
    vm: &mut TaskVmSpace,
    vec_uptr: u64,
    max_items: usize,
    remaining_budget: &mut usize,
) -> BsdResult<Vec<String>> {
    if vec_uptr == 0 {
        return Ok(Vec::new());
    }
    if !is_valid_user_va(vec_uptr) {
        return Err(Errno::Efault);
    }
    let mut out = Vec::new();
    for idx in 0..max_items {
        let slot_va = vec_uptr.checked_add((idx as u64).saturating_mul(8)).ok_or(Errno::Efault)?;
        let ptr_bytes = vm.read_user_bytes(slot_va, 8).map_err(Errno::from_kern_return)?;
        let str_va = read_le_u64(&ptr_bytes, 0)?;
        if str_va == 0 {
            return Ok(out);
        }
        if !is_valid_user_va(str_va) {
            return Err(Errno::Efault);
        }
        let s = vm
            .read_user_cstring(str_va, CLANG_MAX_SINGLE_ARG_BYTES)
            .map_err(Errno::from_kern_return)?;
        let cost = s.len().saturating_add(1 + 8);
        if cost > *remaining_budget {
            return Err(Errno::E2big);
        }
        *remaining_budget -= cost;
        out.push(s);
    }
    Err(Errno::E2big)
}

/// Populates a 144-byte Darwin LP64 `struct rusage` at `rusage_uptr` (`arg3_r10` of `#7 wait4`)
/// when `rusage_uptr != 0`, preventing uninitialized stack garbage in `llvm::sys::Wait`.
pub fn write_darwin_wait4_rusage_if_present(
    vm: &mut TaskVmSpace,
    rusage_uptr: u64,
    utime_usec: u64,
    stime_usec: u64,
) -> BsdResult<()> {
    if rusage_uptr == 0 {
        return Ok(());
    }
    if !is_valid_user_va(rusage_uptr) {
        return Err(Errno::Efault);
    }
    let mut wire = [0u8; DARWIN_RUSAGE_X86_64_BYTES];
    let u_sec = (utime_usec / 1_000_000) as i64;
    let u_sub = ((utime_usec % 1_000_000) as i32) as i64;
    let s_sec = (stime_usec / 1_000_000) as i64;
    let s_sub = ((stime_usec % 1_000_000) as i32) as i64;
    wire[0..8].copy_from_slice(&u_sec.to_le_bytes());
    wire[8..16].copy_from_slice(&u_sub.to_le_bytes());
    wire[16..24].copy_from_slice(&s_sec.to_le_bytes());
    wire[24..32].copy_from_slice(&s_sub.to_le_bytes());
    vm.write_user_bytes(rusage_uptr, &wire).map_err(Errno::from_kern_return)
}

/// Applies a decoded Darwin 24 `ParsedPosixSpawnArgsDesc` onto `child` (inheriting from `parent`),
/// enforcing `POSIX_SPAWN_SETSIGDEF`, `PSFA_OPEN` `(mode & !umask)`, `O_CREAT | O_EXCL` leaf-symlink
/// rejection, `O_CLOEXEC` preservation, `PSFA_INHERIT` `EBADF` validation, and symlink-canonical `PSFA_CHDIR`.
pub fn apply_darwin24_posix_spawn_to_child(
    parent: &BsdProcess,
    child: &BsdProcess,
    desc: &ParsedPosixSpawnArgsDesc,
    umask_bits: u16,
) -> BsdResult<()> {
    child.task.inherit_ports_from(&parent.task);
    let mut reg_override: Vec<Option<Arc<IpcPort>>> = Vec::new();
    let mut has_reg_override = false;
    for pa in &desc.port_actions {
        let p_opt = if pa.new_port == 0 {
            None
        } else {
            parent.task.ipc.lock().lookup_receive_or_send(PortName(pa.new_port)).ok()
        };
        match pa.port_type {
            PSPA_SPECIAL => child.task.set_special_port(pa.which, p_opt),
            PSPA_EXCEPTION => {
                child.task.set_exception_port(pa.exception_mask, p_opt, pa.behavior, pa.flavor);
            }
            PSPA_AU_SESSION => {
                if let Some(port) = p_opt {
                    let _ = child.vfs.bsm_audit.join_audit_session_from_port(child, &port)?;
                }
            }
            4 => {
                has_reg_override = true;
                reg_override.push(p_opt);
            }
            _ => {}
        }
    }
    if has_reg_override {
        child.task.set_registered_ports(reg_override);
    }

    if desc.attr.has_resetids() {
        child.euid.store(parent.uid, Ordering::Release);
        child.egid.store(parent.gid.load(Ordering::Acquire), Ordering::Release);
    }
    if desc.attr.has_setsid() {
        child.is_session_leader.store(true, Ordering::Release);
        child.sid.store(child.pid, Ordering::Release);
        child.pgid.store(child.pid, Ordering::Release);
        *child.ctty_dev.lock() = None;
    } else if desc.attr.has_setpgroup() {
        let new_pg = if desc.attr.pgroup == 0 { child.pid } else { desc.attr.pgroup as u32 };
        child.pgid.store(new_pg, Ordering::Release);
    }

    {
        let mut sigs = child.signals.lock();
        sigs.reset_for_exec();
        if desc.attr.has_setsigdef() {
            for sig in 1..=NSIG_MAX {
                if sig != SIGKILL && sig != SIGSTOP && (desc.attr.sigdefault & sig_bit(sig)) != 0 {
                    let _ = sigs.set_action(sig, SigActionEntry::default());
                }
            }
        }
        if desc.attr.has_setsigmask() {
            sigs.set_blocked_mask(desc.attr.sigmask);
        }
    }

    let mut inherited_keep = BTreeSet::new();
    for act in &desc.file_actions {
        match act {
            ParsedSpawnFileAction::Open { fd, oflag, mode, path } => {
                let cur_cwd = child.cwd.lock().clone();
                let mut abs = resolve_cwd_path(&cur_cwd, path)?;
                if abs == "/dev/tty" {
                    if let Some(ctty) = child.ctty_dev.lock().clone() {
                        abs = ctty;
                    }
                }
                let is_excl = (*oflag & (DARWIN_O_CREAT | DARWIN_O_EXCL))
                    == (DARWIN_O_CREAT | DARWIN_O_EXCL);
                if is_excl {
                    let leaf_no_follow = child.vfs.resolve_path_with_symlinks(&abs, false)?;
                    if child.vfs.lookup_ex(&leaf_no_follow, false).is_ok() {
                        return Err(Errno::Eexist);
                    }
                }
                let follow_leaf = !is_excl && (*oflag & (DARWIN_O_NOFOLLOW | DARWIN_O_SYMLINK)) == 0;
                let resolved = child.vfs.resolve_path_with_symlinks(&abs, follow_leaf)?;
                if (*oflag & DARWIN_O_CREAT) != 0 && child.vfs.lookup_ex(&resolved, false).is_err() {
                    let eff_mode = DARWIN_S_IFREG
                        | ((*mode & DARWIN_PERM_BITS_MASK) & !(umask_bits & DARWIN_PERM_BITS_MASK));
                    child.vfs.insert_file_with_mode(&resolved, eff_mode, Vec::new())?;
                }
                let open_flags = if is_excl { *oflag & !DARWIN_O_EXCL } else { *oflag };
                let opened = child.fds.lock().open(&abs, open_flags)?;
                if opened != *fd {
                    child.fds.lock().force_spawn_dup2(opened, *fd)?;
                    child.fds.lock().force_spawn_close(opened);
                }
                if (*oflag & DARWIN_O_CLOEXEC) != 0 {
                    child.fds.lock().set_cloexec_flags(*fd, DARWIN_FD_CLOEXEC)?;
                    inherited_keep.remove(fd);
                } else {
                    child.fds.lock().unguard_inherited_spawn_fd(*fd);
                    inherited_keep.insert(*fd);
                }
            }
            ParsedSpawnFileAction::Close { fd } => {
                child.fds.lock().force_spawn_close(*fd);
                inherited_keep.remove(fd);
            }
            ParsedSpawnFileAction::Dup2 { fd, new_fd } => {
                child.fds.lock().force_spawn_dup2(*fd, *new_fd)?;
                child.fds.lock().unguard_inherited_spawn_fd(*new_fd);
                inherited_keep.insert(*new_fd);
            }
            ParsedSpawnFileAction::Inherit { fd } => {
                let _ = child.fds.lock().get_fd_flags(*fd)?;
                child.fds.lock().unguard_inherited_spawn_fd(*fd);
                inherited_keep.insert(*fd);
            }
            ParsedSpawnFileAction::FileportDup2 { fileport, new_fd } => {
                let port = parent
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_or_send(PortName(*fileport))
                    .map_err(|_| Errno::Ebadf)?;
                let rxnu_mach::KernelObject::IoService(ref kobj) = *port.kobject() else {
                    return Err(Errno::Einval);
                };
                let fp = kobj
                    .as_any()
                    .downcast_ref::<crate::syscall::FileportKObject>()
                    .ok_or(Errno::Einval)?;
                child.fds.lock().install_inherited_fd(*new_fd, fp.desc.clone())?;
                let _ = child.fds.lock().set_cloexec_flags(*new_fd, 0);
                inherited_keep.insert(*new_fd);
            }
            ParsedSpawnFileAction::Chdir { path } => {
                let cur_cwd = child.cwd.lock().clone();
                let abs = resolve_cwd_path(&cur_cwd, path)?;
                let resolved = child.vfs.resolve_path_with_symlinks(&abs, true)?;
                match child.vfs.lookup_ex(&resolved, false)? {
                    VfsEntry::Directory(_) => *child.cwd.lock() = resolved,
                    _ => return Err(Errno::Enotdir),
                }
            }
            ParsedSpawnFileAction::Fchdir { fd } => {
                let p = child.fds.lock().get_fd_path(*fd)?;
                let resolved = child.vfs.resolve_path_with_symlinks(&p, true)?;
                match child.vfs.lookup_ex(&resolved, false)? {
                    VfsEntry::Directory(_) => *child.cwd.lock() = resolved,
                    _ => return Err(Errno::Enotdir),
                }
            }
        }
    }

    if desc.attr.is_cloexec_default() {
        child.fds.lock().close_unlisted_fds(&inherited_keep);
    } else {
        child.fds.lock().close_cloexec_or_guarded_not_in(&inherited_keep);
    }
    Ok(())
}

/// Summary of files and symlinks populated under `/usr/local/sdk` by `install_darwin_c_sdk_into_ramfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinSdkInstallSummary {
    pub headers_installed: usize,
    pub tbd_stubs_installed: usize,
    pub dylib_exported_symbols: usize,
}

/// Generates a valid Apple TextAPI TBD v4 (`!tapi-tbd`, `tbd-version: 4`) stub for `libSystem.B.dylib`
/// consumed by `x86_64-apple-darwin` `ld64.lld` during `-isysroot /usr/local/sdk -lSystem`.
pub fn generate_libsystem_tbd_v4() -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("--- !tapi-tbd\n");
    out.push_str("tbd-version:     4\n");
    out.push_str("targets:         [ x86_64-macos ]\n");
    out.push_str("install-name:    '/usr/lib/libSystem.B.dylib'\n");
    out.push_str("current-version: 1351.0.0\n");
    out.push_str("exports:\n");
    out.push_str("  - targets:         [ x86_64-macos ]\n");
    out.push_str("    symbols:         [ ");
    for (idx, &sym) in SDK_LIBSYSTEM_EXPORTS.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(sym);
    }
    out.push_str(" ]\n...\n");
    out
}

fn push_seg64_load_cmd(
    cmds: &mut Vec<u8>,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    prot: u32,
) {
    cmds.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    cmds.extend_from_slice(&72u32.to_le_bytes());
    let mut seg = [0u8; 16];
    let nb = name.as_bytes();
    let n = nb.len().min(16);
    seg[..n].copy_from_slice(&nb[..n]);
    cmds.extend_from_slice(&seg);
    cmds.extend_from_slice(&vmaddr.to_le_bytes());
    cmds.extend_from_slice(&vmsize.to_le_bytes());
    cmds.extend_from_slice(&fileoff.to_le_bytes());
    cmds.extend_from_slice(&filesize.to_le_bytes());
    cmds.extend_from_slice(&prot.to_le_bytes());
    cmds.extend_from_slice(&prot.to_le_bytes());
    cmds.extend_from_slice(&0u32.to_le_bytes());
    cmds.extend_from_slice(&0u32.to_le_bytes());
}

/// Generates a valid 64-bit `x86_64` `MH_DYLIB` stub binary for `/usr/lib/libSystem.B.dylib`
/// carrying `LC_ID_DYLIB` and a complete `LC_DYLD_EXPORTS_TRIE` for `SDK_LIBSYSTEM_EXPORTS`.
pub fn generate_libsystem_macho64_stub_dylib() -> Vec<u8> {
    let mut pairs: Vec<(&str, u64)> = SDK_LIBSYSTEM_EXPORTS
        .iter()
        .enumerate()
        .map(|(i, &name)| (name, 0x400 + (i as u64) * 4))
        .collect();
    // Order longer prefixes before shorter prefixes for flat 2-level `encode_exports_trie` edges!
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
    let trie = encode_exports_trie(&pairs);
    let linkedit_off: usize = 0x1000;
    let linkedit_vmsize = ((trie.len().max(1) + 0xFFF) & !0xFFF) as u64;

    let mut cmds = Vec::with_capacity(256);
    push_seg64_load_cmd(&mut cmds, "__TEXT", 0, 0x1000, 0, 0x1000, 5);
    push_seg64_load_cmd(&mut cmds, "__LINKEDIT", 0x1000, linkedit_vmsize, linkedit_off as u64, trie.len() as u64, 1);

    let install_name = b"/usr/lib/libSystem.B.dylib";
    let id_cmdsize = (24 + install_name.len() + 1 + 7) & !7;
    let mut id_cmd = vec![0u8; id_cmdsize];
    id_cmd[0..4].copy_from_slice(&LC_ID_DYLIB.to_le_bytes());
    id_cmd[4..8].copy_from_slice(&(id_cmdsize as u32).to_le_bytes());
    id_cmd[8..12].copy_from_slice(&24u32.to_le_bytes());
    id_cmd[12..16].copy_from_slice(&2u32.to_le_bytes());
    id_cmd[16..20].copy_from_slice(&0x0547_0000u32.to_le_bytes());
    id_cmd[20..24].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    id_cmd[24..24 + install_name.len()].copy_from_slice(install_name);
    cmds.extend_from_slice(&id_cmd);

    cmds.extend_from_slice(&LC_DYLD_EXPORTS_TRIE.to_le_bytes());
    cmds.extend_from_slice(&16u32.to_le_bytes());
    cmds.extend_from_slice(&(linkedit_off as u32).to_le_bytes());
    cmds.extend_from_slice(&(trie.len() as u32).to_le_bytes());

    cmds.extend_from_slice(&LC_UUID.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(b"RXNULIBSYSTEM24!");

    let mut image = vec![0u8; linkedit_off + trie.len()];
    image[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    image[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    image[8..12].copy_from_slice(&3u32.to_le_bytes());
    image[12..16].copy_from_slice(&MH_DYLIB.to_le_bytes());
    image[16..20].copy_from_slice(&5u32.to_le_bytes());
    image[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    image[24..28].copy_from_slice(&0x0010_0085u32.to_le_bytes());
    image[32..32 + cmds.len()].copy_from_slice(&cmds);
    for i in 0..SDK_LIBSYSTEM_EXPORTS.len() {
        let stub_off = 0x400 + i * 4;
        if stub_off < linkedit_off {
            image[stub_off] = 0xC3;
        }
    }
    image[linkedit_off..linkedit_off + trie.len()].copy_from_slice(&trie);
    image
}

/// Installs the self-contained `/usr/local/sdk` Darwin `x86_64` C SDK (`SDKSettings.json`,
/// 15 C/POSIX headers, `libSystem.tbd` / `libSystem.B.tbd` / `libc.tbd` TextAPI v4 stubs, and
/// 64-bit `MH_DYLIB` `libSystem.B.dylib` + symlinks) into `vfs`.
pub fn install_darwin_c_sdk_into_ramfs(vfs: &RamFs) -> BsdResult<DarwinSdkInstallSummary> {
    for dir in [
        "/usr",
        "/usr/local",
        RXNU_DARWIN_SDK_ROOT,
        RXNU_DARWIN_SDK_USR_DIR,
        RXNU_DARWIN_SDK_INCLUDE_DIR,
        RXNU_DARWIN_SDK_SYS_INCLUDE_DIR,
        RXNU_DARWIN_SDK_LIB_DIR,
    ] {
        let _ = vfs.mkdir(dir);
    }

    let settings_path = format!("{}/SDKSettings.json", RXNU_DARWIN_SDK_ROOT);
    vfs.insert_file_with_mode(&settings_path, DARWIN_S_IFREG | 0o644, SDK_SETTINGS_JSON.as_bytes().to_vec())?;

    for &(rel_hdr, body) in SDK_C_HEADERS {
        let full_path = format!("{}/{}", RXNU_DARWIN_SDK_INCLUDE_DIR, rel_hdr);
        vfs.insert_file_with_mode(&full_path, DARWIN_S_IFREG | 0o644, body.as_bytes().to_vec())?;
    }

    let tbd_bytes = generate_libsystem_tbd_v4().into_bytes();
    let tbd_targets = ["libSystem.B.tbd", "libSystem.tbd", "libc.tbd"];
    for name in tbd_targets {
        let full_path = format!("{}/{}", RXNU_DARWIN_SDK_LIB_DIR, name);
        vfs.insert_file_with_mode(&full_path, DARWIN_S_IFREG | 0o644, tbd_bytes.clone())?;
    }

    let dylib_bytes = generate_libsystem_macho64_stub_dylib();
    let dylib_path = format!("{}/libSystem.B.dylib", RXNU_DARWIN_SDK_LIB_DIR);
    vfs.insert_file_with_mode(&dylib_path, DARWIN_S_IFREG | 0o755, dylib_bytes)?;

    let _ = vfs.insert_symlink(&format!("{}/libSystem.dylib", RXNU_DARWIN_SDK_LIB_DIR), "libSystem.B.dylib");
    let _ = vfs.insert_symlink(&format!("{}/libc.dylib", RXNU_DARWIN_SDK_LIB_DIR), "libSystem.B.dylib");

    Ok(DarwinSdkInstallSummary {
        headers_installed: SDK_C_HEADERS.len(),
        tbd_stubs_installed: tbd_targets.len(),
        dylib_exported_symbols: SDK_LIBSYSTEM_EXPORTS.len(),
    })
}

#[derive(Clone)]
struct SharedRegularFileMmap {
    pid: u32,
    base_va: u64,
    map_len: usize,
    file_off: u64,
    path: String,
    buf: Arc<rxnu_hal::sync::IrqSpinLock<Vec<u8>>>,
    cache_id: Arc<core::sync::atomic::AtomicU64>,
    mode: u16,
}

static GLOBAL_SHARED_FILE_MMAPS: rxnu_hal::sync::IrqSpinLock<Vec<SharedRegularFileMmap>> =
    rxnu_hal::sync::IrqSpinLock::new(Vec::new());

#[allow(clippy::too_many_arguments)]
pub fn register_shared_file_mmap(
    pid: u32,
    base_va: u64,
    map_len: usize,
    file_off: u64,
    path: String,
    buf: Arc<rxnu_hal::sync::IrqSpinLock<Vec<u8>>>,
    cache_id: Arc<core::sync::atomic::AtomicU64>,
    mode: u16,
) {
    if pid == 0 || map_len == 0 {
        return;
    }
    let aligned_len = (map_len.saturating_add(0xFFF)) & !0xFFF;
    GLOBAL_SHARED_FILE_MMAPS.lock().push(SharedRegularFileMmap {
        pid,
        base_va,
        map_len: aligned_len,
        file_off,
        path,
        buf,
        cache_id,
        mode,
    });
}

fn flush_single_shared_region(
    proc: &BsdProcess,
    reg: &SharedRegularFileMmap,
    q_start: u64,
    q_end: u64,
) {
    let r_start = reg.base_va;
    let r_end = reg.base_va.saturating_add(reg.map_len as u64);
    let ov_start = r_start.max(q_start);
    let ov_end = r_end.min(q_end);
    if ov_end <= ov_start {
        return;
    }
    let cur_file_len = reg.buf.lock().len() as u64;
    let rel_off = ov_start - r_start;
    let dst_file_off = reg.file_off.saturating_add(rel_off);
    if dst_file_off >= cur_file_len {
        return;
    }
    let copy_bytes = (ov_end - ov_start).min(cur_file_len - dst_file_off) as usize;
    if copy_bytes == 0 {
        return;
    }
    let Ok(vm_bytes) = proc.task.vm.lock().read_user_bytes(ov_start, copy_bytes) else {
        return;
    };
    let mut changed = false;
    {
        let mut fg = reg.buf.lock();
        let d_start = dst_file_off as usize;
        let d_end = (d_start + vm_bytes.len()).min(fg.len());
        if d_end > d_start && fg[d_start..d_end] != vm_bytes[..(d_end - d_start)] {
            fg[d_start..d_end].copy_from_slice(&vm_bytes[..(d_end - d_start)]);
            changed = true;
        }
    }
    if changed {
        proc.vfs
            .commit_shared_mmap_writeback(&reg.path, reg.mode, &reg.cache_id, &reg.buf);
    }
}

pub fn flush_shared_file_mmaps_range(proc: &BsdProcess, range_opt: Option<(u64, usize)>) {
    let (q_start, q_end) = match range_opt {
        Some((addr, len)) if len > 0 => {
            let s = addr & !0xFFFu64;
            let e = (addr.saturating_add(len as u64).saturating_add(0xFFF)) & !0xFFFu64;
            (s, e)
        }
        _ => (0, u64::MAX),
    };
    let regs: Vec<SharedRegularFileMmap> = GLOBAL_SHARED_FILE_MMAPS
        .lock()
        .iter()
        .filter(|r| r.pid == proc.pid)
        .cloned()
        .collect();
    for r in &regs {
        flush_single_shared_region(proc, r, q_start, q_end);
    }
}

pub fn unmap_and_flush_shared_file_mmaps(proc: &BsdProcess, unmap_start: u64, unmap_len: usize) {
    if unmap_len == 0 {
        return;
    }
    let u_start = unmap_start & !0xFFFu64;
    let u_end = (unmap_start.saturating_add(unmap_len as u64).saturating_add(0xFFF)) & !0xFFFu64;
    flush_shared_file_mmaps_range(proc, Some((u_start, (u_end - u_start) as usize)));

    let mut g = GLOBAL_SHARED_FILE_MMAPS.lock();
    let old = core::mem::take(&mut *g);
    for r in old {
        if r.pid != proc.pid {
            g.push(r);
            continue;
        }
        let r_start = r.base_va;
        let r_end = r.base_va.saturating_add(r.map_len as u64);
        if u_end <= r_start || u_start >= r_end {
            g.push(r);
            continue;
        }
        if r_start < u_start {
            let mut left = r.clone();
            left.map_len = (u_start - r_start) as usize;
            g.push(left);
        }
        if u_end < r_end {
            let delta = u_end - r_start;
            let mut right = r;
            right.base_va = u_end;
            right.map_len = (r_end - u_end) as usize;
            right.file_off = right.file_off.saturating_add(delta);
            g.push(right);
        }
    }
}

pub fn drop_shared_file_mmaps_for_pid(pid: u32) {
    if pid != 0 {
        GLOBAL_SHARED_FILE_MMAPS.lock().retain(|r| r.pid != pid);
    }
}
