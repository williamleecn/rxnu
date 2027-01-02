#![forbid(unsafe_code)]

//! `ARG_MAX` `argv`/`envp` reader, `wait4` `struct rusage` writer, and child process
//! `posix_spawn` file/port/signal/credential action applicator.

use super::*;
use crate::signal::{sig_bit, SigActionEntry, NSIG_MAX, SIGKILL, SIGSTOP};
use crate::vfs::{resolve_cwd_path, VfsEntry};
use alloc::collections::BTreeSet;
use core::sync::atomic::Ordering;
use rxnu_mach::{IpcPort, PortName};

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
    if !core::ptr::eq(parent, child) {
        child.task.inherit_ports_from(&parent.task);
    }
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
        crate::sched::smp_preempt::note_proc_classify_dirty();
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
    if desc.attr.is_start_suspended() {
        child.task.set_suspended(true);
    }

    let pcontrol = crate::posix_spawn_abi::validate_spawn_pcontrol(desc.attr.pcontrol)?;
    let sched_policy = if (desc.attr.flags & POSIX_SPAWN_SETSCHEDULER) != 0 {
        Some(desc.attr.apptype)
    } else {
        None
    };
    let sched_priority = if (desc.attr.flags & (POSIX_SPAWN_SETSCHEDPARAM | POSIX_SPAWN_SETSCHEDULER)) != 0 {
        Some(0)
    } else {
        None
    };
    crate::posix_spawn_abi::record_spawn_policy_for_pid(
        child.pid,
        crate::posix_spawn_abi::SpawnPolicyRecord {
            pcontrol,
            panic_flags: 0,
            sched_policy,
            sched_priority,
        },
    )?;

    let mut inherited_keep = BTreeSet::new();
    for act in &desc.file_actions {
        match act {
            ParsedSpawnFileAction::Open { fd, oflag, mode, path } => {
                let cur_cwd = child.cwd.read().clone();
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
                if crate::vfs::parse_dev_fd_path(&resolved).is_none()
                    && (*oflag & DARWIN_O_CREAT) != 0
                    && child.vfs.lookup_ex(&resolved, false).is_err()
                {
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
                let cur_cwd = child.cwd.read().clone();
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
