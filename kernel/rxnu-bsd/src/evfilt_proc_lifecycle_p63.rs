#![forbid(unsafe_code)]

//! Darwin 25 `posix_spawnattr_t` (`POSIX_SPAWN_CLOEXEC_DEFAULT` / `POSIX_SPAWN_SETSID`)
//! Execution & Child FD Table Planning Engine (extracted from `evfilt_proc_lifecycle.rs`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use super::{
    POSIX_SPAWN_CLOEXEC_DEFAULT, POSIX_SPAWN_DARWIN25_KNOWN_FLAGS, POSIX_SPAWN_RESETIDS,
    POSIX_SPAWN_SETEXEC, POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSID, POSIX_SPAWN_SETSIGDEF,
    POSIX_SPAWN_SETSIGMASK, POSIX_SPAWN_START_SUSPENDED,
};
use crate::errno::{BsdResult, Errno};
use crate::posix_spawn_abi::PosixSpawnFileAction;

/// Parent file descriptor entry prior to `posix_spawn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentOpenFd {
    pub fd: i32,
    pub cloexec: bool,
}

impl ParentOpenFd {
    #[inline]
    pub const fn new(fd: i32, cloexec: bool) -> Self {
        Self { fd, cloexec }
    }
}

/// Deterministic child FD table plan produced for Darwin 25 `posix_spawn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildFdTablePlan {
    pub surviving_fds: Vec<i32>,
    pub closed_on_spawn_fds: Vec<i32>,
    pub cloexec_default_applied: bool,
}

/// Parent process credentials and session/pgroup identifiers for `PosixSpawnFlagsPlan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosixSpawnParentContext {
    pub parent_pid: u32,
    pub parent_pgid: u32,
    pub parent_sid: u32,
    pub allocated_child_pid: u32,
    pub ruid: u32,
    pub euid: u32,
    pub rgid: u32,
    pub egid: u32,
}

/// Darwin 25 `posix_spawnattr_t` execution, session/pgroup, credential, signal & FD policy plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosixSpawnFlagsPlan {
    pub flags: u16,
    pub effective_pid: u32,
    pub child_pgid: u32,
    pub child_sid: u32,
    pub detached_controlling_tty: bool,
    pub in_place_setexec: bool,
    pub start_suspended: bool,
    pub cloexec_default: bool,
    pub child_euid: u32,
    pub child_egid: u32,
    pub reset_sigdefault_mask: Option<u32>,
    pub applied_sigmask: Option<u32>,
}

impl PosixSpawnFlagsPlan {
    pub fn evaluate(
        flags: u16,
        requested_pgroup: i32,
        sigdefault: u32,
        sigmask: u32,
        ctx: &PosixSpawnParentContext,
    ) -> BsdResult<Self> {
        if (flags & !POSIX_SPAWN_DARWIN25_KNOWN_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        let (has_setsid, has_setpgroup) = (
            (flags & POSIX_SPAWN_SETSID) != 0,
            (flags & POSIX_SPAWN_SETPGROUP) != 0,
        );
        if (has_setsid && has_setpgroup) || (has_setpgroup && requested_pgroup < 0) {
            return Err(Errno::Einval);
        }
        let in_place_setexec = (flags & POSIX_SPAWN_SETEXEC) != 0;
        let effective_pid = if in_place_setexec {
            ctx.parent_pid
        } else {
            ctx.allocated_child_pid
        };
        if effective_pid == 0 {
            return Err(Errno::Einval);
        }

        let (child_sid, child_pgid, detached_controlling_tty) = if has_setsid {
            if in_place_setexec
                && (ctx.parent_pid == ctx.parent_pgid || ctx.parent_pid == ctx.parent_sid)
            {
                return Err(Errno::Eperm);
            }
            (effective_pid, effective_pid, true)
        } else if has_setpgroup {
            let pgid = if requested_pgroup == 0 {
                effective_pid
            } else {
                requested_pgroup as u32
            };
            (ctx.parent_sid, pgid, false)
        } else {
            (ctx.parent_sid, ctx.parent_pgid, false)
        };
        let reset_ids = (flags & POSIX_SPAWN_RESETIDS) != 0;
        Ok(Self {
            flags,
            effective_pid,
            child_pgid,
            child_sid,
            detached_controlling_tty,
            in_place_setexec,
            start_suspended: (flags & POSIX_SPAWN_START_SUSPENDED) != 0,
            cloexec_default: (flags & POSIX_SPAWN_CLOEXEC_DEFAULT) != 0,
            child_euid: if reset_ids { ctx.ruid } else { ctx.euid },
            child_egid: if reset_ids { ctx.rgid } else { ctx.egid },
            reset_sigdefault_mask: ((flags & POSIX_SPAWN_SETSIGDEF) != 0).then_some(sigdefault),
            applied_sigmask: ((flags & POSIX_SPAWN_SETSIGMASK) != 0).then_some(sigmask),
        })
    }

    pub fn plan_fd_table(
        &self,
        open_fds: &[ParentOpenFd],
        explicit_fds: &[i32],
    ) -> BsdResult<ChildFdTablePlan> {
        plan_child_fd_table(open_fds, explicit_fds, self.flags)
    }
}

/// Computes deterministic FD inheritance for `posix_spawn`: when `POSIX_SPAWN_CLOEXEC_DEFAULT`
/// (`0x4000`) is set, closes every inherited FD not listed in `explicit_keep_or_target_fds`.
pub fn plan_child_fd_table(
    open_fds: &[ParentOpenFd],
    explicit_keep_or_target_fds: &[i32],
    flags: u16,
) -> BsdResult<ChildFdTablePlan> {
    if (flags & !POSIX_SPAWN_DARWIN25_KNOWN_FLAGS) != 0 {
        return Err(Errno::Einval);
    }
    let mut parent_map = BTreeMap::new();
    for entry in open_fds {
        if entry.fd < 0 {
            return Err(Errno::Ebadf);
        }
        parent_map.insert(entry.fd, entry.cloexec);
    }
    let mut explicit_set = BTreeSet::new();
    for &fd in explicit_keep_or_target_fds {
        if fd < 0 {
            return Err(Errno::Ebadf);
        }
        explicit_set.insert(fd);
    }
    let cloexec_default = (flags & POSIX_SPAWN_CLOEXEC_DEFAULT) != 0;
    let (mut surviving, mut closed_on_spawn) = (BTreeSet::new(), BTreeSet::new());
    for (&fd, &is_cloexec) in &parent_map {
        if explicit_set.contains(&fd) {
            surviving.insert(fd);
        } else if cloexec_default || is_cloexec {
            closed_on_spawn.insert(fd);
        } else {
            surviving.insert(fd);
        }
    }
    for &target_fd in &explicit_set {
        surviving.insert(target_fd);
    }
    Ok(ChildFdTablePlan {
        surviving_fds: surviving.into_iter().collect(),
        closed_on_spawn_fds: closed_on_spawn.into_iter().collect(),
        cloexec_default_applied: cloexec_default,
    })
}

/// Evaluates ordered `PosixSpawnFileAction` operations followed by `POSIX_SPAWN_CLOEXEC_DEFAULT`.
pub fn plan_child_fd_table_with_actions(
    open_fds: &[ParentOpenFd],
    actions: &[PosixSpawnFileAction],
    flags: u16,
) -> BsdResult<ChildFdTablePlan> {
    let (mut initial_parent_fds, mut live_fds) = (BTreeSet::new(), BTreeMap::new());
    for entry in open_fds {
        if entry.fd < 0 {
            return Err(Errno::Ebadf);
        }
        initial_parent_fds.insert(entry.fd);
        live_fds.insert(entry.fd, entry.cloexec);
    }
    let (mut explicit_keep, mut action_closed_parent) = (BTreeSet::new(), BTreeSet::new());
    for act in actions {
        match *act {
            PosixSpawnFileAction::Open { target_fd, .. } => {
                if target_fd < 0 {
                    return Err(Errno::Ebadf);
                }
                live_fds.insert(target_fd, false);
                explicit_keep.insert(target_fd);
                action_closed_parent.remove(&target_fd);
            }
            PosixSpawnFileAction::Close { fd } => {
                if fd < 0 || live_fds.remove(&fd).is_none() {
                    return Err(Errno::Ebadf);
                }
                explicit_keep.remove(&fd);
                if initial_parent_fds.contains(&fd) {
                    action_closed_parent.insert(fd);
                }
            }
            PosixSpawnFileAction::Dup2 { src_fd, new_fd } => {
                if src_fd < 0 || new_fd < 0 || !live_fds.contains_key(&src_fd) {
                    return Err(Errno::Ebadf);
                }
                live_fds.insert(new_fd, false);
                explicit_keep.insert(new_fd);
                action_closed_parent.remove(&new_fd);
            }
            PosixSpawnFileAction::FileportDup2 { new_fd, .. } => {
                if new_fd < 0 {
                    return Err(Errno::Ebadf);
                }
                live_fds.insert(new_fd, false);
                explicit_keep.insert(new_fd);
                action_closed_parent.remove(&new_fd);
            }
            PosixSpawnFileAction::Inherit { fd } => {
                if fd < 0 || !live_fds.contains_key(&fd) {
                    return Err(Errno::Ebadf);
                }
                live_fds.insert(fd, false);
                explicit_keep.insert(fd);
            }
            PosixSpawnFileAction::Chdir { .. } => {}
            PosixSpawnFileAction::Fchdir { fd } => {
                if fd < 0 || !live_fds.contains_key(&fd) {
                    return Err(Errno::Ebadf);
                }
            }
        }
    }
    let cur: Vec<ParentOpenFd> = live_fds
        .into_iter()
        .map(|(fd, c)| ParentOpenFd::new(fd, c))
        .collect();
    let keep: Vec<i32> = explicit_keep.into_iter().collect();
    let mut plan = plan_child_fd_table(&cur, &keep, flags)?;
    for fd in action_closed_parent {
        if !plan.surviving_fds.contains(&fd) && !plan.closed_on_spawn_fds.contains(&fd) {
            plan.closed_on_spawn_fds.push(fd);
        }
    }
    plan.closed_on_spawn_fds.sort_unstable();
    Ok(plan)
}
