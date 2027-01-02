#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — posix_spawn descriptor apply helpers.

use super::*;

pub fn apply_posix_spawn_desc_to_child(
    parent: &BsdProcess,
    child: &BsdProcess,
    desc: &DecodedPosixSpawnDesc,
) -> BsdResult<()> {
    // Inherit parent task special/exception/registered Mach ports first, then apply explicit overrides!
    if !core::ptr::eq(parent, child) {
        child.task.inherit_ports_from(&parent.task);
    }
    let mut reg_override: Vec<Option<Arc<IpcPort>>> = Vec::new();
    let mut has_reg_override = false;
    for pact in &desc.port_actions {
        match *pact {
            PosixSpawnPortAction::SpecialPort { which, new_port } => {
                let p_opt: Option<Arc<IpcPort>> = if new_port.raw() == 0 {
                    None
                } else {
                    parent.task.ipc.lock().lookup_receive_or_send(new_port).ok()
                };
                child.task.set_special_port(which, p_opt);
            }
            PosixSpawnPortAction::ExceptionPorts {
                mask,
                new_port,
                behavior,
                flavor,
            } => {
                let p_opt = if new_port.raw() == 0 {
                    None
                } else {
                    parent.task.ipc.lock().lookup_receive_or_send(new_port).ok()
                };
                child.task.set_exception_port(mask, p_opt, behavior, flavor);
            }
            PosixSpawnPortAction::RegisteredPort { new_port } => {
                has_reg_override = true;
                let p_opt = if new_port.raw() == 0 {
                    None
                } else {
                    parent.task.ipc.lock().lookup_receive_or_send(new_port).ok()
                };
                reg_override.push(p_opt);
            }
        }
    }
    if has_reg_override {
        child.task.set_registered_ports(reg_override);
    }

    if (desc.flags & POSIX_SPAWN_RESETIDS) != 0 {
        child.euid.store(parent.uid, Ordering::Release);
        let rgid = parent.gid.load(Ordering::Acquire);
        child.egid.store(rgid, Ordering::Release);
    }
    if (desc.flags & POSIX_SPAWN_SETSID) != 0 {
        child.sid.store(child.pid, Ordering::Release);
        child.pgid.store(child.pid, Ordering::Release);
    } else if (desc.flags & POSIX_SPAWN_SETPGROUP) != 0 {
        let new_pg = if desc.pgroup == 0 {
            child.pid
        } else {
            desc.pgroup as u32
        };
        child.pgid.store(new_pg, Ordering::Release);
    }
    child.signals.lock().reset_for_exec();
    if (desc.flags & POSIX_SPAWN_SETSIGDEF) != 0 {
        let mut sigs = child.signals.lock();
        for sig in 1..=31u32 {
            if (desc.sigdefault & crate::signal::sig_bit(sig)) != 0 {
                let _ = sigs.set_action(sig, crate::signal::SigActionEntry::default());
            }
        }
    }
    if (desc.flags & POSIX_SPAWN_SETSIGMASK) != 0 {
        child.signals.lock().set_blocked_mask(desc.sigmask);
    }
    if (desc.flags & crate::macos_cli_clang_git_consts::POSIX_SPAWN_START_SUSPENDED) != 0 {
        child.task.set_suspended(true);
    }

    let mut inherited_keep = BTreeSet::new();
    for act in &desc.file_actions {
        match act {
            PosixSpawnFileAction::Open {
                target_fd,
                path,
                oflag,
                ..
            } => {
                let cwd = child.cwd.read().clone();
                let abs = resolve_cwd_path(&cwd, path)?;
                let opened = child.fds.lock().open(&abs, *oflag)?;
                if opened != *target_fd {
                    child.fds.lock().force_spawn_dup2(opened, *target_fd)?;
                    child.fds.lock().force_spawn_close(opened);
                }
                child.fds.lock().unguard_inherited_spawn_fd(*target_fd);
                inherited_keep.insert(*target_fd);
            }
            PosixSpawnFileAction::Close { fd } => {
                child.fds.lock().force_spawn_close(*fd);
                inherited_keep.remove(fd);
            }
            PosixSpawnFileAction::Dup2 { src_fd, new_fd } => {
                child.fds.lock().force_spawn_dup2(*src_fd, *new_fd)?;
                child.fds.lock().unguard_inherited_spawn_fd(*new_fd);
                inherited_keep.insert(*new_fd);
            }
            PosixSpawnFileAction::FileportDup2 { fileport, new_fd } => {
                let port = parent
                    .task
                    .ipc
                    .lock()
                    .lookup_receive_or_send(*fileport)
                    .map_err(|_| Errno::Ebadf)?;
                let rxnu_mach::KernelObject::IoService(ref kobj) = *port.kobject() else {
                    return Err(Errno::Einval);
                };
                let fp = kobj
                    .as_any()
                    .downcast_ref::<crate::syscall::FileportKObject>()
                    .ok_or(Errno::Einval)?;
                child
                    .fds
                    .lock()
                    .install_inherited_fd(*new_fd, fp.desc.clone())?;
                let _ = child.fds.lock().set_cloexec_flags(*new_fd, 0);
                inherited_keep.insert(*new_fd);
            }
            PosixSpawnFileAction::Inherit { fd } => {
                child.fds.lock().unguard_inherited_spawn_fd(*fd);
                inherited_keep.insert(*fd);
            }
            PosixSpawnFileAction::Chdir { path } => {
                let cur = child.cwd.read().clone();
                let abs = resolve_cwd_path(&cur, path)?;
                let st = child.vfs.stat_path_ex(&abs, true)?;
                if (st.mode & 0o170000) != 0o040000 {
                    return Err(Errno::Enotdir);
                }
                *child.cwd.lock() = abs;
            }
            PosixSpawnFileAction::Fchdir { fd } => {
                let p = child.fds.lock().get_fd_path(*fd)?;
                *child.cwd.lock() = p;
            }
        }
    }

    if (desc.flags & POSIX_SPAWN_CLOEXEC_DEFAULT) != 0 {
        child.fds.lock().close_unlisted_fds(&inherited_keep);
    } else {
        child.fds.lock().close_cloexec_or_guarded_not_in(&inherited_keep);
    }
    Ok(())
}

/// Applies an extended Darwin 25 `DecodedPosixSpawnDescExt`, validating `pcontrol` (`0..=3`
/// or `EINVAL`) and recording `pcontrol`, `panic_flags`, and `sched_policy`/`sched_priority`
/// into the 16-shard per-PID spawn policy table.
pub fn apply_posix_spawn_desc_ext_to_child(
    parent: &BsdProcess,
    child: &BsdProcess,
    ext: &DecodedPosixSpawnDescExt,
) -> BsdResult<()> {
    let pcontrol = validate_spawn_pcontrol(ext.pcontrol)?;
    apply_posix_spawn_desc_to_child(parent, child, &ext.base)?;
    record_spawn_policy_for_pid(
        child.pid,
        SpawnPolicyRecord {
            pcontrol,
            panic_flags: ext.panic_flags,
            sched_policy: ext.sched_policy,
            sched_priority: ext.sched_priority,
        },
    )
}
