//! Stage M29 (`v4.3.0`) — XNU `_posix_spawn_args_desc` Binary Attribute & File Actions Decoder
//! (`xnu/bsd/sys/spawn_internal.h` & `xnu/bsd/kern/kern_exec.c`).

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::resolve_cwd_path;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_mach::vm::TaskVmSpace;

pub const POSIX_SPAWN_RESETIDS: u16 = 0x0001;
pub const POSIX_SPAWN_SETPGROUP: u16 = 0x0002;
pub const POSIX_SPAWN_SETSIGDEF: u16 = 0x0004;
pub const POSIX_SPAWN_SETSIGMASK: u16 = 0x0008;
pub const POSIX_SPAWN_SETEXEC: u16 = 0x0040;
pub const POSIX_SPAWN_START_SUSPENDED: u16 = 0x0080;
pub const POSIX_SPAWN_CLOEXEC_DEFAULT: u16 = 0x4000;

/// Darwin `psfa_t` file action opcodes (`xnu/bsd/sys/spawn_internal.h`).
pub const PSFA_OPEN: i32 = 0;
pub const PSFA_CLOSE: i32 = 1;
pub const PSFA_DUP2: i32 = 2;
pub const PSFA_INHERIT: i32 = 3;
pub const PSFA_FILEPORT_DUP2: i32 = 4;
pub const PSFA_CHDIR: i32 = 5;
pub const PSFA_FCHDIR: i32 = 6;

/// Size of Darwin LP64 `struct _psfa_action` (`4 + 4 + (4 + 4 + 1024) = 1040` bytes, 8-byte aligned in some SDKs -> check dynamic stride).
pub const PSFA_ACTION_RECORD_BYTES: usize = 1040;

#[derive(Debug, Clone)]
pub enum PosixSpawnFileAction {
    Open {
        target_fd: i32,
        path: String,
        oflag: i32,
        mode: u16,
    },
    Close {
        fd: i32,
    },
    Dup2 {
        src_fd: i32,
        new_fd: i32,
    },
    Inherit {
        fd: i32,
    },
    Chdir {
        path: String,
    },
    Fchdir {
        fd: i32,
    },
}

#[derive(Debug, Clone, Default)]
pub struct DecodedPosixSpawnDesc {
    pub flags: u16,
    pub sigdefault: u32,
    pub sigmask: u32,
    pub pgroup: i32,
    pub file_actions: Vec<PosixSpawnFileAction>,
}

fn read_le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn read_le_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn read_le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Decodes Darwin LP64 `struct _posix_spawn_args_desc` from `caller_vm` at `desc_uptr`.
pub fn decode_posix_spawn_args_desc(
    caller_vm: &mut TaskVmSpace,
    desc_uptr: u64,
) -> BsdResult<DecodedPosixSpawnDesc> {
    let mut out = DecodedPosixSpawnDesc::default();
    if desc_uptr < 0x1000 {
        return Ok(out);
    }
    let Ok(hdr) = caller_vm.read_user_bytes(desc_uptr, 32) else {
        return Ok(out);
    };
    let attr_sz = read_le_u64(&hdr, 0) as usize;
    let attr_ptr = read_le_u64(&hdr, 8);
    let fa_sz = read_le_u64(&hdr, 16) as usize;
    let fa_ptr = read_le_u64(&hdr, 24);

    if attr_ptr >= 0x1000 && attr_sz >= 16 {
        if let Ok(ab) = caller_vm.read_user_bytes(attr_ptr, attr_sz.min(128)) {
            out.flags = read_le_u16(&ab, 0);
            out.sigdefault = read_le_u32(&ab, 4);
            out.sigmask = read_le_u32(&ab, 8);
            out.pgroup = read_le_i32(&ab, 12);
        }
    }

    if fa_ptr >= 0x1000 && fa_sz >= 8 {
        let cap = fa_sz.min(8 + 32 * 1048);
        if let Ok(fb) = caller_vm.read_user_bytes(fa_ptr, cap) {
            let act_count = (read_le_i32(&fb, 4).max(0) as usize).min(32);
            if act_count > 0 && fb.len() >= 8 + act_count * PSFA_ACTION_RECORD_BYTES {
                let stride = (fb.len() - 8) / act_count;
                let rec_stride = if stride >= 1040 && stride <= 1056 {
                    stride
                } else {
                    PSFA_ACTION_RECORD_BYTES
                };
                for idx in 0..act_count {
                    let base = 8 + idx * rec_stride;
                    if base + PSFA_ACTION_RECORD_BYTES > fb.len() {
                        break;
                    }
                    let rec = &fb[base..base + PSFA_ACTION_RECORD_BYTES];
                    let act_type = read_le_i32(rec, 0);
                    let fd = read_le_i32(rec, 4);
                    match act_type {
                        PSFA_OPEN => {
                            let oflag = read_le_i32(rec, 8);
                            let mode = read_le_u16(rec, 12);
                            let raw_path = &rec[16..1040];
                            let nul = raw_path.iter().position(|&c| c == 0).unwrap_or(raw_path.len());
                            let path = String::from(core::str::from_utf8(&raw_path[..nul]).unwrap_or(""));
                            out.file_actions.push(PosixSpawnFileAction::Open {
                                target_fd: fd,
                                path,
                                oflag,
                                mode,
                            });
                        }
                        PSFA_CLOSE => {
                            out.file_actions.push(PosixSpawnFileAction::Close { fd });
                        }
                        PSFA_DUP2 => {
                            let new_fd = read_le_i32(rec, 8);
                            out.file_actions
                                .push(PosixSpawnFileAction::Dup2 { src_fd: fd, new_fd });
                        }
                        PSFA_INHERIT => {
                            out.file_actions.push(PosixSpawnFileAction::Inherit { fd });
                        }
                        PSFA_CHDIR => {
                            let raw_path = &rec[16..1040];
                            let nul = raw_path.iter().position(|&c| c == 0).unwrap_or(raw_path.len());
                            let path = String::from(core::str::from_utf8(&raw_path[..nul]).unwrap_or(""));
                            out.file_actions.push(PosixSpawnFileAction::Chdir { path });
                        }
                        PSFA_FCHDIR => {
                            out.file_actions.push(PosixSpawnFileAction::Fchdir { fd });
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Applies decoded `posix_spawnattr` & `file_actions` onto `child` (`xnu/bsd/kern/kern_exec.c` `exec_handle_spawnattr_policy`).
pub fn apply_posix_spawn_desc_to_child(
    parent: &BsdProcess,
    child: &BsdProcess,
    desc: &DecodedPosixSpawnDesc,
) -> BsdResult<()> {
    if (desc.flags & POSIX_SPAWN_RESETIDS) != 0 {
        child.euid.store(parent.uid, Ordering::Release);
        let rgid = parent.gid.load(Ordering::Acquire);
        child.egid.store(rgid, Ordering::Release);
    }
    if (desc.flags & POSIX_SPAWN_SETPGROUP) != 0 {
        let new_pg = if desc.pgroup == 0 {
            child.pid
        } else {
            desc.pgroup as u32
        };
        child.pgid.store(new_pg, Ordering::Release);
    }
    if (desc.flags & POSIX_SPAWN_SETSIGMASK) != 0 {
        child.signals.lock().blocked_mask = desc.sigmask;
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
                let cwd = child.cwd.lock().clone();
                let abs = resolve_cwd_path(&cwd, path)?;
                let opened = child.fds.lock().open(&abs, *oflag)?;
                if opened != *target_fd {
                    child.fds.lock().dup2(opened, *target_fd)?;
                    let _ = child.fds.lock().close(opened);
                }
                inherited_keep.insert(*target_fd);
            }
            PosixSpawnFileAction::Close { fd } => {
                let _ = child.fds.lock().close(*fd);
                inherited_keep.remove(fd);
            }
            PosixSpawnFileAction::Dup2 { src_fd, new_fd } => {
                child.fds.lock().dup2(*src_fd, *new_fd)?;
                inherited_keep.insert(*new_fd);
            }
            PosixSpawnFileAction::Inherit { fd } => {
                inherited_keep.insert(*fd);
            }
            PosixSpawnFileAction::Chdir { path } => {
                let cur = child.cwd.lock().clone();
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
    }
    Ok(())
}
