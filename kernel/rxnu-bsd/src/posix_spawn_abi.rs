#![forbid(unsafe_code)]

//! Stage M29..M35 — XNU `_posix_spawn_args_desc` Binary Attribute, File Actions & Port Actions Decoder
//! (`xnu/bsd/sys/spawn_internal.h` & `xnu/bsd/kern/kern_exec.c`).

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::resolve_cwd_path;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_mach::vm::TaskVmSpace;
use rxnu_mach::{IpcPort, PortName};

pub const POSIX_SPAWN_RESETIDS: u16 = 0x0001;
pub const POSIX_SPAWN_SETPGROUP: u16 = 0x0002;
pub const POSIX_SPAWN_SETSIGDEF: u16 = 0x0004;
pub const POSIX_SPAWN_SETSIGMASK: u16 = 0x0008;
pub const POSIX_SPAWN_SETEXEC: u16 = 0x0040;
pub const POSIX_SPAWN_START_SUSPENDED: u16 = 0x0080;
pub const _POSIX_SPAWN_DISABLE_ASLR: u16 = 0x0100;
pub const _POSIX_SPAWN_NANO_ALLOCATOR: u16 = 0x0200;
pub const POSIX_SPAWN_SETSID: u16 = 0x0400;
pub const _POSIX_SPAWN_ALLOW_DATA_EXEC: u16 = 0x2000;
pub const POSIX_SPAWN_CLOEXEC_DEFAULT: u16 = 0x4000;

/// Darwin `psfa_t` file action opcodes (`xnu/bsd/sys/spawn_internal.h`).
pub const PSFA_OPEN: i32 = 0;
pub const PSFA_CLOSE: i32 = 1;
pub const PSFA_DUP2: i32 = 2;
pub const PSFA_INHERIT: i32 = 3;
pub const PSFA_FILEPORT_DUP2: i32 = 4;
pub const PSFA_CHDIR: i32 = 5;
pub const PSFA_FCHDIR: i32 = 6;

/// Darwin `pspa_t` Mach port action opcodes (`xnu/bsd/sys/spawn_internal.h`).
pub const PSPA_SPECIAL: u32 = 0;
pub const PSPA_EXCEPTION: u32 = 1;
pub const PSPA_AU_SESSION: u32 = 2;
pub const PSPA_IMP_WATCHPORTS: u32 = 3;
pub const PSPA_REGISTERED_PORTS: u32 = 4;

pub const PSFA_ACTION_RECORD_BYTES: usize = 1040;
pub const PSPA_ACTION_RECORD_BYTES: usize = 24;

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
    FileportDup2 {
        fileport: PortName,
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

#[derive(Debug, Clone)]
pub enum PosixSpawnPortAction {
    SpecialPort {
        which: i32,
        new_port: PortName,
    },
    ExceptionPorts {
        mask: u32,
        new_port: PortName,
        behavior: i32,
        flavor: i32,
    },
    RegisteredPort {
        new_port: PortName,
    },
}

#[derive(Debug, Clone, Default)]
pub struct DecodedPosixSpawnDesc {
    pub flags: u16,
    pub sigdefault: u32,
    pub sigmask: u32,
    pub pgroup: i32,
    pub file_actions: Vec<PosixSpawnFileAction>,
    pub port_actions: Vec<PosixSpawnPortAction>,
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

/// Decodes Darwin LP64 `struct _posix_spawn_args_desc` (48+ bytes: `attr`, `file_actions`, `port_actions`)
/// from `caller_vm` at `desc_uptr`.
pub fn decode_posix_spawn_args_desc(
    caller_vm: &mut TaskVmSpace,
    desc_uptr: u64,
) -> BsdResult<DecodedPosixSpawnDesc> {
    let mut out = DecodedPosixSpawnDesc::default();
    if desc_uptr < 0x1000 {
        return Ok(out);
    }
    let hdr = match caller_vm.read_user_bytes(desc_uptr, 48) {
        Ok(b) => b,
        Err(_) => match caller_vm.read_user_bytes(desc_uptr, 32) {
            Ok(b32) => b32,
            Err(_) => return Ok(out),
        },
    };
    let attr_sz = read_le_u64(&hdr, 0) as usize;
    let attr_ptr = read_le_u64(&hdr, 8);
    let fa_sz = read_le_u64(&hdr, 16) as usize;
    let fa_ptr = read_le_u64(&hdr, 24);
    let (pa_sz, pa_ptr) = if hdr.len() >= 48 {
        (read_le_u64(&hdr, 32) as usize, read_le_u64(&hdr, 40))
    } else {
        (0, 0)
    };

    if attr_ptr >= 0x1000 && attr_sz >= 16 {
        if let Ok(ab) = caller_vm.read_user_bytes(attr_ptr, attr_sz.min(256)) {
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
                let rec_stride = if (1040..=1056).contains(&stride) {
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
                            let raw_path = &rec[14..1038];
                            let nul = raw_path
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(raw_path.len());
                            let path = String::from(
                                core::str::from_utf8(&raw_path[..nul]).unwrap_or(""),
                            );
                            out.file_actions.push(PosixSpawnFileAction::Open {
                                target_fd: fd,
                                path,
                                oflag,
                                mode,
                            });
                        }
                        PSFA_CLOSE => out.file_actions.push(PosixSpawnFileAction::Close { fd }),
                        PSFA_DUP2 => {
                            let new_fd = read_le_i32(rec, 8);
                            out.file_actions
                                .push(PosixSpawnFileAction::Dup2 { src_fd: fd, new_fd });
                        }
                        PSFA_INHERIT => out.file_actions.push(PosixSpawnFileAction::Inherit { fd }),
                        PSFA_FILEPORT_DUP2 => {
                            let new_fd = read_le_i32(rec, 8);
                            out.file_actions.push(PosixSpawnFileAction::FileportDup2 {
                                fileport: PortName(fd as u32),
                                new_fd,
                            });
                        }
                        PSFA_CHDIR => {
                            let raw_path = &rec[8..1032];
                            let nul = raw_path
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(raw_path.len());
                            let path = String::from(
                                core::str::from_utf8(&raw_path[..nul]).unwrap_or(""),
                            );
                            out.file_actions.push(PosixSpawnFileAction::Chdir { path });
                        }
                        PSFA_FCHDIR => out.file_actions.push(PosixSpawnFileAction::Fchdir { fd }),
                        _ => {}
                    }
                }
            }
        }
    }

    if pa_ptr >= 0x1000 && pa_sz >= 8 {
        let cap = pa_sz.min(8 + 32 * 32);
        if let Ok(pb) = caller_vm.read_user_bytes(pa_ptr, cap) {
            let p_count = (read_le_i32(&pb, 4).max(0) as usize).min(32);
            if p_count > 0 && pb.len() >= 8 + p_count * PSPA_ACTION_RECORD_BYTES {
                let stride = (pb.len() - 8) / p_count;
                let rec_stride = if (24..=32).contains(&stride) {
                    stride
                } else {
                    PSPA_ACTION_RECORD_BYTES
                };
                for idx in 0..p_count {
                    let base = 8 + idx * rec_stride;
                    if base + PSPA_ACTION_RECORD_BYTES > pb.len() {
                        break;
                    }
                    let rec = &pb[base..base + PSPA_ACTION_RECORD_BYTES];
                    let ptype = read_le_u32(rec, 0);
                    let mask = read_le_u32(rec, 4);
                    let new_port = PortName(read_le_u32(rec, 8));
                    let behavior = read_le_i32(rec, 12);
                    let flavor = read_le_i32(rec, 16);
                    let which = read_le_i32(rec, 20);
                    match ptype {
                        PSPA_SPECIAL => out
                            .port_actions
                            .push(PosixSpawnPortAction::SpecialPort { which, new_port }),
                        PSPA_EXCEPTION => out.port_actions.push(
                            PosixSpawnPortAction::ExceptionPorts {
                                mask,
                                new_port,
                                behavior,
                                flavor,
                            },
                        ),
                        PSPA_REGISTERED_PORTS => out
                            .port_actions
                            .push(PosixSpawnPortAction::RegisteredPort { new_port }),
                        _ => {}
                    }
                }
            }
        }
    }

    Ok(out)
}

/// Applies decoded `posix_spawnattr`, `file_actions`, and `port_actions` onto `child`
/// (`xnu/bsd/kern/kern_exec.c` `exec_handle_spawnattr_policy` + `exec_handle_port_actions`).

#[path = "posix_spawn_apply_p65.rs"]
mod posix_spawn_apply_p65;
pub use self::posix_spawn_apply_p65::{apply_posix_spawn_desc_to_child};
