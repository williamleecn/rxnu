//! Darwin `#494 persona` Identity Container Record & Syscall Handler.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use super::CoalitionPersonaSubsystem;
use crate::coalition_persona_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

#[derive(Debug, Clone)]
pub struct PersonaRecord {
    pub persona_id: u32,
    pub persona_type: i32,
    pub persona_gid: u32,
    pub persona_uid: u32,
    pub ngroups: u32,
    pub groups: [u32; 16],
    pub gmuid: u32,
    pub name: String,
    pub path: String,
}

impl PersonaRecord {
    pub(super) fn system_default() -> Self {
        Self {
            persona_id: PERSONA_SYSTEM_ID,
            persona_type: PERSONA_SYSTEM,
            persona_gid: 0,
            persona_uid: 0,
            ngroups: 1,
            groups: [0; 16],
            gmuid: 0,
            name: String::from("com.apple.system"),
            path: String::from("/var/root"),
        }
    }

    fn encode(&self, req_version: u32) -> Vec<u8> {
        let ver = if req_version == PERSONA_INFO_V1 {
            PERSONA_INFO_V1
        } else {
            PERSONA_INFO_V2
        };
        let total = if ver == PERSONA_INFO_V1 {
            KPERSONA_INFO_V1_SIZE
        } else {
            KPERSONA_INFO_V2_SIZE
        };
        let mut out = vec![0u8; total];
        out[0..4].copy_from_slice(&ver.to_le_bytes());
        out[4..8].copy_from_slice(&self.persona_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.persona_type.to_le_bytes());
        out[12..16].copy_from_slice(&self.persona_gid.to_le_bytes());
        let ng = self.ngroups.min(16);
        out[16..20].copy_from_slice(&ng.to_le_bytes());
        for i in 0..(ng as usize) {
            out[20 + i * 4..24 + i * 4].copy_from_slice(&self.groups[i].to_le_bytes());
        }
        out[84..88].copy_from_slice(&self.gmuid.to_le_bytes());
        let nb = self.name.as_bytes();
        let copy_n = nb.len().min(255);
        out[88..88 + copy_n].copy_from_slice(&nb[..copy_n]);
        if ver == PERSONA_INFO_V2 {
            out[344..348].copy_from_slice(&self.persona_uid.to_le_bytes());
        }
        out
    }
}

impl CoalitionPersonaSubsystem {
    /// `#494 persona(operation, flags, info, id, idlen, path)`
    pub fn handle_persona(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        self.persona_lookups.fetch_add(1, Ordering::Relaxed);
        let op = frame.arg0_rdi as u32;
        let info_va = frame.arg2_rdx;
        let id_va = frame.arg3_r10;
        let idlen_va = frame.arg4_r8;
        let path_va = frame.arg5_r9;
        let euid = proc.euid.load(Ordering::Acquire);

        let cur_persona_id = self
            .pid_persona_shard(proc.pid)
            .read()
            .get(&proc.pid)
            .copied()
            .unwrap_or(if euid == 0 { PERSONA_SYSTEM_ID } else { euid });

        let read_req_ver = || -> u32 {
            if info_va >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .read_user_bytes(info_va, 4)
                    .ok()
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .unwrap_or(PERSONA_INFO_V2)
            } else {
                PERSONA_INFO_V2
            }
        };

        match op {
            PERSONA_OP_ALLOC | PERSONA_OP_PALLOC => {
                if euid != 0 {
                    return Err(Errno::Eperm);
                }
                let new_id = self.next_persona_id.fetch_add(1, Ordering::Relaxed);
                let mut rec = PersonaRecord {
                    persona_id: new_id,
                    persona_type: PERSONA_MANAGED,
                    persona_gid: 20,
                    persona_uid: new_id,
                    ngroups: 1,
                    groups: [0; 16],
                    gmuid: new_id,
                    name: format!("persona.{}", new_id),
                    path: String::from("/var/empty"),
                };
                if info_va >= 0x1000 {
                    let req_ver = read_req_ver();
                    let rlen = if req_ver == PERSONA_INFO_V1 {
                        KPERSONA_INFO_V1_SIZE
                    } else {
                        KPERSONA_INFO_V2_SIZE
                    };
                    if let Ok(raw) = proc.task.vm.lock().read_user_bytes(info_va, rlen) {
                        let ptype = i32::from_le_bytes(raw[8..12].try_into().unwrap());
                        if ptype > 0 {
                            rec.persona_type = ptype;
                        }
                        rec.persona_gid = u32::from_le_bytes(raw[12..16].try_into().unwrap());
                        let end_nul = raw[88..344]
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(255);
                        if end_nul > 0 {
                            if let Ok(s) = core::str::from_utf8(&raw[88..88 + end_nul]) {
                                rec.name = String::from(s);
                            }
                        }
                        if rlen >= KPERSONA_INFO_V2_SIZE {
                            let puid = u32::from_le_bytes(raw[344..348].try_into().unwrap());
                            if puid != 0 {
                                rec.persona_uid = puid;
                            }
                        }
                    }
                }
                if op == PERSONA_OP_PALLOC && path_va >= 0x1000 {
                    if let Ok(pstr) = proc.task.vm.lock().read_user_cstring(path_va, 256) {
                        rec.path = pstr;
                    }
                }
                self.persona_shard(new_id).write().insert(new_id, rec);
                if id_va >= 0x1000 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(id_va, &new_id.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                self.personas_allocated.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            PERSONA_OP_DEALLOC => {
                if euid != 0 {
                    return Err(Errno::Eperm);
                }
                let target_id = if id_va >= 0x1000 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(id_va, 4)
                        .map_err(Errno::from_kern_return)?;
                    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                } else {
                    id_va as u32
                };
                if target_id == PERSONA_SYSTEM_ID {
                    return Err(Errno::Eperm);
                }
                if self.persona_shard(target_id).write().remove(&target_id).is_none() {
                    return Err(Errno::Esrch);
                }
                self.personas_deallocated.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            PERSONA_OP_GET => {
                if id_va >= 0x1000 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(id_va, &cur_persona_id.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                if info_va >= 0x1000 {
                    let ver = read_req_ver();
                    let rec = self
                        .persona_shard(cur_persona_id)
                        .read()
                        .get(&cur_persona_id)
                        .cloned()
                        .unwrap_or_else(PersonaRecord::system_default);
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(info_va, &rec.encode(ver))
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            PERSONA_OP_INFO | PERSONA_OP_PIDINFO => {
                let mut target_id = if id_va >= 0x1000 {
                    proc.task
                        .vm
                        .lock()
                        .read_user_bytes(id_va, 4)
                        .ok()
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                        .unwrap_or(0)
                } else {
                    id_va as u32
                };
                if op == PERSONA_OP_PIDINFO {
                    target_id = self
                        .pid_persona_shard(target_id)
                        .read()
                        .get(&target_id)
                        .copied()
                        .unwrap_or(PERSONA_SYSTEM_ID);
                } else if target_id == 0 {
                    target_id = cur_persona_id;
                }
                let rec = self
                    .persona_shard(target_id)
                    .read()
                    .get(&target_id)
                    .cloned()
                    .ok_or(Errno::Esrch)?;
                if id_va >= 0x1000 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(id_va, &rec.persona_id.to_le_bytes());
                }
                if info_va >= 0x1000 {
                    let ver = read_req_ver();
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(info_va, &rec.encode(ver))
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            PERSONA_OP_FIND | PERSONA_OP_FIND_BY_TYPE => {
                let mut want_type = 0i32;
                let mut want_name = String::new();
                if info_va >= 0x1000 {
                    if let Ok(raw) = proc.task.vm.lock().read_user_bytes(info_va, KPERSONA_INFO_V1_SIZE) {
                        want_type = i32::from_le_bytes(raw[8..12].try_into().unwrap());
                        let end_nul = raw[88..344].iter().position(|&c| c == 0).unwrap_or(0);
                        if end_nul > 0 {
                            if let Ok(s) = core::str::from_utf8(&raw[88..88 + end_nul]) {
                                want_name = String::from(s);
                            }
                        }
                    }
                }
                let mut matches_ids: Vec<u32> = Vec::new();
                for shard in &self.personas {
                    for p in shard.0.read().values() {
                        if (want_type <= 0 || p.persona_type == want_type)
                            && (want_name.is_empty() || p.name == want_name)
                        {
                            matches_ids.push(p.persona_id);
                        }
                    }
                }
                matches_ids.sort_unstable();

                let cap = if idlen_va >= 0x1000 {
                    proc.task
                        .vm
                        .lock()
                        .read_user_bytes(idlen_va, 8)
                        .ok()
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap()) as usize)
                        .unwrap_or(0)
                } else {
                    0
                };
                if id_va >= 0x1000 && cap > 0 {
                    for (i, &pid_val) in matches_ids.iter().take(cap).enumerate() {
                        let _ = proc
                            .task
                            .vm
                            .lock()
                            .write_user_bytes(id_va + (i as u64) * 4, &pid_val.to_le_bytes());
                    }
                }
                if idlen_va >= 0x1000 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(idlen_va, &(matches_ids.len() as u64).to_le_bytes());
                }
                Ok(matches_ids.len() as i64)
            }
            PERSONA_OP_GETPATH => {
                let target_id = if id_va >= 0x1000 {
                    proc.task
                        .vm
                        .lock()
                        .read_user_bytes(id_va, 4)
                        .ok()
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                        .unwrap_or(cur_persona_id)
                } else {
                    cur_persona_id
                };
                let rec = self
                    .persona_shard(target_id)
                    .read()
                    .get(&target_id)
                    .cloned()
                    .ok_or(Errno::Esrch)?;
                if path_va >= 0x1000 {
                    let mut pb = rec.path.into_bytes();
                    pb.push(0);
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(path_va, &pb)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }
}
