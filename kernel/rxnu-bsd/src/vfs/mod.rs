//! Modular capability-safe VFS (`RamFs` + `UnifiedBufferCache` + Streaming `rxnu-apfs` Overlay +
//! POSIX Symbolic Links (`<= 16` hops) + `FilePageSource` + `KqueueInstance` + `PipeBuffer` + `PtyPair`)
//! and per-process `FdTable`.

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{PipeBuffer, PtyPair, TIOCGWINSZ};
use crate::kqueue::KqueueInstance;
use crate::shared_region::SharedRegionState;
use crate::signal::SignalTable;
use crate::ubc::UnifiedBufferCache;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use drv_hid_input::HidEventQueue;
use rxnu_apfs::{ApfsCatalogEntry, ApfsStreamingVolume, ApfsVolume};
use rxnu_fat32::Fat32Volume;
use rxnu_hal::kprint;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::{
    alloc_file_page_cache_id, invalidate_global_page_cache_file, FilePageSource, TaskVmSpace,
};
use rxnu_mach::KernReturn;
use rxnu_net::NetStack;

mod apfs_mount;
mod fat32_mount;
pub mod consts;
mod fd_table;
mod types;

pub use consts::*;
pub use fd_table::*;
pub use types::*;
use types::fnv1a_ino;

pub struct RamFs {
    files: IrqSpinLock<BTreeMap<String, VfsEntry>>,
    console_capture: IrqSpinLock<Vec<u8>>,
    echo_to_serial: bool,
    interactive_serial_in: AtomicBool,
    rng_state: AtomicU64,
    pub ubc: UnifiedBufferCache,
    pub shared_region_state: IrqSpinLock<SharedRegionState>,
    pub shared_region_vm: IrqSpinLock<TaskVmSpace>,
    pub default_pty: Arc<PtyPair>,
    pub default_hid: Arc<HidEventQueue>,
    pub net_stack: Arc<NetStack>,
    next_proc_slot: AtomicU64,
    next_spawn_pid: AtomicU32,
    exited_children: IrqSpinLock<BTreeMap<u32, i32>>,
    proc_signals: IrqSpinLock<BTreeMap<u32, RegisteredProcMeta>>,
    fat32_mounts: IrqSpinLock<Vec<(String, Arc<Fat32Volume>)>>,
}

impl RamFs {
    pub fn new(echo_to_serial: bool) -> Arc<Self> {
        let pty = PtyPair::new();
        let hid = HidEventQueue::new();
        let net_stack = Arc::new(NetStack::new(
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            [10, 0, 2, 15],
        ));
        let mut init = BTreeMap::new();
        init.insert(String::from("/"), VfsEntry::Directory(String::from("/")));
        init.insert(
            String::from("/dev"),
            VfsEntry::Directory(String::from("/dev")),
        );
        init.insert(
            String::from("/tmp"),
            VfsEntry::Directory(String::from("/tmp")),
        );
        init.insert(String::from("/dev/console"), VfsEntry::CharConsole);
        init.insert(String::from("/dev/tty"), VfsEntry::CharConsole);
        init.insert(String::from("/dev/null"), VfsEntry::CharNull);
        init.insert(String::from("/dev/zero"), VfsEntry::CharZero);
        init.insert(String::from("/dev/urandom"), VfsEntry::CharRandom);
        init.insert(String::from("/dev/random"), VfsEntry::CharRandom);
        init.insert(String::from("/dev/ptmx"), VfsEntry::PtyMaster(Arc::clone(&pty)));
        init.insert(
            String::from("/dev/ttys000"),
            VfsEntry::PtySlave(Arc::clone(&pty)),
        );
        init.insert(
            String::from("/dev/hid0"),
            VfsEntry::HidDevice(Arc::clone(&hid)),
        );
        Arc::new(Self {
            files: IrqSpinLock::new(init),
            console_capture: IrqSpinLock::new(Vec::new()),
            echo_to_serial,
            interactive_serial_in: AtomicBool::new(false),
            rng_state: AtomicU64::new(0x6A09_E667_F3BC_C908),
            ubc: UnifiedBufferCache::new(),
            shared_region_state: IrqSpinLock::new(SharedRegionState::default()),
            shared_region_vm: IrqSpinLock::new(TaskVmSpace::with_slot(false, 60)),
            default_pty: pty,
            default_hid: hid,
            net_stack,
            next_proc_slot: AtomicU64::new(0),
            next_spawn_pid: AtomicU32::new(2),
            exited_children: IrqSpinLock::new(BTreeMap::new()),
            proc_signals: IrqSpinLock::new(BTreeMap::new()),
            fat32_mounts: IrqSpinLock::new(Vec::new()),
        })
    }

    pub fn fill_random_bytes(&self, dst: &mut [u8]) {
        let mut pos = 0usize;
        while pos < dst.len() {
            let prev = self
                .rng_state
                .fetch_add(monotonic_ns() ^ 0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
            let mut z = prev.wrapping_add(0x9E37_79B9_7F4A_7C15);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let take = (dst.len() - pos).min(8);
            dst[pos..pos + take].copy_from_slice(&bytes[..take]);
            pos += take;
        }
    }

    pub fn alloc_proc_slot(&self) -> u64 {
        self.next_proc_slot.fetch_add(1, Ordering::Relaxed)
    }

    pub fn alloc_child_pid(&self) -> u32 {
        self.next_spawn_pid.fetch_add(1, Ordering::Relaxed)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_process_meta(
        &self,
        pid: u32,
        ppid: u32,
        uid: Arc<AtomicU32>,
        gid: Arc<AtomicU32>,
        pgid: Arc<AtomicU32>,
        comm: Arc<IrqSpinLock<String>>,
        exec_path: Arc<IrqSpinLock<String>>,
        argv: Arc<IrqSpinLock<Vec<String>>>,
        sigs: &Arc<IrqSpinLock<SignalTable>>,
    ) {
        let (start_sec, start_usec) = rxnu_hal::time::wall_clock_unix_us();
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        g.insert(
            pid,
            RegisteredProcMeta {
                ppid,
                pgid,
                uid,
                gid,
                comm,
                exec_path,
                argv,
                start_sec,
                start_usec,
                sigs: Arc::downgrade(sigs),
            },
        );
    }

    pub fn format_proc_table(&self) -> Vec<u8> {
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        let mut out = String::from("PID\tPGID\tUID\tCMD\n");
        for (&pid, m) in g.iter() {
            let pgid = m.pgid.load(Ordering::Acquire);
            let uid = m.uid.load(Ordering::Acquire);
            let name = m.comm.lock().clone();
            out.push_str(&format!("{}\t{}\t{}\t{}\n", pid, pgid, uid, name));
        }
        out.into_bytes()
    }

    /// Encodes standard Darwin `x86_64` **648-byte (`0x288`) `struct kinfo_proc`** entries for `/bin/ps`
    /// (`sysctl [CTL_KERN=1, KERN_PROC=14, what, flag]`).
    pub fn encode_darwin_kinfo_procs(&self, what: i32, flag: i32) -> Vec<u8> {
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        let fg_pgid = self.default_pty.foreground_pgid() as i32;
        let mut out = Vec::with_capacity(g.len() * 648);

        for (&pid, m) in g.iter() {
            let uid = m.uid.load(Ordering::Acquire);
            let gid = m.gid.load(Ordering::Acquire);
            let pgid = m.pgid.load(Ordering::Acquire);
            let keep = match what {
                1 => pid == (flag as u32),        // KERN_PROC_PID
                2 => pgid == (flag as u32),       // KERN_PROC_PGRP
                5 | 6 => uid == (flag as u32),    // KERN_PROC_UID / RUID
                _ => true,                        // KERN_PROC_ALL (0) / KERN_PROC_TTY (4)
            };
            if !keep {
                continue;
            }
            let mut kp = [0u8; 648];
            // +0x000: kp_proc.p_un.__p_starttime (timeval: i64 tv_sec, i32 tv_usec)
            kp[0..8].copy_from_slice(&m.start_sec.to_le_bytes());
            kp[8..12].copy_from_slice(&m.start_usec.to_le_bytes());
            // +0x020: kp_proc.p_flag = P_LP64 (0x4) | P_CONTROLT (0x2)
            kp[0x20..0x24].copy_from_slice(&0x0000_0006u32.to_le_bytes());
            // +0x024: kp_proc.p_stat = SRUN (2)
            kp[0x24] = 2;
            // +0x028: kp_proc.p_pid
            kp[0x28..0x2c].copy_from_slice(&(pid as i32).to_le_bytes());
            // +0x0f3: kp_proc.p_comm (MAXCOMLEN+1 = 17 bytes, basename)
            let raw_comm = m.comm.lock().clone();
            let short = raw_comm.rsplit('/').next().unwrap_or(&raw_comm);
            let cb = short.as_bytes();
            let clen = cb.len().min(16);
            kp[0xf3..0xf3 + clen].copy_from_slice(&cb[..clen]);
            // +0x188: kp_eproc.e_pcred.p_ruid / p_svuid / p_rgid / p_svgid
            kp[0x188..0x18c].copy_from_slice(&uid.to_le_bytes());
            kp[0x18c..0x190].copy_from_slice(&uid.to_le_bytes());
            // +0x190: kp_eproc.e_ucred.cr_uid, +0x194: cr_ngroups = 1, +0x198: cr_groups[0] = gid
            kp[0x190..0x194].copy_from_slice(&uid.to_le_bytes());
            kp[0x194..0x196].copy_from_slice(&1i16.to_le_bytes());
            kp[0x198..0x19c].copy_from_slice(&gid.to_le_bytes());
            // +0x230: e_ppid, +0x234: e_pgid, +0x238: e_jobc, +0x23c: e_tdev (0 = /dev/console), +0x240: e_tpgid
            kp[0x230..0x234].copy_from_slice(&(m.ppid as i32).to_le_bytes());
            kp[0x234..0x238].copy_from_slice(&(pgid as i32).to_le_bytes());
            kp[0x238..0x23a].copy_from_slice(&1i16.to_le_bytes());
            kp[0x23c..0x240].copy_from_slice(&0i32.to_le_bytes());
            let tpg = if fg_pgid > 0 { fg_pgid } else { pgid as i32 };
            kp[0x240..0x244].copy_from_slice(&tpg.to_le_bytes());
            out.extend_from_slice(&kp);
        }
        out
    }

    /// Encodes Darwin `KERN_PROCARGS2` (`sysctl [1, 38, pid]`): `[argc: i32, exec_path\0, align, argv...\0, 0]`.
    pub fn encode_darwin_procargs2(&self, target_pid: u32) -> BsdResult<Vec<u8>> {
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        let m = g.get(&target_pid).ok_or(Errno::Esrch)?;
        let ep = m.exec_path.lock().clone();
        let av = m.argv.lock().clone();
        let argc = av.len().max(1) as i32;
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&argc.to_le_bytes());
        let ep_str = if ep.is_empty() {
            av.first().map(|s| s.as_str()).unwrap_or("/bin/ps")
        } else {
            ep.as_str()
        };
        out.extend_from_slice(ep_str.as_bytes());
        out.push(0);
        while (out.len() & 3) != 0 {
            out.push(0);
        }
        if av.is_empty() {
            out.extend_from_slice(ep_str.as_bytes());
            out.push(0);
        } else {
            for a in &av {
                out.extend_from_slice(a.as_bytes());
                out.push(0);
            }
        }
        out.push(0);
        Ok(out)
    }

    /// Implements BSD `#336 proc_info(callnum, pid, flavor, arg, buffer, buffersize)`.
    pub fn query_proc_info(
        &self,
        callnum: i32,
        pid: i32,
        flavor: i32,
        buffersize: usize,
    ) -> BsdResult<(Vec<u8>, i64)> {
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        match callnum {
            1 => {
                // PROC_INFO_CALL_LISTPIDS
                let pids: Vec<u32> = g.keys().copied().collect();
                let mut bytes = Vec::with_capacity(pids.len() * 4);
                for p in pids {
                    bytes.extend_from_slice(&p.to_le_bytes());
                }
                let total = bytes.len() as i64;
                if buffersize == 0 {
                    return Ok((Vec::new(), total));
                }
                bytes.truncate(buffersize);
                let ret = bytes.len() as i64;
                Ok((bytes, ret))
            }
            2 => {
                // PROC_INFO_CALL_PIDINFO
                let m = g.get(&(pid as u32)).ok_or(Errno::Esrch)?;
                let uid = m.uid.load(Ordering::Acquire);
                let gid = m.gid.load(Ordering::Acquire);
                let pgid = m.pgid.load(Ordering::Acquire);
                let raw_comm = m.comm.lock().clone();
                let short = raw_comm.rsplit('/').next().unwrap_or(&raw_comm);
                let ep = m.exec_path.lock().clone();

                let build_bsdinfo = || -> [u8; 136] {
                    let mut b = [0u8; 136];
                    b[0..4].copy_from_slice(&0x06u32.to_le_bytes()); // pbi_flags: 64-bit + ctty
                    b[4..8].copy_from_slice(&2u32.to_le_bytes());    // pbi_status = SRUN
                    b[12..16].copy_from_slice(&(pid as u32).to_le_bytes());
                    b[16..20].copy_from_slice(&m.ppid.to_le_bytes());
                    b[20..24].copy_from_slice(&uid.to_le_bytes());
                    b[24..28].copy_from_slice(&gid.to_le_bytes());
                    b[28..32].copy_from_slice(&uid.to_le_bytes());
                    b[32..36].copy_from_slice(&gid.to_le_bytes());
                    b[36..40].copy_from_slice(&uid.to_le_bytes());
                    b[40..44].copy_from_slice(&gid.to_le_bytes());
                    let cb = short.as_bytes();
                    let cl1 = cb.len().min(15);
                    b[48..48 + cl1].copy_from_slice(&cb[..cl1]);
                    let cl2 = cb.len().min(31);
                    b[64..64 + cl2].copy_from_slice(&cb[..cl2]);
                    b[100..104].copy_from_slice(&pgid.to_le_bytes());
                    b[104..108].copy_from_slice(&1u32.to_le_bytes());
                    b[108..112].copy_from_slice(&0u32.to_le_bytes()); // e_tdev = 0 (/dev/console)
                    b[112..116].copy_from_slice(&pgid.to_le_bytes());
                    b[120..128].copy_from_slice(&(m.start_sec as u64).to_le_bytes());
                    b[128..136].copy_from_slice(&(m.start_usec as u64).to_le_bytes());
                    b
                };

                let build_taskinfo = || -> [u8; 96] {
                    let mut t = [0u8; 96];
                    t[0..8].copy_from_slice(&(16u64 * 1024 * 1024).to_le_bytes()); // virtual_size
                    t[8..16].copy_from_slice(&(2u64 * 1024 * 1024).to_le_bytes()); // resident_size
                    t[16..24].copy_from_slice(&1_000_000u64.to_le_bytes()); // total_user ns
                    t[24..32].copy_from_slice(&500_000u64.to_le_bytes());   // total_system ns
                    t[48..52].copy_from_slice(&1i32.to_le_bytes());         // policy
                    t[84..88].copy_from_slice(&1i32.to_le_bytes());         // pti_threadnum
                    t[88..92].copy_from_slice(&1i32.to_le_bytes());         // pti_numrunning
                    t[92..96].copy_from_slice(&31i32.to_le_bytes());        // pti_priority
                    t
                };

                match flavor {
                    3 => {
                        let b = build_bsdinfo();
                        let n = b.len().min(buffersize);
                        Ok((b[..n].to_vec(), n as i64))
                    }
                    4 => {
                        let t = build_taskinfo();
                        let n = t.len().min(buffersize);
                        Ok((t[..n].to_vec(), n as i64))
                    }
                    2 => {
                        let mut all = Vec::with_capacity(232);
                        all.extend_from_slice(&build_bsdinfo());
                        all.extend_from_slice(&build_taskinfo());
                        let n = all.len().min(buffersize);
                        all.truncate(n);
                        Ok((all, n as i64))
                    }
                    11 => {
                        // PROC_PIDPATHINFO
                        let path_s = if ep.is_empty() { raw_comm.as_str() } else { ep.as_str() };
                        let pb = path_s.as_bytes();
                        let copy_len = pb.len().min(buffersize.saturating_sub(1));
                        let mut buf = vec![0u8; copy_len + 1];
                        buf[..copy_len].copy_from_slice(&pb[..copy_len]);
                        Ok((buf, copy_len as i64))
                    }
                    13 => {
                        // PROC_PIDSHORTBSDINFO (64B)
                        let mut sb = [0u8; 64];
                        sb[0..4].copy_from_slice(&(pid as u32).to_le_bytes());
                        sb[4..8].copy_from_slice(&m.ppid.to_le_bytes());
                        sb[8..12].copy_from_slice(&pgid.to_le_bytes());
                        sb[12..16].copy_from_slice(&2u32.to_le_bytes());
                        let cb = short.as_bytes();
                        let cl = cb.len().min(15);
                        sb[16..16 + cl].copy_from_slice(&cb[..cl]);
                        sb[32..36].copy_from_slice(&0x06u32.to_le_bytes());
                        sb[36..40].copy_from_slice(&uid.to_le_bytes());
                        sb[40..44].copy_from_slice(&gid.to_le_bytes());
                        let n = sb.len().min(buffersize);
                        Ok((sb[..n].to_vec(), n as i64))
                    }
                    _ => {
                        let n = buffersize.min(256);
                        Ok((vec![0u8; n], n as i64))
                    }
                }
            }
            _ => {
                let n = buffersize.min(64);
                Ok((vec![0u8; n], 0))
            }
        }
    }

    pub fn format_df_table(&self) -> Vec<u8> {
        let g = self.files.lock();
        let mut file_count = 0usize;
        let mut total_bytes = 0u64;
        for entry in g.values() {
            match entry {
                VfsEntry::RegularFile { buf, .. } => {
                    file_count += 1;
                    total_bytes += buf.lock().len() as u64;
                }
                VfsEntry::StreamingApfsFile { source, .. } => {
                    file_count += 1;
                    total_bytes += source.file_len();
                }
                _ => {}
            }
        }
        format!(
            "Filesystem\tFiles\tBytes\tMounted on\nRamFs+APFS\t{}\t{}\t/\n",
            file_count, total_bytes
        )
        .into_bytes()
    }

    pub fn signal_pid(&self, target_pid: u32, signo: u32) -> BsdResult<()> {
        let g = self.proc_signals.lock();
        let Some(m) = g.get(&target_pid) else {
            return Err(Errno::Esrch);
        };
        let Some(sigs) = m.sigs.upgrade() else {
            return Err(Errno::Esrch);
        };
        if signo == 0 {
            return Ok(());
        }
        let res = sigs.lock().post_signal(signo);
        res
    }

    pub fn set_pid_pgid(&self, target_pid: u32, new_pgid: u32) -> BsdResult<()> {
        let g = self.proc_signals.lock();
        let Some(m) = g.get(&target_pid) else {
            return Err(Errno::Esrch);
        };
        if m.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        m.pgid.store(new_pgid, Ordering::Release);
        Ok(())
    }

    pub fn signal_process_group(&self, target_pgid: u32, signo: u32) -> BsdResult<usize> {
        let g = self.proc_signals.lock();
        let mut delivered = 0usize;
        for m in g.values() {
            if m.pgid.load(Ordering::Acquire) == target_pgid {
                if let Some(sigs) = m.sigs.upgrade() {
                    if signo != 0 {
                        sigs.lock().post_signal(signo)?;
                    }
                    delivered += 1;
                }
            }
        }
        if delivered == 0 {
            Err(Errno::Esrch)
        } else {
            Ok(delivered)
        }
    }

    pub fn record_child_exit(&self, pid: u32, exit_code: i32) {
        self.exited_children.lock().insert(pid, exit_code);
    }

    pub fn reap_child_exit(&self, pid: i32) -> Option<(u32, i32)> {
        let mut g = self.exited_children.lock();
        if pid > 0 {
            let p = pid as u32;
            g.remove(&p).map(|st| (p, st))
        } else {
            let first = g.keys().next().copied()?;
            g.remove(&first).map(|st| (first, st))
        }
    }

}
