#![forbid(unsafe_code)]

//! Extracted `FdTable` `ftruncate`, Guarded-FD / `posix_spawn` Descriptor Operations,
//! `read_direntries64`, & `get_fd_path` Resolution (`Phase LXII` / `M306`).

use super::*;
use crate::vfs::fsevents_consts::{FSE_CONTENT_MODIFIED, NOTE_ATTRIB, NOTE_EXTEND, NOTE_WRITE};

impl FdTable {
    pub fn ftruncate(&mut self, fd: i32, new_len: usize) -> BsdResult<()> {
        if new_len > MAX_RAMFS_FILE_BYTES {
            return Err(Errno::Efbig);
        }
        let file = Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file);
        if (file.flags() & 0x3) == O_RDONLY {
            return Err(Errno::Einval);
        }
        match &file.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                mode,
            } => {
                let bflags = self.vfs.get_path_bsd_flags(path, false);
                if (bflags & (UF_IMMUTABLE_DARWIN | SF_IMMUTABLE_DARWIN | UF_APPEND_DARWIN | SF_APPEND_DARWIN)) != 0 {
                    return Err(Errno::Eperm);
                }
                self.vfs.rlimit_ledger.check_fsize_and_record_write(
                    &self.vfs,
                    self.owner_pid,
                    new_len,
                    0,
                )?;
                let need_fat = self.vfs.match_fat32_mount(path).is_some();
                let need_apfs = self.vfs.has_apfs_rw_target(path);
                let (extended, snap) = {
                    let mut g = buf.lock();
                    let ext = new_len > g.len();
                    if new_len > g.capacity() {
                        let cur_len = g.len();
                        g.reserve_exact(new_len - cur_len);
                    }
                    g.resize(new_len, 0);
                    let s = if need_fat || need_apfs {
                        Some(g.clone())
                    } else {
                        None
                    };
                    (ext, s)
                };
                if !extended {
                    if let Some(shm) =
                        crate::macos_cli_clang_git::lookup_shared_regular_file_shm(buf)
                    {
                        let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                        shm.zero_existing_tail_from(new_len, use_hw);
                    }
                }
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                self.vfs.touch_mtime_now(path);
                if let Some(ref b) = snap {
                    if need_fat {
                        self.vfs.persist_fat32_file_if_mounted(path, b)?;
                    }
                    if need_apfs {
                        self.vfs.persist_apfs_rw_file_if_mounted(path, *mode, b)?;
                    }
                }
                let notes = if extended {
                    NOTE_WRITE | NOTE_EXTEND
                } else {
                    NOTE_WRITE | NOTE_ATTRIB
                };
                self.vfs
                    .emit_vfs_mutation_event(path, notes, 0, Some(FSE_CONTENT_MODIFIED));
                Ok(())
            }
            VfsEntry::PosixShm(shm) => {
                let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                shm.resize(new_len, use_hw)
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn check_write_syscall_guard(&self, fd: i32, guard_opt: Option<u64>) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match guard_opt {
            Some(gid) => self.vfs.guarded_fd.check_guarded_write(self.owner_pid, fd, entry, gid),
            None => self.vfs.guarded_fd.check_unguarded_write(self.owner_pid, fd, entry),
        }
    }

    pub fn clone_open_file_for_ipc(&self, fd: i32) -> BsdResult<Arc<OpenFile>> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_socket_ipc(self.owner_pid, fd, entry)?;
        Ok(Arc::clone(&entry.file))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_change_fdguard_entry(
        &mut self,
        fd: i32,
        cur_guard: u64,
        cur_flags: u32,
        new_guard: u64,
        new_flags: u32,
        fdflags_inout: Option<&mut i32>,
    ) -> BsdResult<()> {
        let pid = self.owner_pid;
        let vfs = Arc::clone(&self.vfs);
        let entry = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        vfs.guarded_fd.apply_change_fdguard(
            pid,
            fd,
            entry,
            cur_guard,
            cur_flags,
            new_guard,
            new_flags,
            fdflags_inout,
        )
    }

    pub fn clone_all_for_posix_spawn(&self) -> Self {
        Self {
            vfs: Arc::clone(&self.vfs),
            owner_pid: self.owner_pid,
            table: self.table.clone(),
        }
    }

    pub fn force_spawn_close(&mut self, fd: i32) {
        let _ = self.table.remove(&fd);
    }

    pub fn unguard_inherited_spawn_fd(&mut self, fd: i32) {
        if let Some(entry) = self.table.get_mut(&fd) {
            entry.fd_flags &= !FD_CLOEXEC;
            entry.guard_id = 0;
            entry.guard_flags = 0;
        }
    }

    pub fn force_spawn_dup2(&mut self, old_fd: i32, new_fd: i32) -> BsdResult<i32> {
        let limit = self.vfs.rlimit_ledger.effective_nofile_limit(self.owner_pid);
        if new_fd < 0 || (new_fd as usize) >= limit {
            return Err(Errno::Ebadf);
        }
        let src = self.table.get(&old_fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_dup_source(self.owner_pid, old_fd, src)?;
        if old_fd == new_fd {
            self.unguard_inherited_spawn_fd(new_fd);
            return Ok(new_fd);
        }
        let file = Arc::clone(&src.file);
        self.table.insert(new_fd, FdEntry::new(file, false));
        Ok(new_fd)
    }

    pub fn close_cloexec_or_guarded_not_in(&mut self, keep: &alloc::collections::BTreeSet<i32>) {
        self.table.retain(|fd, entry| {
            keep.contains(fd)
                || (!entry.is_cloexec()
                    && crate::guarded_fd::GuardedFdSubsystem::should_inherit_on_fork(entry))
        });
    }

    pub fn read_direntries64(&mut self, fd: i32, max_bytes: usize) -> BsdResult<(Vec<u8>, u64)> {
        let file = Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file);
        let (dir_path, cur_idx) = match &file.entry {
            VfsEntry::Directory(p) => (p.clone(), file.offset()),
            _ => return Err(Errno::Einval),
        };
        let (out, base_off, next_idx) =
            self.vfs.encode_direntries64_page(&dir_path, cur_idx, max_bytes)?;
        file.set_offset(next_idx);
        Ok((out, base_off))
    }

    pub fn get_fd_path(&self, fd: i32) -> BsdResult<String> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::RegularFile { path, .. }
            | VfsEntry::StreamingApfsFile { path, .. }
            | VfsEntry::Symlink { path, .. }
            | VfsEntry::Directory(path) => Ok(path.clone()),
            VfsEntry::CharConsole => Ok(String::from("/dev/console")),
            VfsEntry::VtConsole(_) => Ok(String::from("/dev/ttyv0")),
            VfsEntry::CharNull => Ok(String::from("/dev/null")),
            VfsEntry::CharZero => Ok(String::from("/dev/zero")),
            VfsEntry::CharRandom => Ok(String::from("/dev/urandom")),
            VfsEntry::PtmxMux | VfsEntry::PtyMaster(_) => Ok(String::from("/dev/ptmx")),
            VfsEntry::PtySlave(pty) => Ok(pty.slave_dev_path()),
            VfsEntry::DiskDevice(disk) => Ok(disk.dev_path.clone()),
            VfsEntry::FsEventsControl | VfsEntry::FsEventsClone(_) => {
                Ok(String::from("/dev/fsevents"))
            }
            VfsEntry::AudioDsp => Ok(String::from("/dev/dsp")),
            VfsEntry::DisplayControl => Ok(String::from("/dev/display0")),
            VfsEntry::VsockDev => Ok(String::from("/dev/vsock")),
            VfsEntry::VirtioConsole => Ok(String::from("/dev/hvc0")),
            VfsEntry::VirtioBalloon => Ok(String::from("/dev/vballoon0")),
            VfsEntry::EndpointSec => Ok(String::from("/dev/es")),
            VfsEntry::EventlinkDev => Ok(String::from("/dev/eventlink")),
            VfsEntry::VirtioScsi => Ok(String::from("/dev/vscsi0")),
            VfsEntry::VirtioCrypto => Ok(String::from("/dev/vcrypto0")),
            VfsEntry::WatchdogDev => Ok(String::from("/dev/watchdog0")),
            VfsEntry::PvPanicDev => Ok(String::from("/dev/pvpanic0")),
            VfsEntry::IvshmemDev => Ok(String::from("/dev/ivshmem0")),
            VfsEntry::SdhciMmcDev => Ok(String::from("/dev/mmcblk0")),
            VfsEntry::PciEduDev => Ok(String::from("/dev/edu0")),
            VfsEntry::PciOhciDev => Ok(String::from("/dev/ohci0")),
            VfsEntry::IoSurfaceDev => Ok(String::from("/dev/iosurface")),
            VfsEntry::BpfDev(s) => Ok(alloc::format!("/dev/bpf{}", s)),
            VfsEntry::PciEhciDev => Ok(String::from("/dev/ehci0")),
            VfsEntry::CorpseDev => Ok(String::from("/dev/corpse")),
            VfsEntry::DlilDev => Ok(String::from("/dev/dlil")),
            VfsEntry::PciVmxnet3Dev => Ok(String::from("/dev/vmxnet0")),
            VfsEntry::HypervisorHvDev => Ok(String::from("/dev/hv")),
            VfsEntry::NstatDev => Ok(String::from("/dev/nstat")),
            VfsEntry::PciRtl8139Dev => Ok(String::from("/dev/rtl8139_0")),
            VfsEntry::DriverKitDextDev => Ok(String::from("/dev/dext")),
            VfsEntry::IpsecDev => Ok(String::from("/dev/ipsec")),
            VfsEntry::SmcDev => Ok(String::from("/dev/smc0")),
            VfsEntry::PciTulipDev => Ok(String::from("/dev/tulip0")),
            VfsEntry::ContentFilterDev => Ok(String::from("/dev/cfil")),
            VfsEntry::IohidDev => Ok(String::from("/dev/iohid")),
            VfsEntry::PfRouteDev => Ok(String::from("/dev/pfroute")),
            VfsEntry::KperfDev => Ok(String::from("/dev/kperf")),
            VfsEntry::PciEhci2Dev => Ok(String::from("/dev/ehci1")),
            VfsEntry::TrustCacheDev => Ok(String::from("/dev/trustcache")),
            VfsEntry::MachBootDev => Ok(String::from("/dev/machboot")),
            VfsEntry::DummynetDev => Ok(String::from("/dev/dummynet")),
            VfsEntry::IoAccelDev => Ok(String::from("/dev/ioaccel0")),
            VfsEntry::PciMegasasDev => Ok(String::from("/dev/megasas0")),
            VfsEntry::TccDev => Ok(String::from("/dev/tcc")),
            VfsEntry::MachReplyDev => Ok(String::from("/dev/machreply")),
            VfsEntry::PktapDev => Ok(String::from("/dev/pktap")),
            VfsEntry::VmCompDev => Ok(String::from("/dev/vmcomp")),
            VfsEntry::PciLsi53cDev => Ok(String::from("/dev/lsi0")),
            VfsEntry::LaunchConsDev => Ok(String::from("/dev/launchcons")),
            VfsEntry::MachLabelDev => Ok(String::from("/dev/machlabel")),
            VfsEntry::L4sKevDev => Ok(String::from("/dev/l4skev")),
            VfsEntry::VmReclaimDev => Ok(String::from("/dev/vmreclaim")),
            VfsEntry::PciRockerDev => Ok(String::from("/dev/rocker0")),
            VfsEntry::RunningBoardDev => Ok(String::from("/dev/runningboard")),
            VfsEntry::MachNotifyDev => Ok(String::from("/dev/machnotify")),
            VfsEntry::Clat46Dev => Ok(String::from("/dev/clat46")),
            VfsEntry::IoReportDev => Ok(String::from("/dev/ioreport")),
            VfsEntry::PciPvscsiDev => Ok(String::from("/dev/pvscsi0")),
            VfsEntry::SbxExtDev => Ok(String::from("/dev/sbxext")),
            VfsEntry::MachPortSetDev => Ok(String::from("/dev/machportset")),
            VfsEntry::NetAgentDev => Ok(String::from("/dev/netagent")),
            VfsEntry::VmLedgerDev => Ok(String::from("/dev/vmledger")),
            VfsEntry::PciCxlDev => Ok(String::from("/dev/cxl0")),
            VfsEntry::KrngGuardDev => Ok(String::from("/dev/krngguard")),
            VfsEntry::MachWgDev => Ok(String::from("/dev/machwg")),
            VfsEntry::QuicPaceDev => Ok(String::from("/dev/quicpace")),
            VfsEntry::DarkWakeDev => Ok(String::from("/dev/darkwake")),
            VfsEntry::PciVmemDev => Ok(String::from("/dev/vmem0")),
            VfsEntry::CredGuardDev => Ok(String::from("/dev/credguard")),
            VfsEntry::MachVoucherDev => Ok(String::from("/dev/machvoucher")),
            VfsEntry::MptcpSchedDev => Ok(String::from("/dev/mptcpsched")),
            VfsEntry::ClpcDev => Ok(String::from("/dev/clpc0")),
            VfsEntry::PciVpmemDev => Ok(String::from("/dev/vpmem0")),
            VfsEntry::ZoneGuardDev => Ok(String::from("/dev/zoneguard")),
            VfsEntry::MachSyncLinkDev => Ok(String::from("/dev/machsynclink")),
            VfsEntry::TcpRackDev => Ok(String::from("/dev/tcprack")),
            VfsEntry::IoMemPoolDev => Ok(String::from("/dev/iomempool")),
            VfsEntry::PciFxpDev => Ok(String::from("/dev/fxp0")),
            VfsEntry::ThStatePacDev => Ok(String::from("/dev/thstatepac")),
            VfsEntry::MachKnoteDev => Ok(String::from("/dev/machknote")),
            VfsEntry::BbrPaceDev => Ok(String::from("/dev/bbrpace")),
            VfsEntry::IoCommandGateDev => Ok(String::from("/dev/iocommandgate")),
            VfsEntry::PciMptsasDev => Ok(String::from("/dev/mptsas0")),
            VfsEntry::VmMapSealDev => Ok(String::from("/dev/vmmapseal")),
            VfsEntry::MachKmsgSigDev => Ok(String::from("/dev/machkmsgsig")),
            VfsEntry::TcpAoDev => Ok(String::from("/dev/tcpao")),
            VfsEntry::IoMemMapDev => Ok(String::from("/dev/iomemmap")),
            VfsEntry::PciEm82545Dev => Ok(String::from("/dev/em0")),
            VfsEntry::KtrrSealDev => Ok(String::from("/dev/ktrrseal")),
            VfsEntry::MachQlimDev => Ok(String::from("/dev/machqlim")),
            VfsEntry::TcpTfoDev => Ok(String::from("/dev/tcptfo")),
            VfsEntry::IoDmaSgDev => Ok(String::from("/dev/iodmasg")),
            VfsEntry::PciVirtio9pDev => Ok(String::from("/dev/v9p0")),
            VfsEntry::TxmGuardDev => Ok(String::from("/dev/txmguard")),
            _ => Err(Errno::Einval),
        }
    }
}
