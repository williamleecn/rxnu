#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — FdTable pread/pwrite/lseek/page_source ops.

use super::*;

impl FdTable {
    pub fn pread(&self, fd: i32, dst: &mut [u8], offset: usize) -> BsdResult<usize> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (entry.file.flags() & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        match &entry.file.entry {
            VfsEntry::RegularFile { path, buf, .. } => {
                if let Some(shm) = crate::macos_cli_clang_git::lookup_shared_regular_file_shm(buf) {
                    let logical_len = buf.read().len();
                    if offset >= logical_len || dst.is_empty() {
                        return Ok(0);
                    }
                    let total = (logical_len - offset).min(dst.len());
                    let shm_sz = shm.size_bytes() as usize;
                    let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                    let shm_part = shm_sz.saturating_sub(offset).min(total);
                    if shm_part > 0 {
                        let _ = shm.read_bytes_at(offset, &mut dst[..shm_part], use_hw)?;
                    }
                    if shm_part < total {
                        let g = buf.read();
                        let tail_off = offset + shm_part;
                        let avail = g.len().saturating_sub(tail_off);
                        let tail_len = (total - shm_part).min(avail);
                        if tail_len > 0 {
                            dst[shm_part..shm_part + tail_len]
                                .copy_from_slice(&g[tail_off..tail_off + tail_len]);
                        }
                        return Ok(shm_part + tail_len);
                    }
                    return Ok(total);
                }
                let g = buf.read();
                Ok(self.vfs.ubc.cached_read(path, &g, offset, dst))
            }
            VfsEntry::StreamingApfsFile { path, source, .. } => {
                let n = crate::dylib_cache::cached_streaming_read_at(source, offset as u64, dst)
                    .map_err(Errno::from_kern_return)?;
                if n > 0 && crate::sched::boot_audit::is_enabled() {
                    if crate::sched::boot_audit::is_dyld_cache_path(path) {
                        crate::sched::boot_audit::record_dsc_direct_read(
                            path,
                            source.file_len(),
                            offset as u64,
                            n as u64,
                        );
                    } else {
                        crate::sched::boot_audit::record_file_access(
                            path,
                            0,
                            crate::sched::boot_audit::ACC_READ,
                            source.file_len(),
                        );
                    }
                }
                Ok(n)
            }
            VfsEntry::DiskDevice(disk) => disk.read_bytes_at(offset as u64, dst),
            VfsEntry::IvshmemDev => self.vfs.phase22.ivshmem.read_at(offset, dst),
            e if crate::vfs::dev_phase34::is_phase_char_read_dev(e) => {
                crate::vfs::dev_phase34::read_phase_char_dev(&self.vfs, e, offset, dst)
            }
            VfsEntry::PosixShm(shm) => {
                let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                shm.read_bytes_at(offset, dst, use_hw)
            }
            VfsEntry::Directory(_) => Err(Errno::Eisdir),
            _ => Err(Errno::Espipe),
        }
    }

    pub fn pwrite(&self, fd: i32, src: &[u8], offset: usize) -> BsdResult<usize> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (entry.file.flags() & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &entry.file.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                mode,
            } => {
                let bflags = self.vfs.get_path_bsd_flags(path, false);
                if (bflags & (UF_IMMUTABLE_DARWIN | SF_IMMUTABLE_DARWIN)) != 0
                    || ((bflags & (UF_APPEND_DARWIN | SF_APPEND_DARWIN)) != 0 && (entry.file.flags() & O_APPEND) == 0)
                {
                    return Err(Errno::Eperm);
                }
                let end = offset.saturating_add(src.len());
                if end > MAX_RAMFS_FILE_BYTES {
                    return Err(Errno::Efbig);
                }
                self.vfs.rlimit_ledger.check_fsize_and_record_write(
                    &self.vfs,
                    self.owner_pid,
                    end,
                    src.len(),
                )?;
                let mut g = buf.write();
                let extended = end > g.len();
                if extended {
                    if end > g.capacity() && end > 64 * 1024 * 1024 {
                        const STEP: usize = 64 * 1024 * 1024;
                        let target_cap = ((end + STEP - 1) / STEP)
                            .saturating_mul(STEP)
                            .min(MAX_RAMFS_FILE_BYTES);
                        if target_cap > g.capacity() {
                            let cur_len = g.len();
                            g.reserve_exact(target_cap - cur_len);
                        }
                    }
                    g.resize(end, 0);
                }
                g[offset..end].copy_from_slice(src);
                let need_fat = self.vfs.match_fat32_mount(path).is_some();
                let need_apfs = self.vfs.has_apfs_rw_target(path);
                let snap = if need_fat || need_apfs {
                    Some(g.clone())
                } else {
                    None
                };
                drop(g);
                if let Some(shm) = crate::macos_cli_clang_git::lookup_shared_regular_file_shm(buf) {
                    let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                    shm.write_existing_bytes_at(offset, src, use_hw);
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
                    NOTE_WRITE
                };
                self.vfs
                    .emit_vfs_mutation_event(path, notes, 0, Some(FSE_CONTENT_MODIFIED));
                Ok(src.len())
            }
            VfsEntry::DiskDevice(disk) => disk.write_bytes_at(offset as u64, src),
            VfsEntry::IvshmemDev => self.vfs.phase22.ivshmem.write_at(offset, src),
            VfsEntry::SdhciMmcDev => self.vfs.phase23.sdhci_mmc.write_at(offset, src),
            VfsEntry::PciEduDev => self.vfs.phase24.pci_edu.write_at(offset, src),
            VfsEntry::PosixShm(shm) => {
                let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                shm.write_bytes_at(offset, src, use_hw)
            }
            _ => Err(Errno::Espipe),
        }
    }

    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> BsdResult<u64> {
        let file = Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file);
        let len: i64 = match &file.entry {
            VfsEntry::RegularFile { buf, .. } => buf.read().len() as i64,
            VfsEntry::StreamingApfsFile { source, .. } => source.file_len() as i64,
            VfsEntry::DiskDevice(disk) => disk.total_bytes() as i64,
            VfsEntry::PosixShm(shm) => shm.size_bytes() as i64,
            VfsEntry::IvshmemDev => self.vfs.phase22.ivshmem.shm_size_bytes() as i64,
            VfsEntry::SdhciMmcDev => self.vfs.phase23.sdhci_mmc.total_size_bytes() as i64,
            VfsEntry::PciEduDev => self.vfs.phase24.pci_edu.sram_size_bytes() as i64,
            VfsEntry::Directory(p) => self.vfs.list_dir_entries_typed(p).map(|v| v.len() as i64).unwrap_or(0),
            _ => return Err(Errno::Espipe),
        };
        if whence == SEEK_HOLE {
            if offset < 0 || offset >= len {
                return Err(Errno::Enxio);
            }
            file.set_offset(len as usize);
            return Ok(len as u64);
        }
        if whence == SEEK_DATA {
            if offset < 0 || offset >= len {
                return Err(Errno::Enxio);
            }
            file.set_offset(offset as usize);
            return Ok(offset as u64);
        }
        let base: i64 = match whence {
            SEEK_SET => 0,
            SEEK_CUR => file.offset() as i64,
            SEEK_END => len,
            _ => return Err(Errno::Einval),
        };
        let new_pos = base.checked_add(offset).ok_or(Errno::Einval)?;
        if new_pos < 0 {
            return Err(Errno::Einval);
        }
        file.set_offset(new_pos as usize);
        Ok(new_pos as u64)
    }

    pub fn get_file_page_source(&self, fd: i32) -> BsdResult<Arc<dyn FilePageSource>> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (entry.file.flags() & 0x3) == O_WRONLY {
            return Err(Errno::Eacces);
        }
        match &entry.file.entry {
            VfsEntry::RegularFile { buf, cache_id, .. } => Ok(Arc::new(RamFsPageSource {
                cache_id: Arc::clone(cache_id),
                buf: Arc::clone(buf),
            })),
            VfsEntry::StreamingApfsFile { source, .. } => {
                Ok(Arc::clone(source) as Arc<dyn FilePageSource>)
            }
            VfsEntry::Directory(_) => Err(Errno::Enodev),
            _ => Err(Errno::Einval),
        }
    }

    pub fn get_regular_file_bytes(&self, fd: i32) -> BsdResult<Arc<Vec<u8>>> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::RegularFile { buf, .. } => Ok(Arc::new(buf.read().clone())),
            VfsEntry::StreamingApfsFile { source, .. } => {
                let len = source.file_len() as usize;
                let mut out = vec![0u8; len];
                if len > 0 {
                    let _ = source
                        .read_at(0, &mut out)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(Arc::new(out))
            }
            VfsEntry::Directory(_) => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }
}
