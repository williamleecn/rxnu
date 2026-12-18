//! `FdTable` Stream/Positional I/O (`read`, `write`, `pread`, `pwrite`, `lseek`) and `FilePageSource` Backing Accessors.

use super::*;

impl FdTable {
    pub fn read(&mut self, fd: i32, dst: &mut [u8]) -> BsdResult<usize> {
        let file = Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file);
        if (file.flags() & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        Self::record_entry_holder_pid(&file.entry, self.owner_pid);
        match &file.entry {
            VfsEntry::RegularFile { path, buf, .. } => {
                let g = buf.lock();
                let off = file.offset();
                let avail = self.vfs.ubc.cached_read(path, &g, off, dst);
                file.advance_offset(avail);
                Ok(avail)
            }
            VfsEntry::StreamingApfsFile { source, .. } => {
                let off = file.offset();
                let n = crate::dylib_cache::cached_streaming_read_at(source, off as u64, dst)
                    .map_err(Errno::from_kern_return)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::PipeRead(pipe) => pipe.read(dst),
            VfsEntry::PtyMaster(pty) => pty.read_master(dst),
            VfsEntry::PtySlave(pty) => pty.read_slave(dst),
            VfsEntry::Socket(sid) => {
                if self.vfs.phase25.kctl_utun.has_utun_session(self.owner_pid, *sid as u64) {
                    return self.vfs.phase25.kctl_utun.dequeue_utun_packet_raw(self.owner_pid, *sid as u64, dst);
                }
                self.vfs.net_stack.recvfrom(*sid, dst).map(|(n, _)| n).map_err(Errno::from_net_error)
            }
            VfsEntry::Vsock(vid) => self.vfs.vsock.recv_stream(*vid, dst),
            VfsEntry::VirtioConsole => self.vfs.vconsole.read_bytes(dst, (file.flags() & O_NONBLOCK) != 0),
            VfsEntry::PvPanicDev => self.vfs.phase21.pvpanic.read_bytes(dst),
            VfsEntry::IvshmemDev => {
                let off = file.offset();
                let n = self.vfs.phase22.ivshmem.read_at(off, dst)?;
                file.advance_offset(n);
                Ok(n)
            }
            e if crate::vfs::dev_phase34::is_phase_char_read_dev(e) => {
                let n = crate::vfs::dev_phase34::read_phase_char_dev(&self.vfs, e, file.offset(), dst)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::BpfDev(slot) => self.vfs.phase26.bpf_filter.read_captured_bytes(*slot as usize, dst),
            VfsEntry::HidDevice(hid) => Ok(hid.read_wire_bytes(dst)),
            VfsEntry::VtConsole(pty) => {
                let _ = self.vfs.pump_hid_into_vt0_console();
                let n = pty.read_slave(dst)?;
                if n == 0 && (file.flags() & O_NONBLOCK) == 0 {
                    return Err(Errno::Eagain);
                }
                Ok(n)
            }
            VfsEntry::CharConsole => {
                if !self.vfs.is_interactive_serial_input() || dst.is_empty() {
                    return Ok(0);
                }
                let _ = self.vfs.poll_console_serial_rx();
                let mut fifo = self.vfs.console_rx_fifo.lock();
                let Some(first) = fifo.pop_front() else {
                    return Err(Errno::Eagain);
                };
                if first == 0x04 && (file.flags() & O_NONBLOCK) == 0 {
                    return Ok(0);
                }
                dst[0] = first;
                let mut n = 1usize;
                if first != 0x0A && first != 0x0D {
                    while n < dst.len() {
                        let Some(&peek) = fifo.front() else { break };
                        if peek == 0x04 { break; }
                        let b = fifo.pop_front().unwrap();
                        dst[n] = b;
                        n += 1;
                        if b == 0x0A || b == 0x0D { break; }
                    }
                }
                Ok(n)
            }
            VfsEntry::CharNull => Ok(0),
            VfsEntry::OsLog { stream } => self.vfs.oslog.read_stream(*stream, dst),
            VfsEntry::FsEventsClone(watcher) => {
                let (bytes, pkts) = watcher.read_wire_packets(dst)?;
                self.vfs.fsevents.record_delivered_packets(pkts);
                Ok(bytes)
            }
            VfsEntry::AudioDsp => self.vfs.audio_dsp.read_duplex_silence(dst),
            VfsEntry::DisplayControl => {
                let off = file.offset();
                let n = self.vfs.display_ctl.read_edid_at(off, dst)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::CharZero => {
                dst.fill(0);
                Ok(dst.len())
            }
            VfsEntry::CharRandom => {
                self.vfs.fill_random_bytes(dst);
                Ok(dst.len())
            }
            VfsEntry::DiskDevice(disk) => {
                let off = file.offset();
                let n = disk.read_bytes_at(off as u64, dst)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::PosixShm(shm) => {
                let off = file.offset();
                let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                let n = shm.read_bytes_at(off, dst, use_hw)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::Directory(_) => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }

    pub fn write(&mut self, fd: i32, src: &[u8]) -> BsdResult<usize> {
        let file = Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file);
        if (file.flags() & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        Self::record_entry_holder_pid(&file.entry, self.owner_pid);
        match &file.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                mode,
            } => {
                let mut g = buf.lock();
                let prev_len = g.len();
                let start_off = if (file.flags() & O_APPEND) != 0 {
                    prev_len
                } else {
                    file.offset()
                };
                let end = start_off.saturating_add(src.len());
                if end > MAX_RAMFS_FILE_BYTES {
                    return Err(Errno::Efbig);
                }
                self.vfs.rlimit_ledger.check_fsize_and_record_write(
                    &self.vfs,
                    self.owner_pid,
                    end,
                    src.len(),
                )?;
                let extended = end > prev_len;
                if extended {
                    g.resize(end, 0);
                }
                g[start_off..end].copy_from_slice(src);
                file.set_offset(end);
                let need_fat = self.vfs.match_fat32_mount(path).is_some();
                let need_apfs = self.vfs.has_apfs_rw_target(path);
                let snap = if need_fat || need_apfs {
                    Some(g.clone())
                } else {
                    None
                };
                drop(g);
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
            VfsEntry::CharConsole => {
                self.vfs.write_console(src);
                Ok(src.len())
            }
            VfsEntry::VtConsole(_) => self.vfs.write_vt0_console(src),
            VfsEntry::AudioDsp => self.vfs.audio_dsp.write_pcm(src),
            VfsEntry::CharNull | VfsEntry::CharZero | VfsEntry::CharRandom | VfsEntry::OsLog { .. } => Ok(src.len()),
            VfsEntry::PipeWrite(pipe) => pipe.write(src),
            VfsEntry::PtyMaster(pty) => {
                let (n, sigs) = pty.write_master_with_signals(src)?;
                for (pgid, signo) in sigs {
                    let _ = self.vfs.signal_process_group(pgid, signo);
                }
                Ok(n)
            }
            VfsEntry::PtySlave(pty) => pty.write_slave(src),
            VfsEntry::Vsock(vid) => self.vfs.vsock.send_stream(*vid, src),
            VfsEntry::VirtioConsole => self.vfs.vconsole.write_bytes(src),
            VfsEntry::PvPanicDev => self.vfs.phase21.pvpanic.write_bytes(src),
            VfsEntry::IvshmemDev => {
                let off = file.offset();
                let n = self.vfs.phase22.ivshmem.write_at(off, src)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::SdhciMmcDev => {
                let n = self.vfs.phase23.sdhci_mmc.write_at(file.offset(), src)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::PciEduDev => {
                let n = self.vfs.phase24.pci_edu.write_at(file.offset(), src)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::BpfDev(slot) => self.vfs.phase26.bpf_filter.inject_or_tap_packet_raw(*slot as usize, src),
            VfsEntry::PciVmxnet3Dev => self.vfs.phase27.pci_vmxnet3.transmit_eth_frame_raw(src),
            VfsEntry::PciRtl8139Dev => self.vfs.phase28.pci_rtl8139.transmit_eth_frame_raw(src),
            VfsEntry::PciTulipDev => self.vfs.phase29.pci_tulip.transmit_eth_frame_raw(src),
            VfsEntry::Socket(sid) => {
                if self.vfs.phase25.kctl_utun.has_utun_session(self.owner_pid, *sid as u64) {
                    return self.vfs.phase25.kctl_utun.inject_utun_packet_raw(self.owner_pid, *sid as u64, src);
                }
                if self.vfs.net_stack.is_loopback_stream_peer_closed(*sid) {
                    return Err(Errno::Epipe);
                }
                self.vfs.net_stack.sendto(*sid, src, None).map_err(Errno::from_net_error)
            }
            VfsEntry::PosixShm(shm) => {
                let off = file.offset();
                let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                let n = shm.write_bytes_at(off, src, use_hw)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::DiskDevice(disk) => {
                let n = disk.write_bytes_at(file.offset() as u64, src)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::StreamingApfsFile { .. } => Err(Errno::Erofs),
            VfsEntry::Directory(_)
            | VfsEntry::Symlink { .. }
            | VfsEntry::Kqueue(_)
            | VfsEntry::PipeRead(_)
            | VfsEntry::HidDevice(_)
            | VfsEntry::PtmxMux
            | VfsEntry::FsEventsControl
            | VfsEntry::FsEventsClone(_)
            | VfsEntry::PciOhciDev | VfsEntry::PciEhciDev | VfsEntry::IoSurfaceDev | VfsEntry::CorpseDev | VfsEntry::DlilDev | VfsEntry::HypervisorHvDev | VfsEntry::NstatDev | VfsEntry::DriverKitDextDev | VfsEntry::IpsecDev | VfsEntry::SmcDev | VfsEntry::ContentFilterDev | VfsEntry::IohidDev | VfsEntry::PfRouteDev | VfsEntry::KperfDev | VfsEntry::PciEhci2Dev | VfsEntry::TrustCacheDev | VfsEntry::MachBootDev | VfsEntry::DummynetDev | VfsEntry::IoAccelDev | VfsEntry::PciMegasasDev | VfsEntry::TccDev | VfsEntry::MachReplyDev | VfsEntry::PktapDev | VfsEntry::VmCompDev | VfsEntry::PciLsi53cDev | VfsEntry::LaunchConsDev | VfsEntry::MachLabelDev | VfsEntry::L4sKevDev | VfsEntry::VmReclaimDev | VfsEntry::PciRockerDev | VfsEntry::RunningBoardDev | VfsEntry::MachNotifyDev | VfsEntry::Clat46Dev | VfsEntry::IoReportDev | VfsEntry::PciPvscsiDev | VfsEntry::SbxExtDev | VfsEntry::MachPortSetDev | VfsEntry::NetAgentDev | VfsEntry::VmLedgerDev | VfsEntry::PciCxlDev | VfsEntry::KrngGuardDev | VfsEntry::MachWgDev | VfsEntry::QuicPaceDev | VfsEntry::DarkWakeDev | VfsEntry::PciVmemDev | VfsEntry::CredGuardDev | VfsEntry::MachVoucherDev | VfsEntry::MptcpSchedDev | VfsEntry::ClpcDev | VfsEntry::PciVpmemDev | VfsEntry::ZoneGuardDev | VfsEntry::MachSyncLinkDev | VfsEntry::TcpRackDev | VfsEntry::IoMemPoolDev | VfsEntry::PciFxpDev | VfsEntry::ThStatePacDev | VfsEntry::MachKnoteDev | VfsEntry::BbrPaceDev | VfsEntry::IoCommandGateDev | VfsEntry::PciMptsasDev | VfsEntry::VmMapSealDev | VfsEntry::MachKmsgSigDev | VfsEntry::TcpAoDev | VfsEntry::IoMemMapDev | VfsEntry::PciEm82545Dev | VfsEntry::KtrrSealDev | VfsEntry::MachQlimDev | VfsEntry::TcpTfoDev | VfsEntry::IoDmaSgDev | VfsEntry::PciVirtio9pDev | VfsEntry::TxmGuardDev | VfsEntry::DisplayControl | VfsEntry::PacketFilter | VfsEntry::NecpHandle(_) | VfsEntry::SkywalkCtl(_) | VfsEntry::SkywalkChannel(_) | VfsEntry::VsockDev | VfsEntry::VirtioBalloon | VfsEntry::EndpointSec | VfsEntry::EventlinkDev | VfsEntry::VirtioScsi | VfsEntry::VirtioCrypto | VfsEntry::WatchdogDev => Err(Errno::Eacces),
        }
    }

    pub fn pread(&self, fd: i32, dst: &mut [u8], offset: usize) -> BsdResult<usize> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (entry.file.flags() & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        match &entry.file.entry {
            VfsEntry::RegularFile { path, buf, .. } => {
                let g = buf.lock();
                Ok(self.vfs.ubc.cached_read(path, &g, offset, dst))
            }
            VfsEntry::StreamingApfsFile { source, .. } => {
                crate::dylib_cache::cached_streaming_read_at(source, offset as u64, dst)
                    .map_err(Errno::from_kern_return)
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
                let mut g = buf.lock();
                let extended = end > g.len();
                if extended {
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
            VfsEntry::RegularFile { buf, .. } => buf.lock().len() as i64,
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
            VfsEntry::RegularFile { buf, .. } => Ok(Arc::new(buf.lock().clone())),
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
