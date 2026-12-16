//! Darwin File I/O (`read`/`write`/`pread`/`pwrite`/`lseek`/`close`), `link`/`linkat`/`revoke`, `select`/`poll`, and VM (`munmap`/`mprotect`) Syscalls.

use super::*;

const MAX_RW_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const RW_CHUNK_BYTES: usize = 65_536;

fn post_write_sigpipe_if_needed(proc: &BsdProcess, fd: i32) {
    let so_nsp = { proc.fds.lock().get_socket_id(fd) }
        .is_ok_and(|sid| proc.vfs.net_stack.socket_nosigpipe(sid));
    if crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.get_fd_nosigpipe(proc.pid, fd) == 0
        && !so_nsp
    {
        let _ = proc.signals.lock().post_signal(crate::signal::SIGPIPE);
    }
}

/// Streams `[ubuf .. ubuf + total_len)` into `fd` in `64 KiB` chunks (`prior_written` tracks earlier `writev` bytes).
fn stream_fd_write_from_user(
    proc: &BsdProcess,
    fd: i32,
    ubuf: u64,
    total_len: usize,
    prior_written: usize,
) -> BsdResult<(usize, bool)> {
    let mut written = 0usize;
    while written < total_len {
        let chunk_len = (total_len - written).min(RW_CHUNK_BYTES);
        let rd_res = proc
            .task
            .vm
            .lock()
            .read_user_bytes(ubuf.saturating_add(written as u64), chunk_len);
        let kbuf = match rd_res {
            Ok(b) => b,
            Err(_) if prior_written + written > 0 => return Ok((written, true)),
            Err(e) => return Err(Errno::from_kern_return(e)),
        };
        let wr_res = proc.fds.lock().write(fd, &kbuf);
        let n = match wr_res {
            Ok(v) => v,
            Err(Errno::Epipe) => {
                post_write_sigpipe_if_needed(proc, fd);
                if prior_written + written > 0 {
                    return Ok((written, true));
                }
                return Err(Errno::Epipe);
            }
            Err(_) if prior_written + written > 0 => return Ok((written, true)),
            Err(e) => return Err(e),
        };
        if fd == 2 && n > 0 {
            crate::sched::ap_preempt::record_pid_fd2_tail(proc.pid, &kbuf[..n]);
        }
        written += n;
        if n < chunk_len {
            return Ok((written, true));
        }
    }
    Ok((written, false))
}

/// Streams `[ubuf .. ubuf + total_len)` into `fd` at `start_off` in `64 KiB` chunks.
fn stream_fd_pwrite_from_user(
    proc: &BsdProcess,
    fd: i32,
    ubuf: u64,
    total_len: usize,
    start_off: usize,
    prior_written: usize,
) -> BsdResult<(usize, bool)> {
    let mut written = 0usize;
    while written < total_len {
        let chunk_len = (total_len - written).min(RW_CHUNK_BYTES);
        let rd_res = proc
            .task
            .vm
            .lock()
            .read_user_bytes(ubuf.saturating_add(written as u64), chunk_len);
        let kbuf = match rd_res {
            Ok(b) => b,
            Err(_) if prior_written + written > 0 => return Ok((written, true)),
            Err(e) => return Err(Errno::from_kern_return(e)),
        };
        let pwr_res = proc
            .fds
            .lock()
            .pwrite(fd, &kbuf, start_off.saturating_add(written));
        let n = match pwr_res {
            Ok(v) => v,
            Err(_) if prior_written + written > 0 => return Ok((written, true)),
            Err(e) => return Err(e),
        };
        written += n;
        if n < chunk_len {
            return Ok((written, true));
        }
    }
    Ok((written, false))
}

impl XnuSyscallRouter {
    pub(super) fn try_handle_fs_rw_vm_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        _stats: &mut SyscallStats,
        _is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
            SYS_SELECT | SYS_SELECT_NOCANCEL | SYS_PSELECT | SYS_PSELECT_NOCANCEL => {
                let is_p = num == SYS_PSELECT || num == SYS_PSELECT_NOCANCEL;
                let (mut ready, wait_ns) = self.evaluate_select(proc, frame, is_p, false)?;
                if ready == 0 && wait_ns > 0 {
                    let deadline = monotonic_ns().saturating_add(wait_ns);
                    while monotonic_ns() < deadline {
                        pump_hw_network_io();
                        if proc.signals.lock().has_deliverable_signal() {
                            return Err(Errno::Eintr);
                        }
                        let (r_now, _) = self.evaluate_select(proc, frame, is_p, false)?;
                        if r_now > 0 {
                            return Ok(r_now);
                        }
                        rxnu_hal::arch::wait_for_interrupt_once();
                    }
                    let (r_final, _) = self.evaluate_select(proc, frame, is_p, true)?;
                    ready = r_final;
                }
                Ok(ready)
            }

            SYS_POLL | SYS_POLL_NOCANCEL => {
                let (mut ready, wait_ns) = self.evaluate_poll(proc, frame)?;
                if ready == 0 && wait_ns > 0 {
                    let deadline = monotonic_ns().saturating_add(wait_ns);
                    while monotonic_ns() < deadline {
                        pump_hw_network_io();
                        if proc.signals.lock().has_deliverable_signal() {
                            return Err(Errno::Eintr);
                        }
                        let (r_now, _) = self.evaluate_poll(proc, frame)?;
                        if r_now > 0 {
                            ready = r_now;
                            break;
                        }
                        rxnu_hal::arch::wait_for_interrupt_once();
                    }
                }
                Ok(ready)
            }

            SYS_LINK => {
                let (src_raw, dst_raw) = {
                    let mut vm = proc.task.vm.lock();
                    let s = vm
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let d = vm
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (s, d)
                };
                let cwd = proc.cwd.lock().clone();
                let src_p = resolve_cwd_path(&cwd, &src_raw)?;
                let dst_p = resolve_cwd_path(&cwd, &dst_raw)?;
                proc.vfs.hard_link(&src_p, &dst_p)?;
                Ok(0)
            }
            SYS_LINKAT => {
                let (src_raw, dst_raw) = {
                    let mut vm = proc.task.vm.lock();
                    let s = vm
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let d = vm
                        .read_user_cstring(frame.arg3_r10, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (s, d)
                };
                let src_p = resolve_dirfd_path(proc, frame.arg0_rdi as i32, &src_raw)?;
                let dst_p = resolve_dirfd_path(proc, frame.arg2_rdx as i32, &dst_raw)?;
                proc.vfs.hard_link(&src_p, &dst_p)?;
                Ok(0)
            }
            SYS_REVOKE => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.revoke_path(&path)?;
                Ok(0)
            }

            SYS_CLOSE | SYS_CLOSE_NOCANCEL => {
                proc.fds.lock().close(frame.arg0_rdi as i32)?;
                pump_hw_network_io();
                Ok(0)
            }
            SYS_GUARDED_CLOSE_NP => {
                let guard_id = if frame.arg1_rsi != 0 {
                    let gb = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.arg1_rsi, 8)
                        .map_err(Errno::from_kern_return)?;
                    u64::from_le_bytes(gb.try_into().unwrap())
                } else {
                    0
                };
                proc.fds
                    .lock()
                    .guarded_close(frame.arg0_rdi as i32, guard_id)?;
                pump_hw_network_io();
                Ok(0)
            }

            SYS_READ | SYS_READ_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let total_len = (frame.arg2_rdx as usize).min(MAX_RW_TOTAL_BYTES);
                if total_len == 0 {
                    let n = { proc.fds.lock().read(fd, &mut []) }?;
                    return Ok(n as i64);
                }
                let mut kbuf = vec![0u8; total_len.min(RW_CHUNK_BYTES)];
                let mut total_read = 0usize;
                while total_read < total_len {
                    let chunk_len = (total_len - total_read).min(RW_CHUNK_BYTES);
                    let rd_res = proc.fds.lock().read(fd, &mut kbuf[..chunk_len]);
                    let n = match rd_res {
                        Ok(v) => v,
                        Err(_) if total_read > 0 => break,
                        Err(e) => return Err(e),
                    };
                    if n > 0 {
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(ubuf.saturating_add(total_read as u64), &kbuf[..n])
                            .map_err(Errno::from_kern_return)?;
                        total_read += n;
                    }
                    if n < chunk_len {
                        break;
                    }
                }
                Ok(total_read as i64)
            }

            SYS_READV | SYS_READV_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let iov_va = frame.arg1_rsi;
                let iovcnt = (frame.arg2_rdx as usize).min(64);
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                let mut kbuf: Vec<u8> = Vec::new();
                'readv_loop: for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(MAX_RW_TOTAL_BYTES);
                    if ilen == 0 {
                        continue;
                    }
                    let need_buf = ilen.min(RW_CHUNK_BYTES);
                    if kbuf.len() < need_buf {
                        kbuf.resize(need_buf, 0);
                    }
                    let mut iov_done = 0usize;
                    while iov_done < ilen {
                        let ask = (ilen - iov_done).min(RW_CHUNK_BYTES);
                        let rd_res = proc.fds.lock().read(fd, &mut kbuf[..ask]);
                        match rd_res {
                            Ok(n) => {
                                if n > 0 {
                                    proc.task
                                        .vm
                                        .lock()
                                        .write_user_bytes(
                                            base.saturating_add(iov_done as u64),
                                            &kbuf[..n],
                                        )
                                        .map_err(Errno::from_kern_return)?;
                                    iov_done += n;
                                    total += n;
                                }
                                if n < ask {
                                    break 'readv_loop;
                                }
                            }
                            Err(_) if total > 0 => break 'readv_loop,
                            Err(e) => return Err(e),
                        }
                    }
                }
                Ok(total as i64)
            }

            SYS_WRITE | SYS_WRITE_NOCANCEL | SYS_GUARDED_WRITE_NP => {
                let fd = frame.arg0_rdi as i32;
                let (guard_opt, ubuf, total_len) = if num == SYS_GUARDED_WRITE_NP {
                    if frame.arg1_rsi == 0 {
                        return Err(Errno::Einval);
                    }
                    let gb = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.arg1_rsi, 8)
                        .map_err(Errno::from_kern_return)?;
                    (
                        Some(u64::from_le_bytes(gb.try_into().unwrap())),
                        frame.arg2_rdx,
                        (frame.arg3_r10 as usize).min(MAX_RW_TOTAL_BYTES),
                    )
                } else {
                    (
                        None,
                        frame.arg1_rsi,
                        (frame.arg2_rdx as usize).min(MAX_RW_TOTAL_BYTES),
                    )
                };
                proc.fds.lock().check_write_syscall_guard(fd, guard_opt)?;
                if total_len == 0 {
                    let wr_res = proc.fds.lock().write(fd, &[]);
                    let n = match wr_res {
                        Ok(v) => v,
                        Err(Errno::Epipe) => {
                            post_write_sigpipe_if_needed(proc, fd);
                            return Err(Errno::Epipe);
                        }
                        Err(e) => return Err(e),
                    };
                    pump_hw_network_io();
                    return Ok(n as i64);
                }
                let (written, _) = stream_fd_write_from_user(proc, fd, ubuf, total_len, 0)?;
                pump_hw_network_io();
                Ok(written as i64)
            }

            SYS_WRITEV | SYS_WRITEV_NOCANCEL | SYS_GUARDED_WRITEV_NP => {
                let fd = frame.arg0_rdi as i32;
                let (guard_opt, iov_va, iovcnt) = if num == SYS_GUARDED_WRITEV_NP {
                    if frame.arg1_rsi == 0 {
                        return Err(Errno::Einval);
                    }
                    let gb = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.arg1_rsi, 8)
                        .map_err(Errno::from_kern_return)?;
                    (
                        Some(u64::from_le_bytes(gb.try_into().unwrap())),
                        frame.arg2_rdx,
                        (frame.arg3_r10 as usize).min(64),
                    )
                } else {
                    (None, frame.arg1_rsi, (frame.arg2_rdx as usize).min(64))
                };
                proc.fds.lock().check_write_syscall_guard(fd, guard_opt)?;
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(MAX_RW_TOTAL_BYTES);
                    if ilen == 0 {
                        continue;
                    }
                    let (n, stop) = stream_fd_write_from_user(proc, fd, base, ilen, total)?;
                    total += n;
                    if stop {
                        break;
                    }
                }
                pump_hw_network_io();
                Ok(total as i64)
            }

            SYS_LSEEK => {
                let pos = proc.fds.lock().lseek(
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi as i64,
                    frame.arg2_rdx as i32,
                )?;
                Ok(pos as i64)
            }

            SYS_MUNMAP => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if len == 0 {
                    return Err(Errno::Einval);
                }
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(len as u64).saturating_add(0xFFF)) & !0xFFFu64;
                let unmap_len = (end - start) as usize;
                crate::macos_cli_clang_git::unmap_and_flush_shared_file_mmaps(
                    proc, start, unmap_len,
                );
                proc.task
                    .vm
                    .lock()
                    .unmap_range(start, unmap_len)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_MPROTECT => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi;
                if len == 0 {
                    return Ok(0);
                }
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(len).saturating_add(0xFFF)) & !0xFFFu64;
                proc.task
                    .vm
                    .lock()
                    .mprotect_region_raw(
                        start,
                        (end - start) as usize,
                        (frame.arg2_rdx as i32) & 0x07,
                    )
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_MADVISE => proc
                .vfs
                .phase22
                .vm_madvise_mincore
                .handle_sys_madvise(proc, frame),
            SYS_MINCORE => proc
                .vfs
                .phase22
                .vm_madvise_mincore
                .handle_sys_mincore(proc, frame),
            SYS_MLOCK => proc
                .vfs
                .phase22
                .vm_madvise_mincore
                .handle_sys_mlock(proc, frame),
            SYS_MUNLOCK => proc
                .vfs
                .phase22
                .vm_madvise_mincore
                .handle_sys_munlock(proc, frame),
            SYS_MSYNC | SYS_MSYNC_NOCANCEL => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                let range_opt = if len > 0 { Some((addr, len)) } else { None };
                crate::macos_cli_clang_git::flush_shared_file_mmaps_range(proc, range_opt);
                proc.vfs.flush_mounted_volumes()?;
                Ok(0)
            }

            SYS_FTRUNCATE => {
                proc.fds
                    .lock()
                    .ftruncate(frame.arg0_rdi as i32, frame.arg1_rsi as usize)?;
                Ok(0)
            }
            SYS_TRUNCATE => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let fd = proc.fds.lock().open(&path, 0x0002)?;
                let res = proc.fds.lock().ftruncate(fd, frame.arg1_rsi as usize);
                let _ = proc.fds.lock().close(fd);
                res?;
                Ok(0)
            }

            SYS_PREAD | SYS_PREAD_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(MAX_RW_TOTAL_BYTES);
                if (frame.arg3_r10 as i64) < 0 {
                    return Err(Errno::Einval);
                }
                let off = frame.arg3_r10 as usize;
                if len == 0 {
                    let _ = { proc.fds.lock().pread(fd, &mut [], off) }?;
                    return Ok(0);
                }
                let mut kchunk = [0u8; 4096];
                let mut total = 0usize;
                while total < len {
                    let ask = (len - total).min(kchunk.len());
                    let prd_res = proc
                        .fds
                        .lock()
                        .pread(fd, &mut kchunk[..ask], off.saturating_add(total));
                    let n = match prd_res {
                        Ok(v) => v,
                        Err(_) if total > 0 => break,
                        Err(e) => return Err(e),
                    };
                    if n == 0 {
                        break;
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ubuf.saturating_add(total as u64), &kchunk[..n])
                        .map_err(Errno::from_kern_return)?;
                    total += n;
                    if n < ask {
                        break;
                    }
                }
                Ok(total as i64)
            }

            SYS_PWRITE | SYS_PWRITE_NOCANCEL | SYS_GUARDED_PWRITE_NP => {
                let fd = frame.arg0_rdi as i32;
                let (guard_opt, ubuf, total_len, off) = if num == SYS_GUARDED_PWRITE_NP {
                    if frame.arg1_rsi == 0 {
                        return Err(Errno::Einval);
                    }
                    let gb = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.arg1_rsi, 8)
                        .map_err(Errno::from_kern_return)?;
                    (
                        Some(u64::from_le_bytes(gb.try_into().unwrap())),
                        frame.arg2_rdx,
                        (frame.arg3_r10 as usize).min(MAX_RW_TOTAL_BYTES),
                        frame.arg4_r8 as usize,
                    )
                } else {
                    (
                        None,
                        frame.arg1_rsi,
                        (frame.arg2_rdx as usize).min(MAX_RW_TOTAL_BYTES),
                        frame.arg3_r10 as usize,
                    )
                };
                proc.fds.lock().check_write_syscall_guard(fd, guard_opt)?;
                if total_len == 0 {
                    let n = { proc.fds.lock().pwrite(fd, &[], off) }?;
                    return Ok(n as i64);
                }
                let (written, _) = stream_fd_pwrite_from_user(proc, fd, ubuf, total_len, off, 0)?;
                Ok(written as i64)
            }

            SYS_PREADV | SYS_PREADV_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let iov_va = frame.arg1_rsi;
                let raw_iovcnt = frame.arg2_rdx as i32;
                if raw_iovcnt <= 0 || (frame.arg3_r10 as i64) < 0 {
                    return Err(Errno::Einval);
                }
                let iovcnt = (raw_iovcnt as usize).min(64);
                let mut off = frame.arg3_r10 as usize;
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut kchunk = [0u8; 4096];
                let mut total = 0usize;
                let mut saw_nonempty = false;
                'iov_loop: for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let raw_ilen = u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize;
                    let ilen = raw_ilen.min(MAX_RW_TOTAL_BYTES);
                    if ilen == 0 {
                        continue;
                    }
                    saw_nonempty = true;
                    let mut iov_done = 0usize;
                    while iov_done < ilen {
                        let ask = (ilen - iov_done).min(kchunk.len());
                        let prd_res = proc.fds.lock().pread(fd, &mut kchunk[..ask], off);
                        let n = match prd_res {
                            Ok(v) => v,
                            Err(_) if total > 0 => break 'iov_loop,
                            Err(e) => return Err(e),
                        };
                        if n > 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(
                                    base.saturating_add(iov_done as u64),
                                    &kchunk[..n],
                                )
                                .map_err(Errno::from_kern_return)?;
                            off = off.saturating_add(n);
                            iov_done += n;
                            total += n;
                        }
                        if n < ask {
                            break 'iov_loop;
                        }
                    }
                    if raw_ilen > ilen {
                        break 'iov_loop;
                    }
                }
                if !saw_nonempty {
                    let _ = { proc.fds.lock().pread(fd, &mut [], off) }?;
                }
                Ok(total as i64)
            }
            SYS_PWRITEV | SYS_PWRITEV_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                proc.fds.lock().check_write_syscall_guard(fd, None)?;
                let iov_va = frame.arg1_rsi;
                let iovcnt = (frame.arg2_rdx as usize).min(64);
                let mut off = frame.arg3_r10 as usize;
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(MAX_RW_TOTAL_BYTES);
                    if ilen == 0 {
                        continue;
                    }
                    let (n, stop) =
                        stream_fd_pwrite_from_user(proc, fd, base, ilen, off, total)?;
                    off = off.saturating_add(n);
                    total += n;
                    if stop {
                        break;
                    }
                }
                Ok(total as i64)
            }

            _ => {
                handled = false;
                Ok(0)
            }
        })();
        if handled { Some(res) } else { None }
    }
}
