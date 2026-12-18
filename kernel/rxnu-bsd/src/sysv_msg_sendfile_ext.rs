#![forbid(unsafe_code)]

//! Stage M97 (`v18.2.0`) — Darwin Zero-Copy `#337 sendfile` (`sf_hdtr` Header/Trailer
//! Scatter-Gather Framing) & `sysctl kern.sysv_msg_sendfile_summary` (`[1, 178]`) Formatter.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use super::SysvMsgSendfileSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::signal::SIGPIPE;
use crate::sysv_msg_sendfile_consts::*;
use crate::vfs::{pump_hw_network_io, O_RDONLY, O_WRONLY};

impl SysvMsgSendfileSubsystem {
    fn append_user_iovecs(
        proc: &BsdProcess,
        iov_va: u64,
        cnt: i32,
        out_frame: &mut Vec<u8>,
    ) -> BsdResult<()> {
        if cnt < 0 || (cnt as usize) > SENDFILE_MAX_IOVECS {
            return Err(Errno::Einval);
        }
        if cnt == 0 {
            return Ok(());
        }
        if iov_va == 0 {
            return Err(Errno::Einval);
        }
        let count = cnt as usize;
        let raw_iovs = Self::read_user(proc, iov_va, count * SENDFILE_IOVEC64_WIRE_LEN)?;
        for chunk in raw_iovs.chunks_exact(SENDFILE_IOVEC64_WIRE_LEN) {
            let iov = SendfileIoVec64Wire::decode(chunk).ok_or(Errno::Einval)?;
            let seg_len = usize::try_from(iov.iov_len).map_err(|_| Errno::Einval)?;
            if seg_len == 0 {
                continue;
            }
            if iov.iov_base == 0 {
                return Err(Errno::Efault);
            }
            let next_total = out_frame
                .len()
                .checked_add(seg_len)
                .ok_or(Errno::Emsgsize)?;
            if next_total > SENDFILE_MAX_FRAME_BYTES {
                return Err(Errno::Emsgsize);
            }
            let seg = Self::read_user(proc, iov.iov_base, seg_len)?;
            out_frame.extend_from_slice(&seg);
        }
        Ok(())
    }

    /// Handles Darwin `#337 sendfile(int fd, int s, off_t offset, off_t *len, struct sf_hdtr *hdtr, int flags)`.
    pub fn handle_sys_sendfile(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let s = frame.arg1_rsi as i32;
        let offset = frame.arg2_rdx as i64;
        let nbytes_ptr_va = frame.arg3_r10;
        let hdtr_va = frame.arg4_r8;
        let flags = frame.arg5_r9 as i32;

        if offset < 0 || nbytes_ptr_va == 0 || flags != 0 {
            return Err(Errno::Einval);
        }

        let sid_opt = {
            let fg = proc.fds.lock();
            fg.check_write_syscall_guard(s, None)?;
            if (fg.get_fd_flags(s)? & 0x3) == O_RDONLY {
                return Err(Errno::Ebadf);
            }
            if fg.get_vsock_id(s).is_some() {
                None
            } else {
                Some(fg.get_socket_id(s)?)
            }
        };

        let raw_req = Self::read_user(proc, nbytes_ptr_va, 8)?;
        let requested_len = i64::from_le_bytes([
            raw_req[0], raw_req[1], raw_req[2], raw_req[3], raw_req[4], raw_req[5], raw_req[6],
            raw_req[7],
        ]);
        if requested_len < 0 {
            return Err(Errno::Einval);
        }

        let hdtr_opt = if hdtr_va != 0 {
            let raw_hdtr = Self::read_user(proc, hdtr_va, SF_HDTR64_WIRE_LEN)?;
            let hdtr = SfHdtr64Wire::decode(&raw_hdtr).ok_or(Errno::Einval)?;
            if hdtr.hdr_cnt < 0
                || hdtr.trl_cnt < 0
                || (hdtr.hdr_cnt as usize) > SENDFILE_MAX_IOVECS
                || (hdtr.trl_cnt as usize) > SENDFILE_MAX_IOVECS
                || (hdtr.hdr_cnt > 0 && hdtr.headers_va == 0)
                || (hdtr.trl_cnt > 0 && hdtr.trailers_va == 0)
            {
                return Err(Errno::Einval);
            }
            Some(hdtr)
        } else {
            None
        };

        let file_bytes = {
            let fg = proc.fds.lock();
            if (fg.get_fd_flags(fd)? & 0x3) == O_WRONLY {
                return Err(Errno::Ebadf);
            }
            match fg.get_regular_file_bytes(fd) {
                Ok(bytes) => bytes,
                Err(Errno::Ebadf) => return Err(Errno::Ebadf),
                Err(_) => return Err(Errno::Enotsup),
            }
        };

        let mut out_frame = Vec::new();
        if let Some(hdtr) = hdtr_opt {
            Self::append_user_iovecs(proc, hdtr.headers_va, hdtr.hdr_cnt, &mut out_frame)?;
        }

        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start < file_bytes.len() {
            let avail = file_bytes.len() - start;
            let take = if requested_len == 0 {
                avail
            } else {
                avail.min(usize::try_from(requested_len).unwrap_or(usize::MAX))
            };
            let next_total = out_frame.len().checked_add(take).ok_or(Errno::Emsgsize)?;
            if next_total > SENDFILE_MAX_FRAME_BYTES {
                return Err(Errno::Emsgsize);
            }
            out_frame.extend_from_slice(&file_bytes[start..start + take]);
        }

        if let Some(hdtr) = hdtr_opt {
            Self::append_user_iovecs(proc, hdtr.trailers_va, hdtr.trl_cnt, &mut out_frame)?;
        }

        let mut sent = 0usize;
        let write_res: BsdResult<()> = if out_frame.is_empty() {
            let r = if let Some(sid) = sid_opt {
                if proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid) {
                    proc.vfs
                        .net_stack
                        .sendto_v6(sid, &[], None)
                        .map(|_| ())
                        .map_err(Errno::from_net_error)
                } else {
                    proc.fds.lock().write(s, &[]).map(|_| ())
                }
            } else {
                proc.fds.lock().write(s, &[]).map(|_| ())
            };
            if matches!(r, Err(Errno::Epipe)) {
                let _ = proc.signals.lock().post_signal(SIGPIPE);
            }
            r
        } else {
            let mut err_opt: Option<Errno> = None;
            while sent < out_frame.len() {
                let step = if let Some(sid) = sid_opt {
                    if proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid) {
                        proc.vfs
                            .net_stack
                            .sendto_v6(sid, &out_frame[sent..], None)
                            .map_err(Errno::from_net_error)
                    } else {
                        proc.fds.lock().write(s, &out_frame[sent..])
                    }
                } else {
                    proc.fds.lock().write(s, &out_frame[sent..])
                };
                match step {
                    Ok(0) => break,
                    Ok(n) => sent += n,
                    Err(e) => {
                        if e == Errno::Epipe {
                            let _ = proc.signals.lock().post_signal(SIGPIPE);
                        }
                        err_opt = Some(e);
                        break;
                    }
                }
            }
            match err_opt {
                Some(e) => Err(e),
                None => Ok(()),
            }
        };

        pump_hw_network_io();

        let reported = (sent as i64).to_le_bytes();
        Self::write_user(proc, nbytes_ptr_va, &reported)?;
        write_res?;

        self.sendfile_calls.fetch_add(1, Ordering::Relaxed);
        self.sendfile_bytes
            .fetch_add(out_frame.len() as u64, Ordering::Relaxed);
        Ok(0)
    }

    /// Formats `sysctl kern.sysv_msg_sendfile_summary` (`[1, 178]`) telemetry snapshot.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "active_msqs={} msqs_created={} msgs_sent={} msgs_rcvd={} sendfile_calls={} sendfile_bytes={}",
            self.active_msqs_count(),
            self.queues_created.load(Ordering::Relaxed),
            self.msgs_sent.load(Ordering::Relaxed),
            self.msgs_rcvd.load(Ordering::Relaxed),
            self.sendfile_calls.load(Ordering::Relaxed),
            self.sendfile_bytes.load(Ordering::Relaxed),
        )
    }
}
