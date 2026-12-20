#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — select/poll evaluation helpers.

use super::*;

impl XnuSyscallRouter {
    pub fn evaluate_select_timeout_opt(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_pselect: bool,
        write_zero_on_empty: bool,
    ) -> BsdResult<(i64, Option<u64>)> {
        pump_hw_network_io();
        let raw_nfds = frame.arg0_rdi as i32;
        if !(0..=1024).contains(&raw_nfds) {
            return Err(Errno::Einval);
        }
        let nfds = raw_nfds as usize;
        let rfds_va = frame.arg1_rsi;
        let wfds_va = frame.arg2_rdx;
        let efds_va = frame.arg3_r10;
        let timeout_va = frame.arg4_r8;

        let wait_opt = if timeout_va == 0 {
            None
        } else {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(timeout_va, 16)
                .map_err(Errno::from_kern_return)?;
            let sec_i64 = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            if sec_i64 < 0 {
                return Err(Errno::Einval);
            }
            let sec = sec_i64 as u64;
            let sub_ns = if is_pselect {
                let nsec_i64 = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                if !(0..1_000_000_000).contains(&nsec_i64) {
                    return Err(Errno::Einval);
                }
                nsec_i64 as u64
            } else {
                let usec_i32 = i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
                if !(0..1_000_000).contains(&usec_i32) {
                    return Err(Errno::Einval);
                }
                (usec_i32 as u64).saturating_mul(1_000)
            };
            Some(sec.saturating_mul(1_000_000_000).saturating_add(sub_ns))
        };

        let nbytes = ((nfds + 31) / 32) * 4;
        if nbytes == 0 {
            return Ok((0, wait_opt));
        }

        let (in_r, in_w, in_e) = {
            let mut vm = proc.task.vm.lock();
            let r = if rfds_va != 0 {
                vm.read_user_bytes(rfds_va, nbytes)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            let w = if wfds_va != 0 {
                vm.read_user_bytes(wfds_va, nbytes)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            let e = if efds_va != 0 {
                vm.read_user_bytes(efds_va, nbytes)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            (r, w, e)
        };

        let mut out_r = vec![0u8; nbytes];
        let mut out_w = vec![0u8; nbytes];
        let out_e = vec![0u8; nbytes];
        let mut total_bits = 0i64;

        {
            let fds_guard = proc.fds.lock();
            for fd in 0..nfds {
                let b_idx = fd / 8;
                let bit = 1u8 << (fd % 8);
                let want_r = !in_r.is_empty() && (in_r[b_idx] & bit) != 0;
                let want_w = !in_w.is_empty() && (in_w[b_idx] & bit) != 0;
                let want_e = !in_e.is_empty() && (in_e[b_idx] & bit) != 0;
                if !(want_r || want_w || want_e) {
                    continue;
                }
                let _ = fds_guard.get_fd_flags(fd as i32)?;
                let (rd_ok, wr_ok) = fds_guard.poll_select_readiness(fd as i32);
                if want_r && rd_ok {
                    out_r[b_idx] |= bit;
                    total_bits += 1;
                }
                if want_w && wr_ok {
                    out_w[b_idx] |= bit;
                    total_bits += 1;
                }
            }
        }

        if total_bits > 0 || write_zero_on_empty || wait_opt == Some(0) {
            let mut vm = proc.task.vm.lock();
            if rfds_va != 0 {
                vm.write_user_bytes(rfds_va, &out_r)
                    .map_err(Errno::from_kern_return)?;
            }
            if wfds_va != 0 {
                vm.write_user_bytes(wfds_va, &out_w)
                    .map_err(Errno::from_kern_return)?;
            }
            if efds_va != 0 {
                vm.write_user_bytes(efds_va, &out_e)
                    .map_err(Errno::from_kern_return)?;
            }
        }
        Ok((total_bits, wait_opt))
    }

    pub fn evaluate_select(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_pselect: bool,
        write_zero_on_empty: bool,
    ) -> BsdResult<(i64, u64)> {
        let (bits, wait_opt) =
            self.evaluate_select_timeout_opt(proc, frame, is_pselect, write_zero_on_empty)?;
        Ok((bits, wait_opt.unwrap_or(5_000_000_000)))
    }

    pub fn evaluate_poll_timeout_opt(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<(i64, Option<u64>)> {
        pump_hw_network_io();
        let fds_va = frame.arg0_rdi;
        let nfds = (frame.arg1_rsi as usize).min(1024);
        let timeout_ms = frame.arg2_rdx as i32;
        let wait_opt = if timeout_ms < 0 {
            None
        } else {
            Some((timeout_ms as u64).saturating_mul(1_000_000))
        };
        if nfds == 0 {
            return Ok((0, wait_opt));
        }
        let mut raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(fds_va, nfds * 8)
            .map_err(Errno::from_kern_return)?;
        let mut ready_cnt = 0i64;
        {
            let fds_guard = proc.fds.lock();
            for chunk in raw.chunks_exact_mut(8) {
                let fd = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let events = i16::from_le_bytes([chunk[4], chunk[5]]);
                let mut revents = 0i16;
                if fd >= 0 {
                    revents = fds_guard.poll_fd_revents(fd, events);
                }
                chunk[6..8].copy_from_slice(&revents.to_le_bytes());
                if revents != 0 {
                    ready_cnt += 1;
                }
            }
        }
        proc.task
            .vm
            .lock()
            .write_user_bytes(fds_va, &raw)
            .map_err(Errno::from_kern_return)?;
        Ok((ready_cnt, wait_opt))
    }

    pub fn evaluate_poll(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<(i64, u64)> {
        let (cnt, wait_opt) = self.evaluate_poll_timeout_opt(proc, frame)?;
        Ok((cnt, wait_opt.unwrap_or(5_000_000_000)))
    }
}
