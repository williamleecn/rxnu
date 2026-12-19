#![forbid(unsafe_code)]

//! `/dev/vcrypto0` Cipher/Digest Execution (`VCRYPTO_IOC_EXEC_OP`), `ioctl` Dispatch,
//! & Lock-Free `SeqLock` Telemetry (`sysctl [1, 175]`).

use alloc::string::String;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::*;

impl VirtioCryptoSubsystem {
    /// Executes a `VcryptoExecOpWire` digest, MAC, or symmetric cipher request (`0xC248_4B04`).
    pub fn execute_op_wire(&self, req: &mut VcryptoExecOpWire) -> BsdResult<()> {
        let len = req.data_len as usize;
        if len > VCRYPTO_MAX_DATA_LEN || req.op > VCRYPTO_OP_DIGEST {
            return Err(Errno::Einval);
        }

        let session_opt = if req.session_id != 0 {
            Some(
                *self
                    .sessions
                    .read()
                    .get(&req.session_id)
                    .ok_or(Errno::Enoent)?,
            )
        } else {
            None
        };

        let effective_algo = if req.algo == 0 {
            session_opt.map(|s| s.algo).ok_or(Errno::Einval)?
        } else {
            req.algo
        };

        let is_cipher: bool;
        match effective_algo {
            VCRYPTO_ALGO_SHA256 => {
                if req.op == VCRYPTO_OP_DECRYPT {
                    return Err(Errno::Einval);
                }
                if let Some(sess) = session_opt {
                    if sess.algo != VCRYPTO_ALGO_SHA256 {
                        return Err(Errno::Einval);
                    }
                }
                req.digest = rxnu_crypto::sha256(&req.input[..len]);
                req.output.fill(0);
                req.out_len = VCRYPTO_SHA256_DIGEST_LEN as u32;
                req.algo = VCRYPTO_ALGO_SHA256;
                is_cipher = false;
            }
            VCRYPTO_ALGO_HMAC_SHA256 => {
                if req.op == VCRYPTO_OP_DECRYPT {
                    return Err(Errno::Einval);
                }
                let sess = session_opt.ok_or(Errno::Einval)?;
                let key_len = sess.key_len as usize;
                if sess.algo != VCRYPTO_ALGO_HMAC_SHA256
                    || key_len == 0
                    || key_len > VCRYPTO_MAX_KEY_LEN
                {
                    return Err(Errno::Einval);
                }
                req.digest = rxnu_crypto::hmac_sha256(&sess.key[..key_len], &req.input[..len]);
                req.output.fill(0);
                req.out_len = VCRYPTO_SHA256_DIGEST_LEN as u32;
                req.algo = VCRYPTO_ALGO_HMAC_SHA256;
                is_cipher = false;
            }
            VCRYPTO_ALGO_AES_256_CTR => {
                if !matches!(req.op, VCRYPTO_OP_ENCRYPT | VCRYPTO_OP_DECRYPT) {
                    return Err(Errno::Einval);
                }
                let sess = session_opt.ok_or(Errno::Einval)?;
                if sess.algo != VCRYPTO_ALGO_AES_256_CTR
                    || (sess.key_len as usize) != VCRYPTO_AES_256_KEY_LEN
                {
                    return Err(Errno::Einval);
                }

                req.output.fill(0);
                req.digest.fill(0);
                let hw_hook = *GLOBAL_HW_VCRYPTO_HOOK.lock();
                let mut used_hw = false;
                if let Some(hook_fn) = hw_hook {
                    if let Some(hw_out) = hook_fn(
                        req.op,
                        VCRYPTO_ALGO_AES_256_CTR,
                        &sess.key[..VCRYPTO_AES_256_KEY_LEN],
                        &req.iv,
                        &req.input[..len],
                    ) {
                        if hw_out.len() == len {
                            req.output[..len].copy_from_slice(&hw_out);
                            used_hw = true;
                        }
                    }
                }
                if !used_hw {
                    apply_sha256_ctr_keystream(
                        &sess.key,
                        &req.iv,
                        &req.input[..len],
                        &mut req.output[..len],
                    );
                }
                req.out_len = len as u32;
                req.algo = VCRYPTO_ALGO_AES_256_CTR;
                is_cipher = true;
            }
            _ => return Err(Errno::Einval),
        }

        let active_sessions = self.sessions.read().len() as u64;
        let hw_hook_present = has_hw_vcrypto_pci();
        let mut m = self.meta.lock();
        if is_cipher {
            m.snap.cipher_ops = m.snap.cipher_ops.saturating_add(1);
        } else {
            m.snap.hash_ops = m.snap.hash_ops.saturating_add(1);
        }
        m.snap.bytes_processed = m.snap.bytes_processed.saturating_add(len as u64);
        m.snap.active_sessions = active_sessions;
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
        Ok(())
    }

    /// Handles Darwin character device `ioctl` commands on `/dev/vcrypto0`:
    /// - `VCRYPTO_IOC_GET_INFO` (`0x4018_4B01`)
    /// - `VCRYPTO_IOC_CREATE_SESSION` (`0xC030_4B02`)
    /// - `VCRYPTO_IOC_DESTROY_SESSION` (`0x8008_4B03`)
    /// - `VCRYPTO_IOC_EXEC_OP` (`0xC248_4B04`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            VCRYPTO_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.encode_info_wire();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VCRYPTO_IOC_CREATE_SESSION => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VCRYPTO_SESSION_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = VcryptoSessionWire::decode(&raw).ok_or(Errno::Einval)?;
                self.create_session_wire(&mut req)?;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VCRYPTO_IOC_DESTROY_SESSION => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VCRYPTO_DESTROY_SESSION_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let session_id = decode_session_id_wire(&raw).ok_or(Errno::Einval)?;
                self.destroy_session_id(session_id)?;
                Ok(0)
            }
            VCRYPTO_IOC_EXEC_OP => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VCRYPTO_EXEC_OP_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = VcryptoExecOpWire::decode(&raw).ok_or(Errno::Einval)?;
                self.execute_op_wire(&mut req)?;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Alias matching `(cmd, arg_va, proc)` argument ordering across VirtIO character device subsystems.
    #[inline]
    pub fn ioctl_dev_vcrypto0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> VcryptoTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Lock-free `SeqLock` sequence counter read.
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Lock-free `SeqLock`-backed telemetry summary for `sysctl [1, 175]` (`kern.virtio_crypto_summary`).
    pub fn telemetry_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_vcrypto_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }
}
