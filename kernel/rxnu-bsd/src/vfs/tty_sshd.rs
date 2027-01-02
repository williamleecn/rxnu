#![forbid(unsafe_code)]

//! Stage M39/M44 TTY, Console & Ephemeral OpenSSH Provisioning on `RamFs`.

use super::*;
#[path = "tty_sshd_p64.rs"]
mod tty_sshd_p64;
pub use tty_sshd_p64::*;

impl RamFs {
    /// Writes bytes to `/dev/ttyv0` (`VtConsole`), formatting via `vt0_pty` (`ONLCR`) and rendering
    /// directly onto the UEFI GOP `1280x800` `Vt100FramebufferConsole` (`160x49` cells)!
    pub fn write_vt0_console(&self, src: &[u8]) -> BsdResult<usize> {
        let _ = self.vt0_pty.write_slave(src)?;
        let formatted = self.vt0_pty.drain_echo_bytes();
        self.vt_capture.write().extend_from_slice(&formatted);
        if HAS_VT_CONSOLE_HOOK.load(Ordering::Acquire) {
            if let Some(cb) = *GLOBAL_VT_CONSOLE_HOOK.read() {
                cb(&formatted);
            }
        }
        Ok(src.len())
    }

    /// Drains queued USB/VirtIO HID keyboard events into `/dev/ttyv0` (`vt0_pty` line discipline),
    /// echoing characters onto GOP `Vt100FramebufferConsole` and dispatching `SIGINT`/`SIGTSTP`!
    pub fn pump_hid_into_vt0_console(&self) -> usize {
        let mut raw_ev = [0u8; 16];
        let mut injected = 0usize;
        while self.default_hid.read_wire_bytes(&mut raw_ev) == 16 {
            let ev_type = u16::from_le_bytes([raw_ev[8], raw_ev[9]]);
            let code = u16::from_le_bytes([raw_ev[10], raw_ev[11]]);
            let val = i32::from_le_bytes([raw_ev[12], raw_ev[13], raw_ev[14], raw_ev[15]]);
            let translated = {
                let mut st = self.hid_kbd_state.write();
                translate_hid_key_to_tty_bytes(&mut st, ev_type, code, val)
            };
            if let Some(pkt) = translated {
                let len = pkt[0] as usize;
                if let Ok((_, sigs)) = self.vt0_pty.write_master_with_signals(&pkt[1..1 + len]) {
                    let echo_bytes = self.vt0_pty.drain_echo_bytes();
                    if !echo_bytes.is_empty() {
                        self.vt_capture.write().extend_from_slice(&echo_bytes);
                        if HAS_VT_CONSOLE_HOOK.load(Ordering::Acquire) {
                            if let Some(cb) = *GLOBAL_VT_CONSOLE_HOOK.read() {
                                cb(&echo_bytes);
                            }
                        }
                    }
                    for (pgid, signo) in sigs {
                        let _ = self.signal_process_group(pgid, signo);
                    }
                    injected += len;
                }
            }
        }
        injected
    }

    pub fn vt0_captured_output(&self) -> Vec<u8> {
        self.vt_capture.read().clone()
    }

    /// Provisions ephemeral CSPRNG Ed25519 `openssh-key-v1` host & client keys when not already
    /// supplied by the rootfs image (`BaseSystem_15.2_rxnu.img` `RXNUOVL1` overlay).
    /// Static userland configs (`sshd_config_rxnu`, `passwd`, `master.passwd`, `group`) live in
    /// `rootfs/common/private/etc/` rather than being hardcoded in the kernel boot path.
    pub fn provision_ephemeral_ssh_keys_if_missing(&self, seed: [u8; 32]) {
        for d in [
            "/private",
            "/private/var",
            "/private/var/empty",
            "/private/var/run",
            "/private/var/root",
            "/private/var/root/.ssh",
            "/private/etc",
            "/private/etc/ssh",
        ] {
            let _ = self.mkdir(d);
        }
        if self.stat_path_ex("/private/etc/ssh/ssh_host_ed25519_key", true).is_err() {
            let (priv_pem, pub_txt) =
                generate_openssh_ed25519_keypair(seed, "host@rxnu-q35.local");
            let _ = self.insert_file_with_mode(
                "/private/etc/ssh/ssh_host_ed25519_key",
                0o100600,
                priv_pem,
            );
            let _ = self.insert_file_with_mode(
                "/private/etc/ssh/ssh_host_ed25519_key.pub",
                0o100644,
                pub_txt,
            );
        }

        if self.stat_path_ex("/private/var/root/.ssh/id_ed25519", true).is_err() {
            let mut client_seed = [0u8; 32];
            for (i, slot) in client_seed.iter_mut().enumerate() {
                *slot = seed[i] ^ 0xA5 ^ (i as u8).wrapping_mul(17);
            }
            let (cli_priv_pem, cli_pub_txt) =
                generate_openssh_ed25519_keypair(client_seed, "root@rxnu-q35.local");
            let _ = self.insert_file_with_mode(
                "/private/var/root/.ssh/id_ed25519",
                0o100600,
                cli_priv_pem,
            );
            let _ = self.insert_file_with_mode(
                "/private/var/root/.ssh/id_ed25519.pub",
                0o100644,
                cli_pub_txt.clone(),
            );
            if self.stat_path_ex("/private/var/root/.ssh/authorized_keys", true).is_err() {
                let _ = self.insert_file_with_mode(
                    "/private/var/root/.ssh/authorized_keys",
                    0o100600,
                    cli_pub_txt,
                );
            }
        }
    }

    /// Bare-`RamFs` convenience helper (used by diskless unit tests) that provisions ephemeral
    /// Ed25519 keys plus minimal OpenSSH/passwd fallback files only when absent from the VFS.
    pub fn provision_openssh_server_config(&self, seed: [u8; 32]) {
        self.provision_ephemeral_ssh_keys_if_missing(seed);
        if self.stat_path_ex("/private/etc/ssh/sshd_config_rxnu", true).is_err() {
            let cfg = b"Port 22\n\
Port 2222\n\
ListenAddress 0.0.0.0\n\
HostKey /private/etc/ssh/ssh_host_ed25519_key\n\
AuthorizedKeysFile /private/var/root/.ssh/authorized_keys\n\
PubkeyAuthentication yes\n\
UsePAM no\n\
UseDNS no\n\
PermitRootLogin yes\n\
PasswordAuthentication yes\n\
PermitEmptyPasswords yes\n\
StrictModes no\n\
PidFile /private/var/run/sshd.pid\n";
            let _ = self.insert_file_with_mode(
                "/private/etc/ssh/sshd_config_rxnu",
                0o100644,
                cfg.to_vec(),
            );
        }
        if self.stat_path_ex("/private/etc/passwd", true).is_err() {
            let passwd = b"nobody:*:-2:-2:Unprivileged User:/var/empty:/usr/bin/false
root:*:0:0:System Administrator:/var/root:/bin/sh
daemon:*:1:1:System Services:/var/root:/usr/bin/false
_sshd:*:75:75:sshd Privilege separation:/var/empty:/usr/bin/false
sshd:*:75:75:sshd Privilege separation:/var/empty:/usr/bin/false
";
            let _ = self.insert_file_with_mode("/private/etc/passwd", 0o100644, passwd.to_vec());
        }
        if self.stat_path_ex("/private/etc/master.passwd", true).is_err() {
            let master_passwd = b"nobody:*:-2:-2::0:0:Unprivileged User:/var/empty:/usr/bin/false
root::0:0::0:0:System Administrator:/var/root:/bin/sh
daemon:*:1:1::0:0:System Services:/var/root:/usr/bin/false
_sshd:*:75:75::0:0:sshd Privilege separation:/var/empty:/usr/bin/false
sshd:*:75:75::0:0:sshd Privilege separation:/var/empty:/usr/bin/false
";
            let _ = self.insert_file_with_mode(
                "/private/etc/master.passwd",
                0o100600,
                master_passwd.to_vec(),
            );
        }
        if self.stat_path_ex("/private/etc/group", true).is_err() {
            let group = b"nobody:*:-2:
wheel:*:0:root
daemon:*:1:root
_sshd:*:75:
sshd:*:75:
";
            let _ = self.insert_file_with_mode("/private/etc/group", 0o100644, group.to_vec());
        }
    }
}

impl RamFs {
    /// Returns queued unread non-signal bytes currently buffered for `/dev/console`.
    pub fn console_rx_available(&self) -> usize {
        self.console_rx_fifo.read().len()
    }

    /// Processes a single incoming serial console byte through `/dev/console` `ISIG` line discipline:
    /// immediately posts `SIGINT` (`0x03`), `SIGQUIT` (`0x1C`), or `SIGTSTP` (`0x1A`) to the active
    /// foreground process group (`console_pty.foreground_pgid()`), or queues normal input in `console_rx_fifo`.
    pub fn ingest_console_serial_byte(&self, b: u8) -> bool {
        let tio = self.console_pty.get_termios();
        let isig = (tio.c_lflag & crate::ipc_tty::ISIG) != 0;
        let echo = (tio.c_lflag & crate::ipc_tty::ECHO) != 0;
        let echoctl = (tio.c_lflag & crate::ipc_tty::ECHOCTL) != 0;
        let noflsh = (tio.c_lflag & crate::ipc_tty::NOFLSH) != 0;
        let cc_intr = tio.c_cc[crate::ipc_tty::VINTR];
        let cc_quit = tio.c_cc[crate::ipc_tty::VQUIT];
        let cc_susp = tio.c_cc[crate::ipc_tty::VSUSP];

        let mut sig_to_send: Option<(u32, &[u8])> = None;
        if isig && cc_intr != crate::ipc_tty::POSIX_VDISABLE && b == cc_intr {
            sig_to_send = Some((crate::signal::SIGINT, if echoctl { b"^C\r\n" } else { b"\r\n" }));
        } else if isig && cc_quit != crate::ipc_tty::POSIX_VDISABLE && b == cc_quit {
            sig_to_send = Some((crate::signal::SIGQUIT, if echoctl { b"^\\\r\n" } else { b"\r\n" }));
        } else if isig && cc_susp != crate::ipc_tty::POSIX_VDISABLE && b == cc_susp {
            sig_to_send = Some((crate::signal::SIGTSTP, if echoctl { b"^Z\r\n" } else { b"\r\n" }));
        }

        if let Some((signo, echo_bytes)) = sig_to_send {
            if !noflsh {
                self.console_rx_fifo.write().clear();
            }
            if echo && self.echo_to_serial {
                if let Ok(s) = core::str::from_utf8(echo_bytes) {
                    rxnu_hal::kprint!("{}", s);
                }
            }
            let mut fg = self.console_pty.foreground_pgid();
            if fg <= 1 || !self.is_pgid_alive(fg) {
                // Fallback for non-job-control console child processes: find highest active non-PID-1 pgid
                let g = self.proc_signals.read();
                if let Some(best_pg) = g
                    .iter()
                    .filter(|(&pid, m)| pid > 1 && m.sigs.strong_count() > 0)
                    .map(|(_, m)| m.pgid.load(Ordering::Acquire))
                    .filter(|&pg| pg > 1)
                    .max()
                {
                    fg = best_pg;
                }
            }
            let _ = self.signal_process_group(fg, signo);
            return true;
        }

        let mut q = self.console_rx_fifo.write();
        if q.len() < 65536 {
            q.push_back(b);
        }
        false
    }

    /// Drains COM1 UART RX FIFO on timer ticks & idle loops so `Ctrl+C` (`SIGINT`) interrupts
    /// foreground processes (`ping`, `sleep`, etc.) immediately even when no process calls `read(/dev/console)`!
    pub fn poll_console_serial_rx(&self) -> usize {
        static SERIAL_RX_DRAIN_LOCK: rxnu_hal::sync::IrqRwLock<()> = rxnu_hal::sync::IrqRwLock::new(());
        static LAST_CONSOLE_RX_POLL_NS: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        if !self.is_interactive_serial_input() {
            return 0;
        }
        let now_ns = rxnu_hal::time::monotonic_ns();
        let prev = LAST_CONSOLE_RX_POLL_NS.load(core::sync::atomic::Ordering::Relaxed);
        if now_ns < prev.saturating_add(4_000_000)
            || LAST_CONSOLE_RX_POLL_NS
                .compare_exchange(
                    prev,
                    now_ns,
                    core::sync::atomic::Ordering::Relaxed,
                    core::sync::atomic::Ordering::Relaxed,
                )
                .is_err()
        {
            return 0;
        }
        let Some(_g) = SERIAL_RX_DRAIN_LOCK.try_write() else { return 0; };
        let mut drained = 0usize;
        for _ in 0..64 {
            let Some(b) = rxnu_hal::console::try_read_serial_byte() else {
                break;
            };
            let _ = self.ingest_console_serial_byte(b);
            drained += 1;
        }
        drained
    }
}
