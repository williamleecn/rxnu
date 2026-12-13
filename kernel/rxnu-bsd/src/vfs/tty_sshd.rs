//! Stage M39 (`v6.4.0`) & Stage M44 (`v7.4.0`) — Physical `1280x800` GOP + xHCI/VirtIO HID VT100 Console
//! (`/dev/ttyv0`) & Pure-Rust RFC 8032 Ed25519 `openssh-key-v1` Host + Client Key Provisioner for
//! End-to-End `/usr/bin/ssh` -> Native Apple `/usr/sbin/sshd` TCP `:22` Login!

use super::*;
use drv_hid_input::HID_EV_KEY;
use rxnu_crypto::ed25519_public_key;

pub type VtConsoleWriteFn = fn(&[u8]);

static GLOBAL_VT_CONSOLE_HOOK: IrqSpinLock<Option<VtConsoleWriteFn>> = IrqSpinLock::new(None);

/// Registers the hardware UEFI GOP `Vt100FramebufferConsole` output sink for `/dev/ttyv0`.
pub fn register_vt_console_output_hook(hook: Option<VtConsoleWriteFn>) {
    *GLOBAL_VT_CONSOLE_HOOK.lock() = hook;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct HidKeyboardState {
    pub shift_down: bool,
    pub ctrl_down: bool,
}

/// Translates Linux/VirtIO/USB HID key press/release events (`HID_EV_KEY = 0x01`) into VT100/ASCII bytes!
pub fn translate_hid_key_to_tty_bytes(
    state: &mut HidKeyboardState,
    ev_type: u16,
    code: u16,
    value: i32,
) -> Option<[u8; 4]> {
    if ev_type != HID_EV_KEY {
        return None;
    }
    let pressed = value != 0;
    match code {
        42 | 54 => {
            state.shift_down = pressed;
            return None;
        }
        29 | 97 => {
            state.ctrl_down = pressed;
            return None;
        }
        _ => {}
    }
    if !pressed {
        return None;
    }

    // Arrow keys -> VT100 CSI sequences (`ESC [ A..D`)
    match code {
        103 => return Some([3, 0x1B, b'[', b'A']),
        108 => return Some([3, 0x1B, b'[', b'B']),
        106 => return Some([3, 0x1B, b'[', b'C']),
        105 => return Some([3, 0x1B, b'[', b'D']),
        _ => {}
    }

    let base_ch: Option<u8> = match code {
        1 => Some(0x1B),
        2 => Some(if state.shift_down { b'!' } else { b'1' }),
        3 => Some(if state.shift_down { b'@' } else { b'2' }),
        4 => Some(if state.shift_down { b'#' } else { b'3' }),
        5 => Some(if state.shift_down { b'$' } else { b'4' }),
        6 => Some(if state.shift_down { b'%' } else { b'5' }),
        7 => Some(if state.shift_down { b'^' } else { b'6' }),
        8 => Some(if state.shift_down { b'&' } else { b'7' }),
        9 => Some(if state.shift_down { b'*' } else { b'8' }),
        10 => Some(if state.shift_down { b'(' } else { b'9' }),
        11 => Some(if state.shift_down { b')' } else { b'0' }),
        12 => Some(if state.shift_down { b'_' } else { b'-' }),
        13 => Some(if state.shift_down { b'+' } else { b'=' }),
        14 => Some(0x7F), // Backspace -> DEL (VERASE)
        15 => Some(b'\t'),
        16 => Some(b'q'),
        17 => Some(b'w'),
        18 => Some(b'e'),
        19 => Some(b'r'),
        20 => Some(b't'),
        21 => Some(b'y'),
        22 => Some(b'u'),
        23 => Some(b'i'),
        24 => Some(b'o'),
        25 => Some(b'p'),
        26 => Some(if state.shift_down { b'{' } else { b'[' }),
        27 => Some(if state.shift_down { b'}' } else { b']' }),
        28 => Some(b'\r'), // Enter -> CR (mapped to NL via ICRNL)
        30 => Some(b'a'),
        31 => Some(b's'),
        32 => Some(b'd'),
        33 => Some(b'f'),
        34 => Some(b'g'),
        35 => Some(b'h'),
        36 => Some(b'j'),
        37 => Some(b'k'),
        38 => Some(b'l'),
        39 => Some(if state.shift_down { b':' } else { b';' }),
        40 => Some(if state.shift_down { b'"' } else { b'\'' }),
        41 => Some(if state.shift_down { b'~' } else { b'`' }),
        43 => Some(if state.shift_down { b'|' } else { b'\\' }),
        44 => Some(b'z'),
        45 => Some(b'x'),
        46 => Some(b'c'),
        47 => Some(b'v'),
        48 => Some(b'b'),
        49 => Some(b'n'),
        50 => Some(b'm'),
        51 => Some(if state.shift_down { b'<' } else { b',' }),
        52 => Some(if state.shift_down { b'>' } else { b'.' }),
        53 => Some(if state.shift_down { b'?' } else { b'/' }),
        57 => Some(b' '),
        _ => None,
    };

    let mut ch = base_ch?;
    if state.ctrl_down && ch.is_ascii_alphabetic() {
        ch = ch.to_ascii_lowercase() - b'a' + 1;
    } else if state.shift_down && ch.is_ascii_lowercase() {
        ch = ch.to_ascii_uppercase();
    }
    Some([1, ch, 0, 0])
}

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(B64_ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn push_ssh_str(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s);
}

/// Generates an RFC 8032 Ed25519 `openssh-key-v1` private PEM & `.pub` authorized key pair
/// (`PROTOCOL.key`) using 100% `#![forbid(unsafe_code)]` `rxnu-crypto` so unmodified Apple
/// `/usr/sbin/sshd` and `/usr/bin/ssh` authenticate end-to-end without `/usr/bin/ssh-keygen`!
pub fn generate_openssh_ed25519_keypair(seed: [u8; 32], comment: &str) -> (Vec<u8>, Vec<u8>) {
    let pubkey = ed25519_public_key(&seed);

    let mut pub_blob = Vec::with_capacity(51);
    push_ssh_str(&mut pub_blob, b"ssh-ed25519");
    push_ssh_str(&mut pub_blob, &pubkey);

    let check_int = u32::from_be_bytes([seed[0], seed[7], pubkey[3], pubkey[19]]) ^ 0x5258_4E55;
    let mut sk64 = [0u8; 64];
    sk64[0..32].copy_from_slice(&seed);
    sk64[32..64].copy_from_slice(&pubkey);

    let mut priv_blob = Vec::with_capacity(144);
    priv_blob.extend_from_slice(&check_int.to_be_bytes());
    priv_blob.extend_from_slice(&check_int.to_be_bytes());
    push_ssh_str(&mut priv_blob, b"ssh-ed25519");
    push_ssh_str(&mut priv_blob, &pubkey);
    push_ssh_str(&mut priv_blob, &sk64);
    push_ssh_str(&mut priv_blob, comment.as_bytes());
    let mut pad_byte = 1u8;
    while (priv_blob.len() & 7) != 0 {
        priv_blob.push(pad_byte);
        pad_byte = pad_byte.wrapping_add(1);
    }

    let mut wire = Vec::with_capacity(256);
    wire.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_str(&mut wire, b"none");
    push_ssh_str(&mut wire, b"none");
    push_ssh_str(&mut wire, b"");
    wire.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_str(&mut wire, &pub_blob);
    push_ssh_str(&mut wire, &priv_blob);

    let b64_priv = encode_base64(&wire);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    let b64_bytes = b64_priv.as_bytes();
    let mut idx = 0usize;
    while idx < b64_bytes.len() {
        let end = (idx + 70).min(b64_bytes.len());
        pem.push_str(core::str::from_utf8(&b64_bytes[idx..end]).unwrap());
        pem.push('\n');
        idx = end;
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

    let pub_line = format!("ssh-ed25519 {} {}\n", encode_base64(&pub_blob), comment);
    (pem.into_bytes(), pub_line.into_bytes())
}

impl RamFs {
    /// Writes bytes to `/dev/ttyv0` (`VtConsole`), formatting via `vt0_pty` (`ONLCR`) and rendering
    /// directly onto the UEFI GOP `1280x800` `Vt100FramebufferConsole` (`160x49` cells)!
    pub fn write_vt0_console(&self, src: &[u8]) -> BsdResult<usize> {
        let _ = self.vt0_pty.write_slave(src)?;
        let formatted = self.vt0_pty.drain_echo_bytes();
        self.vt_capture.lock().extend_from_slice(&formatted);
        if let Some(cb) = *GLOBAL_VT_CONSOLE_HOOK.lock() {
            cb(&formatted);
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
                let mut st = self.hid_kbd_state.lock();
                translate_hid_key_to_tty_bytes(&mut st, ev_type, code, val)
            };
            if let Some(pkt) = translated {
                let len = pkt[0] as usize;
                if let Ok((_, sigs)) = self.vt0_pty.write_master_with_signals(&pkt[1..1 + len]) {
                    let echo_bytes = self.vt0_pty.drain_echo_bytes();
                    if !echo_bytes.is_empty() {
                        self.vt_capture.lock().extend_from_slice(&echo_bytes);
                        if let Some(cb) = *GLOBAL_VT_CONSOLE_HOOK.lock() {
                            cb(&echo_bytes);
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
        self.vt_capture.lock().clone()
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
        self.console_rx_fifo.lock().len()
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
                self.console_rx_fifo.lock().clear();
            }
            if echo && self.echo_to_serial {
                if let Ok(s) = core::str::from_utf8(echo_bytes) {
                    rxnu_hal::kprint!("{}", s);
                }
            }
            let mut fg = self.console_pty.foreground_pgid();
            if fg <= 1 || !self.is_pgid_alive(fg) {
                // Fallback for non-job-control console child processes: find highest active non-PID-1 pgid
                let g = self.proc_signals.lock();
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

        let mut q = self.console_rx_fifo.lock();
        if q.len() < 65536 {
            q.push_back(b);
        }
        false
    }

    /// Drains COM1 UART RX FIFO on timer ticks & idle loops so `Ctrl+C` (`SIGINT`) interrupts
    /// foreground processes (`ping`, `sleep`, etc.) immediately even when no process calls `read(/dev/console)`!
    pub fn poll_console_serial_rx(&self) -> usize {
        static SERIAL_RX_DRAIN_LOCK: rxnu_hal::sync::IrqSpinLock<()> = rxnu_hal::sync::IrqSpinLock::new(());
        if !self.is_interactive_serial_input() {
            return 0;
        }
        let Some(_g) = SERIAL_RX_DRAIN_LOCK.try_lock() else { return 0; };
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
