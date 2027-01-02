#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `PROC_INFO_CALL_PIDFILEPORTINFO` LP64 wire encoders for
//! `PROC_PIDFILEPORTVNODEPATHINFO (2)`, `PROC_PIDFILEPORTSOCKETINFO (3)`,
//! `PROC_PIDFILEPORTPSHMINFO (5)`, and `PROC_PIDFILEPORTPIPEINFO (6)`.
//!
//! Byte offsets and struct sizes match `PROC_INFO_CALL_PIDFDINFO` in
//! `kernel/rxnu-bsd/src/vfs/proc_info_fd/`.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_net::{
    SockAddrIn6, TcpState, AF_INET, AF_INET6, SOCK_STREAM, SOL_SOCKET_DARWIN, SO_KEEPALIVE,
    SO_NWRITE, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF,
};

use crate::errno::{BsdResult, Errno};
use crate::fdinfo_ext::ProcFdInfoExtSubsystem;
use crate::fdinfo_ext_consts::*;
use crate::proc::BsdProcess;
use crate::syscall::proc_info_consts::{
    DARWIN_TCP_DEFAULT_MSS, DARWIN_TCP_LOOPBACK_MSS, INI_IPV4, INI_IPV6, PROC_FP_CLEXEC,
    PROC_FP_GUARDED, PROC_FP_SHARED, SIZEOF_PROC_FILEINFO, SIZEOF_VINFO_STAT,
    SIZEOF_VNODE_INFO_PATH, SOCKINFO_GENERIC, SOCKINFO_IN, SOCKINFO_TCP, SOCKINFO_UN,
    SOI_S_ACCEPTCONN, SOI_S_CANTRCVMORE, SOI_S_CANTSENDMORE, SOI_S_ISCONNECTED, TSI_S_CLOSED,
    TSI_S_CLOSE_WAIT, TSI_S_ESTABLISHED, TSI_S_FIN_WAIT_1, TSI_S_LAST_ACK, TSI_S_LISTEN,
    TSI_S_SYN_RECEIVED, TSI_S_SYN_SENT, UN_SOCKINFO_ADDR_UNION_SIZE, VBLK_DARWIN, VCHR_DARWIN,
    VDIR_DARWIN, VFIFO_DARWIN, VLNK_DARWIN, VREG_DARWIN, VSOCK_DARWIN,
};
use crate::vfs::{FdEntry, FdTable, RamFs, VfsEntry};

const SOCKET_KERNEL_HANDLE_BASE: u64 = 0xFFFF_8000_534F_0000;
const SO_OPT_ACCEPTCONN_DARWIN: i16 = 0x0002;
const SO_OPT_REUSEADDR_DARWIN: i16 = 0x0004;
const SO_OPT_KEEPALIVE_DARWIN: i16 = 0x0008;
const SO_OPT_REUSEPORT_DARWIN: i16 = 0x0200;
const DEFAULT_MTIME_SEC: i64 = 1_733_529_600;

fn target_uid_gid(proc: &BsdProcess, target_pid: u32) -> (u32, u32) {
    if target_pid == proc.pid {
        return (
            proc.euid.load(Ordering::Acquire),
            proc.egid.load(Ordering::Acquire),
        );
    }
    let g = proc.vfs.proc_signals.read();
    if let Some(meta) = g.get(&target_pid) {
        (
            meta.uid.load(Ordering::Acquire),
            meta.gid.load(Ordering::Acquire),
        )
    } else {
        (0, 0)
    }
}

fn encode_proc_fileinfo(entry: &FdEntry, fdtype: u32) -> [u8; SIZEOF_PROC_FILEINFO] {
    let mut b = [0u8; SIZEOF_PROC_FILEINFO];
    let fflags = bsd_to_darwin_open_flags(entry.file.flags());
    let mut status = 0u32;
    if Arc::strong_count(&entry.file) > 1 {
        status |= PROC_FP_SHARED;
    }
    if entry.is_cloexec() {
        status |= PROC_FP_CLEXEC;
    }
    if entry.guard_flags != 0 {
        status |= PROC_FP_GUARDED;
    }
    b[0..4].copy_from_slice(&fflags.to_le_bytes());
    b[4..8].copy_from_slice(&status.to_le_bytes());
    b[8..16].copy_from_slice(&(entry.file.offset() as i64).to_le_bytes());
    b[16..20].copy_from_slice(&(fdtype as i32).to_le_bytes());
    b[20..24].copy_from_slice(&entry.guard_flags.to_le_bytes());
    b
}

#[allow(clippy::too_many_arguments)]
fn encode_vinfo_stat(
    dev: u32,
    mode: u16,
    ino: u64,
    uid: u32,
    gid: u32,
    size: u64,
    rdev: u32,
    mtime_sec: i64,
) -> [u8; SIZEOF_VINFO_STAT] {
    let mut s = [0u8; SIZEOF_VINFO_STAT];
    s[0..4].copy_from_slice(&dev.to_le_bytes());
    s[4..6].copy_from_slice(&mode.to_le_bytes());
    s[6..8].copy_from_slice(&1u16.to_le_bytes());
    s[8..16].copy_from_slice(&ino.to_le_bytes());
    s[16..20].copy_from_slice(&uid.to_le_bytes());
    s[20..24].copy_from_slice(&gid.to_le_bytes());
    for off in [24usize, 40, 56, 72] {
        s[off..off + 8].copy_from_slice(&mtime_sec.to_le_bytes());
    }
    s[88..96].copy_from_slice(&(size as i64).to_le_bytes());
    s[96..104].copy_from_slice(&(((size + 511) / 512) as i64).to_le_bytes());
    s[104..108].copy_from_slice(&4096i32.to_le_bytes());
    s[116..120].copy_from_slice(&rdev.to_le_bytes());
    s
}

fn vtype_from_mode(mode: u16) -> i32 {
    match mode & 0o170000 {
        0o010000 => VFIFO_DARWIN,
        0o040000 => VDIR_DARWIN,
        0o060000 => VBLK_DARWIN,
        0o020000 => VCHR_DARWIN,
        0o120000 => VLNK_DARWIN,
        0o140000 => VSOCK_DARWIN,
        _ => VREG_DARWIN,
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_vnode_info_path(
    vfs: &RamFs,
    path: &str,
    mode: u16,
    ino: u64,
    uid: u32,
    gid: u32,
    size: u64,
    rdev: u32,
) -> [u8; SIZEOF_VNODE_INFO_PATH] {
    let mut out = [0u8; SIZEOF_VNODE_INFO_PATH];
    let fsid0 = vfs.fast_fsid0_for_path(path);
    let vst = encode_vinfo_stat(fsid0 as u32, mode, ino, uid, gid, size, rdev, DEFAULT_MTIME_SEC);
    out[0..SIZEOF_VINFO_STAT].copy_from_slice(&vst);
    out[136..140].copy_from_slice(&vtype_from_mode(mode).to_le_bytes());
    out[144..148].copy_from_slice(&fsid0.to_le_bytes());
    let pb = path.as_bytes();
    let take = pb.len().min(1023);
    out[152..152 + take].copy_from_slice(&pb[..take]);
    out
}

#[inline]
fn is_ipv6_loopback_addr(addr: &[u8; 16], scope_id: u32) -> bool {
    let is_v6_lo = *addr == SockAddrIn6::LOOPBACK_ADDR;
    let is_v4_mapped_lo =
        addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF] && addr[12] == 127;
    let is_lo0_ll =
        *addr == [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] && scope_id <= 1;
    is_v6_lo || is_v4_mapped_lo || is_lo0_ll
}

fn encode_sockaddr_un_into(dst256: &mut [u8], path: &str, anonymous_bound: bool) {
    if !path.is_empty() {
        let pb = path.as_bytes();
        let take = pb.len().min(103);
        dst256[0] = (2 + take) as u8;
        dst256[1] = 1;
        dst256[2..2 + take].copy_from_slice(&pb[..take]);
    } else if anonymous_bound {
        dst256[0] = 2;
        dst256[1] = 1;
    }
}

fn sock_opt_u32(vfs: &RamFs, sid: u32, optname: i32, default_val: u32) -> u32 {
    vfs.net_stack
        .get_socket_option_bytes(sid, SOL_SOCKET_DARWIN, optname)
        .ok()
        .filter(|b| b.len() >= 4)
        .map_or(default_val, |b| {
            i32::from_le_bytes([b[0], b[1], b[2], b[3]]).max(0) as u32
        })
}

pub(super) fn encode_fileport_vnodepathinfo(
    proc: &BsdProcess,
    target_pid: u32,
    ent: &FdEntry,
) -> BsdResult<Vec<u8>> {
    let fdt = ProcFdInfoExtSubsystem::classify_vfs_entry_fdtype(&ent.file.entry);
    if fdt != PROX_FDTYPE_VNODE {
        return Err(Errno::Ebadf);
    }
    let (uid, gid) = target_uid_gid(proc, target_pid);
    let pfi = encode_proc_fileinfo(ent, fdt);
    let mut tmp = FdTable::new_with_stdio(Arc::clone(&proc.vfs));
    let tmp_fd = tmp.install_open_file(Arc::clone(&ent.file), ent.is_cloexec())?;
    let st_info = tmp.stat_fd_ex(tmp_fd)?;
    let path_str = tmp.get_fd_path(tmp_fd).unwrap_or_else(|_| match &ent.file.entry {
        VfsEntry::OsLog { stream: false } => String::from("/dev/oslog"),
        VfsEntry::OsLog { stream: true } => String::from("/dev/oslog_stream"),
        VfsEntry::DiskDevice(d) => d.dev_path.clone(),
        _ => String::new(),
    });
    let rdev = match &ent.file.entry {
        VfsEntry::DiskDevice(d) => d.rdev(),
        VfsEntry::CharConsole => 1,
        VfsEntry::CharNull => (3 << 24) | 2,
        VfsEntry::CharZero => (3 << 24) | 3,
        VfsEntry::CharRandom => (14 << 24) | 1,
        VfsEntry::OsLog { stream: false } => 42 << 24,
        VfsEntry::OsLog { stream: true } => (42 << 24) | 1,
        _ => crate::macos_cli_top_ps::darwin_rdev_for_dev_path(&path_str, st_info.ino, st_info.mode),
    };
    let vip = encode_vnode_info_path(
        &proc.vfs,
        &path_str,
        st_info.mode,
        st_info.ino,
        uid,
        gid,
        st_info.size,
        rdev,
    );
    let mut out = vec![0u8; SIZEOF_PROC_FILEPORT_VNODEPATHINFO];
    out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
    out[SIZEOF_PROC_FILEINFO..SIZEOF_PROC_FILEPORT_VNODEPATHINFO].copy_from_slice(&vip);
    Ok(out)
}

pub(super) fn encode_fileport_pipeinfo(
    proc: &BsdProcess,
    target_pid: u32,
    ent: &FdEntry,
) -> BsdResult<Vec<u8>> {
    let pipe = match &ent.file.entry {
        VfsEntry::PipeRead(p) | VfsEntry::PipeWrite(p) => Arc::clone(p),
        _ => return Err(Errno::Ebadf),
    };
    let (uid, gid) = target_uid_gid(proc, target_pid);
    let pfi = encode_proc_fileinfo(ent, PROX_FDTYPE_PIPE);
    let mut out = vec![0u8; SIZEOF_PROC_FILEPORT_PIPEINFO];
    out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
    let h = pipe.kernel_handle_id();
    let vst = encode_vinfo_stat(0, 0o010600, h, uid, gid, pipe.readable_bytes() as u64, 0, DEFAULT_MTIME_SEC);
    out[24..160].copy_from_slice(&vst);
    out[160..168].copy_from_slice(&h.to_le_bytes());
    out[168..176].copy_from_slice(&(h ^ 1).to_le_bytes());
    Ok(out)
}

pub(super) fn encode_fileport_pshminfo(
    proc: &BsdProcess,
    target_pid: u32,
    ent: &FdEntry,
) -> BsdResult<Vec<u8>> {
    let shm = match &ent.file.entry {
        VfsEntry::PosixShm(s) => Arc::clone(s),
        _ => return Err(Errno::Ebadf),
    };
    let (uid, gid) = target_uid_gid(proc, target_pid);
    let pfi = encode_proc_fileinfo(ent, PROX_FDTYPE_PSHM);
    let mut out = vec![0u8; SIZEOF_PROC_FILEPORT_PSHMINFO];
    out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
    let vst = encode_vinfo_stat(0, shm.mode(), shm.ino(), uid, gid, shm.size_bytes(), 0, DEFAULT_MTIME_SEC);
    out[24..160].copy_from_slice(&vst);
    Ok(out)
}

pub(super) fn encode_fileport_socketinfo(
    proc: &BsdProcess,
    target_pid: u32,
    ent: &FdEntry,
) -> BsdResult<Vec<u8>> {
    let (uid, gid) = target_uid_gid(proc, target_pid);
    let pfi = encode_proc_fileinfo(ent, PROX_FDTYPE_SOCKET);
    let vfs = &proc.vfs;
    let sid = match ent.file.entry {
        VfsEntry::Socket(s) => s,
        VfsEntry::Vsock(vid) => {
            let mut out = vec![0u8; SIZEOF_PROC_FILEPORT_SOCKETINFO];
            out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
            let psi = &mut out[SIZEOF_PROC_FILEINFO..SIZEOF_PROC_FILEPORT_SOCKETINFO];
            let vst = encode_vinfo_stat(
                0, 0o140666, 0x5653_0000 + (vid as u64), uid, gid, 0, 0, DEFAULT_MTIME_SEC,
            );
            psi[0..SIZEOF_VINFO_STAT].copy_from_slice(&vst);
            let h = SOCKET_KERNEL_HANDLE_BASE | 0x0100_0000 | (vid as u64);
            psi[136..144].copy_from_slice(&h.to_le_bytes());
            psi[144..152].copy_from_slice(&(h + 0x100).to_le_bytes());
            if let Ok(st) = vfs.vsock.socket_type(vid) {
                psi[152..156].copy_from_slice(&st.to_le_bytes());
            }
            psi[160..164]
                .copy_from_slice(&(crate::vsock_consts::AF_VSOCK_DARWIN as i32).to_le_bytes());
            psi[232..236].copy_from_slice(&SOCKINFO_GENERIC.to_le_bytes());
            return Ok(out);
        }
        _ => return Err(Errno::Ebadf),
    };

    let mut out = vec![0u8; SIZEOF_PROC_FILEPORT_SOCKETINFO];
    out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
    let psi = &mut out[SIZEOF_PROC_FILEINFO..SIZEOF_PROC_FILEPORT_SOCKETINFO];
    let vst = encode_vinfo_stat(
        0, 0o140666, 0x534F_0000 + (sid as u64), uid, gid, 0, 0, DEFAULT_MTIME_SEC,
    );
    psi[0..SIZEOF_VINFO_STAT].copy_from_slice(&vst);
    let handle = SOCKET_KERNEL_HANDLE_BASE | (sid as u64);
    psi[136..144].copy_from_slice(&handle.to_le_bytes());
    psi[144..152].copy_from_slice(&(handle + 0x100).to_le_bytes());

    if let Some(snap) = vfs.net_stack.inspect_socket(sid) {
        psi[152..156].copy_from_slice(&snap.sock_type.to_le_bytes());
        psi[156..160].copy_from_slice(&snap.protocol.to_le_bytes());
        psi[160..164].copy_from_slice(&snap.family.to_le_bytes());

        let is_listening = snap.tcp_state == TcpState::Listen;
        let peer_sid_opt = vfs.net_stack.connected_peer_socket_id(sid);
        let is_connected = snap.connected
            || peer_sid_opt.is_some()
            || (snap.family == AF_INET6 as i32 && vfs.net_stack.getpeername_v6(sid).is_ok());

        let mut so_opts: i16 = 0;
        if is_listening { so_opts |= SO_OPT_ACCEPTCONN_DARWIN; }
        if sock_opt_u32(vfs, sid, SO_REUSEADDR, 0) != 0 { so_opts |= SO_OPT_REUSEADDR_DARWIN; }
        if sock_opt_u32(vfs, sid, SO_KEEPALIVE, 0) != 0 { so_opts |= SO_OPT_KEEPALIVE_DARWIN; }
        if sock_opt_u32(vfs, sid, SO_REUSEPORT, 0) != 0 { so_opts |= SO_OPT_REUSEPORT_DARWIN; }
        psi[164..166].copy_from_slice(&so_opts.to_le_bytes());

        let mut soi_state: i16 = 0;
        if is_listening {
            soi_state |= SOI_S_ACCEPTCONN;
            let qlen = (vfs.net_stack.readable_bytes(sid).min(i16::MAX as usize)) as i16;
            psi[170..172].copy_from_slice(&qlen.to_le_bytes());
            psi[174..176].copy_from_slice(&128i16.to_le_bytes());
        }
        if is_connected { soi_state |= SOI_S_ISCONNECTED; }
        if vfs.net_stack.is_socket_shut_wr(sid) { soi_state |= SOI_S_CANTSENDMORE; }
        if vfs.net_stack.is_socket_shut_rd(sid) { soi_state |= SOI_S_CANTRCVMORE; }
        psi[168..170].copy_from_slice(&soi_state.to_le_bytes());

        let rcv_cc = if is_listening {
            0u32
        } else {
            (vfs.net_stack.readable_bytes(sid).max(snap.rx_queued)) as u32
        };
        psi[184..188].copy_from_slice(&rcv_cc.to_le_bytes());
        psi[188..192].copy_from_slice(&sock_opt_u32(vfs, sid, SO_RCVBUF, 65_536).to_le_bytes());
        psi[208..212].copy_from_slice(&sock_opt_u32(vfs, sid, SO_NWRITE, 0).to_le_bytes());
        psi[212..216].copy_from_slice(&sock_opt_u32(vfs, sid, SO_SNDBUF, 65_536).to_le_bytes());

        if snap.family == AF_INET as i32 || snap.family == AF_INET6 as i32 {
            let is_tcp = snap.sock_type == SOCK_STREAM;
            let kind = if is_tcp { SOCKINFO_TCP } else { SOCKINFO_IN };
            psi[232..236].copy_from_slice(&kind.to_le_bytes());
            let proto = &mut psi[240..];
            proto[8..16].copy_from_slice(&(sid as u64).to_le_bytes());
            proto[25] = 64;

            let is_loopback = if snap.family == AF_INET as i32 {
                let (fport, lport) = (snap.remote_port, snap.local_port);
                proto[0..4].copy_from_slice(&((fport.to_be() as u32) as i32).to_le_bytes());
                proto[4..8].copy_from_slice(&((lport.to_be() as u32) as i32).to_le_bytes());
                proto[24] = INI_IPV4;
                proto[44..48].copy_from_slice(&snap.remote_ip);
                proto[60..64].copy_from_slice(&snap.local_ip);
                (fport != 0 && snap.remote_ip[0] == 127)
                    || (lport != 0 && snap.local_ip[0] == 127)
            } else {
                let local6 = vfs.net_stack.getsockname_v6(sid).unwrap_or(SockAddrIn6 {
                    port: snap.local_port,
                    flowinfo: 0,
                    addr: SockAddrIn6::UNSPEC_ADDR,
                    scope_id: 0,
                });
                let remote6_opt = vfs.net_stack.getpeername_v6(sid).ok();
                let (fport, faddr6, fflow, fscope) = remote6_opt.map_or(
                    (0u16, SockAddrIn6::UNSPEC_ADDR, 0u32, 0u32),
                    |r| (r.port, r.addr, r.flowinfo, r.scope_id),
                );
                let lport = local6.port;
                let flow = if fflow != 0 { fflow } else { local6.flowinfo };
                let scope = if fscope != 0 { fscope } else { local6.scope_id };
                proto[0..4].copy_from_slice(&((fport.to_be() as u32) as i32).to_le_bytes());
                proto[4..8].copy_from_slice(&((lport.to_be() as u32) as i32).to_le_bytes());
                proto[20..24].copy_from_slice(&flow.to_le_bytes());
                proto[24] = INI_IPV6;
                proto[32..48].copy_from_slice(&faddr6);
                proto[48..64].copy_from_slice(&local6.addr);
                proto[68] = 64;
                if scope != 0 {
                    proto[76..78].copy_from_slice(&(scope as u16).to_le_bytes());
                }
                (fport != 0 && is_ipv6_loopback_addr(&faddr6, fscope))
                    || (lport != 0 && is_ipv6_loopback_addr(&local6.addr, local6.scope_id))
            };

            if is_tcp {
                let shut_wr = vfs.net_stack.is_socket_shut_wr(sid);
                let ts = match snap.tcp_state {
                    TcpState::Closed => TSI_S_CLOSED,
                    TcpState::Listen => TSI_S_LISTEN,
                    TcpState::SynSent => TSI_S_SYN_SENT,
                    TcpState::SynReceived => TSI_S_SYN_RECEIVED,
                    TcpState::Established => TSI_S_ESTABLISHED,
                    TcpState::CloseWait => {
                        if shut_wr { TSI_S_LAST_ACK } else { TSI_S_CLOSE_WAIT }
                    }
                    TcpState::FinWait1 => TSI_S_FIN_WAIT_1,
                };
                let mss = if is_loopback { DARWIN_TCP_LOOPBACK_MSS } else { DARWIN_TCP_DEFAULT_MSS };
                proto[80..84].copy_from_slice(&ts.to_le_bytes());
                proto[100..104].copy_from_slice(&mss.to_le_bytes());
                proto[112..120].copy_from_slice(&(handle + 0x200).to_le_bytes());
            }
        } else if snap.family == 1 {
            psi[232..236].copy_from_slice(&SOCKINFO_UN.to_le_bytes());
            let proto = &mut psi[240..];
            let peer_snap_opt = peer_sid_opt.and_then(|psid| vfs.net_stack.inspect_socket(psid));
            if let Some(psid) = peer_sid_opt {
                let peer_so = SOCKET_KERNEL_HANDLE_BASE | (psid as u64);
                proto[0..8].copy_from_slice(&peer_so.to_le_bytes());
                proto[8..16].copy_from_slice(&(peer_so + 0x100).to_le_bytes());
            }
            let anon_bound = peer_sid_opt.is_some() && snap.unix_path.is_empty();
            encode_sockaddr_un_into(
                &mut proto[16..16 + UN_SOCKINFO_ADDR_UNION_SIZE],
                &snap.unix_path,
                anon_bound,
            );
            if is_connected && !is_listening {
                let peer_path = peer_snap_opt
                    .as_ref()
                    .map(|p| p.unix_path.as_str())
                    .filter(|p| !p.is_empty())
                    .or_else(|| (!snap.unix_path.is_empty()).then_some(snap.unix_path.as_str()))
                    .unwrap_or("");
                encode_sockaddr_un_into(
                    &mut proto[272..272 + UN_SOCKINFO_ADDR_UNION_SIZE],
                    peer_path,
                    peer_path.is_empty(),
                );
            }
        } else {
            psi[232..236].copy_from_slice(&SOCKINFO_GENERIC.to_le_bytes());
        }
    }
    Ok(out)
}
