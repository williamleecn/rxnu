//! Stage M43 (`v7.3.0`) — `#336 proc_info` Process & File Descriptor Introspection Engine
//! (`PROC_PIDLISTFDS`, `PROC_PIDVNODEPATHINFO`, `PROC_PIDREGIONPATHINFO`, `PROC_PIDFDVNODEINFO`,
//! `PROC_PIDFDVNODEPATHINFO`, `PROC_PIDFDSOCKETINFO`, `PROC_PIDFDPSEMINFO`, `PROC_PIDFDPSHMINFO`,
//! `PROC_PIDFDPIPEINFO`, `PROC_PIDFDKQUEUEINFO`) powering unmodified Apple `/usr/sbin/lsof`,
//! `/bin/ps`, and `libproc.dylib`.

use super::*;
pub use crate::syscall::proc_info_consts::PROC_INFO_CALL_SET_DYLD_ALL_IMAGE_INFO;
use crate::syscall::proc_info_consts::*;

const SIZEOF_PSEM_FDINFO: usize = 1184;

fn fdtype_for_entry(entry: &VfsEntry) -> u32 {
    crate::fdinfo_ext::ProcFdInfoExtSubsystem::classify_vfs_entry_fdtype(entry)
}

fn encode_proc_fileinfo(entry: &FdEntry, fdtype: u32) -> [u8; SIZEOF_PROC_FILEINFO] {
    let mut b = [0u8; SIZEOF_PROC_FILEINFO];
    // Convert BSD `O_*` flags to Darwin `FREAD(1)/FWRITE(2)` kernel openflags (`flags + 1` in low 2 bits)
    let raw_fl = entry.file.flags();
    let fflags = ((raw_fl & !0x3) as u32) | (((raw_fl & 0x3) + 1) as u32);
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
    s[6..8].copy_from_slice(&1u16.to_le_bytes()); // vst_nlink = 1
    s[8..16].copy_from_slice(&ino.to_le_bytes());
    s[16..20].copy_from_slice(&uid.to_le_bytes());
    s[20..24].copy_from_slice(&gid.to_le_bytes());
    s[24..32].copy_from_slice(&mtime_sec.to_le_bytes()); // atime
    s[40..48].copy_from_slice(&mtime_sec.to_le_bytes()); // mtime
    s[56..64].copy_from_slice(&mtime_sec.to_le_bytes()); // ctime
    s[72..80].copy_from_slice(&mtime_sec.to_le_bytes()); // birthtime
    s[88..96].copy_from_slice(&(size as i64).to_le_bytes());
    let blks = ((size + 511) / 512) as i64;
    s[96..104].copy_from_slice(&blks.to_le_bytes());
    s[104..108].copy_from_slice(&4096i32.to_le_bytes());
    s[116..120].copy_from_slice(&rdev.to_le_bytes());
    s
}

fn vtype_from_mode(mode: u16) -> i32 {
    match mode & 0o170000 {
        0o040000 => VDIR_DARWIN,
        0o060000 => VBLK_DARWIN,
        0o020000 => VCHR_DARWIN,
        0o120000 => VLNK_DARWIN,
        _ => VREG_DARWIN,
    }
}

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
    let vst = encode_vinfo_stat(fsid0 as u32, mode, ino, uid, gid, size, rdev, 1_733_529_600);
    out[0..SIZEOF_VINFO_STAT].copy_from_slice(&vst);
    let vt = vtype_from_mode(mode);
    out[136..140].copy_from_slice(&vt.to_le_bytes());
    out[144..148].copy_from_slice(&fsid0.to_le_bytes());
    let pb = path.as_bytes();
    let take = pb.len().min(1023);
    out[152..152 + take].copy_from_slice(&pb[..take]);
    out
}

impl RamFs {
    pub(crate) fn query_proc_pidinfo_extended(
        &self,
        pid: u32,
        meta: &RegisteredProcMeta,
        flavor: i32,
        arg: u64,
        buffersize: usize,
    ) -> Option<BsdResult<(Vec<u8>, i64)>> {
        let uid = meta.uid.load(Ordering::Acquire);
        let gid = meta.gid.load(Ordering::Acquire);
        match flavor {
            PROC_PIDLISTFDS => {
                let items: Vec<(i32, u32)> = if let Some(fds_arc) = meta.fds.upgrade() {
                    let fg = fds_arc.lock();
                    fg.table
                        .iter()
                        .map(|(&fd, ent)| (fd, fdtype_for_entry(&ent.file.entry)))
                        .collect()
                } else {
                    Vec::new()
                };
                if buffersize == 0 {
                    // Per XNU `proc_pidfdlist`, return byte capacity with 4-slot headroom on `NULL` size query
                    let cap_bytes = (items.len().saturating_add(4)) * SIZEOF_PROC_FDINFO;
                    return Some(Ok((Vec::new(), cap_bytes as i64)));
                }
                let max_items = buffersize / SIZEOF_PROC_FDINFO;
                let mut out = Vec::with_capacity(items.len().min(max_items) * SIZEOF_PROC_FDINFO);
                for (fd, fdt) in items.into_iter().take(max_items) {
                    out.extend_from_slice(&fd.to_le_bytes());
                    out.extend_from_slice(&fdt.to_le_bytes());
                }
                let ret = out.len() as i64;
                Some(Ok((out, ret)))
            }

            PROC_PIDVNODEPATHINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_VNODEPATHINFO as i64)));
                }
                let cwd = meta
                    .cwd
                    .upgrade()
                    .map(|c| c.lock().clone())
                    .unwrap_or_else(|| String::from("/"));
                let cwd_ino = self.stat_path_ex(&cwd, true).map(|s| s.ino).unwrap_or(2);
                let mut out = vec![0u8; SIZEOF_PROC_VNODEPATHINFO];
                let cdir = encode_vnode_info_path(self, &cwd, 0o040755, cwd_ino, 0, 0, 0, 0);
                let rdir = encode_vnode_info_path(self, "/", 0o040755, 2, 0, 0, 0, 0);
                out[0..SIZEOF_VNODE_INFO_PATH].copy_from_slice(&cdir);
                out[SIZEOF_VNODE_INFO_PATH..SIZEOF_PROC_VNODEPATHINFO].copy_from_slice(&rdir);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Some(Ok((out, take as i64)))
            }

            PROC_PIDREGIONINFO => {
                const MAIN_BASE: u64 = 0x0000_0001_0000_0000;
                const MAIN_SIZE: u64 = 0x0001_0000;
                const DSC_BASE: u64 = 0x0000_7FF8_0000_0000;
                const DSC_SIZE: u64 = 0x0010_0000;
                let (reg_base, reg_size) = if arg < MAIN_BASE.saturating_add(MAIN_SIZE) {
                    (MAIN_BASE, MAIN_SIZE)
                } else if arg < DSC_BASE.saturating_add(DSC_SIZE) {
                    (DSC_BASE, DSC_SIZE)
                } else if arg <= 0x0000_7FFF_FFFF_F000 {
                    return Some(Err(Errno::Einval));
                } else {
                    return Some(Err(Errno::Einval));
                };
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_REGIONINFO as i64)));
                }
                let mut ri = vec![0u8; SIZEOF_PROC_REGIONINFO];
                ri[0..4].copy_from_slice(&5u32.to_le_bytes()); // VM_PROT_READ | VM_PROT_EXECUTE
                ri[4..8].copy_from_slice(&5u32.to_le_bytes());
                ri[24..28].copy_from_slice(&16u32.to_le_bytes()); // pages_resident
                ri[80..88].copy_from_slice(&reg_base.to_le_bytes());
                ri[88..96].copy_from_slice(&reg_size.to_le_bytes());
                let take = ri.len().min(buffersize);
                ri.truncate(take);
                Some(Ok((ri, take as i64)))
            }

            PROC_PIDREGIONPATHINFO | PROC_PIDREGIONPATHINFO2 | PROC_PIDREGIONPATHINFO3 => {
                if arg > 0x0000_7FFF_FFFF_F000 {
                    return Some(Err(Errno::Einval));
                }
                if buffersize == 0 && arg == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_REGIONWITHPATHINFO as i64)));
                }
                let ep = {
                    let s = meta.exec_path.lock().clone();
                    if s.is_empty() {
                        meta.comm.lock().clone()
                    } else {
                        s
                    }
                };
                if ep.is_empty() || !ep.starts_with('/') {
                    return Some(Err(Errno::Einval));
                }
                let st = self.stat_path_ex(&ep, true).unwrap_or(VfsStatInfo {
                    mode: 0o100755,
                    ino: fnv1a_ino(&ep),
                    size: 65536,
                    mtime_sec: 1_733_529_600,
                });
                let reg_base = 0x0000_0001_0000_0000u64;
                let reg_size = st.size.max(0x4000);
                if arg >= reg_base.saturating_add(reg_size) {
                    return Some(Err(Errno::Einval));
                }
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_REGIONWITHPATHINFO as i64)));
                }
                let mut out = vec![0u8; SIZEOF_PROC_REGIONWITHPATHINFO];
                out[0..4].copy_from_slice(&5u32.to_le_bytes()); // prot = R|X
                out[4..8].copy_from_slice(&5u32.to_le_bytes());
                out[24..28].copy_from_slice(&16u32.to_le_bytes());
                out[52..56].copy_from_slice(&4u32.to_le_bytes()); // SM_SHARED
                out[80..88].copy_from_slice(&reg_base.to_le_bytes());
                out[88..96].copy_from_slice(&reg_size.to_le_bytes());
                let vip = encode_vnode_info_path(self, &ep, st.mode, st.ino, 0, 0, st.size, 0);
                out[SIZEOF_PROC_REGIONINFO..SIZEOF_PROC_REGIONWITHPATHINFO].copy_from_slice(&vip);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Some(Ok((out, take as i64)))
            }

            PROC_PIDLISTTHREADS => {
                let tid = ((pid as u64) << 16) | 1;
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), 8)));
                }
                let bytes = tid.to_le_bytes();
                let take = bytes.len().min(buffersize);
                Some(Ok((bytes[..take].to_vec(), take as i64)))
            }

            PROC_PIDWORKQUEUEINFO => {
                let mut wq = [0u8; 16];
                wq[0..4].copy_from_slice(&2u32.to_le_bytes());
                wq[4..8].copy_from_slice(&1u32.to_le_bytes());
                wq[8..12].copy_from_slice(&1u32.to_le_bytes());
                wq[12..16].copy_from_slice(&4u32.to_le_bytes()); // WQ_FLAGS_AVAILABLE
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), 16)));
                }
                let take = wq.len().min(buffersize);
                Some(Ok((wq[..take].to_vec(), take as i64)))
            }

            PROC_PIDLISTFILEPORTS => Some(Ok((Vec::new(), 0))),

            PROC_PIDARCHINFO => {
                let mut ai = [0u8; 8];
                ai[0..4].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
                ai[4..8].copy_from_slice(&3u32.to_le_bytes()); // CPU_SUBTYPE_X86_64_ALL
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), 8)));
                }
                let take = ai.len().min(buffersize);
                Some(Ok((ai[..take].to_vec(), take as i64)))
            }

            PROC_PIDPLATFORMINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), 4)));
                }
                let bytes = DARWIN_PLATFORM_MACOS.to_le_bytes();
                let take = bytes.len().min(buffersize);
                Some(Ok((bytes[..take].to_vec(), take as i64)))
            }

            _ => {
                let _ = (uid, gid);
                None
            }
        }
    }

    pub(crate) fn query_proc_pidfdinfo(
        &self,
        meta: &RegisteredProcMeta,
        fd: i32,
        flavor: i32,
        buffersize: usize,
    ) -> BsdResult<(Vec<u8>, i64)> {
        let uid = meta.uid.load(Ordering::Acquire);
        let gid = meta.gid.load(Ordering::Acquire);
        let fds_arc = meta.fds.upgrade().ok_or(Errno::Ebadf)?;
        let (pfi, vfs_entry, st_info, path_str, rdev) = {
            let fg = fds_arc.lock();
            let ent = fg.table.get(&fd).ok_or(Errno::Ebadf)?;
            let fdt = fdtype_for_entry(&ent.file.entry);
            let pfi = encode_proc_fileinfo(ent, fdt);
            let ve = ent.file.entry.clone();
            let st = fg.stat_fd_ex(fd)?;
            let p = fg.get_fd_path(fd).unwrap_or_else(|_| match &ve {
                VfsEntry::OsLog { stream: false } => String::from("/dev/oslog"),
                VfsEntry::OsLog { stream: true } => String::from("/dev/oslog_stream"),
                VfsEntry::DiskDevice(d) => d.dev_path.clone(),
                _ => String::new(),
            });
            let rdev = match &ve {
                VfsEntry::DiskDevice(d) => d.rdev(),
                VfsEntry::CharConsole => (0 << 24) | 1,
                VfsEntry::CharNull => (3 << 24) | 2,
                VfsEntry::CharZero => (3 << 24) | 3,
                VfsEntry::CharRandom => (14 << 24) | 1,
                VfsEntry::OsLog { stream: false } => 42 << 24,
                VfsEntry::OsLog { stream: true } => (42 << 24) | 1,
                _ => crate::macos_cli_top_ps::darwin_rdev_for_dev_path(&p, st.ino, st.mode),
            };
            (pfi, ve, st, p, rdev)
        };

        match flavor {
            PROC_PIDFDVNODEINFO | PROC_PIDFDVNODEPATHINFO => {
                if fdtype_for_entry(&vfs_entry) != PROX_FDTYPE_VNODE {
                    return Err(Errno::Einval);
                }
                let want_sz = if flavor == PROC_PIDFDVNODEINFO {
                    SIZEOF_VNODE_FDINFO
                } else {
                    SIZEOF_VNODE_FDINFOWITHPATH
                };
                if buffersize == 0 {
                    return Ok((Vec::new(), want_sz as i64));
                }
                let vip = encode_vnode_info_path(
                    self,
                    &path_str,
                    st_info.mode,
                    st_info.ino,
                    uid,
                    gid,
                    st_info.size,
                    rdev,
                );
                let mut out = vec![0u8; want_sz];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let copy_vip = want_sz - SIZEOF_PROC_FILEINFO;
                out[SIZEOF_PROC_FILEINFO..want_sz].copy_from_slice(&vip[..copy_vip]);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }

            PROC_PIDFDPIPEINFO => {
                let pipe = match &vfs_entry {
                    VfsEntry::PipeRead(p) | VfsEntry::PipeWrite(p) => Arc::clone(p),
                    _ => return Err(Errno::Einval),
                };
                if buffersize == 0 {
                    return Ok((Vec::new(), SIZEOF_PIPE_FDINFO as i64));
                }
                let mut out = vec![0u8; SIZEOF_PIPE_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let vst = encode_vinfo_stat(
                    0,
                    0o010600,
                    pipe.kernel_handle_id(),
                    uid,
                    gid,
                    pipe.readable_bytes() as u64,
                    0,
                    1_733_529_600,
                );
                out[24..160].copy_from_slice(&vst);
                let h = pipe.kernel_handle_id();
                let peer = h ^ 1;
                out[160..168].copy_from_slice(&h.to_le_bytes());
                out[168..176].copy_from_slice(&peer.to_le_bytes());
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }

            PROC_PIDFDKQUEUEINFO => {
                if !matches!(vfs_entry, VfsEntry::Kqueue(_)) {
                    return Err(Errno::Einval);
                }
                if buffersize == 0 {
                    return Ok((Vec::new(), SIZEOF_KQUEUE_FDINFO as i64));
                }
                let mut out = vec![0u8; SIZEOF_KQUEUE_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let vst = encode_vinfo_stat(0, 0o020600, 0x4B51_0000 + (fd as u64), uid, gid, 0, 0, 1_733_529_600);
                out[24..160].copy_from_slice(&vst);
                out[160..164].copy_from_slice(&0x30u32.to_le_bytes()); // PROC_KQUEUE_64 | PROC_KQUEUE_QOS
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }

            PROC_PIDFDPSEMINFO => {
                if fdtype_for_entry(&vfs_entry) != PROX_FDTYPE_PSEM && !path_str.starts_with("/sem.") {
                    return Err(Errno::Einval);
                }
                if buffersize == 0 {
                    return Ok((Vec::new(), SIZEOF_PSEM_FDINFO as i64));
                }
                let mut out = vec![0u8; SIZEOF_PSEM_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let vst = encode_vinfo_stat(
                    0,
                    st_info.mode,
                    st_info.ino,
                    uid,
                    gid,
                    st_info.size,
                    0,
                    1_733_529_600,
                );
                out[24..160].copy_from_slice(&vst);
                let nb = path_str.as_bytes();
                let ntake = nb.len().min(1023);
                out[160..160 + ntake].copy_from_slice(&nb[..ntake]);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }

            PROC_PIDFDPSHMINFO => {
                let shm = match &vfs_entry {
                    VfsEntry::PosixShm(s) => Arc::clone(s),
                    _ => return Err(Errno::Einval),
                };
                if buffersize == 0 {
                    return Ok((Vec::new(), SIZEOF_PSHM_FDINFO as i64));
                }
                let mut out = vec![0u8; SIZEOF_PSHM_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let vst = encode_vinfo_stat(0, shm.mode(), shm.ino(), uid, gid, shm.size_bytes(), 0, 1_733_529_600);
                out[24..160].copy_from_slice(&vst);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }

            PROC_PIDFDSOCKETINFO => {
                let sid = match vfs_entry {
                    VfsEntry::Socket(s) => s,
                    _ => return Err(Errno::Einval),
                };
                if buffersize == 0 {
                    return Ok((Vec::new(), SIZEOF_SOCKET_FDINFO as i64));
                }
                let mut out = vec![0u8; SIZEOF_SOCKET_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let psi = &mut out[SIZEOF_PROC_FILEINFO..SIZEOF_SOCKET_FDINFO];
                let vst = encode_vinfo_stat(0, 0o140666, 0x534F_0000 + (sid as u64), uid, gid, 0, 0, 1_733_529_600);
                psi[0..SIZEOF_VINFO_STAT].copy_from_slice(&vst);
                let handle = 0xFFFF_8000_534F_0000u64 | (sid as u64);
                psi[136..144].copy_from_slice(&handle.to_le_bytes()); // soi_so
                psi[144..152].copy_from_slice(&(handle + 0x100).to_le_bytes()); // soi_pcb
                if let Some(snap) = self.net_stack.inspect_socket(sid) {
                    psi[152..156].copy_from_slice(&snap.sock_type.to_le_bytes()); // soi_type
                    psi[156..160].copy_from_slice(&snap.protocol.to_le_bytes()); // soi_protocol
                    psi[160..164].copy_from_slice(&snap.family.to_le_bytes()); // soi_family
                    if snap.connected {
                        psi[168..170].copy_from_slice(&SOI_S_ISCONNECTED.to_le_bytes());
                    }
                    // soi_rcv.sbi_cc & sbi_hiwat (offset 184) / soi_snd.sbi_hiwat (offset 208)
                    psi[184..188].copy_from_slice(&(snap.rx_queued as u32).to_le_bytes());
                    psi[188..192].copy_from_slice(&65536u32.to_le_bytes());
                    psi[212..216].copy_from_slice(&65536u32.to_le_bytes());

                    if snap.family == 2 {
                        let is_tcp = snap.sock_type == 1;
                        let kind = if is_tcp { SOCKINFO_TCP } else { SOCKINFO_IN };
                        psi[232..236].copy_from_slice(&kind.to_le_bytes());
                        let proto = &mut psi[240..];
                        // `insi_fport` & `insi_lport` are network-byte-order (`htons` inside `int`) per XNU `fill_socketinfo`!
                        let fp_be = (snap.remote_port.to_be() as u32) as i32;
                        let lp_be = (snap.local_port.to_be() as u32) as i32;
                        proto[0..4].copy_from_slice(&fp_be.to_le_bytes());
                        proto[4..8].copy_from_slice(&lp_be.to_le_bytes());
                        proto[8..16].copy_from_slice(&(sid as u64).to_le_bytes());
                        proto[24] = INI_IPV4;
                        proto[25] = 64; // ttl
                        // `insi_faddr.ina_46.i46a_addr4` at offset 32 + 12 = 44
                        proto[44..48].copy_from_slice(&snap.remote_ip);
                        // `insi_laddr.ina_46.i46a_addr4` at offset 48 + 12 = 60
                        proto[60..64].copy_from_slice(&snap.local_ip);
                        if is_tcp {
                            let ts = match snap.tcp_state {
                                rxnu_net::TcpState::Closed => TSI_S_CLOSED,
                                rxnu_net::TcpState::Listen => TSI_S_LISTEN,
                                rxnu_net::TcpState::SynSent => TSI_S_SYN_SENT,
                                rxnu_net::TcpState::SynReceived => TSI_S_SYN_RECEIVED,
                                rxnu_net::TcpState::Established => TSI_S_ESTABLISHED,
                                rxnu_net::TcpState::CloseWait => TSI_S_CLOSE_WAIT,
                                rxnu_net::TcpState::FinWait1 => TSI_S_FIN_WAIT_1,
                            };
                            proto[80..84].copy_from_slice(&ts.to_le_bytes());
                            proto[100..104].copy_from_slice(&1460i32.to_le_bytes()); // tcpsi_mss
                            proto[112..120].copy_from_slice(&(handle + 0x200).to_le_bytes());
                        }
                    } else if snap.family == 1 {
                        psi[232..236].copy_from_slice(&SOCKINFO_UN.to_le_bytes());
                        let proto = &mut psi[240..];
                        proto[0..8].copy_from_slice(&(handle ^ 1).to_le_bytes());
                        if !snap.unix_path.is_empty() {
                            let pb = snap.unix_path.as_bytes();
                            let take = pb.len().min(103);
                            proto[16] = (2 + take) as u8;
                            proto[17] = 1; // AF_UNIX
                            proto[18..18 + take].copy_from_slice(&pb[..take]);
                        }
                    } else {
                        psi[232..236].copy_from_slice(&SOCKINFO_GENERIC.to_le_bytes());
                    }
                }
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }

            _ => Err(Errno::Einval),
        }
    }

    fn resolve_audittoken_pid(&self, raw_tok: &[u8]) -> BsdResult<u32> {
        if raw_tok.len() < SIZEOF_AUDIT_TOKEN_T {
            return Err(Errno::Einval);
        }
        let target_pid = u32::from_le_bytes([raw_tok[20], raw_tok[21], raw_tok[22], raw_tok[23]]);
        if target_pid == 0 {
            return Err(Errno::Esrch);
        }
        let tok_idver = u32::from_le_bytes([raw_tok[28], raw_tok[29], raw_tok[30], raw_tok[31]]);
        let g = self.proc_signals.lock();
        let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if meta.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        if tok_idver != 0 {
            if let Some(t) = meta.task.upgrade() {
                let cur_idver = t.current_audit_token().vals[7];
                if cur_idver != 0 && cur_idver != tok_idver {
                    return Err(Errno::Esrch);
                }
            }
        }
        Ok(target_pid)
    }

    fn check_cansignal_target(&self, caller: &crate::proc::BsdProcess, target_pid: u32) -> BsdResult<u32> {
        let g = self.proc_signals.lock();
        let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if meta.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        let target_uid = meta.uid.load(Ordering::Acquire);
        let dirty = meta.dirty_state.load(Ordering::Acquire);
        drop(g);
        let caller_euid = caller.euid.load(Ordering::Acquire);
        let caller_ruid = caller.ruid.load(Ordering::Acquire);
        if caller_euid != 0 && caller_euid != target_uid && caller_ruid != target_uid {
            return Err(Errno::Eperm);
        }
        Ok(dirty)
    }

    fn proc_terminate_target(&self, caller: &crate::proc::BsdProcess, target_pid: u32) -> BsdResult<i64> {
        if target_pid == 0 {
            return Err(Errno::Einval);
        }
        if target_pid == caller.pid || target_pid == 1 {
            return Err(Errno::Eperm);
        }
        let dirty = self.check_cansignal_target(caller, target_pid)?;
        let sig = if (dirty & PROC_DIRTY_TRACKED) != 0 && (dirty & PROC_DIRTY_IS_DIRTY) == 0 {
            crate::signal::SIGKILL
        } else {
            crate::signal::SIGTERM
        };
        self.signal_pid(target_pid, sig)?;
        Ok(sig as i64)
    }

    pub fn handle_sys_proc_info(
        &self,
        proc: &crate::proc::BsdProcess,
        frame: &rxnu_hal::arch::SyscallFrame,
    ) -> BsdResult<i64> {
        let callnum = frame.arg0_rdi as i32;
        let pid = frame.arg1_rsi as i32;
        let flavor = frame.arg2_rdx as i32;
        let arg = frame.arg3_r10;
        let buf_va = frame.arg4_r8;
        let raw_bufsize = frame.arg5_r9 as usize;

        match callnum {
            PROC_INFO_CALL_SET_DYLD_ALL_IMAGE_INFO => {
                if pid != 0 && (pid < 0 || pid as u32 != proc.pid) {
                    return Err(Errno::Einval);
                }
                if (frame.arg5_r9 as i32) < 0
                    || !(PROC_DYLD_ALL_IMAGE_INFO_MIN_SIZE..=PROC_DYLD_ALL_IMAGE_INFO_MAX_SIZE)
                        .contains(&raw_bufsize)
                    || !(PROC_DYLD_ALL_IMAGE_INFO_MIN_VA..PROC_DYLD_ALL_IMAGE_INFO_MAX_VA_EXCL)
                        .contains(&buf_va)
                    || buf_va
                        .checked_add(raw_bufsize as u64)
                        .map_or(true, |end| end > PROC_DYLD_ALL_IMAGE_INFO_MAX_VA_EXCL)
                {
                    return Err(Errno::Einval);
                }
                proc.task.set_dyld_all_image_info(buf_va, raw_bufsize as u64);
                return Ok(0);
            }
            PROC_INFO_CALL_TERMINATE => {
                if pid <= 0 {
                    return Err(Errno::Einval);
                }
                return self.proc_terminate_target(proc, pid as u32);
            }
            PROC_INFO_CALL_DIRTYCONTROL => {
                if pid <= 0 {
                    return Err(Errno::Einval);
                }
                let target_pid = pid as u32;
                let g = self.proc_signals.lock();
                let Some(meta) = g.get(&target_pid) else {
                    drop(g);
                    if flavor == PROC_DIRTYCONTROL_GET {
                        if let Some((d, _, _)) = self.exited_dirty.lock().get(&target_pid).cloned() {
                            return Ok(d as i64);
                        }
                    }
                    return Err(Errno::Esrch);
                };
                if meta.sigs.strong_count() == 0 {
                    return Err(Errno::Esrch);
                }
                let target_uid = meta.uid.load(Ordering::Acquire);
                let caller_euid = proc.euid.load(Ordering::Acquire);
                if flavor != PROC_DIRTYCONTROL_GET
                    && caller_euid != 0
                    && target_pid != proc.pid
                    && caller_euid != target_uid
                {
                    return Err(Errno::Eperm);
                }
                let flags = arg as u32;
                match flavor {
                    PROC_DIRTYCONTROL_TRACK => {
                        let mut mapped = 0u32;
                        if (flags & PROC_DIRTY_TRACK) != 0 {
                            mapped |= PROC_DIRTY_TRACKED;
                        }
                        if (flags & PROC_DIRTY_ALLOW_IDLE_EXIT) != 0 {
                            mapped |= PROC_DIRTY_ALLOWS_IDLE_EXIT;
                        }
                        if (flags & PROC_DIRTY_LAUNCH_IN_PROGRESS) != 0 {
                            mapped |= PROC_DIRTY_LAUNCH_IS_IN_PROGRESS;
                        }
                        let prev = meta.dirty_state.load(Ordering::Acquire) & PROC_DIRTY_IS_DIRTY;
                        meta.dirty_state.store(mapped | prev, Ordering::Release);
                        return Ok(0);
                    }
                    PROC_DIRTYCONTROL_SET => {
                        if (flags & 1) != 0 {
                            let cur = meta.dirty_state.load(Ordering::Acquire);
                            meta.dirty_state.store(
                                (cur | PROC_DIRTY_IS_DIRTY) & !PROC_DIRTY_LAUNCH_IS_IN_PROGRESS,
                                Ordering::Release,
                            );
                        } else {
                            meta.dirty_state.fetch_and(!PROC_DIRTY_IS_DIRTY, Ordering::AcqRel);
                        }
                        return Ok(0);
                    }
                    PROC_DIRTYCONTROL_GET => {
                        return Ok(meta.dirty_state.load(Ordering::Acquire) as i64);
                    }
                    PROC_DIRTYCONTROL_CLEAR => {
                        meta.dirty_state.fetch_and(!flags, Ordering::AcqRel);
                        return Ok(0);
                    }
                    _ => return Err(Errno::Einval),
                }
            }
            PROC_INFO_CALL_TERMINATE_RSR => {
                let sig = arg as u32;
                if sig != crate::signal::SIGKILL && sig != crate::signal::SIGTERM {
                    return Err(Errno::Einval);
                }
                return Ok(sig as i64);
            }
            PROC_INFO_CALL_SIGNAL_AUDITTOKEN | PROC_INFO_CALL_TERMINATE_AUDITTOKEN => {
                if buf_va == 0 || raw_bufsize != SIZEOF_AUDIT_TOKEN_T {
                    return Err(Errno::Einval);
                }
                let tok = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(buf_va, SIZEOF_AUDIT_TOKEN_T)
                    .map_err(Errno::from_kern_return)?;
                let target_pid = self.resolve_audittoken_pid(&tok)?;
                if callnum == PROC_INFO_CALL_TERMINATE_AUDITTOKEN {
                    return self.proc_terminate_target(proc, target_pid);
                }
                if !(1..=(crate::signal::NSIG_MAX as i32)).contains(&flavor) {
                    return Err(Errno::Einval);
                }
                if target_pid == 1 && flavor == crate::signal::SIGKILL as i32 {
                    return Err(Errno::Eperm);
                }
                let _ = self.check_cansignal_target(proc, target_pid)?;
                self.signal_pid(target_pid, flavor as u32)?;
                return Ok(0);
            }
            PROC_INFO_CALL_DELEGATE_SIGNAL | PROC_INFO_CALL_DELEGATE_TERMINATE => {
                if buf_va == 0 || raw_bufsize != SIZEOF_PROC_DELEGATED_SIGNAL_INFO {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(buf_va, SIZEOF_PROC_DELEGATED_SIGNAL_INFO)
                    .map_err(Errno::from_kern_return)?;
                let _instigator_pid = self.resolve_audittoken_pid(&raw[0..SIZEOF_AUDIT_TOKEN_T])?;
                let target_pid = self.resolve_audittoken_pid(
                    &raw[SIZEOF_AUDIT_TOKEN_T..SIZEOF_PROC_DELEGATED_SIGNAL_INFO],
                )?;
                if callnum == PROC_INFO_CALL_DELEGATE_TERMINATE {
                    return self.proc_terminate_target(proc, target_pid);
                }
                if !(1..=(crate::signal::NSIG_MAX as i32)).contains(&flavor) {
                    return Err(Errno::Einval);
                }
                if target_pid == 1 && flavor == crate::signal::SIGKILL as i32 {
                    return Err(Errno::Eperm);
                }
                let _ = self.check_cansignal_target(proc, target_pid)?;
                self.signal_pid(target_pid, flavor as u32)?;
                return Ok(0);
            }
            _ => {}
        }

        if buf_va == 0 && frame.arg5_r9 != 0 {
            return Err(Errno::Efault);
        }
        let bufsize = if buf_va == 0 {
            0
        } else if callnum == PROC_INFO_CALL_PIDRUSAGE {
            512
        } else {
            raw_bufsize.min(131072)
        };
        let (bytes, ret) = self.query_proc_info_with_arg(callnum, pid, flavor, arg, bufsize)?;
        if buf_va != 0 && !bytes.is_empty() {
            proc.task
                .vm
                .lock()
                .write_user_bytes(buf_va, &bytes)
                .map_err(Errno::from_kern_return)?;
        }
        Ok(ret)
    }
}
