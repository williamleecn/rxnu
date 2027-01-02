#![forbid(unsafe_code)]

//! Stage M37 (`v6.2.0`) & Stage M44 (`v7.4.0`) — Darwin Network Interface, Dual-Stack IPv6 (`SIOCGIF*_IN6`,
//! `CLAT46`/`NAT64`), & `PF_SYSTEM` (`SYSPROTO_CONTROL` `CTLIOCG*` / `SYSPROTO_EVENT` `SIOC*KEV*`) Socket `ioctl`s
//! supporting unmodified Apple `/sbin/ifconfig`, `/sbin/route`, `/usr/sbin/scutil`, `configd`, and `netstat`.

#[path = "net_ioctl_p64.rs"]
mod net_ioctl_p64;

use super::*;
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_net::{
    resolve_darwin_kern_control_id, AF_INET, CTLIOCGCOUNT_DARWIN, CTLIOCGINFO_DARWIN,
    EN0_IFF_FLAGS, KEV_VENDOR_APPLE, LO0_IFF_FLAGS, SIOCGIFADDR_DARWIN, SIOCGIFBRDADDR_DARWIN,
    SIOCGIFCAP_DARWIN, SIOCGIFCONF32_DARWIN, SIOCGIFCONF64_DARWIN, SIOCGIFDSTADDR_DARWIN,
    SIOCGIFFLAGS_DARWIN, SIOCGIFINDEX_DARWIN, SIOCGIFMETRIC_DARWIN, SIOCGIFMTU_DARWIN,
    SIOCGIFNETMASK_DARWIN, SIOCGIFPHYS_DARWIN, SIOCGKEVFILT_DARWIN, SIOCGKEVID_DARWIN,
    SIOCGKEVVENDOR_DARWIN, SIOCSIFFLAGS_DARWIN, SIOCSKEVFILT_DARWIN,
};

// Darwin 25 `bsd/sys/sockio.h` socket-level `ioctl` commands (`soo_ioctl` in `bsd/kern/sys_socket.c`).
pub const SIOCSHIWAT_DARWIN: u64 = 0x8004_7300; // `_IOW('s', 0, int)`
pub const SIOCGHIWAT_DARWIN: u64 = 0x4004_7301; // `_IOR('s', 1, int)`
pub const SIOCSLOWAT_DARWIN: u64 = 0x8004_7302; // `_IOW('s', 2, int)`
pub const SIOCGLOWAT_DARWIN: u64 = 0x4004_7303; // `_IOR('s', 3, int)`
pub const SIOCATMARK_DARWIN: u64 = 0x4004_7307; // `_IOR('s', 7, int)`
pub const SIOCSPGRP_DARWIN: u64 = 0x8004_7308; // `_IOW('s', 8, int)`
pub const SIOCGPGRP_DARWIN: u64 = 0x4004_7309; // `_IOR('s', 9, int)`

const DEFAULT_SOCK_HIWAT: i32 = 131_072; // 128 KiB (matches RXNU default SO_RCVBUF)
const DEFAULT_SOCK_LOWAT: i32 = 1;
const SOCK_META_SHARDS: usize = 16;

#[repr(align(64))]
struct SockMetaShard(IrqRwLock<BTreeMap<u64, i32>>);

impl SockMetaShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

macro_rules! new_sock_meta_shards {
    () => {
        [
            SockMetaShard::new(), SockMetaShard::new(), SockMetaShard::new(), SockMetaShard::new(),
            SockMetaShard::new(), SockMetaShard::new(), SockMetaShard::new(), SockMetaShard::new(),
            SockMetaShard::new(), SockMetaShard::new(), SockMetaShard::new(), SockMetaShard::new(),
            SockMetaShard::new(), SockMetaShard::new(), SockMetaShard::new(), SockMetaShard::new(),
        ]
    };
}

static SOCK_HIWAT_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static SOCK_HIWAT_MAP: [SockMetaShard; SOCK_META_SHARDS] = new_sock_meta_shards!();

static SOCK_LOWAT_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static SOCK_LOWAT_MAP: [SockMetaShard; SOCK_META_SHARDS] = new_sock_meta_shards!();

#[inline]
fn sock_meta_shard_idx(sid: u64) -> usize {
    let mut h = sid.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    (h as usize) & (SOCK_META_SHARDS - 1)
}

#[inline]
fn sock_meta_get(
    table: &[SockMetaShard; SOCK_META_SHARDS],
    active: &AtomicUsize,
    sid: u64,
    default: i32,
) -> i32 {
    if active.load(Ordering::Acquire) == 0 {
        return default;
    }
    let shard = sock_meta_shard_idx(sid);
    table[shard].0.read().get(&sid).copied().unwrap_or(default)
}

#[inline]
fn sock_meta_set(
    table: &[SockMetaShard; SOCK_META_SHARDS],
    active: &AtomicUsize,
    sid: u64,
    val: i32,
    default: i32,
) {
    let shard = sock_meta_shard_idx(sid);
    let mut guard = table[shard].0.write();
    if val == default {
        if guard.remove(&sid).is_some() {
            active.fetch_sub(1, Ordering::Release);
        }
    } else if guard.insert(sid, val).is_none() {
        active.fetch_add(1, Ordering::Release);
    }
}

fn read_user_i32(proc: &BsdProcess, arg_uptr: u64) -> BsdResult<i32> {
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(arg_uptr, 4)
        .map_err(Errno::from_kern_return)?;
    Ok(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn write_user_i32(proc: &BsdProcess, arg_uptr: u64, val: i32) -> BsdResult<()> {
    proc.task
        .vm
        .lock()
        .write_user_bytes(arg_uptr, &val.to_le_bytes())
        .map_err(Errno::from_kern_return)
}

fn encode_darwin_sockaddr_in(ip: [u8; 4]) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = AF_INET;
    sa[4..8].copy_from_slice(&ip);
    sa
}

fn read_ifreq_name(proc: &BsdProcess, arg_uptr: u64) -> BsdResult<[u8; 16]> {
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(arg_uptr, 16)
        .map_err(Errno::from_kern_return)?;
    let mut name = [0u8; 16];
    name.copy_from_slice(&raw);
    Ok(name)
}

fn is_lo0(ifr_name: &[u8; 16]) -> bool {
    ifr_name[0] == 0 || ifr_name.starts_with(b"lo0\0")
}

fn is_en0(ifr_name: &[u8; 16]) -> bool {
    ifr_name.starts_with(b"en0\0") || ifr_name.starts_with(b"en1\0")
}

fn is_utun(ifr_name: &[u8; 16]) -> bool {
    ifr_name.starts_with(b"utun")
}

pub(super) fn try_handle_socket_ioctl(
    proc: &BsdProcess,
    fd: i32,
    cmd: u64,
    arg_uptr: u64,
) -> Option<BsdResult<i64>> {
    let Ok(sid) = proc.fds.read().get_socket_id(fd) else {
        return None;
    };
    let grp = ((cmd >> 8) & 0xFF) as u8;
    if grp != b'i' && grp != b'N' && grp != b'e' && grp != b's' {
        return None;
    }
    if arg_uptr == 0 {
        return Some(Err(Errno::Efault));
    }

    let snap = proc.vfs.net_stack.interface_snapshot();

    let res = (|| -> BsdResult<i64> {
        match cmd {
            // Darwin 25 `bsd/sys/sockio.h` socket watermarks, OOB mark, & process-group owner (`soo_ioctl`)
            SIOCSHIWAT_DARWIN => {
                let val = read_user_i32(proc, arg_uptr)?;
                if val < 1 {
                    return Err(Errno::Einval);
                }
                sock_meta_set(
                    &SOCK_HIWAT_MAP,
                    &SOCK_HIWAT_ACTIVE,
                    sid as u64,
                    val,
                    DEFAULT_SOCK_HIWAT,
                );
                Ok(0)
            }
            SIOCGHIWAT_DARWIN => {
                let val = sock_meta_get(
                    &SOCK_HIWAT_MAP,
                    &SOCK_HIWAT_ACTIVE,
                    sid as u64,
                    DEFAULT_SOCK_HIWAT,
                );
                write_user_i32(proc, arg_uptr, val)?;
                Ok(0)
            }
            SIOCSLOWAT_DARWIN => {
                let val = read_user_i32(proc, arg_uptr)?;
                if val < 1 {
                    return Err(Errno::Einval);
                }
                sock_meta_set(
                    &SOCK_LOWAT_MAP,
                    &SOCK_LOWAT_ACTIVE,
                    sid as u64,
                    val,
                    DEFAULT_SOCK_LOWAT,
                );
                Ok(0)
            }
            SIOCGLOWAT_DARWIN => {
                let val = sock_meta_get(
                    &SOCK_LOWAT_MAP,
                    &SOCK_LOWAT_ACTIVE,
                    sid as u64,
                    DEFAULT_SOCK_LOWAT,
                );
                write_user_i32(proc, arg_uptr, val)?;
                Ok(0)
            }
            SIOCATMARK_DARWIN => {
                write_user_i32(proc, arg_uptr, 0)?;
                Ok(0)
            }
            SIOCSPGRP_DARWIN => {
                let owner = read_user_i32(proc, arg_uptr)?;
                super::fs_ops::fs_stat_attr_fcntl::set_fd_owner_pgid(proc.pid, fd, owner);
                Ok(0)
            }
            SIOCGPGRP_DARWIN => {
                let owner = super::fs_ops::fs_stat_attr_fcntl::get_fd_owner_pgid(proc.pid, fd);
                write_user_i32(proc, arg_uptr, owner)?;
                Ok(0)
            }

            // `PF_SYSTEM` `SYSPROTO_CONTROL`: `CTLIOCGCOUNT` & `CTLIOCGINFO` (`xnu/bsd/sys/kern_control.h`)
            CTLIOCGCOUNT_DARWIN => {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &8i32.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CTLIOCGINFO_DARWIN => {
                let raw_info = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, 100)
                    .map_err(Errno::from_kern_return)?;
                let ctl_id = if let Some(req) = crate::kctl_utun::CtlInfoWire::decode(&raw_info) {
                    if let Ok(resolved) = proc.vfs.phase25.kctl_utun.resolve_ctl_info_raw(req) {
                        resolved.ctl_id
                    } else {
                        let name = req.name_str().unwrap_or("");
                        resolve_darwin_kern_control_id(name)
                    }
                } else {
                    0
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &ctl_id.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            // `PF_SYSTEM` `SYSPROTO_EVENT`: `SIOCGKEVID`, `SIOCSKEVFILT`, `SIOCGKEVFILT`, `SIOCGKEVVENDOR`
            SIOCGKEVID_DARWIN => {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &sid.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SIOCSKEVFILT_DARWIN => {
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, 12)
                    .map_err(Errno::from_kern_return)?;
                let vendor = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let class = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                let sub = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
                proc.vfs
                    .net_stack
                    .set_kev_filter(sid, vendor, class, sub)
                    .map_err(Errno::from_net_error)?;
                Ok(0)
            }
            SIOCGKEVFILT_DARWIN => {
                let (vendor, class, sub) = proc
                    .vfs
                    .net_stack
                    .get_kev_filter(sid)
                    .map_err(Errno::from_net_error)?;
                let mut out = [0u8; 12];
                out[0..4].copy_from_slice(&vendor.to_le_bytes());
                out[4..8].copy_from_slice(&class.to_le_bytes());
                out[8..12].copy_from_slice(&sub.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SIOCGKEVVENDOR_DARWIN => {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &KEV_VENDOR_APPLE.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            // `SIOCGIFCONF` (`struct ifconf`: `int ifc_len` at `+0`, `void *ifc_buf` at `+8` on LP64)
            SIOCGIFCONF64_DARWIN | SIOCGIFCONF32_DARWIN => {
                let is_64 = cmd == SIOCGIFCONF64_DARWIN;
                let hdr_sz = if is_64 { 16 } else { 8 };
                let hdr = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, hdr_sz)
                    .map_err(Errno::from_kern_return)?;
                let cap = i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]).max(0) as usize;
                let buf_ptr = if is_64 {
                    u64::from_le_bytes(hdr[8..16].try_into().unwrap())
                } else {
                    u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as u64
                };

                let mut entries = Vec::with_capacity(64);
                let mut ifr_lo = [0u8; 32];
                ifr_lo[0..3].copy_from_slice(b"lo0");
                ifr_lo[16..32].copy_from_slice(&encode_darwin_sockaddr_in([127, 0, 0, 1]));
                entries.extend_from_slice(&ifr_lo);

                let mut ifr_en = [0u8; 32];
                ifr_en[0..3].copy_from_slice(b"en0");
                ifr_en[16..32].copy_from_slice(&encode_darwin_sockaddr_in(snap.local_ip));
                entries.extend_from_slice(&ifr_en);

                let mut vm = proc.task.vm.lock();
                if buf_ptr == 0 {
                    vm.write_user_bytes(arg_uptr, &(entries.len() as i32).to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                } else {
                    let take = (cap / 32) * 32;
                    let actual = take.min(entries.len());
                    if actual > 0 {
                        vm.write_user_bytes(buf_ptr, &entries[..actual])
                            .map_err(Errno::from_kern_return)?;
                    }
                    vm.write_user_bytes(arg_uptr, &(actual as i32).to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SIOCGIFFLAGS_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                let flags: i16 = if is_lo0(&name) {
                    LO0_IFF_FLAGS as i16
                } else if is_en0(&name) {
                    EN0_IFF_FLAGS as i16
                } else {
                    return Err(Errno::Enxio);
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr + 16, &flags.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SIOCSIFFLAGS_DARWIN => Ok(0),

            SIOCGIFADDR_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                let ip = if is_lo0(&name) {
                    [127, 0, 0, 1]
                } else if is_en0(&name) {
                    snap.local_ip
                } else {
                    return Err(Errno::Enxio);
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr + 16, &encode_darwin_sockaddr_in(ip))
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SIOCGIFNETMASK_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                let mask = if is_lo0(&name) {
                    [255, 0, 0, 0]
                } else if is_en0(&name) {
                    snap.subnet_mask
                } else {
                    return Err(Errno::Enxio);
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr + 16, &encode_darwin_sockaddr_in(mask))
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SIOCGIFBRDADDR_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                let ip = if is_en0(&name) {
                    [
                        snap.local_ip[0] | !snap.subnet_mask[0],
                        snap.local_ip[1] | !snap.subnet_mask[1],
                        snap.local_ip[2] | !snap.subnet_mask[2],
                        snap.local_ip[3] | !snap.subnet_mask[3],
                    ]
                } else if is_lo0(&name) || is_utun(&name) {
                    // XNU `bsd/netinet/in.c` `inctl_ifbrdaddr`: `!(if_flags & IFF_BROADCAST)` -> `EINVAL`.
                    return Err(Errno::Einval);
                } else {
                    return Err(Errno::Enxio);
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr + 16, &encode_darwin_sockaddr_in(ip))
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SIOCGIFDSTADDR_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                let ip = if is_lo0(&name) || is_utun(&name) {
                    [127, 0, 0, 1]
                } else if is_en0(&name) {
                    // XNU `bsd/netinet/in.c` `inctl_ifdstaddr`: `!(if_flags & IFF_POINTOPOINT)` -> `EINVAL`.
                    return Err(Errno::Einval);
                } else {
                    return Err(Errno::Enxio);
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr + 16, &encode_darwin_sockaddr_in(ip))
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SIOCGIFMTU_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                let mtu: i32 = if is_lo0(&name) {
                    16384
                } else if is_en0(&name) {
                    1500
                } else {
                    return Err(Errno::Enxio);
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr + 16, &mtu.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SIOCGIFMETRIC_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                if !is_lo0(&name) && !is_en0(&name) && !is_utun(&name) {
                    return Err(Errno::Enxio);
                }
                write_user_i32(proc, arg_uptr + 16, 0)?;
                Ok(0)
            }

            SIOCGIFPHYS_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                if !is_lo0(&name) && !is_en0(&name) {
                    return Err(Errno::Enxio);
                }
                write_user_i32(proc, arg_uptr + 16, 0)?;
                Ok(0)
            }

            SIOCGIFINDEX_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                let idx: u32 = if is_lo0(&name) {
                    1
                } else if is_en0(&name) {
                    2
                } else {
                    return Err(Errno::Enxio);
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr + 16, &idx.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SIOCGIFCAP_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                if !is_lo0(&name) && !is_en0(&name) {
                    return Err(Errno::Enxio);
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr + 16, &[0u8; 8])
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            _ => net_ioctl_p64::handle_media_or_in6_socket_ioctl(
                proc,
                cmd,
                arg_uptr,
                snap.local_mac,
            ),
        }
    })();

    Some(res)
}
