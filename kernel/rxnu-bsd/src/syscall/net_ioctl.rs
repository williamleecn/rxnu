//! Stage M37 (`v6.2.0`) — Darwin Network Interface & Kernel Control Socket `ioctl`s
//! (`SIOCGIFCONF`, `SIOCGIFFLAGS`, `SIOCGIFADDR`, `SIOCGIFNETMASK`, `SIOCGIFBRDADDR`,
//! `SIOCGIFDSTADDR`, `SIOCGIFMTU`, `SIOCGIFMEDIA`, `SIOCGIFCAP`, `CTLIOCGINFO`)
//! supporting unmodified Apple `/sbin/ifconfig`, `/sbin/route`, `/usr/sbin/scutil`, and `configd`.

use super::*;
use rxnu_net::{
    AF_INET, CTLIOCGINFO_DARWIN, EN0_IFF_FLAGS, LO0_IFF_FLAGS, SIOCGIFADDR_DARWIN,
    SIOCGIFBRDADDR_DARWIN, SIOCGIFCAP_DARWIN, SIOCGIFCONF32_DARWIN, SIOCGIFCONF64_DARWIN,
    SIOCGIFDSTADDR_DARWIN, SIOCGIFFLAGS_DARWIN, SIOCGIFINDEX_DARWIN, SIOCGIFMEDIA32_DARWIN,
    SIOCGIFMEDIA64_DARWIN, SIOCGIFMETRIC_DARWIN, SIOCGIFMTU_DARWIN, SIOCGIFNETMASK_DARWIN,
    SIOCGIFPHYS_DARWIN, SIOCGIFXMEDIA_DARWIN, SIOCSIFFLAGS_DARWIN,
};

// Darwin `<net/if_media.h>`: `IFM_ETHER (0x20) | IFM_1000_T (16) | IFM_FDX (0x0010_0000)`
const IFM_ETHER_1000BASET_FDX: i32 = 0x0010_0030;
const IFM_AVALID_ACTIVE: i32 = 0x0000_0003; // IFM_AVALID (1) | IFM_ACTIVE (2)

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

pub(super) fn try_handle_socket_ioctl(
    proc: &BsdProcess,
    fd: i32,
    cmd: u64,
    arg_uptr: u64,
) -> Option<BsdResult<i64>> {
    if proc.fds.lock().get_socket_id(fd).is_err() {
        return None;
    }
    let grp = ((cmd >> 8) & 0xFF) as u8;
    if grp != b'i' && cmd != CTLIOCGINFO_DARWIN {
        return None;
    }
    if arg_uptr == 0 {
        return Some(Err(Errno::Efault));
    }

    let snap = proc.vfs.net_stack.interface_snapshot();

    let res = (|| -> BsdResult<i64> {
        match cmd {
            // `CTLIOCGINFO` (`struct ctl_info`: `u32 ctl_id` + `char ctl_name[96]`) for `PF_SYSTEM`
            CTLIOCGINFO_DARWIN => {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &1u32.to_le_bytes())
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

                // Each `struct ifreq` entry with `sockaddr_in` is `16 (ifr_name) + 16 (sockaddr_in) = 32` bytes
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

            SIOCGIFBRDADDR_DARWIN | SIOCGIFDSTADDR_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                let ip = if is_lo0(&name) {
                    [127, 0, 0, 1]
                } else if is_en0(&name) {
                    snap.broadcast_ip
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

            SIOCGIFMETRIC_DARWIN | SIOCGIFPHYS_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                if !is_lo0(&name) && !is_en0(&name) {
                    return Err(Errno::Enxio);
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr + 16, &0i32.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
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

            // `SIOCGIFMEDIA` / `SIOCGIFXMEDIA` (`struct ifmediareq` on LP64 = 44 bytes:
            // `+0..16 name`, `+16 current`, `+20 mask`, `+24 status`, `+28 active`, `+32 count`, `+36 *ulist`)
            SIOCGIFMEDIA64_DARWIN | SIOCGIFMEDIA32_DARWIN | SIOCGIFXMEDIA_DARWIN => {
                let name = read_ifreq_name(proc, arg_uptr)?;
                if !is_en0(&name) {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, 44)
                    .map_err(Errno::from_kern_return)?;
                let req_count = i32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]);
                let ulist_ptr = u64::from_le_bytes(raw[36..44].try_into().unwrap());
                let mut out_hdr = [0u8; 20];
                out_hdr[0..4].copy_from_slice(&IFM_ETHER_1000BASET_FDX.to_le_bytes()); // ifm_current
                out_hdr[4..8].copy_from_slice(&0x0FFF_FFFFi32.to_le_bytes()); // ifm_mask
                out_hdr[8..12].copy_from_slice(&IFM_AVALID_ACTIVE.to_le_bytes()); // ifm_status
                out_hdr[12..16].copy_from_slice(&IFM_ETHER_1000BASET_FDX.to_le_bytes()); // ifm_active
                out_hdr[16..20].copy_from_slice(&1i32.to_le_bytes()); // ifm_count = 1
                let mut vm = proc.task.vm.lock();
                vm.write_user_bytes(arg_uptr + 16, &out_hdr)
                    .map_err(Errno::from_kern_return)?;
                if ulist_ptr != 0 && req_count >= 1 {
                    vm.write_user_bytes(ulist_ptr, &IFM_ETHER_1000BASET_FDX.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            // Optional Darwin extension ioctls (`SIOCGIFSTATUS`, `SIOCGIFKPI`, `SIOCGIFEFAGS`, etc.)
            // that `ifconfig` probes opportunistically: return `EOPNOTSUPP` (`45`) so `ifconfig`
            // skips optional fields cleanly without printing garbage!
            _ => Err(Errno::Enotsup),
        }
    })();

    Some(res)
}
