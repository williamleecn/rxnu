//! Stage M37 (`v6.2.0`) & Stage M44 (`v7.4.0`) — Darwin Network Interface, Dual-Stack IPv6 (`SIOCGIF*_IN6`,
//! `CLAT46`/`NAT64`), & `PF_SYSTEM` (`SYSPROTO_CONTROL` `CTLIOCG*` / `SYSPROTO_EVENT` `SIOC*KEV*`) Socket `ioctl`s
//! supporting unmodified Apple `/sbin/ifconfig`, `/sbin/route`, `/usr/sbin/scutil`, `configd`, and `netstat`.

use super::*;
use rxnu_net::{
    resolve_darwin_kern_control_id, SockAddrIn6, AF_INET, CTLIOCGCOUNT_DARWIN, CTLIOCGINFO_DARWIN,
    EN0_IFF_FLAGS, IOC_LOW_OSIOCGIFINFO_IN6, IOC_LOW_SIOCGDEFIFACE_IN6, IOC_LOW_SIOCGIFADDR_IN6,
    IOC_LOW_SIOCGIFAFLAG_IN6, IOC_LOW_SIOCGIFALIFETIME_IN6, IOC_LOW_SIOCGIFCLAT46ADDR,
    IOC_LOW_SIOCGIFDSTADDR_IN6, IOC_LOW_SIOCGIFINFO_IN6, IOC_LOW_SIOCGIFNAT64PREFIX,
    IOC_LOW_SIOCGIFNETMASK_IN6, IOC_LOW_SIOCGIFSTAT_ICMP6, IOC_LOW_SIOCGIFSTAT_IN6,
    IOC_LOW_SIOCSIFINFO_FLAGS, KEV_VENDOR_APPLE, LO0_IFF_FLAGS, ND6_IFF_PERFORMNUD,
    ND6_INFINITE_LIFETIME, SIOCGIFADDR_DARWIN, SIOCGIFBRDADDR_DARWIN, SIOCGIFCAP_DARWIN,
    SIOCGIFCONF32_DARWIN, SIOCGIFCONF64_DARWIN, SIOCGIFDSTADDR_DARWIN, SIOCGIFFLAGS_DARWIN,
    SIOCGIFINDEX_DARWIN, SIOCGIFMEDIA32_DARWIN, SIOCGIFMEDIA64_DARWIN, SIOCGIFMETRIC_DARWIN,
    SIOCGIFMTU_DARWIN, SIOCGIFNETMASK_DARWIN, SIOCGIFPHYS_DARWIN, SIOCGIFXMEDIA_DARWIN,
    SIOCGKEVFILT_DARWIN, SIOCGKEVID_DARWIN, SIOCGKEVVENDOR_DARWIN, SIOCSIFFLAGS_DARWIN,
    SIOCSKEVFILT_DARWIN,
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
    let Ok(sid) = proc.fds.lock().get_socket_id(fd) else {
        return None;
    };
    let grp = ((cmd >> 8) & 0xFF) as u8;
    if grp != b'i' && grp != b'N' && grp != b'e' {
        return None;
    }
    if arg_uptr == 0 {
        return Some(Err(Errno::Efault));
    }

    let snap = proc.vfs.net_stack.interface_snapshot();

    let res = (|| -> BsdResult<i64> {
        match cmd {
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

            // `SIOCGIFMEDIA` / `SIOCGIFXMEDIA` (`struct ifmediareq` on LP64 = 44 bytes)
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
                out_hdr[0..4].copy_from_slice(&IFM_ETHER_1000BASET_FDX.to_le_bytes());
                out_hdr[4..8].copy_from_slice(&0x0FFF_FFFFi32.to_le_bytes());
                out_hdr[8..12].copy_from_slice(&IFM_AVALID_ACTIVE.to_le_bytes());
                out_hdr[12..16].copy_from_slice(&IFM_ETHER_1000BASET_FDX.to_le_bytes());
                out_hdr[16..20].copy_from_slice(&1i32.to_le_bytes());
                let mut vm = proc.task.vm.lock();
                vm.write_user_bytes(arg_uptr + 16, &out_hdr)
                    .map_err(Errno::from_kern_return)?;
                if ulist_ptr != 0 && req_count >= 1 {
                    vm.write_user_bytes(ulist_ptr, &IFM_ETHER_1000BASET_FDX.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            _ => {
                let low16 = (cmd & 0xFFFF) as u16;
                let ioc_len = ((cmd >> 16) & 0x1FFF) as usize;
                match low16 {
                    // `network_cmds/ifconfig.tproj/ifconfig.c`: `SIOCGIFCLAT46ADDR` & `SIOCGIFNAT64PREFIX`
                    // silently skip output with 0 stderr warnings when returning `ENOENT` (`2`)!
                    IOC_LOW_SIOCGIFCLAT46ADDR | IOC_LOW_SIOCGIFNAT64PREFIX => Err(Errno::Enoent),

                    // `SIOCGIFINFO_IN6` (`72B in6_ndireq`) / `OSIOCGIFINFO_IN6` (`48B in6_ondireq`):
                    // `ndi.flags` (`u32`) sits at byte offset `36` (`ND6_IFF_PERFORMNUD = 0x1`)!
                    IOC_LOW_SIOCGIFINFO_IN6 | IOC_LOW_OSIOCGIFINFO_IN6 => {
                        let name = read_ifreq_name(proc, arg_uptr)?;
                        if !is_lo0(&name) && !is_en0(&name) {
                            return Err(Errno::Enxio);
                        }
                        let body_len = ioc_len.saturating_sub(16).clamp(32, 64);
                        let mut body = vec![0u8; body_len];
                        let mtu: u32 = if is_lo0(&name) { 16384 } else { 1500 };
                        body[0..4].copy_from_slice(&mtu.to_le_bytes()); // linkmtu
                        body[5] = 64; // chlim
                        body[12..16].copy_from_slice(&1000u32.to_le_bytes()); // retrans = 1000ms
                        body[20..24].copy_from_slice(&ND6_IFF_PERFORMNUD.to_le_bytes()); // ndi.flags (+36)
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr + 16, &body)
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }

                    IOC_LOW_SIOCGIFAFLAG_IN6 => {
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

                    IOC_LOW_SIOCGIFALIFETIME_IN6 => {
                        let name = read_ifreq_name(proc, arg_uptr)?;
                        if !is_lo0(&name) && !is_en0(&name) {
                            return Err(Errno::Enxio);
                        }
                        let mut lt = [0u8; 24];
                        lt[16..20].copy_from_slice(&ND6_INFINITE_LIFETIME.to_le_bytes());
                        lt[20..24].copy_from_slice(&ND6_INFINITE_LIFETIME.to_le_bytes());
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr + 16, &lt)
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }

                    IOC_LOW_SIOCGIFNETMASK_IN6 => {
                        let name = read_ifreq_name(proc, arg_uptr)?;
                        if !is_lo0(&name) && !is_en0(&name) {
                            return Err(Errno::Enxio);
                        }
                        let req_sa = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr + 16, 28)
                            .unwrap_or_else(|_| vec![0u8; 28]);
                        let is_loop = req_sa.len() >= 24
                            && req_sa[8..24] == SockAddrIn6::LOOPBACK_ADDR;
                        let bits = if is_loop { 128 } else { 64 };
                        let mask_sa = SockAddrIn6 {
                            port: 0,
                            flowinfo: 0,
                            addr: SockAddrIn6::prefix_mask(bits),
                            scope_id: 0,
                        };
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr + 16, &mask_sa.encode_darwin())
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }

                    IOC_LOW_SIOCGIFADDR_IN6 | IOC_LOW_SIOCGIFDSTADDR_IN6 => {
                        let name = read_ifreq_name(proc, arg_uptr)?;
                        let sa6 = if is_lo0(&name) {
                            SockAddrIn6::loopback(0)
                        } else if is_en0(&name) {
                            SockAddrIn6 {
                                port: 0,
                                flowinfo: 0,
                                addr: SockAddrIn6::link_local_eui64(snap.local_mac, 2, false),
                                scope_id: 2,
                            }
                        } else {
                            return Err(Errno::Enxio);
                        };
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr + 16, &sa6.encode_darwin())
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }

                    IOC_LOW_SIOCGIFSTAT_IN6
                    | IOC_LOW_SIOCGIFSTAT_ICMP6
                    | IOC_LOW_SIOCGDEFIFACE_IN6 => {
                        let fill = ioc_len.saturating_sub(16).clamp(8, 512);
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr + 16, &vec![0u8; fill])
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }

                    IOC_LOW_SIOCSIFINFO_FLAGS => Ok(0),

                    _ => Err(Errno::Enotsup),
                }
            }
        }
    })();

    Some(res)
}
