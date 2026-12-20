#![forbid(unsafe_code)]

//! Darwin `SIOCGIFMEDIA` / `SIOCGIFXMEDIA` & Dual-Stack IPv6 (`SIOCGIF*_IN6`, `CLAT46`, `NAT64`) Socket `ioctl`s.

use alloc::vec;

use rxnu_net::{
    SockAddrIn6, IOC_LOW_OSIOCGIFINFO_IN6, IOC_LOW_SIOCGDEFIFACE_IN6, IOC_LOW_SIOCGIFADDR_IN6,
    IOC_LOW_SIOCGIFAFLAG_IN6, IOC_LOW_SIOCGIFALIFETIME_IN6, IOC_LOW_SIOCGIFCLAT46ADDR,
    IOC_LOW_SIOCGIFDSTADDR_IN6, IOC_LOW_SIOCGIFINFO_IN6, IOC_LOW_SIOCGIFNAT64PREFIX,
    IOC_LOW_SIOCGIFNETMASK_IN6, IOC_LOW_SIOCGIFSTAT_ICMP6, IOC_LOW_SIOCGIFSTAT_IN6,
    IOC_LOW_SIOCSIFINFO_FLAGS, ND6_IFF_PERFORMNUD, ND6_INFINITE_LIFETIME, SIOCGIFMEDIA32_DARWIN,
    SIOCGIFMEDIA64_DARWIN, SIOCGIFXMEDIA_DARWIN,
};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{is_en0, is_lo0, read_ifreq_name};

// Darwin `<net/if_media.h>`: `IFM_ETHER (0x20) | IFM_1000_T (16) | IFM_FDX (0x0010_0000)`
const IFM_ETHER_1000BASET_FDX: i32 = 0x0010_0030;
const IFM_AVALID_ACTIVE: i32 = 0x0000_0003; // IFM_AVALID (1) | IFM_ACTIVE (2)

pub(super) fn handle_media_or_in6_socket_ioctl(
    proc: &BsdProcess,
    cmd: u64,
    arg_uptr: u64,
    local_mac: [u8; 6],
) -> BsdResult<i64> {
    match cmd {
        rxnu_net::SIOCGIFEFLAGS_DARWIN => {
            let name = read_ifreq_name(proc, arg_uptr)?;
            if !is_lo0(&name) && !is_en0(&name) {
                return Err(Errno::Enxio);
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr + 16, &0u64.to_le_bytes())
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
                    let is_loop = req_sa.len() >= 24 && req_sa[8..24] == SockAddrIn6::LOOPBACK_ADDR;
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
                            addr: SockAddrIn6::link_local_eui64(local_mac, 2, false),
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
}
