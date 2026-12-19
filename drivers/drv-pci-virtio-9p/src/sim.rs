#![forbid(unsafe_code)]

//! Stage M204 (`v39.4.0`, Phase XLI) — PCI `BAR4` Capability Mapper, Heap-Allocated `16 KiB`
//! QEMU 7.2.22 `virtio-9p-pci` (`1af4:1049`) `BAR4` MMIO Device Model (`COMMON_CFG +0x0000`,
//! `ISR_CFG +0x1000`, `DEVICE_CFG +0x2000`, `NOTIFY_CFG +0x3000`), Pure `9P2000.L` IPC Tag RPC
//! Server (`Tversion`/`Rversion`, `Tattach`/`Rattach`/`Rlerror`, `Tclunk`/`Rclunk`), Compact
//! `4096`-Byte Host `IoMem` Seeder, and Split Virtqueue `0` Ring Processor.

#[path = "sim_bar4.rs"]
mod sim_bar4;
#[path = "sim_p64.rs"]
mod sim_p64;
pub use sim_bar4::*;
pub use self::sim_p64::*;

use crate::consts::*;
use bus_pcie::{
    PciDevice, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

pub type ShadowDmaPages = [[u8; VIRTIO_9P_DMA_PAGE_BYTES]; VIRTIO_9P_DMA_PAGES];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

/// Pure `9P2000.L` IPC Tag RPC responder modeling QEMU 7.2.22 `hw/9pfs/9p.c` (`virtio-9p-pci`).
#[derive(Copy, Clone, Debug)]
pub struct SimP9ServerState {
    pub negotiated_msize: u32,
    pub attached_fid: Option<u32>,
    pub root_qid: P9QidWire,
    pub attach_lerror: Option<u32>,
    pub rpcs_handled: u64,
}

impl Default for SimP9ServerState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SimP9ServerState {
    #[inline]
    pub const fn new(attach_lerror: Option<u32>) -> Self {
        Self {
            negotiated_msize: P9_DEFAULT_MSIZE,
            attached_fid: None,
            root_qid: P9QidWire::root_dir_default(),
            attach_lerror,
            rpcs_handled: 0,
        }
    }

    fn write_rlerror(tag: u16, ecode: u32, out: &mut [u8]) -> Option<usize> {
        if out.len() < P9_RLERROR_WIRE_BYTES {
            return None;
        }
        out[0..7].copy_from_slice(
            &P9HeaderWire::new(P9_RLERROR_WIRE_BYTES as u32, P9_RLERROR, tag).encode(),
        );
        out[7..11].copy_from_slice(&ecode.to_le_bytes());
        Some(P9_RLERROR_WIRE_BYTES)
    }

    pub fn handle_pdu(&mut self, req: &[u8], out: &mut [u8]) -> Option<usize> {
        let hdr = P9HeaderWire::decode(req)?;
        let pdu_len = hdr.size as usize;
        if pdu_len < P9_HEADER_BYTES || pdu_len > req.len() {
            return None;
        }
        let pdu = &req[..pdu_len];
        self.rpcs_handled = self.rpcs_handled.saturating_add(1);

        match hdr.ptype {
            P9_TVERSION => {
                let ver = P9VersionWire::decode(pdu)?;
                if ver.version != P9_VERSION_STR || out.len() < P9VersionWire::SIZE {
                    return Self::write_rlerror(hdr.tag, 22, out);
                }
                let neg = ver.msize.clamp(P9_QEMU_MIN_MSIZE, P9_DEFAULT_MSIZE);
                self.negotiated_msize = neg;
                self.attached_fid = None;
                let reply = P9VersionWire {
                    ptype: P9_RVERSION,
                    tag: hdr.tag,
                    msize: neg,
                    version: P9_VERSION_STR,
                };
                out[..P9VersionWire::SIZE].copy_from_slice(&reply.encode());
                Some(P9VersionWire::SIZE)
            }
            P9_TATTACH => {
                let tatt = P9TattachWire::decode(pdu)?;
                if let Some(ecode) = self.attach_lerror {
                    return Self::write_rlerror(hdr.tag, ecode, out);
                }
                if out.len() < P9_RATTACH_WIRE_BYTES {
                    return None;
                }
                self.attached_fid = Some(tatt.fid);
                out[0..7].copy_from_slice(
                    &P9HeaderWire::new(P9_RATTACH_WIRE_BYTES as u32, P9_RATTACH, hdr.tag).encode(),
                );
                out[7..20].copy_from_slice(&self.root_qid.encode());
                Some(P9_RATTACH_WIRE_BYTES)
            }
            P9_TCLUNK => {
                let tclk = P9TclunkWire::decode(pdu)?;
                if self.attached_fid != Some(tclk.fid) {
                    return Self::write_rlerror(hdr.tag, 9, out);
                }
                if out.len() < P9_RCLUNK_WIRE_BYTES {
                    return None;
                }
                self.attached_fid = None;
                out[0..7].copy_from_slice(
                    &P9HeaderWire::new(P9_RCLUNK_WIRE_BYTES as u32, P9_RCLUNK, hdr.tag).encode(),
                );
                Some(P9_RCLUNK_WIRE_BYTES)
            }
            _ => Self::write_rlerror(hdr.tag, 95, out),
        }
    }
}

/// Resolved `BAR4` register sub-region layout (`16 KiB` hardware/simulated vs. `4 KiB` host `IoMem`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Virtio9pBarLayout {
    pub common_off: usize,
    pub isr_off: usize,
    pub device_off: usize,
    pub notify_off: usize,
    pub notify_mult: usize,
    pub bar_bytes: usize,
    pub compact_4k: bool,
}

impl Virtio9pBarLayout {
    #[inline]
    pub const fn full_16k() -> Self {
        Self {
            common_off: VIRTIO_9P_COMMON_CFG_OFFSET,
            isr_off: VIRTIO_9P_ISR_CFG_OFFSET,
            device_off: VIRTIO_9P_DEVICE_CFG_OFFSET,
            notify_off: VIRTIO_9P_NOTIFY_CFG_OFFSET,
            notify_mult: VIRTIO_9P_NOTIFY_OFF_MULTIPLIER_DEFAULT,
            bar_bytes: VIRTIO_9P_BAR4_MMIO_BYTES,
            compact_4k: false,
        }
    }

    #[inline]
    pub const fn compact_4k() -> Self {
        Self {
            common_off: VIRTIO_9P_COMPACT_4K_COMMON_CFG_OFFSET,
            isr_off: VIRTIO_9P_COMPACT_4K_ISR_CFG_OFFSET,
            device_off: VIRTIO_9P_COMPACT_4K_DEVICE_CFG_OFFSET,
            notify_off: VIRTIO_9P_COMPACT_4K_NOTIFY_CFG_OFFSET,
            notify_mult: VIRTIO_9P_NOTIFY_OFF_MULTIPLIER_DEFAULT,
            bar_bytes: VIRTIO_9P_MIN_MMIO_BYTES,
            compact_4k: true,
        }
    }
}

pub(crate) fn map_virtio_9p_bar4(
    dev: &PciDevice,
) -> Result<(usize, Revocable<IoMem>, Option<Revocable<IoMem>>, Virtio9pBarLayout), KernReturn> {
    let common_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG).ok().flatten();
    let isr_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_ISR_CFG).ok().flatten();
    let device_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG).ok().flatten();
    let notify_cap = dev.find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG).ok().flatten();

    let preferred_bar = common_cap.map(|c| c.bar as usize).unwrap_or(VIRTIO_9P_BAR4_MMIO_INDEX);
    let mut chosen = None;
    for bar_idx in [preferred_bar, VIRTIO_9P_BAR4_MMIO_INDEX, 0, 2, 3, 5, 1] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            let len = mmio.try_access().map(|io| io.len()).unwrap_or(0);
            if len >= VIRTIO_9P_MIN_MMIO_BYTES {
                chosen = Some((bar_idx, mmio, len));
                break;
            }
        }
    }
    let (bar_index, bar4_mmio, bar_len) = chosen.ok_or(KernReturn::NotSupported)?;

    let mut layout = if bar_len >= VIRTIO_9P_BAR4_MMIO_BYTES {
        Virtio9pBarLayout::full_16k()
    } else {
        Virtio9pBarLayout::compact_4k()
    };
    layout.bar_bytes = bar_len;

    if let Some(cc) = common_cap {
        if (cc.bar as usize) == bar_index && (cc.offset as usize) + 0x38 <= bar_len {
            layout.common_off = cc.offset as usize;
        }
    }
    if let Some(ic) = isr_cap {
        if (ic.bar as usize) == bar_index && (ic.offset as usize) < bar_len {
            layout.isr_off = ic.offset as usize;
        }
    }
    if let Some(dc) = device_cap {
        if (dc.bar as usize) == bar_index && (dc.offset as usize) + 4 <= bar_len {
            layout.device_off = dc.offset as usize;
        }
    }

    let mut separate_notify = None;
    if let Some(nc) = notify_cap {
        let mult = if nc.notify_off_multiplier == 0 {
            VIRTIO_9P_NOTIFY_OFF_MULTIPLIER_DEFAULT
        } else {
            nc.notify_off_multiplier as usize
        };
        if (nc.bar as usize) == bar_index && (nc.offset as usize) + 2 <= bar_len {
            layout.notify_off = nc.offset as usize;
            layout.notify_mult = mult;
        } else if (nc.bar as usize) != bar_index {
            let n_mmio = kfail(dev.map_bar_mmio(nc.bar as usize))?;
            layout.notify_off = nc.offset as usize;
            layout.notify_mult = mult;
            separate_notify = Some(n_mmio);
        }
    }
    Ok((bar_index, bar4_mmio, separate_notify, layout))
}

pub(crate) fn read_pci_aer_and_ats_offsets(dev: &PciDevice) -> (u16, u16) {
    let (mut aer_off, mut ats_off) = (
        VIRTIO_9P_QEMU_AER_CAP_OFFSET_DEFAULT,
        VIRTIO_9P_QEMU_ATS_CAP_OFFSET_DEFAULT,
    );
    let mut ptr = PCI_EXT_CAP_OFFSET_START;
    for _ in 0..PCI_EXT_CAP_MAX_HOPS {
        if !(PCI_EXT_CAP_OFFSET_START..=0x0FF0).contains(&ptr) || (ptr & 3) != 0 {
            break;
        }
        let Ok(hdr) = dev.read_cfg_u32(ptr) else { break };
        if hdr == 0 || hdr == u32::MAX {
            break;
        }
        let cap_id = (hdr & 0xFFFF) as u16;
        if cap_id == PCI_EXT_CAP_ID_AER {
            aer_off = ptr as u16;
        } else if cap_id == PCI_EXT_CAP_ID_ATS {
            ats_off = ptr as u16;
        }
        ptr = ((hdr >> 20) & 0x0FFC) as usize;
    }
    (aer_off, ats_off)
}

/// Passive RAM-backed `4096`-byte host `IoMem` companion state for `from_mmio_for_test`.
pub struct PassiveRamVirtio9pState {
    pub cfg: Virtio9pConfigWire,
    pub server: SimP9ServerState,
    pub dev_used_idx: u16,
}

impl PassiveRamVirtio9pState {
    pub fn new(cfg: Virtio9pConfigWire) -> Self {
        Self { cfg, server: SimP9ServerState::new(None), dev_used_idx: 0 }
    }
}
