//! Stage M54 (`v9.4.0`) — 100% `#![forbid(unsafe_code)]` VirtIO-GPU `VIRTIO_GPU_CMD_GET_EDID`
//! Wire Codec, VESA EDID 1.4 (`128` / `256`-byte) Parser & Synthesizer, Contiguous SG-Run
//! Coalescer, and Validated Multi-Resolution Display Mode Catalog.

use crate::{
    VirtioGpuCtrlHdr, VESA_DESC_TAG_MONITOR_NAME, VESA_EDID_BASE_BLOCK_LEN, VESA_EDID_MAGIC,
    VIRTIO_GPU_CMD_GET_EDID, VIRTIO_GPU_GET_EDID_CMD_LEN, VIRTIO_GPU_RESP_OK_EDID,
};
use alloc::string::String;
use alloc::vec::Vec;
use rxnu_mach::KernReturn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub preferred: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVesaEdid {
    pub version: u8,
    pub revision: u8,
    pub checksum_valid: bool,
    pub manufacturer: [u8; 3],
    pub product_code: u16,
    pub serial_number: u32,
    pub monitor_name: String,
    pub width_cm: u8,
    pub height_cm: u8,
    pub preferred_width: u32,
    pub preferred_height: u32,
    pub preferred_refresh_hz: u32,
    pub modes: Vec<DisplayMode>,
}

impl ParsedVesaEdid {
    pub fn manufacturer_str(&self) -> &str {
        core::str::from_utf8(&self.manufacturer).unwrap_or("UNK")
    }

    pub fn supports_mode(&self, width: u32, height: u32) -> bool {
        self.modes
            .iter()
            .any(|m| m.width == width && m.height == height)
    }
}

/// Encodes `32`-byte `virtio_gpu_cmd_get_edid` (`VIRTIO_GPU_CMD_GET_EDID = 0x010A`).
pub fn encode_get_edid(scanout_id: u32) -> [u8; VIRTIO_GPU_GET_EDID_CMD_LEN] {
    let mut out = [0u8; VIRTIO_GPU_GET_EDID_CMD_LEN];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_GET_EDID,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&scanout_id.to_le_bytes());
    out
}

/// Decodes `virtio_gpu_resp_edid` (`hdr: 24B, size: u32, padding: u32, edid: [u8; 1024]`).
pub fn decode_edid_response(resp: &[u8]) -> Result<Vec<u8>, KernReturn> {
    if resp.len() < 32 + VESA_EDID_BASE_BLOCK_LEN {
        return Err(KernReturn::IoBadArgument);
    }
    let hdr = VirtioGpuCtrlHdr::decode(&resp[0..24])?;
    if hdr.cmd_type != VIRTIO_GPU_RESP_OK_EDID {
        return Err(KernReturn::Failure);
    }
    let size = (u32::from_le_bytes(resp[24..28].try_into().unwrap()) as usize)
        .min(1024)
        .min(resp.len() - 32);
    if size < VESA_EDID_BASE_BLOCK_LEN {
        return Err(KernReturn::IoBadArgument);
    }
    Ok(resp[32..32 + size].to_vec())
}

fn push_unique_mode(modes: &mut Vec<DisplayMode>, width: u32, height: u32, refresh_hz: u32, preferred: bool) {
    if !(640..=4096).contains(&width) || !(400..=2400).contains(&height) {
        return;
    }
    if let Some(existing) = modes
        .iter_mut()
        .find(|m| m.width == width && m.height == height)
    {
        if preferred {
            existing.preferred = true;
        }
        return;
    }
    modes.push(DisplayMode {
        width,
        height,
        refresh_hz: refresh_hz.clamp(30, 240),
        preferred,
    });
}

fn parse_dtd_18(desc: &[u8]) -> Option<(u32, u32, u32)> {
    if desc.len() < 18 || (desc[0] == 0 && desc[1] == 0) {
        return None;
    }
    let pclk_10khz = u16::from_le_bytes([desc[0], desc[1]]) as u64;
    let h_active = (desc[2] as u32) | (((desc[4] as u32) >> 4) << 8);
    let h_blank = (desc[3] as u32) | (((desc[4] as u32) & 0x0F) << 8);
    let v_active = (desc[5] as u32) | (((desc[7] as u32) >> 4) << 8);
    let v_blank = (desc[6] as u32) | (((desc[7] as u32) & 0x0F) << 8);
    if h_active < 640 || v_active < 400 {
        return None;
    }
    let total_px = ((h_active + h_blank) as u64) * ((v_active + v_blank) as u64);
    let refresh = if total_px > 0 {
        ((pclk_10khz * 10_000 + total_px / 2) / total_px) as u32
    } else {
        60
    };
    Some((h_active, v_active, refresh.clamp(30, 240)))
}

/// Parses a `>= 128`-byte VESA EDID 1.3/1.4 blob (plus optional CEA-861 extension DTDs).
pub fn parse_vesa_edid(raw: &[u8]) -> Result<ParsedVesaEdid, KernReturn> {
    if raw.len() < VESA_EDID_BASE_BLOCK_LEN || raw[0..8] != VESA_EDID_MAGIC {
        return Err(KernReturn::IoBadArgument);
    }
    let sum = raw[0..128].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    let checksum_valid = sum == 0;

    let mfg_be = u16::from_be_bytes([raw[8], raw[9]]);
    let c1 = (((mfg_be >> 10) & 0x1F) as u8).saturating_add(b'@');
    let c2 = (((mfg_be >> 5) & 0x1F) as u8).saturating_add(b'@');
    let c3 = ((mfg_be & 0x1F) as u8).saturating_add(b'@');
    let manufacturer = [
        if c1.is_ascii_uppercase() { c1 } else { b'X' },
        if c2.is_ascii_uppercase() { c2 } else { b'X' },
        if c3.is_ascii_uppercase() { c3 } else { b'X' },
    ];
    let product_code = u16::from_le_bytes([raw[10], raw[11]]);
    let serial_number = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let version = raw[18];
    let revision = raw[19];
    let width_cm = raw[21];
    let height_cm = raw[22];

    let mut monitor_name = String::new();
    let mut modes = Vec::new();
    let mut pref: Option<(u32, u32, u32)> = None;

    // 1. Parse 4 x 18-byte Detailed Timing / Monitor Descriptors at [54..126]
    for idx in 0..4usize {
        let off = 54 + idx * 18;
        let desc = &raw[off..off + 18];
        if let Some((w, h, hz)) = parse_dtd_18(desc) {
            let is_first = pref.is_none();
            if is_first {
                pref = Some((w, h, hz));
            }
            push_unique_mode(&mut modes, w, h, hz, is_first);
        } else if desc[0] == 0 && desc[1] == 0 && desc[2] == 0 && desc[3] == VESA_DESC_TAG_MONITOR_NAME {
            let mut s = String::new();
            for &ch in &desc[5..18] {
                if ch == 0x0A || ch == 0x00 {
                    break;
                }
                if (0x20..=0x7E).contains(&ch) {
                    s.push(ch as char);
                }
            }
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                monitor_name = String::from(trimmed);
            }
        }
    }

    // 2. Parse Established Timings I & II ([35], [36])
    let est1 = raw[35];
    let est2 = raw[36];
    if (est1 & (1 << 5)) != 0 {
        push_unique_mode(&mut modes, 640, 480, 60, false);
    }
    if (est1 & (1 << 0)) != 0 {
        push_unique_mode(&mut modes, 800, 600, 60, false);
    }
    if (est2 & (1 << 3)) != 0 {
        push_unique_mode(&mut modes, 1024, 768, 60, false);
    }
    if (est2 & (1 << 0)) != 0 {
        push_unique_mode(&mut modes, 1280, 1024, 75, false);
    }

    // 3. Parse 8 x 2-byte Standard Timings ([38..54])
    for idx in 0..8usize {
        let b0 = raw[38 + idx * 2];
        let b1 = raw[38 + idx * 2 + 1];
        if (b0 == 0x01 && b1 == 0x01) || b0 == 0x00 {
            continue;
        }
        let w = ((b0 as u32) + 31) * 8;
        let aspect = (b1 >> 6) & 0x03;
        let h = match aspect {
            0 => {
                if version > 1 || revision >= 3 {
                    (w * 10) / 16
                } else {
                    w
                }
            }
            1 => (w * 3) / 4,
            2 => (w * 4) / 5,
            _ => (w * 9) / 16,
        };
        let hz = ((b1 & 0x3F) as u32) + 60;
        push_unique_mode(&mut modes, w, h, hz, false);
    }

    // 4. Parse optional CEA-861 extension block DTDs ([128..256]) if present
    if raw.len() >= 256 && raw[128] == 0x02 {
        let dtd_start = (raw[130] as usize).clamp(4, 120);
        let mut off = 128 + dtd_start;
        while off + 18 <= 255 {
            if let Some((w, h, hz)) = parse_dtd_18(&raw[off..off + 18]) {
                push_unique_mode(&mut modes, w, h, hz, false);
            }
            off += 18;
        }
    }

    // Ensure standard VirtIO-GPU 2D arbitrary-scanout VESA & Retina 2x modes are always present
    for &(w, h) in &[
        (1024, 768),
        (1280, 720),
        (1280, 800),
        (1440, 900),
        (1680, 1050),
        (1920, 1080),
        (1920, 1200),
        (2560, 1440),
        (2560, 1600),
        (2880, 1800),
    ] {
        push_unique_mode(&mut modes, w, h, 60, false);
    }

    let (preferred_width, preferred_height, preferred_refresh_hz) =
        pref.unwrap_or((1280, 800, 60));
    push_unique_mode(
        &mut modes,
        preferred_width,
        preferred_height,
        preferred_refresh_hz,
        true,
    );
    modes.sort_by_key(|m| (m.width, m.height));

    if monitor_name.is_empty() {
        monitor_name = String::from("VirtIO Display");
    }

    Ok(ParsedVesaEdid {
        version,
        revision,
        checksum_valid,
        manufacturer,
        product_code,
        serial_number,
        monitor_name,
        width_cm,
        height_cm,
        preferred_width,
        preferred_height,
        preferred_refresh_hz,
        modes,
    })
}

/// Synthesizes a spec-compliant `128`-byte VESA EDID 1.4 base block (`checksum == 0`)
/// for `(pref_width, pref_height)` with `"RXN"` manufacturer and `"RXNU Display"` `0xFC` name.
pub fn synthesize_vesa_edid_128(pref_width: u32, pref_height: u32) -> [u8; VESA_EDID_BASE_BLOCK_LEN] {
    let w = pref_width.clamp(640, 4096);
    let h = pref_height.clamp(400, 2160);
    let mut b = [0u8; VESA_EDID_BASE_BLOCK_LEN];
    b[0..8].copy_from_slice(&VESA_EDID_MAGIC);
    // 'R' (18), 'X' (24), 'N' (14)
    let mfg_be: u16 = (18u16 << 10) | (24u16 << 5) | 14u16;
    b[8..10].copy_from_slice(&mfg_be.to_be_bytes());
    b[10..12].copy_from_slice(&0x5400u16.to_le_bytes());
    b[12..16].copy_from_slice(&0x2026_0940u32.to_le_bytes());
    b[16] = 1;
    b[17] = 36; // year 2026 (1990 + 36)
    b[18] = 1;
    b[19] = 4; // EDID 1.4
    b[20] = 0xA5; // Digital input, 8 bits per color, DisplayPort
    b[21] = 34;
    b[22] = 21;
    b[23] = 120; // gamma 2.20
    b[24] = 0x06;
    b[35] = (1 << 5) | (1 << 0); // 640x480@60, 800x600@60
    b[36] = 1 << 3; // 1024x768@60
    b[38..54].fill(0x01);
    // Standard Timing #0: 1280x800@60 -> (1280/8 - 31) = 129, aspect 0 (16:10)
    b[38] = 129;
    b[39] = 0x00;
    // Standard Timing #1: 1440x900@60 -> (1440/8 - 31) = 149, aspect 0 (16:10)
    b[40] = 149;
    b[41] = 0x00;
    // Standard Timing #2: 1920x1080@60 -> (1920/8 - 31) = 209, aspect 3 (16:9)
    b[42] = 209;
    b[43] = 0xC0;

    // Descriptor 0 ([54..72]): Preferred Detailed Timing Descriptor (60 Hz)
    let h_blank = 160u32;
    let v_blank = 32u32;
    let pclk_10khz = (((w + h_blank) * (h + v_blank) * 60) / 10_000).clamp(2500, 65000) as u16;
    b[54..56].copy_from_slice(&pclk_10khz.to_le_bytes());
    b[56] = (w & 0xFF) as u8;
    b[57] = (h_blank & 0xFF) as u8;
    b[58] = ((((w >> 8) & 0x0F) as u8) << 4) | (((h_blank >> 8) & 0x0F) as u8);
    b[59] = (h & 0xFF) as u8;
    b[60] = (v_blank & 0xFF) as u8;
    b[61] = ((((h >> 8) & 0x0F) as u8) << 4) | (((v_blank >> 8) & 0x0F) as u8);

    // Descriptor 1 ([72..90]): Monitor Name (0xFC) = "RXNU Display\n"
    b[75] = VESA_DESC_TAG_MONITOR_NAME;
    let name = b"RXNU Display\n";
    b[77..77 + name.len()].copy_from_slice(name);

    let sum127 = b[0..127].iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
    b[127] = 0u8.wrapping_sub(sum127);
    b
}

fn encode_dtd_18_exact(dst: &mut [u8], width: u32, height: u32, w_mm: u16, h_mm: u16) {
    let w = width.clamp(640, 4095);
    let h = height.clamp(400, 4095);
    let h_blank = 160u32;
    let v_blank = 45u32;
    let h_sync_off = 48u32;
    let h_sync_pw = 32u32;
    let v_sync_off = 3u32;
    let v_sync_pw = 6u32;
    let pclk_10khz =
        (((w as u64 + h_blank as u64) * (h as u64 + v_blank as u64) * 60) / 10_000)
            .clamp(2500, 65535) as u16;
    dst.fill(0);
    dst[0..2].copy_from_slice(&pclk_10khz.to_le_bytes());
    dst[2] = (w & 0xFF) as u8;
    dst[3] = (h_blank & 0xFF) as u8;
    dst[4] = ((((w >> 8) & 0x0F) as u8) << 4) | (((h_blank >> 8) & 0x0F) as u8);
    dst[5] = (h & 0xFF) as u8;
    dst[6] = (v_blank & 0xFF) as u8;
    dst[7] = ((((h >> 8) & 0x0F) as u8) << 4) | (((v_blank >> 8) & 0x0F) as u8);
    dst[8] = (h_sync_off & 0xFF) as u8;
    dst[9] = (h_sync_pw & 0xFF) as u8;
    dst[10] = (((v_sync_off & 0x0F) as u8) << 4) | ((v_sync_pw & 0x0F) as u8);
    dst[11] = ((((h_sync_off >> 8) & 0x03) as u8) << 6)
        | ((((h_sync_pw >> 8) & 0x03) as u8) << 4)
        | ((((v_sync_off >> 4) & 0x03) as u8) << 2)
        | (((v_sync_pw >> 4) & 0x03) as u8);
    dst[12] = (w_mm & 0xFF) as u8;
    dst[13] = (h_mm & 0xFF) as u8;
    dst[14] = ((((w_mm >> 8) & 0x0F) as u8) << 4) | (((h_mm >> 8) & 0x0F) as u8);
    dst[17] = 0x1E; // Digital separate +H/+V sync, non-interlaced
}

/// Builds a clean 128-byte computer-monitor VESA EDID 1.4 block (`extension_count = 0`, stripping
/// QEMU's CEA-861 TV extension block that causes macOS `CoreDisplay` to set `IOFBtv = Yes`) while
/// preserving vendor/product/monitor name and advertising standard VESA + Retina 2x timings.
pub fn build_clean_monitor_edid_128(
    base_edid: &[u8],
    pref_width: u32,
    pref_height: u32,
) -> [u8; VESA_EDID_BASE_BLOCK_LEN] {
    let mut b = synthesize_vesa_edid_128(pref_width, pref_height);
    let mut monitor_name = alloc::string::String::from("QEMU Monitor");
    if base_edid.len() >= VESA_EDID_BASE_BLOCK_LEN && base_edid[0..8] == VESA_EDID_MAGIC {
        // Preserve manufacturer, product, serial, year/week, and chromaticity coordinates
        b[8..18].copy_from_slice(&base_edid[8..18]);
        b[25..35].copy_from_slice(&base_edid[25..35]);
        if let Ok(parsed) = parse_vesa_edid(base_edid) {
            if !parsed.monitor_name.is_empty() {
                monitor_name = parsed.monitor_name;
            }
        }
    }
    b[18] = 1;
    b[19] = 4; // EDID 1.4
    b[20] = 0xA5; // Digital 8-bit DisplayPort
    let w_cm: u8 = 34;
    let h_cm: u8 = 21;
    b[21] = w_cm;
    b[22] = h_cm;
    b[23] = 120; // gamma 2.20
    b[24] = 0x06; // sRGB + Preferred Timing Mode (no non-continuous TV flags)
    b[35] = (1 << 5) | (1 << 0); // 640x480@60, 800x600@60
    b[36] = (1 << 3) | (1 << 0); // 1024x768@60, 1280x1024@75
    b[37] = 0x00;

    // 8 VESA Standard Timings covering 16:10, 16:9, and 4:3 desktop modes @ 60 Hz
    let std_timings: [(u8, u8); 8] = [
        (129, 0x00), // 1280x800@60 (16:10)
        (149, 0x00), // 1440x900@60 (16:10)
        (179, 0x00), // 1680x1050@60 (16:10)
        (209, 0xC0), // 1920x1080@60 (16:9)
        (209, 0x00), // 1920x1200@60 (16:10)
        (129, 0xC0), // 1280x720@60 (16:9)
        (169, 0x40), // 1600x1200@60 (4:3)
        (129, 0x80), // 1280x1024@60 (5:4)
    ];
    for (idx, &(t0, t1)) in std_timings.iter().enumerate() {
        b[38 + idx * 2] = t0;
        b[38 + idx * 2 + 1] = t1;
    }

    let w_mm = (w_cm as u16) * 10;
    let h_mm = (h_cm as u16) * 10;
    // Descriptor 0 ([54..72]): Preferred Detailed Timing (exact match for DisplayModeDesc)
    encode_dtd_18_exact(&mut b[54..72], pref_width, pref_height, w_mm, h_mm);
    // Descriptor 1 ([72..90]): Secondary high-res Retina/16:10 Detailed Timing
    let (sec_w, sec_h) = if pref_width == 2560 && pref_height == 1600 {
        (1920, 1200)
    } else {
        (2560, 1600)
    };
    encode_dtd_18_exact(&mut b[72..90], sec_w, sec_h, w_mm, h_mm);

    // Descriptor 2 ([90..108]): Monitor Range Limits (0xFD: 50-125 Hz, 30-160 kHz, 2550 MHz)
    b[90..108].fill(0);
    b[93] = 0xFD;
    b[95] = 50;
    b[96] = 125;
    b[97] = 30;
    b[98] = 160;
    b[99] = 255; // 255 * 10 MHz = 2550 MHz max pixel clock
    b[101] = 0x0A;
    b[102..108].fill(0x20);

    // Descriptor 3 ([108..126]): Monitor Name (0xFC)
    b[108..126].fill(0);
    b[111] = VESA_DESC_TAG_MONITOR_NAME;
    let name_bytes = monitor_name.as_bytes();
    let copy_len = name_bytes.len().min(12);
    for i in 0..13 {
        b[113 + i] = if i < copy_len {
            let ch = name_bytes[i];
            if (0x20..=0x7E).contains(&ch) { ch } else { b' ' }
        } else if i == copy_len {
            b'\n'
        } else {
            b' '
        };
    }

    b[126] = 0; // Zero extension blocks (no CEA-861 TV block)
    let sum127 = b[0..127].iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
    b[127] = 0u8.wrapping_sub(sum127);
    b
}

/// Coalesces adjacent 4 KiB page addresses (`addr[i+1] == addr[i] + page_size`) into compact
/// `(start_addr, total_bytes)` runs without truncating any backing pages so full-resolution
/// `IOSurface` buffers attach completely even when fragmented under `iommu_platform=off`.
pub fn coalesce_sg_page_runs(page_addrs: &[u64], page_size: u32) -> Vec<(u64, u32)> {
    let mut runs: Vec<(u64, u32)> = Vec::new();
    let psz = page_size as u64;
    for &raw_pa in page_addrs {
        let pa = raw_pa & !0xFFFu64;
        if let Some(last) = runs.last_mut() {
            let expected_next = last.0.saturating_add(last.1 as u64);
            if pa == expected_next && (last.1 as u64) + psz <= (u32::MAX as u64 - psz) {
                last.1 += page_size;
                continue;
            }
        }
        runs.push((pa, page_size));
    }
    runs
}

impl rio_kit::ServiceInstance for crate::VirtioGpuController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOGPU"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        // Conform to `IONDRVDevice` so macOS `SPDisplaysReporter` links `CGDisplayIOServicePort`
        // (`AppleVirtIOFramebuffer@0`) via its parent (`AppleVirtIOGPUDriver`) into `spdisplays_ndrvs`
        // and `About → Graphics` displays `RXNU VirtIO-GPU 2D 16 MB`.
        &["IONDRVDevice", "IOService"]
    }

    fn export_properties(&self, out: &mut rxnu_osserialize::PropMap) {
        use rxnu_osserialize::OsValue;
        let tel = self.telemetry();
        let parsed = self.parsed_edid();
        out.insert("IOName", OsValue::string("virtio-gpu-2d"));
        out.insert("NumScanouts", OsValue::u64(tel.num_scanouts as u64));
        out.insert("DisplayWidth", OsValue::u64(tel.display_width as u64));
        out.insert("DisplayHeight", OsValue::u64(tel.display_height as u64));
        out.insert("DisplayEnabled", OsValue::Bool(tel.display_enabled));
        out.insert("VtdIovaActive", OsValue::Bool(tel.use_vtd_iova));
        out.insert("VtdDomainId", OsValue::u64(crate::VIRTIO_GPU_VTD_DOMAIN_ID as u64));
        out.insert("VtdIovaBase", OsValue::u64(crate::VIRTIO_GPU_IOVA_BASE));
        out.insert("ControlqCommands", OsValue::u64(tel.controlq_commands));
        out.insert("CursorqEnabled", OsValue::Bool(tel.cursorq_enabled));
        out.insert("CursorqCommands", OsValue::u64(tel.cursorq_commands));
        out.insert("CursorResourceId", OsValue::u64(tel.cursor_resource_id as u64));
        out.insert("CursorX", OsValue::u64(tel.cursor_x as u64));
        out.insert("CursorY", OsValue::u64(tel.cursor_y as u64));
        out.insert("DoubleBuffered", OsValue::Bool(tel.double_buffered));
        out.insert("ScanoutFlushes", OsValue::u64(tel.scanout_flushes));
        out.insert("DamageRectFlushes", OsValue::u64(tel.damage_rect_flushes));
        out.insert("PageFlips", OsValue::u64(tel.page_flips));
        out.insert("ActiveResourceId", OsValue::u64(tel.active_resource_id as u64));
        out.insert("BackbufferResourceId", OsValue::u64(tel.backbuffer_resource_id as u64));
        out.insert("EdidNegotiated", OsValue::Bool(self.edid_negotiated()));
        out.insert("EdidManufacturer", OsValue::string(parsed.manufacturer_str()));
        out.insert("EdidMonitorName", OsValue::string(&parsed.monitor_name));
        out.insert("EdidByteLength", OsValue::u64(self.edid_blob().len() as u64));
        out.insert("ModeSwitches", OsValue::u64(self.mode_switches()));
    }
}
