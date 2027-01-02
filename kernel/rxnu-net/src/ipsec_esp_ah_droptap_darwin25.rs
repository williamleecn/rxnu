#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity module for:
//! - `bsd/netinet6/esp.h`: RFC 4303 IPsec `ESP` (`IPPROTO_ESP = 50`) wire header/trailer
//!   and monotonic padding encapsulate/decapsulate codec
//! - `bsd/netinet6/ah.h`: RFC 4302 IPsec `AH` (`IPPROTO_AH = 51`) wire header + ICV codec
//!   and IPv4/IPv6 mutable-field zeroing helpers
//! - RFC 4303 §3.4.3 sliding 32/64/128-packet anti-replay window with pre-AEAD `check_only`
//!   and post-auth `commit_authenticated`
//! - `bsd/net/iptap.h` & `bsd/net/droptap.h`: `IPTAP_IFNAME`, `DROPTAP_IFNAME`,
//!   `DROP_REASON_*` 32-bit bit-field encoding, flags, and `DroptapHeaderWire` metadata codec.
//!
//! Exposed strictly as `rxnu_net::ipsec_esp_ah_droptap_darwin25` (no crate-root glob re-export).

use alloc::vec::Vec;

// 1. bsd/netinet6/esp.h — RFC 4303 IPsec ESP (`IPPROTO_ESP = 50`)
pub const IPPROTO_ESP: u8 = 50;
pub const ESP_AUTH_MAXSUMSIZE: usize = 64; // esp.h:101

/// RFC 4303 / XNU `struct newesp` 8-byte big-endian fixed prefix (`esp.h:81-83`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EspHeaderWire {
    pub spi: u32,
    pub seq: u32,
}

impl EspHeaderWire {
    pub const WIRE_LEN: usize = 8;

    #[inline]
    pub const fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let s = self.spi.to_be_bytes();
        let q = self.seq.to_be_bytes();
        [s[0], s[1], s[2], s[3], q[0], q[1], q[2], q[3]]
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            spi: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            seq: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }
}

/// RFC 4303 / XNU `struct esptail` 2-byte trailer (`esp.h:92-96`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EspTrailerWire {
    pub pad_len: u8,
    pub next_header: u8,
}

impl EspTrailerWire {
    pub const WIRE_LEN: usize = 2;

    #[inline]
    pub const fn encode(&self) -> [u8; Self::WIRE_LEN] {
        [self.pad_len, self.next_header]
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            pad_len: bytes[0],
            next_header: bytes[1],
        })
    }
}

/// Decapsulated plaintext view of an RFC 4303 ESP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EspDecapView<'a> {
    pub header: EspHeaderWire,
    pub iv: &'a [u8],
    pub payload: &'a [u8],
    pub trailer: EspTrailerWire,
    pub icv: &'a [u8],
}

/// Encapsulates an RFC 4303 ESP plaintext frame with monotonic padding `[1, 2, ..., pad_len]`
/// such that `(payload.len() + pad_len + 2) % block_align == 0`.
pub fn encapsulate_esp_plaintext_frame(
    spi: u32,
    seq: u32,
    iv: &[u8],
    payload: &[u8],
    next_header: u8,
    block_align: usize,
    icv_tag: &[u8],
) -> Option<Vec<u8>> {
    if block_align == 0 || block_align > 256 {
        return None;
    }
    let unpadded = payload.len().checked_add(EspTrailerWire::WIRE_LEN)?;
    let rem = unpadded % block_align;
    let pad_len = if rem == 0 { 0 } else { block_align - rem };
    if pad_len > u8::MAX as usize {
        return None;
    }
    let total = EspHeaderWire::WIRE_LEN
        .checked_add(iv.len())?
        .checked_add(payload.len())?
        .checked_add(pad_len)?
        .checked_add(EspTrailerWire::WIRE_LEN)?
        .checked_add(icv_tag.len())?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&EspHeaderWire { spi, seq }.encode());
    out.extend_from_slice(iv);
    out.extend_from_slice(payload);
    for i in 1..=pad_len {
        out.push(i as u8);
    }
    out.extend_from_slice(
        &EspTrailerWire {
            pad_len: pad_len as u8,
            next_header,
        }
        .encode(),
    );
    out.extend_from_slice(icv_tag);
    Some(out)
}

/// Decapsulates an RFC 4303 ESP plaintext frame, validating monotonic padding bytes `[1..=pad_len]`.
pub fn decapsulate_esp_plaintext_frame(
    frame: &[u8],
    iv_len: usize,
    icv_len: usize,
) -> Option<EspDecapView<'_>> {
    let min_len = EspHeaderWire::WIRE_LEN
        .checked_add(iv_len)?
        .checked_add(EspTrailerWire::WIRE_LEN)?
        .checked_add(icv_len)?;
    if frame.len() < min_len {
        return None;
    }
    let header = EspHeaderWire::decode(frame)?;
    let iv_start = EspHeaderWire::WIRE_LEN;
    let iv_end = iv_start + iv_len;
    let icv_start = frame.len() - icv_len;
    let tail_start = icv_start - EspTrailerWire::WIRE_LEN;
    let trailer = EspTrailerWire::decode(&frame[tail_start..icv_start])?;
    let pad_len = trailer.pad_len as usize;
    let body = &frame[iv_end..tail_start];
    if pad_len > body.len() {
        return None;
    }
    let pad_start = body.len() - pad_len;
    let pad = &body[pad_start..];
    for (idx, &b) in pad.iter().enumerate() {
        if b != (idx + 1) as u8 {
            return None;
        }
    }
    Some(EspDecapView {
        header,
        iv: &frame[iv_start..iv_end],
        payload: &body[..pad_start],
        trailer,
        icv: &frame[icv_start..],
    })
}

// 2. bsd/netinet6/ah.h — RFC 4302 IPsec AH (`IPPROTO_AH = 51`)
pub const IPPROTO_AH: u8 = 51;
pub const AH_MAXSUMSIZE: usize = 64; // ah.h:88

/// RFC 4302 / XNU `struct newah` 12-byte big-endian fixed prefix (`ah.h:56-63`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AhHeaderWire {
    pub next_header: u8,
    /// Payload Len in 32-bit words minus 2 (per RFC 4302 §2.2).
    pub payload_len_words_minus_2: u8,
    pub reserved: u16,
    pub spi: u32,
    pub seq: u32,
}

impl AhHeaderWire {
    pub const FIXED_LEN: usize = 12;

    /// Total AH header length in bytes: `(payload_len_words_minus_2 + 2) * 4`.
    #[inline]
    pub const fn total_len(&self) -> usize {
        (self.payload_len_words_minus_2 as usize + 2) * 4
    }

    #[inline]
    pub fn from_icv_len(next_header: u8, spi: u32, seq: u32, icv_len: usize) -> Option<Self> {
        if icv_len % 4 != 0 || icv_len > AH_MAXSUMSIZE {
            return None;
        }
        let total_words = (Self::FIXED_LEN + icv_len) / 4;
        if total_words < 2 || total_words - 2 > u8::MAX as usize {
            return None;
        }
        Some(Self {
            next_header,
            payload_len_words_minus_2: (total_words - 2) as u8,
            reserved: 0,
            spi,
            seq,
        })
    }

    pub fn encode_with_icv(&self, icv: &[u8]) -> Option<Vec<u8>> {
        if icv.len() % 4 != 0 || Self::FIXED_LEN + icv.len() != self.total_len() {
            return None;
        }
        let mut out = Vec::with_capacity(self.total_len());
        out.push(self.next_header);
        out.push(self.payload_len_words_minus_2);
        out.extend_from_slice(&self.reserved.to_be_bytes());
        out.extend_from_slice(&self.spi.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(icv);
        Some(out)
    }

    pub fn decode_with_icv(bytes: &[u8]) -> Option<(Self, &[u8])> {
        if bytes.len() < Self::FIXED_LEN {
            return None;
        }
        let hdr = Self {
            next_header: bytes[0],
            payload_len_words_minus_2: bytes[1],
            reserved: u16::from_be_bytes([bytes[2], bytes[3]]),
            spi: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            seq: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        };
        let total = hdr.total_len();
        if total < Self::FIXED_LEN || bytes.len() < total {
            return None;
        }
        Some((hdr, &bytes[Self::FIXED_LEN..total]))
    }
}

/// Zeroes IPv4 mutable fields for AH ICV computation (RFC 4302 §3.3.3.1.1):
/// TOS/DSCP-ECN (byte 1), Flags/Fragment-Offset (bytes 6..8), TTL (byte 8),
/// and Header Checksum (bytes 10..12).
#[inline]
pub fn zero_ipv4_mutable_fields_for_ah(hdr20: &mut [u8]) -> bool {
    if hdr20.len() < 20 || (hdr20[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((hdr20[0] & 0x0f) as usize) * 4;
    if ihl < 20 || hdr20.len() < ihl {
        return false;
    }
    hdr20[1] = 0; // TOS / DSCP-ECN
    hdr20[6] = 0; // Flags + Frag Offset high
    hdr20[7] = 0; // Frag Offset low
    hdr20[8] = 0; // TTL
    hdr20[10] = 0; // Header Checksum high
    hdr20[11] = 0; // Header Checksum low
    true
}

/// Zeroes IPv6 mutable fields for AH ICV computation (RFC 4302 §3.3.3.1.2):
/// Traffic Class (low 4 bits of byte 0 + high 4 bits of byte 1),
/// Flow Label (low 4 bits of byte 1 + bytes 2..4), and Hop Limit (byte 7).
#[inline]
pub fn zero_ipv6_mutable_fields_for_ah(hdr40: &mut [u8]) -> bool {
    if hdr40.len() < 40 || (hdr40[0] >> 4) != 6 {
        return false;
    }
    hdr40[0] &= 0xf0; // preserve version nibble, zero TC high nibble
    hdr40[1] = 0; // zero TC low nibble + Flow Label top nibble
    hdr40[2] = 0; // zero Flow Label
    hdr40[3] = 0; // zero Flow Label
    hdr40[7] = 0; // zero Hop Limit
    true
}

// 3. RFC 4303 §3.4.3 — Sliding 32/64/128-packet anti-replay window
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    ZeroSequence,
    TooOld,
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpsecReplayWindow128 {
    pub highest_seq: u64,
    pub bitmap: u128,
    pub window_size: u8,
}

impl IpsecReplayWindow128 {
    /// Creates a new anti-replay window. `window_size` is clamped/validated to 32, 64, or 128.
    #[inline]
    pub const fn new(window_size: u8) -> Option<Self> {
        match window_size {
            32 | 64 | 128 => Some(Self {
                highest_seq: 0,
                bitmap: 0,
                window_size,
            }),
            _ => None,
        }
    }

    /// Pre-AEAD replay check: rejects `seq == 0`, packets older than `window_size`,
    /// and duplicates without mutating window state.
    #[inline]
    pub const fn check_only(&self, seq: u64) -> Result<(), ReplayError> {
        if seq == 0 {
            return Err(ReplayError::ZeroSequence);
        }
        if seq > self.highest_seq {
            return Ok(());
        }
        let diff = self.highest_seq - seq;
        if diff >= self.window_size as u64 {
            return Err(ReplayError::TooOld);
        }
        if (self.bitmap & (1u128 << diff)) != 0 {
            return Err(ReplayError::Duplicate);
        }
        Ok(())
    }

    /// Commits a sequence number ONLY after AEAD/ICV authentication succeeds.
    #[inline]
    pub fn commit_authenticated(&mut self, seq: u64) {
        if seq == 0 {
            return;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= self.window_size as u64 {
                self.bitmap = 1u128;
            } else {
                self.bitmap = (self.bitmap << shift) | 1u128;
                if self.window_size < 128 {
                    self.bitmap &= (1u128 << self.window_size) - 1;
                }
            }
            self.highest_seq = seq;
        } else {
            let diff = self.highest_seq - seq;
            if diff < self.window_size as u64 {
                self.bitmap |= 1u128 << diff;
            }
        }
    }
}

// 4. bsd/net/iptap.h & bsd/net/droptap.h — Darwin 25 packet/drop-tap parity
pub const IPTAP_IFNAME: &str = "iptap"; // iptap.h:38
pub const DROPTAP_IFNAME: &str = "droptap"; // droptap.h:35
pub const DROPTAP_DROPFUNC_MAXLEN: usize = 64; // droptap.h:38

pub const DROPTAP_FLAG_DIR_IN: u16 = 0x0001; // droptap.h:374
pub const DROPTAP_FLAG_DIR_OUT: u16 = 0x0002; // droptap.h:375
pub const DROPTAP_FLAG_L2_MISSING: u16 = 0x0004; // droptap.h:376

pub const DROP_COMPONENT_MASK: u32 = 0x0f00_0000; // droptap.h:78
pub const DROP_COMPONENT_OFFSET: u32 = 24; // droptap.h:79
pub const DROP_DOMAIN_MASK: u32 = 0x00ff_0000; // droptap.h:81
pub const DROP_DOMAIN_OFFSET: u32 = 16; // droptap.h:82
pub const DROP_CODE_MASK: u32 = 0x0000_ffff; // droptap.h:84

pub const DROPTAP_UNSPEC: u32 = 0;
pub const DROPTAP_SKYWALK: u32 = 1;
pub const DROPTAP_BSD: u32 = 2;

pub const DROPTAP_TCP: u32 = 1;
pub const DROPTAP_UDP: u32 = 2;
pub const DROPTAP_IP: u32 = 3;
pub const DROPTAP_SOCK: u32 = 4;
pub const DROPTAP_DLIL: u32 = 5;
pub const DROPTAP_IPSEC: u32 = 6;
pub const DROPTAP_IP6: u32 = 7;
pub const DROPTAP_MPTCP: u32 = 8;
pub const DROPTAP_PF: u32 = 9;
pub const DROPTAP_BRIDGE: u32 = 10;

/// XNU `DROP_REASON(component, domain, code)` (`droptap.h:89-92`).
#[inline]
pub const fn drop_reason(component: u32, domain: u32, code: u32) -> u32 {
    ((component & 0x0f) << DROP_COMPONENT_OFFSET)
        | ((domain & 0xff) << DROP_DOMAIN_OFFSET)
        | (code & DROP_CODE_MASK)
}

pub const DROP_REASON_UNSPECIFIED: u32 = drop_reason(DROPTAP_UNSPEC, DROPTAP_UNSPEC, 0);
pub const DROP_REASON_FULL_SOCK_RCVBUF: u32 = drop_reason(DROPTAP_BSD, DROPTAP_SOCK, 1);
pub const DROP_REASON_DLIL_NO_PROTO: u32 = drop_reason(DROPTAP_BSD, DROPTAP_DLIL, 9);
pub const DROP_REASON_PF_DROP: u32 = drop_reason(DROPTAP_BSD, DROPTAP_PF, 10);
pub const DROP_REASON_TCP_RST: u32 = drop_reason(DROPTAP_BSD, DROPTAP_TCP, 1);
pub const DROP_REASON_TCP_CHECKSUM_INCORRECT: u32 = drop_reason(DROPTAP_BSD, DROPTAP_TCP, 7);
pub const DROP_REASON_IP_BAD_CHECKSUM: u32 = drop_reason(DROPTAP_BSD, DROPTAP_IP, 9);
pub const DROP_REASON_IP_OUTBOUND_IPSEC_POLICY: u32 = drop_reason(DROPTAP_BSD, DROPTAP_IP, 24);
pub const DROP_REASON_IPSEC_REJECT: u32 = drop_reason(DROPTAP_BSD, DROPTAP_IPSEC, 1);
pub const DROP_REASON_IP6_BAD_HLIM: u32 = drop_reason(DROPTAP_BSD, DROPTAP_IP6, 9);
pub const DROP_REASON_UDP_BAD_CHECKSUM: u32 = drop_reason(DROPTAP_BSD, DROPTAP_UDP, 4);
pub const DROP_REASON_UDP_IPSEC: u32 = drop_reason(DROPTAP_BSD, DROPTAP_UDP, 9);

/// Compact wire codec for the droptap metadata suffix (`struct droptap_header` fields after
/// `dth_pktap_hdr`: `dth_dropreason: u32`, `dth_dropfunc_size: u8`, `dth_dropline: u16`,
/// `dth_dropfunc[<=64]`, `bsd/net/droptap.h:44-50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroptapHeaderWire {
    pub dropreason: u32,
    pub dropline: u16,
    pub dropfunc: Vec<u8>,
}

impl DroptapHeaderWire {
    pub const FIXED_LEN: usize = 7; // u32 dropreason + u8 func_size + u16 dropline

    pub fn new(dropreason: u32, dropline: u16, dropfunc: &[u8]) -> Option<Self> {
        if dropfunc.len() > DROPTAP_DROPFUNC_MAXLEN {
            return None;
        }
        Some(Self {
            dropreason,
            dropline,
            dropfunc: dropfunc.to_vec(),
        })
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.dropfunc.len() > DROPTAP_DROPFUNC_MAXLEN {
            return None;
        }
        let mut out = Vec::with_capacity(Self::FIXED_LEN + self.dropfunc.len());
        out.extend_from_slice(&self.dropreason.to_ne_bytes());
        out.push(self.dropfunc.len() as u8);
        out.extend_from_slice(&self.dropline.to_ne_bytes());
        out.extend_from_slice(&self.dropfunc);
        Some(out)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::FIXED_LEN {
            return None;
        }
        let dropreason = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let func_len = bytes[4] as usize;
        if func_len > DROPTAP_DROPFUNC_MAXLEN || bytes.len() < Self::FIXED_LEN + func_len {
            return None;
        }
        let dropline = u16::from_ne_bytes([bytes[5], bytes[6]]);
        Some(Self {
            dropreason,
            dropline,
            dropfunc: bytes[Self::FIXED_LEN..Self::FIXED_LEN + func_len].to_vec(),
        })
    }
}
