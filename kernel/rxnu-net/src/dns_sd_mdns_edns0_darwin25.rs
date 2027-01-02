#![forbid(unsafe_code)]

//! Apple Bonjour RFC 6762 `mDNS`, RFC 6763 `DNS-SD` (`PTR`/`SRV`/`TXT`),
//! RFC 6891 `EDNS(0)`, and loop-proof `0xC0` compressed multi-RR wire codec.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const MDNS_PORT: u16 = 5353;
pub const DNS_PORT: u16 = 53;
pub const MDNS_IPV4_MCAST: [u8; 4] = [224, 0, 0, 251];
pub const MDNS_IPV6_MCAST: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
pub const MDNS_QCLASS_UNICAST_RESPONSE: u16 = 0x8000;
pub const MDNS_RRCLASS_CACHE_FLUSH: u16 = 0x8000;

pub const DNS_CLASS_IN: u16 = 1;
pub const DNS_CLASS_ANY: u16 = 255;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_NS: u16 = 2;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_SOA: u16 = 6;
pub const DNS_TYPE_PTR: u16 = 12;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_SRV: u16 = 33;
pub const DNS_TYPE_OPT: u16 = 41;
pub const DNS_TYPE_NSEC: u16 = 47;
pub const DNS_TYPE_ANY: u16 = 255;

pub const DNS_RCODE_NOERROR: u8 = 0;
pub const DNS_RCODE_FORMERR: u8 = 1;
pub const DNS_RCODE_SERVFAIL: u8 = 2;
pub const DNS_RCODE_NXDOMAIN: u8 = 3;
pub const DNS_RCODE_NOTIMP: u8 = 4;
pub const DNS_RCODE_REFUSED: u8 = 5;

pub const DNS_FLAG_QR: u16 = 0x8000;
pub const DNS_FLAG_AA: u16 = 0x0400;
pub const DNS_FLAG_TC: u16 = 0x0200;
pub const DNS_FLAG_RD: u16 = 0x0100;
pub const DNS_FLAG_RA: u16 = 0x0080;
pub const DNS_FLAG_AD: u16 = 0x0020;
pub const DNS_FLAG_CD: u16 = 0x0010;

pub const EDNS0_DO_FLAG: u16 = 0x8000;
pub const DNS_HEADER_LEN: usize = 12;
pub const MAX_DNS_LABEL_LEN: usize = 63;
pub const MAX_DNS_NAME_LEN: usize = 253;
pub const MAX_DNS_PTR_JUMPS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsWireError {
    Truncated,
    InvalidLabelLen,
    NameTooLong,
    InvalidUtf8,
    ForwardPointer,
    PointerLoopLimit,
    InvalidRdLength,
    InvalidEdnsOpt,
    InvalidName,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DnsHeaderWire {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeaderWire {
    #[inline]
    pub const fn is_response(&self) -> bool { (self.flags & DNS_FLAG_QR) != 0 }
    #[inline]
    pub const fn is_authoritative(&self) -> bool { (self.flags & DNS_FLAG_AA) != 0 }
    #[inline]
    pub const fn rcode(&self) -> u8 { (self.flags & 0x000F) as u8 }

    pub fn encode(&self) -> [u8; DNS_HEADER_LEN] {
        let mut out = [0u8; DNS_HEADER_LEN];
        out[0..2].copy_from_slice(&self.id.to_be_bytes());
        out[2..4].copy_from_slice(&self.flags.to_be_bytes());
        out[4..6].copy_from_slice(&self.qdcount.to_be_bytes());
        out[6..8].copy_from_slice(&self.ancount.to_be_bytes());
        out[8..10].copy_from_slice(&self.nscount.to_be_bytes());
        out[10..12].copy_from_slice(&self.arcount.to_be_bytes());
        out
    }

    pub fn decode(pkt: &[u8]) -> Result<Self, DnsWireError> {
        if pkt.len() < DNS_HEADER_LEN {
            return Err(DnsWireError::Truncated);
        }
        Ok(Self {
            id: u16::from_be_bytes([pkt[0], pkt[1]]),
            flags: u16::from_be_bytes([pkt[2], pkt[3]]),
            qdcount: u16::from_be_bytes([pkt[4], pkt[5]]),
            ancount: u16::from_be_bytes([pkt[6], pkt[7]]),
            nscount: u16::from_be_bytes([pkt[8], pkt[9]]),
            arcount: u16::from_be_bytes([pkt[10], pkt[11]]),
        })
    }
}

/// Decodes a DNS domain name with loop-proof `0xC0` pointer compression.
/// Enforces `<= 63` octets/label, `<= 253` total length, backward-only pointers,
/// and `<= MAX_DNS_PTR_JUMPS` compression pointer jumps.
pub fn decode_dns_name_checked(pkt: &[u8], offset: usize) -> Result<(String, usize), DnsWireError> {
    let (mut name, mut pos, mut jumped, mut end_pos, mut ptr_jumps) =
        (String::new(), offset, false, offset, 0usize);
    loop {
        if pos >= pkt.len() {
            return Err(DnsWireError::Truncated);
        }
        let len_or_ptr = pkt[pos];
        if len_or_ptr == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        let prefix = len_or_ptr & 0xC0;
        if prefix == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err(DnsWireError::Truncated);
            }
            ptr_jumps += 1;
            if ptr_jumps > MAX_DNS_PTR_JUMPS {
                return Err(DnsWireError::PointerLoopLimit);
            }
            let target = (((len_or_ptr & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if target >= pos {
                return Err(DnsWireError::ForwardPointer);
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = target;
            continue;
        }
        if prefix != 0 {
            return Err(DnsWireError::InvalidLabelLen);
        }
        let label_len = len_or_ptr as usize;
        if label_len > MAX_DNS_LABEL_LEN {
            return Err(DnsWireError::InvalidLabelLen);
        }
        if pos + 1 + label_len > pkt.len() {
            return Err(DnsWireError::Truncated);
        }
        let label_str = core::str::from_utf8(&pkt[pos + 1..pos + 1 + label_len])
            .map_err(|_| DnsWireError::InvalidUtf8)?;
        let added = label_str.len() + usize::from(!name.is_empty());
        if name.len() + added > MAX_DNS_NAME_LEN {
            return Err(DnsWireError::NameTooLong);
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label_str);
        pos += 1 + label_len;
    }
    Ok((name, end_pos))
}

/// Suffix-table DNS name compressor emitting `0xC000 | prev_offset` pointers.
#[derive(Debug, Default)]
pub struct DnsNameCompressor {
    table: BTreeMap<String, u16>,
}

impl DnsNameCompressor {
    pub fn new() -> Self {
        Self { table: BTreeMap::new() }
    }

    pub fn write_name(&mut self, out: &mut Vec<u8>, name: &str) -> Result<(), DnsWireError> {
        let trimmed = name.trim_end_matches('.');
        if trimmed.is_empty() {
            out.push(0);
            return Ok(());
        }
        if trimmed.len() > MAX_DNS_NAME_LEN {
            return Err(DnsWireError::NameTooLong);
        }
        let labels: Vec<&str> = trimmed.split('.').collect();
        if labels.iter().any(|l| l.is_empty() || l.len() > MAX_DNS_LABEL_LEN) {
            return Err(DnsWireError::InvalidName);
        }
        for i in 0..labels.len() {
            let suffix_lower = labels[i..].join(".").to_ascii_lowercase();
            if let Some(&prev_off) = self.table.get(&suffix_lower) {
                out.extend_from_slice(&(0xC000u16 | prev_off).to_be_bytes());
                return Ok(());
            }
            let pos = out.len();
            if pos < 0x4000 {
                self.table.insert(suffix_lower, pos as u16);
            }
            let label = labels[i];
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestionWire {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub unicast_response: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRdataWire {
    A([u8; 4]),
    AAAA([u8; 16]),
    Ptr(String),
    Cname(String),
    Srv { priority: u16, weight: u16, port: u16, target: String },
    Txt(Vec<Vec<u8>>),
    Edns0Opt {
        udp_payload_size: u16,
        ext_rcode: u8,
        version: u8,
        dnssec_ok: bool,
        options: Vec<(u16, Vec<u8>)>,
    },
    Raw(u16, Vec<u8>),
}

impl DnsRdataWire {
    pub fn rtype(&self) -> u16 {
        match self {
            Self::A(_) => DNS_TYPE_A,
            Self::AAAA(_) => DNS_TYPE_AAAA,
            Self::Ptr(_) => DNS_TYPE_PTR,
            Self::Cname(_) => DNS_TYPE_CNAME,
            Self::Srv { .. } => DNS_TYPE_SRV,
            Self::Txt(_) => DNS_TYPE_TXT,
            Self::Edns0Opt { .. } => DNS_TYPE_OPT,
            Self::Raw(t, _) => *t,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecordWire {
    pub name: String,
    pub rclass: u16,
    pub cache_flush: bool,
    pub ttl: u32,
    pub rdata: DnsRdataWire,
}

impl DnsRecordWire {
    pub fn new(name: impl Into<String>, rclass: u16, ttl: u32, rdata: DnsRdataWire) -> Self {
        Self { name: name.into(), rclass, cache_flush: false, ttl, rdata }
    }

    pub fn new_mdns(name: impl Into<String>, rclass: u16, cache_flush: bool, ttl: u32, rdata: DnsRdataWire) -> Self {
        Self { name: name.into(), rclass, cache_flush, ttl, rdata }
    }

    pub fn new_edns0(udp_payload_size: u16, ext_rcode: u8, version: u8, dnssec_ok: bool, options: Vec<(u16, Vec<u8>)>) -> Self {
        Self {
            name: String::new(),
            rclass: udp_payload_size,
            cache_flush: false,
            ttl: 0,
            rdata: DnsRdataWire::Edns0Opt { udp_payload_size, ext_rcode, version, dnssec_ok, options },
        }
    }
}

/// RFC 6763 Section 6.3 DNS-SD TXT `key[=value]` parser (skips empty entries).
pub fn parse_dns_sd_txt_kv(entries: &[Vec<u8>]) -> Vec<(&[u8], Option<&[u8]>)> {
    let mut pairs = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        if let Some(eq_idx) = entry.iter().position(|&b| b == b'=') {
            if eq_idx > 0 {
                pairs.push((&entry[..eq_idx], Some(&entry[eq_idx + 1..])));
            }
        } else {
            pairs.push((entry.as_slice(), None));
        }
    }
    pairs
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsMessageWire {
    pub header: DnsHeaderWire,
    pub questions: Vec<DnsQuestionWire>,
    pub answers: Vec<DnsRecordWire>,
    pub authorities: Vec<DnsRecordWire>,
    pub additionals: Vec<DnsRecordWire>,
}

impl DnsMessageWire {
    pub fn encode(&self) -> Result<Vec<u8>, DnsWireError> {
        let header = DnsHeaderWire {
            id: self.header.id,
            flags: self.header.flags,
            qdcount: self.questions.len() as u16,
            ancount: self.answers.len() as u16,
            nscount: self.authorities.len() as u16,
            arcount: self.additionals.len() as u16,
        };
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&header.encode());
        let mut comp = DnsNameCompressor::new();
        for q in &self.questions {
            comp.write_name(&mut out, &q.qname)?;
            out.extend_from_slice(&q.qtype.to_be_bytes());
            let qc = (q.qclass & 0x7FFF) | if q.unicast_response { MDNS_QCLASS_UNICAST_RESPONSE } else { 0 };
            out.extend_from_slice(&qc.to_be_bytes());
        }
        for rr in self.answers.iter().chain(&self.authorities).chain(&self.additionals) {
            encode_record(rr, &mut out, &mut comp)?;
        }
        Ok(out)
    }

    pub fn decode(pkt: &[u8]) -> Result<Self, DnsWireError> {
        let header = DnsHeaderWire::decode(pkt)?;
        let mut pos = DNS_HEADER_LEN;
        let mut questions = Vec::with_capacity(header.qdcount as usize);
        for _ in 0..header.qdcount {
            let (qname, next) = decode_dns_name_checked(pkt, pos)?;
            if next + 4 > pkt.len() {
                return Err(DnsWireError::Truncated);
            }
            let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
            let raw_qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
            questions.push(DnsQuestionWire {
                qname,
                qtype,
                qclass: raw_qclass & 0x7FFF,
                unicast_response: (raw_qclass & MDNS_QCLASS_UNICAST_RESPONSE) != 0,
            });
            pos = next + 4;
        }
        let answers = decode_rr_section(pkt, &mut pos, header.ancount as usize)?;
        let authorities = decode_rr_section(pkt, &mut pos, header.nscount as usize)?;
        let additionals = decode_rr_section(pkt, &mut pos, header.arcount as usize)?;
        Ok(Self { header, questions, answers, authorities, additionals })
    }
}

fn encode_record(
    rr: &DnsRecordWire,
    out: &mut Vec<u8>,
    comp: &mut DnsNameCompressor,
) -> Result<(), DnsWireError> {
    if let DnsRdataWire::Edns0Opt { udp_payload_size, ext_rcode, version, dnssec_ok, options } = &rr.rdata {
        out.push(0); // OPT owner name MUST be root
        out.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&udp_payload_size.to_be_bytes());
        out.extend_from_slice(&[*ext_rcode, *version, if *dnssec_ok { 0x80 } else { 0x00 }, 0x00]);
        let rdlen_pos = out.len();
        out.extend_from_slice(&0u16.to_be_bytes());
        for (code, data) in options {
            if data.len() > u16::MAX as usize {
                return Err(DnsWireError::InvalidEdnsOpt);
            }
            out.extend_from_slice(&code.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        let rdlen = out.len() - (rdlen_pos + 2);
        if rdlen > u16::MAX as usize {
            return Err(DnsWireError::InvalidRdLength);
        }
        out[rdlen_pos..rdlen_pos + 2].copy_from_slice(&(rdlen as u16).to_be_bytes());
        return Ok(());
    }
    comp.write_name(out, &rr.name)?;
    out.extend_from_slice(&rr.rdata.rtype().to_be_bytes());
    let rc = (rr.rclass & 0x7FFF) | if rr.cache_flush { MDNS_RRCLASS_CACHE_FLUSH } else { 0 };
    out.extend_from_slice(&rc.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());
    let rdlen_pos = out.len();
    out.extend_from_slice(&0u16.to_be_bytes());
    match &rr.rdata {
        DnsRdataWire::A(ip) => out.extend_from_slice(ip),
        DnsRdataWire::AAAA(ip) => out.extend_from_slice(ip),
        DnsRdataWire::Ptr(t) | DnsRdataWire::Cname(t) => comp.write_name(out, t)?,
        DnsRdataWire::Srv { priority, weight, port, target } => {
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            comp.write_name(out, target)?;
        }
        DnsRdataWire::Txt(strings) => {
            for s in strings {
                if s.len() > 255 {
                    return Err(DnsWireError::InvalidRdLength);
                }
                out.push(s.len() as u8);
                out.extend_from_slice(s);
            }
        }
        DnsRdataWire::Raw(_, data) => out.extend_from_slice(data),
        DnsRdataWire::Edns0Opt { .. } => unreachable!(),
    }
    let rdlen = out.len() - (rdlen_pos + 2);
    if rdlen > u16::MAX as usize {
        return Err(DnsWireError::InvalidRdLength);
    }
    out[rdlen_pos..rdlen_pos + 2].copy_from_slice(&(rdlen as u16).to_be_bytes());
    Ok(())
}

fn decode_rr_section(pkt: &[u8], pos: &mut usize, count: usize) -> Result<Vec<DnsRecordWire>, DnsWireError> {
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let (name, next) = decode_dns_name_checked(pkt, *pos)?;
        if next + 10 > pkt.len() {
            return Err(DnsWireError::Truncated);
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let raw_rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_off = next + 10;
        let rdata_end = rdata_off.checked_add(rdlen).ok_or(DnsWireError::Truncated)?;
        if rdata_end > pkt.len() {
            return Err(DnsWireError::Truncated);
        }
        let rdata_slice = &pkt[rdata_off..rdata_end];
        let (rclass, cache_flush, rdata) = if rtype == DNS_TYPE_OPT {
            let tb = ttl.to_be_bytes();
            let edns_flags = u16::from_be_bytes([tb[2], tb[3]]);
            let (mut options, mut op) = (Vec::new(), 0usize);
            while op < rdata_slice.len() {
                if op + 4 > rdata_slice.len() {
                    return Err(DnsWireError::InvalidEdnsOpt);
                }
                let code = u16::from_be_bytes([rdata_slice[op], rdata_slice[op + 1]]);
                let olen = u16::from_be_bytes([rdata_slice[op + 2], rdata_slice[op + 3]]) as usize;
                op += 4;
                if op + olen > rdata_slice.len() {
                    return Err(DnsWireError::InvalidEdnsOpt);
                }
                options.push((code, rdata_slice[op..op + olen].to_vec()));
                op += olen;
            }
            (
                raw_rclass,
                false,
                DnsRdataWire::Edns0Opt {
                    udp_payload_size: raw_rclass,
                    ext_rcode: tb[0],
                    version: tb[1],
                    dnssec_ok: (edns_flags & EDNS0_DO_FLAG) != 0,
                    options,
                },
            )
        } else {
            let parsed = decode_non_opt_rdata(pkt, rtype, rdata_off, rdata_end, rdata_slice)?;
            (raw_rclass & 0x7FFF, (raw_rclass & MDNS_RRCLASS_CACHE_FLUSH) != 0, parsed)
        };
        records.push(DnsRecordWire { name, rclass, cache_flush, ttl, rdata });
        *pos = rdata_end;
    }
    Ok(records)
}

fn decode_non_opt_rdata(
    pkt: &[u8],
    rtype: u16,
    rdata_off: usize,
    rdata_end: usize,
    s: &[u8],
) -> Result<DnsRdataWire, DnsWireError> {
    match rtype {
        DNS_TYPE_A => {
            if s.len() != 4 { return Err(DnsWireError::InvalidRdLength); }
            Ok(DnsRdataWire::A([s[0], s[1], s[2], s[3]]))
        }
        DNS_TYPE_AAAA => {
            if s.len() != 16 { return Err(DnsWireError::InvalidRdLength); }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(s);
            Ok(DnsRdataWire::AAAA(ip))
        }
        DNS_TYPE_PTR | DNS_TYPE_CNAME => {
            let (target, end) = decode_dns_name_checked(pkt, rdata_off)?;
            if end != rdata_end { return Err(DnsWireError::InvalidRdLength); }
            Ok(if rtype == DNS_TYPE_PTR { DnsRdataWire::Ptr(target) } else { DnsRdataWire::Cname(target) })
        }
        DNS_TYPE_SRV => {
            if s.len() < 7 { return Err(DnsWireError::InvalidRdLength); }
            let (target, end) = decode_dns_name_checked(pkt, rdata_off + 6)?;
            if end != rdata_end { return Err(DnsWireError::InvalidRdLength); }
            Ok(DnsRdataWire::Srv {
                priority: u16::from_be_bytes([s[0], s[1]]),
                weight: u16::from_be_bytes([s[2], s[3]]),
                port: u16::from_be_bytes([s[4], s[5]]),
                target,
            })
        }
        DNS_TYPE_TXT => {
            let (mut entries, mut tp) = (Vec::new(), 0usize);
            while tp < s.len() {
                let slen = s[tp] as usize;
                tp += 1;
                if tp + slen > s.len() { return Err(DnsWireError::InvalidRdLength); }
                entries.push(s[tp..tp + slen].to_vec());
                tp += slen;
            }
            Ok(DnsRdataWire::Txt(entries))
        }
        _ => Ok(DnsRdataWire::Raw(rtype, s.to_vec())),
    }
}
