#![forbid(unsafe_code)]

//! Darwin `#546 tracker_action` Network Privacy Domain Tracker Filter TLV Record & Wire Helpers.

use super::*;
use alloc::string::String;
use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};

/// Kernel Network Privacy Domain Tracker Filter entry (`#546 tracker_action`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerDomainRecord {
    pub address_family: u8,
    pub ipv4: Option<[u8; TRACKER_IPV4_BYTES]>,
    pub ipv6: Option<[u8; TRACKER_IPV6_BYTES]>,
    pub app_uuid: Option<[u8; TRACKER_UUID_BYTES]>,
    pub domain: String,
    pub domain_owner: String,
    pub flags: u32,
}

impl TrackerDomainRecord {
    pub fn from_tlvs(buf: &[u8]) -> BsdResult<Self> {
        let tlvs = parse_tracker_tlvs(buf)?;
        if tlvs.is_empty() {
            return Err(Errno::Einval);
        }
        let mut explicit_af: Option<u8> = None;
        let mut ipv4: Option<[u8; TRACKER_IPV4_BYTES]> = None;
        let mut ipv6: Option<[u8; TRACKER_IPV6_BYTES]> = None;
        let mut app_uuid: Option<[u8; TRACKER_UUID_BYTES]> = None;
        let mut domain: Option<String> = None;
        let mut domain_owner: Option<String> = None;
        let mut flags: Option<u32> = None;

        Self::apply_tlvs(
            &tlvs,
            &mut explicit_af,
            &mut ipv4,
            &mut ipv6,
            &mut app_uuid,
            &mut domain,
            &mut domain_owner,
            &mut flags,
        )?;

        if ipv4.is_some() && ipv6.is_some() {
            return Err(Errno::Einval);
        }
        let address_family = if ipv4.is_some() {
            if let Some(af) = explicit_af {
                if af != AF_INET {
                    return Err(Errno::Einval);
                }
            }
            AF_INET
        } else if ipv6.is_some() {
            if let Some(af) = explicit_af {
                if af != AF_INET6 {
                    return Err(Errno::Einval);
                }
            }
            AF_INET6
        } else {
            explicit_af.unwrap_or(0)
        };

        let dom = domain.unwrap_or_default();
        if dom.is_empty() && ipv4.is_none() && ipv6.is_none() {
            return Err(Errno::Einval);
        }

        Ok(Self {
            address_family,
            ipv4,
            ipv6,
            app_uuid,
            domain: dom,
            domain_owner: domain_owner.unwrap_or_default(),
            flags: flags.unwrap_or(TRACKER_FLAG_KNOWN_TRACKER),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_tlvs(
        tlvs: &[(u8, &[u8])],
        explicit_af: &mut Option<u8>,
        ipv4: &mut Option<[u8; TRACKER_IPV4_BYTES]>,
        ipv6: &mut Option<[u8; TRACKER_IPV6_BYTES]>,
        app_uuid: &mut Option<[u8; TRACKER_UUID_BYTES]>,
        domain: &mut Option<String>,
        domain_owner: &mut Option<String>,
        flags: &mut Option<u32>,
    ) -> BsdResult<()> {
        for &(attr, val) in tlvs {
            match attr {
                SO_TRACKER_ATTRIBUTE_ADDRESS_FAMILY => {
                    let af = match val.len() {
                        1 => val[0],
                        2 => {
                            let v = u16::from_le_bytes([val[0], val[1]]);
                            u8::try_from(v).map_err(|_| Errno::Einval)?
                        }
                        4 => {
                            let v = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                            u8::try_from(v).map_err(|_| Errno::Einval)?
                        }
                        _ => return Err(Errno::Einval),
                    };
                    if af != AF_INET && af != AF_INET6 {
                        return Err(Errno::Einval);
                    }
                    *explicit_af = Some(af);
                }
                SO_TRACKER_ATTRIBUTE_ADDRESS => {
                    if val.len() == TRACKER_IPV4_BYTES {
                        let mut ip = [0u8; TRACKER_IPV4_BYTES];
                        ip.copy_from_slice(val);
                        *ipv4 = Some(ip);
                    } else if val.len() == TRACKER_IPV6_BYTES {
                        let mut ip = [0u8; TRACKER_IPV6_BYTES];
                        ip.copy_from_slice(val);
                        *ipv6 = Some(ip);
                    } else {
                        return Err(Errno::Einval);
                    }
                }
                SO_TRACKER_ATTRIBUTE_APP_UUID => {
                    if val.len() != TRACKER_UUID_BYTES {
                        return Err(Errno::Einval);
                    }
                    let mut u = [0u8; TRACKER_UUID_BYTES];
                    u.copy_from_slice(val);
                    *app_uuid = Some(u);
                }
                SO_TRACKER_ATTRIBUTE_DOMAIN => {
                    let s = core::str::from_utf8(val)
                        .map_err(|_| Errno::Einval)?
                        .trim_end_matches('\0');
                    if s.is_empty() || s.len() > TRACKER_MAX_DOMAIN_BYTES {
                        return Err(Errno::Einval);
                    }
                    *domain = Some(String::from(s));
                }
                SO_TRACKER_ATTRIBUTE_DOMAIN_OWNER => {
                    let s = core::str::from_utf8(val)
                        .map_err(|_| Errno::Einval)?
                        .trim_end_matches('\0');
                    if s.len() > TRACKER_MAX_OWNER_BYTES {
                        return Err(Errno::Einval);
                    }
                    *domain_owner = Some(String::from(s));
                }
                SO_TRACKER_ATTRIBUTE_FLAGS => {
                    if val.len() != TRACKER_FLAGS_BYTES {
                        return Err(Errno::Einval);
                    }
                    *flags = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
                }
                SO_TRACKER_ATTRIBUTE_DUMP_ENTRY => {
                    let nested = parse_tracker_tlvs(val)?;
                    Self::apply_tlvs(
                        &nested,
                        explicit_af,
                        ipv4,
                        ipv6,
                        app_uuid,
                        domain,
                        domain_owner,
                        flags,
                    )?;
                }
                _ => return Err(Errno::Einval),
            }
        }
        Ok(())
    }

    pub fn encode_inner_tlvs(&self) -> Vec<u8> {
        let mut inner = Vec::with_capacity(96);
        if self.address_family != 0 {
            append_tracker_tlv(
                &mut inner,
                SO_TRACKER_ATTRIBUTE_ADDRESS_FAMILY,
                &[self.address_family],
            );
        }
        if let Some(ip4) = &self.ipv4 {
            append_tracker_tlv(&mut inner, SO_TRACKER_ATTRIBUTE_ADDRESS, ip4);
        } else if let Some(ip6) = &self.ipv6 {
            append_tracker_tlv(&mut inner, SO_TRACKER_ATTRIBUTE_ADDRESS, ip6);
        }
        if let Some(uuid) = &self.app_uuid {
            append_tracker_tlv(&mut inner, SO_TRACKER_ATTRIBUTE_APP_UUID, uuid);
        }
        if !self.domain.is_empty() {
            append_tracker_tlv(
                &mut inner,
                SO_TRACKER_ATTRIBUTE_DOMAIN,
                self.domain.as_bytes(),
            );
        }
        if !self.domain_owner.is_empty() {
            append_tracker_tlv(
                &mut inner,
                SO_TRACKER_ATTRIBUTE_DOMAIN_OWNER,
                self.domain_owner.as_bytes(),
            );
        }
        append_tracker_tlv(
            &mut inner,
            SO_TRACKER_ATTRIBUTE_FLAGS,
            &self.flags.to_le_bytes(),
        );
        inner
    }

    pub fn encode_dump_entry(&self, out: &mut Vec<u8>) {
        let inner = self.encode_inner_tlvs();
        append_tracker_tlv(out, SO_TRACKER_ATTRIBUTE_DUMP_ENTRY, &inner);
    }
}

/// Appends an XNU `so_tracker_attribute` TLV (`1B type + 2B LE len + value`) into `out`.
pub fn append_tracker_tlv(out: &mut Vec<u8>, tlv_type: u8, value: &[u8]) {
    let take = value.len().min(u16::MAX as usize);
    let len_bytes = (take as u16).to_le_bytes();
    out.reserve(SO_TRACKER_TLV_HEADER_BYTES + take);
    out.push(tlv_type);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(&value[..take]);
}

/// Encodes a single XNU `so_tracker_attribute` TLV (`1B type + 2B LE len + value`).
pub fn encode_tracker_tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SO_TRACKER_TLV_HEADER_BYTES + value.len());
    append_tracker_tlv(&mut out, tlv_type, value);
    out
}

/// Parses a contiguous buffer of XNU `so_tracker_attribute` TLVs (`1B type + 2B LE len + value`).
pub fn parse_tracker_tlvs(buf: &[u8]) -> BsdResult<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        if pos + SO_TRACKER_TLV_HEADER_BYTES > buf.len() {
            return Err(Errno::Einval);
        }
        let tlv_type = buf[pos];
        if tlv_type == 0 {
            return Err(Errno::Einval);
        }
        let len = u16::from_le_bytes([buf[pos + 1], buf[pos + 2]]) as usize;
        let val_start = pos + SO_TRACKER_TLV_HEADER_BYTES;
        let val_end = val_start.checked_add(len).ok_or(Errno::Einval)?;
        if val_end > buf.len() {
            return Err(Errno::Einval);
        }
        out.push((tlv_type, &buf[val_start..val_end]));
        pos = val_end;
    }
    Ok(out)
}

/// Decodes serialized `SO_TRACKER_ATTRIBUTE_DUMP_ENTRY` records produced by `DUMP_ALL` / `DUMP_BY_APP`.
pub fn decode_tracker_dump_entries(buf: &[u8]) -> BsdResult<Vec<TrackerDomainRecord>> {
    if buf.is_empty() {
        return Ok(Vec::new());
    }
    let outer = parse_tracker_tlvs(buf)?;
    let mut records = Vec::with_capacity(outer.len());
    for (t, val) in outer {
        if t != SO_TRACKER_ATTRIBUTE_DUMP_ENTRY {
            return Err(Errno::Einval);
        }
        records.push(TrackerDomainRecord::from_tlvs(val)?);
    }
    Ok(records)
}

/// Extracts the 16-byte target `app_uuid` from an in/out `SO_TRACKER_ACTION_DUMP_BY_APP` buffer
/// (accepts either a `SO_TRACKER_ATTRIBUTE_APP_UUID` TLV prefix with optional zero padding or a
/// raw 16-byte non-zero UUID prefix).
pub fn extract_dump_by_app_uuid(buf: &[u8]) -> BsdResult<[u8; TRACKER_UUID_BYTES]> {
    let mut pos = 0usize;
    while pos + SO_TRACKER_TLV_HEADER_BYTES <= buf.len() {
        let t = buf[pos];
        if t == 0 {
            break;
        }
        let len = u16::from_le_bytes([buf[pos + 1], buf[pos + 2]]) as usize;
        let val_start = pos + SO_TRACKER_TLV_HEADER_BYTES;
        let Some(val_end) = val_start.checked_add(len) else {
            break;
        };
        if val_end > buf.len() || t > SO_TRACKER_ATTRIBUTE_DUMP_ENTRY {
            break;
        }
        if t == SO_TRACKER_ATTRIBUTE_APP_UUID && len == TRACKER_UUID_BYTES {
            let mut uuid = [0u8; TRACKER_UUID_BYTES];
            uuid.copy_from_slice(&buf[val_start..val_end]);
            return Ok(uuid);
        }
        pos = val_end;
    }
    if buf.len() >= TRACKER_UUID_BYTES && buf[..TRACKER_UUID_BYTES] != [0u8; TRACKER_UUID_BYTES] {
        let mut uuid = [0u8; TRACKER_UUID_BYTES];
        uuid.copy_from_slice(&buf[..TRACKER_UUID_BYTES]);
        return Ok(uuid);
    }
    Err(Errno::Einval)
}

/// Case-insensitive XNU tracker domain & subdomain suffix matcher.
pub fn tracker_domain_matches(tracker_domain: &str, query_domain: &str) -> bool {
    let t = tracker_domain.trim_matches('.').trim_end_matches('\0').as_bytes();
    let q = query_domain.trim_matches('.').trim_end_matches('\0').as_bytes();
    if t.is_empty() || q.is_empty() || q.len() < t.len() {
        return false;
    }
    if q.len() == t.len() {
        return q.eq_ignore_ascii_case(t);
    }
    let split = q.len() - t.len();
    q[split - 1] == b'.' && q[split..].eq_ignore_ascii_case(t)
}
