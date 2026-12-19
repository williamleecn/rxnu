#![forbid(unsafe_code)]

use super::*;

/// Compact XML plist subset parser supporting `<dict>`, `<array>`, `<key>`, `<string>`, `<data>`, `<integer>`, `<true/>`, `<false/>`.
pub fn decode_xml_subset(mut src: &str) -> Result<OsValue, SerializeError> {
    src = src.trim();
    while let Some(rest) = src.strip_prefix("<?") {
        let end = rest.find("?>").ok_or(SerializeError::MalformedXml)?;
        src = rest[end + 2..].trim_start();
    }
    while let Some(rest) = src.strip_prefix("<!") {
        let end = rest.find('>').ok_or(SerializeError::MalformedXml)?;
        src = rest[end + 1..].trim_start();
    }
    if let Some(rest) = src.strip_prefix("<plist") {
        let gt = rest.find('>').ok_or(SerializeError::MalformedXml)?;
        src = rest[gt + 1..].trim();
        src = src.strip_suffix("</plist>").unwrap_or(src).trim();
    }
    let (val, _) = parse_xml_element(src, 0)?;
    Ok(val)
}

fn parse_xml_element(mut s: &str, depth: usize) -> Result<(OsValue, &str), SerializeError> {
    if depth > MAX_XML_DEPTH {
        return Err(SerializeError::NestingTooDeep);
    }
    s = s.trim_start();
    if let Some(rest) = s.strip_prefix("<true/>") {
        return Ok((OsValue::Bool(true), rest));
    }
    if let Some(rest) = s.strip_prefix("<false/>") {
        return Ok((OsValue::Bool(false), rest));
    }
    if let Some(rest) = s.strip_prefix("<dict/>") {
        return Ok((OsValue::Dict(Vec::new()), rest));
    }
    if let Some(rest) = s.strip_prefix("<array/>") {
        return Ok((OsValue::Array(Vec::new()), rest));
    }
    if let Some(rest) = s.strip_prefix("<string/>") {
        return Ok((OsValue::Str(String::new()), rest));
    }
    if let Some(rest) = s.strip_prefix("<data/>") {
        return Ok((OsValue::Data(Vec::new()), rest));
    }
    if let Some(rest) = s.strip_prefix("<dict>") {
        let mut cur = rest.trim_start();
        let mut entries = Vec::new();
        while !cur.starts_with("</dict>") {
            let after_key_open = cur
                .strip_prefix("<key>")
                .ok_or(SerializeError::MalformedXml)?;
            let key_end = after_key_open
                .find("</key>")
                .ok_or(SerializeError::MalformedXml)?;
            let key = after_key_open[..key_end].to_string();
            cur = after_key_open[key_end + 6..].trim_start();
            let (v, next) = parse_xml_element(cur, depth + 1)?;
            entries.push((key, v));
            cur = next.trim_start();
        }
        return Ok((OsValue::Dict(entries), &cur[7..]));
    }
    if let Some(rest) = s.strip_prefix("<array>") {
        let mut cur = rest.trim_start();
        let mut items = Vec::new();
        while !cur.starts_with("</array>") {
            let (v, next) = parse_xml_element(cur, depth + 1)?;
            items.push(v);
            cur = next.trim_start();
        }
        return Ok((OsValue::Array(items), &cur[8..]));
    }
    if let Some(rest) = s.strip_prefix("<string>") {
        let end = rest.find("</string>").ok_or(SerializeError::MalformedXml)?;
        return Ok((OsValue::Str(rest[..end].to_string()), &rest[end + 9..]));
    }
    if let Some(rest) = s.strip_prefix("<data>") {
        let end = rest.find("</data>").ok_or(SerializeError::MalformedXml)?;
        let decoded = decode_base64(&rest[..end])?;
        return Ok((OsValue::Data(decoded), &rest[end + 7..]));
    }
    if let Some(rest) = s.strip_prefix("<integer") {
        let gt = rest.find('>').ok_or(SerializeError::MalformedXml)?;
        let body_and_after = &rest[gt + 1..];
        let end = body_and_after
            .find("</integer>")
            .ok_or(SerializeError::MalformedXml)?;
        let num_str = body_and_after[..end].trim();
        let val = if let Some(hex) = num_str
            .strip_prefix("0x")
            .or_else(|| num_str.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16).map_err(|_| SerializeError::MalformedXml)?
        } else {
            num_str
                .parse::<u64>()
                .map_err(|_| SerializeError::MalformedXml)?
        };
        return Ok((
            OsValue::Number {
                value: val,
                bit_width: 64,
            },
            &body_and_after[end + 10..],
        ));
    }
    Err(SerializeError::MalformedXml)
}
