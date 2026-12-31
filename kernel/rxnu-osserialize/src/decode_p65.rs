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
        let inner = rest[gt + 1..].trim();
        src = inner
            .strip_suffix("</plist>")
            .ok_or(SerializeError::MalformedXml)?
            .trim();
    }
    let (val, rem) = parse_xml_element(src, 0)?;
    if !rem.trim().is_empty() {
        return Err(SerializeError::MalformedXml);
    }
    Ok(val)
}

fn unescape_xml_entities(raw: &str) -> Result<String, SerializeError> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';').ok_or(SerializeError::MalformedXml)?;
        let ent = &after[..semi];
        let ch = match ent {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                let code = u32::from_str_radix(&ent[2..], 16).map_err(|_| SerializeError::MalformedXml)?;
                char::from_u32(code).ok_or(SerializeError::MalformedXml)?
            }
            _ if ent.starts_with('#') => {
                let code = ent[1..].parse::<u32>().map_err(|_| SerializeError::MalformedXml)?;
                char::from_u32(code).ok_or(SerializeError::MalformedXml)?
            }
            _ => return Err(SerializeError::MalformedXml),
        };
        out.push(ch);
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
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
            let key = unescape_xml_entities(&after_key_open[..key_end])?;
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
        let unescaped = unescape_xml_entities(&rest[..end])?;
        return Ok((OsValue::Str(unescaped), &rest[end + 9..]));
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
