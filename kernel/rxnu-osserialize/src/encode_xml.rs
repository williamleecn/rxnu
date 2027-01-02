#![forbid(unsafe_code)]

//! Canonical Apple `IOCFSerialize` / XML property list encoder and lossless
//! `OSSerializeBinary` (`0x0000_00D3`) <-> XML transcoders.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::{
    decode_binary, decode_xml_subset, encode_base64, encode_osserialize_binary_checked, OsValue,
    SerializeError, MAX_XML_DEPTH,
};

pub const XML_PLIST_HEADER: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE",
    " plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n"
);

pub const XML_PLIST_FOOTER: &str = "\n</plist>\n";

/// Escapes XML special characters (`&`, `<`, `>`, `'`, `"`) into standard named entities.
pub fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&apos;"),
            '"' => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
    out
}

/// Encodes an `OsValue` tree into an Apple XML property list element fragment.
///
/// Maps `OsValue::Symbol` to `<string>` and `OsValue::Set` to `<array>`, matching
/// Apple `IOCFSerialize` output accepted by `decode_xml_subset`.
pub fn encode_osserialize_xml(val: &OsValue) -> Result<String, SerializeError> {
    let mut out = String::with_capacity(128);
    write_xml_node(val, 0, &mut out)?;
    Ok(out)
}

/// Encodes an `OsValue` tree as a full standalone Apple XML plist document with
/// XML declaration, Apple PLIST 1.0 DOCTYPE, and `<plist version="1.0">...</plist>`.
pub fn encode_iocf_plist_xml(val: &OsValue) -> Result<String, SerializeError> {
    let body = encode_osserialize_xml(val)?;
    let mut doc = String::with_capacity(XML_PLIST_HEADER.len() + body.len() + XML_PLIST_FOOTER.len());
    doc.push_str(XML_PLIST_HEADER);
    doc.push_str(&body);
    doc.push_str(XML_PLIST_FOOTER);
    Ok(doc)
}

/// Transcodes an `OSSerializeBinary` (`0x0000_00D3`) payload into a full XML plist document.
pub fn transcode_binary_to_xml(binary: &[u8]) -> Result<String, SerializeError> {
    let val = decode_binary(binary)?;
    encode_iocf_plist_xml(&val)
}

/// Transcodes an XML plist document or fragment into `OSSerializeBinary` (`0x0000_00D3`) bytes.
pub fn transcode_xml_to_binary(xml: &str) -> Result<Vec<u8>, SerializeError> {
    let val = decode_xml_subset(xml)?;
    encode_osserialize_binary_checked(&val)
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push('\t');
    }
}

fn write_xml_node(val: &OsValue, depth: usize, out: &mut String) -> Result<(), SerializeError> {
    if depth > MAX_XML_DEPTH {
        return Err(SerializeError::NestingTooDeep);
    }
    match val {
        OsValue::Bool(true) => out.push_str("<true/>"),
        OsValue::Bool(false) => out.push_str("<false/>"),
        OsValue::Number { value, .. } => {
            out.push_str(&format!("<integer>{}</integer>", value));
        }
        OsValue::Str(s) | OsValue::Symbol(s) => {
            if s.is_empty() {
                out.push_str("<string/>");
            } else {
                out.push_str("<string>");
                out.push_str(&escape_xml_text(s));
                out.push_str("</string>");
            }
        }
        OsValue::Data(bytes) => {
            if bytes.is_empty() {
                out.push_str("<data/>");
            } else {
                out.push_str("<data>");
                out.push_str(&encode_base64(bytes));
                out.push_str("</data>");
            }
        }
        OsValue::Array(items) | OsValue::Set(items) => {
            if items.is_empty() {
                out.push_str("<array/>");
            } else {
                out.push_str("<array>\n");
                for item in items {
                    push_indent(out, depth + 1);
                    write_xml_node(item, depth + 1, out)?;
                    out.push('\n');
                }
                push_indent(out, depth);
                out.push_str("</array>");
            }
        }
        OsValue::Dict(entries) => {
            if entries.is_empty() {
                out.push_str("<dict/>");
            } else {
                out.push_str("<dict>\n");
                for (k, v) in entries {
                    push_indent(out, depth + 1);
                    out.push_str("<key>");
                    out.push_str(&escape_xml_text(k));
                    out.push_str("</key>\n");
                    push_indent(out, depth + 1);
                    write_xml_node(v, depth + 1, out)?;
                    out.push('\n');
                }
                push_indent(out, depth);
                out.push_str("</dict>");
            }
        }
    }
    Ok(())
}
