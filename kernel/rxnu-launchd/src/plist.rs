//! Apple `LaunchDaemons/*.plist` XML Property List Parser (`#![forbid(unsafe_code)]`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchDaemonSpec {
    pub label: String,
    pub program_arguments: Vec<String>,
    pub mach_services: Vec<String>,
    pub run_at_load: bool,
    pub keep_alive: bool,
    pub working_directory: Option<String>,
    pub environment_variables: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlistError {
    MissingDict,
    MalformedTag,
    MissingLabel,
    MissingProgram,
}

/// Parses a standard macOS `LaunchDaemons/*.plist` XML manifest into a `LaunchDaemonSpec`.
pub fn parse_launchd_plist_xml(xml: &str) -> Result<LaunchDaemonSpec, PlistError> {
    let dict_start = xml.find("<dict>").ok_or(PlistError::MissingDict)? + 6;
    let dict_end = xml.rfind("</dict>").ok_or(PlistError::MissingDict)?;
    if dict_end < dict_start {
        return Err(PlistError::MalformedTag);
    }
    let body = &xml[dict_start..dict_end];

    let mut label: Option<String> = None;
    let mut program: Option<String> = None;
    let mut program_arguments: Vec<String> = Vec::new();
    let mut mach_services: Vec<String> = Vec::new();
    let mut run_at_load = false;
    let mut keep_alive = false;
    let mut working_directory: Option<String> = None;
    let mut environment_variables = BTreeMap::new();

    let mut pos = 0usize;
    while let Some((key, after_key)) = next_tag_content(body, pos, "key") {
        let rest = body[after_key..].trim_start();
        let ws_skip = body.len() - after_key - rest.len();
        let val_pos = after_key + ws_skip;

        match key.as_str() {
            "Label" => {
                let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                label = Some(v);
                pos = next_p;
            }
            "Program" => {
                let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                program = Some(v);
                pos = next_p;
            }
            "WorkingDirectory" => {
                let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                working_directory = Some(v);
                pos = next_p;
            }
            "RunAtLoad" => {
                let (b, next_p) = parse_bool_tag(body, val_pos)?;
                run_at_load = b;
                pos = next_p;
            }
            "KeepAlive" => {
                let (b, next_p) = parse_bool_tag(body, val_pos)?;
                keep_alive = b;
                pos = next_p;
            }
            "ProgramArguments" => {
                let (arr_body, next_p) = expect_tag_content(body, val_pos, "array")?;
                let mut apos = 0usize;
                while let Some((arg, after_a)) = next_tag_content(&arr_body, apos, "string") {
                    program_arguments.push(arg);
                    apos = after_a;
                }
                pos = next_p;
            }
            "MachServices" => {
                let (sub_dict, next_p) = expect_tag_content(body, val_pos, "dict")?;
                let mut spos = 0usize;
                while let Some((svc_name, after_s)) = next_tag_content(&sub_dict, spos, "key") {
                    mach_services.push(svc_name);
                    let (_, after_b) = parse_bool_tag(&sub_dict, after_s).unwrap_or((true, after_s));
                    spos = after_b;
                }
                pos = next_p;
            }
            "EnvironmentVariables" => {
                let (sub_dict, next_p) = expect_tag_content(body, val_pos, "dict")?;
                let mut epos = 0usize;
                while let Some((ek, after_ek)) = next_tag_content(&sub_dict, epos, "key") {
                    let (ev, after_ev) = expect_tag_content(&sub_dict, after_ek, "string")?;
                    environment_variables.insert(ek, ev);
                    epos = after_ev;
                }
                pos = next_p;
            }
            _ => {
                pos = skip_single_plist_value(body, val_pos)?;
            }
        }
    }

    if program_arguments.is_empty() {
        if let Some(p) = program {
            program_arguments.push(p);
        }
    }
    let final_label = label.ok_or(PlistError::MissingLabel)?;
    if program_arguments.is_empty() {
        return Err(PlistError::MissingProgram);
    }

    Ok(LaunchDaemonSpec {
        label: final_label,
        program_arguments,
        mach_services,
        run_at_load,
        keep_alive,
        working_directory,
        environment_variables,
    })
}

fn next_tag_content(s: &str, from: usize, tag: &str) -> Option<(String, usize)> {
    let open = alloc::format!("<{}>", tag);
    let close = alloc::format!("</{}>", tag);
    let rel_start = s.get(from..)?.find(&open)?;
    let content_start = from + rel_start + open.len();
    let rel_end = s.get(content_start..)?.find(&close)?;
    let content_end = content_start + rel_end;
    Some((
        String::from(s[content_start..content_end].trim()),
        content_end + close.len(),
    ))
}

fn expect_tag_content(s: &str, from: usize, tag: &str) -> Result<(String, usize), PlistError> {
    let trimmed = s.get(from..).ok_or(PlistError::MalformedTag)?.trim_start();
    let skip = s.len() - from - trimmed.len();
    let open = alloc::format!("<{}>", tag);
    if !trimmed.starts_with(&open) {
        return Err(PlistError::MalformedTag);
    }
    next_tag_content(s, from + skip, tag).ok_or(PlistError::MalformedTag)
}

fn parse_bool_tag(s: &str, from: usize) -> Result<(bool, usize), PlistError> {
    let trimmed = s.get(from..).ok_or(PlistError::MalformedTag)?.trim_start();
    let skip = s.len() - from - trimmed.len();
    if trimmed.starts_with("<true/>") {
        Ok((true, from + skip + 7))
    } else if trimmed.starts_with("<false/>") {
        Ok((false, from + skip + 8))
    } else if trimmed.starts_with("<dict>") {
        let (_, end) = expect_tag_content(s, from + skip, "dict")?;
        Ok((true, end))
    } else {
        Err(PlistError::MalformedTag)
    }
}

fn skip_single_plist_value(s: &str, from: usize) -> Result<usize, PlistError> {
    let trimmed = s.get(from..).ok_or(PlistError::MalformedTag)?.trim_start();
    let skip = s.len() - from - trimmed.len();
    if let Some(self_close) = trimmed.find("/>") {
        if trimmed.find('>').map(|gt| gt > self_close).unwrap_or(false) {
            return Ok(from + skip + self_close + 2);
        }
    }
    let gt = trimmed.find('>').ok_or(PlistError::MalformedTag)?;
    if !trimmed.starts_with('<') || gt <= 1 {
        return Err(PlistError::MalformedTag);
    }
    let tag_name = &trimmed[1..gt];
    let (_, end) = expect_tag_content(s, from + skip, tag_name)?;
    Ok(end)
}
