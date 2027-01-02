#![forbid(unsafe_code)]

//! Darwin 25 `launchd.plist(5)` job manifest schema extractor, normalizer & validator.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::domain_bootstrap_spec::{
    classify_launchd_process_type_qos, validate_bootstrap_service_name,
};
use crate::plist::LaunchDaemonSpec;

/// Default `ThrottleInterval` in seconds per `launchd.plist(5)`.
pub const DEFAULT_THROTTLE_INTERVAL_SECS: u32 = 10;

/// Default `ExitTimeOut` in seconds per `launchd.plist(5)`.
pub const DEFAULT_EXIT_TIMEOUT_SECS: u32 = 20;

/// Canonical `ProcessType` values for `launchd.plist(5)` job manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchdProcessType {
    Background,
    Standard,
    Adaptive,
    Interactive,
}

impl LaunchdProcessType {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Background" => Some(Self::Background),
            "Standard" => Some(Self::Standard),
            "Adaptive" => Some(Self::Adaptive),
            "Interactive" => Some(Self::Interactive),
            _ => None,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Background => "Background",
            Self::Standard => "Standard",
            Self::Adaptive => "Adaptive",
            Self::Interactive => "Interactive",
        }
    }

    pub fn qos_class(&self) -> u8 {
        classify_launchd_process_type_qos(self.as_str())
    }
}

/// Canonical `LimitLoadToSessionType` values for `launchd.plist(5)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchdSessionType {
    Aqua,
    Background,
    LoginWindow,
    StandardIO,
    System,
}

impl LaunchdSessionType {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Aqua" => Some(Self::Aqua),
            "Background" => Some(Self::Background),
            "LoginWindow" => Some(Self::LoginWindow),
            "StandardIO" => Some(Self::StandardIO),
            "System" => Some(Self::System),
            _ => None,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Aqua => "Aqua",
            Self::Background => "Background",
            Self::LoginWindow => "LoginWindow",
            Self::StandardIO => "StandardIO",
            Self::System => "System",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobPlistSchemaError {
    MissingDict,
    MalformedTag,
    MissingLabel,
    InvalidLabel,
    MissingProgram,
    InvalidProcessType,
    InvalidSessionType,
    InvalidInteger,
    InvalidUmask,
    InvalidServiceName,
}

/// Normalized and validated Darwin 25 `launchd.plist(5)` job manifest schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobPlistSchema {
    pub label: String,
    pub program: Option<String>,
    pub program_arguments: Vec<String>,
    pub mach_services: Vec<String>,
    pub keep_alive: bool,
    pub run_at_load: bool,
    pub process_type: LaunchdProcessType,
    pub limit_load_to_session_types: Vec<LaunchdSessionType>,
    pub throttle_interval: u32,
    pub exit_time_out: u32,
    pub umask: Option<u32>,
    pub user_name: Option<String>,
    pub group_name: Option<String>,
    pub working_directory: Option<String>,
    pub environment_variables: BTreeMap<String, String>,
    pub standard_in_path: Option<String>,
    pub standard_out_path: Option<String>,
    pub standard_error_path: Option<String>,
}

impl JobPlistSchema {
    /// Parses, normalizes defaults (`ProcessType = Standard`, `ThrottleInterval = 10`,
    /// `ExitTimeOut = 20`), and validates a `launchd.plist(5)` XML manifest.
    pub fn parse_xml(xml: &str) -> Result<Self, JobPlistSchemaError> {
        let dict_start = xml.find("<dict>").ok_or(JobPlistSchemaError::MissingDict)? + 6;
        let dict_end = xml.rfind("</dict>").ok_or(JobPlistSchemaError::MissingDict)?;
        if dict_end < dict_start {
            return Err(JobPlistSchemaError::MalformedTag);
        }
        let body = &xml[dict_start..dict_end];

        let mut schema = Self {
            label: String::new(),
            program: None,
            program_arguments: Vec::new(),
            mach_services: Vec::new(),
            keep_alive: false,
            run_at_load: false,
            process_type: LaunchdProcessType::Standard,
            limit_load_to_session_types: Vec::new(),
            throttle_interval: DEFAULT_THROTTLE_INTERVAL_SECS,
            exit_time_out: DEFAULT_EXIT_TIMEOUT_SECS,
            umask: None,
            user_name: None,
            group_name: None,
            working_directory: None,
            environment_variables: BTreeMap::new(),
            standard_in_path: None,
            standard_out_path: None,
            standard_error_path: None,
        };
        let mut has_label = false;

        let mut pos = 0usize;
        while let Some((key, after_key)) = next_tag_content(body, pos, "key") {
            let val_pos = skip_ws(body, after_key);
            match key.as_str() {
                "Label" => {
                    let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                    if !validate_bootstrap_service_name(&v) {
                        return Err(JobPlistSchemaError::InvalidLabel);
                    }
                    schema.label = v;
                    has_label = true;
                    pos = next_p;
                }
                "Program" => {
                    let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                    schema.program = Some(v);
                    pos = next_p;
                }
                "ProgramArguments" => {
                    let (arr_body, next_p) = expect_tag_content(body, val_pos, "array")?;
                    let mut apos = 0usize;
                    while let Some((arg, after_a)) = next_tag_content(&arr_body, apos, "string") {
                        schema.program_arguments.push(arg);
                        apos = after_a;
                    }
                    pos = next_p;
                }
                "MachServices" => {
                    let (sub_dict, next_p) = expect_tag_content(body, val_pos, "dict")?;
                    let mut spos = 0usize;
                    while let Some((svc, after_s)) = next_tag_content(&sub_dict, spos, "key") {
                        if !validate_bootstrap_service_name(&svc) {
                            return Err(JobPlistSchemaError::InvalidServiceName);
                        }
                        schema.mach_services.push(svc);
                        let (_, after_v) = parse_bool_or_dict(&sub_dict, skip_ws(&sub_dict, after_s))
                            .unwrap_or((true, after_s));
                        spos = after_v;
                    }
                    pos = next_p;
                }
                "KeepAlive" => {
                    let (b, next_p) = parse_bool_or_dict(body, val_pos)?;
                    schema.keep_alive = b;
                    pos = next_p;
                }
                "RunAtLoad" => {
                    let (b, next_p) = parse_bool_or_dict(body, val_pos)?;
                    schema.run_at_load = b;
                    pos = next_p;
                }
                "ProcessType" => {
                    let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                    schema.process_type = LaunchdProcessType::parse(&v)
                        .ok_or(JobPlistSchemaError::InvalidProcessType)?;
                    pos = next_p;
                }
                "LimitLoadToSessionType" => {
                    let rest = body.get(val_pos..).ok_or(JobPlistSchemaError::MalformedTag)?;
                    if rest.starts_with("<string>") {
                        let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                        let st = LaunchdSessionType::parse(&v)
                            .ok_or(JobPlistSchemaError::InvalidSessionType)?;
                        schema.limit_load_to_session_types.push(st);
                        pos = next_p;
                    } else if rest.starts_with("<array>") {
                        let (arr_body, next_p) = expect_tag_content(body, val_pos, "array")?;
                        let mut apos = 0usize;
                        while let Some((v, after_a)) = next_tag_content(&arr_body, apos, "string") {
                            let st = LaunchdSessionType::parse(&v)
                                .ok_or(JobPlistSchemaError::InvalidSessionType)?;
                            schema.limit_load_to_session_types.push(st);
                            apos = after_a;
                        }
                        pos = next_p;
                    } else {
                        return Err(JobPlistSchemaError::MalformedTag);
                    }
                }
                "ThrottleInterval" => {
                    let (n, next_p) = parse_u32_tag(body, val_pos)?;
                    schema.throttle_interval = n;
                    pos = next_p;
                }
                "ExitTimeOut" => {
                    let (n, next_p) = parse_u32_tag(body, val_pos)?;
                    schema.exit_time_out = n;
                    pos = next_p;
                }
                "Umask" => {
                    let (n, next_p) = parse_u32_tag(body, val_pos)?;
                    if n > 0o777 {
                        return Err(JobPlistSchemaError::InvalidUmask);
                    }
                    schema.umask = Some(n);
                    pos = next_p;
                }
                "UserName" => {
                    let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                    schema.user_name = Some(v);
                    pos = next_p;
                }
                "GroupName" => {
                    let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                    schema.group_name = Some(v);
                    pos = next_p;
                }
                "WorkingDirectory" => {
                    let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                    schema.working_directory = Some(v);
                    pos = next_p;
                }
                "EnvironmentVariables" => {
                    let (sub_dict, next_p) = expect_tag_content(body, val_pos, "dict")?;
                    let mut epos = 0usize;
                    while let Some((ek, after_ek)) = next_tag_content(&sub_dict, epos, "key") {
                        let (ev, after_ev) =
                            expect_tag_content(&sub_dict, skip_ws(&sub_dict, after_ek), "string")?;
                        schema.environment_variables.insert(ek, ev);
                        epos = after_ev;
                    }
                    pos = next_p;
                }
                "StandardInPath" => {
                    let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                    schema.standard_in_path = Some(v);
                    pos = next_p;
                }
                "StandardOutPath" => {
                    let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                    schema.standard_out_path = Some(v);
                    pos = next_p;
                }
                "StandardErrorPath" => {
                    let (v, next_p) = expect_tag_content(body, val_pos, "string")?;
                    schema.standard_error_path = Some(v);
                    pos = next_p;
                }
                _ => {
                    pos = skip_value(body, val_pos)?;
                }
            }
        }

        if !has_label {
            return Err(JobPlistSchemaError::MissingLabel);
        }
        let _ = schema.effective_exec_and_argv()?;
        Ok(schema)
    }

    /// Resolves effective `(exec_path, argv)` matching Darwin `launchd(8)` semantics.
    pub fn effective_exec_and_argv(&self) -> Result<(&str, Vec<&str>), JobPlistSchemaError> {
        match (&self.program, self.program_arguments.is_empty()) {
            (Some(prog), true) => Ok((prog.as_str(), vec![prog.as_str()])),
            (Some(prog), false) => {
                let argv = self.program_arguments.iter().map(String::as_str).collect();
                Ok((prog.as_str(), argv))
            }
            (None, false) => {
                let argv: Vec<&str> = self.program_arguments.iter().map(String::as_str).collect();
                Ok((argv[0], argv))
            }
            (None, true) => Err(JobPlistSchemaError::MissingProgram),
        }
    }

    /// Returns `true` if the job is permitted to load in `session`.
    pub fn matches_session_type(&self, session: LaunchdSessionType) -> bool {
        self.limit_load_to_session_types.is_empty()
            || self.limit_load_to_session_types.contains(&session)
    }

    /// Returns the Darwin QoS ordinal for the job's normalized `ProcessType`.
    pub fn qos_class(&self) -> u8 {
        self.process_type.qos_class()
    }

    /// Projects this schema into the supervisor's `LaunchDaemonSpec`.
    pub fn to_launch_daemon_spec(&self) -> LaunchDaemonSpec {
        let argv = if self.program_arguments.is_empty() {
            self.program.iter().cloned().collect()
        } else {
            self.program_arguments.clone()
        };
        LaunchDaemonSpec {
            label: self.label.clone(),
            program_arguments: argv,
            mach_services: self.mach_services.clone(),
            run_at_load: self.run_at_load,
            keep_alive: self.keep_alive,
            working_directory: self.working_directory.clone(),
            environment_variables: self.environment_variables.clone(),
        }
    }
}

fn skip_ws(s: &str, from: usize) -> usize {
    let trimmed = s.get(from..).unwrap_or("").trim_start();
    s.len() - trimmed.len()
}

fn next_tag_content(s: &str, from: usize, tag: &str) -> Option<(String, usize)> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let rel_start = s.get(from..)?.find(&open)?;
    let content_start = from + rel_start + open.len();
    let rel_end = s.get(content_start..)?.find(&close)?;
    let content_end = content_start + rel_end;
    Some((
        String::from(s[content_start..content_end].trim()),
        content_end + close.len(),
    ))
}

fn expect_tag_content(
    s: &str,
    from: usize,
    tag: &str,
) -> Result<(String, usize), JobPlistSchemaError> {
    let p = skip_ws(s, from);
    let rest = s.get(p..).ok_or(JobPlistSchemaError::MalformedTag)?;
    let open = format!("<{}>", tag);
    if !rest.starts_with(&open) {
        return Err(JobPlistSchemaError::MalformedTag);
    }
    next_tag_content(s, p, tag).ok_or(JobPlistSchemaError::MalformedTag)
}

fn parse_bool_or_dict(s: &str, from: usize) -> Result<(bool, usize), JobPlistSchemaError> {
    let p = skip_ws(s, from);
    let rest = s.get(p..).ok_or(JobPlistSchemaError::MalformedTag)?;
    if rest.starts_with("<true/>") {
        Ok((true, p + 7))
    } else if rest.starts_with("<false/>") {
        Ok((false, p + 8))
    } else if rest.starts_with("<dict>") {
        let (_, end) = expect_tag_content(s, p, "dict")?;
        Ok((true, end))
    } else {
        Err(JobPlistSchemaError::MalformedTag)
    }
}

fn parse_u32_tag(s: &str, from: usize) -> Result<(u32, usize), JobPlistSchemaError> {
    let (raw, next_p) = expect_tag_content(s, from, "integer")?;
    let val = raw
        .parse::<u32>()
        .map_err(|_| JobPlistSchemaError::InvalidInteger)?;
    Ok((val, next_p))
}

fn skip_value(s: &str, from: usize) -> Result<usize, JobPlistSchemaError> {
    let p = skip_ws(s, from);
    let rest = s.get(p..).ok_or(JobPlistSchemaError::MalformedTag)?;
    if let Some(self_close) = rest.find("/>") {
        if rest.find('>').map(|gt| gt > self_close).unwrap_or(false) {
            return Ok(p + self_close + 2);
        }
    }
    let gt = rest.find('>').ok_or(JobPlistSchemaError::MalformedTag)?;
    if !rest.starts_with('<') || gt <= 1 {
        return Err(JobPlistSchemaError::MalformedTag);
    }
    let tag = &rest[1..gt];
    let (_, end) = expect_tag_content(s, p, tag)?;
    Ok(end)
}
