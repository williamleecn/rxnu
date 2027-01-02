#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity module covering:
//! - OpenBSM (`bsd/bsm/{audit,audit_record,audit_kevents}.h`) binary record codec
//! - ONC RPC v2 / XDR (`bsd/nfs/rpcv2.h`, RFC 5531 / RFC 4506) + TCP Record Marking
//! - NFSv3 (`bsd/nfs/nfsproto.h`, RFC 1813) status/proc constants, `fattr3`, `nfs_fh3`
//!
//! Verified header note: `bsd/nfs/nfsproto.h` defines `NFSPROC_NULL..=NFSPROC_COMMIT`
//! (`0..=21`); aliased as `NFSPROC3_*` here for RFC 1813 ergonomics.

use alloc::string::String;
use alloc::vec::Vec;

pub const EINVAL: i32 = 22;

// ---------------------------------------------------------------------------
// OpenBSM: bsd/bsm/audit.h
// ---------------------------------------------------------------------------

pub const AUDIT_RECORD_MAGIC: u32 = 0x828a_0f1b;
pub const MAX_AUDIT_RECORDS: usize = 20; pub const MAXAUDITDATA: usize = 0x8000 - 1;
pub const MAX_AUDIT_RECORD_SIZE: usize = MAXAUDITDATA;
pub const MIN_AUDIT_FILE_SIZE: usize = 512 * 1024;
pub const AUDIT_HARD_LIMIT_FREE_BLOCKS: u32 = 4;

// Audit triggers
pub const AUDIT_TRIGGER_MIN: u32 = 1; pub const AUDIT_TRIGGER_LOW_SPACE: u32 = 1;
pub const AUDIT_TRIGGER_ROTATE_KERNEL: u32 = 2;
pub const AUDIT_TRIGGER_READ_FILE: u32 = 3;
pub const AUDIT_TRIGGER_CLOSE_AND_DIE: u32 = 4;
pub const AUDIT_TRIGGER_NO_SPACE: u32 = 5;
pub const AUDIT_TRIGGER_ROTATE_USER: u32 = 6;
pub const AUDIT_TRIGGER_INITIALIZE: u32 = 7;
pub const AUDIT_TRIGGER_EXPIRE_TRAILS: u32 = 8;
pub const AUDIT_TRIGGER_MAX: u32 = 8;

// Audit conditions
pub const AUC_UNSET: i32 = 0; pub const AUC_AUDITING: i32 = 1;
pub const AUC_NOAUDIT: i32 = 2; pub const AUC_DISABLED: i32 = -1;

// auditon(2) commands
pub const A_OLDGETPOLICY: i32 = 2; pub const A_OLDSETPOLICY: i32 = 3;
pub const A_GETKMASK: i32 = 4; pub const A_SETKMASK: i32 = 5;
pub const A_OLDGETQCTRL: i32 = 6; pub const A_OLDSETQCTRL: i32 = 7;
pub const A_GETCWD: i32 = 8; pub const A_GETCAR: i32 = 9;
pub const A_GETSTAT: i32 = 12; pub const A_SETSTAT: i32 = 13;
pub const A_SETUMASK: i32 = 14; pub const A_SETSMASK: i32 = 15;
pub const A_OLDGETCOND: i32 = 20; pub const A_OLDSETCOND: i32 = 21;
pub const A_GETCLASS: i32 = 22; pub const A_SETCLASS: i32 = 23;
pub const A_GETPINFO: i32 = 24; pub const A_SETPMASK: i32 = 25;
pub const A_SETFSIZE: i32 = 26; pub const A_GETFSIZE: i32 = 27;
pub const A_GETPINFO_ADDR: i32 = 28; pub const A_GETKAUDIT: i32 = 29;
pub const A_SETKAUDIT: i32 = 30; pub const A_SENDTRIGGER: i32 = 31;
pub const A_GETSINFO_ADDR: i32 = 32; pub const A_GETPOLICY: i32 = 33;
pub const A_SETPOLICY: i32 = 34; pub const A_GETQCTRL: i32 = 35;
pub const A_SETQCTRL: i32 = 36; pub const A_GETCOND: i32 = 37;
pub const A_SETCOND: i32 = 38; pub const A_GETSFLAGS: i32 = 39;
pub const A_SETSFLAGS: i32 = 40; pub const A_GETCTLMODE: i32 = 41;
pub const A_SETCTLMODE: i32 = 42; pub const A_GETEXPAFTER: i32 = 43;
pub const A_SETEXPAFTER: i32 = 44;

// Policy flags
pub const AUDIT_CNT: u32 = 0x0001; pub const AUDIT_AHLT: u32 = 0x0002;
pub const AUDIT_ARGV: u32 = 0x0004; pub const AUDIT_ARGE: u32 = 0x0008;
pub const AUDIT_SEQ: u32 = 0x0010; pub const AUDIT_WINDATA: u32 = 0x0020;
pub const AUDIT_USER: u32 = 0x0040; pub const AUDIT_GROUP: u32 = 0x0080;
pub const AUDIT_TRAIL: u32 = 0x0100; pub const AUDIT_PATH: u32 = 0x0200;
pub const AUDIT_SCNT: u32 = 0x0400; pub const AUDIT_PUBLIC: u32 = 0x0800;
pub const AUDIT_ZONENAME: u32 = 0x1000; pub const AUDIT_PERZONE: u32 = 0x2000;

pub const AU_IPV4: u32 = 4; pub const AU_IPV6: u32 = 16;
pub const AU_CLASS_MASK_RESERVED: u32 = 0x1000_0000;

// ---------------------------------------------------------------------------
// OpenBSM: bsd/bsm/audit_record.h
// ---------------------------------------------------------------------------

pub const AUT_INVALID: u8 = 0x00; pub const AUT_OTHER_FILE32: u8 = 0x11;
pub const AUT_OHEADER: u8 = 0x12; pub const AUT_TRAILER: u8 = 0x13;
pub const AUT_HEADER32: u8 = 0x14; pub const AUT_HEADER32_EX: u8 = 0x15;
pub const AUT_DATA: u8 = 0x21; pub const AUT_IPC: u8 = 0x22;
pub const AUT_PATH: u8 = 0x23; pub const AUT_SUBJECT32: u8 = 0x24;
pub const AUT_XATPATH: u8 = 0x25; pub const AUT_PROCESS32: u8 = 0x26;
pub const AUT_RETURN32: u8 = 0x27; pub const AUT_TEXT: u8 = 0x28;
pub const AUT_OPAQUE: u8 = 0x29; pub const AUT_IN_ADDR: u8 = 0x2a;
pub const AUT_IP: u8 = 0x2b; pub const AUT_IPORT: u8 = 0x2c;
pub const AUT_ARG32: u8 = 0x2d; pub const AUT_SOCKET: u8 = 0x2e;
pub const AUT_SEQ: u8 = 0x2f; pub const AUT_ACL: u8 = 0x30;
pub const AUT_ATTR: u8 = 0x31; pub const AUT_IPC_PERM: u8 = 0x32;
pub const AUT_LABEL: u8 = 0x33; pub const AUT_GROUPS: u8 = 0x34;
pub const AUT_ACE: u8 = 0x35; pub const AUT_PRIV: u8 = 0x38;
pub const AUT_UPRIV: u8 = 0x39; pub const AUT_LIAISON: u8 = 0x3a;
pub const AUT_NEWGROUPS: u8 = 0x3b; pub const AUT_EXEC_ARGS: u8 = 0x3c;
pub const AUT_EXEC_ENV: u8 = 0x3d; pub const AUT_ATTR32: u8 = 0x3e;
pub const AUT_UNAUTH: u8 = 0x3f; pub const AUT_CMD: u8 = 0x51;
pub const AUT_EXIT: u8 = 0x52; pub const AUT_ZONENAME: u8 = 0x60;
pub const AUT_HOST: u8 = 0x70; pub const AUT_ARG64: u8 = 0x71;
pub const AUT_RETURN64: u8 = 0x72; pub const AUT_ATTR64: u8 = 0x73;
pub const AUT_HEADER64: u8 = 0x74; pub const AUT_SUBJECT64: u8 = 0x75;
pub const AUT_PROCESS64: u8 = 0x77; pub const AUT_OTHER_FILE64: u8 = 0x78;
pub const AUT_HEADER64_EX: u8 = 0x79; pub const AUT_SUBJECT32_EX: u8 = 0x7a;
pub const AUT_PROCESS32_EX: u8 = 0x7b; pub const AUT_SUBJECT64_EX: u8 = 0x7c;
pub const AUT_PROCESS64_EX: u8 = 0x7d; pub const AUT_IN_ADDR_EX: u8 = 0x7e;
pub const AUT_SOCKET_EX: u8 = 0x7f;

pub const AUDIT_HEADER_VERSION_OPENBSM10: u8 = 10;
pub const AUDIT_HEADER_VERSION_OPENBSM11: u8 = 11;
pub const AUDIT_HEADER_VERSION_OPENBSM: u8 = AUDIT_HEADER_VERSION_OPENBSM11;
pub const AUT_TRAILER_MAGIC: u16 = 0xb105;

// ---------------------------------------------------------------------------
// OpenBSM: bsd/bsm/audit_kevents.h
// ---------------------------------------------------------------------------

pub const AUE_NULL: u16 = 0; pub const AUE_EXIT: u16 = 1;
pub const AUE_FORK: u16 = 2; pub const AUE_OPEN: u16 = 3;
pub const AUE_CREAT: u16 = 4; pub const AUE_LINK: u16 = 5;
pub const AUE_UNLINK: u16 = 6; pub const AUE_EXEC: u16 = 7;
pub const AUE_CHDIR: u16 = 8; pub const AUE_MKNOD: u16 = 9;
pub const AUE_CHMOD: u16 = 10; pub const AUE_CHOWN: u16 = 11;
pub const AUE_KILL: u16 = 15; pub const AUE_STAT: u16 = 16;
pub const AUE_EXECVE: u16 = 23; pub const AUE_CHROOT: u16 = 24;
pub const AUE_VFORK: u16 = 25; pub const AUE_CONNECT: u16 = 32;
pub const AUE_ACCEPT: u16 = 33; pub const AUE_BIND: u16 = 34;
pub const AUE_RENAME: u16 = 42; pub const AUE_MKDIR: u16 = 47;
pub const AUE_RMDIR: u16 = 48; pub const AUE_MOUNT: u16 = 62;
pub const AUE_OPEN_R: u16 = 72; pub const AUE_OPEN_RW: u16 = 80;
pub const AUE_CLOSE: u16 = 112; pub const AUE_AUDITON: u16 = 138;
pub const AUE_IOCTL: u16 = 158; pub const AUE_SOCKET: u16 = 183;
pub const AUE_PIPE: u16 = 185;

pub const fn aue_is_a_kevent(e: u16) -> bool {
    (e > 0 && e < 2048) || (e > 43000 && e < 44901)
}

/// Decoded/encoded OpenBSM tokens supported by the big-endian record codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BsmToken {
    Subject64 {
        auid: u32,
        euid: u32,
        egid: u32,
        ruid: u32,
        rgid: u32,
        pid: u32,
        asid: u32,
        tid_port: u64,
        tid_machine: u32,
    },
    Path(String),
    Text(String),
    Arg64 {
        arg_num: u8,
        value: u64,
        desc: String,
    },
    Return64 {
        status: u8,
        value: u64,
    },
}

/// Big-endian OpenBSM 64-bit audit record framed by `AUT_HEADER64` and `AUT_TRAILER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BsmRecord64 {
    pub version: u8,
    pub event_type: u16,
    pub event_modifier: u16,
    pub seconds: u64,
    pub msec: u32,
    pub tokens: Vec<BsmToken>,
}

const BSM_HEADER64_LEN: usize = 1 + 4 + 1 + 2 + 2 + 8 + 4; // 22 bytes
const BSM_TRAILER_LEN: usize = 1 + 2 + 4; // 7 bytes

fn push_bsm_str(out: &mut Vec<u8>, s: &str) -> Result<(), i32> {
    let len = u16::try_from(s.len() + 1).map_err(|_| EINVAL)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    Ok(())
}

fn read_bsm_str(buf: &[u8], pos: &mut usize) -> Result<String, i32> {
    if *pos + 2 > buf.len() {
        return Err(EINVAL);
    }
    let len = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]) as usize;
    *pos += 2;
    if len == 0 || *pos + len > buf.len() {
        return Err(EINVAL);
    }
    let raw = &buf[*pos..*pos + len];
    *pos += len;
    if raw[len - 1] != 0 {
        return Err(EINVAL);
    }
    String::from_utf8(raw[..len - 1].to_vec()).map_err(|_| EINVAL)
}

impl BsmRecord64 {
    /// Serializes the record in big-endian OpenBSM wire format, writing total
    /// byte length into both `AUT_HEADER64` and `AUT_TRAILER(0xb105)`.
    pub fn encode(&self) -> Result<Vec<u8>, i32> {
        let mut body = Vec::new();
        for tok in &self.tokens {
            match tok {
                BsmToken::Subject64 { auid, euid, egid, ruid, rgid, pid, asid, tid_port, tid_machine } => {
                    body.push(AUT_SUBJECT64);
                    body.extend_from_slice(&auid.to_be_bytes());
                    body.extend_from_slice(&euid.to_be_bytes());
                    body.extend_from_slice(&egid.to_be_bytes());
                    body.extend_from_slice(&ruid.to_be_bytes());
                    body.extend_from_slice(&rgid.to_be_bytes());
                    body.extend_from_slice(&pid.to_be_bytes());
                    body.extend_from_slice(&asid.to_be_bytes());
                    body.extend_from_slice(&tid_port.to_be_bytes());
                    body.extend_from_slice(&tid_machine.to_be_bytes());
                }
                BsmToken::Path(p) => {
                    body.push(AUT_PATH);
                    push_bsm_str(&mut body, p)?;
                }
                BsmToken::Text(t) => {
                    body.push(AUT_TEXT);
                    push_bsm_str(&mut body, t)?;
                }
                BsmToken::Arg64 { arg_num, value, desc } => {
                    body.push(AUT_ARG64);
                    body.push(*arg_num);
                    body.extend_from_slice(&value.to_be_bytes());
                    push_bsm_str(&mut body, desc)?;
                }
                BsmToken::Return64 { status, value } => {
                    body.push(AUT_RETURN64);
                    body.push(*status);
                    body.extend_from_slice(&value.to_be_bytes());
                }
            }
        }
        let total = BSM_HEADER64_LEN + body.len() + BSM_TRAILER_LEN;
        let total_u32 = u32::try_from(total).map_err(|_| EINVAL)?;
        let mut out = Vec::with_capacity(total);
        out.push(AUT_HEADER64);
        out.extend_from_slice(&total_u32.to_be_bytes());
        out.push(self.version);
        out.extend_from_slice(&self.event_type.to_be_bytes());
        out.extend_from_slice(&self.event_modifier.to_be_bytes());
        out.extend_from_slice(&self.seconds.to_be_bytes());
        out.extend_from_slice(&self.msec.to_be_bytes());
        out.extend_from_slice(&body);
        out.push(AUT_TRAILER);
        out.extend_from_slice(&AUT_TRAILER_MAGIC.to_be_bytes());
        out.extend_from_slice(&total_u32.to_be_bytes());
        Ok(out)
    }

    /// Parses and validates an `AUT_HEADER64 .. tokens .. AUT_TRAILER(0xb105)` record.
    pub fn decode(buf: &[u8]) -> Result<Self, i32> {
        if buf.len() < BSM_HEADER64_LEN + BSM_TRAILER_LEN || buf[0] != AUT_HEADER64 {
            return Err(EINVAL);
        }
        let total = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if total != buf.len() {
            return Err(EINVAL);
        }
        let trailer_off = buf.len() - BSM_TRAILER_LEN;
        if buf[trailer_off] != AUT_TRAILER
            || u16::from_be_bytes([buf[trailer_off + 1], buf[trailer_off + 2]]) != AUT_TRAILER_MAGIC
            || u32::from_be_bytes([
                buf[trailer_off + 3],
                buf[trailer_off + 4],
                buf[trailer_off + 5],
                buf[trailer_off + 6],
            ]) as usize
                != total
        {
            return Err(EINVAL);
        }
        let version = buf[5];
        let event_type = u16::from_be_bytes([buf[6], buf[7]]);
        let event_modifier = u16::from_be_bytes([buf[8], buf[9]]);
        let seconds = u64::from_be_bytes([
            buf[10], buf[11], buf[12], buf[13], buf[14], buf[15], buf[16], buf[17],
        ]);
        let msec = u32::from_be_bytes([buf[18], buf[19], buf[20], buf[21]]);

        let mut pos = BSM_HEADER64_LEN;
        let mut tokens = Vec::new();
        while pos < trailer_off {
            let tag = buf[pos];
            pos += 1;
            match tag {
                AUT_SUBJECT64 => {
                    if pos + 40 > trailer_off { return Err(EINVAL); }
                    let r32 = |o: usize| u32::from_be_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
                    let r64 = |o: usize| u64::from_be_bytes([
                        buf[o], buf[o + 1], buf[o + 2], buf[o + 3],
                        buf[o + 4], buf[o + 5], buf[o + 6], buf[o + 7],
                    ]);
                    tokens.push(BsmToken::Subject64 {
                        auid: r32(pos), euid: r32(pos + 4), egid: r32(pos + 8),
                        ruid: r32(pos + 12), rgid: r32(pos + 16), pid: r32(pos + 20),
                        asid: r32(pos + 24), tid_port: r64(pos + 28), tid_machine: r32(pos + 36),
                    });
                    pos += 40;
                }
                AUT_PATH => tokens.push(BsmToken::Path(read_bsm_str(buf, &mut pos)?)),
                AUT_TEXT => tokens.push(BsmToken::Text(read_bsm_str(buf, &mut pos)?)),
                AUT_ARG64 => {
                    if pos + 9 > trailer_off { return Err(EINVAL); }
                    let arg_num = buf[pos];
                    let value = u64::from_be_bytes([
                        buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4],
                        buf[pos + 5], buf[pos + 6], buf[pos + 7], buf[pos + 8],
                    ]);
                    pos += 9;
                    let desc = read_bsm_str(buf, &mut pos)?;
                    tokens.push(BsmToken::Arg64 { arg_num, value, desc });
                }
                AUT_RETURN64 => {
                    if pos + 9 > trailer_off { return Err(EINVAL); }
                    let status = buf[pos];
                    let value = u64::from_be_bytes([
                        buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4],
                        buf[pos + 5], buf[pos + 6], buf[pos + 7], buf[pos + 8],
                    ]);
                    pos += 9;
                    tokens.push(BsmToken::Return64 { status, value });
                }
                _ => return Err(EINVAL),
            }
        }
        if pos != trailer_off {
            return Err(EINVAL);
        }
        Ok(Self { version, event_type, event_modifier, seconds, msec, tokens })
    }
}

// ---------------------------------------------------------------------------
// ONC RPC v2 & XDR: bsd/nfs/rpcv2.h (RFC 5531 / RFC 4506)
// ---------------------------------------------------------------------------

pub const RPC_VER2: u32 = 2; pub const RPCAUTH_NULL: u32 = 0;
pub const RPCAUTH_UNIX: u32 = 1; pub const RPCAUTH_SHORT: u32 = 2;
pub const RPCAUTH_KERB4: u32 = 4; pub const RPCAUTH_KRB5: u32 = 390003;
pub const RPCAUTH_KRB5I: u32 = 390004; pub const RPCAUTH_KRB5P: u32 = 390005;
pub const RPCAUTH_MAXSIZ: usize = 400; pub const RPCAUTH_UNIXGIDS: usize = 16;

pub const RPC_CALL: u32 = 0; pub const RPC_REPLY: u32 = 1;
pub const RPC_MSGACCEPTED: u32 = 0; pub const RPC_MSGDENIED: u32 = 1;
pub const RPC_SUCCESS: u32 = 0; pub const RPC_PROGUNAVAIL: u32 = 1;
pub const RPC_PROGMISMATCH: u32 = 2; pub const RPC_PROCUNAVAIL: u32 = 3;
pub const RPC_GARBAGE: u32 = 4; pub const RPC_SYSTEM_ERR: u32 = 5;
pub const RPC_MISMATCH: u32 = 0; pub const RPC_AUTHERR: u32 = 1;

pub const RPC_RECORD_MARK_LAST: u32 = 0x8000_0000;

/// RFC 4506 big-endian 4-byte-aligned XDR encoder.
#[derive(Debug, Default, Clone)]
pub struct XdrEncoder {
    buf: Vec<u8>,
}

impl XdrEncoder {
    pub fn new() -> Self { Self { buf: Vec::new() } }
    pub fn into_bytes(self) -> Vec<u8> { self.buf }
    pub fn put_u32(&mut self, v: u32) { self.buf.extend_from_slice(&v.to_be_bytes()); }
    pub fn put_u64(&mut self, v: u64) { self.buf.extend_from_slice(&v.to_be_bytes()); }

    pub fn put_opaque(&mut self, data: &[u8]) -> Result<(), i32> {
        let len = u32::try_from(data.len()).map_err(|_| EINVAL)?;
        self.put_u32(len);
        self.buf.extend_from_slice(data);
        let pad = (4 - (data.len() % 4)) % 4;
        for _ in 0..pad { self.buf.push(0); }
        Ok(())
    }

    pub fn put_string(&mut self, s: &str) -> Result<(), i32> {
        self.put_opaque(s.as_bytes())
    }
}

/// RFC 4506 big-endian 4-byte-aligned XDR decoder cursor.
#[derive(Debug, Clone)]
pub struct XdrDecoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrDecoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0 } }
    pub fn remaining(&self) -> usize { self.buf.len().saturating_sub(self.pos) }

    pub fn get_u32(&mut self) -> Result<u32, i32> {
        if self.pos + 4 > self.buf.len() { return Err(EINVAL); }
        let v = u32::from_be_bytes([
            self.buf[self.pos], self.buf[self.pos + 1],
            self.buf[self.pos + 2], self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    pub fn get_u64(&mut self) -> Result<u64, i32> {
        if self.pos + 8 > self.buf.len() { return Err(EINVAL); }
        let v = u64::from_be_bytes([
            self.buf[self.pos], self.buf[self.pos + 1], self.buf[self.pos + 2], self.buf[self.pos + 3],
            self.buf[self.pos + 4], self.buf[self.pos + 5], self.buf[self.pos + 6], self.buf[self.pos + 7],
        ]);
        self.pos += 8;
        Ok(v)
    }

    pub fn get_opaque(&mut self, max_len: usize) -> Result<Vec<u8>, i32> {
        let len = self.get_u32()? as usize;
        if len > max_len { return Err(EINVAL); }
        let pad = (4 - (len % 4)) % 4;
        if self.pos + len + pad > self.buf.len() { return Err(EINVAL); }
        let out = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += len + pad;
        Ok(out)
    }

    pub fn get_string(&mut self, max_len: usize) -> Result<String, i32> {
        let bytes = self.get_opaque(max_len)?;
        String::from_utf8(bytes).map_err(|_| EINVAL)
    }
}

/// Wraps an RPC message payload in a single RFC 5531 TCP Record Marking fragment.
pub fn encode_rpc_tcp_record(payload: &[u8], last_fragment: bool) -> Result<Vec<u8>, i32> {
    if payload.len() > 0x7fff_ffff { return Err(EINVAL); }
    let mut header = payload.len() as u32;
    if last_fragment { header |= RPC_RECORD_MARK_LAST; }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&header.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a single RFC 5531 TCP Record Marking fragment, returning `(last, payload)`.
pub fn decode_rpc_tcp_record(frame: &[u8]) -> Result<(bool, &[u8]), i32> {
    if frame.len() < 4 { return Err(EINVAL); }
    let header = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let last = (header & RPC_RECORD_MARK_LAST) != 0;
    let len = (header & 0x7fff_ffff) as usize;
    if frame.len() < 4 + len { return Err(EINVAL); }
    Ok((last, &frame[4..4 + len]))
}

/// `RPCAUTH_UNIX` credential payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcAuthUnix {
    pub stamp: u32,
    pub machine_name: String,
    pub uid: u32,
    pub gid: u32,
    pub gids: Vec<u32>,
}

impl RpcAuthUnix {
    pub fn encode(&self) -> Result<Vec<u8>, i32> {
        if self.gids.len() > RPCAUTH_UNIXGIDS { return Err(EINVAL); }
        let mut enc = XdrEncoder::new();
        enc.put_u32(self.stamp);
        enc.put_string(&self.machine_name)?;
        enc.put_u32(self.uid);
        enc.put_u32(self.gid);
        enc.put_u32(self.gids.len() as u32);
        for &g in &self.gids { enc.put_u32(g); }
        Ok(enc.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, i32> {
        let mut dec = XdrDecoder::new(data);
        let stamp = dec.get_u32()?;
        let machine_name = dec.get_string(255)?;
        let uid = dec.get_u32()?;
        let gid = dec.get_u32()?;
        let count = dec.get_u32()? as usize;
        if count > RPCAUTH_UNIXGIDS { return Err(EINVAL); }
        let mut gids = Vec::with_capacity(count);
        for _ in 0..count { gids.push(dec.get_u32()?); }
        Ok(Self { stamp, machine_name, uid, gid, gids })
    }
}

/// Encodes an ONC RPC v2 CALL header with `RPCAUTH_UNIX` cred and `RPCAUTH_NULL` verifier.
pub fn encode_rpc_call_unix(
    xid: u32, prog: u32, vers: u32, proc_num: u32, auth: &RpcAuthUnix,
) -> Result<Vec<u8>, i32> {
    let mut enc = XdrEncoder::new();
    enc.put_u32(xid);
    enc.put_u32(RPC_CALL);
    enc.put_u32(RPC_VER2);
    enc.put_u32(prog);
    enc.put_u32(vers);
    enc.put_u32(proc_num);
    enc.put_u32(RPCAUTH_UNIX);
    enc.put_opaque(&auth.encode()?)?;
    enc.put_u32(RPCAUTH_NULL);
    enc.put_opaque(&[])?;
    Ok(enc.into_bytes())
}

/// Encodes an ONC RPC v2 accepted REPLY header.
pub fn encode_rpc_reply_accepted(xid: u32, accept_stat: u32) -> Vec<u8> {
    let mut enc = XdrEncoder::new();
    enc.put_u32(xid);
    enc.put_u32(RPC_REPLY);
    enc.put_u32(RPC_MSGACCEPTED);
    enc.put_u32(RPCAUTH_NULL);
    enc.put_u32(0);
    enc.put_u32(accept_stat);
    enc.into_bytes()
}

// ---------------------------------------------------------------------------
// NFSv3: bsd/nfs/nfsproto.h (RFC 1813)
// ---------------------------------------------------------------------------

pub const NFS_PORT: u16 = 2049; pub const NFS_PROG: u32 = 100003;
pub const NFS_VER2: u32 = 2; pub const NFS_VER3: u32 = 3;
pub const NFS_VER4: u32 = 4;

pub const NFS_OK: u32 = 0; pub const NFSERR_PERM: u32 = 1;
pub const NFSERR_NOENT: u32 = 2; pub const NFSERR_IO: u32 = 5;
pub const NFSERR_ACCES: u32 = 13; pub const NFSERR_EXIST: u32 = 17;
pub const NFSERR_NOTDIR: u32 = 20; pub const NFSERR_ISDIR: u32 = 21;
pub const NFSERR_INVAL: u32 = 22; pub const NFSERR_STALE: u32 = 70;
pub const NFSERR_BADHANDLE: u32 = 10001; pub const NFSERR_NOT_SYNC: u32 = 10002;
pub const NFSERR_BAD_COOKIE: u32 = 10003; pub const NFSERR_NOTSUPP: u32 = 10004;
pub const NFSERR_TOOSMALL: u32 = 10005; pub const NFSERR_SERVERFAULT: u32 = 10006;
pub const NFSERR_BADTYPE: u32 = 10007; pub const NFSERR_JUKEBOX: u32 = 10008;

// NFSv3 procedure numbers (mirrors NFSPROC_* in bsd/nfs/nfsproto.h)
pub const NFSPROC3_NULL: u32 = 0; pub const NFSPROC3_GETATTR: u32 = 1;
pub const NFSPROC3_SETATTR: u32 = 2; pub const NFSPROC3_LOOKUP: u32 = 3;
pub const NFSPROC3_ACCESS: u32 = 4; pub const NFSPROC3_READLINK: u32 = 5;
pub const NFSPROC3_READ: u32 = 6; pub const NFSPROC3_WRITE: u32 = 7;
pub const NFSPROC3_CREATE: u32 = 8; pub const NFSPROC3_MKDIR: u32 = 9;
pub const NFSPROC3_SYMLINK: u32 = 10; pub const NFSPROC3_MKNOD: u32 = 11;
pub const NFSPROC3_REMOVE: u32 = 12; pub const NFSPROC3_RMDIR: u32 = 13;
pub const NFSPROC3_RENAME: u32 = 14; pub const NFSPROC3_LINK: u32 = 15;
pub const NFSPROC3_READDIR: u32 = 16; pub const NFSPROC3_READDIRPLUS: u32 = 17;
pub const NFSPROC3_FSSTAT: u32 = 18; pub const NFSPROC3_FSINFO: u32 = 19;
pub const NFSPROC3_PATHCONF: u32 = 20; pub const NFSPROC3_COMMIT: u32 = 21;

// NFS object types
pub const NFNON: u32 = 0; pub const NFREG: u32 = 1;
pub const NFDIR: u32 = 2; pub const NFBLK: u32 = 3;
pub const NFCHR: u32 = 4; pub const NFLNK: u32 = 5;
pub const NFSOCK: u32 = 6; pub const NFFIFO: u32 = 7;
pub const NFATTRDIR: u32 = 8; pub const NFNAMEDATTR: u32 = 9;

pub const NFSX_V3FHMAX: usize = 64; pub const NFSX_V3FATTR: usize = 84;

/// NFSv3 opaque filehandle (`nfs_fh3`, up to 64 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsFh3 {
    data: Vec<u8>,
}

impl NfsFh3 {
    pub fn new(data: Vec<u8>) -> Result<Self, i32> {
        if data.len() > NFSX_V3FHMAX { return Err(EINVAL); }
        Ok(Self { data })
    }
    pub fn as_bytes(&self) -> &[u8] { &self.data }
    pub fn encode_xdr(&self, enc: &mut XdrEncoder) -> Result<(), i32> {
        enc.put_opaque(&self.data)
    }
    pub fn decode_xdr(dec: &mut XdrDecoder<'_>) -> Result<Self, i32> {
        Ok(Self { data: dec.get_opaque(NFSX_V3FHMAX)? })
    }
}

/// NFSv3 `fattr3` (fixed 84-byte XDR wire layout per RFC 1813).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fattr3 {
    pub ftype: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub used: u64,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    pub fsid: u64,
    pub fileid: u64,
    pub atime_sec: u32,
    pub atime_nsec: u32,
    pub mtime_sec: u32,
    pub mtime_nsec: u32,
    pub ctime_sec: u32,
    pub ctime_nsec: u32,
}

impl Fattr3 {
    pub fn encode_xdr(&self, enc: &mut XdrEncoder) {
        enc.put_u32(self.ftype);
        enc.put_u32(self.mode);
        enc.put_u32(self.nlink);
        enc.put_u32(self.uid);
        enc.put_u32(self.gid);
        enc.put_u64(self.size);
        enc.put_u64(self.used);
        enc.put_u32(self.rdev_major);
        enc.put_u32(self.rdev_minor);
        enc.put_u64(self.fsid);
        enc.put_u64(self.fileid);
        enc.put_u32(self.atime_sec);
        enc.put_u32(self.atime_nsec);
        enc.put_u32(self.mtime_sec);
        enc.put_u32(self.mtime_nsec);
        enc.put_u32(self.ctime_sec);
        enc.put_u32(self.ctime_nsec);
    }

    pub fn decode_xdr(dec: &mut XdrDecoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            ftype: dec.get_u32()?, mode: dec.get_u32()?, nlink: dec.get_u32()?,
            uid: dec.get_u32()?, gid: dec.get_u32()?, size: dec.get_u64()?,
            used: dec.get_u64()?, rdev_major: dec.get_u32()?, rdev_minor: dec.get_u32()?,
            fsid: dec.get_u64()?, fileid: dec.get_u64()?,
            atime_sec: dec.get_u32()?, atime_nsec: dec.get_u32()?,
            mtime_sec: dec.get_u32()?, mtime_nsec: dec.get_u32()?,
            ctime_sec: dec.get_u32()?, ctime_nsec: dec.get_u32()?,
        })
    }
}
