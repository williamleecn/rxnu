//! Shell Pipeline Stage Tokenizer & POSIX Flag Constants.

pub(crate) const O_RDONLY: i32 = 0x0000;
pub(crate) const O_RDWR: i32 = 0x0002;
pub(crate) const O_NONBLOCK: i32 = 0x0004;
pub(crate) const O_APPEND: i32 = 0x0008;
pub(crate) const O_CREAT: i32 = 0x0200;
pub(crate) const O_TRUNC: i32 = 0x0400;
pub(crate) const F_SETFL: i32 = 4;
pub(crate) const POLLIN: i16 = 0x0001;
pub(crate) const POLLOUT: i16 = 0x0004;

pub(crate) unsafe fn cstr_to_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut len = 0usize;
    while len < 1024 && *p.add(len) != 0 {
        len += 1;
    }
    core::slice::from_raw_parts(p, len)
}

pub(crate) fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' || first == b'\r' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' || last == b'\n' || last == b'\r' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

pub(crate) fn append_bytes(dst: &mut [u8], cur: &mut usize, src: &[u8]) {
    let n = src.len().min(dst.len().saturating_sub(*cur));
    dst[*cur..*cur + n].copy_from_slice(&src[..n]);
    *cur += n;
}

pub(crate) fn append_usize_dec(dst: &mut [u8], cur: &mut usize, mut val: usize) {
    if val == 0 {
        append_bytes(dst, cur, b"0");
        return;
    }
    let mut rev = [0u8; 20];
    let mut rlen = 0usize;
    while val > 0 {
        rev[rlen] = b'0' + ((val % 10) as u8);
        val /= 10;
        rlen += 1;
    }
    while rlen > 0 {
        rlen -= 1;
        append_bytes(dst, cur, &rev[rlen..rlen + 1]);
    }
}

pub(crate) fn parse_i32_dec(s: &[u8]) -> i32 {
    let mut v = 0i32;
    for &b in s {
        if b.is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((b - b'0') as i32);
        }
    }
    v
}

// ============================================================================
// General-Purpose Stage M19 Shell Engine (Pipelines, Redirections, Scripts, &)
// ============================================================================

pub(crate) const MAX_STAGES: usize = 6;
pub(crate) const MAX_STAGE_ARGS: usize = 14;

#[derive(Clone, Copy)]
pub(crate) struct StageSpec {
    pub(crate) args: [[u8; 128]; MAX_STAGE_ARGS],
    pub(crate) argc: usize,
    pub(crate) redir_in: [u8; 128],
    pub(crate) has_in: bool,
    pub(crate) redir_out: [u8; 128],
    pub(crate) has_out: bool,
    pub(crate) append_out: bool,
}

impl StageSpec {
    pub(crate) const fn empty() -> Self {
        Self {
            args: [[0u8; 128]; MAX_STAGE_ARGS],
            argc: 0,
            redir_in: [0u8; 128],
            has_in: false,
            redir_out: [0u8; 128],
            has_out: false,
            append_out: false,
        }
    }
}

pub(crate) fn cbuf_len(buf: &[u8; 128]) -> usize {
    let mut n = 0usize;
    while n < 128 && buf[n] != 0 {
        n += 1;
    }
    n
}

pub(crate) fn copy_cstr128(dst: &mut [u8; 128], src: &[u8]) {
    let n = src.len().min(127);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n] = 0;
}

pub(crate) fn parse_stage_tokens(raw: &[u8], last_status: i32) -> StageSpec {
    let mut spec = StageSpec::empty();
    let mut tokens = [[0u8; 128]; 20];
    let mut is_op = [false; 20];
    let mut tcount = 0usize;

    let mut i = 0usize;
    while i < raw.len() && tcount < 20 {
        while i < raw.len() && (raw[i] == b' ' || raw[i] == b'\t' || raw[i] == b'\r') {
            i += 1;
        }
        if i >= raw.len() {
            break;
        }
        if raw[i] == b'<' {
            copy_cstr128(&mut tokens[tcount], b"<");
            is_op[tcount] = true;
            tcount += 1;
            i += 1;
            continue;
        }
        if raw[i] == b'>' {
            if i + 1 < raw.len() && raw[i + 1] == b'>' {
                copy_cstr128(&mut tokens[tcount], b">>");
                is_op[tcount] = true;
                tcount += 1;
                i += 2;
            } else {
                copy_cstr128(&mut tokens[tcount], b">");
                is_op[tcount] = true;
                tcount += 1;
                i += 1;
            }
            continue;
        }

        let mut cur = [0u8; 128];
        let mut clen = 0usize;
        while i < raw.len() {
            let b = raw[i];
            if b == b' ' || b == b'\t' || b == b'\r' || b == b'<' || b == b'>' {
                break;
            }
            if b == b'\'' {
                i += 1;
                while i < raw.len() && raw[i] != b'\'' {
                    if clen < 127 {
                        cur[clen] = raw[i];
                        clen += 1;
                    }
                    i += 1;
                }
                if i < raw.len() && raw[i] == b'\'' {
                    i += 1;
                }
            } else if b == b'"' {
                i += 1;
                while i < raw.len() && raw[i] != b'"' {
                    if raw[i] == b'$' && i + 1 < raw.len() && raw[i + 1] == b'?' {
                        append_usize_dec(&mut cur, &mut clen, last_status.max(0) as usize);
                        i += 2;
                    } else {
                        if clen < 127 {
                            cur[clen] = raw[i];
                            clen += 1;
                        }
                        i += 1;
                    }
                }
                if i < raw.len() && raw[i] == b'"' {
                    i += 1;
                }
            } else if b == b'$' && i + 1 < raw.len() && raw[i + 1] == b'?' {
                append_usize_dec(&mut cur, &mut clen, last_status.max(0) as usize);
                i += 2;
            } else {
                if clen < 127 {
                    cur[clen] = b;
                    clen += 1;
                }
                i += 1;
            }
        }
        cur[clen.min(127)] = 0;
        tokens[tcount] = cur;
        tcount += 1;
    }

    let mut k = 0usize;
    while k < tcount {
        let sl = &tokens[k][..cbuf_len(&tokens[k])];
        if is_op[k] && sl == b"<" && k + 1 < tcount {
            spec.redir_in = tokens[k + 1];
            spec.has_in = true;
            k += 2;
        } else if is_op[k] && (sl == b">" || sl == b">>") && k + 1 < tcount {
            spec.redir_out = tokens[k + 1];
            spec.has_out = true;
            spec.append_out = sl == b">>";
            k += 2;
        } else {
            if spec.argc < MAX_STAGE_ARGS {
                spec.args[spec.argc] = tokens[k];
                spec.argc += 1;
            }
            k += 1;
        }
    }
    spec
}
