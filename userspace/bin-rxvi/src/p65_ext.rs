//! Line buffer and file save helpers for `/bin/rxvi` (Phase LXV modularity).

use super::*;

pub(super) struct LineBuf {
    pub(super) ptr: *mut u8,
    pub(super) len: usize,
    pub(super) cap: usize,
}

impl LineBuf {
    pub(super) unsafe fn new() -> Self {
        let fn_malloc: FnMalloc = core::mem::transmute(read_volatile(&raw const __imp__malloc));
        let ptr = fn_malloc(64);
        Self { ptr, len: 0, cap: 64 }
    }

    pub(super) unsafe fn from_bytes(src: &[u8]) -> Self {
        let mut l = Self::new();
        for (i, &b) in src.iter().enumerate() {
            l.insert(i, b);
        }
        l
    }

    pub(super) unsafe fn ensure_cap(&mut self, needed: usize) {
        if needed <= self.cap {
            return;
        }
        let fn_realloc: FnRealloc = core::mem::transmute(read_volatile(&raw const __imp__realloc));
        let ncap = (self.cap * 2).max(needed + 32);
        let np = fn_realloc(self.ptr, ncap);
        if !np.is_null() {
            self.ptr = np;
            self.cap = ncap;
        }
    }

    pub(super) unsafe fn insert(&mut self, idx: usize, ch: u8) {
        let pos = idx.min(self.len);
        self.ensure_cap(self.len + 1);
        if self.ptr.is_null() {
            return;
        }
        let mut k = self.len;
        while k > pos {
            *self.ptr.add(k) = *self.ptr.add(k - 1);
            k -= 1;
        }
        *self.ptr.add(pos) = ch;
        self.len += 1;
    }

    pub(super) unsafe fn remove(&mut self, idx: usize) {
        if idx >= self.len || self.ptr.is_null() {
            return;
        }
        for k in idx..self.len - 1 {
            *self.ptr.add(k) = *self.ptr.add(k + 1);
        }
        self.len -= 1;
    }

    pub(super) unsafe fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(self.ptr, self.len)
        }
    }

    pub(super) unsafe fn free_mem(&mut self) {
        if !self.ptr.is_null() {
            let fn_free: FnFree = core::mem::transmute(read_volatile(&raw const __imp__free));
            fn_free(self.ptr);
            self.ptr = core::ptr::null_mut();
            self.len = 0;
        }
    }
}

pub(super) unsafe fn cstr_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut n = 0usize;
    while n < 512 && *p.add(n) != 0 {
        n += 1;
    }
    core::slice::from_raw_parts(p, n)
}

pub(super) unsafe fn save_lines_to_file(cpath: *const u8, lines: &[LineBuf], line_count: usize) -> bool {
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fd = fn_open(cpath, O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if fd < 0 {
        return false;
    }
    for r in 0..line_count {
        let sl = lines[r].as_slice();
        if !sl.is_empty() {
            let _ = fn_write(fd, sl.as_ptr(), sl.len());
        }
        let _ = fn_write(fd, b"\n".as_ptr(), 1);
    }
    let _ = fn_close(fd);
    true
}
