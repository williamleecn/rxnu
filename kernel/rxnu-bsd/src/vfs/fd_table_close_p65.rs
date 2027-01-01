#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — FdTable clone/install/close/guard ops.

use super::*;

const FD_BITMAP_BITS: usize = 64;
const MAX_FLAT_SLAB_FDS: usize = 65_536;

/// XNU `filedesc`-style flat-slab descriptor table with synchronized 64-bit occupancy and
/// `FD_CLOEXEC` bitmaps (`occupied_bits`, `cloexec_bits`).
/// Descriptors `0..MAX_FLAT_SLAB_FDS` use direct `O(1)` array indexing; out-of-range descriptors
/// fall back to `overflow` so semantics remain exact for arbitrary `i32` keys.
#[derive(Clone)]
pub(in crate::vfs) struct FdSlotMap {
    slots: Vec<Option<(i32, FdEntry)>>,
    occupied_bits: Vec<u64>,
    cloexec_bits: Vec<u64>,
    kqueue_bits: Vec<u64>,
    kqueue_flat_count: usize,
    overflow_kqueue_count: usize,
    len: usize,
    overflow: BTreeMap<i32, FdEntry>,
}

pub(in crate::vfs) struct FdSlotIter<'a> {
    map: &'a FdSlotMap,
    word_idx: usize,
    cur_word: u64,
    overflow_iter: alloc::collections::btree_map::Iter<'a, i32, FdEntry>,
}

impl<'a> Iterator for FdSlotIter<'a> {
    type Item = (&'a i32, &'a FdEntry);

    fn next(&mut self) -> Option<Self::Item> {
        while self.cur_word == 0 {
            if self.word_idx >= self.map.occupied_bits.len() {
                return self.overflow_iter.next();
            }
            self.cur_word = self.map.occupied_bits[self.word_idx];
            self.word_idx += 1;
        }
        let bit = self.cur_word.trailing_zeros() as usize;
        self.cur_word &= self.cur_word - 1;
        let idx = (self.word_idx - 1) * FD_BITMAP_BITS + bit;
        let pair = self.map.slots[idx].as_ref()?;
        Some((&pair.0, &pair.1))
    }
}

pub(in crate::vfs) struct FdSlotValues<'a> {
    inner: FdSlotIter<'a>,
}

impl<'a> Iterator for FdSlotValues<'a> {
    type Item = &'a FdEntry;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(_, e)| e)
    }
}

impl FdSlotMap {
    pub(in crate::vfs) fn new() -> Self {
        let mut slots = Vec::with_capacity(FD_BITMAP_BITS);
        slots.resize_with(FD_BITMAP_BITS, || None);
        Self {
            slots,
            occupied_bits: vec![0u64],
            cloexec_bits: vec![0u64],
            kqueue_bits: vec![0u64],
            kqueue_flat_count: 0,
            overflow_kqueue_count: 0,
            len: 0,
            overflow: BTreeMap::new(),
        }
    }

    #[inline]
    fn is_kqueue_entry(entry: &FdEntry) -> bool {
        matches!(entry.file.entry, VfsEntry::Kqueue(_))
    }

    #[inline]
    fn flat_index(fd: i32) -> Option<usize> {
        (fd >= 0 && (fd as usize) < MAX_FLAT_SLAB_FDS).then_some(fd as usize)
    }

    fn ensure_capacity_for(&mut self, idx: usize) {
        if idx >= self.slots.len() {
            let new_words = (idx / FD_BITMAP_BITS) + 1;
            let new_cap = new_words * FD_BITMAP_BITS;
            self.slots.resize_with(new_cap, || None);
            self.occupied_bits.resize(new_words, 0);
            self.cloexec_bits.resize(new_words, 0);
            self.kqueue_bits.resize(new_words, 0);
        }
    }

    #[inline]
    pub(in crate::vfs) fn len(&self) -> usize {
        self.len + self.overflow.len()
    }

    #[inline]
    pub(in crate::vfs) fn get(&self, fd: &i32) -> Option<&FdEntry> {
        if let Some(idx) = Self::flat_index(*fd) {
            return self.slots.get(idx).and_then(Option::as_ref).map(|(_, e)| e);
        }
        self.overflow.get(fd)
    }

    #[inline]
    pub(in crate::vfs) fn get_mut(&mut self, fd: &i32) -> Option<&mut FdEntry> {
        if let Some(idx) = Self::flat_index(*fd) {
            if let Some((_, entry)) = self.slots.get_mut(idx).and_then(Option::as_mut) {
                // Conservative superset: external callers using `get_mut` may toggle `FD_CLOEXEC`.
                let w = idx / FD_BITMAP_BITS;
                let mask = 1u64 << (idx % FD_BITMAP_BITS);
                self.cloexec_bits[w] |= mask;
                return Some(entry);
            }
            return None;
        }
        self.overflow.get_mut(fd)
    }

    #[inline]
    pub(in crate::vfs) fn contains_key(&self, fd: &i32) -> bool {
        if let Some(idx) = Self::flat_index(*fd) {
            let w = idx / FD_BITMAP_BITS;
            return self
                .occupied_bits
                .get(w)
                .is_some_and(|word| (word & (1u64 << (idx % FD_BITMAP_BITS))) != 0);
        }
        self.overflow.contains_key(fd)
    }

    pub(in crate::vfs) fn insert(&mut self, fd: i32, entry: FdEntry) -> Option<FdEntry> {
        let is_kq = Self::is_kqueue_entry(&entry);
        if let Some(idx) = Self::flat_index(fd) {
            self.ensure_capacity_for(idx);
            let w = idx / FD_BITMAP_BITS;
            let mask = 1u64 << (idx % FD_BITMAP_BITS);
            let cloexec = entry.is_cloexec();
            let prev = self.slots[idx].replace((fd, entry)).map(|(_, e)| e);
            let old_kq = (self.kqueue_bits[w] & mask) != 0;
            if prev.is_none() {
                self.len += 1;
            }
            self.occupied_bits[w] |= mask;
            if cloexec {
                self.cloexec_bits[w] |= mask;
            } else {
                self.cloexec_bits[w] &= !mask;
            }
            match (old_kq, is_kq) {
                (false, true) => {
                    self.kqueue_bits[w] |= mask;
                    self.kqueue_flat_count += 1;
                }
                (true, false) => {
                    self.kqueue_bits[w] &= !mask;
                    self.kqueue_flat_count -= 1;
                }
                _ => {}
            }
            return prev;
        }
        let prev = self.overflow.insert(fd, entry);
        let old_kq = prev.as_ref().is_some_and(Self::is_kqueue_entry);
        match (old_kq, is_kq) {
            (false, true) => self.overflow_kqueue_count += 1,
            (true, false) => self.overflow_kqueue_count -= 1,
            _ => {}
        }
        prev
    }

    pub(in crate::vfs) fn remove(&mut self, fd: &i32) -> Option<FdEntry> {
        if let Some(idx) = Self::flat_index(*fd) {
            let prev = self.slots.get_mut(idx)?.take().map(|(_, e)| e)?;
            let w = idx / FD_BITMAP_BITS;
            let mask = 1u64 << (idx % FD_BITMAP_BITS);
            self.occupied_bits[w] &= !mask;
            self.cloexec_bits[w] &= !mask;
            if (self.kqueue_bits[w] & mask) != 0 {
                self.kqueue_bits[w] &= !mask;
                self.kqueue_flat_count -= 1;
            }
            self.len -= 1;
            return Some(prev);
        }
        let prev = self.overflow.remove(fd)?;
        if Self::is_kqueue_entry(&prev) {
            self.overflow_kqueue_count -= 1;
        }
        Some(prev)
    }

    #[inline]
    pub(in crate::vfs) fn set_cloexec_bit(&mut self, fd: i32, is_cloexec: bool) {
        if let Some(idx) = Self::flat_index(fd) {
            let w = idx / FD_BITMAP_BITS;
            if w < self.cloexec_bits.len() {
                let mask = 1u64 << (idx % FD_BITMAP_BITS);
                if is_cloexec {
                    self.cloexec_bits[w] |= mask;
                } else {
                    self.cloexec_bits[w] &= !mask;
                }
            }
        }
    }

    pub(in crate::vfs) fn clear(&mut self) {
        for w_idx in 0..self.occupied_bits.len() {
            let mut word = self.occupied_bits[w_idx];
            if word == 0 {
                continue;
            }
            let base = w_idx * FD_BITMAP_BITS;
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                word &= word - 1;
                self.slots[base + bit] = None;
            }
            self.occupied_bits[w_idx] = 0;
            self.cloexec_bits[w_idx] = 0;
            self.kqueue_bits[w_idx] = 0;
        }
        self.kqueue_flat_count = 0;
        self.overflow_kqueue_count = 0;
        self.len = 0;
        self.overflow.clear();
    }

    pub(in crate::vfs) fn retain<F: FnMut(&i32, &mut FdEntry) -> bool>(&mut self, mut f: F) {
        for w_idx in 0..self.occupied_bits.len() {
            let mut word = self.occupied_bits[w_idx];
            if word == 0 {
                continue;
            }
            let base = w_idx * FD_BITMAP_BITS;
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let mask = 1u64 << bit;
                word &= word - 1;
                let idx = base + bit;
                let (keep, cloexec) = match self.slots[idx].as_mut() {
                    Some((k, e)) => {
                        let k_ref: &i32 = k;
                        let keep = f(k_ref, e);
                        (keep, e.is_cloexec())
                    }
                    None => (false, false),
                };
                if !keep {
                    self.slots[idx] = None;
                    self.occupied_bits[w_idx] &= !mask;
                    self.cloexec_bits[w_idx] &= !mask;
                    if (self.kqueue_bits[w_idx] & mask) != 0 {
                        self.kqueue_bits[w_idx] &= !mask;
                        self.kqueue_flat_count -= 1;
                    }
                    self.len -= 1;
                } else if cloexec {
                    self.cloexec_bits[w_idx] |= mask;
                } else {
                    self.cloexec_bits[w_idx] &= !mask;
                }
            }
        }
        if !self.overflow.is_empty() {
            let mut removed_kq = 0usize;
            self.overflow.retain(|k, e| {
                let keep = f(k, e);
                if !keep && Self::is_kqueue_entry(e) {
                    removed_kq += 1;
                }
                keep
            });
            self.overflow_kqueue_count -= removed_kq;
        }
    }

    pub(in crate::vfs) fn close_cloexec_not_in(&mut self, keep: Option<&BTreeSet<i32>>) {
        for w_idx in 0..self.cloexec_bits.len() {
            let mut pending = self.cloexec_bits[w_idx];
            if pending == 0 {
                continue;
            }
            let base = w_idx * FD_BITMAP_BITS;
            while pending != 0 {
                let bit = pending.trailing_zeros() as usize;
                let mask = 1u64 << bit;
                pending &= pending - 1;
                let idx = base + bit;
                let fd = idx as i32;
                if keep.is_some_and(|k| k.contains(&fd)) {
                    continue;
                }
                let should_close = self
                    .slots
                    .get(idx)
                    .and_then(Option::as_ref)
                    .is_some_and(|(_, e)| e.is_cloexec());
                if should_close {
                    self.slots[idx] = None;
                    self.occupied_bits[w_idx] &= !mask;
                    self.cloexec_bits[w_idx] &= !mask;
                    if (self.kqueue_bits[w_idx] & mask) != 0 {
                        self.kqueue_bits[w_idx] &= !mask;
                        self.kqueue_flat_count -= 1;
                    }
                    self.len -= 1;
                } else {
                    self.cloexec_bits[w_idx] &= !mask;
                }
            }
        }
        if !self.overflow.is_empty() {
            let mut removed_kq = 0usize;
            self.overflow.retain(|fd, e| {
                let remain = keep.is_some_and(|k| k.contains(fd)) || !e.is_cloexec();
                if !remain && Self::is_kqueue_entry(e) {
                    removed_kq += 1;
                }
                remain
            });
            self.overflow_kqueue_count -= removed_kq;
        }
    }

    #[inline]
    pub(in crate::vfs) fn for_each_kqueue<F: FnMut(&Arc<KqueueInstance>)>(&self, mut f: F) {
        if self.kqueue_flat_count == 0 && self.overflow_kqueue_count == 0 {
            return;
        }
        if self.kqueue_flat_count > 0 {
            for w_idx in 0..self.kqueue_bits.len() {
                let mut word = self.kqueue_bits[w_idx];
                if word == 0 {
                    continue;
                }
                let base = w_idx * FD_BITMAP_BITS;
                while word != 0 {
                    let bit = word.trailing_zeros() as usize;
                    word &= word - 1;
                    if let Some(Some((_, entry))) = self.slots.get(base + bit) {
                        if let VfsEntry::Kqueue(ref kq) = entry.file.entry {
                            f(kq);
                        }
                    }
                }
            }
        }
        if self.overflow_kqueue_count > 0 {
            for entry in self.overflow.values() {
                if let VfsEntry::Kqueue(ref kq) = entry.file.entry {
                    f(kq);
                }
            }
        }
    }

    pub(in crate::vfs) fn find_lowest_free_from(&self, min_fd: usize, limit: usize) -> Option<i32> {
        if min_fd >= limit {
            return None;
        }
        let start_word = min_fd / FD_BITMAP_BITS;
        let start_bit = min_fd % FD_BITMAP_BITS;
        let num_words = self.occupied_bits.len();

        if start_word < num_words {
            let first_mask = if start_bit == 0 { 0u64 } else { (1u64 << start_bit) - 1 };
            let inv0 = !(self.occupied_bits[start_word] | first_mask);
            if inv0 != 0 {
                let cand = start_word * FD_BITMAP_BITS + inv0.trailing_zeros() as usize;
                return (cand < limit && cand <= i32::MAX as usize).then_some(cand as i32);
            }
            for w_idx in (start_word + 1)..num_words {
                let cand_base = w_idx * FD_BITMAP_BITS;
                if cand_base >= limit {
                    return None;
                }
                let inv = !self.occupied_bits[w_idx];
                if inv != 0 {
                    let cand = cand_base + inv.trailing_zeros() as usize;
                    return (cand < limit && cand <= i32::MAX as usize).then_some(cand as i32);
                }
            }
        }

        let mut cand = min_fd.max(num_words * FD_BITMAP_BITS);
        if cand >= limit || cand > i32::MAX as usize {
            return None;
        }
        if self.overflow.is_empty() {
            return Some(cand as i32);
        }
        for (&k, _) in self.overflow.range((cand as i32)..) {
            if cand >= limit || cand > i32::MAX as usize {
                return None;
            }
            if (k as usize) != cand {
                return Some(cand as i32);
            }
            cand = cand.saturating_add(1);
        }
        (cand < limit && cand <= i32::MAX as usize).then_some(cand as i32)
    }

    pub(in crate::vfs) fn iter(&self) -> FdSlotIter<'_> {
        FdSlotIter {
            map: self,
            word_idx: 0,
            cur_word: 0,
            overflow_iter: self.overflow.iter(),
        }
    }

    pub(in crate::vfs) fn values(&self) -> FdSlotValues<'_> {
        FdSlotValues { inner: self.iter() }
    }
}

impl FdTable {
    pub fn clone_fd_entry(&self, fd: i32) -> BsdResult<OpenFileDesc> {
        let desc = self.table.get(&fd).cloned().ok_or(Errno::Ebadf)?;
        Self::record_entry_holder_pid(&desc.file.entry, self.owner_pid);
        Ok(desc)
    }

    pub fn install_any_free_fd(&mut self, mut desc: OpenFileDesc) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        desc.fd_flags &= !FD_CLOEXEC;
        desc.guard_id = 0;
        desc.guard_flags = 0;
        Self::record_entry_holder_pid(&desc.file.entry, self.owner_pid);
        self.table.insert(fd, desc);
        Ok(fd)
    }

    pub fn is_fd_dup_guarded(&self, fd: i32) -> bool {
        self.table.get(&fd).is_some_and(|e| {
            e.guard_id != 0 && (e.guard_flags & crate::vfs::consts::GUARD_DUP) != 0
        })
    }

    pub fn install_inherited_fd(&mut self, dst_fd: i32, mut desc: OpenFileDesc) -> BsdResult<()> {
        let limit = self.vfs.rlimit_ledger.effective_nofile_limit(self.owner_pid);
        if dst_fd < 0 || (dst_fd as usize) >= limit {
            return Err(Errno::Ebadf);
        }
        if let Some(existing) = self.table.get(&dst_fd) {
            self.vfs.guarded_fd.check_unguarded_close(self.owner_pid, dst_fd, existing)?;
        }
        desc.fd_flags &= !FD_CLOEXEC;
        desc.guard_id = 0;
        desc.guard_flags = 0;
        Self::record_entry_holder_pid(&desc.file.entry, self.owner_pid);
        self.table.insert(dst_fd, desc);
        Ok(())
    }

    pub fn close_unlisted_fds(&mut self, keep: &alloc::collections::BTreeSet<i32>) {
        self.table.retain(|fd, ent| {
            keep.contains(fd)
                || (ent.guard_id != 0 && (ent.guard_flags & crate::vfs::consts::GUARD_CLOSE) != 0)
        });
    }

    pub fn close_all(&mut self) {
        self.table.clear();
    }

    pub(super) fn purge_fd_knotes_in_table(&self, fd: i32) {
        self.table.for_each_kqueue(|kq| {
            kq.remove_fd_knotes(fd);
        });
    }

    pub fn close(&mut self, fd: i32) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_unguarded_close(self.owner_pid, fd, entry)?;
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.clear_fd_nosigpipe(self.owner_pid, fd);
        self.purge_fd_knotes_in_table(fd);
        if let Some(rem) = self.table.remove(&fd) {
            match rem.file.entry {
                VfsEntry::Socket(sid) => {
                    let _ = self.vfs.phase25.kctl_utun.disconnect_session_by_key(self.owner_pid, sid as u64);
                }
                VfsEntry::BpfDev(slot) => self.vfs.phase26.bpf_filter.close_slot_raw(slot as usize),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn guarded_close(&mut self, fd: i32, guard_id: u64) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_guarded_close(self.owner_pid, fd, entry, guard_id)?;
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.clear_fd_nosigpipe(self.owner_pid, fd);
        self.purge_fd_knotes_in_table(fd);
        let _ = self.table.remove(&fd);
        Ok(())
    }

    pub fn change_fdguard(
        &mut self,
        fd: i32,
        old_guard: u64,
        new_guard: u64,
        new_guard_flags: u32,
    ) -> BsdResult<u32> {
        let entry = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        if entry.guard_id != old_guard {
            return Err(Errno::Eperm);
        }
        let prev_flags = entry.guard_flags;
        entry.guard_id = new_guard;
        entry.guard_flags = new_guard_flags;
        Ok(prev_flags)
    }
}

#[path = "fd_poll_dup_tty.rs"]
mod fd_poll_dup_tty;
