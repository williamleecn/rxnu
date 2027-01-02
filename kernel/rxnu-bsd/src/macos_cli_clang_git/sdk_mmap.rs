#![forbid(unsafe_code)]

//! Self-Contained `/usr/local/sdk` Darwin C SDK & `libSystem.tbd` / `MH_DYLIB` Stub Generator
//! plus `MAP_SHARED` Regular-File Writeback Coherency Registry.

use super::*;
use crate::macho::{
    encode_exports_trie, CPU_TYPE_X86_64, LC_DYLD_EXPORTS_TRIE, LC_ID_DYLIB, LC_SEGMENT_64,
    LC_UUID, MH_DYLIB, MH_MAGIC_64,
};
use crate::vfs::posix_shm::MAX_POSIX_SHM_BYTES;
use crate::vfs::{PosixShmObject, RamFs};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::sync::Weak;
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

/// Summary of files and symlinks populated under `/usr/local/sdk` by `install_darwin_c_sdk_into_ramfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinSdkInstallSummary {
    pub headers_installed: usize,
    pub tbd_stubs_installed: usize,
    pub dylib_exported_symbols: usize,
}

/// Generates a valid Apple TextAPI TBD v4 (`!tapi-tbd`, `tbd-version: 4`) stub for `libSystem.B.dylib`
/// consumed by `x86_64-apple-darwin` `ld64.lld` during `-isysroot /usr/local/sdk -lSystem`.
pub fn generate_libsystem_tbd_v4() -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("--- !tapi-tbd\n");
    out.push_str("tbd-version:     4\n");
    out.push_str("targets:         [ x86_64-macos ]\n");
    out.push_str("install-name:    '/usr/lib/libSystem.B.dylib'\n");
    out.push_str("current-version: 1351.0.0\n");
    out.push_str("exports:\n");
    out.push_str("  - targets:         [ x86_64-macos ]\n");
    out.push_str("    symbols:         [ ");
    for (idx, &sym) in SDK_LIBSYSTEM_EXPORTS.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(sym);
    }
    out.push_str(" ]\n...\n");
    out
}

fn push_seg64_load_cmd(
    cmds: &mut Vec<u8>,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    prot: u32,
) {
    cmds.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    cmds.extend_from_slice(&72u32.to_le_bytes());
    let mut seg = [0u8; 16];
    let nb = name.as_bytes();
    let n = nb.len().min(16);
    seg[..n].copy_from_slice(&nb[..n]);
    cmds.extend_from_slice(&seg);
    cmds.extend_from_slice(&vmaddr.to_le_bytes());
    cmds.extend_from_slice(&vmsize.to_le_bytes());
    cmds.extend_from_slice(&fileoff.to_le_bytes());
    cmds.extend_from_slice(&filesize.to_le_bytes());
    cmds.extend_from_slice(&prot.to_le_bytes());
    cmds.extend_from_slice(&prot.to_le_bytes());
    cmds.extend_from_slice(&0u32.to_le_bytes());
    cmds.extend_from_slice(&0u32.to_le_bytes());
}

/// Generates a valid 64-bit `x86_64` `MH_DYLIB` stub binary for `/usr/lib/libSystem.B.dylib`
/// carrying `LC_ID_DYLIB` and a complete `LC_DYLD_EXPORTS_TRIE` for `SDK_LIBSYSTEM_EXPORTS`.
pub fn generate_libsystem_macho64_stub_dylib() -> Vec<u8> {
    let mut pairs: Vec<(&str, u64)> = SDK_LIBSYSTEM_EXPORTS
        .iter()
        .enumerate()
        .map(|(i, &name)| (name, 0x400 + (i as u64) * 4))
        .collect();
    // Order longer prefixes before shorter prefixes for flat 2-level `encode_exports_trie` edges!
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
    let trie = encode_exports_trie(&pairs);
    let linkedit_off: usize = 0x1000;
    let linkedit_vmsize = ((trie.len().max(1) + 0xFFF) & !0xFFF) as u64;

    let mut cmds = Vec::with_capacity(256);
    push_seg64_load_cmd(&mut cmds, "__TEXT", 0, 0x1000, 0, 0x1000, 5);
    push_seg64_load_cmd(&mut cmds, "__LINKEDIT", 0x1000, linkedit_vmsize, linkedit_off as u64, trie.len() as u64, 1);

    let install_name = b"/usr/lib/libSystem.B.dylib";
    let id_cmdsize = (24 + install_name.len() + 1 + 7) & !7;
    let mut id_cmd = vec![0u8; id_cmdsize];
    id_cmd[0..4].copy_from_slice(&LC_ID_DYLIB.to_le_bytes());
    id_cmd[4..8].copy_from_slice(&(id_cmdsize as u32).to_le_bytes());
    id_cmd[8..12].copy_from_slice(&24u32.to_le_bytes());
    id_cmd[12..16].copy_from_slice(&2u32.to_le_bytes());
    id_cmd[16..20].copy_from_slice(&0x0547_0000u32.to_le_bytes());
    id_cmd[20..24].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    id_cmd[24..24 + install_name.len()].copy_from_slice(install_name);
    cmds.extend_from_slice(&id_cmd);

    cmds.extend_from_slice(&LC_DYLD_EXPORTS_TRIE.to_le_bytes());
    cmds.extend_from_slice(&16u32.to_le_bytes());
    cmds.extend_from_slice(&(linkedit_off as u32).to_le_bytes());
    cmds.extend_from_slice(&(trie.len() as u32).to_le_bytes());

    cmds.extend_from_slice(&LC_UUID.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(b"RXNULIBSYSTEM24!");

    let mut image = vec![0u8; linkedit_off + trie.len()];
    image[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    image[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    image[8..12].copy_from_slice(&3u32.to_le_bytes());
    image[12..16].copy_from_slice(&MH_DYLIB.to_le_bytes());
    image[16..20].copy_from_slice(&5u32.to_le_bytes());
    image[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    image[24..28].copy_from_slice(&0x0010_0085u32.to_le_bytes());
    image[32..32 + cmds.len()].copy_from_slice(&cmds);
    for i in 0..SDK_LIBSYSTEM_EXPORTS.len() {
        let stub_off = 0x400 + i * 4;
        if stub_off < linkedit_off {
            image[stub_off] = 0xC3;
        }
    }
    image[linkedit_off..linkedit_off + trie.len()].copy_from_slice(&trie);
    image
}

/// Installs the self-contained `/usr/local/sdk` Darwin `x86_64` C SDK (`SDKSettings.json`,
/// 15 C/POSIX headers, `libSystem.tbd` / `libSystem.B.tbd` / `libc.tbd` TextAPI v4 stubs, and
/// 64-bit `MH_DYLIB` `libSystem.B.dylib` + symlinks) into `vfs`.
pub fn install_darwin_c_sdk_into_ramfs(vfs: &RamFs) -> BsdResult<DarwinSdkInstallSummary> {
    for dir in [
        "/usr",
        "/usr/local",
        RXNU_DARWIN_SDK_ROOT,
        RXNU_DARWIN_SDK_USR_DIR,
        RXNU_DARWIN_SDK_INCLUDE_DIR,
        RXNU_DARWIN_SDK_SYS_INCLUDE_DIR,
        RXNU_DARWIN_SDK_LIB_DIR,
    ] {
        let _ = vfs.mkdir(dir);
    }

    let settings_path = format!("{}/SDKSettings.json", RXNU_DARWIN_SDK_ROOT);
    vfs.insert_file_with_mode(&settings_path, DARWIN_S_IFREG | 0o644, SDK_SETTINGS_JSON.as_bytes().to_vec())?;

    for &(rel_hdr, body) in SDK_C_HEADERS {
        let full_path = format!("{}/{}", RXNU_DARWIN_SDK_INCLUDE_DIR, rel_hdr);
        vfs.insert_file_with_mode(&full_path, DARWIN_S_IFREG | 0o644, body.as_bytes().to_vec())?;
    }

    let tbd_bytes = generate_libsystem_tbd_v4().into_bytes();
    let tbd_targets = ["libSystem.B.tbd", "libSystem.tbd", "libc.tbd"];
    for name in tbd_targets {
        let full_path = format!("{}/{}", RXNU_DARWIN_SDK_LIB_DIR, name);
        vfs.insert_file_with_mode(&full_path, DARWIN_S_IFREG | 0o644, tbd_bytes.clone())?;
    }

    let dylib_bytes = generate_libsystem_macho64_stub_dylib();
    let dylib_path = format!("{}/libSystem.B.dylib", RXNU_DARWIN_SDK_LIB_DIR);
    vfs.insert_file_with_mode(&dylib_path, DARWIN_S_IFREG | 0o755, dylib_bytes)?;

    let _ = vfs.insert_symlink(&format!("{}/libSystem.dylib", RXNU_DARWIN_SDK_LIB_DIR), "libSystem.B.dylib");
    let _ = vfs.insert_symlink(&format!("{}/libc.dylib", RXNU_DARWIN_SDK_LIB_DIR), "libSystem.B.dylib");

    Ok(DarwinSdkInstallSummary {
        headers_installed: SDK_C_HEADERS.len(),
        tbd_stubs_installed: tbd_targets.len(),
        dylib_exported_symbols: SDK_LIBSYSTEM_EXPORTS.len(),
    })
}

#[derive(Clone)]
struct SharedRegularFileMmap {
    _pid: u32,
    base_va: u64,
    map_len: usize,
    file_off: u64,
    path: String,
    buf: Arc<crate::vfs::dir_link_nlink::SyncedFileBuf>,
    cache_id: Arc<core::sync::atomic::AtomicU64>,
    mode: u16,
}

const SHARED_MMAP_SHARDS: usize = 16;

#[inline]
const fn pid_shard_index(pid: u32) -> usize {
    let p = pid as usize;
    (p ^ (p >> 4)) & (SHARED_MMAP_SHARDS - 1)
}

#[inline]
const fn shm_shard_index(key: usize) -> usize {
    ((key >> 4) ^ (key >> 12) ^ (key >> 20)) & (SHARED_MMAP_SHARDS - 1)
}

#[repr(align(64))]
struct SharedFileMmapShard(IrqRwLock<BTreeMap<u32, Vec<SharedRegularFileMmap>>>);

impl SharedFileMmapShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

static SHARED_FILE_MMAP_SHARDS: [SharedFileMmapShard; SHARED_MMAP_SHARDS] =
    [const { SharedFileMmapShard::new() }; SHARED_MMAP_SHARDS];
static SHARED_FILE_MMAP_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[allow(clippy::too_many_arguments)]
pub fn register_shared_file_mmap(
    pid: u32,
    base_va: u64,
    map_len: usize,
    file_off: u64,
    path: String,
    buf: Arc<crate::vfs::dir_link_nlink::SyncedFileBuf>,
    cache_id: Arc<core::sync::atomic::AtomicU64>,
    mode: u16,
) {
    if pid == 0 || map_len == 0 {
        return;
    }
    let aligned_len = (map_len.saturating_add(0xFFF)) & !0xFFF;
    let shard = &SHARED_FILE_MMAP_SHARDS[pid_shard_index(pid)];
    let mut g = shard.0.write();
    g.entry(pid).or_default().push(SharedRegularFileMmap {
        _pid: pid,
        base_va,
        map_len: aligned_len,
        file_off,
        path,
        buf,
        cache_id,
        mode,
    });
    SHARED_FILE_MMAP_COUNT.fetch_add(1, Ordering::AcqRel);
}

const SHARED_MMAP_CHUNK_BYTES: usize = 65_536;

fn flush_single_shared_region(
    proc: &BsdProcess,
    reg: &SharedRegularFileMmap,
    q_start: u64,
    q_end: u64,
) {
    let r_start = reg.base_va;
    let r_end = reg.base_va.saturating_add(reg.map_len as u64);
    let ov_start = r_start.max(q_start);
    let ov_end = r_end.min(q_end);
    if ov_end <= ov_start {
        return;
    }
    let cur_file_len = reg.buf.read().len() as u64;
    let rel_off = ov_start - r_start;
    let dst_file_off = reg.file_off.saturating_add(rel_off);
    if dst_file_off >= cur_file_len {
        return;
    }
    let copy_bytes = (ov_end - ov_start).min(cur_file_len - dst_file_off) as usize;
    if copy_bytes == 0 {
        return;
    }
    let mut changed = false;
    let mut done = 0usize;
    while done < copy_bytes {
        let take = (copy_bytes - done).min(SHARED_MMAP_CHUNK_BYTES);
        let Ok(vm_chunk) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(ov_start + (done as u64), take)
        else {
            break;
        };
        {
            let mut fg = reg.buf.write();
            let d_start = (dst_file_off as usize).saturating_add(done);
            let d_end = d_start.saturating_add(vm_chunk.len()).min(fg.len());
            if d_end > d_start && fg[d_start..d_end] != vm_chunk[..(d_end - d_start)] {
                fg[d_start..d_end].copy_from_slice(&vm_chunk[..(d_end - d_start)]);
                changed = true;
            }
        }
        done += take;
    }
    if changed {
        proc.vfs
            .commit_shared_mmap_writeback(&reg.path, reg.mode, &reg.cache_id, &reg.buf);
    }
}

pub fn flush_shared_file_mmaps_range(proc: &BsdProcess, range_opt: Option<(u64, usize)>) {
    if SHARED_FILE_MMAP_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let (q_start, q_end) = match range_opt {
        Some((addr, len)) if len > 0 => {
            let s = addr & !0xFFFu64;
            let e = (addr.saturating_add(len as u64).saturating_add(0xFFF)) & !0xFFFu64;
            (s, e)
        }
        _ => (0, u64::MAX),
    };
    let shard = &SHARED_FILE_MMAP_SHARDS[pid_shard_index(proc.pid)];
    let regs: Vec<SharedRegularFileMmap> = {
        let g = shard.0.read();
        let Some(entries) = g.get(&proc.pid) else {
            return;
        };
        let matched: Vec<SharedRegularFileMmap> = entries
            .iter()
            .filter(|r| {
                q_end > r.base_va && q_start < r.base_va.saturating_add(r.map_len as u64)
            })
            .cloned()
            .collect();
        if matched.is_empty() {
            return;
        }
        matched
    };
    for r in &regs {
        flush_single_shared_region(proc, r, q_start, q_end);
    }
}

pub fn unmap_and_flush_shared_file_mmaps(proc: &BsdProcess, unmap_start: u64, unmap_len: usize) {
    if unmap_len == 0 || SHARED_FILE_MMAP_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let u_start = unmap_start & !0xFFFu64;
    let u_end = (unmap_start.saturating_add(unmap_len as u64).saturating_add(0xFFF)) & !0xFFFu64;
    let shard = &SHARED_FILE_MMAP_SHARDS[pid_shard_index(proc.pid)];
    // Fast-path shared-read check: skip flushing and write-lock acquisition when no
    // shared-file mmap belonging to `proc.pid` overlaps `[u_start, u_end)`.
    let matching: Vec<SharedRegularFileMmap> = {
        let g = shard.0.read();
        let Some(entries) = g.get(&proc.pid) else {
            return;
        };
        let matched: Vec<SharedRegularFileMmap> = entries
            .iter()
            .filter(|r| {
                u_end > r.base_va && u_start < r.base_va.saturating_add(r.map_len as u64)
            })
            .cloned()
            .collect();
        if matched.is_empty() {
            return;
        }
        matched
    };
    for r in &matching {
        flush_single_shared_region(proc, r, u_start, u_end);
    }

    let mut g = shard.0.write();
    let Some(entries) = g.get_mut(&proc.pid) else {
        return;
    };
    let old_len = entries.len();
    let old = core::mem::take(entries);
    for r in old {
        let r_start = r.base_va;
        let r_end = r.base_va.saturating_add(r.map_len as u64);
        if u_end <= r_start || u_start >= r_end {
            entries.push(r);
            continue;
        }
        if r_start < u_start {
            let mut left = r.clone();
            left.map_len = (u_start - r_start) as usize;
            entries.push(left);
        }
        if u_end < r_end {
            let delta = u_end - r_start;
            let mut right = r;
            right.base_va = u_end;
            right.map_len = (r_end - u_end) as usize;
            right.file_off = right.file_off.saturating_add(delta);
            entries.push(right);
        }
    }
    let new_len = entries.len();
    if new_len == 0 {
        g.remove(&proc.pid);
    }
    if new_len > old_len {
        SHARED_FILE_MMAP_COUNT.fetch_add(new_len - old_len, Ordering::AcqRel);
    } else if old_len > new_len {
        SHARED_FILE_MMAP_COUNT.fetch_sub(old_len - new_len, Ordering::AcqRel);
    }
}

pub fn drop_shared_file_mmaps_for_pid(pid: u32) {
    if pid != 0 && SHARED_FILE_MMAP_COUNT.load(Ordering::Acquire) > 0 {
        let shard = &SHARED_FILE_MMAP_SHARDS[pid_shard_index(pid)];
        let mut g = shard.0.write();
        if let Some(removed) = g.remove(&pid) {
            SHARED_FILE_MMAP_COUNT.fetch_sub(removed.len(), Ordering::AcqRel);
        }
    }
}

struct SharedRegularFileShmEntry {
    weak_buf: Weak<crate::vfs::dir_link_nlink::SyncedFileBuf>,
    shm: Arc<PosixShmObject>,
}

#[repr(align(64))]
struct SharedRegularFileShmShard(IrqRwLock<BTreeMap<usize, SharedRegularFileShmEntry>>);

impl SharedRegularFileShmShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

static SHARED_REGULAR_FILE_SHM_SHARDS: [SharedRegularFileShmShard; SHARED_MMAP_SHARDS] =
    [const { SharedRegularFileShmShard::new() }; SHARED_MMAP_SHARDS];

/// Looks up an active zero-copy `PosixShmObject` backing a `RegularFile` `buf`, verifying
/// `Weak::ptr_eq` to prevent ABA reuse after an unlinked file's `Arc` is dropped.
pub fn lookup_shared_regular_file_shm(
    buf: &Arc<crate::vfs::dir_link_nlink::SyncedFileBuf>,
) -> Option<Arc<PosixShmObject>> {
    let key = Arc::as_ptr(buf) as usize;
    let probe = Arc::downgrade(buf);
    let shard = &SHARED_REGULAR_FILE_SHM_SHARDS[shm_shard_index(key)];
    let g = shard.0.read();
    let entry = g.get(&key)?;
    if entry.weak_buf.strong_count() > 0 && Weak::ptr_eq(&entry.weak_buf, &probe) {
        Some(Arc::clone(&entry.shm))
    } else {
        None
    }
}

/// Returns or lazily initializes a shared `PosixShmObject` for a writable `MAP_SHARED`
/// `RegularFile` so multiple `MAP_SHARED` mappings (within the same task via `MAP_FIXED` or
/// across tasks such as `iconservicesagent` -> `Finder`/`System Settings`) share identical
/// physical frames. Never holds any `IrqSpinLock` while allocating physical frames.
pub fn get_or_create_shared_regular_file_shm(
    path: &str,
    buf: &Arc<crate::vfs::dir_link_nlink::SyncedFileBuf>,
    mode: u16,
    min_bytes: usize,
    use_hw: bool,
) -> BsdResult<Arc<PosixShmObject>> {
    if min_bytes > MAX_POSIX_SHM_BYTES {
        return Err(Errno::Efbig);
    }
    let key = Arc::as_ptr(buf) as usize;
    let probe = Arc::downgrade(buf);
    let shard = &SHARED_REGULAR_FILE_SHM_SHARDS[shm_shard_index(key)];
    let existing = {
        let g = shard.0.read();
        g.get(&key)
            .filter(|e| e.weak_buf.strong_count() > 0 && Weak::ptr_eq(&e.weak_buf, &probe))
            .map(|e| Arc::clone(&e.shm))
    };
    if let Some(shm) = existing {
        let cur_shm_sz = shm.size_bytes() as usize;
        let buf_len = buf.read().len();
        if buf_len > cur_shm_sz && buf_len <= MAX_POSIX_SHM_BYTES {
            let mut off = cur_shm_sz;
            let mut chunk = vec![0u8; SHARED_MMAP_CHUNK_BYTES];
            while off < buf_len {
                let take = {
                    let fg = buf.read();
                    if off >= fg.len() {
                        0
                    } else {
                        let n = (fg.len() - off).min(SHARED_MMAP_CHUNK_BYTES);
                        chunk[..n].copy_from_slice(&fg[off..off + n]);
                        n
                    }
                };
                if take == 0 {
                    break;
                }
                let _ = shm.write_bytes_at(off, &chunk[..take], use_hw);
                off += take;
            }
        }
        return Ok(shm);
    }

    let buf_len = buf.read().len();
    if buf_len > MAX_POSIX_SHM_BYTES {
        return Err(Errno::Efbig);
    }
    let cand = PosixShmObject::new(String::from(path), mode);
    let init_sz = buf_len.max(min_bytes);
    if init_sz > 0 {
        cand.resize(init_sz, use_hw)?;
        if buf_len > 0 {
            let mut off = 0usize;
            let mut chunk = vec![0u8; SHARED_MMAP_CHUNK_BYTES];
            while off < buf_len {
                let take = {
                    let fg = buf.read();
                    if off >= fg.len() {
                        0
                    } else {
                        let n = (fg.len() - off).min(SHARED_MMAP_CHUNK_BYTES);
                        chunk[..n].copy_from_slice(&fg[off..off + n]);
                        n
                    }
                };
                if take == 0 {
                    break;
                }
                cand.write_bytes_at(off, &chunk[..take], use_hw)?;
                off += take;
            }
        }
    }

    let winner = {
        let mut g = shard.0.write();
        g.retain(|_, v| v.weak_buf.strong_count() > 0);
        if let Some(e) = g.get(&key) {
            if e.weak_buf.strong_count() > 0 && Weak::ptr_eq(&e.weak_buf, &probe) {
                Some(Arc::clone(&e.shm))
            } else {
                g.insert(
                    key,
                    SharedRegularFileShmEntry {
                        weak_buf: probe,
                        shm: Arc::clone(&cand),
                    },
                );
                None
            }
        } else {
            g.insert(
                key,
                SharedRegularFileShmEntry {
                    weak_buf: probe,
                    shm: Arc::clone(&cand),
                },
            );
            None
        }
    };
    if let Some(w) = winner {
        drop(cand);
        Ok(w)
    } else {
        Ok(cand)
    }
}

/// Syncs bytes from an active `SharedRegularFileShm` back into `buf` (up to `buf.len()`) so
/// `MAP_PRIVATE` mappings observe the latest `MAP_SHARED` writes.
pub fn sync_shared_regular_file_shm_to_buf(
    buf: &Arc<crate::vfs::dir_link_nlink::SyncedFileBuf>,
    cache_id: &AtomicU64,
    use_hw: bool,
) {
    let Some(shm) = lookup_shared_regular_file_shm(buf) else {
        return;
    };
    let logical_len = buf.read().len();
    let copy_len = logical_len.min(shm.size_bytes() as usize);
    if copy_len == 0 {
        return;
    }
    let mut tmp = vec![0u8; copy_len.min(SHARED_MMAP_CHUNK_BYTES)];
    let mut changed = false;
    let mut off = 0usize;
    while off < copy_len {
        let want = (copy_len - off).min(SHARED_MMAP_CHUNK_BYTES);
        let Ok(n) = shm.read_bytes_at(off, &mut tmp[..want], use_hw) else {
            break;
        };
        if n == 0 {
            break;
        }
        {
            let mut fg = buf.write();
            let d_end = off.saturating_add(n).min(fg.len());
            if d_end > off && fg[off..d_end] != tmp[..(d_end - off)] {
                fg[off..d_end].copy_from_slice(&tmp[..(d_end - off)]);
                changed = true;
            }
        }
        off += n;
    }
    if changed {
        let prev = cache_id.swap(rxnu_mach::vm::alloc_file_page_cache_id(), Ordering::AcqRel);
        rxnu_mach::vm::invalidate_global_page_cache_file(prev);
    }
}
