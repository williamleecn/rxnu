//! Thread-safe `AtomicU32` + `_mmap` Arena Free-List Heap Allocator (`_malloc`, `_calloc`, `_realloc`, `_free`).

use core::sync::atomic::{AtomicU32, Ordering};

use crate::{bsd_syscall6, SYS_MMAP};

const HEAP_BLOCK_MAGIC_USED: usize = 0xA110_CA7E_55AA_2401;
const HEAP_BLOCK_MAGIC_FREE: usize = 0xF8EE_B10C_AA55_2400;

#[repr(C, align(16))]
struct HeapBlockHdr {
    payload_size: usize,
    magic: usize,
    next: *mut HeapBlockHdr,
    arena_end: usize,
}

static HEAP_SPINLOCK: AtomicU32 = AtomicU32::new(0);
static mut HEAP_HEAD: *mut HeapBlockHdr = core::ptr::null_mut();

#[inline(always)]
fn heap_lock() {
    while HEAP_SPINLOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline(always)]
fn heap_unlock() {
    HEAP_SPINLOCK.store(0, Ordering::Release);
}

#[inline(always)]
const fn align16(n: usize) -> usize {
    (n + 15) & !15usize
}

unsafe fn coalesce_free_blocks() {
    let mut cur = HEAP_HEAD;
    while !cur.is_null() {
        let nxt = (*cur).next;
        if !nxt.is_null()
            && (*cur).magic == HEAP_BLOCK_MAGIC_FREE
            && (*nxt).magic == HEAP_BLOCK_MAGIC_FREE
            && (*cur).arena_end == (*nxt).arena_end
        {
            let expected_adj = (cur as usize)
                + core::mem::size_of::<HeapBlockHdr>()
                + (*cur).payload_size;
            if expected_adj == (nxt as usize) {
                (*cur).payload_size +=
                    core::mem::size_of::<HeapBlockHdr>() + (*nxt).payload_size;
                (*cur).next = (*nxt).next;
                continue;
            }
        }
        cur = nxt;
    }
}

#[inline(always)]
unsafe fn mmap_internal(len: usize) -> isize {
    match bsd_syscall6(SYS_MMAP, 0, len as u64, 0x03, 0x1002, (-1i32) as u64, 0) {
        Ok(va) => va as isize,
        Err(e) => -(e as isize),
    }
}

#[inline(always)]
unsafe fn malloc_internal(size: usize) -> *mut u8 {
    let want = align16(size.max(16));
    let hdr_sz = core::mem::size_of::<HeapBlockHdr>();

    heap_lock();
    let mut cur = HEAP_HEAD;
    let mut last: *mut HeapBlockHdr = core::ptr::null_mut();
    while !cur.is_null() {
        if (*cur).magic == HEAP_BLOCK_MAGIC_FREE && (*cur).payload_size >= want {
            let rem = (*cur).payload_size - want;
            if rem >= hdr_sz + 16 {
                let split_addr = (cur as usize) + hdr_sz + want;
                let split = split_addr as *mut HeapBlockHdr;
                (*split).payload_size = rem - hdr_sz;
                (*split).magic = HEAP_BLOCK_MAGIC_FREE;
                (*split).next = (*cur).next;
                (*split).arena_end = (*cur).arena_end;
                (*cur).payload_size = want;
                (*cur).next = split;
            }
            (*cur).magic = HEAP_BLOCK_MAGIC_USED;
            heap_unlock();
            return ((cur as usize) + hdr_sz) as *mut u8;
        }
        last = cur;
        cur = (*cur).next;
    }

    let slab_len = ((hdr_sz + want + 0xFFFF) & !0xFFFFusize).max(65536);
    let va = mmap_internal(slab_len);
    if va <= 0 {
        heap_unlock();
        return core::ptr::null_mut();
    }
    let block = (va as usize) as *mut HeapBlockHdr;
    (*block).payload_size = slab_len - hdr_sz;
    (*block).magic = HEAP_BLOCK_MAGIC_FREE;
    (*block).next = core::ptr::null_mut();
    (*block).arena_end = (va as usize) + slab_len;
    if last.is_null() {
        HEAP_HEAD = block;
    } else {
        (*last).next = block;
    }

    let rem = (*block).payload_size - want;
    if rem >= hdr_sz + 16 {
        let split = ((block as usize) + hdr_sz + want) as *mut HeapBlockHdr;
        (*split).payload_size = rem - hdr_sz;
        (*split).magic = HEAP_BLOCK_MAGIC_FREE;
        (*split).next = core::ptr::null_mut();
        (*split).arena_end = (*block).arena_end;
        (*block).payload_size = want;
        (*block).next = split;
    }
    (*block).magic = HEAP_BLOCK_MAGIC_USED;
    heap_unlock();
    ((block as usize) + hdr_sz) as *mut u8
}

#[inline(always)]
unsafe fn free_internal(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    let hdr_sz = core::mem::size_of::<HeapBlockHdr>();
    let hdr = ((ptr as usize) - hdr_sz) as *mut HeapBlockHdr;
    heap_lock();
    if (*hdr).magic == HEAP_BLOCK_MAGIC_USED {
        (*hdr).magic = HEAP_BLOCK_MAGIC_FREE;
        coalesce_free_blocks();
    }
    heap_unlock();
}

#[no_mangle]
pub unsafe extern "sysv64" fn _malloc(size: usize) -> *mut u8 {
    malloc_internal(size)
}

#[no_mangle]
pub unsafe extern "sysv64" fn _free(ptr: *mut u8) {
    free_internal(ptr);
}

#[no_mangle]
pub unsafe extern "sysv64" fn _calloc(count: usize, size: usize) -> *mut u8 {
    let Some(total) = count.checked_mul(size) else {
        return core::ptr::null_mut();
    };
    let p = malloc_internal(total.max(1));
    if !p.is_null() {
        let mut i = 0usize;
        while i < total {
            core::ptr::write_volatile(p.add(i), 0);
            i += 1;
        }
    }
    p
}

#[no_mangle]
pub unsafe extern "sysv64" fn _realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    if ptr.is_null() {
        return malloc_internal(new_size);
    }
    if new_size == 0 {
        free_internal(ptr);
        return core::ptr::null_mut();
    }
    let hdr_sz = core::mem::size_of::<HeapBlockHdr>();
    let hdr = ((ptr as usize) - hdr_sz) as *mut HeapBlockHdr;
    if (*hdr).magic != HEAP_BLOCK_MAGIC_USED {
        return core::ptr::null_mut();
    }
    let old_sz = (*hdr).payload_size;
    if old_sz >= new_size {
        return ptr;
    }
    let np = malloc_internal(new_size);
    if !np.is_null() {
        let mut i = 0usize;
        while i < old_sz {
            let b = core::ptr::read_volatile(ptr.add(i));
            core::ptr::write_volatile(np.add(i), b);
            i += 1;
        }
        free_internal(ptr);
    }
    np
}
