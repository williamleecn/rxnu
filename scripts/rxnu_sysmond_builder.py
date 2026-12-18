#!/usr/bin/env python3
"""
`rxnu_sysmond_builder.py` (v2) — On-the-fly Cross-Compiler (`clang` + `lld -flavor darwin`)
for RXNU's Clean-Room `x86_64-apple-darwin24.2` `/usr/libexec/sysmond` Daemon.

Powers both unmodified Apple CLI process tools (`/usr/bin/pgrep`, `/usr/bin/pkill`) and
macOS RecoveryOS `Activity Monitor.app` (`v10.14` + `libsysmon.dylib` `sysmond-133`) over
Mach XPC service `com.apple.sysmond`:
  1. `Type 1` (`SYSMON_REQ_PROCESS`, 10-byte `Header`, bits `0..79`):
     - Force-enables `pid` (`4`), `pti_total_user` (`23`), and `pti_total_system` (`24`)
       whenever `CPUUsage` (`51`) or `PowerScore` (`52`) is requested (plus `60` when `52`
       is requested) so `libsysmon.dylib` synthesizes live client-side `Δcpu / ΔTimestamp`.
     - Queries `proc_listpids(PROC_ALL_PIDS)`, `proc_pidinfo(PROC_PIDTBSDINFO = 3)`,
       `proc_pidinfo(PROC_PIDTASKINFO = 4)`, `proc_pidinfo(PROC_PIDPATHINFO = 11)`, and
       `sysctl([CTL_KERN, KERN_PROCARGS2, pid])`.
     - Emits exact XPC value types expected by `Activity Monitor.app` and `pgrep`/`pkill`
       (`xpc_double` for `51, 52, 62`; `xpc_bool` for `56`; `xpc_array` of `xpc_string`
       for `44`; `xpc_string` for `12, 13, 43`; `xpc_date` for `20`; `xpc_uint64` for all
       integer metrics) while preserving `xpc_array_get_count(row) == popcount(Header)`.
  2. `Type 2` (`SYSMON_REQ_SYSTEM`, 5-byte `Header`, bits `0..39`, 1 row):
     - Queries `sysctlbyname("hw.memsize")`, `sysctlbyname("hw.ncpu")`, and
       `host_statistics64(mach_host_self(), HOST_VM_INFO64 = 4)`.
     - Enforces `attr[34] (internal + external) >= attr[14] (external)` and
       `attr[38] (active + wire + compressor + purgeable) >= attr[33] (purgeable)` so
       `Activity Monitor.app` system memory gauges never underflow.
  3. `Type 3` (`SYSMON_REQ_COALITION`, 2-byte `Header`, bits `0..15`):
     - Returns valid header and empty `Table` array.
"""

import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Tuple

sys.dont_write_bytecode = True

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from rxnu_sysmond_payload import (  # noqa: E402
    SYSMOND_C_HEADER_AND_PROC,
    SYSMOND_LIBSYSTEM_TBD,
    _TBD_HEADER,
)

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000
CS_HASHTYPE_SHA256 = 2

_SYSMOND_C_SYSTEM_AND_MAIN = r"""
static void count_live_procs_and_threads(uint64_t *out_procs, uint64_t *out_threads) {
    uint64_t nprocs = 0, nthreads = 0;
    int est = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    int cap = (((est > 0) ? (est + 128) : 4096) + 3) & ~3;
    int32_t *pids = (int32_t *)malloc((size_t)cap);
    if (pids) {
        int got = proc_listpids(PROC_ALL_PIDS, 0, pids, cap);
        int cnt = (got > 0) ? (got / 4) : 0;
        struct darwin_proc_taskinfo ti;
        for (int i = 0; i < cnt; i++) {
            int pid = pids[i];
            if (pid <= 0) continue;
            nprocs++;
            memset(&ti, 0, sizeof(ti));
            if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, (int)sizeof(ti)) >= (int)sizeof(ti) && ti.pti_threadnum > 0) {
                nthreads += (uint64_t)ti.pti_threadnum;
            } else {
                nthreads += 1ULL;
            }
        }
        free(pids);
    }
    if (nprocs == 0) nprocs = 1ULL;
    if (nthreads < nprocs) nthreads = nprocs;
    *out_procs = nprocs;
    *out_threads = nthreads;
}

static xpc_object_t build_system_table(const uint8_t hdr_bits[5]) {
    xpc_object_t table = xpc_array_create(NULL, 0);
    xpc_object_t row = xpc_array_create(NULL, 0);

    uint64_t memsize = 0;
    size_t memsize_len = sizeof(memsize);
    if (sysctlbyname("hw.memsize", &memsize, &memsize_len, NULL, 0) != 0 || memsize < (256ULL << 20)) {
        int mib_mem[2] = { CTL_HW, HW_MEMSIZE };
        memsize_len = sizeof(memsize);
        if (sysctl(mib_mem, 2, &memsize, &memsize_len, NULL, 0) != 0 || memsize < (256ULL << 20)) {
            memsize = 2147483648ULL;
        }
    }

    uint32_t ncpu = 0;
    size_t ncpu_len = sizeof(ncpu);
    if (sysctlbyname("hw.ncpu", &ncpu, &ncpu_len, NULL, 0) != 0 || ncpu == 0) {
        int mib_cpu[2] = { CTL_HW, HW_NCPU };
        ncpu_len = sizeof(ncpu);
        if (sysctl(mib_cpu, 2, &ncpu, &ncpu_len, NULL, 0) != 0 || ncpu == 0) {
            ncpu = 1U;
        }
    }

    uint64_t total_pages = memsize >> 12;
    if (total_pages < 65536ULL) total_pages = 524288ULL;

    struct darwin_vm_statistics64 vm64;
    memset(&vm64, 0, sizeof(vm64));
    uint32_t vm_cnt = HOST_VM_INFO64_COUNT;
    int kr = host_statistics64(mach_host_self(), HOST_VM_INFO64, &vm64, &vm_cnt);

    uint64_t free_pages, active_pages, inactive_pages, wire_pages;
    uint64_t purgeable_pages, speculative_pages, compressor_pages, external_pages, internal_pages;

    if (kr == 0 && vm_cnt >= 36U) {
        free_pages = (uint64_t)vm64.free_count;
        active_pages = (uint64_t)vm64.active_count;
        inactive_pages = (uint64_t)vm64.inactive_count;
        wire_pages = (uint64_t)vm64.wire_count;
        purgeable_pages = (uint64_t)vm64.purgeable_count;
        speculative_pages = (uint64_t)vm64.speculative_count;
        compressor_pages = (uint64_t)vm64.compressor_page_count;
        external_pages = (uint64_t)vm64.external_page_count;
        internal_pages = (uint64_t)vm64.internal_page_count;
    } else {
        wire_pages = 12288ULL;
        external_pages = 2048ULL;
        internal_pages = 8192ULL;
        active_pages = 10240ULL;
        inactive_pages = 2048ULL;
        purgeable_pages = 512ULL;
        speculative_pages = 256ULL;
        compressor_pages = 0ULL;
        free_pages = (total_pages > 25088ULL) ? (total_pages - 25088ULL) : 4096ULL;
    }

    uint64_t attr34_app_plus_ext = internal_pages + external_pages;
    if (attr34_app_plus_ext < external_pages) attr34_app_plus_ext = external_pages;

    uint64_t used_core_pages = active_pages + wire_pages + compressor_pages;
    if (used_core_pages > total_pages) used_core_pages = total_pages;
    uint64_t attr38_used_plus_purge = used_core_pages + purgeable_pages;
    if (attr38_used_plus_purge < purgeable_pages) attr38_used_plus_purge = purgeable_pages;

    uint64_t total_procs = 1ULL, total_threads = 1ULL;
    if (bitarray_test(hdr_bits, 5, 23) || bitarray_test(hdr_bits, 5, 24)) {
        count_live_procs_and_threads(&total_procs, &total_threads);
    }

    for (unsigned int bit = 0; bit < 40U; bit++) {
        if (!bitarray_test(hdr_bits, 5, bit)) continue;
        uint64_t v = 0ULL;
        switch (bit) {
            case 1:  v = 0ULL; break;
            case 2:  v = (uint64_t)ncpu; break;
            case 3:  v = free_pages; break;
            case 4:  v = wire_pages; break;
            case 5:  v = active_pages; break;
            case 6:  v = inactive_pages; break;
            case 7:  v = vm64.faults; break;
            case 8:  v = vm64.cow_faults; break;
            case 9:  v = vm64.zero_fill_count; break;
            case 10: v = vm64.reactivations; break;
            case 11: v = vm64.pageins; break;
            case 12: v = vm64.pageouts; break;
            case 13: v = speculative_pages; break;
            case 14: v = external_pages; break;
            case 18: v = vm64.decompressions; break;
            case 19: v = vm64.compressions; break;
            case 20: v = compressor_pages; break;
            case 21: v = vm64.swapins; break;
            case 22: v = vm64.swapouts; break;
            case 23: v = total_procs; break;
            case 24: v = total_threads; break;
            case 33: v = purgeable_pages; break;
            case 34: v = attr34_app_plus_ext; break;
            case 36: v = total_pages; break;
            case 38: v = attr38_used_plus_purge; break;
            default: v = 0ULL; break;
        }
        xpc_object_t xv = xpc_uint64_create(v);
        if (xv) {
            xpc_array_append_value(row, xv);
            xpc_release(xv);
        }
    }

    xpc_array_append_value(table, row);
    xpc_release(row);
    return table;
}

static void handle_sysmond_request(xpc_connection_t peer, xpc_object_t msg) {
    uint64_t req_type = xpc_dictionary_get_uint64(msg, "Type");
    if (req_type == 0) req_type = 1;

    size_t hdr_len = (req_type == 2) ? 5U : ((req_type == 3) ? 2U : 10U);
    uint8_t hdr_bits[10];
    memset(hdr_bits, 0, sizeof(hdr_bits));

    size_t attr_len = 0;
    const void *attr_ptr = xpc_dictionary_get_data(msg, "Attributes", &attr_len);
    int has_attrs = (attr_ptr != NULL && attr_len > 0);
    if (has_attrs) {
        memcpy(hdr_bits, attr_ptr, (attr_len < hdr_len) ? attr_len : hdr_len);
    }

    if (req_type == 1) {
        if (!has_attrs) {
            static const uint8_t k_default_proc_bits[] = {
                1, 2, 4, 5, 6, 12, 13, 15, 21, 22, 23, 24, 36, 44, 50, 51, 53, 55, 66
            };
            for (size_t i = 0; i < sizeof(k_default_proc_bits); i++) {
                bitarray_set(hdr_bits, 10, k_default_proc_bits[i]);
            }
        }
        if (!has_attrs || bitarray_test(hdr_bits, 10, 51) || bitarray_test(hdr_bits, 10, 52)) {
            bitarray_set(hdr_bits, 10, 4);
            bitarray_set(hdr_bits, 10, 23);
            bitarray_set(hdr_bits, 10, 24);
            if (bitarray_test(hdr_bits, 10, 52)) {
                bitarray_set(hdr_bits, 10, 60);
            }
        }
    } else if (req_type == 2 && !has_attrs) {
        static const uint8_t k_default_sys_bits[] = {
            1, 4, 14, 20, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 36, 38
        };
        for (size_t i = 0; i < sizeof(k_default_sys_bits); i++) {
            bitarray_set(hdr_bits, 5, k_default_sys_bits[i]);
        }
    }

    xpc_object_t rep = xpc_dictionary_create_reply(msg);
    if (!rep) rep = xpc_dictionary_create(NULL, NULL, 0);
    if (!rep) return;

    xpc_object_t ts = xpc_date_create_from_current();
    if (ts) { xpc_dictionary_set_value(rep, "Timestamp", ts); xpc_release(ts); }

    xpc_object_t hdr = xpc_data_create(hdr_bits, hdr_len);
    if (hdr) { xpc_dictionary_set_value(rep, "Header", hdr); xpc_release(hdr); }

    xpc_object_t table = (req_type == 1)
        ? build_process_table(hdr_bits)
        : ((req_type == 2) ? build_system_table(hdr_bits) : xpc_array_create(NULL, 0));
    if (table) { xpc_dictionary_set_value(rep, "Table", table); xpc_release(table); }

    xpc_connection_send_message(peer, rep);
    xpc_release(rep);
}

int main(void) {
    dispatch_queue_t q = dispatch_queue_create("com.apple.sysmond.serial", NULL);
    xpc_connection_t sysmon_listener = xpc_connection_create_mach_service(
        "com.apple.sysmond", q, XPC_CONNECTION_MACH_SERVICE_LISTENER
    );
    if (sysmon_listener) {
        xpc_connection_set_event_handler(sysmon_listener, ^(xpc_object_t ev) {
            if (xpc_get_type(ev) == XPC_TYPE_CONNECTION) {
                xpc_connection_t peer = (xpc_connection_t)ev;
                xpc_connection_set_target_queue(peer, q);
                xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
                    if (xpc_get_type(msg) == XPC_TYPE_DICTIONARY) {
                        handle_sysmond_request(peer, msg);
                    }
                });
                xpc_connection_resume(peer);
            }
        });
        xpc_connection_resume(sysmon_listener);
    }

    xpc_connection_t ip_listener = xpc_connection_create_mach_service(
        "com.apple.InstallerProgress", q, XPC_CONNECTION_MACH_SERVICE_LISTENER
    );
    if (ip_listener) {
        xpc_connection_set_event_handler(ip_listener, ^(xpc_object_t ev) {
            if (xpc_get_type(ev) == XPC_TYPE_CONNECTION) {
                xpc_connection_t peer = (xpc_connection_t)ev;
                unsigned int slot = g_installer_ring_pos++ & 63U;
                if (g_installer_peers[slot]) {
                    xpc_release(g_installer_peers[slot]);
                }
                g_installer_peers[slot] = (xpc_connection_t)xpc_retain(peer);
                xpc_connection_set_target_queue(peer, q);
                xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
                    (void)msg;
                });
                xpc_connection_resume(peer);
            }
        });
        xpc_connection_resume(ip_listener);
    }
    dispatch_main();
}
"""

SYSMOND_C_SOURCE = SYSMOND_C_HEADER_AND_PROC + _SYSMOND_C_SYSTEM_AND_MAIN


def resolve_host_darwin_cross_toolchain() -> Tuple[str, List[str]]:
    """Resolves host `clang` and Mach-O `ld64.lld` / `lld -flavor darwin` linker."""
    clang_bin = next(
        (shutil.which(c) for c in ("clang", "clang-18", "clang-17", "clang-16", "clang-15", "clang-14") if shutil.which(c)),
        None,
    )
    if not clang_bin:
        raise RuntimeError("Host `clang` is required to cross-compile x86_64-apple-darwin24.2 sysmond")

    ld_cmd: Optional[List[str]] = None
    for cand in ("ld64.lld", "ld64.lld-18", "ld64.lld-17", "ld64.lld-16", "ld64.lld-15", "ld64.lld-14", "/usr/lib/llvm-14/bin/ld64.lld"):
        resolved = cand if Path(cand).is_file() else shutil.which(cand)
        if resolved:
            ld_cmd = [resolved]
            break

    if ld_cmd is None:
        for flavor_cand in (
            shutil.which("lld"),
            shutil.which("lld-14"),
            shutil.which("rust-lld"),
            "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld",
        ):
            if flavor_cand and Path(flavor_cand).is_file():
                ld_cmd = [flavor_cand, "-flavor", "darwin"]
                break

    if ld_cmd is None and sys.platform == "darwin" and shutil.which("ld"):
        ld_cmd = [shutil.which("ld")]  # type: ignore[list-item]

    if ld_cmd is None:
        raise RuntimeError("Host `ld64.lld` / `lld` is required to link x86_64-apple-darwin24.2 sysmond")
    return clang_bin, ld_cmd


def inspect_and_verify_sysmond_macho(raw: bytes) -> Dict[str, object]:
    """Validates `MH_EXECUTE` (`x86_64`), `LC_LOAD_DYLIB`, `LC_SYMTAB`, `LC_MAIN`, and SHA-256 `CS_CodeDirectory`."""
    if len(raw) < 32:
        raise RuntimeError("sysmond Mach-O binary truncated")
    magic, cputype, _cpusub, filetype, ncmds, _sizeofcmds, _flags, _reserved = struct.unpack_from("<IIIIIIII", raw, 0)
    if magic != 0xFEEDFACF or cputype != 0x01000007 or filetype != 2:
        raise RuntimeError(f"Unexpected sysmond Mach-O header: magic=0x{magic:x} cpu=0x{cputype:x} type={filetype}")

    pos = 32
    load_dylibs: List[str] = []
    imported_symbols: List[str] = []
    has_main = False
    cs_off = cs_sz = 0
    symtab_info: Optional[Tuple[int, int, int, int]] = None

    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", raw, pos)
        if cmd in (0xC, 0x18, 0x80000018, 0x1F, 0x80000023):
            str_off = struct.unpack_from("<I", raw, pos + 8)[0]
            load_dylibs.append(raw[pos + str_off : pos + csz].split(bytes([0]), 1)[0].decode("utf-8", errors="replace"))
        elif cmd == 0x2:
            symtab_info = struct.unpack_from("<IIII", raw, pos + 8)
        elif cmd == 0x80000028:
            has_main = True
        elif cmd == 0x1D:
            cs_off, cs_sz = struct.unpack_from("<II", raw, pos + 8)
        pos += csz

    if not has_main:
        raise RuntimeError("sysmond Mach-O missing LC_MAIN")
    if load_dylibs != ["/usr/lib/libSystem.B.dylib"]:
        raise RuntimeError(f"Unexpected sysmond LC_LOAD_DYLIB list: {load_dylibs}")
    if cs_off == 0 or cs_sz < 12:
        raise RuntimeError("sysmond Mach-O missing LC_CODE_SIGNATURE")

    if symtab_info is not None:
        symoff, nsyms, stroff, strsize = symtab_info
        strtab = raw[stroff : stroff + strsize]
        for idx in range(nsyms):
            n_strx, n_type, _n_sect, _n_desc, _n_val = struct.unpack_from("<IBBHQ", raw, symoff + idx * 16)
            if (n_type & 0x0E) == 0x0 and (n_type & 0x01) != 0 and n_strx < len(strtab):
                sname = strtab[n_strx:].split(bytes([0]), 1)[0].decode("utf-8", errors="replace")
                if sname:
                    imported_symbols.append(sname)

    sb = raw[cs_off : cs_off + cs_sz]
    sb_magic, _sb_len, sb_cnt = struct.unpack_from(">III", sb, 0)
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise RuntimeError(f"Invalid CS_SuperBlob magic 0x{sb_magic:x}")

    verified_pages = 0
    ident = ""
    for i in range(sb_cnt):
        stype, soff = struct.unpack_from(">II", sb, 12 + i * 8)
        if stype != CSSLOT_CODEDIRECTORY and not (
            CSSLOT_ALTERNATE_CODEDIRECTORIES <= stype < CSSLOT_ALTERNATE_CODEDIRECTORIES + 8
        ):
            continue
        cd_magic, cd_len = struct.unpack_from(">II", sb, soff)
        if cd_magic != CSMAGIC_CODEDIRECTORY:
            continue
        cd = sb[soff : soff + cd_len]
        hash_off, ident_off, _nspec, n_code, code_limit = struct.unpack_from(">IIIII", cd, 16)
        hash_sz, hash_tp, _pad1, page_shift = struct.unpack_from(">BBBB", cd, 36)
        ident = cd[ident_off:].split(bytes([0]), 1)[0].decode("utf-8", errors="replace")
        if hash_tp != CS_HASHTYPE_SHA256 or hash_sz != 32:
            continue
        page_sz = 1 << page_shift
        for slot in range(n_code):
            p_start = slot * page_sz
            p_end = min(p_start + page_sz, code_limit)
            expected = cd[hash_off + slot * 32 : hash_off + (slot + 1) * 32]
            if hashlib.sha256(raw[p_start:p_end]).digest() != expected:
                raise RuntimeError(f"sysmond CS_CodeDirectory SHA-256 mismatch on page {slot}")
            verified_pages += 1

    if verified_pages == 0:
        raise RuntimeError("sysmond CS_CodeDirectory contained 0 verified SHA-256 pages")

    return {
        "size": len(raw),
        "ncmds": ncmds,
        "ident": ident,
        "load_dylibs": load_dylibs,
        "imported_symbols": sorted(imported_symbols),
        "verified_pages": verified_pages,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def build_sysmond_macho() -> bytes:
    """Compiles `/usr/libexec/sysmond` (`x86_64-apple-darwin24.2`) in a temporary directory and returns raw Mach-O bytes."""
    clang_bin, ld_cmd = resolve_host_darwin_cross_toolchain()

    with tempfile.TemporaryDirectory(prefix="rxnu_sysmond_") as td:
        td_p = Path(td)
        c_file = td_p / "sysmond.c"
        o_file = td_p / "sysmond.o"
        out_bin = td_p / "sysmond"
        sdk_lib = td_p / "usr" / "lib"
        sdk_lib.mkdir(parents=True, exist_ok=True)

        c_file.write_text(SYSMOND_C_SOURCE, encoding="utf-8")
        (sdk_lib / "libSystem.tbd").write_text(SYSMOND_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libSystem.B.tbd").write_text(SYSMOND_LIBSYSTEM_TBD, encoding="utf-8")

        subprocess.run(
            [
                clang_bin, "--target=x86_64-apple-darwin24.2", "-mmacosx-version-min=15.0",
                "-O2", "-fPIE", "-fblocks", "-fno-stack-protector",
                "-Wall", "-Wextra", "-Werror", "-c", str(c_file), "-o", str(o_file),
            ],
            check=True,
        )
        subprocess.run(
            [
                *ld_cmd, "-arch", "x86_64", "-platform_version", "macos", "15.0.0", "15.2",
                "-execute", "-pie", "-adhoc_codesign", "-syslibroot", str(td_p),
                "-L", str(sdk_lib), "-lSystem", str(o_file), "-o", str(out_bin),
            ],
            check=True,
        )
        raw = out_bin.read_bytes()

    inspect_and_verify_sysmond_macho(raw)
    return raw


__all__ = [
    "CSMAGIC_EMBEDDED_SIGNATURE",
    "CSMAGIC_CODEDIRECTORY",
    "CSSLOT_CODEDIRECTORY",
    "CSSLOT_ALTERNATE_CODEDIRECTORIES",
    "CS_HASHTYPE_SHA256",
    "_TBD_HEADER",
    "SYSMOND_LIBSYSTEM_TBD",
    "SYSMOND_C_SOURCE",
    "resolve_host_darwin_cross_toolchain",
    "inspect_and_verify_sysmond_macho",
    "build_sysmond_macho",
]


if __name__ == "__main__":
    blob = build_sysmond_macho()
    meta = inspect_and_verify_sysmond_macho(blob)
    print(f"[rxnu_sysmond_builder] OK: {meta['size']} B, ident={meta['ident']}, sha256={meta['sha256'][:16]}")
