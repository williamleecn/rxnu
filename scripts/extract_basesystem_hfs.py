#!/usr/bin/env python3
"""
`extract_basesystem_hfs.py` — Pure-Python Streaming Apple UDIF (`koly` v4 `zlib` BLKX) to
Sparse UEFI GPT + HFS+ (`BaseSystem_15.2_hfsplus.img`) Disk Image Extractor for RXNU Stage M33..M35.

Decompresses all `BLKX` tables (Protective MBR, Primary GPT, 2.68 GiB HFS+ BaseSystem partition,
and Backup GPT) while seeking past `0x00000002` / `0x00000000` zero runs so unused disk blocks
remain OS-level sparse holes.
"""

import os
import plistlib
import struct
import sys
import zlib


def extract_udif_to_sparse_raw(dmg_path: str, out_img_path: str) -> None:
    with open(dmg_path, "rb") as f:
        f.seek(-512, os.SEEK_END)
        koly = f.read(512)
        if koly[0:4] != b"koly":
            raise RuntimeError(f"{dmg_path} is not a valid Apple UDIF DMG (missing 'koly' trailer)")

        data_fork_off = struct.unpack(">Q", koly[24:32])[0]
        xml_off, xml_len = struct.unpack(">QQ", koly[216:232])
        total_sectors = struct.unpack(">Q", koly[492:500])[0]

        f.seek(xml_off)
        plist = plistlib.loads(f.read(xml_len))
        blkx_list = plist.get("resource-fork", {}).get("blkx", [])
        if not blkx_list:
            raise RuntimeError("UDIF plist contains no 'blkx' partition run tables")

        total_bytes = total_sectors * 512
        written_bytes = 0
        zlib_chunks = 0

        with open(out_img_path, "wb") as out:
            out.truncate(total_bytes)
            for part in blkx_list:
                mish = part["Data"]
                if mish[0:4] != b"mish":
                    continue
                first_sec, _sec_cnt = struct.unpack(">QQ", mish[8:24])
                data_start = struct.unpack(">Q", mish[24:32])[0]
                runs_cnt = struct.unpack(">I", mish[200:204])[0]

                for r in range(runs_cnt):
                    roff = 204 + r * 40
                    rtype, _res, sec_num, sec_len, comp_off, comp_len = struct.unpack(
                        ">IIQQQQ", mish[roff : roff + 40]
                    )
                    if rtype == 0xFFFFFFFF:
                        break
                    if sec_len == 0 or rtype in (0x00000000, 0x00000002, 0x7FFFFFFE):
                        # Zero-fill or comment run: sparse hole already zeroed by truncate()
                        continue

                    dst_off = (first_sec + sec_num) * 512
                    expected_len = sec_len * 512
                    out.seek(dst_off)

                    if rtype == 0x00000001:  # Raw uncompressed sectors
                        f.seek(data_fork_off + data_start + comp_off)
                        raw = f.read(expected_len)
                        out.write(raw)
                        written_bytes += len(raw)
                    elif rtype == 0x80000005:  # UDZO zlib-compressed sectors
                        f.seek(data_fork_off + data_start + comp_off)
                        dec = zlib.decompress(f.read(comp_len))
                        if len(dec) != expected_len:
                            raise RuntimeError(
                                f"UDIF zlib run length mismatch: got {len(dec)}, expected {expected_len}"
                            )
                        out.write(dec)
                        written_bytes += len(dec)
                        zlib_chunks += 1
                    else:
                        raise RuntimeError(f"Unsupported UDIF BLKX run type: 0x{rtype:08x}")

        print(
            f"[extract_basesystem_hfs] Extracted '{out_img_path}': logical={total_bytes/(1024**3):.2f} GiB "
            f"({total_sectors} sectors), payload={written_bytes/(1024**2):.2f} MiB across {zlib_chunks} zlib chunks"
        )


def main() -> None:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <in_BaseSystem.dmg> <out_raw_gpt_hfs.img>", file=sys.stderr)
        sys.exit(1)
    extract_udif_to_sparse_raw(sys.argv[1], sys.argv[2])


if __name__ == "__main__":
    main()
