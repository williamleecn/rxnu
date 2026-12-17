#!/usr/bin/env python3
"""Automated QEMU QMP Framebuffer Capture & WindowServer / Recovery Springboard Pixel Verifier.

Connects to a running QEMU QMP Unix domain socket (or analyzes an offline PPM/PNG frame),
captures multi-head graphic scanouts (`AppleGOPFramebuffer@0` on `-vga std` / `console[0]`
and `VirtIO-GPU 2D` on `vgpu0` / `console[1]`) via QMP `screendump` (PPM -> PNG via Pillow),
computes full-frame, top menu-bar (`y in 0..32`), and center window (`x in 240..1040,
y in 120..680`) pixel/luminance/contrast/edge-density metrics, optionally injects QMP
`input-send-event` mouse movements to measure live cursor-region diffs across consecutive
frames, and enforces `--assert-nonblank`, `--assert-gui-window`, `--assert-cursor-move`,
and strict `--device both` dual-head live Aqua parity CI verification gates.

QEMU 7.2+ Multi-Head `screendump` Ground Truth (with `-display none`):
  - `/backend/console[0]` binds `-vga std` (`00:01.0` `1234:1111`, `BAR0 = 0xc000_0000`
    UEFI GOP `AppleGOPFramebuffer@0`). Because `-vga std` creates an unattached QDev with
    an empty `id` (`""`), QMP `screendump` with `"device": "VGA"` fails with
    `Device 'VGA' not found`; omitting `"device"` (or passing `--device VGA` / `--device gop`
    in this tool, which automatically resolves `/backend/console[0]`) captures `console[0]`
    cleanly. If QEMU was launched with `-vga none -device VGA,id=vga0`, this tool detects
    `vga0` via QOM and addresses `"device": "vga0"`.
  - `/backend/console[1]` binds `virtio-gpu-pci` (`1af4:1050` `VirtIO-GPU 2D`). To capture
    `console[1]` via QMP `screendump`, QEMU must attach `id=vgpu0` on the device flag
    (`-device virtio-gpu-pci,id=vgpu0,...`), enabling `{"device": "vgpu0", "head": 0}`.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import tempfile
import time
from typing import Any

from PIL import Image, ImageChops


EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_ASSERTION_FAILED = 2

DEFAULT_WIDTH = 1280
DEFAULT_HEIGHT = 800
MENUBAR_Y0 = 0
MENUBAR_Y1 = 32
CENTER_X0 = 240
CENTER_X1 = 1040
CENTER_Y0 = 120
CENTER_Y1 = 680
TABLET_ABS_MAX = 32767
_L1_CHANNEL_SUM_MATRIX = (1.0, 1.0, 1.0, 0.0)


class QmpError(RuntimeError):
    """Raised when QMP socket communication or a QMP command fails."""


class QmpSession:
    """Minimal standard-library QMP Unix domain socket client."""

    def __init__(self, sock_path: str | Path, timeout_sec: float = 10.0) -> None:
        self.sock_path = str(sock_path)
        self.timeout_sec = timeout_sec
        self._sock: socket.socket | None = None
        self._fp: Any = None
        self.greeting: dict[str, Any] = {}
        self.events: list[dict[str, Any]] = []

    def __enter__(self) -> "QmpSession":
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def connect(self) -> dict[str, Any]:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout_sec)
        try:
            sock.connect(self.sock_path)
        except OSError as exc:
            sock.close()
            raise QmpError(f"Failed to connect to QMP socket {self.sock_path!r}: {exc}") from exc
        self._sock = sock
        self._fp = sock.makefile("rw", encoding="utf-8", buffering=1)
        line = self._fp.readline()
        if not line:
            raise QmpError(f"Empty QMP greeting from {self.sock_path!r}")
        self.greeting = json.loads(line)
        if "QMP" not in self.greeting:
            raise QmpError(f"Invalid QMP greeting: {self.greeting!r}")
        self.execute("qmp_capabilities")
        return self.greeting

    def close(self) -> None:
        if self._fp is not None:
            try:
                self._fp.close()
            except OSError:
                pass
            self._fp = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def execute(self, command: str, arguments: dict[str, Any] | None = None) -> Any:
        if self._fp is None:
            raise QmpError("QMP session is not connected")
        payload: dict[str, Any] = {"execute": command}
        if arguments:
            payload["arguments"] = arguments
        self._fp.write(json.dumps(payload) + "\n")
        self._fp.flush()
        while True:
            line = self._fp.readline()
            if not line:
                raise QmpError(f"EOF waiting for QMP reply to {command!r}")
            msg = json.loads(line)
            if "event" in msg:
                self.events.append(msg)
                continue
            if "error" in msg:
                err = msg["error"]
                raise QmpError(
                    f"QMP command {command!r} ({arguments or {}}) failed: "
                    f"{err.get('class', 'Error')}: {err.get('desc', err)}"
                )
            return msg.get("return")


def discover_qom_consoles(qmp: QmpSession) -> list[dict[str, Any]]:
    """Introspects `/backend/console[*]` and QOM containers to map graphic heads."""
    type_by_qom_path: dict[str, str] = {}
    qdev_id_by_qom_path: dict[str, str | None] = {}

    for container in ("/machine/peripheral", "/machine/peripheral-anon", "/machine/unattached"):
        try:
            entries = qmp.execute("qom-list", {"path": container}) or []
        except QmpError:
            continue
        for entry in entries:
            name = entry.get("name", "")
            raw_type = entry.get("type", "")
            if not raw_type.startswith("child<") or not raw_type.endswith(">"):
                continue
            child_type = raw_type[len("child<") : -1]
            full_path = f"{container}/{name}"
            type_by_qom_path[full_path] = child_type
            if container == "/machine/peripheral":
                qdev_id_by_qom_path[full_path] = name
            else:
                qdev_id_by_qom_path[full_path] = None

    consoles: list[dict[str, Any]] = []
    try:
        backend_entries = qmp.execute("qom-list", {"path": "/backend"}) or []
    except QmpError:
        return consoles

    console_names = sorted(
        (
            e["name"]
            for e in backend_entries
            if e.get("name", "").startswith("console[") and "qemu-console" in e.get("type", "")
        ),
        key=lambda n: int(n[len("console[") : -1]),
    )
    for cname in console_names:
        cpath = f"/backend/{cname}"
        idx = int(cname[len("console[") : -1])
        try:
            dev_qom = qmp.execute("qom-get", {"path": cpath, "property": "device"}) or ""
            head = int(qmp.execute("qom-get", {"path": cpath, "property": "head"}) or 0)
        except QmpError:
            continue
        if not dev_qom:
            continue
        dev_type = type_by_qom_path.get(dev_qom, "unknown")
        qdev_id = qdev_id_by_qom_path.get(dev_qom)
        role = "other"
        low_type = dev_type.lower()
        if low_type in ("vga", "bochs-display", "secondary-vga"):
            role = "gop_vga"
        elif "virtio-gpu" in low_type:
            role = "virtio_gpu"
        consoles.append(
            {
                "console_index": idx,
                "console_qom": cpath,
                "device_qom": dev_qom,
                "device_type": dev_type,
                "qdev_id": qdev_id,
                "head": head,
                "role": role,
            }
        )
    return consoles


def resolve_screendump_target(
    requested_device: str,
    requested_head: int,
    consoles: list[dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Resolves user `--device` (`gop`/`VGA`/`vgpu0`/<qdev_id>) into QMP `screendump` arguments."""
    norm = requested_device.strip()
    low = norm.lower()

    if low in ("gop", "vga", "default", "console0", "applegop"):
        gop_matches = [c for c in consoles if c["role"] == "gop_vga"]
        chosen = gop_matches[0] if gop_matches else (consoles[0] if consoles else None)
        if chosen and chosen.get("qdev_id"):
            return (
                {"device": chosen["qdev_id"], "head": requested_head},
                {**chosen, "capture_method": f"qmp_screendump_device:{chosen['qdev_id']}"},
            )
        if chosen and chosen["console_index"] != 0:
            raise QmpError(
                f"GOP/VGA console is at console[{chosen['console_index']}] ({chosen['device_qom']}) "
                "without an explicit QDev id; pass `-vga none -device VGA,id=vga0` to address it."
            )
        meta = chosen or {
            "console_index": 0,
            "device_qom": "/backend/console[0]",
            "device_type": "VGA",
            "qdev_id": None,
            "head": requested_head,
            "role": "gop_vga",
        }
        return (
            {},
            {**meta, "capture_method": "qmp_screendump_default_console0"},
        )

    if low in ("vgpu", "vgpu0", "virtio-gpu", "virtio-gpu-pci"):
        vgpu_matches = [c for c in consoles if c["role"] == "virtio_gpu"]
        if vgpu_matches:
            chosen = vgpu_matches[0]
            if chosen.get("qdev_id"):
                return (
                    {"device": chosen["qdev_id"], "head": requested_head},
                    {**chosen, "capture_method": f"qmp_screendump_device:{chosen['qdev_id']}"},
                )
            if chosen["console_index"] == 0:
                return (
                    {},
                    {**chosen, "capture_method": "qmp_screendump_default_console0"},
                )
            raise QmpError(
                f"VirtIO-GPU is bound to console[{chosen['console_index']}] at {chosen['device_qom']} "
                "with no QDev `id` (`-device virtio-gpu-pci,...` was launched anonymously). "
                "Add `id=vgpu0` (`-device virtio-gpu-pci,id=vgpu0,...`) so QMP `screendump` can "
                "capture VirtIO-GPU scanout alongside `-vga std`."
            )
        target_id = "vgpu0" if low in ("vgpu", "virtio-gpu", "virtio-gpu-pci") else norm
        return (
            {"device": target_id, "head": requested_head},
            {
                "console_index": None,
                "device_qom": f"/machine/peripheral/{target_id}",
                "device_type": "virtio-gpu-pci",
                "qdev_id": target_id,
                "head": requested_head,
                "role": "virtio_gpu",
                "capture_method": f"qmp_screendump_device:{target_id}",
            },
        )

    return (
        {"device": norm, "head": requested_head},
        {
            "console_index": None,
            "device_qom": f"/machine/peripheral/{norm}",
            "device_type": "custom",
            "qdev_id": norm,
            "head": requested_head,
            "role": "custom",
            "capture_method": f"qmp_screendump_device:{norm}",
        },
    )


def capture_qmp_frame_to_png(
    qmp: QmpSession,
    out_png: Path,
    device: str = "gop",
    head: int = 0,
    keep_ppm: Path | None = None,
    consoles: list[dict[str, Any]] | None = None,
) -> tuple[Image.Image, dict[str, Any]]:
    """Captures a frame via QMP `screendump` (PPM) and converts it to PNG."""
    if consoles is None:
        consoles = discover_qom_consoles(qmp)
    qmp_extra, target_meta = resolve_screendump_target(device, head, consoles)

    out_png.parent.mkdir(parents=True, exist_ok=True)
    temp_ppm_fd = None
    temp_ppm_path: Path | None = None
    try:
        if keep_ppm is not None:
            keep_ppm.parent.mkdir(parents=True, exist_ok=True)
            ppm_path = keep_ppm.resolve()
        else:
            temp_ppm_fd, raw_tmp = tempfile.mkstemp(prefix="rxnu_qmp_fb_", suffix=".ppm")
            os.close(temp_ppm_fd)
            temp_ppm_fd = None
            temp_ppm_path = Path(raw_tmp)
            ppm_path = temp_ppm_path

        args: dict[str, Any] = {"filename": str(ppm_path), **qmp_extra}
        qmp.execute("screendump", args)
        for _ in range(25):
            if ppm_path.exists() and ppm_path.stat().st_size > 32:
                break
            time.sleep(0.02)
        if not ppm_path.exists() or ppm_path.stat().st_size == 0:
            raise QmpError(f"QMP screendump did not materialize PPM file at {ppm_path}")

        with Image.open(ppm_path) as raw_im:
            rgb_im = raw_im.convert("RGB")
            rgb_im.load()
        rgb_im.save(out_png, format="PNG")
        png_sha256 = hashlib.sha256(out_png.read_bytes()).hexdigest()
        meta = {
            **target_meta,
            "out_png": str(out_png),
            "png_bytes": out_png.stat().st_size,
            "png_sha256": png_sha256,
        }
        if keep_ppm is not None:
            meta["ppm_path"] = str(ppm_path)
        return rgb_im, meta
    finally:
        if temp_ppm_path is not None and temp_ppm_path.exists():
            try:
                temp_ppm_path.unlink()
            except OSError:
                pass


def capture_gop_pmemsave_to_png(
    qmp: QmpSession,
    out_png: Path,
    vram_phys: int = 0xC0000000,
    width: int = DEFAULT_WIDTH,
    height: int = DEFAULT_HEIGHT,
) -> tuple[Image.Image, dict[str, Any]]:
    """Dumps raw `width x height x 32bpp` BGRX physical GOP VRAM via QMP `pmemsave` into PNG."""
    byte_len = width * height * 4
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_path_str = tempfile.mkstemp(prefix="rxnu_gop_vram_", suffix=".bin")
    os.close(fd)
    raw_path = Path(raw_path_str)
    try:
        qmp.execute(
            "pmemsave",
            {"val": int(vram_phys), "size": int(byte_len), "filename": str(raw_path)},
        )
        raw = raw_path.read_bytes()
        if len(raw) < byte_len:
            raise QmpError(
                f"QMP pmemsave at 0x{vram_phys:x} returned {len(raw)} bytes, expected {byte_len}"
            )
        rgb_im = Image.frombytes("RGB", (width, height), raw[:byte_len], "raw", "BGRX")
        rgb_im.save(out_png, format="PNG")
        png_sha256 = hashlib.sha256(out_png.read_bytes()).hexdigest()
        return (
            rgb_im,
            {
                "capture_method": f"qmp_pmemsave_bgrx:0x{vram_phys:x}",
                "vram_phys": f"0x{vram_phys:08x}",
                "out_png": str(out_png),
                "png_bytes": out_png.stat().st_size,
                "png_sha256": png_sha256,
            },
        )
    finally:
        if raw_path.exists():
            try:
                raw_path.unlink()
            except OSError:
                pass


def send_qmp_pointer_move(
    qmp: QmpSession,
    mode: str = "both",
    rel_dx: int = 48,
    rel_dy: int = 32,
    abs_x_px: int = 720,
    abs_y_px: int = 440,
    screen_w: int = DEFAULT_WIDTH,
    screen_h: int = DEFAULT_HEIGHT,
) -> dict[str, Any]:
    """Injects pointer motion via QMP `input-send-event` (`abs` 0..32767 and/or `rel` dx/dy)."""
    scaled_x = int(round(max(0, min(screen_w - 1, abs_x_px)) * TABLET_ABS_MAX / max(1, screen_w - 1)))
    scaled_y = int(round(max(0, min(screen_h - 1, abs_y_px)) * TABLET_ABS_MAX / max(1, screen_h - 1)))

    sent_batches: list[str] = []
    if mode in ("abs", "both"):
        qmp.execute(
            "input-send-event",
            {
                "events": [
                    {"type": "abs", "data": {"axis": "x", "value": scaled_x}},
                    {"type": "abs", "data": {"axis": "y", "value": scaled_y}},
                ]
            },
        )
        sent_batches.append("abs")
    if mode in ("rel", "both"):
        qmp.execute(
            "input-send-event",
            {
                "events": [
                    {"type": "rel", "data": {"axis": "x", "value": int(rel_dx)}},
                    {"type": "rel", "data": {"axis": "y", "value": int(rel_dy)}},
                ]
            },
        )
        sent_batches.append("rel")
    return {
        "mode": mode,
        "sent_batches": sent_batches,
        "abs_target_px": [abs_x_px, abs_y_px],
        "abs_scaled_32767": [scaled_x, scaled_y],
        "rel_delta_px": [rel_dx, rel_dy],
    }


def _luminance(r: int, g: int, b: int) -> float:
    return 0.299 * r + 0.587 * g + 0.114 * b


def _get_colors_fast(im: Image.Image, total: int) -> list[tuple[int, tuple[int, int, int]]]:
    """Fetches exact `(count, (r, g, b))` pairs in C using adaptive hash-table sizing."""
    if total <= 0:
        return []
    colors = im.getcolors(maxcolors=min(total, 16384))
    if colors is None:
        colors = im.getcolors(maxcolors=min(total, 131072))
    if colors is None:
        colors = im.getcolors(maxcolors=total)
    return colors or []


def _resolve_dominant_color(
    im: Image.Image,
    colors: list[tuple[int, tuple[int, int, int]]],
    raw_bytes: bytes | None = None,
) -> tuple[tuple[int, int, int], int]:
    """Returns `(dominant_rgb, max_count)` with raster-order tie-breaking matching `Counter`."""
    if not colors:
        return (0, 0, 0), 0
    dom_cnt = max(cnt for cnt, _ in colors)
    tied = [rgb for cnt, rgb in colors if cnt == dom_cnt]
    if len(tied) == 1:
        return tied[0], dom_cnt
    tied_set = set(tied)
    buf = raw_bytes if raw_bytes is not None else im.tobytes()
    for off in range(0, len(buf), 3):
        cand = (buf[off], buf[off + 1], buf[off + 2])
        if cand in tied_set:
            return cand, dom_cnt
    return tied[0], dom_cnt


def _edge_counts_fast(
    crop: Image.Image,
    rw: int,
    rh: int,
    edge_l1_threshold: int,
    strong_edge_l1_threshold: int,
) -> tuple[int, int]:
    """Computes exact L1 horizontal/vertical max-gradient edge pixel counts in Pillow C."""
    if rw <= 1 or rh <= 1:
        return 0, 0
    if max(edge_l1_threshold, strong_edge_l1_threshold) <= 255:
        tl = crop.crop((0, 0, rw - 1, rh - 1))
        tr = crop.crop((1, 0, rw, rh - 1))
        bl = crop.crop((0, 1, rw - 1, rh))
        dx = ImageChops.difference(tl, tr).convert("L", _L1_CHANNEL_SUM_MATRIX)
        dy = ImageChops.difference(tl, bl).convert("L", _L1_CHANNEL_SUM_MATRIX)
        grad_hist = ImageChops.lighter(dx, dy).histogram()
        t_edge = max(0, min(256, edge_l1_threshold))
        t_strong = max(0, min(256, strong_edge_l1_threshold))
        return sum(grad_hist[t_edge:]), sum(grad_hist[t_strong:])

    raw = crop.tobytes()
    edge_pixels = 0
    strong_edge_pixels = 0
    row_stride = rw * 3
    for y in range(rh - 1):
        base_row = y * row_stride
        next_row = base_row + row_stride
        for x in range(0, (rw - 1) * 3, 3):
            p = base_row + x
            pr = p + 3
            pd = next_row + x
            r0, g0, b0 = raw[p], raw[p + 1], raw[p + 2]
            dx_v = abs(r0 - raw[pr]) + abs(g0 - raw[pr + 1]) + abs(b0 - raw[pr + 2])
            dy_v = abs(r0 - raw[pd]) + abs(g0 - raw[pd + 1]) + abs(b0 - raw[pd + 2])
            grad = dx_v if dx_v >= dy_v else dy_v
            if grad >= edge_l1_threshold:
                edge_pixels += 1
                if grad >= strong_edge_l1_threshold:
                    strong_edge_pixels += 1
    return edge_pixels, strong_edge_pixels


def _region_stats(
    im: Image.Image,
    x0: int,
    y0: int,
    x1: int,
    y1: int,
    edge_l1_threshold: int = 36,
    strong_edge_l1_threshold: int = 96,
) -> dict[str, Any]:
    w, h = im.size
    rx0 = max(0, min(w, x0))
    ry0 = max(0, min(h, y0))
    rx1 = max(rx0, min(w, x1))
    ry1 = max(ry0, min(h, y1))
    rw = rx1 - rx0
    rh = ry1 - ry0
    total = rw * rh
    if total == 0:
        return {
            "bounds": [rx0, ry0, rx1, ry1],
            "pixels": 0,
            "non_black_pct": 0.0,
            "unique_colors": 0,
            "dominant_color_rgb": [0, 0, 0],
            "dominant_color_pct": 100.0,
            "mean_rgb": [0.0, 0.0, 0.0],
            "mean_luminance": 0.0,
            "luminance_stddev": 0.0,
            "p95_p05_luminance_span": 0.0,
            "edge_density_pct": 0.0,
            "strong_edge_density_pct": 0.0,
        }

    crop = im if (rx0 == 0 and ry0 == 0 and rx1 == w and ry1 == h) else im.crop((rx0, ry0, rx1, ry1))
    colors = _get_colors_fast(crop, total)
    lum_hist = [0] * 256
    non_black = total
    sum_r = 0
    sum_g = 0
    sum_b = 0
    sum_lum = 0.0
    sum_lum_sq = 0.0

    for cnt, (r, g, b) in colors:
        if r == 0 and g == 0 and b == 0:
            non_black -= cnt
        sum_r += cnt * r
        sum_g += cnt * g
        sum_b += cnt * b
        lum = _luminance(r, g, b)
        sum_lum += cnt * lum
        sum_lum_sq += cnt * (lum * lum)
        lum_bin = int(round(lum))
        if lum_bin < 0:
            lum_bin = 0
        elif lum_bin > 255:
            lum_bin = 255
        lum_hist[lum_bin] += cnt

    mean_lum = sum_lum / total
    variance = max(0.0, (sum_lum_sq / total) - (mean_lum * mean_lum))
    std_lum = math.sqrt(variance)

    def percentile_from_hist(pct: float) -> int:
        target = total * pct
        acc = 0
        for bucket, cnt in enumerate(lum_hist):
            acc += cnt
            if acc >= target:
                return bucket
        return 255

    p05 = percentile_from_hist(0.05)
    p95 = percentile_from_hist(0.95)
    dom_rgb, dom_cnt = _resolve_dominant_color(crop, colors)

    interior_total = max(0, (rw - 1) * (rh - 1))
    edge_pixels, strong_edge_pixels = _edge_counts_fast(
        crop, rw, rh, edge_l1_threshold, strong_edge_l1_threshold
    )
    edge_pct = (100.0 * edge_pixels / interior_total) if interior_total else 0.0
    strong_edge_pct = (100.0 * strong_edge_pixels / interior_total) if interior_total else 0.0

    return {
        "bounds": [rx0, ry0, rx1, ry1],
        "pixels": total,
        "non_black_pixels": non_black,
        "non_black_pct": round(100.0 * non_black / total, 4),
        "unique_colors": len(colors),
        "dominant_color_rgb": list(dom_rgb),
        "dominant_color_pct": round(100.0 * dom_cnt / total, 4),
        "mean_rgb": [
            round(sum_r / total, 2),
            round(sum_g / total, 2),
            round(sum_b / total, 2),
        ],
        "mean_luminance": round(mean_lum, 3),
        "luminance_stddev": round(std_lum, 3),
        "p05_luminance": p05,
        "p95_luminance": p95,
        "p95_p05_luminance_span": p95 - p05,
        "edge_pixels": edge_pixels,
        "edge_density_pct": round(edge_pct, 4),
        "strong_edge_density_pct": round(strong_edge_pct, 4),
    }


def _menubar_border_gradient(im: Image.Image, bar_y1: int = MENUBAR_Y1) -> float:
    """Computes max horizontal-row vertical RGB transition near the bottom of the menu bar."""
    w, h = im.size
    if w == 0 or h <= bar_y1 + 2:
        return 0.0
    y_start = max(1, bar_y1 - 10)
    y_end = min(h - 1, bar_y1 + 4)
    if y_start >= y_end:
        return 0.0
    diff_strip = ImageChops.difference(
        im.crop((0, y_start - 1, w, y_end - 1)),
        im.crop((0, y_start, w, y_end)),
    )
    best = 0.0
    for ry in range(y_end - y_start):
        h_hist = diff_strip.crop((0, ry, w, ry + 1)).histogram()
        diff_sum = sum((idx & 255) * cnt for idx, cnt in enumerate(h_hist) if cnt)
        avg_l1 = diff_sum / w
        if avg_l1 > best:
            best = avg_l1
    return round(best, 3)


def analyze_framebuffer_image(
    im: Image.Image,
    expected_width: int = DEFAULT_WIDTH,
    expected_height: int = DEFAULT_HEIGHT,
) -> dict[str, Any]:
    """Computes full-frame, top menu-bar, and center window pixel metrics on an RGB image."""
    rgb = im if im.mode == "RGB" else im.convert("RGB")
    w, h = rgb.size
    raw = rgb.tobytes()
    total_pixels = w * h
    rgb_sha256 = hashlib.sha256(raw).hexdigest()

    colors = _get_colors_fast(rgb, total_pixels)
    non_black = total_pixels
    non_near_black = 0
    sum_lum = 0.0
    sum_lum_sq = 0.0

    for cnt, (r, g, b) in colors:
        if r == 0 and g == 0 and b == 0:
            non_black -= cnt
        elif r > 4 or g > 4 or b > 4:
            non_near_black += cnt
        lum = _luminance(r, g, b)
        sum_lum += cnt * lum
        sum_lum_sq += cnt * (lum * lum)

    mean_lum = (sum_lum / total_pixels) if total_pixels else 0.0
    std_lum = (
        math.sqrt(max(0.0, (sum_lum_sq / total_pixels) - (mean_lum * mean_lum)))
        if total_pixels
        else 0.0
    )
    dom_rgb, dom_cnt = _resolve_dominant_color(rgb, colors, raw_bytes=raw)
    non_black_pct = (100.0 * non_black / total_pixels) if total_pixels else 0.0
    non_near_black_pct = (100.0 * non_near_black / total_pixels) if total_pixels else 0.0
    unique_colors = len(colors)

    menubar = _region_stats(rgb, 0, MENUBAR_Y0, w, min(h, MENUBAR_Y1))
    menubar["boundary_vertical_l1_max"] = _menubar_border_gradient(rgb, MENUBAR_Y1)

    cx0 = CENTER_X0 if w >= DEFAULT_WIDTH else int(round(w * (CENTER_X0 / DEFAULT_WIDTH)))
    cx1 = CENTER_X1 if w >= DEFAULT_WIDTH else int(round(w * (CENTER_X1 / DEFAULT_WIDTH)))
    cy0 = CENTER_Y0 if h >= DEFAULT_HEIGHT else int(round(h * (CENTER_Y0 / DEFAULT_HEIGHT)))
    cy1 = CENTER_Y1 if h >= DEFAULT_HEIGHT else int(round(h * (CENTER_Y1 / DEFAULT_HEIGHT)))
    center = _region_stats(rgb, cx0, cy0, cx1, cy1)
    cascade = _region_stats(
        rgb,
        min(24, w // 4),
        min(40, h // 4),
        min(w, max(64, int(round(w * 0.54)))),
        min(h, max(96, int(round(h * 0.58)))),
    )
    region_has_window = any(
        reg["dominant_color_pct"] <= 99.2
        and reg["luminance_stddev"] >= 6.0
        and reg["edge_density_pct"] >= 0.15
        for reg in (center, cascade)
    )

    if non_black == 0 or unique_colors <= 1 and dom_rgb == (0, 0, 0):
        classification = "blank"
    elif unique_colors == 1 or (
        center["dominant_color_pct"] > 99.8
        and cascade["dominant_color_pct"] > 99.8
        and menubar["unique_colors"] == 1
    ):
        classification = "solid_fill"
    elif dom_rgb == (0, 0, 0) and (
        (100.0 * dom_cnt / max(1, total_pixels)) >= 90.0
        or ((100.0 * dom_cnt / max(1, total_pixels)) >= 82.0 and unique_colors <= 16)
    ):
        classification = "text_console_or_splash"
    elif unique_colors >= 16 and region_has_window and non_black_pct >= 5.0:
        classification = "gui_window"
    else:
        classification = "partial_or_splash_graphic"

    return {
        "width": w,
        "height": h,
        "total_pixels": total_pixels,
        "expected_size": [expected_width, expected_height],
        "expected_resolution_match": (w == expected_width and h == expected_height),
        "rgb_sha256": rgb_sha256,
        "non_black_pixels": non_black,
        "non_black_pct": round(non_black_pct, 4),
        "non_near_black_pct": round(non_near_black_pct, 4),
        "unique_colors": unique_colors,
        "dominant_bg_rgb": list(dom_rgb),
        "dominant_bg_pct": round(100.0 * dom_cnt / max(1, total_pixels), 4),
        "mean_luminance": round(mean_lum, 3),
        "luminance_stddev": round(std_lum, 3),
        "menubar_region": menubar,
        "center_window_region": center,
        "cascade_window_region": cascade,
        "classification": classification,
    }


def compute_cursor_frame_diff(
    before_im: Image.Image,
    after_im: Image.Image,
    channel_threshold: int = 6,
) -> dict[str, Any]:
    """Computes pixel difference & bounding box between two consecutive frames in Pillow C."""
    a = before_im if before_im.mode == "RGB" else before_im.convert("RGB")
    b = after_im if after_im.mode == "RGB" else after_im.convert("RGB")
    if a.size != b.size:
        return {
            "comparable": False,
            "reason": f"Frame size changed from {a.size} to {b.size}",
            "changed_pixels": 0,
            "changed_pct": 0.0,
            "cursor_moved_ok": False,
        }

    w, h = a.size
    raw_a = a.tobytes()
    raw_b = b.tobytes()
    total = w * h
    sha_a = hashlib.sha256(raw_a).hexdigest()
    if raw_a == raw_b or total == 0:
        return {
            "comparable": True,
            "before_rgb_sha256": sha_a,
            "after_rgb_sha256": sha_a,
            "changed_pixels": 0,
            "changed_pct": 0.0,
            "max_channel_delta": 0,
            "diff_bbox": None,
            "diff_bbox_area": 0,
            "cursor_moved_ok": False,
        }

    sha_b = hashlib.sha256(raw_b).hexdigest()
    dr_im, dg_im, db_im = ImageChops.difference(a, b).split()
    max_ch = ImageChops.lighter(ImageChops.lighter(dr_im, dg_im), db_im)
    hist = max_ch.histogram()

    max_delta = 0
    for idx in range(255, -1, -1):
        if hist[idx]:
            max_delta = idx
            break

    thr = max(0, channel_threshold)
    changed = sum(hist[thr:]) if thr <= 255 else 0
    if changed > 0:
        if thr <= 0:
            bbox: list[int] | None = [0, 0, w, h]
        else:
            lut = [0] * thr + [255] * (256 - thr)
            raw_bbox = max_ch.point(lut).getbbox()
            bbox = list(raw_bbox) if raw_bbox is not None else None
        bbox_area = ((bbox[2] - bbox[0]) * (bbox[3] - bbox[1])) if bbox is not None else 0
    else:
        bbox = None
        bbox_area = 0

    return {
        "comparable": True,
        "before_rgb_sha256": sha_a,
        "after_rgb_sha256": sha_b,
        "changed_pixels": changed,
        "changed_pct": round(100.0 * changed / max(1, total), 4),
        "max_channel_delta": max_delta,
        "diff_bbox": bbox,
        "diff_bbox_area": bbox_area,
        "cursor_moved_ok": changed > 0,
    }


def compute_dual_head_parity(
    gop_im: Image.Image | None,
    vgpu_im: Image.Image | None,
    gop_metrics: dict[str, Any] | None = None,
    vgpu_metrics: dict[str, Any] | None = None,
    channel_tolerance: int = 6,
) -> dict[str, Any]:
    """Computes pixel-level dual-head Aqua scanout parity between `gop` and `vgpu0` in Pillow C."""
    tol = max(0, int(channel_tolerance))
    gop_size = (
        [int(gop_metrics["width"]), int(gop_metrics["height"])]
        if gop_metrics and "width" in gop_metrics and "height" in gop_metrics
        else (list(gop_im.size) if gop_im is not None else None)
    )
    vgpu_size = (
        [int(vgpu_metrics["width"]), int(vgpu_metrics["height"])]
        if vgpu_metrics and "width" in vgpu_metrics and "height" in vgpu_metrics
        else (list(vgpu_im.size) if vgpu_im is not None else None)
    )
    gop_nb = gop_metrics.get("non_black_pct") if gop_metrics else None
    vgpu_nb = vgpu_metrics.get("non_black_pct") if vgpu_metrics else None
    gop_uc = gop_metrics.get("unique_colors") if gop_metrics else None
    vgpu_uc = vgpu_metrics.get("unique_colors") if vgpu_metrics else None
    gop_cls = gop_metrics.get("classification") if gop_metrics else None
    vgpu_cls = vgpu_metrics.get("classification") if vgpu_metrics else None
    lum_delta = (
        round(abs(float(gop_metrics["mean_luminance"]) - float(vgpu_metrics["mean_luminance"])), 4)
        if gop_metrics and vgpu_metrics and "mean_luminance" in gop_metrics and "mean_luminance" in vgpu_metrics
        else None
    )

    if gop_im is None or vgpu_im is None:
        missing = "gop" if gop_im is None else "vgpu0"
        return {
            "comparable": False,
            "reason": f"{missing} frame unavailable",
            "gop_size": gop_size,
            "vgpu0_size": vgpu_size,
            "gop_rgb_sha256": gop_metrics.get("rgb_sha256") if gop_metrics else None,
            "vgpu0_rgb_sha256": vgpu_metrics.get("rgb_sha256") if vgpu_metrics else None,
            "exact_rgb_match": False,
            "channel_tolerance": tol,
            "total_pixels": 0,
            "matching_pixels": 0,
            "mismatched_pixels": 0,
            "matching_pixels_pct": 0.0,
            "mismatch_pct": 100.0,
            "max_channel_delta": None,
            "mean_max_channel_delta": None,
            "diff_bbox": None,
            "gop_non_black_pct": gop_nb,
            "vgpu0_non_black_pct": vgpu_nb,
            "gop_unique_colors": gop_uc,
            "vgpu0_unique_colors": vgpu_uc,
            "gop_classification": gop_cls,
            "vgpu0_classification": vgpu_cls,
            "mean_luminance_delta": lum_delta,
        }

    a = gop_im if gop_im.mode == "RGB" else gop_im.convert("RGB")
    b = vgpu_im if vgpu_im.mode == "RGB" else vgpu_im.convert("RGB")
    raw_a = a.tobytes()
    raw_b = b.tobytes()
    sha_a = (gop_metrics or {}).get("rgb_sha256") or hashlib.sha256(raw_a).hexdigest()
    sha_b = (vgpu_metrics or {}).get("rgb_sha256") or hashlib.sha256(raw_b).hexdigest()

    if a.size != b.size:
        return {
            "comparable": False,
            "reason": f"resolution mismatch: gop={a.width}x{a.height} vs vgpu0={b.width}x{b.height}",
            "gop_size": [a.width, a.height],
            "vgpu0_size": [b.width, b.height],
            "gop_rgb_sha256": sha_a,
            "vgpu0_rgb_sha256": sha_b,
            "exact_rgb_match": False,
            "channel_tolerance": tol,
            "total_pixels": 0,
            "matching_pixels": 0,
            "mismatched_pixels": 0,
            "matching_pixels_pct": 0.0,
            "mismatch_pct": 100.0,
            "max_channel_delta": None,
            "mean_max_channel_delta": None,
            "diff_bbox": None,
            "gop_non_black_pct": gop_nb,
            "vgpu0_non_black_pct": vgpu_nb,
            "gop_unique_colors": gop_uc,
            "vgpu0_unique_colors": vgpu_uc,
            "gop_classification": gop_cls,
            "vgpu0_classification": vgpu_cls,
            "mean_luminance_delta": lum_delta,
        }

    w, h = a.size
    total = w * h
    if total == 0:
        return {
            "comparable": False,
            "reason": "zero-area framebuffer",
            "gop_size": [w, h],
            "vgpu0_size": [w, h],
            "gop_rgb_sha256": sha_a,
            "vgpu0_rgb_sha256": sha_b,
            "exact_rgb_match": False,
            "channel_tolerance": tol,
            "total_pixels": 0,
            "matching_pixels": 0,
            "mismatched_pixels": 0,
            "matching_pixels_pct": 0.0,
            "mismatch_pct": 100.0,
            "max_channel_delta": 0,
            "mean_max_channel_delta": 0.0,
            "diff_bbox": None,
            "gop_non_black_pct": gop_nb,
            "vgpu0_non_black_pct": vgpu_nb,
            "gop_unique_colors": gop_uc,
            "vgpu0_unique_colors": vgpu_uc,
            "gop_classification": gop_cls,
            "vgpu0_classification": vgpu_cls,
            "mean_luminance_delta": lum_delta,
        }

    if raw_a == raw_b:
        return {
            "comparable": True,
            "gop_size": [w, h],
            "vgpu0_size": [w, h],
            "gop_rgb_sha256": sha_a,
            "vgpu0_rgb_sha256": sha_b,
            "exact_rgb_match": True,
            "channel_tolerance": tol,
            "total_pixels": total,
            "matching_pixels": total,
            "mismatched_pixels": 0,
            "matching_pixels_pct": 100.0,
            "mismatch_pct": 0.0,
            "max_channel_delta": 0,
            "mean_max_channel_delta": 0.0,
            "diff_bbox": None,
            "gop_non_black_pct": gop_nb,
            "vgpu0_non_black_pct": vgpu_nb,
            "gop_unique_colors": gop_uc,
            "vgpu0_unique_colors": vgpu_uc,
            "gop_classification": gop_cls,
            "vgpu0_classification": vgpu_cls,
            "mean_luminance_delta": lum_delta if lum_delta is not None else 0.0,
        }

    dr_im, dg_im, db_im = ImageChops.difference(a, b).split()
    max_ch = ImageChops.lighter(ImageChops.lighter(dr_im, dg_im), db_im)
    hist = max_ch.histogram()

    max_delta = 0
    for idx in range(255, -1, -1):
        if hist[idx]:
            max_delta = idx
            break

    mean_max_delta = round(sum(idx * cnt for idx, cnt in enumerate(hist)) / total, 4)
    mismatched = sum(hist[tol + 1 :]) if tol < 255 else 0
    matching = total - mismatched
    if mismatched > 0 and tol < 255:
        lut = [0] * (tol + 1) + [255] * (255 - tol)
        raw_bbox = max_ch.point(lut).getbbox()
        bbox: list[int] | None = list(raw_bbox) if raw_bbox is not None else None
    else:
        bbox = None

    return {
        "comparable": True,
        "gop_size": [w, h],
        "vgpu0_size": [w, h],
        "gop_rgb_sha256": sha_a,
        "vgpu0_rgb_sha256": sha_b,
        "exact_rgb_match": False,
        "channel_tolerance": tol,
        "total_pixels": total,
        "matching_pixels": matching,
        "mismatched_pixels": mismatched,
        "matching_pixels_pct": round(100.0 * matching / total, 4),
        "mismatch_pct": round(100.0 * mismatched / total, 4),
        "max_channel_delta": max_delta,
        "mean_max_channel_delta": mean_max_delta,
        "diff_bbox": bbox,
        "gop_non_black_pct": gop_nb,
        "vgpu0_non_black_pct": vgpu_nb,
        "gop_unique_colors": gop_uc,
        "vgpu0_unique_colors": vgpu_uc,
        "gop_classification": gop_cls,
        "vgpu0_classification": vgpu_cls,
        "mean_luminance_delta": lum_delta,
    }


def evaluate_gates(
    metrics: dict[str, Any],
    cursor_diff: dict[str, Any] | None,
    args: argparse.Namespace,
) -> tuple[bool, list[str]]:
    """Evaluates `--assert-nonblank`, `--assert-gui-window`, and `--assert-cursor-move` gates."""
    failures: list[str] = []

    if (args.assert_nonblank or args.assert_gui_window) and not args.allow_any_size:
        if not metrics["expected_resolution_match"]:
            failures.append(
                f"resolution {metrics['width']}x{metrics['height']} != expected "
                f"{metrics['expected_size'][0]}x{metrics['expected_size'][1]}"
            )

    if args.assert_nonblank or args.assert_gui_window:
        if metrics["non_black_pct"] < args.min_nonblack_pct:
            failures.append(
                f"non_black_pct {metrics['non_black_pct']:.4f}% < min {args.min_nonblack_pct:.4f}%"
            )
        if metrics["unique_colors"] < args.min_unique_colors:
            failures.append(
                f"unique_colors {metrics['unique_colors']} < min {args.min_unique_colors}"
            )

    if args.assert_gui_window:
        center = metrics["center_window_region"]
        cascade = metrics.get("cascade_window_region", center)
        best_solid = min(center["dominant_color_pct"], cascade["dominant_color_pct"])
        best_contrast = max(center["luminance_stddev"], cascade["luminance_stddev"])
        best_edges = max(center["edge_density_pct"], cascade["edge_density_pct"])
        if metrics["non_black_pct"] < args.min_gui_nonblack_pct:
            failures.append(
                f"gui non_black_pct {metrics['non_black_pct']:.4f}% < min {args.min_gui_nonblack_pct:.4f}%"
            )
        if metrics["unique_colors"] < args.min_gui_colors:
            failures.append(
                f"gui unique_colors {metrics['unique_colors']} < min {args.min_gui_colors}"
            )
        if best_solid > args.max_center_solid_pct:
            failures.append(
                f"window dominant_color_pct {best_solid:.4f}% > "
                f"max {args.max_center_solid_pct:.4f}% (solid fill detected)"
            )
        if best_contrast < args.min_center_contrast:
            failures.append(
                f"window luminance_stddev {best_contrast:.3f} < "
                f"min {args.min_center_contrast:.3f}"
            )
        if best_edges < args.min_center_edge_pct:
            failures.append(
                f"window edge_density_pct {best_edges:.4f}% < "
                f"min {args.min_center_edge_pct:.4f}%"
            )

    if args.assert_cursor_move:
        if cursor_diff is None:
            failures.append("--assert-cursor-move requested without --cursor-diff or --after-image")
        elif not cursor_diff.get("cursor_moved_ok"):
            failures.append("cursor_diff changed_pixels == 0 after QMP pointer motion")

    return (len(failures) == 0, failures)


def evaluate_dual_head_gates(
    secondary_heads: dict[str, Any],
    dual_head_parity: dict[str, Any] | None,
    cursor_diffs_by_head: dict[str, dict[str, Any] | None] | None,
    args: argparse.Namespace,
) -> tuple[bool, list[str]]:
    """Evaluates strict `--device both` dual-head live Aqua parity gates across `gop` and `vgpu0`."""
    failures: list[str] = []
    any_assert = bool(
        getattr(args, "assert_nonblank", False)
        or getattr(args, "assert_gui_window", False)
        or getattr(args, "assert_cursor_move", False)
    )
    check_visual = bool(
        getattr(args, "assert_nonblank", False)
        or getattr(args, "assert_gui_window", False)
    )
    min_both_nb = float(getattr(args, "min_both_nonblack_pct", 10.0))
    min_both_uc = int(getattr(args, "min_both_unique_colors", 250))
    max_diff_pct = float(getattr(args, "max_both_head_diff_pct", 8.0))

    for head_name in ("gop", "vgpu0"):
        head_entry = secondary_heads.get(head_name) if secondary_heads else None
        if head_entry is None:
            if any_assert:
                failures.append(f"[{head_name}] capture error: head not captured")
            continue
        if head_entry.get("error"):
            if any_assert:
                raw_err = str(head_entry["error"])
                prefix = f"[{head_name}] capture error:"
                failures.append(raw_err if raw_err.startswith(prefix) else f"{prefix} {raw_err}")
            continue

        head_analysis = head_entry.get("analysis")
        if head_analysis is None and "width" in head_entry and "non_black_pct" in head_entry:
            head_analysis = head_entry
        if head_analysis is None:
            if any_assert:
                failures.append(f"[{head_name}] capture error: missing analysis metrics")
            continue

        head_cd = (
            cursor_diffs_by_head.get(head_name)
            if cursor_diffs_by_head is not None
            else head_entry.get("cursor_diff")
        )
        if getattr(args, "assert_cursor_move", False) and isinstance(head_cd, dict) and head_cd.get("error"):
            failures.append(f"[{head_name}] cursor_diff capture error: {head_cd['error']}")
        _, head_failures = evaluate_gates(head_analysis, head_cd, args)
        for msg in head_failures:
            failures.append(f"[{head_name}] {msg}")

        if check_visual:
            if head_analysis["non_black_pct"] < min_both_nb:
                failures.append(
                    f"[{head_name}] dual-head non_black_pct "
                    f"{head_analysis['non_black_pct']:.4f}% < min {min_both_nb:.4f}%"
                )
            if head_analysis["unique_colors"] < min_both_uc:
                failures.append(
                    f"[{head_name}] dual-head unique_colors "
                    f"{head_analysis['unique_colors']} < min {min_both_uc}"
                )

    if any_assert:
        if dual_head_parity is None:
            failures.append("[dual-head] dual_head_parity missing for [gop] vs [vgpu0]")
        elif not dual_head_parity.get("comparable", False):
            reason = dual_head_parity.get("reason", "heads not comparable")
            failures.append(
                f"[dual-head] [gop] vs [vgpu0] parity not comparable: {reason}"
            )
        elif float(dual_head_parity.get("mismatch_pct", 100.0)) > max_diff_pct:
            failures.append(
                f"[dual-head] [gop] vs [vgpu0] pixel mismatch "
                f"{dual_head_parity['mismatch_pct']:.4f}% > max {max_diff_pct:.4f}% "
                f"(matching_pixels_pct={dual_head_parity.get('matching_pixels_pct', 0.0):.4f}%)"
            )

    return (len(failures) == 0, failures)


def parse_size(spec: str) -> tuple[int, int]:
    parts = spec.lower().split("x")
    if len(parts) != 2:
        raise argparse.ArgumentTypeError(f"Expected WIDTHxHEIGHT (e.g. 1280x800), got {spec!r}")
    try:
        w = int(parts[0])
        h = int(parts[1])
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid dimensions in {spec!r}") from exc
    if w <= 0 or h <= 0:
        raise argparse.ArgumentTypeError(f"Dimensions must be positive, got {spec!r}")
    return (w, h)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Capture QEMU multi-head framebuffers (`AppleGOPFramebuffer@0` VGA GOP & `vgpu0` "
            "VirtIO-GPU) over QMP and verify rendered WindowServer / Recovery Springboard pixels."
        )
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--qmp",
        type=Path,
        help="Path to QEMU QMP Unix domain socket (e.g. qmp.sock)",
    )
    src.add_argument(
        "--input-image",
        type=Path,
        help="Analyze an existing PNG/PPM framebuffer dump offline without connecting to QMP",
    )

    p.add_argument(
        "--after-image",
        type=Path,
        help="Optional second offline PNG/PPM frame for offline cursor-region diff testing",
    )
    p.add_argument(
        "--device",
        default="gop",
        help=(
            "QEMU graphic head to capture: 'gop'/'VGA' (default, console[0] AppleGOPFramebuffer@0), "
            "'vgpu0' (console[1] VirtIO-GPU 2D, requires id=vgpu0 on virtio-gpu-pci), "
            "'both' (captures both GOP and vgpu0 with dual-head parity check), or an explicit QDev id"
        ),
    )
    p.add_argument("--head", type=int, default=0, help="Graphic head index on device (default: 0)")
    p.add_argument(
        "--pmemsave-gop",
        action="store_true",
        help="Capture GOP framebuffer directly from physical VRAM (--vram-phys) via QMP pmemsave",
    )
    p.add_argument(
        "--vram-phys",
        type=lambda s: int(s, 0),
        default=0xC0000000,
        help="Physical address of UEFI GOP linear VRAM for --pmemsave-gop (default: 0xc0000000)",
    )
    p.add_argument(
        "--out-png",
        type=Path,
        help="Output PNG path for the captured (or converted) primary frame",
    )
    p.add_argument(
        "--keep-ppm",
        type=Path,
        help="Optional path to retain the raw QMP screendump PPM artifact",
    )
    p.add_argument(
        "--json-out",
        type=Path,
        help="Optional path to write the structured JSON verification report",
    )
    p.add_argument(
        "--qmp-timeout",
        type=float,
        default=10.0,
        help="QMP socket timeout in seconds (default: 10.0)",
    )

    p.add_argument(
        "--expected-size",
        type=parse_size,
        default=(DEFAULT_WIDTH, DEFAULT_HEIGHT),
        help="Expected framebuffer WxH resolution (default: 1280x800)",
    )
    p.add_argument(
        "--allow-any-size",
        action="store_true",
        help="Do not fail assertion gates when framebuffer size differs from --expected-size",
    )

    # Live cursor motion probe options
    p.add_argument(
        "--cursor-diff",
        action="store_true",
        help="Inject QMP input-send-event pointer motion and diff two consecutive frames",
    )
    p.add_argument(
        "--cursor-input-mode",
        choices=("both", "abs", "rel"),
        default="both",
        help="Pointer event type for --cursor-diff: 'abs' (tablet), 'rel' (mouse), or 'both'",
    )
    p.add_argument("--cursor-dx", type=int, default=48, help="Relative mouse dx for --cursor-diff")
    p.add_argument("--cursor-dy", type=int, default=32, help="Relative mouse dy for --cursor-diff")
    p.add_argument(
        "--cursor-abs-x",
        type=int,
        default=720,
        help="Target absolute screen X pixel (scaled to 0..32767) for --cursor-diff",
    )
    p.add_argument(
        "--cursor-abs-y",
        type=int,
        default=440,
        help="Target absolute screen Y pixel (scaled to 0..32767) for --cursor-diff",
    )
    p.add_argument(
        "--cursor-settle-ms",
        type=int,
        default=250,
        help="Milliseconds to wait after QMP input-send-event before second screendump (default: 250)",
    )
    p.add_argument(
        "--out-after-png",
        type=Path,
        help="Optional PNG path for the post-pointer-move frame during --cursor-diff",
    )

    # Assertion gates & thresholds
    p.add_argument(
        "--assert-nonblank",
        action="store_true",
        help="Exit non-zero (code 2) if frame is blank / black",
    )
    p.add_argument(
        "--assert-gui-window",
        action="store_true",
        help="Exit non-zero (code 2) unless frame exhibits rendered GUI window contrast & edges",
    )
    p.add_argument(
        "--assert-cursor-move",
        action="store_true",
        help="Exit non-zero (code 2) unless cursor-diff detects pixel movement across frames",
    )
    p.add_argument("--min-nonblack-pct", type=float, default=0.5)
    p.add_argument("--min-unique-colors", type=int, default=1)
    p.add_argument("--min-gui-nonblack-pct", type=float, default=5.0)
    p.add_argument("--min-gui-colors", type=int, default=16)
    p.add_argument("--max-center-solid-pct", type=float, default=99.2)
    p.add_argument("--min-center-contrast", type=float, default=6.0)
    p.add_argument("--min-center-edge-pct", type=float, default=0.15)
    p.add_argument(
        "--min-both-nonblack-pct",
        type=float,
        default=10.0,
        help="Minimum non-black pixel percentage required on BOTH gop and vgpu0 for --device both (default: 10.0)",
    )
    p.add_argument(
        "--min-both-unique-colors",
        type=int,
        default=250,
        help="Minimum unique RGB colors required on BOTH gop and vgpu0 for --device both (default: 250)",
    )
    p.add_argument(
        "--max-both-head-diff-pct",
        type=float,
        default=8.0,
        help="Maximum allowed pixel mismatch percentage between gop and vgpu0 for --device both (default: 8.0)",
    )
    return p


def _format_human_summary(report: dict[str, Any]) -> str:
    m = report["analysis"]
    mb = m["menubar_region"]
    cw = m["center_window_region"]
    lines = [
        (
            f"[FB-VERIFY] status={'PASS' if report['passed'] else 'FAIL'} "
            f"class={m['classification']} size={m['width']}x{m['height']} "
            f"non_black={m['non_black_pct']:.2f}% unique_colors={m['unique_colors']} "
            f"rgb_sha256={m['rgb_sha256'][:16]}..."
        ),
        (
            f"[FB-MENUBAR y=0..32] mean_lum={mb['mean_luminance']:.2f} "
            f"std_lum={mb['luminance_stddev']:.2f} colors={mb['unique_colors']} "
            f"border_grad={mb['boundary_vertical_l1_max']:.2f}"
        ),
        (
            f"[FB-CENTER x=240..1040,y=120..680] mean_lum={cw['mean_luminance']:.2f} "
            f"contrast_std={cw['luminance_stddev']:.2f} edge_density={cw['edge_density_pct']:.3f}% "
            f"dominant_fill={cw['dominant_color_pct']:.2f}% colors={cw['unique_colors']}"
        ),
    ]
    if report.get("dual_head_parity") is not None:
        dhp = report["dual_head_parity"]
        gs = dhp.get("gop_size")
        vs = dhp.get("vgpu0_size")
        gop_dim = f"{gs[0]}x{gs[1]}" if isinstance(gs, list) and len(gs) == 2 else "none"
        vgpu_dim = f"{vs[0]}x{vs[1]}" if isinstance(vs, list) and len(vs) == 2 else "none"
        gop_nb = dhp.get("gop_non_black_pct")
        vgpu_nb = dhp.get("vgpu0_non_black_pct")
        gop_nb_s = f"{gop_nb:.2f}%" if isinstance(gop_nb, (int, float)) else "n/a"
        vgpu_nb_s = f"{vgpu_nb:.2f}%" if isinstance(vgpu_nb, (int, float)) else "n/a"
        dh_line = (
            f"[FB-DUAL-HEAD] comparable={dhp.get('comparable')} "
            f"gop={gop_dim}(colors={dhp.get('gop_unique_colors')},non_black={gop_nb_s}) "
            f"vgpu0={vgpu_dim}(colors={dhp.get('vgpu0_unique_colors')},non_black={vgpu_nb_s}) "
            f"matching_pixels_pct={dhp.get('matching_pixels_pct', 0.0):.4f}% "
            f"mismatch_pct={dhp.get('mismatch_pct', 100.0):.4f}% "
            f"exact_rgb={dhp.get('exact_rgb_match')}"
        )
        if not dhp.get("comparable") and dhp.get("reason"):
            dh_line += f" reason={dhp.get('reason')!r}"
        lines.append(dh_line)
    if report.get("cursor_diff") is not None:
        cd = report["cursor_diff"]
        lines.append(
            f"[FB-CURSOR-DIFF] moved={cd.get('cursor_moved_ok')} "
            f"changed_pixels={cd.get('changed_pixels')} ({cd.get('changed_pct', 0.0):.4f}%) "
            f"bbox={cd.get('diff_bbox')}"
        )
    if report["failures"]:
        for fail in report["failures"]:
            lines.append(f"[FB-GATE-FAIL] {fail}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    exp_w, exp_h = args.expected_size

    is_both = False
    secondary_heads: dict[str, Any] = {}
    dual_head_parity: dict[str, Any] | None = None
    cursor_diff: dict[str, Any] | None = None
    cursor_diffs_by_head: dict[str, dict[str, Any] | None] = {}
    pointer_injection: dict[str, Any] | None = None
    consoles: list[dict[str, Any]] = []

    try:
        if args.input_image is not None:
            if not args.input_image.exists():
                raise QmpError(f"Input image does not exist: {args.input_image}")
            with Image.open(args.input_image) as src_im:
                primary_im = src_im.convert("RGB")
                primary_im.load()
            capture_meta: dict[str, Any] = {
                "capture_method": "offline_image",
                "input_image": str(args.input_image),
            }
            if args.out_png is not None:
                args.out_png.parent.mkdir(parents=True, exist_ok=True)
                primary_im.save(args.out_png, format="PNG")
                capture_meta["out_png"] = str(args.out_png)
                capture_meta["png_sha256"] = hashlib.sha256(args.out_png.read_bytes()).hexdigest()
            if args.after_image is not None:
                with Image.open(args.after_image) as after_src:
                    after_im = after_src.convert("RGB")
                    after_im.load()
                cursor_diff = compute_cursor_frame_diff(primary_im, after_im)
        else:
            out_png = args.out_png
            temp_out: Path | None = None
            temp_vgpu_out: Path | None = None
            if out_png is None:
                fd, raw_png = tempfile.mkstemp(prefix="rxnu_fb_", suffix=".png")
                os.close(fd)
                temp_out = Path(raw_png)
                out_png = temp_out

            try:
                with QmpSession(args.qmp, timeout_sec=args.qmp_timeout) as qmp:
                    consoles = discover_qom_consoles(qmp)

                    if args.pmemsave_gop:
                        primary_im, capture_meta = capture_gop_pmemsave_to_png(
                            qmp,
                            out_png=out_png,
                            vram_phys=args.vram_phys,
                            width=exp_w,
                            height=exp_h,
                        )
                        capture_device_for_after = "gop"
                    elif args.device.strip().lower() == "both":
                        is_both = True
                        base_stem = out_png.with_suffix("")
                        gop_png = Path(f"{base_stem}_gop.png") if args.out_png else out_png
                        gop_im, gop_meta = capture_qmp_frame_to_png(
                            qmp,
                            out_png=gop_png,
                            device="gop",
                            head=args.head,
                            keep_ppm=args.keep_ppm,
                            consoles=consoles,
                        )
                        gop_analysis = analyze_framebuffer_image(gop_im, exp_w, exp_h)
                        secondary_heads["gop"] = {
                            "capture": gop_meta,
                            "analysis": gop_analysis,
                        }

                        if args.out_png:
                            vgpu_png = Path(f"{base_stem}_vgpu0.png")
                        else:
                            temp_vgpu_out = Path(f"{out_png}_vgpu0.png")
                            vgpu_png = temp_vgpu_out

                        vgpu_im: Image.Image | None = None
                        vgpu_analysis: dict[str, Any] | None = None
                        try:
                            vgpu_im, vgpu_meta = capture_qmp_frame_to_png(
                                qmp,
                                out_png=vgpu_png,
                                device="vgpu0",
                                head=args.head,
                                consoles=consoles,
                            )
                            vgpu_analysis = analyze_framebuffer_image(vgpu_im, exp_w, exp_h)
                            secondary_heads["vgpu0"] = {
                                "capture": vgpu_meta,
                                "analysis": vgpu_analysis,
                            }
                        except QmpError as vgpu_err:
                            vgpu_im = None
                            vgpu_analysis = None
                            secondary_heads["vgpu0"] = {
                                "error": f"[vgpu0] capture error: {vgpu_err}",
                            }
                            if not args.out_png and vgpu_png.exists():
                                vgpu_png.unlink(missing_ok=True)

                        dual_head_parity = compute_dual_head_parity(
                            gop_im,
                            vgpu_im,
                            gop_analysis,
                            vgpu_analysis,
                        )

                        # Prefer whichever head has rendered GUI window content (or higher color richness)
                        if (
                            vgpu_im is not None
                            and vgpu_analysis is not None
                            and vgpu_analysis["unique_colors"] > gop_analysis["unique_colors"]
                        ):
                            primary_im = vgpu_im
                            capture_meta = secondary_heads["vgpu0"]["capture"]
                            capture_device_for_after = "vgpu0"
                        else:
                            primary_im = gop_im
                            capture_meta = gop_meta
                            capture_device_for_after = "gop"

                        if args.out_png is not None and Path(capture_meta["out_png"]) != args.out_png:
                            primary_im.save(args.out_png, format="PNG")
                            capture_meta = {
                                **capture_meta,
                                "primary_copied_to_out_png": str(args.out_png),
                            }
                    else:
                        primary_im, capture_meta = capture_qmp_frame_to_png(
                            qmp,
                            out_png=out_png,
                            device=args.device,
                            head=args.head,
                            keep_ppm=args.keep_ppm,
                            consoles=consoles,
                        )
                        capture_device_for_after = args.device

                    if args.cursor_diff:
                        w_now, h_now = primary_im.size
                        pointer_injection = send_qmp_pointer_move(
                            qmp,
                            mode=args.cursor_input_mode,
                            rel_dx=args.cursor_dx,
                            rel_dy=args.cursor_dy,
                            abs_x_px=args.cursor_abs_x,
                            abs_y_px=args.cursor_abs_y,
                            screen_w=w_now,
                            screen_h=h_now,
                        )
                        time.sleep(max(0, args.cursor_settle_ms) / 1000.0)
                        temp_after: Path | None = None
                        temp_after_vgpu: Path | None = None
                        after_png = args.out_after_png
                        if after_png is None:
                            fd2, raw_after = tempfile.mkstemp(prefix="rxnu_fb_after_", suffix=".png")
                            os.close(fd2)
                            temp_after = Path(raw_after)
                            after_png = temp_after
                        try:
                            if args.pmemsave_gop:
                                after_im, after_meta = capture_gop_pmemsave_to_png(
                                    qmp,
                                    out_png=after_png,
                                    vram_phys=args.vram_phys,
                                    width=exp_w,
                                    height=exp_h,
                                )
                                cursor_diff = compute_cursor_frame_diff(primary_im, after_im)
                                if args.out_after_png is not None:
                                    cursor_diff["after_png"] = after_meta["out_png"]
                            elif is_both:
                                after_stem = after_png.with_suffix("")
                                gop_after_png = (
                                    Path(f"{after_stem}_gop.png")
                                    if args.out_after_png is not None
                                    else after_png
                                )
                                gop_after_im, gop_after_meta = capture_qmp_frame_to_png(
                                    qmp,
                                    out_png=gop_after_png,
                                    device="gop",
                                    head=args.head,
                                    consoles=consoles,
                                )
                                gop_cd = compute_cursor_frame_diff(gop_im, gop_after_im)
                                if args.out_after_png is not None:
                                    gop_cd["after_png"] = gop_after_meta["out_png"]
                                cursor_diffs_by_head["gop"] = gop_cd
                                secondary_heads["gop"]["cursor_diff"] = gop_cd

                                if vgpu_im is not None:
                                    if args.out_after_png is not None:
                                        vgpu_after_png = Path(f"{after_stem}_vgpu0.png")
                                    else:
                                        temp_after_vgpu = Path(f"{after_png}_vgpu0.png")
                                        vgpu_after_png = temp_after_vgpu
                                    try:
                                        vgpu_after_im, vgpu_after_meta = capture_qmp_frame_to_png(
                                            qmp,
                                            out_png=vgpu_after_png,
                                            device="vgpu0",
                                            head=args.head,
                                            consoles=consoles,
                                        )
                                        vgpu_cd = compute_cursor_frame_diff(vgpu_im, vgpu_after_im)
                                        if args.out_after_png is not None:
                                            vgpu_cd["after_png"] = vgpu_after_meta["out_png"]
                                        cursor_diffs_by_head["vgpu0"] = vgpu_cd
                                        secondary_heads["vgpu0"]["cursor_diff"] = vgpu_cd
                                    except QmpError as vgpu_after_err:
                                        err_cd: dict[str, Any] = {
                                            "comparable": False,
                                            "reason": str(vgpu_after_err),
                                            "error": str(vgpu_after_err),
                                            "changed_pixels": 0,
                                            "changed_pct": 0.0,
                                            "cursor_moved_ok": False,
                                        }
                                        cursor_diffs_by_head["vgpu0"] = err_cd
                                        secondary_heads["vgpu0"]["cursor_diff"] = err_cd

                                chosen_after_im = (
                                    vgpu_after_im
                                    if (
                                        capture_device_for_after == "vgpu0"
                                        and "vgpu0" in cursor_diffs_by_head
                                        and not (cursor_diffs_by_head["vgpu0"] or {}).get("error")
                                    )
                                    else gop_after_im
                                )
                                if args.out_after_png is not None:
                                    chosen_after_im.save(args.out_after_png, format="PNG")
                                cursor_diff = cursor_diffs_by_head.get(capture_device_for_after) or gop_cd
                            else:
                                after_im, after_meta = capture_qmp_frame_to_png(
                                    qmp,
                                    out_png=after_png,
                                    device=capture_device_for_after,
                                    head=args.head,
                                    consoles=consoles,
                                )
                                cursor_diff = compute_cursor_frame_diff(primary_im, after_im)
                                if args.out_after_png is not None:
                                    cursor_diff["after_png"] = after_meta["out_png"]
                        finally:
                            if temp_after is not None and temp_after.exists():
                                temp_after.unlink(missing_ok=True)
                            if temp_after_vgpu is not None and temp_after_vgpu.exists():
                                temp_after_vgpu.unlink(missing_ok=True)
            finally:
                if temp_out is not None and temp_out.exists():
                    temp_out.unlink(missing_ok=True)
                    capture_meta.pop("out_png", None)
                    if "gop" in secondary_heads and "capture" in secondary_heads["gop"]:
                        secondary_heads["gop"]["capture"].pop("out_png", None)
                if temp_vgpu_out is not None and temp_vgpu_out.exists():
                    temp_vgpu_out.unlink(missing_ok=True)
                    if "vgpu0" in secondary_heads and "capture" in secondary_heads["vgpu0"]:
                        secondary_heads["vgpu0"]["capture"].pop("out_png", None)

    except (QmpError, OSError) as exc:
        err_report = {
            "passed": False,
            "error": str(exc),
            "failures": [str(exc)],
        }
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(err_report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(err_report, indent=2))
        print(f"[FB-VERIFY] ERROR: {exc}", file=sys.stderr)
        return EXIT_RUNTIME_ERROR

    if is_both:
        analysis = secondary_heads[capture_device_for_after]["analysis"]
        passed, failures = evaluate_dual_head_gates(
            secondary_heads,
            dual_head_parity,
            cursor_diffs_by_head if args.cursor_diff else None,
            args,
        )
    else:
        analysis = analyze_framebuffer_image(primary_im, exp_w, exp_h)
        passed, failures = evaluate_gates(analysis, cursor_diff, args)

    report: dict[str, Any] = {
        "passed": passed,
        "failures": failures,
        "qom_consoles": consoles,
        "capture": capture_meta,
        "analysis": analysis,
    }
    if secondary_heads:
        report["heads"] = secondary_heads
    if dual_head_parity is not None:
        report["dual_head_parity"] = dual_head_parity
    if pointer_injection is not None:
        report["pointer_injection"] = pointer_injection
    if cursor_diff is not None:
        report["cursor_diff"] = cursor_diff

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    print(_format_human_summary(report), file=sys.stderr)
    return EXIT_OK if passed else EXIT_ASSERTION_FAILED


if __name__ == "__main__":
    sys.exit(main())
