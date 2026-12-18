#!/usr/bin/env python3
"""QMP Session, QOM Graphic Console Discovery, Screendump/VRAM Capture & Pointer Injection."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import time
from typing import Any

from PIL import Image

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
        return ({}, {**meta, "capture_method": "qmp_screendump_default_console0"})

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
                return ({}, {**chosen, "capture_method": "qmp_screendump_default_console0"})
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
