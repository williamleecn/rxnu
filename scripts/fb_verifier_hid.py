#!/usr/bin/env python3
"""QMP Pointer Move Helper for `fb_verifier_qmp.py` (`Phase LXV` / `M325`)."""

from __future__ import annotations
import sys
sys.dont_write_bytecode = True
import time
from pathlib import Path
from typing import Any
from fb_verifier_qmp import DEFAULT_HEIGHT, DEFAULT_WIDTH, QmpSession, TABLET_ABS_MAX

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

__all__ = ["send_qmp_pointer_move"]
