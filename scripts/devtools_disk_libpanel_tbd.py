#!/usr/bin/env python3
"""TBD Export Definitions for `devtools_disk_libpanel_c.py` (`Phase LXV` / `M325`)."""

from __future__ import annotations
import sys
sys.dont_write_bytecode = True

_TBD_HEADER = "--- !tapi-tbd\n"

LIBPANEL_TBD_EXPORTS = (
    "_bottom_panel",
    "_del_panel",
    "_hide_panel",
    "_move_panel",
    "_new_panel",
    "_panel_above",
    "_panel_below",
    "_panel_hidden",
    "_panel_userptr",
    "_panel_window",
    "_replace_panel",
    "_set_panel_userptr",
    "_show_panel",
    "_top_panel",
    "_update_panels",
)

MINIMAL_LIBNCURSES_54_TBD = _TBD_HEADER + """tbd-version:     4
targets:         [ x86_64-macos ]
install-name:    '/usr/lib/libncurses.5.4.dylib'
current-version: 5.4
compatibility-version: 5.4
exports:
  - targets:         [ x86_64-macos ]
    symbols:         [ _getbegx, _getbegy, _getmaxx, _getmaxy,
                       _is_linetouched, _mvwin, _stdscr,
                       _touchline, _touchwin, _wnoutrefresh, _wtouchln ]
...
"""


__all__ = ["LIBPANEL_TBD_EXPORTS", "MINIMAL_LIBNCURSES_54_TBD"]
