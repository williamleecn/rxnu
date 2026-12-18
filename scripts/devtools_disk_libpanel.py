#!/usr/bin/env python3
"""Standalone Darwin 24 `libpanel.5.4.dylib` (`5.4.0`) Cross-Compiler & `panel_darwin.c` Source."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
from pathlib import Path
import subprocess
import tempfile

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from devtools_disk_macho import (  # noqa: E402
    extract_macho_exports_trie_symbols,
    inspect_macho,
    resolve_host_darwin_cross_toolchain,
    verify_codesig_all_pages,
)
from devtools_disk_sbuf import MINIMAL_LIBSYSTEM_TBD, _TBD_HEADER  # noqa: E402

LIBPANEL_INSTALL_NAME = "/usr/lib/libpanel.5.4.dylib"
LIBPANEL_VERSION = "5.4.0"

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

LIBPANEL_C_SOURCE = r"""
/*
 * Apple Darwin 24 (`MacOSX26.7.sdk/usr/include/panel.h`) standalone `libpanel.5.4.dylib`
 * (`install_name = /usr/lib/libpanel.5.4.dylib`, `current_version = 5.4.0`, `compat = 5.4.0`).
 *
 * Implements the full ncurses 5.4 doubly-linked `PANEL` z-order stack ABI (32-byte LP64
 * `struct panel`: `win`, `below`, `above`, `user`) using public `libncurses.5.4.dylib`
 * geometry/refresh entry points (`getbegy`, `getbegx`, `getmaxy`, `getmaxx`, `mvwin`,
 * `wtouchln`, `is_linetouched`, `wnoutrefresh`, `stdscr`) so zero private `WINDOW` field
 * offsets are hardcoded.
 */

typedef __SIZE_TYPE__ size_t;
typedef _Bool bool;

#define NULL  ((void *)0)
#define ERR   (-1)
#define OK    (0)
#define FALSE (0)
#define TRUE  (1)

extern void *malloc(size_t size);
extern void free(void *ptr);

typedef struct _win_st WINDOW;

typedef struct panel {
    WINDOW       *win;
    struct panel *below;
    struct panel *above;
    const void   *user;
} PANEL;

#if defined(__LP64__)
_Static_assert(sizeof(PANEL) == 32, "Darwin LP64 struct panel must be 32 bytes");
#endif

extern WINDOW *stdscr;
extern int getbegx(const WINDOW *win);
extern int getbegy(const WINDOW *win);
extern int getmaxx(const WINDOW *win);
extern int getmaxy(const WINDOW *win);
extern int mvwin(WINDOW *win, int y, int x);
extern int wtouchln(WINDOW *win, int y, int n, int changed);
extern bool is_linetouched(WINDOW *win, int line);
extern int wnoutrefresh(WINDOW *win);

static PANEL *g_bottom_panel = NULL;
static PANEL *g_top_panel = NULL;

static int panel_is_linked(const PANEL *pan) {
    if (pan == NULL) {
        return 0;
    }
    for (const PANEL *p = g_bottom_panel; p != NULL; p = p->above) {
        if (p == pan) {
            return 1;
        }
    }
    return 0;
}

static int win_bounds(const WINDOW *w, int *y0, int *y1, int *x0, int *x1) {
    if (w == NULL) {
        return 0;
    }
    int by = getbegy(w);
    int bx = getbegx(w);
    int my = getmaxy(w);
    int mx = getmaxx(w);
    if (my <= 0 || mx <= 0) {
        return 0;
    }
    *y0 = by;
    *y1 = by + my - 1;
    *x0 = bx;
    *x1 = bx + mx - 1;
    return 1;
}

static void touch_entire_window(WINDOW *w) {
    if (w == NULL) {
        return;
    }
    int my = getmaxy(w);
    if (my > 0) {
        (void)wtouchln(w, 0, my, 1);
    }
}

static void touch_overlap_on_target(WINDOW *target, int ry0, int ry1, int rx0, int rx1) {
    int ty0, ty1, tx0, tx1;
    if (!win_bounds(target, &ty0, &ty1, &tx0, &tx1)) {
        return;
    }
    int oy0 = (ry0 > ty0) ? ry0 : ty0;
    int oy1 = (ry1 < ty1) ? ry1 : ty1;
    int ox0 = (rx0 > tx0) ? rx0 : tx0;
    int ox1 = (rx1 < tx1) ? rx1 : tx1;
    if (oy0 <= oy1 && ox0 <= ox1) {
        (void)wtouchln(target, oy0 - ty0, oy1 - oy0 + 1, 1);
    }
}

static void touch_obscured_below(const PANEL *upper_bound, const WINDOW *region_win) {
    int ry0, ry1, rx0, rx1;
    if (!win_bounds(region_win, &ry0, &ry1, &rx0, &rx1)) {
        return;
    }
    if (stdscr != NULL && stdscr != region_win) {
        touch_overlap_on_target(stdscr, ry0, ry1, rx0, rx1);
    }
    const PANEL *start = (upper_bound != NULL) ? upper_bound->below : g_top_panel;
    for (const PANEL *p = start; p != NULL; p = p->below) {
        if (p->win != NULL && p->win != region_win) {
            touch_overlap_on_target(p->win, ry0, ry1, rx0, rx1);
        }
    }
}

static void unlink_visible_panel(PANEL *pan) {
    PANEL *prev = pan->below;
    PANEL *next = pan->above;
    if (prev != NULL) {
        prev->above = next;
    } else {
        g_bottom_panel = next;
    }
    if (next != NULL) {
        next->below = prev;
    } else {
        g_top_panel = prev;
    }
    pan->below = NULL;
    pan->above = NULL;
}

WINDOW *panel_window(const PANEL *pan) {
    return (pan != NULL) ? pan->win : NULL;
}

int show_panel(PANEL *pan) {
    if (pan == NULL || pan->win == NULL) {
        return ERR;
    }
    if (pan == g_top_panel) {
        touch_entire_window(pan->win);
        return OK;
    }
    if (panel_is_linked(pan)) {
        unlink_visible_panel(pan);
    }
    pan->above = NULL;
    pan->below = g_top_panel;
    if (g_top_panel != NULL) {
        g_top_panel->above = pan;
    } else {
        g_bottom_panel = pan;
    }
    g_top_panel = pan;
    touch_entire_window(pan->win);
    return OK;
}

int top_panel(PANEL *pan) {
    return show_panel(pan);
}

int hide_panel(PANEL *pan) {
    if (pan == NULL) {
        return ERR;
    }
    if (panel_is_linked(pan)) {
        touch_obscured_below(pan, pan->win);
        unlink_visible_panel(pan);
    } else {
        pan->below = NULL;
        pan->above = NULL;
    }
    return OK;
}

int bottom_panel(PANEL *pan) {
    if (pan == NULL || pan->win == NULL) {
        return ERR;
    }
    if (pan == g_bottom_panel) {
        return OK;
    }
    if (panel_is_linked(pan)) {
        int ry0, ry1, rx0, rx1;
        if (win_bounds(pan->win, &ry0, &ry1, &rx0, &rx1)) {
            for (const PANEL *p = pan->below; p != NULL; p = p->below) {
                if (p->win != NULL) {
                    touch_overlap_on_target(p->win, ry0, ry1, rx0, rx1);
                }
            }
        }
        unlink_visible_panel(pan);
    }
    pan->below = NULL;
    pan->above = g_bottom_panel;
    if (g_bottom_panel != NULL) {
        g_bottom_panel->below = pan;
    } else {
        g_top_panel = pan;
    }
    g_bottom_panel = pan;
    touch_entire_window(pan->win);
    return OK;
}

PANEL *new_panel(WINDOW *win) {
    if (win == NULL) {
        return NULL;
    }
    PANEL *pan = (PANEL *)malloc(sizeof(PANEL));
    if (pan == NULL) {
        return NULL;
    }
    pan->win = win;
    pan->below = NULL;
    pan->above = NULL;
    pan->user = NULL;
    (void)show_panel(pan);
    return pan;
}

int del_panel(PANEL *pan) {
    if (pan == NULL) {
        return ERR;
    }
    (void)hide_panel(pan);
    free(pan);
    return OK;
}

int move_panel(PANEL *pan, int starty, int startx) {
    if (pan == NULL || pan->win == NULL) {
        return ERR;
    }
    int vis = panel_is_linked(pan);
    if (vis) {
        touch_obscured_below(pan, pan->win);
    }
    if (mvwin(pan->win, starty, startx) == ERR) {
        return ERR;
    }
    if (vis) {
        touch_entire_window(pan->win);
    }
    return OK;
}

int replace_panel(PANEL *pan, WINDOW *win) {
    if (pan == NULL || win == NULL) {
        return ERR;
    }
    int vis = panel_is_linked(pan);
    if (vis) {
        touch_obscured_below(pan, pan->win);
    }
    pan->win = win;
    if (vis) {
        touch_entire_window(pan->win);
    }
    return OK;
}

PANEL *panel_above(const PANEL *pan) {
    if (pan == NULL) {
        return g_bottom_panel;
    }
    return panel_is_linked(pan) ? pan->above : NULL;
}

PANEL *panel_below(const PANEL *pan) {
    if (pan == NULL) {
        return g_top_panel;
    }
    return panel_is_linked(pan) ? pan->below : NULL;
}

int set_panel_userptr(PANEL *pan, const void *uptr) {
    if (pan == NULL) {
        return ERR;
    }
    pan->user = uptr;
    return OK;
}

const void *panel_userptr(const PANEL *pan) {
    return (pan != NULL) ? pan->user : NULL;
}

int panel_hidden(const PANEL *pan) {
    if (pan == NULL) {
        return ERR;
    }
    return panel_is_linked(pan) ? FALSE : TRUE;
}

static void propagate_touched_lines_upward(WINDOW *lower_win, const PANEL *first_upper) {
    int ly0, ly1, lx0, lx1;
    if (!win_bounds(lower_win, &ly0, &ly1, &lx0, &lx1)) {
        return;
    }
    int lrows = ly1 - ly0 + 1;
    for (int line = 0; line < lrows; line++) {
        if (!is_linetouched(lower_win, line)) {
            continue;
        }
        int screen_y = ly0 + line;
        for (const PANEL *up = first_upper; up != NULL; up = up->above) {
            int uy0, uy1, ux0, ux1;
            if (!win_bounds(up->win, &uy0, &uy1, &ux0, &ux1)) {
                continue;
            }
            int ox0 = (lx0 > ux0) ? lx0 : ux0;
            int ox1 = (lx1 < ux1) ? lx1 : ux1;
            if (screen_y >= uy0 && screen_y <= uy1 && ox0 <= ox1) {
                (void)wtouchln(up->win, screen_y - uy0, 1, 1);
            }
        }
    }
}

void update_panels(void) {
    if (stdscr != NULL) {
        propagate_touched_lines_upward(stdscr, g_bottom_panel);
    }
    for (PANEL *p = g_bottom_panel; p != NULL; p = p->above) {
        if (p->win != NULL) {
            propagate_touched_lines_upward(p->win, p->above);
        }
    }
    if (stdscr != NULL) {
        (void)wnoutrefresh(stdscr);
    }
    for (PANEL *p = g_bottom_panel; p != NULL; p = p->above) {
        if (p->win != NULL) {
            (void)wnoutrefresh(p->win);
        }
    }
}
"""


def build_standalone_libpanel_dylib(cache_dir: Path) -> bytes:
    """Compiles & links genuine `x86_64-apple-darwin24.2` `MH_DYLIB` `/usr/lib/libpanel.5.4.dylib` (`5.4.0`) with ad-hoc SHA-256 `CS_CodeDirectory`."""
    cached_p = cache_dir / "libpanel-5.4.0-x86_64-darwin24.dylib"
    src_digest = hashlib.sha256(LIBPANEL_C_SOURCE.encode("utf-8")).hexdigest()[:16]
    stamp_p = cache_dir / "libpanel-5.4.0-x86_64-darwin24.dylib.sha256"
    if cached_p.exists() and stamp_p.exists() and stamp_p.read_text(encoding="utf-8").strip() == src_digest:
        raw = cached_p.read_bytes()
        if verify_codesig_all_pages(raw) and set(LIBPANEL_TBD_EXPORTS).issubset(extract_macho_exports_trie_symbols(raw)):
            return raw

    clang_bin, ld_cmd = resolve_host_darwin_cross_toolchain()

    with tempfile.TemporaryDirectory(prefix="rxnu_libpanel_build_") as td:
        td_p = Path(td)
        c_file = td_p / "panel_darwin.c"
        o_file = td_p / "panel_darwin.o"
        out_dylib = td_p / "libpanel.5.4.dylib"
        sdk_lib = td_p / "usr" / "lib"
        sdk_lib.mkdir(parents=True, exist_ok=True)
        c_file.write_text(LIBPANEL_C_SOURCE, encoding="utf-8")
        (sdk_lib / "libSystem.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libSystem.B.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libncurses.5.4.tbd").write_text(MINIMAL_LIBNCURSES_54_TBD, encoding="utf-8")
        (sdk_lib / "libncurses.tbd").write_text(MINIMAL_LIBNCURSES_54_TBD, encoding="utf-8")

        subprocess.run(
            [
                clang_bin, "--target=x86_64-apple-darwin24.2", "-mmacosx-version-min=15.0",
                "-O2", "-fPIC", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror",
                "-c", str(c_file), "-o", str(o_file),
            ],
            check=True,
        )
        subprocess.run(
            [
                *ld_cmd, "-arch", "x86_64", "-platform_version", "macos", "15.0.0", "26.7.3",
                "-dylib", "-install_name", LIBPANEL_INSTALL_NAME,
                "-current_version", LIBPANEL_VERSION, "-compatibility_version", LIBPANEL_VERSION,
                "-adhoc_codesign", "-syslibroot", str(td_p), "-L", str(sdk_lib),
                "-lncurses.5.4", "-lSystem", str(o_file), "-o", str(out_dylib),
            ],
            check=True,
        )
        raw = out_dylib.read_bytes()

    info = inspect_macho(raw)
    if info["filetype"] != 6 or info["id_dylib"] != LIBPANEL_INSTALL_NAME or info["codesig"] is None:
        raise RuntimeError(f"Unexpected libpanel.5.4.dylib Mach-O metadata: {info}")
    if set(info["load_dylibs"]) != {"/usr/lib/libncurses.5.4.dylib", "/usr/lib/libSystem.B.dylib"}:
        raise RuntimeError(f"Unexpected libpanel.5.4.dylib LC_LOAD_DYLIB list: {info['load_dylibs']}")
    if not verify_codesig_all_pages(raw):
        raise RuntimeError("Ad-hoc CS_CodeDirectory SHA-256 verification failed on libpanel.5.4.dylib")
    exported = extract_macho_exports_trie_symbols(raw)
    missing_syms = sorted(set(LIBPANEL_TBD_EXPORTS) - exported)
    if missing_syms:
        raise RuntimeError(f"libpanel.5.4.dylib missing required MacOSX26.7.sdk exports: {missing_syms}")

    cached_p.write_bytes(raw)
    stamp_p.write_text(src_digest + "\n", encoding="utf-8")
    return raw
