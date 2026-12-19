#!/usr/bin/env python3
"""Embedded `panel_darwin.c` C Source & `libncurses.5.4.tbd` Stub for `devtools_disk_libpanel.py`."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from devtools_disk_sbuf import _TBD_HEADER  # noqa: E402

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

__all__ = [
    "LIBPANEL_C_SOURCE",
    "LIBPANEL_INSTALL_NAME",
    "LIBPANEL_TBD_EXPORTS",
    "LIBPANEL_VERSION",
    "MINIMAL_LIBNCURSES_54_TBD",
]
