/* SPDX-License-Identifier: MIT */
/* nano.c — minimal nano-like text editor (Phase V V-4, v2).
 *
 * v2 — UTF-8 read + grapheme-cluster cursor + cell-width-aware render
 * via libgrapheme (vendored under scripts/loadables/_libgrapheme/).
 * Cursor is byte index into current line; screen column is derived per
 * render frame via grapheme walk + bgr_cell_width(). Editing ops
 * (insert / delete / split / join) operate on byte ranges aligned to
 * cluster boundaries.
 *
 * Composes termraw for raw mode + cursor escapes. The generic Phase
 * V primitives (buf/undo/clip) ship for scripted editing
 * and TUI reuse; interactive nano uses the same byte-indexed
 * operation model on an internal piece table so grapheme-aware
 * per-keystroke editing stays fast.
 *
 * Key bindings:
 *   ^O/^S   Save
 *   ^X      Exit
 *   ^K      Cut current line or marked region into the yank ring
 *   ^U      Paste cut buffer
 *   ^G      Help (prints to status line)
 *   ^J/M-J  Justify paragraph or marked lines / whole buffer
 *   ^T      Spell check through an explicit word-list helper
 *   ^]      Complete the word before the cursor (repeat to cycle)
 *   ^Z      Undo
 *   ^Y/M-E  Redo
 *   M-W     Toggle soft-wrap rendering
 *   M-{ / M-} Rotate older/newer yank-ring entries
 *   ←→↑↓    Cursor movement (up/down keep the screen column)
 *   Home/End — start / end of line
 *   PgUp/Dn  — viewport navigation
 *   Backspace — delete char before cursor (joins lines if at col 0)
 *   Enter   — split line at cursor
 *   printable byte — insert at cursor
 *
 * Usage:  nano [-r N] [-M] [--speller=CMD] [FILE]
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <fcntl.h>
#include <dirent.h>
#include <regex.h>
#include <signal.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/wait.h>
#include <poll.h>
#include <time.h>
#include <ctype.h>
#include <pwd.h>
#include <strings.h>
#include <wchar.h>
#include <wctype.h>

#include "loadables.h"
#include "free-list.h"
#include "env.h"
#include "order.h"
#include "gnu-longopt.h"

extern char **environ;

/* libgrapheme (vendored, flattened by patch-bash-loadables.sh). */
#include "_libgrapheme_grapheme.h"
#include "_libgrapheme_util.h"

/* ---- piece-table buffer ---- */

typedef enum { BN_PT_ORIG = 0, BN_PT_ADD = 1 } bn_pt_source;

typedef struct {
    bn_pt_source source;
    size_t offset;
    size_t length;
    size_t line_count;
} bn_pt_piece;

typedef struct {
    bn_pt_piece *pieces;
    size_t n_pieces;
    size_t total_len;
    size_t total_lines;
    int dirty;
    /* The edit that led from this state to the next one: [e_start,
       e_start + e_old) became e_new bytes.  Lets undo/redo carry the mark. */
    int e_valid;
    size_t e_start, e_old, e_new;
    /* What that edit was, and where the cursor stood before and after it. */
    int kind;
    size_t cur_before, cur_after;
} bn_pt_snapshot;

typedef struct {
    bn_pt_snapshot *v;
    size_t n;
    size_t cap;
} bn_pt_stack;

typedef struct {
    char *original;
    size_t original_len;
    char *add;
    size_t add_len;
    size_t add_cap;
    bn_pt_piece *pieces;
    size_t n_pieces;
    size_t pieces_cap;
    size_t total_len;
    size_t total_lines;
    int dirty;
} bn_pt_buffer;

/* ---- render line cache ---- */

typedef struct bn_line_s {
    char *data;
    size_t len;
    size_t cap;
    size_t abs;       /* absolute byte offset of line start in piece table */
    size_t *cluster_starts;
    size_t cluster_count;
    size_t cluster_cap;
    int anchor;       /* the user has put an anchor here */
} bn_line;

/* ---- forward decls (definitions follow further down; v2 helpers used
   by bn_render are otherwise out-of-order) ---- */
static bn_line *bn_curline (void);
static void bn_clamp_cx (void);
static long bn_screen_col (const char *s, size_t len, long byte_idx);
static long bn_grapheme_next (const char *s, size_t len, long byte_idx);
static long bn_grapheme_prev (const char *s, size_t len, long byte_idx);
static long bn_line_grapheme_prev (bn_line *L, long byte_idx);

typedef struct {
    bn_pt_buffer pt;       /* Stage 16 v1: authoritative piece table. */
    bn_pt_stack undo;
    bn_pt_stack redo;
    bn_line *lines;
    size_t n_lines;
    size_t cap;
    char *path;            /* file name */
    int dirty;
    int had_trailing_nl;
} bn_buf;

static bn_buf bn_b;        /* the singleton editor buffer */

/* What was cut or copied last. */
static char *bn_clip = NULL;
static size_t bn_clip_len = 0;

/* terminal */
static int bn_rows = 24, bn_cols = 80;
static long bn_cy = 0, bn_cx = 0;       /* cursor in buffer coords */
static long bn_view_top = 0;
static long bn_view_left = 0;           /* Stage 4 — horizontal scroll */
static int bn_softwrap = 0;             /* G03 — render overlong lines in chunks */
static char bn_status[256] = "";
static int bn_status_low = 0;           /* not told: 1 without title or with the small bar, 2 only with that bar */
static int bn_status_more = 0;          /* more trouble than this one message */
static int bn_status_error = 0;         /* trouble: 1 not yet seen, 2 on the screen */
static int bn_status_until = 0;         /* clear after N more keypresses */
static volatile sig_atomic_t bn_winch_pending = 0;
static struct sigaction bn_old_winch;
static int bn_winch_installed = 0;
/* SIGHUP or SIGTERM received during a session (0 if none). */
static volatile sig_atomic_t bn_term_signal = 0;

/* Stage 44.D — mark + selection state. Set by Esc-A (M-A); ^K
   cuts from mark to cursor when active, M-^ copies without cut. Marked
   regions are byte spans and may cross line boundaries. */
static int  bn_mark_active = 0;
static long bn_mark_cy = 0, bn_mark_cx = 0;

/* Stage 7.E — tree-sitter highlight overlay. Detected from filename
   extension on bn_load; NULL means "no highlighting".  The ts companion
   keeps the parse tree between frames and reparses incrementally after
   edits (bashts_sgr_range), and colours are resolved only for the lines
   on screen plus a screen above and below.  The window is cached by
   bn_text_rev, so cursor-only repaints reuse it, as GNU nano does
   colour work only when text changes.  A reparse gets bn_hl_budget_us
   per frame: tree-sitter-bash cannot reuse the statements after an
   edit, so in a large script it costs the rest of the file.  A frame
   that runs out is drawn from the edited old tree (bn_hl_pending), and
   the main loop finishes the parse in slices while no key is waiting,
   then redraws with the settled colours. */
static const char *bn_lang = NULL;
static unsigned long bn_text_rev = 1;
#define BN_HL_BUDGET_US 25000L
#define BN_HL_SLICE_US  10000L
static long bn_hl_budget_us = BN_HL_BUDGET_US;  /* < 0: parse to the end */
static int bn_hl_pending = 0;

typedef struct {
    const char *lang;
    unsigned long rev;
    size_t lo, hi;              /* buffer bytes covered by sgr_at */
    const char **sgr_at;        /* sgr_at[b - lo], NULL = uncoloured */
    void *ts_state;             /* tree and source kept by ts.c */
} bn_highlight_cache;

static bn_highlight_cache bn_hl_cache;

/* Selftests exercise exact piece-table writes; an editing session sets this
   to nano's default unless --nonewlines is given. */
static int bn_nonewlines = 1;
static char *bn_pt_flatten (const bn_pt_buffer *b, size_t *out_len);

/* Defined in ts.c (the required ts companion); both end up in
   libbuiltins.a, so cross-file calls resolve at link time. */
extern int bashts_compute_sgr_map (const char *lang, const char *src,
                                   size_t srclen, const char **sgr_at);
extern int bashts_sgr_range (void **state, const char *lang, const char *src,
                             size_t srclen, size_t lo, size_t hi,
                             const char **sgr_at);
extern int bashts_sgr_range_budget (void **state, const char *lang,
                                    const char *src, size_t srclen,
                                    size_t lo, size_t hi, const char **sgr_at,
                                    long budget_us, int *pending);
extern int bashts_sgr_continue (void **state, long budget_us);
extern void bashts_sgr_state_free (void **state);

static void
bn_detect_language (const char *path)
{
    bn_lang = NULL;
    if (!path) return;
    const char *dot = strrchr (path, '.');
    if (!dot || dot == path) return;
    if      (!strcmp (dot, ".json"))     bn_lang = "json";
    else if (!strcmp (dot, ".toml"))     bn_lang = "toml";
    else if (!strcmp (dot, ".sh")
          || !strcmp (dot, ".bash"))     bn_lang = "bash";
    else if (!strcmp (dot, ".md")
          || !strcmp (dot, ".markdown")) bn_lang = "markdown";
}

/* Drop the colour window (text changed); the parse tree is kept. */
static void
bn_highlight_cache_clear (void)
{
    free (bn_hl_cache.sgr_at);
    bn_hl_cache.sgr_at = NULL;
    bn_hl_cache.lang = NULL;
    bn_hl_cache.rev = 0;
    bn_hl_cache.lo = bn_hl_cache.hi = 0;
}

/* Drop everything, including the parse tree (end of session). */
static void
bn_highlight_release (void)
{
    bn_highlight_cache_clear ();
    bashts_sgr_state_free (&bn_hl_cache.ts_state);
    bn_hl_pending = 0;
}

/* Spend up to SLICE_US on a reparse left pending by a frame.  Returns 1
   when it settled (or failed) and the screen should be redrawn. */
static int
bn_highlight_idle (long slice_us)
{
    if (!bn_hl_pending) return 0;
    int r = bn_hl_cache.ts_state ? bashts_sgr_continue (&bn_hl_cache.ts_state, slice_us) : -1;
    if (r == 0) return 0;
    bn_hl_pending = 0;
    bn_highlight_cache_clear ();
    return 1;
}

/* Make sgr_at cover the buffer bytes [LO, HI).  Returns 0 when colours
   are available, -1 otherwise (no language, or a parse failure: the
   text is then drawn uncoloured). */
static int
bn_highlight_cache_ensure (size_t lo, size_t hi)
{
    if (!bn_lang) {
        bn_highlight_release ();
        return -1;
    }
    if (bn_hl_cache.sgr_at && bn_hl_cache.lang == bn_lang
        && bn_hl_cache.rev == bn_text_rev
        && bn_hl_cache.lo <= lo && hi <= bn_hl_cache.hi)
        return 0;
    bn_highlight_cache_clear ();
    if (hi <= lo) return -1;
    size_t len = 0;
    char *src = bn_pt_flatten (&bn_b.pt, &len);
    if (!src) return -1;
    if (hi > len) hi = len;
    const char **map = hi > lo ? calloc (hi - lo, sizeof *map) : NULL;
    int pending = 0;
    int rc = map ? bashts_sgr_range_budget (&bn_hl_cache.ts_state, bn_lang, src, len,
                                            lo, hi, map, bn_hl_budget_us, &pending) : -1;
    free (src);
    bn_hl_pending = rc == 0 && pending;
    if (rc < 0) { free (map); return -1; }
    bn_hl_cache.sgr_at = map;
    bn_hl_cache.lang = bn_lang;
    bn_hl_cache.rev = bn_text_rev;
    bn_hl_cache.lo = lo;
    bn_hl_cache.hi = hi;
    return 0;
}

static struct termios bn_saved_tio;
static int bn_tio_saved = 0;

/* ---- helpers ---- */

static void
bn_set_status (const char *fmt, ...)
{
    va_list ap;
    if (bn_status_error == 1 && bn_status[0]) return;
    bn_status_error = bn_status_low = bn_status_more = 0;
    va_start (ap, fmt);
    vsnprintf (bn_status, sizeof bn_status, fmt, ap);
    va_end (ap);
    bn_status_until = 20;
}

/* A message that is not told when the screen is to be plain. */
#define nq_quiet(...) (bn_set_status (__VA_ARGS__), bn_status_low = !bn_status_error)

static void nq_alert (const char *format, ...);
static void nq_clear (void);

static void
bn_clip_take (char *data, size_t len)
{
    free (bn_clip);
    bn_clip = data;
    bn_clip_len = data ? len : 0;
}

static int
bn_line_ensure (bn_line *L, size_t need)
{
    if (L->cap >= need) return 0;
    size_t nc = L->cap ? L->cap : 64;
    while (nc < need) nc *= 2;
    char *nb = realloc (L->data, nc);
    if (!nb) return -1;
    L->data = nb;
    L->cap = nc;
    return 0;
}

static void
bn_line_cluster_cache_free (bn_line *L)
{
    free (L->cluster_starts);
    L->cluster_starts = NULL;
    L->cluster_count = 0;
    L->cluster_cap = 0;
}

static int
bn_line_cluster_cache_reserve (bn_line *L, size_t need)
{
    if (L->cluster_cap >= need) return 0;
    size_t nc = L->cluster_cap ? L->cluster_cap : 64;
    while (nc < need) nc *= 2;
    size_t *ns = realloc (L->cluster_starts, nc * sizeof *ns);
    if (!ns) return -1;
    L->cluster_starts = ns;
    L->cluster_cap = nc;
    return 0;
}

static int
bn_line_cluster_cache_build (bn_line *L)
{
    if (!L || L->cluster_count || L->len == 0) return 0;
    size_t pos = 0;
    while (pos < L->len) {
        if (bn_line_cluster_cache_reserve (L, L->cluster_count + 1) < 0) {
            bn_line_cluster_cache_free (L);
            return -1;
        }
        L->cluster_starts[L->cluster_count++] = pos;
        size_t adv = grapheme_next_character_break_utf8 (L->data + pos,
                                                         L->len - pos);
        if (adv == 0) adv = 1;
        pos += adv;
    }
    return 0;
}

static size_t
bn_pt_count_nl (const char *s, size_t n)
{
    if (n == 0) return 0;  /* deletion may pass a NULL insertion */
    size_t c = 0;
    const char *end = s + n, *p = s;
    while (p < end && (p = memchr (p, '\n', (size_t) (end - p))) != NULL) {
        c++;
        p++;
    }
    return c;
}

static const char *
bn_pt_piece_data (const bn_pt_buffer *b, const bn_pt_piece *p)
{
    return p->source == BN_PT_ORIG ? b->original + p->offset : b->add + p->offset;
}

static void
bn_pt_free (bn_pt_buffer *b)
{
    free (b->original);
    free (b->add);
    free (b->pieces);
    memset (b, 0, sizeof *b);
}

static void
bn_pt_stack_free (bn_pt_stack *s)
{
    for (size_t i = 0; i < s->n; i++)
        free (s->v[i].pieces);
    free (s->v);
    memset (s, 0, sizeof *s);
}

static int
bn_pt_reserve_pieces (bn_pt_buffer *b, size_t need)
{
    if (b->pieces_cap >= need) return 0;
    size_t nc = b->pieces_cap ? b->pieces_cap * 2 : 8;
    while (nc < need) nc *= 2;
    bn_pt_piece *np = realloc (b->pieces, nc * sizeof *np);
    if (!np) return -1;
    b->pieces = np;
    b->pieces_cap = nc;
    return 0;
}

static int
bn_pt_reserve_add (bn_pt_buffer *b, size_t need)
{
    if (b->add_cap >= need) return 0;
    size_t nc = b->add_cap ? b->add_cap * 2 : 1024;
    while (nc < need) nc *= 2;
    char *na = realloc (b->add, nc);
    if (!na) return -1;
    b->add = na;
    b->add_cap = nc;
    return 0;
}

static void
bn_pt_recount (bn_pt_buffer *b)
{
    b->total_len = 0;
    b->total_lines = 0;
    for (size_t i = 0; i < b->n_pieces; i++) {
        b->total_len += b->pieces[i].length;
        b->total_lines += b->pieces[i].line_count;
    }
}

static int
bn_pt_init_text (bn_pt_buffer *b, const char *data, size_t len)
{
    bn_pt_free (b);
    if (len) {
        b->original = malloc (len);
        if (!b->original) { bn_pt_free (b); return -1; }
        memcpy (b->original, data, len);
        b->original_len = len;
        if (bn_pt_reserve_pieces (b, 1) < 0) { bn_pt_free (b); return -1; }
        b->pieces[0].source = BN_PT_ORIG;
        b->pieces[0].offset = 0;
        b->pieces[0].length = len;
        b->pieces[0].line_count = bn_pt_count_nl (data, len);
        b->n_pieces = 1;
    }
    b->total_len = len;
    b->total_lines = bn_pt_count_nl (data, len);
    b->dirty = 0;
    return 0;
}

static int
bn_pt_find_piece (const bn_pt_buffer *b, size_t pos, size_t *idx, size_t *inner)
{
    size_t cur = 0;
    for (size_t i = 0; i < b->n_pieces; i++) {
        size_t next = cur + b->pieces[i].length;
        if (pos < next) {
            *idx = i;
            *inner = pos - cur;
            return 0;
        }
        cur = next;
    }
    *idx = b->n_pieces;
    *inner = 0;
    return pos == b->total_len ? 0 : -1;
}

static int
bn_pt_replace_span_raw (bn_pt_buffer *b, size_t start, size_t end,
                        const char *ins, size_t ins_len)
{
    if (start > end || end > b->total_len) return -1;

    /* Typing appends to the add buffer one cluster at a time.  When the
       insertion point is the end of the piece that holds the most recent
       append, extend that piece instead of splitting in a new one, so a
       typed run stays one piece and undo snapshots stay small.  Snapshots
       hold their own copies of piece lengths and the add buffer is
       append-only, so earlier states are unaffected. */
    if (start == end && ins_len && start > 0) {
        size_t cur = 0;
        for (size_t i = 0; i < b->n_pieces; i++) {
            cur += b->pieces[i].length;
            if (cur < start) continue;
            bn_pt_piece *p = &b->pieces[i];
            if (cur == start && p->source == BN_PT_ADD
                && p->offset + p->length == b->add_len) {
                if (bn_pt_reserve_add (b, b->add_len + ins_len) < 0) return -1;
                memcpy (b->add + b->add_len, ins, ins_len);
                b->add_len += ins_len;
                size_t nl = bn_pt_count_nl (ins, ins_len);
                p->length += ins_len;
                p->line_count += nl;
                b->total_len += ins_len;
                b->total_lines += nl;
                b->dirty = 1;
                return 0;
            }
            break;
        }
    }

    size_t si, so, ei, eo;
    if (bn_pt_find_piece (b, start, &si, &so) < 0) return -1;
    if (bn_pt_find_piece (b, end, &ei, &eo) < 0) return -1;

    /* A split piece's line count is derived from the smaller side, so an
       edit at the edge of a large piece does not rescan the whole of it. */
    bn_pt_piece newp[3];
    size_t nn = 0;
    if (si < b->n_pieces && so > 0) {
        const bn_pt_piece *old = &b->pieces[si];
        const char *d = bn_pt_piece_data (b, old);
        newp[nn] = *old;
        newp[nn].length = so;
        newp[nn].line_count = so <= old->length - so
            ? bn_pt_count_nl (d, so)
            : old->line_count - bn_pt_count_nl (d + so, old->length - so);
        nn++;
    }
    if (ins_len) {
        if (bn_pt_reserve_add (b, b->add_len + ins_len) < 0) return -1;
        size_t off = b->add_len;
        memcpy (b->add + off, ins, ins_len);
        b->add_len += ins_len;
        newp[nn].source = BN_PT_ADD;
        newp[nn].offset = off;
        newp[nn].length = ins_len;
        newp[nn].line_count = bn_pt_count_nl (ins, ins_len);
        nn++;
    }
    if (ei < b->n_pieces && eo < b->pieces[ei].length) {
        const bn_pt_piece *old = &b->pieces[ei];
        const char *d = bn_pt_piece_data (b, old);
        newp[nn] = *old;
        newp[nn].offset += eo;
        newp[nn].length -= eo;
        newp[nn].line_count = eo <= old->length - eo
            ? old->line_count - bn_pt_count_nl (d, eo)
            : bn_pt_count_nl (d + eo, old->length - eo);
        nn++;
    }

    size_t remove_start = si;
    size_t remove_end = (end == b->total_len) ? b->n_pieces : ei + 1;
    if (start == b->total_len)
        remove_start = remove_end = b->n_pieces;
    size_t remove_n = remove_end - remove_start;
    size_t new_count = b->n_pieces - remove_n + nn;
    if (bn_pt_reserve_pieces (b, new_count) < 0) return -1;
    if (remove_end < b->n_pieces && remove_start + nn != remove_end) {
        memmove (b->pieces + remove_start + nn, b->pieces + remove_end,
                 (b->n_pieces - remove_end) * sizeof *b->pieces);
    }
    if (nn)
        memcpy (b->pieces + remove_start, newp, nn * sizeof *newp);
    b->n_pieces = new_count;
    bn_pt_recount (b);
    b->dirty = 1;
    return 0;
}

static int
bn_pt_snapshot_push (bn_pt_stack *stack, const bn_pt_buffer *b)
{
    if (stack->n == stack->cap) {
        size_t nc = stack->cap ? stack->cap * 2 : 16;
        bn_pt_snapshot *nv = realloc (stack->v, nc * sizeof *nv);
        if (!nv) return -1;
        stack->v = nv;
        stack->cap = nc;
    }
    bn_pt_snapshot *s = &stack->v[stack->n++];
    memset (s, 0, sizeof *s);
    if (b->n_pieces) {
        s->pieces = malloc (b->n_pieces * sizeof *s->pieces);
        if (!s->pieces) { stack->n--; return -1; }
        memcpy (s->pieces, b->pieces, b->n_pieces * sizeof *s->pieces);
    }
    s->n_pieces = b->n_pieces;
    s->total_len = b->total_len;
    s->total_lines = b->total_lines;
    s->dirty = b->dirty;
    return 0;
}

static int
bn_pt_snapshot_pop (bn_pt_stack *stack, bn_pt_buffer *b)
{
    if (stack->n == 0) return -1;
    bn_pt_snapshot s = stack->v[--stack->n];
    if (bn_pt_reserve_pieces (b, s.n_pieces) < 0) return -1;
    if (s.n_pieces)
        memcpy (b->pieces, s.pieces, s.n_pieces * sizeof *b->pieces);
    b->n_pieces = s.n_pieces;
    b->total_len = s.total_len;
    b->total_lines = s.total_lines;
    b->dirty = s.dirty;
    free (s.pieces);
    return 0;
}

static char *
bn_pt_flatten_range (const bn_pt_buffer *b, size_t start, size_t end,
                     size_t *out_len)
{
    if (start > end || end > b->total_len) return NULL;
    size_t len = end - start;
    char *out = malloc (len + 1);
    if (!out) return NULL;
    size_t copied = 0, cur = 0;
    for (size_t i = 0; i < b->n_pieces && copied < len; i++) {
        size_t p_start = cur;
        size_t p_end = cur + b->pieces[i].length;
        if (p_end > start && p_start < end) {
            size_t lo = start > p_start ? start - p_start : 0;
            size_t hi = end < p_end ? end - p_start : b->pieces[i].length;
            size_t n = hi - lo;
            memcpy (out + copied, bn_pt_piece_data (b, &b->pieces[i]) + lo, n);
            copied += n;
        }
        cur = p_end;
    }
    out[copied] = '\0';
    if (out_len) *out_len = copied;
    return out;
}

static char *
bn_pt_flatten (const bn_pt_buffer *b, size_t *out_len)
{
    return bn_pt_flatten_range (b, 0, b->total_len, out_len);
}

static int
bn_lines_grow (size_t want)
{
    if (bn_b.cap >= want) return 0;
    size_t nc = bn_b.cap ? bn_b.cap : 32;
    while (nc < want) nc *= 2;
    bn_line *nl = realloc (bn_b.lines, nc * sizeof (bn_line));
    if (!nl) return -1;
    bn_b.lines = nl;
    bn_b.cap = nc;
    return 0;
}

static int
bn_insert_blank (size_t at)
{
    if (at > bn_b.n_lines) return -1;
    if (bn_lines_grow (bn_b.n_lines + 1) < 0) return -1;
    if (at < bn_b.n_lines) {
        memmove (bn_b.lines + at + 1, bn_b.lines + at,
                 (bn_b.n_lines - at) * sizeof (bn_line));
    }
    bn_b.lines[at].data = NULL;
    bn_b.lines[at].len = 0;
    bn_b.lines[at].cap = 0;
    bn_b.lines[at].abs = 0;
    bn_b.lines[at].cluster_starts = NULL;
    bn_b.lines[at].cluster_count = 0;
    bn_b.lines[at].cluster_cap = 0;
    bn_b.lines[at].anchor = 0;
    bn_b.n_lines++;
    bn_b.dirty = 1;
    return 0;
}

static void
bn_free_lines (void)
{
    for (size_t i = 0; i < bn_b.n_lines; i++) {
        free (bn_b.lines[i].data);
        bn_line_cluster_cache_free (&bn_b.lines[i]);
    }
    free (bn_b.lines);
    bn_b.lines = NULL;
    bn_b.n_lines = 0;
    bn_b.cap = 0;
}

/* Line start offsets are shifted lazily.  Lines at index bn_shift_from and
   later store their offset minus bn_shift_delta (modular arithmetic), so an
   edit only rewrites the offsets between its own line and the previous
   edit's, instead of every line below it. */
static size_t bn_shift_from = 0;
static size_t bn_shift_delta = 0;

static size_t
bn_labs (size_t i)
{
    return bn_b.lines[i].abs + (bn_shift_delta && i >= bn_shift_from ? bn_shift_delta : 0);
}

static void
bn_shift_range (size_t a, size_t b, size_t d)
{
    for (size_t i = a; i < b; i++)
        bn_b.lines[i].abs += d;
}

static int
bn_sync_lines_from_pt (void)
{
    bn_highlight_cache_clear ();
    bn_text_rev++;
    size_t flat_len = 0;
    char *flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    if (!flat) return -1;

    size_t anchors[64], n_anchors = 0;
    for (size_t i = 0; i < bn_b.n_lines && n_anchors < 64; i++) if (bn_b.lines[i].anchor) anchors[n_anchors++] = i;
    bn_free_lines ();
    bn_shift_from = 0;
    bn_shift_delta = 0;
    bn_b.had_trailing_nl = flat_len > 0 && flat[flat_len - 1] == '\n';
    size_t start = 0;
    for (size_t i = 0; i < flat_len; i++) {
        if (flat[i] != '\n') continue;
        if (bn_insert_blank (bn_b.n_lines) < 0) { free (flat); return -1; }
        bn_line *L = &bn_b.lines[bn_b.n_lines - 1];
        size_t n = i - start;
        L->abs = start;
        if (n && bn_line_ensure (L, n) < 0) { free (flat); return -1; }
        if (n) memcpy (L->data, flat + start, n);
        L->len = n;
        start = i + 1;
    }
    if (start < flat_len || flat_len == 0 || bn_b.had_trailing_nl) {
        if (bn_insert_blank (bn_b.n_lines) < 0) { free (flat); return -1; }
        bn_line *L = &bn_b.lines[bn_b.n_lines - 1];
        size_t n = flat_len - start;
        L->abs = start;
        if (n && bn_line_ensure (L, n) < 0) { free (flat); return -1; }
        if (n) memcpy (L->data, flat + start, n);
        L->len = n;
    }
    for (size_t i = 0; i < n_anchors; i++) if (anchors[i] < bn_b.n_lines) bn_b.lines[anchors[i]].anchor = 1;
    bn_b.dirty = bn_b.pt.dirty;
    free (flat);
    return 0;
}

/* Index of the render line holding absolute offset POS: the last line whose
   start is at or before POS.  A line's trailing newline belongs to it. */
static size_t
bn_line_of_abs (size_t pos)
{
    if (bn_b.n_lines == 0) return 0;
    size_t lo = 0, hi = bn_b.n_lines;
    while (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2;
        if (bn_labs (mid) <= pos) lo = mid;
        else hi = mid;
    }
    return lo;
}

/* Update the render-line cache for one piece-table replacement of
   [start, end) by INS, instead of flattening and re-splitting the whole
   buffer.  Only the lines the span touches are rebuilt; later lines shift
   their start offsets.  The cache stays equal to the text split on '\n',
   which is what bn_sync_lines_from_pt produces. */
static int
bn_lines_apply_edit (size_t start, size_t end, const char *ins, size_t ins_len)
{
    if (bn_b.n_lines == 0) return bn_sync_lines_from_pt ();
    bn_highlight_cache_clear ();
    bn_text_rev++;
    size_t ls = bn_line_of_abs (start), le = bn_line_of_abs (end);
    bn_line *Ls = &bn_b.lines[ls], *Le = &bn_b.lines[le];
    size_t base_abs = bn_labs (ls);
    size_t head = start - base_abs;
    size_t tail_off = end - bn_labs (le);
    if (head > Ls->len || tail_off > Le->len) return bn_sync_lines_from_pt ();
    size_t tail = Le->len - tail_off;
    size_t region_len = head + ins_len + tail;
    char *region = malloc (region_len + 1);
    if (!region) return -1;
    if (head) memcpy (region, Ls->data, head);
    if (ins_len) memcpy (region + head, ins, ins_len);
    if (tail) memcpy (region + head + ins_len, Le->data + tail_off, tail);

    size_t k = 1 + bn_pt_count_nl (ins, ins_len);
    size_t old_n = le - ls + 1;
    int anchor = 0;
    for (size_t i = ls; i <= le; i++) {
        anchor |= bn_b.lines[i].anchor;
        free (bn_b.lines[i].data);
        bn_line_cluster_cache_free (&bn_b.lines[i]);
    }
    if (k > old_n && bn_lines_grow (bn_b.n_lines + (k - old_n)) < 0) {
        /* The freed lines must not be reached again; rebuild from scratch. */
        for (size_t i = ls; i <= le; i++)
            memset (&bn_b.lines[i], 0, sizeof bn_b.lines[i]);
        free (region);
        return bn_sync_lines_from_pt ();
    }
    /* Fold the pending shift so that, after this edit, one marker at the
       first line below it carries both the old and the new delta: lines
       between the previous marker and this edit are fixed up directly. */
    size_t removed = end - start;
    size_t pend = bn_shift_delta;
    if (pend) {
        if (bn_shift_from < ls)
            bn_shift_range (bn_shift_from, ls, pend);
        else if (bn_shift_from > le + 1)
            bn_shift_range (le + 1, bn_shift_from < bn_b.n_lines ? bn_shift_from : bn_b.n_lines,
                            (size_t) 0 - pend);
    }
    bn_shift_delta = pend + ins_len - removed;
    bn_shift_from = ls + k;
    if (k != old_n && le + 1 < bn_b.n_lines)
        memmove (bn_b.lines + ls + k, bn_b.lines + le + 1,
                 (bn_b.n_lines - le - 1) * sizeof (bn_line));
    bn_b.n_lines = bn_b.n_lines - old_n + k;

    int failed = 0;
    size_t s = 0;
    for (size_t j = 0; j < k; j++) {
        size_t e = s;
        while (e < region_len && region[e] != '\n') e++;
        bn_line *L = &bn_b.lines[ls + j];
        memset (L, 0, sizeof *L);
        L->anchor = anchor && !j;
        L->abs = base_abs + s;
        size_t n = e - s;
        if (n && bn_line_ensure (L, n) < 0) failed = 1;
        else if (n) memcpy (L->data, region + s, n);
        L->len = failed ? 0 : n;
        s = e + 1;
    }
    free (region);
    if (failed) return bn_sync_lines_from_pt ();

    bn_b.had_trailing_nl = bn_b.n_lines > 1
                           && bn_b.lines[bn_b.n_lines - 1].len == 0;
    bn_b.dirty = bn_b.pt.dirty;
    return 0;
}

static size_t
bn_abs_from_lc (long line, long col)
{
    if (line < 0) line = 0;
    if ((size_t) line >= bn_b.n_lines)
        line = bn_b.n_lines ? (long) bn_b.n_lines - 1 : 0;
    size_t pos = 0;
    if ((size_t) line < bn_b.n_lines) {
        size_t max = bn_b.lines[line].len;
        if (col < 0) col = 0;
        if ((size_t) col > max) col = (long) max;
        pos = bn_labs ((size_t) line);
        pos += (size_t) col;
    }
    if (pos > bn_b.pt.total_len) pos = bn_b.pt.total_len;
    return pos;
}

static void
bn_set_cursor_abs (size_t pos)
{
    if (pos > bn_b.pt.total_len) pos = bn_b.pt.total_len;
    if (bn_b.n_lines == 0) { bn_cy = bn_cx = 0; return; }
    size_t i = bn_line_of_abs (pos);
    bn_cy = (long) i;
    bn_cx = (long) (pos - bn_labs (i));
    bn_clamp_cx ();
}

/* Map an offset across a replacement of [start, end) by INS_LEN bytes:
   offsets before the span stay, offsets after it shift, and offsets inside
   it collapse to the span start. */
static size_t
bn_offset_after_edit (size_t pos, size_t start, size_t end, size_t ins_len)
{
    if (pos <= start) return pos;
    if (pos >= end) return pos - (end - start) + ins_len;
    return start;
}

static void
bn_mark_from_abs (size_t pos)
{
    size_t cy = bn_cy, cx = bn_cx;
    bn_set_cursor_abs (pos);
    bn_mark_cy = bn_cy;
    bn_mark_cx = bn_cx;
    bn_cy = (long) cy;
    bn_cx = (long) cx;
}

/* The kinds of edits, as undo and redo name them. An edit whose kind is not
   set beforehand is a plain change. */
enum bn_kind { BK_CHANGE, BK_ADD, BK_BACK, BK_DELETE, BK_ENTER, BK_JOIN, BK_CUT, BK_PASTE, BK_INSERT, BK_REPLACE,
               BK_INDENT, BK_UNINDENT, BK_COMMENT, BK_JUSTIFY, BK_FILTER, BK_ZAP, BK_CHOP };
static const char *const bn_kind_names[] = { "change", "addition", "deletion", "deletion", "line break", "line join",
    "cut", "paste", "insertion", "replacement", "indent", "unindent", "comment", "justification", "filtering",
    "erasure", "cut" };
static int bn_edit_kind = BK_CHANGE;
/* Set while the next edit may still join the undo record of the last one:
   nothing but the same kind of edit has happened since. */
static int bn_edit_joins = 0;

/* The text ends with a newline, unless the user does not want that: add the
   one that an edit has left out. It belongs to that edit. */
static int
bn_keep_newline (void)
{
    bn_pt_buffer *b = &bn_b.pt;
    if (bn_nonewlines || !b->total_len) return 0;
    const bn_pt_piece *last = &b->pieces[b->n_pieces - 1];
    if (bn_pt_piece_data (b, last)[last->length - 1] == '\n') return 0;
    size_t end = b->total_len;
    if (bn_pt_replace_span_raw (b, end, end, "\n", 1) < 0) return -1;
    return bn_lines_apply_edit (end, end, "\n", 1);
}

/* Whether the edit of [START, END) goes on where the last one left off. */
static int
bn_edit_goes_on (int kind, size_t start, size_t end)
{
    if (!bn_edit_joins || !bn_b.undo.n) return 0;
    const bn_pt_snapshot *last = &bn_b.undo.v[bn_b.undo.n - 1];
    if (last->kind != kind) return 0;
    if (bn_edit_joins == 2) return 1;
    return kind == BK_ADD ? start == last->cur_after
        : kind == BK_BACK ? end == last->cur_after
        : kind == BK_DELETE || kind == BK_CUT || kind == BK_ZAP ? start == last->cur_after : 0;
}

static int
bn_piece_replace (size_t start, size_t end, const char *ins, size_t ins_len,
                  size_t cursor_after)
{
    int kind = bn_edit_kind, joins = bn_edit_goes_on (kind, start, end);
    size_t before = bn_abs_from_lc (bn_cy, bn_cx);
    bn_edit_kind = BK_CHANGE;
    /* The mark is an anchor in the text, not a screen position: carry it
       across the edit so a selection survives typing elsewhere. */
    size_t mark_abs = bn_mark_active ? bn_abs_from_lc (bn_mark_cy, bn_mark_cx) : 0;
    if (!joins && bn_pt_snapshot_push (&bn_b.undo, &bn_b.pt) < 0) return -1;
    bn_pt_snapshot *snap = &bn_b.undo.v[bn_b.undo.n - 1];
    if (!joins) {
        snap->e_valid = 1;
        snap->e_start = start;
        snap->e_old = end - start;
        snap->e_new = ins_len;
        snap->kind = kind;
        snap->cur_before = before;
    } else if (kind == BK_ADD && start == snap->e_start + snap->e_new && end == start)
        snap->e_new += ins_len;
    else if (kind == BK_BACK && end == snap->e_start && !ins_len) {
        snap->e_old += end - start;
        snap->e_start = start;
    } else if ((kind == BK_DELETE || kind == BK_CUT || kind == BK_ZAP) && start == snap->e_start && !ins_len)
        snap->e_old += end - start;
    else snap->e_valid = 0;
    snap->cur_after = cursor_after;
    bn_edit_joins = 1;
    bn_pt_stack_free (&bn_b.redo);
    if (bn_pt_replace_span_raw (&bn_b.pt, start, end, ins, ins_len) < 0) {
        if (!joins) (void) bn_pt_snapshot_pop (&bn_b.undo, &bn_b.pt);
        return -1;
    }
    if (bn_lines_apply_edit (start, end, ins, ins_len) < 0 || bn_keep_newline () < 0) return -1;
    if (bn_mark_active)
        bn_mark_from_abs (bn_offset_after_edit (mark_abs, start, end, ins_len));
    bn_set_cursor_abs (cursor_after);
    return 0;
}


/* Write the buffer's bytes to FD; returns 0, or -1 with errno set. */
static int
bn_pt_write_fd (int fd)
{
    int last = -1;
    for (size_t i = 0; i < bn_b.pt.n_pieces; i++) {
        const char *p = bn_pt_piece_data (&bn_b.pt, &bn_b.pt.pieces[i]);
        size_t off = 0, n = bn_b.pt.pieces[i].length;
        if (n) last = (unsigned char) p[n - 1];
        while (off < n) {
            ssize_t w = write (fd, p + off, n - off);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                if (w == 0) errno = EIO;
                return -1;
            }
            off += (size_t) w;
        }
    }
    if (!bn_nonewlines && last >= 0 && last != '\n') {
        ssize_t w;
        do { w = write (fd, "\n", 1); } while (w < 0 && errno == EINTR);
        if (w != 1) { if (w == 0) errno = EIO; return -1; }
    }
    return 0;
}

static mode_t
bn_umask (void)
{
    mode_t mask = umask (077);
    umask (mask);
    return mask;
}

/* The atomic save gives the name a new inode. It must not take the place of
   a device or a fifo, split a file with several names, or change the owner,
   group or access lists; and the folder has to allow it. Such files are
   written in place, as GNU nano does. */
static int
bn_may_replace (const char *path, const struct stat *st)
{
    if (!S_ISREG (st->st_mode) || st->st_nlink > 1 || listxattr (path, NULL, 0) > 0)
        return 0;
    if (geteuid () != 0 && (st->st_uid != geteuid () || st->st_gid != getegid ()))
        return 0;
    const char *slash = strrchr (path, '/');
    char *dir = slash ? strndup (path, slash == path ? 1 : (size_t) (slash - path)) : strdup (".");
    int may = dir && faccessat (AT_FDCWD, dir, W_OK | X_OK, AT_EACCESS) == 0;
    free (dir);
    return may;
}

/* Write into the file PATH itself. When that fails, a regular file gets its
   old text back: it is kept first, or nothing is written. The file is cut only
   after the new text is in it, so that the old one always has its place on the
   disk. ST is NULL for a file that is not there yet. */
static int
bn_save_in_place (const char *path, const struct stat *st)
{
    int regular = st && S_ISREG (st->st_mode), saved = 0;
    size_t size = regular ? (size_t) st->st_size : 0, have = 0;
    char *old = size ? malloc (size) : NULL;
    if (old) {
        int in = open (path, O_RDONLY | O_CLOEXEC);
        ssize_t r = 0;
        while (in >= 0 && have < size && ((r = read (in, old + have, size - have)) > 0 || (r < 0 && errno == EINTR)))
            if (r > 0) have += (size_t) r;
        saved = in < 0 || r < 0 ? errno : 0;
        if (in >= 0) close (in);
    }
    if (have < size) { free (old); errno = !old ? ENOMEM : saved ? saved : EIO; return -1; }
    saved = 0;
    /* A fifo that nobody reads is an error; waiting for a reader could not be
       ended from the keyboard. */
    int fifo = st && S_ISFIFO (st->st_mode);
    int fd = open (path, O_WRONLY | O_CLOEXEC | (st ? 0 : O_CREAT) | (fifo ? O_NONBLOCK : 0), 0666);
    if (fd < 0) { saved = errno; free (old); errno = saved; return -1; }
    if (fifo) (void) fcntl (fd, F_SETFL, O_WRONLY);
    if (bn_pt_write_fd (fd) < 0 || (regular && ftruncate (fd, lseek (fd, 0, SEEK_CUR)) < 0)
        || (fdatasync (fd) < 0 && errno != EINVAL && errno != EROFS)) {
        saved = errno;
        if (regular) {
            size_t off = 0;
            ssize_t w;
            while (off < have && ((w = pwrite (fd, old + off, have - off, (off_t) off)) > 0 || (w < 0 && errno == EINTR)))
                if (w > 0) off += (size_t) w;
            if (off == have) (void) !ftruncate (fd, (off_t) have);
        }
    }
    if (close (fd) < 0 && !saved) saved = errno;
    free (old);
    errno = saved;
    return saved ? -1 : 0;
}

static int
bn_pt_save_file (const char *path)
{
    /* Save through a symlink to the file it names, as GNU nano does, rather
       than replacing the link with a regular file. */
    char *resolved = NULL;
    struct stat lst;
    int is_link = lstat (path, &lst) == 0 && S_ISLNK (lst.st_mode);
    if (is_link) {
        resolved = realpath (path, NULL);
        if (resolved) path = resolved;
    }
    struct stat st;
    int have_st = (stat (path, &st) == 0);
    /* A file that must not be written stays, although its folder would let
       the name go to a new file. */
    if (have_st && faccessat (AT_FDCWD, path, W_OK, AT_EACCESS) < 0) {
        int saved = errno;
        free (resolved);
        errno = saved;
        return -1;
    }
    if ((!have_st && is_link) || (have_st && !bn_may_replace (path, &st))) {
        int bad = bn_save_in_place (path, have_st ? &st : NULL), saved = errno;
        free (resolved);
        errno = saved;
        return bad;
    }
    char tmp[4096];
    snprintf (tmp, sizeof tmp, "%s.tmpXXXXXX", path);
    int fd = mkstemp (tmp);
    if (fd < 0) { int saved = errno; free (resolved); errno = saved; return -1; }
    fchmod (fd, have_st ? (st.st_mode & 07777) : 0666 & ~bn_umask ());
    if (have_st && geteuid () == 0)
        (void) fchown (fd, st.st_uid, st.st_gid);
    if (bn_pt_write_fd (fd) < 0) {
        int saved = errno;
        close (fd); unlink (tmp); free (resolved); errno = saved; return -1;
    }
    if (fdatasync (fd) < 0) { close (fd); unlink (tmp); free (resolved); return -1; }
    if (close (fd) < 0) { unlink (tmp); free (resolved); return -1; }
    if (rename (tmp, path) < 0) { unlink (tmp); free (resolved); return -1; }
    /* G03 atomic-save — fsync the parent directory so the rename itself
       is durable across power loss. POSIX permits a successful rename()
       return to roll back across a crash because the directory entry
       pointing at the freshly-renamed inode has not been flushed yet
       (the file data is already durable via fdatasync(fd) above).
       Best-effort: dirfd-open failures stay non-fatal because the data
       half of the write is already on disk. */
    {
        const char *slash = strrchr (path, '/');
        const char *dirpath = ".";
        char dirbuf[4096];
        if (slash) {
            size_t dlen = (slash == path) ? 1 : (size_t) (slash - path);
            if (dlen < sizeof dirbuf) {
                memcpy (dirbuf, path, dlen);
                dirbuf[dlen] = '\0';
                dirpath = dirbuf;
            }
        }
        int dfd = open (dirpath, O_RDONLY | O_DIRECTORY);
        if (dfd >= 0) {
            (void) fsync (dfd);
            close (dfd);
        }
    }
    free (resolved);
    return 0;
}

/* ---- terminal I/O ---- */

static void
bn_write (const char *s)
{
    size_t n = strlen (s);
    while (n > 0) {
        ssize_t w = write (STDOUT_FILENO, s, n);
        if (w <= 0) { if (errno == EINTR) continue; break; }
        s += w; n -= w;
    }
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int failed;
} bn_outbuf;

static int
bn_out_reserve (bn_outbuf *out, size_t add)
{
    if (out->failed) return -1;
    if (add > (size_t) -1 - out->len) { out->failed = 1; return -1; }
    size_t need = out->len + add;
    if (out->cap >= need) return 0;
    size_t nc = out->cap ? out->cap : 8192;
    while (nc < need) {
        if (nc > (size_t) -1 / 2) { nc = need; break; }
        nc *= 2;
    }
    char *nv = realloc (out->data, nc);
    if (!nv) { out->failed = 1; return -1; }
    out->data = nv;
    out->cap = nc;
    return 0;
}

static void
bn_out_append (bn_outbuf *out, const char *s, size_t n)
{
    if (n == 0 || bn_out_reserve (out, n) < 0) return;
    memcpy (out->data + out->len, s, n);
    out->len += n;
}

static void
bn_out_cstr (bn_outbuf *out, const char *s)
{
    bn_out_append (out, s, strlen (s));
}

static void
bn_out_fmt (bn_outbuf *out, const char *fmt, ...)
{
    if (out->failed) return;
    va_list ap;
    va_start (ap, fmt);
    va_list cp;
    va_copy (cp, ap);
    int n = vsnprintf (NULL, 0, fmt, cp);
    va_end (cp);
    if (n < 0) { va_end (ap); out->failed = 1; return; }
    if (bn_out_reserve (out, (size_t) n + 1) < 0) { va_end (ap); return; }
    vsnprintf (out->data + out->len, (size_t) n + 1, fmt, ap);
    out->len += (size_t) n;
    va_end (ap);
}

static void
bn_out_flush (bn_outbuf *out)
{
    size_t off = 0;
    while (off < out->len) {
        ssize_t w = write (STDOUT_FILENO, out->data + off, out->len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (w == 0) break;
        off += (size_t) w;
    }
    free (out->data);
    memset (out, 0, sizeof *out);
}

/* ---- display form of text ----

   Text from the buffer, a file name or a prompt never reaches the terminal
   as a control sequence.  As in GNU nano, a tab expands to the next
   multiple of bn_tabsize columns, C0 controls and DEL show in caret form
   (^[, ^?), the C1 controls U+0080..U+009F as ^` .. ^~ and ^=, and each
   malformed UTF-8 sequence as U+FFFD.  Everything else is copied as is. */

static long bn_tabsize = 8;

static int
bn_cp_is_control (uint_least32_t cp)
{
    return cp < 0x20 || (cp >= 0x7f && cp < 0xa0);
}

/* Width in columns of the cluster S[0..ADV) drawn at screen column COL;
   when OUT is set, append the bytes that draw it. */
static int
bn_cluster_cells (const char *s, size_t adv, long col, bn_outbuf *out)
{
    if (adv == 1 && (unsigned char) s[0] >= 0x20 && (unsigned char) s[0] < 0x7f) {
        if (out) bn_out_append (out, s, 1);
        return 1;
    }
    if (adv == 1 && s[0] == '\t') {
        int w = (int) (bn_tabsize - col % bn_tabsize);
        if (out) for (int i = 0; i < w; i++) bn_out_append (out, " ", 1);
        return w;
    }
    uint_least32_t first = 0;
    int clean = 1;
    for (size_t p = 0; p < adv && clean; ) {
        uint_least32_t cp;
        size_t k = grapheme_decode_utf8 (s + p, adv - p, &cp);
        if (k == 0 || k > adv - p
            || (cp == GRAPHEME_INVALID_CODEPOINT
                && !(k == 3 && memcmp (s + p, "\xef\xbf\xbd", 3) == 0))
            || bn_cp_is_control (cp))
            clean = 0;
        if (p == 0) first = cp;
        p += k ? k : 1;
    }
    if (clean) {
        if (out) bn_out_append (out, s, adv);
        return bgr_cell_width (first);
    }
    int w = 0;
    for (size_t p = 0; p < adv; ) {
        uint_least32_t cp;
        size_t k = grapheme_decode_utf8 (s + p, adv - p, &cp);
        if (k == 0) k = 1;
        if (k > adv - p) k = adv - p;
        if (cp == GRAPHEME_INVALID_CODEPOINT
            && !(k == 3 && memcmp (s + p, "\xef\xbf\xbd", 3) == 0)) {
            if (out) bn_out_append (out, "\xef\xbf\xbd", 3);
            w += 1;
        } else if (bn_cp_is_control (cp)) {
            char rep[2] = { '^', 0 };
            if (cp < 0x20)        rep[1] = (char) (cp + 0x40);
            else if (cp == 0x7f)  rep[1] = '?';
            else if (cp == 0x9f)  rep[1] = '=';
            else                  rep[1] = (char) (cp - 0x80 + 0x60);
            if (out) bn_out_append (out, rep, 2);
            w += 2;
        } else {
            if (out) bn_out_append (out, s + p, k);
            w += bgr_cell_width (cp);
        }
        p += k;
    }
    return w;
}

/* Append the display form of S[0..N) using at most MAX_CELLS columns. */
static void
bn_out_text (bn_outbuf *out, const char *s, size_t n, long max_cells)
{
    long col = 0;
    size_t pos = 0;
    while (pos < n) {
        size_t adv = grapheme_next_character_break_utf8 (s + pos, n - pos);
        if (adv == 0) adv = 1;
        int w = bn_cluster_cells (s + pos, adv, col, NULL);
        if (col + w > max_cells) break;
        bn_cluster_cells (s + pos, adv, col, out);
        col += w;
        pos += adv;
    }
}

static void
bn_set_raw (void)
{
    if (tcgetattr (STDIN_FILENO, &bn_saved_tio) < 0) return;
    bn_tio_saved = 1;
    struct termios r = bn_saved_tio;
    r.c_iflag &= (tcflag_t) ~(IGNBRK | BRKINT | PARMRK | ISTRIP |
                              INLCR | IGNCR | ICRNL | IXON);
    r.c_oflag &= (tcflag_t) ~OPOST;
    r.c_lflag &= (tcflag_t) ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    r.c_cflag &= (tcflag_t) ~(CSIZE | PARENB);
    r.c_cflag |= CS8;
    r.c_cc[VMIN] = 1; r.c_cc[VTIME] = 0;
    tcsetattr (STDIN_FILENO, TCSANOW, &r);
}

static void
bn_restore_tio (void)
{
    if (bn_tio_saved) tcsetattr (STDIN_FILENO, TCSANOW, &bn_saved_tio);
    bn_tio_saved = 0;
}

static void
bn_get_size (void)
{
    struct winsize ws;
    if (ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0) {
        bn_rows = ws.ws_row;
        bn_cols = ws.ws_col;
    }
}

static void
bn_sigwinch (int sig)
{
    (void) sig;
    bn_winch_pending = 1;
}

static int
bn_install_winch (void)
{
    struct sigaction sa;
    memset (&sa, 0, sizeof sa);
    sa.sa_handler = bn_sigwinch;
    sigemptyset (&sa.sa_mask);
    if (sigaction (SIGWINCH, &sa, &bn_old_winch) < 0)
        return -1;
    bn_winch_installed = 1;
    return 0;
}

static void
bn_restore_winch (void)
{
    if (bn_winch_installed)
        sigaction (SIGWINCH, &bn_old_winch, NULL);
    bn_winch_installed = 0;
    bn_winch_pending = 0;
}

/* SIGHUP and SIGTERM end the session the way GNU nano does: the terminal
   is restored and a modified buffer is written to FILE.save (or
   nano.save), never over an existing file.  The signal is then raised
   again under the shell's own disposition, so a trap, or the default
   action, still happens.  A signal the shell ignores stays ignored. */
static const int bn_term_sigs[] = { SIGHUP, SIGTERM };
static struct sigaction bn_old_term[2];
static int bn_term_installed[2];

static void
bn_on_term (int sig)
{
    bn_term_signal = sig;
}

static void
bn_install_term (void)
{
    bn_term_signal = 0;
    for (int i = 0; i < 2; i++) {
        bn_term_installed[i] = 0;
        if (sigaction (bn_term_sigs[i], NULL, &bn_old_term[i]) < 0
            || bn_old_term[i].sa_handler == SIG_IGN)
            continue;
        struct sigaction sa;
        memset (&sa, 0, sizeof sa);
        sa.sa_handler = bn_on_term;     /* no SA_RESTART: interrupt read */
        sigemptyset (&sa.sa_mask);
        if (sigaction (bn_term_sigs[i], &sa, NULL) == 0)
            bn_term_installed[i] = 1;
    }
}

/* Block termination around the flag check, then atomically restore the
   caller's mask while waiting. A signal received before the wait cannot
   be lost, including during prompt rendering or spell-helper setup. */
static int
bn_poll (struct pollfd *fds, nfds_t n, int timeout_ms)
{
    sigset_t term, old;
    sigemptyset (&term);
    sigaddset (&term, SIGHUP);
    sigaddset (&term, SIGTERM);
    if (sigprocmask (SIG_BLOCK, &term, &old) < 0) return -1;
    struct timespec timeout = { timeout_ms / 1000,
                                (timeout_ms % 1000) * 1000000L };
    int r;
    if (bn_term_signal) { errno = EINTR; r = -1; }
    else r = ppoll (fds, n, timeout_ms < 0 ? NULL : &timeout, &old);
    int saved_errno = errno;
    sigprocmask (SIG_SETMASK, &old, NULL);
    if (bn_term_signal) { errno = EINTR; return -1; }
    errno = saved_errno;
    return r;
}

static void
bn_restore_term (void)
{
    for (int i = 0; i < 2; i++)
        if (bn_term_installed[i])
            sigaction (bn_term_sigs[i], &bn_old_term[i], NULL);
    bn_term_installed[0] = bn_term_installed[1] = 0;
}

/* Write the buffer to the first free NAME.save, NAME.save.1, ...; on
   success return the malloc'd name, otherwise NULL with errno set. */
static char *
bn_emergency_save (void)
{
    char nameless[32];
    const char *base = bn_b.path && bn_b.path[0] ? bn_b.path : nameless;
    snprintf (nameless, sizeof nameless, "nano.%ld", (long) getpid ());
    size_t len = 0;
    char *data = bn_pt_flatten (&bn_b.pt, &len);
    if (!data) { errno = ENOMEM; return NULL; }
    size_t nsz = strlen (base) + 48;
    char *name = malloc (nsz);
    if (!name) { free (data); errno = ENOMEM; return NULL; }
    int fd = -1;
    for (int i = 0; i < 1000 && fd < 0; i++) {
        if (i == 0) snprintf (name, nsz, "%s.save", base);
        else        snprintf (name, nsz, "%s.save.%d", base, i);
        fd = open (name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0 && errno != EEXIST) break;
    }
    int err = 0;
    if (fd < 0) err = errno ? errno : EEXIST;
    for (size_t off = 0; fd >= 0 && off < len; ) {
        ssize_t w = write (fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { err = w < 0 ? errno : EIO; break; }
        off += (size_t) w;
    }
    struct stat st;
    if (fd >= 0 && !err && bn_b.path && *bn_b.path && stat (bn_b.path, &st) == 0) {
        /* For the same readers as the file itself. */
        if (fchown (fd, st.st_uid, st.st_gid) == 0 || (st.st_uid == geteuid () && st.st_gid == getegid ())) (void) fchmod (fd, st.st_mode & 0777);
    }
    if (fd >= 0 && !err && fsync (fd) < 0) err = errno;
    if (fd >= 0 && close (fd) < 0 && !err) err = errno;
    if (err && fd >= 0) unlink (name);
    free (data);
    if (err) { free (name); errno = err; return NULL; }
    return name;
}

static void
bn_apply_pending_resize (void)
{
    if (!bn_winch_pending)
        return;
    bn_winch_pending = 0;
    bn_get_size ();
}

/* ---- editor ops ---- */

static bn_line *
bn_curline (void)
{
    if ((size_t) bn_cy >= bn_b.n_lines) return NULL;
    return &bn_b.lines[bn_cy];
}

/* v2 — advance one grapheme cluster forward; returns new byte index. */
static long
bn_grapheme_next (const char *s, size_t len, long byte_idx)
{
    if (byte_idx < 0) byte_idx = 0;
    if ((size_t) byte_idx >= len) return (long) len;
    size_t adv = grapheme_next_character_break_utf8 (s + byte_idx, len - byte_idx);
    if (adv == 0) adv = 1;   /* defensive */
    return byte_idx + (long) adv;
}

/* v2 — retreat one cluster; libgrapheme has no prev_break, so walk from
   line start collecting boundary positions and return the one preceding
   byte_idx. O(line_len) per call — fine for interactive editing. */
static long
bn_grapheme_prev (const char *s, size_t len, long byte_idx)
{
    if (byte_idx <= 0) return 0;
    long pos = 0, prev = 0;
    while (pos < byte_idx && (size_t) pos < len) {
        size_t adv = grapheme_next_character_break_utf8 (s + pos, len - pos);
        if (adv == 0) adv = 1;
        prev = pos;
        pos += (long) adv;
    }
    return prev;
}

/* Stage 15 — per-render-line cluster boundary cache.  The piece table is
   authoritative; bn_line objects are rebuilt after edits, so this lazy cache
   is valid for the render-line lifetime and avoids O(line_len) left/backspace
   walks on long single-line buffers. */
static long
bn_line_grapheme_prev (bn_line *L, long byte_idx)
{
    if (!L) return 0;
    if (byte_idx <= 0) return 0;
    if ((size_t) byte_idx > L->len) byte_idx = (long) L->len;
    if (bn_line_cluster_cache_build (L) < 0)
        return bn_grapheme_prev (L->data, L->len, byte_idx);
    if (L->cluster_count == 0) return 0;
    size_t lo = 0, hi = L->cluster_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (L->cluster_starts[mid] < (size_t) byte_idx)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo == 0 ? 0 : (long) L->cluster_starts[lo - 1];
}

/* v2 — convert byte cursor to screen column (sum of cell widths). */
static long
bn_screen_col (const char *s, size_t len, long byte_idx)
{
    long col = 0, pos = 0;
    while (pos < byte_idx && (size_t) pos < len) {
        size_t adv = grapheme_next_character_break_utf8 (s + pos, len - pos);
        if (adv == 0) adv = 1;
        col += bn_cluster_cells (s + pos, adv, col, NULL);
        pos += (long) adv;
    }
    return col;
}

static void
bn_clamp_cx (void)
{
    bn_line *L = bn_curline ();
    long max = L ? (long) L->len : 0;
    if (bn_cx > max) bn_cx = max;
    if (bn_cx < 0) bn_cx = 0;
    /* v2 — snap to nearest cluster boundary at-or-before bn_cx so we
       never land in the middle of a UTF-8 sequence after row change. */
    if (L && bn_cx > 0 && bn_cx < (long) L->len) {
        long snapped = bn_line_grapheme_prev (L, bn_cx + 1);
        bn_cx = snapped;
    }
}

/* Vertical movement keeps a screen column, as GNU nano does: the column
   is taken from the cursor on the first up/down key, and any other key
   forgets it, so passing through a short line returns to the same column.
   The cursor lands after the last cluster that ends at or before the
   column, never inside a wide character. */
static long bn_want_col = -1;

static long
bn_byte_at_col (const bn_line *L, long want)
{
    long col = 0;
    size_t pos = 0;
    while (L && pos < L->len) {
        size_t adv = grapheme_next_character_break_utf8 (L->data + pos, L->len - pos);
        if (adv == 0) adv = 1;
        int w = bn_cluster_cells (L->data + pos, adv, col, NULL);
        if (col + w > want) break;
        col += w;
        pos += adv;
    }
    return (long) pos;
}

static void
bn_move_vertical (long dy)
{
    bn_line *L = bn_curline ();
    if (bn_want_col < 0)
        bn_want_col = L ? bn_screen_col (L->data, L->len, bn_cx) : 0;
    long ny = bn_cy + dy;
    if (ny < 0) ny = 0;
    if (bn_b.n_lines == 0 || ny > (long) bn_b.n_lines - 1)
        ny = bn_b.n_lines ? (long) bn_b.n_lines - 1 : 0;
    if (ny == bn_cy) return;
    bn_cy = ny;
    bn_cx = bn_byte_at_col (bn_curline (), bn_want_col);
}

static void
bn_backspace (void)
{
    bn_line *L = bn_curline ();
    if (!L) return;
    if (bn_cx > 0) {
        /* v2 — delete the cluster ending at bn_cx (variable byte width). */
        long cluster_start = bn_line_grapheme_prev (L, bn_cx);
        size_t start = bn_abs_from_lc (bn_cy, cluster_start);
        size_t end = bn_abs_from_lc (bn_cy, bn_cx);
        bn_edit_kind = BK_BACK;
        bn_piece_replace (start, end, NULL, 0, start);
    } else if (bn_cy > 0) {
        size_t join_pos = bn_abs_from_lc (bn_cy, 0) - 1; /* newline before current line */
        bn_edit_kind = BK_JOIN;
        bn_piece_replace (join_pos, join_pos + 1, NULL, 0, join_pos);
    }
}

static void
bn_delete_forward (void)
{
    bn_line *L = bn_curline ();
    if (!L) return;
    if (bn_cx < (long) L->len) {
        /* GNU nano ^D/Delete: remove the character under the cursor.
           Keep it grapheme-aware so a multibyte cluster is deleted as a unit. */
        long cluster_end = bn_grapheme_next (L->data, L->len, bn_cx);
        size_t start = bn_abs_from_lc (bn_cy, bn_cx);
        size_t end = bn_abs_from_lc (bn_cy, cluster_end);
        bn_edit_kind = BK_DELETE;
        bn_piece_replace (start, end, NULL, 0, start);
    } else if ((size_t) bn_cy + 1 < bn_b.n_lines) {
        size_t join_pos = bn_abs_from_lc (bn_cy, bn_cx);
        bn_edit_kind = BK_JOIN;
        bn_piece_replace (join_pos, join_pos + 1, NULL, 0, join_pos);
    }
}

/* Go to the state before the last edit (or after it, when REDOING). */
static void
bn_step_history (int redoing)
{
    bn_pt_stack *from = redoing ? &bn_b.redo : &bn_b.undo, *to = redoing ? &bn_b.undo : &bn_b.redo;
    bn_edit_joins = 0;
    if (!from->n) { nq_alert ("Nothing to %s", redoing ? "redo" : "undo"); return; }
    size_t mark_abs = bn_mark_active ? bn_abs_from_lc (bn_mark_cy, bn_mark_cx) : 0;
    bn_pt_snapshot ed = from->v[from->n - 1];
    if (bn_pt_snapshot_push (to, &bn_b.pt) < 0) return;
    bn_pt_snapshot *mirror = &to->v[to->n - 1];
    mirror->e_valid = ed.e_valid;
    mirror->e_start = ed.e_start;
    mirror->e_old = ed.e_old;
    mirror->e_new = ed.e_new;
    mirror->kind = ed.kind;
    mirror->cur_before = ed.cur_before;
    mirror->cur_after = ed.cur_after;
    if (bn_pt_snapshot_pop (from, &bn_b.pt) < 0) return;
    bn_sync_lines_from_pt ();
    size_t gone = redoing ? ed.e_old : ed.e_new, come = redoing ? ed.e_new : ed.e_old;
    if (bn_mark_active)
        bn_mark_from_abs (ed.e_valid ? bn_offset_after_edit (mark_abs, ed.e_start, ed.e_start + gone, come) : mark_abs);
    bn_set_cursor_abs (!redoing ? ed.cur_before : ed.kind == BK_REPLACE ? ed.e_start : ed.cur_after);
    nq_quiet ("%s %s", redoing ? "Redid" : "Undid", bn_kind_names[ed.kind]);
}

static void
bn_undo (void)
{
    bn_step_history (0);
}

static void
bn_redo (void)
{
    bn_step_history (1);
}

/* The text now on the disk is the one shown: all other states differ. */
static void
bn_all_saved (void)
{
    for (size_t i = 0; i < bn_b.undo.n; i++) bn_b.undo.v[i].dirty = 1;
    for (size_t i = 0; i < bn_b.redo.n; i++) bn_b.redo.v[i].dirty = 1;
    bn_b.dirty = bn_b.pt.dirty = 0;
}

/* ---- keys ---- */

static int bn_read_key (char *buf, size_t bufsz);

/* Headless fixtures queue whole keys here; while a queue is installed,
   bn_read_key returns its keys in order and then end-of-input, so the
   production prompts and dispatch run without a terminal. */
static const char *const *bn_keyq = NULL;
static size_t bn_keyq_n = 0, bn_keyq_pos = 0;

static void
bn_keyq_set (const char *const *keys, size_t n)
{
    bn_keyq = keys;
    bn_keyq_n = n;
    bn_keyq_pos = 0;
}

/* One byte of terminal input.  TIMEOUT_MS < 0 blocks.  A byte pushed
   back by the key framer comes first. */
#define BN_BYTE_EOF     (-1)
#define BN_BYTE_TIMEOUT (-2)
#define BN_BYTE_INTR    (-3)
#define BN_ESC_WAIT_MS  100
static int bn_unread = -1;

static int
bn_next_byte (int timeout_ms)
{
    if (bn_term_signal) return BN_BYTE_INTR;
    if (bn_unread >= 0) {
        int c = bn_unread;
        bn_unread = -1;
        return c;
    }
    for (;;) {
        struct pollfd p = { STDIN_FILENO, POLLIN, 0 };
        int r = bn_poll (&p, 1, timeout_ms);
        if (r == 0) return BN_BYTE_TIMEOUT;
        if (r < 0) {
            if (errno != EINTR) return BN_BYTE_EOF;
            if (timeout_ms < 0 || bn_term_signal) return BN_BYTE_INTR;
            continue;
        }
        /* Read only after readiness, never an unchecked blocking read.
           The editor is the sole reader of its terminal input. */
        unsigned char b;
        ssize_t n = read (STDIN_FILENO, &b, 1);
        if (n == 1) return b;
        if (n < 0 && errno == EINTR) {
            if (timeout_ms < 0 || bn_term_signal) return BN_BYTE_INTR;
            continue;
        }
        return BN_BYTE_EOF;
    }
}

/* A key that is given back, to be read next. */
static char bn_pushed[32];
static size_t bn_npushed;

static void
bn_push_key (const char *key, int n)
{
    bn_npushed = n < 0 ? 0 : (size_t) n < sizeof bn_pushed ? (size_t) n : sizeof bn_pushed;
    memcpy (bn_pushed, key, bn_npushed);
}

/* BUF holds Escape and "[" or "O": read the rest of the sequence. It may have
   numbers, and ends with a letter or another sign from "@" on. The Linux
   console has a second "[" before the letter of F1 to F5. */
static int
bn_frame_rest (char *buf, size_t bufsz)
{
    size_t total = 2;
    for (;;) {
        int c = bn_next_byte (BN_ESC_WAIT_MS);
        if (c < 0) break;
        if (c < 0x20 || c > 0x7e) { bn_unread = c; break; }
        if (total < bufsz - 1) buf[total++] = (char) c;
        if (c >= 0x40 && !(c == '[' && total == 3 && buf[1] == '[')) break;
    }
    return (int) total;
}

static int
bn_frame_key (char *buf, size_t bufsz)
{
    if (bn_npushed) {
        size_t n = bn_npushed < bufsz ? bn_npushed : bufsz - 1;
        memcpy (buf, bn_pushed, n);
        bn_npushed = 0;
        return (int) n;
    }
    if (bn_keyq) {
        if (bn_keyq_pos >= bn_keyq_n) return -1;
        const char *key = bn_keyq[bn_keyq_pos++];
        size_t n = strlen (key);
        if (n >= bufsz) n = bufsz - 1;
        memcpy (buf, key, n);
        return (int) n;
    }
    int c0 = bn_next_byte (-1);
    if (c0 == BN_BYTE_INTR) return 0;
    if (c0 < 0) return -1;
    buf[0] = (char) c0;
    size_t total = 1;
    if (c0 == 0x1b) {
        /* Frame exactly one key, so keys that arrive in the same burst as
           an escape sequence are not swallowed with it: ESC alone (after a
           pause), ESC [ params final (CSI), ESC O final (SS3), ESC followed
           by one UTF-8 character (Alt+key), or ESC ESC, which yields the
           first ESC and keeps the second for the next key. */
        int c1 = bn_next_byte (BN_ESC_WAIT_MS);
        if (c1 < 0) return 1;
        if (c1 == 0x1b) { bn_unread = c1; return 1; }
        buf[total++] = (char) c1;
        if (c1 == '[' || c1 == 'O') return bn_frame_rest (buf, bufsz);
        if ((unsigned char) c1 < 0x80) return (int) total;
        /* Alt + a multibyte character: fall through and collect it. */
    }
    unsigned char lead = (unsigned char) buf[total - 1];
    if (lead >= 0x80) {
        int expect = 1;
        if      ((lead & 0xE0) == 0xC0) expect = 2;
        else if ((lead & 0xF0) == 0xE0) expect = 3;
        else if ((lead & 0xF8) == 0xF0) expect = 4;
        size_t want = total - 1 + (size_t) expect;
        while (total < want && total < bufsz - 1) {
            int c = bn_next_byte (BN_ESC_WAIT_MS);
            if (c < 0) break;
            /* A byte that does not continue the sequence starts the next
               key instead of being lost. */
            if ((c & 0xC0) != 0x80) { bn_unread = c; break; }
            buf[total++] = (char) c;
        }
    }
    return (int) total;
}

/* Cancellation also takes precedence over queued keys and partial frames. */
static int
bn_read_key (char *buf, size_t bufsz)
{
    if (bn_term_signal) return 0;
    int n = bn_frame_key (buf, bufsz);
    return bn_term_signal ? 0 : n;
}

/* ---- justify (^J, M-J) ----

   Follows GNU nano's paragraph model: a paragraph is a run of lines with
   text after their quote and indentation, beginning where begpar() says so
   (after a blank line, at a change of quoting, or at the first of two lines
   whose indentation differs).  The first line keeps its own lead (quote plus
   indentation); later lines take the second line's.  Runs of blanks become
   one space, except that up to two survive after sentence punctuation and
   one closing bracket.  Lines are refilled greedily so that each one,
   including its lead, is at most the fill width; a word wider than that
   stays whole on its own line.  The blanks at a break stay on the upper
   line unless --trimblanks is in effect, as in GNU nano.  The whole
   justification is one piece-table replacement, so one undo restores it. */

static long bn_fill = -8;          /* <= 0: relative to the terminal width */
static int bn_trimblanks = 0;
static regex_t bn_quote_re;
static int bn_quote_state = 0;     /* 0 untried, 1 compiled, -1 failed */
static const char *bn_quotestr, *bn_punct, *bn_brackets;    /* NULL: as nano has them */

static long
bn_fill_width (void)
{
    long w = bn_fill > 0 ? bn_fill : bn_cols + bn_fill;
    return w < 0 ? 0 : w;
}

static int
bn_is_blank (char c)
{
    return c == ' ' || c == '\t';
}

/* GNU nano's default quotestr, "^([ \t]*([!#%:;>|}]|//))+". */
static size_t
bn_quote_len (const char *s, size_t n)
{
    if (bn_quote_state == 0)
        bn_quote_state = regcomp (&bn_quote_re, bn_quotestr ? bn_quotestr : "^([ \t]*([!#%:;>|}]|//))+",
                                  REG_EXTENDED) == 0 ? 1 : -1;
    if (bn_quote_state < 0) return 0;
    if (bn_quotestr) {
        char *line = strndup (s ? s : "", n);
        regmatch_t part;
        size_t len = line && regexec (&bn_quote_re, line, 1, &part, 0) == 0 && !part.rm_so ? (size_t) part.rm_eo : 0;
        free (line);
        return len;
    }
    /* Only these bytes can take part in a quote prefix, so match on that
       leading run instead of copying the whole line. */
    size_t run = 0;
    while (run < n && run < 255 && strchr (" \t!#%:;>|}/", s[run]) && s[run])
        run++;
    if (run == 0) return 0;
    char tmp[256];
    memcpy (tmp, s, run);
    tmp[run] = '\0';
    regmatch_t m;
    if (regexec (&bn_quote_re, tmp, 1, &m, 0) != 0 || m.rm_so != 0) return 0;
    return (size_t) m.rm_eo;
}

static size_t
bn_lead_len (const bn_line *L)
{
    size_t q = bn_quote_len (L->data, L->len);
    while (q < L->len && bn_is_blank (L->data[q])) q++;
    return q;
}

/* Display width of a line's lead; tabs advance to the next multiple of 8. */
static long
bn_lead_width (const char *s, size_t n)
{
    long col = 0;
    for (size_t i = 0; i < n; i++)
        col = s[i] == '\t' ? col + bn_tabsize - col % bn_tabsize : col + 1;
    return col;
}

static int
bn_inpar (size_t i)
{
    bn_line *L = &bn_b.lines[i];
    return bn_lead_len (L) < L->len;
}

static int
bn_begpar (size_t i)
{
    /* Unequal indentation negates the previous line's answer. Walk back
       iteratively so long alternating runs have no recursion cutoff. */
    int invert = 0, answer;
    for (;;) {
        if (i == 0) { answer = 1; break; }
        bn_line *L = &bn_b.lines[i], *P = &bn_b.lines[i - 1];
        size_t lead = bn_lead_len (L);
        if (lead == L->len) { answer = 0; break; }
        size_t q = bn_quote_len (L->data, L->len);
        size_t pq = bn_quote_len (P->data, P->len);
        if (q != pq || (q && memcmp (L->data, P->data, q) != 0)) {
            answer = 1; break;
        }
        size_t plead = bn_lead_len (P);
        if (plead == P->len) { answer = 1; break; }
        if (bn_lead_width (P->data, plead) == bn_lead_width (L->data, lead)) {
            answer = 0; break;
        }
        invert = !invert;
        i--;
    }
    return answer ^ invert;
}

typedef struct {
    char *v;
    size_t n, cap;
    int failed;
} bn_strbuf;

static void
bn_sb_add (bn_strbuf *b, const char *s, size_t n)
{
    if (b->failed || n == 0) return;
    if (b->n + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 256;
        while (nc < b->n + n + 1) nc *= 2;
        char *nv = realloc (b->v, nc);
        if (!nv) { b->failed = 1; return; }
        b->v = nv;
        b->cap = nc;
    }
    memcpy (b->v + b->n, s, n);
    b->n += n;
    b->v[b->n] = '\0';
}

/* GNU nano's squeeze(): one space per blank run, up to two after
   sentence punctuation and one closing bracket, none at the end. */
static void
bn_squeeze (bn_strbuf *out, const char *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        if (bn_is_blank (s[i])) {
            bn_sb_add (out, " ", 1);
            while (i < n && bn_is_blank (s[i])) i++;
        } else if (s[i] && strchr (bn_punct ? bn_punct : "!.?", s[i])) {
            bn_sb_add (out, s + i, 1); i++;
            if (i < n && s[i] && strchr (bn_brackets ? bn_brackets : "\"')>]}", s[i])) { bn_sb_add (out, s + i, 1); i++; }
            for (int k = 0; k < 2 && i < n && bn_is_blank (s[i]); k++, i++)
                bn_sb_add (out, " ", 1);
            while (i < n && bn_is_blank (s[i])) i++;
        } else {
            bn_sb_add (out, s + i, 1); i++;
        }
    }
    while (!out->failed && out->n > 0 && out->v[out->n - 1] == ' ')
        out->v[--out->n] = '\0';
}

/* Justify lines L0..L1 as one paragraph, appending the result to OUT
   without a final newline. */
static void
bn_justify_par (size_t l0, size_t l1, bn_strbuf *out)
{
    bn_line *F = &bn_b.lines[l0];
    size_t lead1 = bn_lead_len (F);
    const char *lead2_s = F->data;
    size_t lead2 = lead1;
    if (l1 > l0) {
        lead2_s = bn_b.lines[l0 + 1].data;
        lead2 = bn_lead_len (&bn_b.lines[l0 + 1]);
    }

    bn_strbuf joined = {0};
    for (size_t i = l0; i <= l1; i++) {
        bn_line *L = &bn_b.lines[i];
        size_t lead = bn_lead_len (L);
        if (joined.n > 0 && !bn_is_blank (joined.v[joined.n - 1]))
            bn_sb_add (&joined, " ", 1);
        bn_sb_add (&joined, L->data + lead, L->len - lead);
    }
    bn_strbuf text = {0};
    bn_squeeze (&text, joined.v ? joined.v : "", joined.n);
    free (joined.v);
    if (text.failed || joined.failed) { out->failed = 1; free (text.v); return; }

    long fill = bn_fill_width ();
    long leadw1 = bn_lead_width (F->data, lead1);
    long leadw2 = bn_lead_width (lead2_s, lead2);
    bn_sb_add (out, F->data, lead1);
    long curw = leadw1;
    int first = 1;
    size_t pending = 0;            /* spaces after the previous word */
    size_t i = 0;
    while (i < text.n) {
        size_t ws = i;
        while (i < text.n && text.v[i] != ' ') i++;
        size_t wl = i - ws;
        long ww = bn_screen_col (text.v + ws, wl, (long) wl);
        size_t sep = 0;
        while (i < text.n && text.v[i] == ' ') { i++; sep++; }
        if (first) {
            first = 0;
        } else if (curw + (long) pending + ww <= fill) {
            bn_sb_add (out, "  ", pending);
            curw += (long) pending;
        } else {
            if (!bn_trimblanks) bn_sb_add (out, "  ", pending);
            bn_sb_add (out, "\n", 1);
            bn_sb_add (out, lead2_s, lead2);
            curw = leadw2;
        }
        bn_sb_add (out, text.v + ws, wl);
        curw += ww;
        pending = sep;
    }
    free (text.v);
}

/* Justify every paragraph inside lines L0..L1 (L0 starts a paragraph) as a
   single replacement.  Returns 1 when the text changed, 0 when it was
   already justified, -1 on failure.  *END_LINE receives the last line of
   the replaced span after the edit. */
static int
bn_justify_lines (size_t l0, size_t l1, size_t *end_line)
{
    bn_strbuf out = {0};
    size_t i = l0;
    while (i <= l1) {
        if (i > l0) bn_sb_add (&out, "\n", 1);
        if (!bn_inpar (i)) {
            bn_sb_add (&out, bn_b.lines[i].data, bn_b.lines[i].len);
            i++;
            continue;
        }
        size_t e = i;
        while (e < l1 && bn_inpar (e + 1) && !bn_begpar (e + 1)) e++;
        bn_justify_par (i, e, &out);
        i = e + 1;
    }
    if (out.failed) { free (out.v); return -1; }
    size_t start = bn_labs (l0);
    size_t end = bn_labs (l1) + bn_b.lines[l1].len;
    size_t new_lines = bn_pt_count_nl (out.v ? out.v : "", out.n);
    *end_line = l0 + new_lines;
    size_t old_len = 0;
    char *old = bn_pt_flatten_range (&bn_b.pt, start, end, &old_len);
    int same = old && old_len == out.n && memcmp (old, out.v ? out.v : "", out.n) == 0;
    free (old);
    if (same) *end_line = l1;       /* a change all the same, as in GNU nano */
    int rc = bn_piece_replace (start, end, out.v ? out.v : "", out.n, start + out.n);
    free (out.v);
    return rc < 0 ? -1 : 1;
}

/* ^J justifies the paragraph at or after the cursor, or with the mark set
   the paragraphs in the marked lines; M-J (WHOLE) justifies the buffer. */
static void
bn_justify (int whole)
{
    if (bn_b.n_lines == 0) return;
    size_t l0, l1, end_line = 0;
    const char *what;
    if (whole) {
        size_t line = 0;
        while (line < bn_b.n_lines && !bn_inpar (line)) line++;
        if (line == bn_b.n_lines) return;
        l0 = 0;
        l1 = bn_b.n_lines - 1;
        what = "file";
    } else if (bn_mark_active) {
        l0 = (size_t) (bn_mark_cy < bn_cy ? bn_mark_cy : bn_cy);
        l1 = (size_t) (bn_mark_cy < bn_cy ? bn_cy : bn_mark_cy);
        what = "selection";
    } else {
        size_t line = (size_t) bn_cy;
        while (line < bn_b.n_lines && !bn_inpar (line)) line++;
        if (line >= bn_b.n_lines) {
            bn_cy = (long) bn_b.n_lines - 1;
            bn_cx = (long) bn_b.lines[bn_cy].len;
            return;
        }
        while (!bn_begpar (line)) line--;
        l0 = l1 = line;
        while (l1 + 1 < bn_b.n_lines && bn_inpar (l1 + 1) && !bn_begpar (l1 + 1))
            l1++;
        what = "paragraph";
    }
    long save_cy = bn_cy, save_cx = bn_cx;
    int rc = bn_justify_lines (l0, l1, &end_line);
    if (rc < 0) { bn_set_status ("Justify failed: out of memory"); return; }
    if (!whole && bn_mark_active) bn_mark_active = 0;
    if (whole) {
        bn_cy = save_cy < (long) bn_b.n_lines ? save_cy : (long) bn_b.n_lines - 1;
        bn_cx = save_cx;
        bn_clamp_cx ();
    } else if (end_line + 1 < bn_b.n_lines) {
        bn_cy = (long) end_line + 1;
        bn_cx = 0;
    } else {
        bn_cy = (long) end_line;
        bn_cx = (long) bn_b.lines[end_line].len;
    }
    nq_quiet ("Justified %s", what);
}

static char *bn_speller = NULL;
static int bn_speller_edits_file;

#include "nano/nano-conf.h"
#include "nano/nano-view.h"
#include "nano/nano-ask.h"

/* ---- spell check (^T) ----

   Explicit --speller commands use the alternate file protocol below.  The
   NANO_SPELLER environment variable, else "spell", is split on blanks and
   run with execvp -- never through a shell.  It receives the text being
   checked (the marked region, or the whole buffer) on stdin and must print
   the misspelled words one per line on stdout, which is the interface of
   spell(1), "aspell list" and "hunspell -l".  Its stderr goes to /dev/null
   and it never sees the terminal.  Output is capped at 1 MiB and 4096
   words, the run at bn_spell_timeout_ms (then SIGKILL to that child only),
   and any nonzero exit, signal, exec failure or overflow leaves the buffer
   untouched with a status message.  For each word the cursor moves to its
   first whole-word occurrence and the "Edit a replacement" prompt opens
   prefilled with it: Enter with a changed word replaces every whole-word
   occurrence in the checked text as one undoable edit, Enter unchanged
   skips it, and Esc ends the check. */

static int bn_spell_timeout_ms = 10000;
#define BN_SPELL_MAX_OUT ((size_t) 1 << 20)
#define BN_SPELL_MAX_WORDS 4096
#define BN_WORD_MAX 255

typedef struct {
    char **v;
    size_t n, cap;
} bn_wordlist;

static void
bn_wordlist_free (bn_wordlist *w)
{
    bos_free_list (w->v, w->n);
    memset (w, 0, sizeof *w);
}

static int
bn_wordlist_add_unique (bn_wordlist *w, const char *s, size_t n)
{
    for (size_t i = 0; i < w->n; i++)
        if (strlen (w->v[i]) == n && memcmp (w->v[i], s, n) == 0) return 0;
    if (w->n == w->cap) {
        size_t nc = w->cap ? w->cap * 2 : 16;
        char **nv = realloc (w->v, nc * sizeof *nv);
        if (!nv) return -1;
        w->v = nv;
        w->cap = nc;
    }
    char *c = malloc (n + 1);
    if (!c) return -1;
    memcpy (c, s, n);
    c[n] = '\0';
    w->v[w->n++] = c;
    return 1;
}

static int
bn_is_word_byte (char c)
{
    unsigned char u = (unsigned char) c;
    return (u >= '0' && u <= '9') || (u >= 'a' && u <= 'z')
        || (u >= 'A' && u <= 'Z') || u == '_' || u >= 0x80;
}

static const char *
bn_speller_command (void)
{
    if (bn_speller && *bn_speller) return bn_speller;
    return bos_env ("NANO_SPELLER", "spell");
}

/* Run the helper over TEXT; on success fill WORDS and return 0, otherwise
   describe the failure in ERR and return -1. */
static int
bn_spell_run_helper (const char *cmd, const char *text, size_t len,
                     bn_wordlist *words, char *err, size_t errsz)
{
    if (bn_term_signal) {
        snprintf (err, errsz, "Spell helper interrupted");
        return -1;
    }
    char *copy = strdup (cmd);
    char *argv[32];
    int argc = 0;
    if (!copy) { snprintf (err, errsz, "Spell helper: out of memory"); return -1; }
    for (char *tok = strtok (copy, " \t"); tok; tok = strtok (NULL, " \t")) {
        if (argc == 31) {
            free (copy);
            snprintf (err, errsz, "Spell helper: at most 31 command words");
            return -1;
        }
        argv[argc++] = tok;
    }
    argv[argc] = NULL;
    if (argc == 0) {
        free (copy);
        snprintf (err, errsz, "No spell helper configured");
        return -1;
    }

    int in[2] = { -1, -1 }, out[2] = { -1, -1 };
    if (pipe (in) < 0 || pipe (out) < 0) {
        snprintf (err, errsz, "Spell helper: %s", strerror (errno));
        if (in[0] >= 0) { close (in[0]); close (in[1]); }
        free (copy);
        return -1;
    }
    for (int i = 0; i < 2; i++) {
        fcntl (in[i], F_SETFD, FD_CLOEXEC);
        fcntl (out[i], F_SETFD, FD_CLOEXEC);
    }

    /* Bash's SIGCHLD handler reaps any child; block it so this wait gets
       the status.  A helper that stops reading must not SIGPIPE the shell. */
    sigset_t chld, old_mask;
    sigemptyset (&chld);
    sigaddset (&chld, SIGCHLD);
    sigprocmask (SIG_BLOCK, &chld, &old_mask);
    struct sigaction ign, old_pipe;
    memset (&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN;
    sigemptyset (&ign.sa_mask);
    sigaction (SIGPIPE, &ign, &old_pipe);

    /* Exported shell variables reach the helper the way they reach any
       command bash runs. */
    maybe_make_export_env ();
    pid_t pid = fork ();
    if (pid == 0) {
        if (export_env) environ = export_env;
        static const int dfl[] = { SIGPIPE, SIGINT, SIGQUIT, SIGTERM, SIGTSTP,
                                   SIGTTIN, SIGTTOU, SIGWINCH, SIGCHLD, SIGALRM };
        for (size_t i = 0; i < sizeof dfl / sizeof dfl[0]; i++)
            signal (dfl[i], SIG_DFL);
        sigset_t none;
        sigemptyset (&none);
        sigprocmask (SIG_SETMASK, &none, NULL);
        /* Detach from the editor's controlling terminal before exec. */
        if (setsid () < 0) _exit (126);
        int devnull = open ("/dev/null", O_WRONLY | O_CLOEXEC);
        if (devnull < 0 || dup2 (in[0], STDIN_FILENO) < 0
            || dup2 (out[1], STDOUT_FILENO) < 0
            || dup2 (devnull, STDERR_FILENO) < 0)
            _exit (126);
        if (devnull > STDERR_FILENO) close (devnull);
        execvp (argv[0], argv);
        _exit (errno == ENOENT ? 127 : 126);
    }
    int fork_errno = errno;
    close (in[0]);
    close (out[1]);
    if (pid < 0) {
        close (in[1]);
        close (out[0]);
        sigaction (SIGPIPE, &old_pipe, NULL);
        sigprocmask (SIG_SETMASK, &old_mask, NULL);
        snprintf (err, errsz, "Spell helper: fork: %s", strerror (fork_errno));
        free (copy);
        return -1;
    }
    fcntl (in[1], F_SETFL, fcntl (in[1], F_GETFL) | O_NONBLOCK);
    fcntl (out[0], F_SETFL, fcntl (out[0], F_GETFL) | O_NONBLOCK);

    char *buf = NULL;
    size_t blen = 0, bcap = 0, sent = 0;
    int wfd = in[1], rfd = out[0];
    const char *problem = NULL;
    struct timespec t0;
    clock_gettime (CLOCK_MONOTONIC, &t0);
    if (len == 0) { close (wfd); wfd = -1; }
    while (rfd >= 0 && !problem) {
        struct timespec now;
        clock_gettime (CLOCK_MONOTONIC, &now);
        long elapsed = (long) ((now.tv_sec - t0.tv_sec) * 1000
                               + (now.tv_nsec - t0.tv_nsec) / 1000000);
        if (elapsed >= bn_spell_timeout_ms) { problem = "timed out"; break; }
        struct pollfd pfd[2];
        int np = 0;
        pfd[np].fd = rfd; pfd[np].events = POLLIN; pfd[np].revents = 0; np++;
        if (wfd >= 0) { pfd[np].fd = wfd; pfd[np].events = POLLOUT; pfd[np].revents = 0; np++; }
        int pr = bn_poll (pfd, (nfds_t) np, (int) (bn_spell_timeout_ms - elapsed));
        if (bn_term_signal) { problem = "interrupted"; break; }
        if (pr < 0) {
            if (errno == EINTR) continue;
            problem = "poll failed";
            break;
        }
        if (np == 2 && pfd[1].revents) {
            ssize_t w = (pfd[1].revents & POLLOUT)
                        ? write (wfd, text + sent, len - sent) : -1;
            if (w > 0) sent += (size_t) w;
            if (w < 0 && (errno == EAGAIN || errno == EINTR)) w = 0;
            if (w < 0 || sent == len) { close (wfd); wfd = -1; }
        }
        if (pfd[0].revents) {
            char chunk[4096];
            ssize_t r = read (rfd, chunk, sizeof chunk);
            if (r < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (r <= 0) { close (rfd); rfd = -1; break; }
            if (blen + (size_t) r > BN_SPELL_MAX_OUT) { problem = "output too large"; break; }
            if (blen + (size_t) r > bcap) {
                size_t nc = bcap ? bcap * 2 : 8192;
                while (nc < blen + (size_t) r) nc *= 2;
                char *nb = realloc (buf, nc);
                if (!nb) { problem = "out of memory"; break; }
                buf = nb;
                bcap = nc;
            }
            memcpy (buf + blen, chunk, (size_t) r);
            blen += (size_t) r;
        }
    }
    if (wfd >= 0) close (wfd);
    if (rfd >= 0) close (rfd);
    /* A helper may close its output and keep running; the deadline still
       applies to the wait. */
    int status = 0;
    pid_t wr = 0;
    while (!problem) {
        wr = waitpid (pid, &status, WNOHANG);
        if (wr != 0 && !(wr < 0 && errno == EINTR)) break;
        struct timespec now, nap = { 0, 5 * 1000 * 1000 };
        clock_gettime (CLOCK_MONOTONIC, &now);
        long elapsed = (long) ((now.tv_sec - t0.tv_sec) * 1000
                               + (now.tv_nsec - t0.tv_nsec) / 1000000);
        if (elapsed >= bn_spell_timeout_ms) { problem = "timed out"; break; }
        if (bn_term_signal) { problem = "interrupted"; break; }
        nanosleep (&nap, NULL);
    }
    if (problem) {
        kill (pid, SIGKILL);
        while ((wr = waitpid (pid, &status, 0)) < 0 && errno == EINTR) { }
    }
    sigaction (SIGPIPE, &old_pipe, NULL);
    sigprocmask (SIG_SETMASK, &old_mask, NULL);

    int rc = -1;
    if (problem)
        snprintf (err, errsz, "Spell helper %s: %s", problem, argv[0]);
    else if (wr < 0)
        snprintf (err, errsz, "Spell helper: waitpid: %s", strerror (errno));
    else if (WIFSIGNALED (status))
        snprintf (err, errsz, "Spell helper killed by signal %d: %s",
                  WTERMSIG (status), argv[0]);
    else if (WEXITSTATUS (status) == 127)
        snprintf (err, errsz, "Error invoking \"%s\"", argv[0]);
    else if (WEXITSTATUS (status) == 126)
        snprintf (err, errsz, "Spell helper cannot run: %s", argv[0]);
    else if (WEXITSTATUS (status) != 0)
        snprintf (err, errsz, "Spell helper failed (exit %d): %s",
                  WEXITSTATUS (status), argv[0]);
    else {
        rc = 0;
        size_t s = 0;
        while (s < blen && rc == 0) {
            size_t e = s;
            while (e < blen && buf[e] != '\n') e++;
            size_t a = s, b = e;
            while (a < b && bn_is_blank (buf[a])) a++;
            while (b > a && (bn_is_blank (buf[b - 1]) || buf[b - 1] == '\r')) b--;
            int ok = b > a && b - a <= BN_WORD_MAX;
            for (size_t k = a; ok && k < b; k++)
                if ((unsigned char) buf[k] < 0x20 || buf[k] == ' ') ok = 0;
            if (ok && words->n < BN_SPELL_MAX_WORDS
                && bn_wordlist_add_unique (words, buf + a, b - a) < 0) {
                snprintf (err, errsz, "Spell helper: out of memory");
                rc = -1;
            }
            s = e + 1;
        }
    }
    free (buf);
    free (copy);
    return rc;
}

/* GNU alternate spellers edit a private file on the terminal.  Keep the
   original bytes until the helper has completed successfully. */
static int
bn_spell_file_helper (const char *cmd, const char *text, size_t len,
                      char **result, size_t *result_len, char *err, size_t errsz)
{
    char *copy = strdup (cmd), *path = NULL, *data = NULL;
    char *argv[33];
    int argc = 0, fd = -1, rc = -1, status = 0, created = 0;
    pid_t pid = -1, wr = -1;
    sigset_t chld, old_mask;
    struct termios raw;
    int have_raw = 0, blocked = 0;
    const char *problem = NULL;
    if (!copy) { snprintf (err, errsz, "Spell helper: out of memory"); goto done; }
    for (char *tok = strtok (copy, " \t"); tok; tok = strtok (NULL, " \t")) {
        if (argc == 31) { snprintf (err, errsz, "Spell helper: at most 31 command words"); goto done; }
        argv[argc++] = tok;
    }
    if (!argc) { snprintf (err, errsz, "No spell helper configured"); goto done; }
    const char *dir = bos_env ("TMPDIR", "/tmp");
    size_t pn = strlen (dir) + sizeof "/nano-spell-XXXXXX";
    path = malloc (pn);
    if (!path) { snprintf (err, errsz, "Spell helper: out of memory"); goto done; }
    snprintf (path, pn, "%s/nano-spell-XXXXXX", dir);
    fd = mkstemp (path);
    if (fd < 0) { snprintf (err, errsz, "Spell helper: %s", strerror (errno)); goto done; }
    created = 1;
    fcntl (fd, F_SETFD, FD_CLOEXEC);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write (fd, text + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { snprintf (err, errsz, "Spell helper: temporary file write failed"); goto done; }
        off += (size_t) n;
    }
    argv[argc++] = path; argv[argc] = NULL;
    if (bn_term_signal) { snprintf (err, errsz, "Spell helper interrupted"); goto done; }
    if (tcgetattr (STDIN_FILENO, &raw) < 0) {
        snprintf (err, errsz, "Spell helper: terminal unavailable"); goto done;
    }
    have_raw = 1;
    if (bn_tio_saved && tcsetattr (STDIN_FILENO, TCSANOW, &bn_saved_tio) < 0) {
        snprintf (err, errsz, "Spell helper: terminal setup failed"); goto done;
    }
    sigemptyset (&chld); sigaddset (&chld, SIGCHLD);
    sigprocmask (SIG_BLOCK, &chld, &old_mask); blocked = 1;
    maybe_make_export_env ();
    pid = fork ();
    if (pid == 0) {
        if (export_env) environ = export_env;
        static const int dfl[] = { SIGPIPE, SIGINT, SIGQUIT, SIGTERM, SIGTSTP,
                                   SIGTTIN, SIGTTOU, SIGWINCH, SIGCHLD, SIGALRM };
        for (size_t i = 0; i < sizeof dfl / sizeof dfl[0]; i++) signal (dfl[i], SIG_DFL);
        sigprocmask (SIG_SETMASK, &old_mask, NULL);
        execvp (argv[0], argv);
        _exit (errno == ENOENT ? 127 : 126);
    }
    if (pid < 0) { snprintf (err, errsz, "Spell helper: fork: %s", strerror (errno)); goto done; }
    struct timespec t0;
    clock_gettime (CLOCK_MONOTONIC, &t0);
    for (;;) {
        wr = waitpid (pid, &status, WNOHANG);
        if (wr != 0 && !(wr < 0 && errno == EINTR)) break;
        struct timespec now, nap = { 0, 5 * 1000 * 1000 };
        clock_gettime (CLOCK_MONOTONIC, &now);
        long elapsed = (long) ((now.tv_sec - t0.tv_sec) * 1000
                               + (now.tv_nsec - t0.tv_nsec) / 1000000);
        if (bn_term_signal) { problem = "interrupted"; break; }
        if (elapsed >= bn_spell_timeout_ms) { problem = "timed out"; break; }
        nanosleep (&nap, NULL);
    }
    if (problem) {
        kill (pid, SIGKILL);
        while ((wr = waitpid (pid, &status, 0)) < 0 && errno == EINTR) { }
        snprintf (err, errsz, "Spell helper %s: %s", problem, argv[0]); goto done;
    }
    if (wr < 0) { snprintf (err, errsz, "Spell helper: waitpid: %s", strerror (errno)); goto done; }
    if (WIFSIGNALED (status)) { snprintf (err, errsz, "Spell helper killed by signal %d: %s", WTERMSIG (status), argv[0]); goto done; }
    if (!WIFEXITED (status)) { snprintf (err, errsz, "Spell helper failed: %s", argv[0]); goto done; }
    if (WEXITSTATUS (status) == 127) { snprintf (err, errsz, "Error invoking \"%s\"", argv[0]); goto done; }
    if (WEXITSTATUS (status) == 126) { snprintf (err, errsz, "Spell helper cannot run: %s", argv[0]); goto done; }
    if (WEXITSTATUS (status)) { snprintf (err, errsz, "Spell helper failed (exit %d): %s", WEXITSTATUS (status), argv[0]); goto done; }
    /* An alternate editor may save by renaming over the temporary file. */
    close (fd);
    fd = open (path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat (fd, &st) < 0 || !S_ISREG (st.st_mode)
        || st.st_uid != geteuid () || st.st_nlink != 1 || st.st_size < 0 || (uintmax_t) st.st_size > (uintmax_t) (16 * 1024 * 1024)
        || lseek (fd, 0, SEEK_SET) < 0) {
        snprintf (err, errsz, "Spell helper: invalid temporary file"); goto done;
    }
    size_t size = (size_t) st.st_size;
    data = malloc (size ? size : 1);
    if (!data) { snprintf (err, errsz, "Spell helper: out of memory"); goto done; }
    off = 0;
    while (off < size) {
        ssize_t n = read (fd, data + off, size - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { snprintf (err, errsz, "Spell helper: temporary file read failed"); goto done; }
        off += (size_t) n;
    }
    *result = data; *result_len = size; data = NULL; rc = 0;
done:
    if (blocked) sigprocmask (SIG_SETMASK, &old_mask, NULL);
    if (have_raw) tcsetattr (STDIN_FILENO, TCSANOW, &raw);
    if (fd >= 0) close (fd);
    if (created) unlink (path);
    free (path); free (data); free (copy);
    return rc;
}

/* Offset of the first whole-word occurrence of WORD in [from, end), or -1. */
static long
bn_find_whole_word (const char *text, size_t text_len, size_t from,
                    const char *word, size_t wl)
{
    size_t pos = from;
    while (pos + wl <= text_len) {
        const char *hit = memmem (text + pos, text_len - pos, word, wl);
        if (!hit) return -1;
        size_t h = (size_t) (hit - text);
        int left_ok = h == 0 || !bn_is_word_byte (text[h - 1]);
        int right_ok = h + wl == text_len || !bn_is_word_byte (text[h + wl]);
        if (left_ok && right_ok) return (long) h;
        pos = h + 1;
    }
    return -1;
}

/* Replace every whole-word WORD in the buffer span [rs, *re) by REPL as one
   edit; *RE and *KEEP follow the edit.  Returns the replacement count. */
static long
bn_spell_replace_all (size_t rs, size_t *re, const char *word,
                      const char *repl, size_t *keep)
{
    size_t tl = 0;
    char *text = bn_pt_flatten_range (&bn_b.pt, rs, *re, &tl);
    if (!text) return -1;
    size_t wl = strlen (word), rl = strlen (repl);
    bn_strbuf out = {0};
    long first = -1, count = 0;
    size_t last_end = 0, pos = 0;
    long h;
    while ((h = bn_find_whole_word (text, tl, pos, word, wl)) >= 0) {
        if (first < 0) { first = h; last_end = (size_t) h; }
        bn_sb_add (&out, text + last_end, (size_t) h - last_end);
        bn_sb_add (&out, repl, rl);
        last_end = (size_t) h + wl;
        pos = last_end;
        count++;
    }
    if (count == 0 || out.failed) { free (text); free (out.v); return out.failed ? -1 : 0; }
    size_t s = rs + (size_t) first, e = rs + last_end;
    int rc = bn_piece_replace (s, e, out.v ? out.v : "", out.n, s);
    free (text);
    free (out.v);
    if (rc < 0) return -1;
    *keep = bn_offset_after_edit (*keep, s, e, out.n);
    *re = *re - (e - s) + out.n;
    return count;
}

static void
bn_spell (void)
{
    size_t rs = 0, re = bn_b.pt.total_len;
    if (bn_mark_active) {
        rs = bn_abs_from_lc (bn_mark_cy, bn_mark_cx);
        re = bn_abs_from_lc (bn_cy, bn_cx);
        if (rs > re) { size_t t = rs; rs = re; re = t; }
    }
    size_t keep = bn_abs_from_lc (bn_cy, bn_cx);
    size_t tl = 0;
    char *text = bn_pt_flatten_range (&bn_b.pt, rs, re, &tl);
    if (!text) { nq_alert ("Spell check: out of memory"); return; }
    bn_set_status ("Invoking spell checker...");
    if (bn_speller_edits_file) {
        char *corrected = NULL, err[256];
        size_t corrected_len = 0;
        int rc = bn_spell_file_helper (bn_speller, text, tl, &corrected,
                                       &corrected_len, err, sizeof err);
        if (rc < 0) nq_alert ("%s", err);
        else if (corrected_len == tl && (!tl || memcmp (corrected, text, tl) == 0))
            bn_set_status ("Nothing changed");
        else if (bn_piece_replace (rs, re, corrected, corrected_len,
                                   bn_offset_after_edit (keep, rs, re, corrected_len)) < 0)
            nq_alert ("Spell check: replace failed");
        else bn_set_status ("Finished checking spelling");
        free (corrected);
        free (text);
        return;
    }
    bn_wordlist words = {0};
    char err[256];
    int rc = bn_spell_run_helper (bn_speller_command (), text, tl, &words, err, sizeof err);
    free (text);
    if (rc < 0) {
        bn_wordlist_free (&words);
        nq_alert ("%s", err);
        return;
    }
    long replaced = 0;
    int cancelled = 0;
    for (size_t w = 0; w < words.n && !cancelled; w++) {
        const char *word = words.v[w];
        text = bn_pt_flatten_range (&bn_b.pt, rs, re, &tl);
        if (!text) break;
        long h = bn_find_whole_word (text, tl, 0, word, strlen (word));
        free (text);
        if (h < 0) continue;
        bn_set_cursor_abs (rs + (size_t) h);
        nv_spot_lo = rs + (size_t) h;
        nv_spot_hi = nv_spot_lo + strlen (word);
        nv_center = 1;
        nq_set (word);
        int id = nq_ask (NM_SPELL, &nq_none, "Edit a replacement");
        nv_spot_lo = nv_spot_hi = 0;
        if (id != ND_ENTER) { cancelled = 1; break; }
        if (!*nq_text () || strcmp (nq_text (), word) == 0) continue;
        char *change = strdup (nq_text ());
        bn_edit_kind = BK_REPLACE;
        bn_edit_joins = 0;
        long n = change ? bn_spell_replace_all (rs, &re, word, change, &keep) : -1;
        free (change);
        if (n < 0) { nq_alert ("Spell check: replace failed"); bn_wordlist_free (&words); return; }
        replaced += n;
    }
    bn_wordlist_free (&words);
    bn_set_cursor_abs (keep);
    if (cancelled)
        bn_set_status ("Spell check cancelled (%ld replaced)", replaced);
    else
        bn_set_status ("Finished checking spelling (%ld replaced)", replaced);
}

/* ---- word completion (^]) ----

   The fragment is the run of word bytes (ASCII letters, digits, '_' and
   any UTF-8 byte) ending at the cursor.  Candidates are the distinct
   longer words in the buffer that start with it, in buffer order from the
   top, excluding the word being typed.  Each ^] replaces the inserted tail
   with the next candidate; after the last one the bare fragment comes back
   with "No further matches", and the next ^] starts over.  Any edit or
   cursor movement in between starts a fresh completion. */

#define BN_COMPLETE_MAX 1024

static struct {
    int active;
    unsigned long rev;      /* bn_text_rev after the last completion step */
    size_t cursor;          /* cursor offset after the last step */
    size_t frag_start;
    size_t frag_len;
    size_t tail_len;        /* bytes inserted after the fragment */
    size_t next;            /* next candidate index */
    bn_wordlist cands;
} bn_comp;

static void
bn_complete_reset (void)
{
    bn_wordlist_free (&bn_comp.cands);
    memset (&bn_comp, 0, sizeof bn_comp);
}

static int
bn_completes (char c)
{
    return bn_is_word_byte (c) && c != '_';
}

static void
bn_complete (void)
{
    size_t cur = bn_abs_from_lc (bn_cy, bn_cx);
    if (!(bn_comp.active && bn_comp.rev == bn_text_rev && bn_comp.cursor == cur)) {
        bn_complete_reset ();
        bn_line *L = bn_curline ();
        if (!L) return;
        long s = bn_cx;
        while (s > 0 && bn_completes (L->data[s - 1])) s--;
        if (s == bn_cx) { nq_alert ("No word fragment"); return; }
        size_t fs = bn_labs ((size_t) bn_cy) + (size_t) s, fl = (size_t) (bn_cx - s);
        size_t tl = 0;
        char *text = bn_pt_flatten (&bn_b.pt, &tl);
        if (!text) { bn_set_status ("Completion: out of memory"); return; }
        size_t i = 0;
        while (i < tl && bn_comp.cands.n < BN_COMPLETE_MAX) {
            if (!bn_completes (text[i])) { i++; continue; }
            size_t ws = i;
            while (i < tl && bn_completes (text[i])) i++;
            size_t wl = i - ws;
            /* As in GNU nano, one letter more is not enough at the end of a line. */
            if (wl == fl + 1 && (i == tl || text[i] == '\n')) continue;
            if (ws == fs || wl <= fl || wl > BN_WORD_MAX
                || memcmp (text + ws, text + fs, fl) != 0)
                continue;
            if (bn_wordlist_add_unique (&bn_comp.cands, text + ws, wl) < 0) break;
        }
        free (text);
        if (bn_comp.cands.n == 0) {
            bn_complete_reset ();
            nq_alert ("No matches");
            return;
        }
        bn_comp.active = 1;
        bn_comp.frag_start = fs;
        bn_comp.frag_len = fl;
    }
    size_t tail_at = bn_comp.frag_start + bn_comp.frag_len;
    const char *ins = "";
    size_t ins_len = 0;
    if (bn_comp.next < bn_comp.cands.n) {
        const char *cand = bn_comp.cands.v[bn_comp.next];
        ins = cand + bn_comp.frag_len;
        ins_len = strlen (cand) - bn_comp.frag_len;
    }
    /* One change with the letters that were typed before. */
    bn_edit_kind = BK_ADD;
    if (bn_comp.tail_len) bn_edit_joins = 2;
    if (bn_piece_replace (tail_at, tail_at + bn_comp.tail_len, ins, ins_len,
                          tail_at + ins_len) < 0) {
        bn_complete_reset ();
        bn_set_status ("Completion failed");
        return;
    }
    bn_comp.tail_len = ins_len;
    if (bn_comp.next < bn_comp.cands.n) {
        bn_comp.next++;
        nq_clear ();
    } else {
        bn_comp.next = 0;
        nq_alert ("No further matches");
    }
    bn_comp.rev = bn_text_rev;
    bn_comp.cursor = bn_abs_from_lc (bn_cy, bn_cx);
}

#include "nano/nano-file.h"
#include "nano/nano-edit.h"
#include "nano/nano-list.h"

#include "nano/nano-tests.h"
/* ---- the command ---- */

static void
nk_say_options (void)
{
    puts ("Usage: nano [OPTIONS] [[+LINE[,COLUMN]] FILE]...\n");
    puts ("The cursor starts at LINE and COLUMN of the FILE after them; +/TEXT and +?TEXT");
    puts ("start it at the first or the last TEXT. The FILE '-' is standard input.\n");
    for (const struct nc_option *o = nc_options; o->name; o++) {
        char option[48];
        snprintf (option, sizeof option, "--%s%s%s%s", o->name, o->arg ? "=<" : "", o->arg ? o->arg : "", o->arg ? ">" : "");
        printf (" -%c%s%s%s  %*s%-24s %s\n", o->letter, o->arg ? " <" : "", o->arg ? o->arg : "", o->arg ? ">" : "",
                o->arg ? (int) (7 - strlen (o->arg)) : 10, "", option, o->help);
    }
}

static const char *const nk_languages[] = { "bash", "json", "markdown", "toml", NULL };

static void
nk_language (const char *name)
{
    bn_lang = NULL;
    if (!strcmp (name, "sh")) name = "bash";
    for (int i = 0; nk_languages[i]; i++) if (!strcmp (name, nk_languages[i])) bn_lang = nk_languages[i];
}

/* What the first word that starts with + asks for. */
struct nk_place { long line, col; char *text; int back, fold, regexp; };

/* Go where the command line says. */
static void
nk_go (const struct nk_place *place)
{
    long line = place->line, col = place->col;
    if (place->text) {
        nc_on[NF_REGEXP] = (unsigned char) place->regexp;
        nc_on[NF_CASE] = (unsigned char) place->fold;
        nc_keep (&ne_pattern, place->text);
        nq_remember (&nq_searched, ne_pattern);
        if (place->back) { bn_cy = (long) bn_b.n_lines - 1; bn_cx = (long) bn_curline ()->len; }
        if (!ne_prepare (ne_pattern)) return;
        size_t at, len;
        long on;
        if (ne_scan (0, bn_b.pt.total_len, place->back, ne_pattern, &at, &len, &on)) {
            bn_set_cursor_abs (at);
            nv_spot_lo = at;
            nv_spot_hi = at + len;
            ne_center ();
            nq_clear ();
        } else { bn_cy = bn_cx = 0; ne_not_found (ne_pattern); }
        nc_on[NF_REGEXP] = nc_on[NF_CASE] = 0;
    } else if (line || col) ne_goto (line ? line : 1, col ? col : 1);
    else if (nc_on[NF_POSITIONS] && bn_b.path && *bn_b.path && nb_position (bn_b.path, &line, &col, 0)) ne_goto (line, col);
    /* No empty rows below the end while there is text above. */
    nv_layout ();
    if (!bn_softwrap && bn_view_top > (long) bn_b.n_lines - nv.rows)
        bn_view_top = (long) bn_b.n_lines > nv.rows ? (long) bn_b.n_lines - nv.rows : 0;
}

/* Read a word after +. */
static void
nk_plus (const char *text, struct nk_place *place)
{
    const char *p = text;
    int fold = 0, regexp = 0;
    while (*p && *p != '/' && *p != '?' && isalpha ((unsigned char) *p)) {
        if (*p == 'c') fold = 1;
        else if (*p == 'C') fold = 0;
        else if (*p == 'r') regexp = 1;
        else if (*p == 'R') regexp = 0;
        else { nq_alert ("Invalid search modifier '%c'", *p); break; }
        p++;
    }
    if (*p == '/' || *p == '?') {
        if (!p[1]) { nq_alert ("Empty search string"); return; }
        place->text = strdup (p + 1);
        place->back = *p == '?';
        place->fold = fold;
        place->regexp = regexp;
        return;
    }
    if (!*text) { place->line = -1; return; }
    long line = 0, col = 0;
    if (!ne_parse_place (text, &line, &col)) { nq_alert ("Invalid line or column number"); return; }
    place->line = line ? line : 1;
    place->col = col;
}

/* FILE:LINE or FILE:LINE:COLUMN, when there is no file of the whole name. */
static char *
nk_colons (const char *word, struct nk_place *place)
{
    char *name = strdup (word);
    struct stat st;
    long numbers[2];
    int n = 0;
    if (!name || stat (name, &st) == 0) return name;
    size_t end = strlen (name);
    if (end && name[end - 1] == ':') name[--end] = 0;
    while (n < 2) {
        char *colon = strrchr (name, ':');
        if (!colon || colon == name || !isdigit ((unsigned char) colon[1]) || !nc_number (colon + 1, &numbers[n])) break;
        *colon = 0;
        n++;
        if (stat (name, &st) == 0) break;
    }
    if (n && stat (name, &st) == 0) {
        place->line = numbers[n - 1];
        place->col = n == 2 ? numbers[0] : 0;
        return name;
    }
    free (name);
    return strdup (word);
}

/* Take the text from standard input, then the keys from the terminal. */
static int
nk_read_input (void)
{
    size_t n = 0;
    if (isatty (STDIN_FILENO)) {
        printf ("Reading data from keyboard; type ^D or ^D^D to finish.\n");
        fflush (stdout);
    }
    char *text = bos_read_until (STDIN_FILENO, 0, &n, nb_ended);
    if (!text) return -1;
    if (nb_new () < 0) { free (text); return -1; }
    int format = nb_convert (text, &n);
    nb_set_text (text, n);
    bn_format = format;
    bn_b.dirty = bn_b.pt.dirty = n != 0;
    nb_tell_read (nb_count_lines (text, n), format);
    free (text);
    return 0;
}

static void
nk_say_rescued (const char *name, int error)
{
    if (name) {
        bn_outbuf out = { 0 };
        bn_out_text (&out, name, strlen (name), LONG_MAX);
        fputs ("nano: buffer written to ", stderr);
        if (out.failed) fputs ("[filename unavailable]", stderr);
        else if (out.len) fwrite (out.data, 1, out.len, stderr);
        fputc ('\n', stderr);
        free (out.data);
    } else fprintf (stderr, "nano: buffer not written: %s\n", strerror (error));
}

/* Set all back: the state of the last session stays in the shell. */
static void
nk_reset (void)
{
    memset (&bn_b, 0, sizeof bn_b);
    bn_cy = bn_cx = bn_view_top = bn_view_left = nv_chunk = 0;
    bn_softwrap = 0;
    bn_mark_active = bn_soft_mark = 0;
    bn_lang = NULL;
    bn_keyq_set (NULL, 0);
    bn_complete_reset ();
    free (bn_clip);
    bn_clip = NULL;
    bn_clip_len = 0;
    free (nb_all);
    nb_all = NULL;
    bn_nbuffers = 1;
    bn_buffer = 0;
    bn_format = nb_have_stat = 0;
    nb_lock = NULL;
    nb_history_changed = 0;
    nq_clear ();
    memset (&nv_ask, 0, sizeof nv_ask);
    nv_menu = NM_MAIN;
    nv_title = NULL;
    nv_list = NULL;
    nv_center = nv_many = nv_first_frame = 0;
    nv_spot_lo = nv_spot_hi = 0;
    nr_recording = nr_nmacro = nr_escapes = nr_digits = 0;
    free (nr_queue);
    nr_queue = NULL;
    nr_queued = nr_queue_at = 0;
    ne_keep_cut = ne_done = ne_cycling = 0;
    nc_keep (&ne_pattern, NULL);
    if (ne_regex_ready) regfree (&ne_regex);
    ne_regex_ready = 0;
    bn_edit_kind = BK_CHANGE;
    bn_edit_joins = 0;
    nb_free_history ();
    free (nq_answer.v);
    memset (&nq_answer, 0, sizeof nq_answer);
    nq_cursor = 0;
    free (nr_pasted.v);
    memset (&nr_pasted, 0, sizeof nr_pasted);
}

static void
nk_forget (void)
{
    nk_reset ();
    nc_reset ();
    bn_fill = -8;
    bn_tabsize = 8;
    bn_trimblanks = bn_nonewlines = 0;
    if (bn_quote_state == 1) regfree (&bn_quote_re);
    bn_quote_state = 0;
    bn_quotestr = bn_punct = bn_brackets = NULL;
    free (bn_speller);
    bn_speller = NULL;
    bn_speller_edits_file = 0;
}

/* Take the options. Returns -1 to go on, or the status to end with. */
static int
nk_options (bos_getopt *g)
{
    int c;
    long n;
    while ((c = bos_getopt_next (g)) != -1) {
        const struct nc_option *o = nc_options;
        switch (c) {
        case BOS_OPT_ERROR:
            puts ("Type 'nano -h' for a list of available options.");
            return sh_chkwrite (EXECUTION_FAILURE);
        case 'V':
            puts (" GNU nano, version 8.4\n (C) 2025 the Free Software Foundation and various contributors\n Compiled options: --disable-libmagic --enable-utf8");
            return sh_chkwrite (EXECUTION_SUCCESS);
        case 'h': nk_say_options (); return sh_chkwrite (EXECUTION_SUCCESS);
        case 'z':
            puts ("Available syntaxes:");
            for (int i = 0; nk_languages[i]; i++) printf (" %s", nk_languages[i]);
            putchar ('\n');
            return sh_chkwrite (EXECUTION_SUCCESS);
        case 'C': nc_keep (&nc.backupdir, g->optarg); break;
        case 'J':
            if (!nc_number (g->optarg, &n) || n <= 0) { fprintf (stderr, "Guide column \"%s\" is invalid\n", g->optarg); return EXECUTION_FAILURE; }
            nc.stripe = n;
            break;
        case 'Q': nc_keep (&nc.quotestr, g->optarg); break;
        case 'T':
            if (!nc_number (g->optarg, &n) || n <= 0) { fprintf (stderr, "Requested tab size \"%s\" is invalid\n", g->optarg); return EXECUTION_FAILURE; }
            bn_tabsize = n;
            break;
        case 'X': nc_keep (&nc.wordchars, g->optarg); break;
        case 'Y': nc_keep (&nc.syntax, g->optarg); break;
        case 'f': nc_keep (&nc.rcfile, g->optarg); break;
        case 'o': nc_keep (&nc.operatingdir, g->optarg); break;
        case 'r':
            if (!nc_number (g->optarg, &n)) { fprintf (stderr, "Requested fill size \"%s\" is invalid\n", g->optarg); return EXECUTION_FAILURE; }
            bn_fill = n;
            break;
        case 's': free (bn_speller); bn_speller = strdup (g->optarg); break;
        default:
            while (o->name && o->letter != c) o++;
            if (o->name) nc_on[o->flag] = 1;
        }
    }
    return -1;
}

/* Read nanorc under the options that were given, which come first. */
static int
nk_settings (void)
{
    unsigned char given[NF_COUNT];
    char *kept[] = { nc.backupdir, nc.quotestr, nc.wordchars, nc.operatingdir, bn_speller };
    char **slots[] = { &nc.backupdir, &nc.quotestr, &nc.wordchars, &nc.operatingdir, &bn_speller };
    long fill = bn_fill, tabsize = bn_tabsize, stripe = nc.stripe;
    struct stat st;
    if (nc.rcfile && stat (nc.rcfile, &st) < 0) { fputs ("Specified rcfile does not exist\n", stderr); return -1; }
    if (!nc_on[NF_NORC]) {
        memcpy (given, nc_on, sizeof given);
        for (int i = 0; i < 5; i++) *slots[i] = NULL;
        nc_read_all ();
        for (int i = 0; i < 5; i++) if (kept[i]) { free (*slots[i]); *slots[i] = kept[i]; }
        for (int i = 0; i < NF_COUNT; i++) nc_on[i] |= given[i];
        if (fill != -8) bn_fill = fill;
        if (tabsize != 8) bn_tabsize = tabsize;
        if (stripe) nc.stripe = stripe;
    }
    if (nc_on[NF_NOWRAP]) nc_on[NF_HARDWRAP] = 0;
    if (nc_on[NF_ZERO]) nc_on[NF_NOHELP] = 1;
    if (nc_on[NF_RESTRICTED]) nc_on[NF_BACKUP] = nc_on[NF_HISTORY] = nc_on[NF_POSITIONS] = 0;
    if (nc.backupdir) {
        if (stat (nc.backupdir, &st) < 0 || !S_ISDIR (st.st_mode)) { fprintf (stderr, "Invalid backup directory: %s\n", nc.backupdir); return -1; }
    }
    if (nc.operatingdir) {
        if (stat (nc.operatingdir, &st) < 0 || !S_ISDIR (st.st_mode)) { fprintf (stderr, "Invalid operating directory: %s\n", nc.operatingdir); return -1; }
    }
    bn_trimblanks = nc_on[NF_TRIM];
    bn_nonewlines = nc_on[NF_NONEWLINES];
    bn_softwrap = nc_on[NF_SOFTWRAP];
    bn_speller_edits_file = bn_speller && *bn_speller;
    bn_quotestr = nc.quotestr;
    bn_punct = nc.punct;
    bn_brackets = nc.brackets;
    if (bn_quotestr) {
        (void) bn_quote_len ("", 0);
        if (bn_quote_state < 0) { fprintf (stderr, "Bad quoting regex \"%s\": Invalid regular expression\n", bn_quotestr); return -1; }
    }
    return 0;
}

static int
nk_edit (bos_getopt *g)
{
    struct nk_place place = { 0 };
    int input = 0;
    char *trouble = NULL;
    for (int i = 0; i < g->noperands; i++) if (!strcmp (g->operands[i], "-")) input = 1;
    if (!isatty (STDIN_FILENO) && !input) { fputs ("Standard input is not a terminal\n", stderr); return EXECUTION_FAILURE; }
    if (!isatty (STDOUT_FILENO)) { fputs ("Standard output is not a terminal\n", stderr); return EXECUTION_FAILURE; }

    bn_get_size ();
    bn_install_winch ();
    bn_install_term ();
    bn_unread = -1;
    bn_want_col = -1;
    int saved_input = -1, first = -1;
    if (input) {
        if (nk_read_input () == 0) first = 0;
        if (!isatty (STDIN_FILENO)) {
            int tty = open ("/dev/tty", O_RDWR | O_CLOEXEC);
            if (tty < 0) {
                fprintf (stderr, "Could not reconnect stdin to keyboard\n");
                nb_free_text ();
                bn_restore_winch ();
                bn_restore_term ();
                return EXECUTION_FAILURE;
            }
            saved_input = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 10);
            dup2 (tty, STDIN_FILENO);
            close (tty);
        }
    }
    bn_set_raw ();
    bn_write ("\033[?1049h\033[?2004h" NR_KEYPAD_ON);
    if (nc_on[NF_MOUSE]) bn_write ("\033[?1000h\033[?1006h");
    if (nc_on[NF_HISTORY]) nb_load_history ();
    if (nc.mistakes) nq_alert ("Mistakes in '%s'", nc.mistakes);

    for (int i = 0; i < g->noperands && !bn_term_signal; i++) {
        const char *word = g->operands[i];
        if (word[0] == '+' && i + 1 < g->noperands) { nk_plus (word + 1, &place); continue; }
        if (!strcmp (word, "-")) { if (first >= 0) { if (place.line || place.text) nk_go (&place); else bn_set_cursor_abs (bn_b.pt.total_len); } free (place.text); memset (&place, 0, sizeof place); continue; }
        char *name = nc_on[NF_COLON] && !place.line && !place.text ? nk_colons (word, &place) : strdup (word);
        if (name && *name && nb_open (name)) { if (first < 0) first = bn_buffer; nk_go (&place); }
        free (name);
        free (place.text);
        memset (&place, 0, sizeof place);
    }
    if (first < 0) {
        if (nb_new () < 0) trouble = "Out of memory";
        else if (!bn_status[0] && !nc_on[NF_NOHELP]) nq_quiet ("Welcome to nano.  For basic help, type Ctrl+G.");
    } else if (bn_nbuffers > 1) {
        nv_many = 1;
        nb_store ();
        nb_fetch (0);
        if (!bn_status_error) nb_announce ();
    }
    nv_first_frame = 1;

    int lost = 0;               /* the input ended: rescue the text as on SIGHUP */
    while (!trouble) {
        /* Like GNU nano, do not draw while more input is already waiting:
           a pasted or fast-typed burst is drawn once, when it has been
           consumed, instead of once per byte. */
        struct pollfd pending = { STDIN_FILENO, POLLIN, 0 };
        if (nr_queue_at >= nr_queued && (poll (&pending, 1, 0) <= 0 || !(pending.revents & POLLIN)))
            bn_render ();
        /* A reparse that outran the frame budget continues while no key
           is waiting; the settled colours are then drawn. */
        while (bn_hl_pending && !bn_term_signal && bn_unread < 0) {
            struct pollfd idle = { STDIN_FILENO, POLLIN, 0 };
            if (poll (&idle, 1, 0) != 0) break;
            if (bn_highlight_idle (BN_HL_SLICE_US)) bn_render ();
        }
        if (bn_term_signal) break;
        struct nr_event e;
        nr_next (&e);
        if (e.code == NR_END) lost = 1;
        if (bn_term_signal || lost) break;
        if (e.code == NR_NONE) continue;
        if (ne_key (&e) < 0) break;
        if (bn_term_signal) break;
        bn_get_size ();  /* in case window resized */
    }

    /* Cleanup */
    int term_sig = bn_term_signal, rescued = 0;
    if (nc_on[NF_MOUSE]) bn_write ("\033[?1006l\033[?1000l");
    bn_write (NR_KEYPAD_OFF "\033[?2004l\033[?25h\033[?1049l");  /* main screen */
    bn_restore_tio ();
    bn_restore_winch ();
    bn_unread = -1;
    if (nb_all && !ne_done) nb_store ();
    for (int i = 0; nb_all && i < bn_nbuffers; i++) {
        if (!ne_done) nb_fetch (i);
        if ((term_sig || lost) && bn_b.dirty && !nc_on[NF_VIEW]) {
            char *name = bn_emergency_save ();
            nk_say_rescued (name, errno);
            free (name);
            rescued = 1;
        }
        nb_unlock ();
        nb_free_text ();
    }
    fflush (stderr);
    if (nc_on[NF_HISTORY]) nb_save_history ();
    if (saved_input >= 0) { dup2 (saved_input, STDIN_FILENO); close (saved_input); }
    if (trouble) fprintf (stderr, "nano: %s\n", trouble);

    bn_restore_term ();
    if (!term_sig) term_sig = bn_term_signal;   /* SIGHUP just after the end of input */
    bn_term_signal = 0;
    if (term_sig) {
        /* Deliver the signal again, now under the shell's disposition. */
        kill (getpid (), term_sig);
        return 128 + term_sig;
    }
    return rescued || trouble ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* "nano selftest" is a file, except in a build for the tests (tests/selftests.sh);
   elsewhere the compiler leaves the tests out. */
#ifndef BASHOS_SELFTESTS
#define BASHOS_SELFTESTS 0
#endif
static const struct { const char *name; int (*run) (void); } nk_selftests[] = {
    { "", bn_selftest },
    { "-piecetable", bn_selftest_piecetable },
    { "-keybindings", bn_selftest_keybindings },
    { "-saveprompt", bn_selftest_saveprompt },
    { "-replace", bn_selftest_replace },
    { "-search", bn_selftest_search },
    { "-resize", bn_selftest_resize },
    { "-statusbar", bn_selftest_statusbar },
    { "-atomic-save", bn_selftest_atomic_save },
    { "-undo-redo", bn_selftest_undo_redo },
    { "-justify", bn_selftest_justify },
    { "-spell", bn_selftest_spell },
    { "-complete", bn_selftest_complete },
    { "-selection", bn_selftest_selection },
    { "-linecache", bn_selftest_linecache },
    { "-input", bn_selftest_input },
    { "-display", bn_selftest_display },
    { "-highlight", bn_selftest_highlight },
    { NULL, NULL }
};

int
nano_builtin (WORD_LIST *list)
{
    char letters[128];
    struct bos_longopt longs[sizeof nc_options / sizeof nc_options[0]];
    int n = 0, k = 0;
    if (BASHOS_SELFTESTS && list && !strncmp (list->word->word, "selftest", 8))
        for (int i = 0; nk_selftests[i].name; i++)
            if (!strcmp (list->word->word + 8, nk_selftests[i].name)) {
                nk_forget ();
                nc_default_keys ();
                bn_nonewlines = 1;
                int bad = nk_selftests[i].run ();
                nk_forget ();
                return bad ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
            }

    nk_forget ();
    for (const struct nc_option *o = nc_options; o->name; o++, k++) {
        letters[n++] = o->letter;
        if (o->arg) letters[n++] = ':';
        longs[k] = (struct bos_longopt) { o->name, o->arg ? BOS_REQ_ARG : BOS_NO_ARG, o->letter };
    }
    letters[n] = 0;
    longs[k] = (struct bos_longopt) { NULL, 0, 0 };
    bos_getopt g;
    bos_getopt_init (&g, "nano", letters, longs, list);
    g.no_hint = 1;
    int rc = nk_options (&g);
    if (rc < 0) {
        nc_default_keys ();
        rc = nk_settings () < 0 ? EXECUTION_FAILURE : nk_edit (&g);
    }
    bos_getopt_free (&g);
    nk_forget ();
    return rc;
}

char *nano_doc[] = {
    "Edit text files.",
    "",
    "Opens each FILE in a buffer of its own, or an empty one without a FILE.",
    "The last two rows of the screen show the most used keys: ^ is Ctrl and M-",
    "is Alt. ^G shows all keys, ^O writes the file, ^X closes it. Settings come",
    "from /etc/nanorc and ~/.nanorc or ~/.config/nano/nanorc, then from the",
    "options, which `nano --help' lists.",
    "",
    "Colours are drawn for Bash, JSON, Markdown and TOML; the syntaxes that a",
    "nanorc file defines are passed over. A misspelled word is found by the",
    "command in $NANO_SPELLER, or `spell'; the one of --speller edits the text",
    "itself.",
    "",
    "On SIGHUP and SIGTERM, changed text is saved beside its file, with .save",
    "at the end of the name.",
    "",
    "Exit Status:",
    "Returns success unless an option is not valid, there is no terminal, or",
    "the text had to be rescued.",
    (char *)NULL
};

struct builtin nano_struct = {
    "nano",
    nano_builtin,
    BUILTIN_ENABLED,
    nano_doc,
    "nano [options] [[+line[,column]] file ...]",
    0
};
